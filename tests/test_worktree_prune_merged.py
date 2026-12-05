# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tests for the destructive worktree pruner (``scripts/worktree/prune-merged.ps1``).

This script once removed a worktree another live session was working in: ``git worktree remove
--force`` deleted the ``.git`` pointer and deregistered the tree, then failed to delete the directory,
leaving a folder git no longer recognised. It also printed ``Done. Pruned 5`` when four removals had
succeeded. These tests exist because a tool that deletes other people's checkouts needs proof that it
**refuses**, not just proof that it works.

Every test drives the REAL script as a subprocess against a synthetic repo built under ``tmp_path``,
never against this checkout -- so what is under test is the logic an operator runs.

Two rules govern the assertions, both learned by mutating the script and watching tests survive:

* **Assert the DECISION and the REASON, not survival.** Defence in depth means deleting the primary
  veto still leaves the directory intact (the ``-Apply`` re-check catches it), so a survival-only
  assertion passes on a script that has lost its main fence. This is the rule that applies everywhere,
  and it is the stronger of the two.
* **Carry a positive control in the same invocation where one is possible.** ``repo-clean`` coming back
  ``removed`` proves "nothing was pruned" did not pass because the candidate set was empty or the run
  refused for an unrelated reason. It is *not* possible everywhere -- a refusal test (unavailable
  fence, ``-Name`` miss) refuses the whole run by design, so those assert the decision, the reason and
  the exit code instead. The docstring here used to claim every veto test had one; two did.

The ``-Apply`` re-check -- the layer that closes the window between reading a candidate and deleting it
-- is driven by a **gh shim on PATH**. The merge probe is a real subprocess the script runs mid-pass,
so a shim that performs a side effect (a session arrives, the fence dies, the metadata is touched)
before answering reproduces the race deterministically, with no threads and no sleeps. Fixture ordering
is load-bearing for that: ``git worktree list`` returns candidates as ``ahead, child, clean, dirty,
gone, locked, untracked``, and only a branch with unique commits reaches the gh call, so backdating
``clean`` and ``gone`` puts the side effect strictly between ``clean``'s decision and its removal.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import textwrap
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from tests._dead_pid import never_live_pid
from tests.test_worktree_remove_path import _is_link

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "worktree" / "prune-merged.ps1"

# TWO marks, and the timeout one is load-bearing on CI. Every subprocess wait in this file outlives
# the leg's own `--timeout=120`: 300 s at the `run`/`run_text` helpers and 180 s at two tests. When a
# wait outlives the pytest timeout, pytest-timeout dumps the stacks and calls `os._exit(1)`, which
# kills the xdist worker before execnet can relay the dump -- so it surfaces as `worker 'gwN' crashed`
# with NO traceback and reads like a native crash. Precedent and full diagnosis: a824cc749, which gave
# tests/test_session_mail.py the same treatment for the same signature.
#
# MODULE-LEVEL, DEPARTING FROM THAT PRECEDENT'S PER-TEST SHAPE, and the reason is measured: 74 of the
# 75 tests here reach the 300 s helpers, so 74 individual markers would be noise carrying no
# information. The precedent's file had four slow tests among many, which is why per-test was right
# THERE. Its PRINCIPLE -- the marker must outlive the subprocess wait -- is what transfers.
#
# 360 s is the precedent's headroom, not a guess: it used timeout(300) against a 240 s maximum wait,
# i.e. 60 s of margin. This file's maximum wait is 300 s, so 360 keeps the same margin.
pytestmark = [
    pytest.mark.skipif(
        shutil.which("pwsh") is None or os.name != "nt",
        reason="prune-merged.ps1 needs pwsh on Windows (Process.StartTime liveness fence)",
    ),
    pytest.mark.timeout(360),
]

# Metadata files the activity signal reads. Backdating these is how a fixture gets past the veto
# without turning it off.
_GITDIR_FILES = ("index", "HEAD", "ORIG_HEAD", "FETCH_HEAD", "COMMIT_EDITMSG", "MERGE_MSG")


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    )
    return proc.stdout


def _commit(repo: Path, name: str, text: str) -> None:
    (repo / name).write_text(text, encoding="utf-8")
    _git(repo, "add", "--", name)
    _git(repo, "commit", "-qm", f"add {name}")


def _head(repo: Path) -> str:
    return _git(repo, "rev-parse", "HEAD").strip()


def _add_worktree(primary: Path, path: Path, branch: str) -> None:
    """``worktree add -b`` only -- never a verb the session harness gate refuses."""
    _git(primary, "worktree", "add", "-q", "-b", branch, str(path))


def _gitdir(worktree: Path) -> Path:
    return Path(
        subprocess.run(
            ["git", "-C", str(worktree), "rev-parse", "--absolute-git-dir"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    )


def _age_reflog(gitdir: Path, when: float) -> None:
    """Rewrite every ``logs/HEAD`` entry's epoch, which is what actually ages a reflog now.

    Signal 2 reads the reflog by CONTENT, not by mtime, because a ``git gc`` rewrites the file in
    place and used to move all of them to one identical mtime. So a fixture that only calls
    ``os.utime`` on ``logs/HEAD`` is no longer aging anything the script looks at -- it would be
    setting a field that is read only as a fallback.
    """
    log = gitdir / "logs" / "HEAD"
    if not log.exists():
        return
    lines = log.read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines:
        head, tab, msg = line.partition("\t")
        # "<old> <new> <name> <<email>> <epoch> <tz>" -- replace the epoch, keep the offset.
        head = re.sub(r"\d{9,11}(?=\s+[+-]\d{4}\s*$)", str(int(when)), head)
        out.append(head + tab + msg)
    log.write_text("\n".join(out) + ("\n" if out else ""), encoding="utf-8")
    # Put the mtime back where the caller asked for it. Writing the file moved it to NOW -- which is
    # the gc's own signature -- so without this the fixture ages the CONTENT while leaving the
    # timestamp fresh, and `_backdate` silently stops setting the field it appears to set. That is
    # harmless only while the script reads content, and becomes a fixture that lies the moment anyone
    # reads the mtime again. Found by mutating the script: the CONTROL line failed instead of the
    # assertion under test, which is the tell.
    os.utime(log, (when, when))


#: The caches whose files worktree-gates.ps1 Get-WorkingTreeActivity reads,
#: its $WORKING_TREE_ACTIVITY_CACHES.
_ACTIVITY_CACHES = (".pytest_cache", ".ruff_cache", ".mypy_cache")


def _backdate(primary: Path, worktree: Path, hours: float, *, working_tree: bool = True) -> None:
    """Age a worktree's PRIVATE git metadata, and by default its working tree, so the activity veto
    releases it.

    Signal 2 reads both (BACKLOG #5603): the working tree as Get-WorkingTreeActivity does, its top
    folder, each entry directly under it, and the files in the three caches. ``working_tree=False``
    ages the git metadata alone, for a test of the working-tree reading. A link is not followed, so
    nothing outside the tree is touched.
    """
    gitdir = _gitdir(worktree)
    when = time.time() - hours * 3600
    for rel in (*_GITDIR_FILES, "logs/HEAD"):
        f = gitdir / rel
        if f.exists():
            os.utime(f, (when, when))
    _age_reflog(gitdir, when)
    if not working_tree:
        return
    entries = [worktree, *(e for e in worktree.iterdir() if not _is_link(e))]
    for cache in _ACTIVITY_CACHES:
        top = worktree / cache
        if top.is_dir() and not _is_link(top):
            entries += [f for f in top.rglob("*") if f.is_file() and not _is_link(f)]
    for entry in entries:
        os.utime(entry, (when, when))


class Fixture:
    """A synthetic repo family: one primary, one nested worktree, and eight siblings."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.primary = root / "wt" / "repo"
        self.cfg = root / "cfg"

    def sibling(self, slug: str) -> Path:
        return self.primary.parent / f"{self.primary.name}-{slug}"

    def write_session(
        self,
        *,
        pid: int,
        cwd: Path | str,
        session_id: str,
        entrypoint: str = "claude-desktop",
        started_at: int | None = None,
    ) -> None:
        rec: dict[str, Any] = {
            "pid": pid,
            "sessionId": session_id,
            "cwd": str(cwd),
            # NOW, not import time. The fence compares the pid's real start time against this, so a
            # module-level constant makes every record look like a recycled pid once the suite has been
            # running for a minute -- and the veto tests then pass for the wrong reason (STALE is not a
            # veto). Measured: five of them failed in a 14-minute full run and passed in isolation.
            "startedAt": int(time.time() * 1000) if started_at is None else started_at,
            "version": "2.1.220",
            "kind": "interactive",
            "entrypoint": entrypoint,
        }
        (self.cfg / "sessions" / f"{pid}.json").write_text(json.dumps(rec), encoding="utf-8")


def _build(root: Path) -> Fixture:
    """Build the fixture family.

    No network and no push: ``origin`` is a real bare repo so ``-Fetch`` would work offline, and the
    remote-tracking refs the merge signals read are written with ``update-ref`` directly.
    """
    fx = Fixture(root)
    origin = root / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True, capture_output=True)

    fx.primary.mkdir(parents=True)
    _git(fx.primary, "init", "-q", "-b", "main")
    _git(fx.primary, "config", "user.email", "t@example.invalid")
    _git(fx.primary, "config", "user.name", "t")
    _git(fx.primary, "remote", "add", "origin", str(origin))
    _commit(fx.primary, "seed.txt", "seed")
    # Committed BEFORE any worktree exists, so every tree inherits it. The venv-reap tests plant a
    # `.venv` and a `constraints.lock` into a worktree and then assert it is CLEAN -- without this
    # both show up as untracked and the cleanliness conjunct fails, which would make every
    # single-variable control in that block a two-variable one.
    #
    # `constraints.lock` is IGNORED here where the real repo TRACKS it, deliberately: the script's
    # predicate is `Test-Path`, so trackedness is not a variable it can see, and ignoring the file
    # lets a test remove it to fail C2 alone instead of also dirtying the tree.
    _commit(fx.primary, ".gitignore", ".venv/\nconstraints.lock\nuv.lock\n")
    main_tip = _head(fx.primary)
    _git(fx.primary, "update-ref", "refs/remotes/origin/main", main_tip)

    # A nested worktree, where EnterWorktree/new.ps1 put them. Must never be a candidate.
    _add_worktree(fx.primary, fx.primary / ".claude" / "worktrees" / "nested", "nested-branch")

    # The positive control: clean, no commits beyond origin/main, nobody in it.
    _add_worktree(fx.primary, fx.sibling("clean"), "clean")

    wt = fx.sibling("dirty")
    _add_worktree(fx.primary, wt, "dirty")
    (wt / "seed.txt").write_text("modified", encoding="utf-8")

    wt = fx.sibling("untracked")
    _add_worktree(fx.primary, wt, "untracked")
    (wt / "brand_new_module.py").write_text("# never committed anywhere\n", encoding="utf-8")

    wt = fx.sibling("ahead")
    _add_worktree(fx.primary, wt, "ahead")
    _commit(wt, "ahead.txt", "unique work")

    wt = fx.sibling("locked")
    _add_worktree(fx.primary, wt, "locked")
    _git(fx.primary, "worktree", "lock", "--reason", "in use by a bench run", str(wt))

    # Squash-merge shape: unique commits, and the branch's OWN upstream deleted.
    wt = fx.sibling("gone")
    _add_worktree(fx.primary, wt, "gone")
    _commit(wt, "gone.txt", "squashed upstream")
    _git(fx.primary, "update-ref", "refs/remotes/origin/gone", _head(wt))
    _git(fx.primary, "branch", "--set-upstream-to=origin/gone", "gone")
    _git(fx.primary, "update-ref", "-d", "refs/remotes/origin/gone")

    # ANOTHER branch's upstream is gone: `new.ps1 -Base origin/<parent>` leaves this shape, and it is
    # not a merge signal for the child.
    _git(fx.primary, "update-ref", "refs/remotes/origin/parent", main_tip)
    wt = fx.sibling("child")
    _add_worktree(fx.primary, wt, "child")
    _git(fx.primary, "branch", "--set-upstream-to=origin/parent", "child")
    _commit(wt, "child.txt", "never pushed")
    _git(fx.primary, "update-ref", "-d", "refs/remotes/origin/parent")

    _git(fx.primary, "worktree", "add", "-q", "--detach", str(fx.sibling("detached")))

    # A SEPARATE repo living beside the primary: shares the name prefix, shares no .git.
    decoy = fx.sibling("decoy")
    decoy.mkdir()
    _git(decoy, "init", "-q")

    (fx.cfg / "sessions").mkdir(parents=True)
    # The transcript store the ownership conjunct reads. Present and EMPTY by default, because an
    # ABSENT store is a different state with a different verdict -- the pass refuses outright rather
    # than clearing anybody -- and a fixture that conflated the two would hide that.
    (fx.cfg / "projects").mkdir(parents=True)
    return fx


@pytest.fixture
def sleeper() -> Iterator[int]:
    """A pid that is unambiguously LIVE for the fence.

    NOT ``os.getpid()``: the fence calls a record STALE when its process started more than
    ``StartSkewMinutes`` (15) before the recorded ``startedAt``, so a pytest process older than 15
    minutes silently flips to STALE and the veto tests would pass for the wrong reason.

    FUNCTION-scoped, deliberately. A session-scoped sleeper drifts the other way: it starts once, and
    by the time a late test writes a record with ``startedAt=now`` the process looks like it began
    long before its session, which the fence reads as a recycled pid -- also STALE, also silently
    turning a veto test green for the wrong reason. Spawning per test keeps the two timestamps within
    a second of each other, which is the only configuration that is LIVE for the right reason.
    """
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(900)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        yield proc.pid
    finally:
        proc.kill()
        proc.wait(timeout=30)


def _clone(template: Path, dest: Path) -> Fixture:
    """Copy a prebuilt fixture family and rebind every absolute path git recorded inside it.

    ``_build`` is ~30 git subprocesses and, measured on this checkout, **2.4s of the 3.9s an average
    test in this file costs**. The file runs it 60 times (59 function-scoped ``fx`` + one
    ``readonly_fx``) to produce 60 byte-identical repos. This is the cheap half: copy the tree, then
    fix the two things a copy gets wrong. Serial, same 71 tests passing: 250.7s -> 166.3s.

    Only two kinds of absolute path survive a copy, and both are repairable in one subprocess each:

    * the primary's ``origin`` remote URL, which still names the TEMPLATE's bare repo -- so a
      ``-Fetch`` test would silently reach the wrong origin rather than fail. Not hypothetical:
      ``test_apply_fetches_for_real`` pushes, and without this line the push lands in the template.
    * the worktree registrations, in BOTH directions (each tree's ``.git`` file names its gitdir, and
      each ``.git/worktrees/<name>/gitdir`` names its tree). ``git worktree repair`` exists for exactly
      this and rewrites the whole family in a single call.

    WHICH TREES TO REPAIR IS DERIVED FROM THE FILESYSTEM, NEVER FROM A NAME PATTERN. A linked worktree
    has a ``.git`` FILE; a repository has a ``.git`` DIRECTORY. That one distinction excludes both the
    primary and ``decoy`` (a SEPARATE repo that merely shares the name prefix) by construction, so
    adding a worktree to ``_build`` needs no matching edit here. A ``repo-*`` glob would have gone
    quietly wrong instead: an unmatched tree keeps TEMPLATE-absolute registrations in both directions
    and the test then exercises the wrong tree while passing.

    Note ``git worktree list`` cannot be used for this -- before the repair its registrations still
    name the template, so it reports the paths we are trying to correct.

    Mtimes are preserved (``copytree`` uses ``copy2``), which is load-bearing -- the activity veto
    reads the newest mtime of the private git metadata, and ``_backdate`` moves it. The reflog is
    carried by CONTENT for the same reason: since 2026-08-18 the veto reads ``logs/HEAD``'s last
    ENTRY rather than its mtime, so a copy that preserved only the timestamp would age nothing the
    script actually looks at. The template ages by at most the file's own runtime, minutes against a
    36h window, and no test asserts an exact age.
    """
    shutil.copytree(template, dest, symlinks=True, dirs_exist_ok=True)
    fx = Fixture(dest)
    _git(fx.primary, "remote", "set-url", "origin", str(dest / "origin.git"))
    trees = sorted(p.parent for p in dest.rglob(".git") if p.is_file())
    assert trees, f"no linked worktrees found under {dest} -- the copy is not a fixture family"
    _git(fx.primary, "worktree", "repair", *(str(p) for p in trees))

    # Post-condition, because everything downstream rests on git's repair semantics rather than on any
    # code here: a registration still naming the template means this clone shares state with every
    # other clone, which is silent cross-test contamination rather than a failure. Plain file reads,
    # not another subprocess -- this runs 60 times a session.
    stale = sorted(
        p
        for p in (fx.primary / ".git" / "worktrees").glob("*/gitdir")
        if str(template) in p.read_text(encoding="utf-8")
    )
    assert not stale, f"worktree repair left {len(stale)} registration(s) on the template: {stale}"
    return fx


@pytest.fixture(scope="session")
def _template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The one real ``_build`` per worker. Never handed to a test.

    Kept pristine on purpose: every other fixture in this file is a copy of it, so a test that
    mutated it would poison every LATER test in the worker -- an order-dependent failure, which is
    the expensive kind. Tests get clones; nothing gets this.
    """
    root = tmp_path_factory.mktemp("prune-template")
    _build(root)
    return root


@pytest.fixture(scope="session")
def readonly_fx(_template: Path, tmp_path_factory: pytest.TempPathFactory) -> Fixture:
    """Shared by the dry-run tests, which mutate no GIT state. They do mutate the config tree.

    The precise claim matters, because the loose one ("these tests mutate nothing") was wrong and
    would have made the accumulation below look impossible rather than merely harmless. Every test
    here calls ``live_record``, which writes ``cfg/sessions/<pid>.json``; ``sleeper`` is
    function-scoped, so each writes a DIFFERENT filename and none is ever cleaned up. A test late in
    the file therefore sees every earlier test's record, all but its own belonging to a pid that has
    since been killed.

    Harmless today, and only by luck of what is asserted: those leftovers are well-formed and dead,
    and a dead record is neither a veto nor a permission (``test_dead_record_is_not_a_veto_and_not_a
    _permission``), so decisions are unaffected. It stops being harmless the moment a test here
    asserts on a COUNT -- records examined, unplaceable, or live-in-repo -- because that count then
    depends on how many tests ran first. Add such an assertion and this fixture must gain a cleanup,
    or that test must take function-scoped ``fx`` instead.

    Still its own clone rather than the template itself: the template must stay pristine for every
    other clone in the worker, so sharing it here would turn this accumulation from harmless into
    contamination of the whole file.
    """
    return _clone(_template, tmp_path_factory.mktemp("prune-ro"))


@pytest.fixture
def fx(_template: Path, tmp_path: Path) -> Fixture:
    """Function-scoped, for the -Apply tests.

    Worktree registrations are absolute-path-bound, so a mutated fixture cannot be REUSED -- but it
    can be copied and rebound, which is what ``_clone`` does and why this is no longer a full rebuild.
    """
    return _clone(_template, tmp_path)


def _argv(
    fx: Fixture,
    extra: tuple[str, ...],
    *,
    config_root: Path | str | None,
    skip_gh: bool,
    skip_fetch: bool,
    as_json: bool,
) -> list[str]:
    root = fx.cfg if config_root == "" else config_root
    args = [
        "pwsh",
        "-NoProfile",
        "-NonInteractive",
        "-File",
        str(SCRIPT),
        "-RepoRoot",
        str(fx.primary),
    ]
    if skip_fetch:
        args.append("-SkipFetch")
    if skip_gh:
        args.append("-SkipGh")
    if as_json:
        args.append("-Json")
    if root is not None:
        args += ["-ConfigRoot", str(root)]
    return args + list(extra)


def _env_with(path_prepend: Path | None) -> dict[str, str] | None:
    if path_prepend is None:
        return None
    env = dict(os.environ)
    env["PATH"] = f"{path_prepend}{os.pathsep}{env.get('PATH', '')}"
    return env


def run(
    fx: Fixture,
    *extra: str,
    config_root: Path | str | None = "",
    skip_gh: bool = True,
    skip_fetch: bool = True,
    path_prepend: Path | None = None,
) -> dict[str, Any]:
    """Invoke the real script with -Json and parse its receipt.

    ``config_root=""`` means the fixture's own root; ``None`` omits the flag entirely.
    ``path_prepend`` puts a shim directory ahead of the real tools, for the gh/git probes.
    """
    proc = subprocess.run(
        _argv(
            fx, extra, config_root=config_root, skip_gh=skip_gh, skip_fetch=skip_fetch, as_json=True
        ),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        env=_env_with(path_prepend),
    )
    assert proc.stdout.strip(), f"no JSON on stdout (exit {proc.returncode}): {proc.stderr}"
    out: dict[str, Any] = json.loads(proc.stdout)
    out["_exit"] = proc.returncode
    out["_stdout"] = proc.stdout
    return out


def run_text(
    fx: Fixture,
    *extra: str,
    skip_gh: bool = True,
    skip_fetch: bool = True,
    path_prepend: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Same, without -Json: the human summary is a separate surface and can lie on its own."""
    return subprocess.run(
        _argv(fx, extra, config_root=fx.cfg, skip_gh=skip_gh, skip_fetch=skip_fetch, as_json=False),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        env=_env_with(path_prepend),
    )


def run_text_parsed(
    fx: Fixture,
    *extra: str,
    skip_gh: bool = True,
    skip_fetch: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Same human surface, invoked through ``-Command`` so an ARRAY argument really is an array.

    ``_argv`` uses ``pwsh -File``, which hands every argument to the script as a literal string.
    Measured on this machine against a probe script taking ``[string[]]$Name``::

        pwsh -NoProfile -NonInteractive -File probe.ps1 -Name a,b   ->  count=1, [0]=a,b
        pwsh -NoProfile -NonInteractive -File probe.ps1 -Name a b   ->  count=1, [0]=a

    So no test reaching the script through ``run`` or ``run_text`` can express "one ``-Name`` value
    HITS and another MISSES": the two collapse into a single value that misses. That state is
    reachable for an operator, because ``docs/WORKTREES.md`` documents the invocation as a direct
    call from a pwsh prompt (``scripts\\worktree\\prune-merged.ps1 -Apply -Name pins``) and a prompt
    PARSES the array. ``-Command`` is the faithful surface for that case rather than a way around
    the harness, and ``test_the_name_miss_is_explained_on_the_run_that_reports_FAILED`` -- the one
    test that needs the array -- carries the ``-File`` reading beside it as a control, so the
    difference between the two is measured there rather than assumed.

    IT COSTS THE EXIT CODE, AND THE TRAILING ``exit $LASTEXITCODE`` IS WHAT BUYS IT BACK. BUT
    THE RULE IS NOT "``-Command`` LOSES THE EXIT CODE". Under ``-Command``, an INVOKED script's or
    a NATIVE command's non-zero exit is reported as pwsh's own "a command failed" status of 1,
    unless the last thing you do is re-exit ``$LASTEXITCODE``. A bare ``exit N`` typed into
    ``-Command`` propagates perfectly well. Measured on pwsh 7.6.6, asked code to actual exit::

        form                                             0  1  2  3
        -Command "exit N"                                0  1  2  3   propagates
        -Command "& probe.ps1 -Code N"                   0  1  1  1   COLLAPSES  <- this helper
        -Command "cmd /c exit N"                         0  1  1  1   COLLAPSES
        -Command "& probe.ps1 -Code N; exit $LASTEXIT"   0  1  2  3   propagates
        -File probe.ps1 -Code N                          0  1  2  3   propagates

    So the two traps here have OPPOSITE remedies and must not be merged into one rule: ``-File``
    is faithful on the exit code and lossy on the array, ``-Command`` is the reverse. Reading the
    collapse as a property of ``-Command`` itself leads someone to distrust ``-Command "exit 2"``,
    which is sound, and to trust ``-File`` for an array, which is not.

    Without the re-exit clause an ``assert returncode == 1`` here is satisfied by 1, 2 and 3 alike,
    and reads identically to the genuine one in
    ``test_the_venv_refusal_is_explained_on_the_run_that_reports_FAILED``, which goes through
    ``run_text``. A helper that silently cannot distinguish a refusal from a failure has no place
    in a file about a destructive tool's exit codes.

    Quoting: every PATH is single-quoted for PowerShell with embedded quotes doubled, because
    ``tmp_path`` can carry characters the parser would otherwise read as syntax. Caller arguments
    in ``extra`` are passed VERBATIM -- they are flags and slugs, and quoting ``-Apply`` would make
    it a positional string rather than a switch. A value carrying a space needs its own quoting.
    """

    def q(value: object) -> str:
        return "'" + str(value).replace("'", "''") + "'"

    parts = ["&", q(SCRIPT), "-RepoRoot", q(fx.primary)]
    if skip_fetch:
        parts.append("-SkipFetch")
    if skip_gh:
        parts.append("-SkipGh")
    parts += ["-ConfigRoot", q(fx.cfg)]
    parts += list(extra)
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            " ".join(parts) + "; exit $LASTEXITCODE",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


_SHIMS = 0


def _shim_dir(tmp_path: Path) -> Path:
    global _SHIMS
    _SHIMS += 1
    d = tmp_path / f"shim{_SHIMS}"
    d.mkdir()
    return d


def gh_shim(
    tmp_path: Path,
    *,
    payload: str = "[]",
    exit_code: int = 0,
    side_effect: str = "",
    stderr: str = "",
) -> Path:
    """A ``gh`` on PATH that answers ``gh pr list`` -- and can change the world before it does.

    The side effect runs on the FIRST invocation only, which (given the fixture ordering documented in
    the module docstring) lands strictly between ``repo-clean``'s decision and its removal. That is the
    real race the ``-Apply`` re-check exists for, reproduced without a thread or a sleep.
    """
    d = _shim_dir(tmp_path)
    helper = d / "gh_helper.py"
    body = "import pathlib, subprocess, sys, time, json, os\n"
    body += f"_mark = pathlib.Path(r'{d}') / 'fired'\n"
    body += "def _side_effect():\n"
    body += textwrap.indent(side_effect or "pass", "    ") + "\n"
    body += (
        "if not _mark.exists():\n    _mark.write_text('1', encoding='utf-8')\n    _side_effect()\n"
    )
    body += f"sys.stderr.write({stderr!r})\n"
    body += f"sys.stdout.write({payload!r})\n"
    body += f"sys.exit({exit_code})\n"
    helper.write_text(body, encoding="utf-8")
    (d / "gh.cmd").write_text(
        f'@echo off\r\n"{sys.executable}" "{helper}" %*\r\nexit /b %errorlevel%\r\n',
        encoding="utf-8",
    )
    return d


def git_shim_that_lies_about_removal(tmp_path: Path) -> Path:
    """A ``git`` that reports success for ``worktree remove`` without removing anything.

    The script must count what it can VERIFY (directory gone AND deregistered), not what git claims.
    Nothing else can drive that branch: a real git that exits 0 really does delete the tree.

    A ``.ps1`` shim, not a ``.cmd`` one, and that is load-bearing. PowerShell reaches a ``.cmd`` through
    ``cmd.exe``, whose parser strips carets, so ``refs/heads/<b>^{commit}`` arrived as
    ``refs/heads/<b>{commit}``, every branch reported "no resolvable tip", and nothing was ever
    prunable -- the shim would have been testing its own breakage. PowerShell resolves a ``.ps1`` on
    PATH itself and passes argv through untouched (measured: the caret survives and the exit code
    propagates).
    """
    return _git_shim(tmp_path, "exit 0")


def _git_shim(tmp_path: Path, on_remove: str) -> Path:
    """A ``git.ps1`` that runs ``on_remove`` for ``worktree remove`` and passes all else through.
    ``{git}`` in ``on_remove`` is the real git. See the docstring above for why it is ``.ps1``."""
    d = _shim_dir(tmp_path)
    real = shutil.which("git")
    assert real, "git must be on PATH"
    (d / "git.ps1").write_text(
        "# No param block: `-C <path>` must land in $args, not bind to a parameter.\n"
        "if (($args -contains 'worktree') -and ($args -contains 'remove')) {\n"
        f"{on_remove.replace('{git}', real)}\n"
        "}\n"
        f"& '{real}' @args\n"
        "exit $LASTEXITCODE\n",
        encoding="utf-8",
    )
    return d


def use_github_remote(fx: Fixture) -> None:
    """The PR probe only runs when origin looks like GitHub."""
    _git(fx.primary, "remote", "set-url", "origin", "https://github.com/acme/repo.git")


def by_leaf(res: dict[str, Any], slug: str) -> dict[str, Any]:
    leaf = f"repo-{slug}"
    hits: list[dict[str, Any]] = [c for c in res["candidates"] if c["Leaf"] == leaf]
    assert hits, f"{leaf} was not a candidate; got {[c['Leaf'] for c in res['candidates']]}"
    return hits[0]


def live_record(fx: Fixture, sleeper: int, cwd: Path, sid: str = "aaaaaaaa-1111") -> None:
    fx.write_session(pid=sleeper, cwd=cwd, session_id=sid)


# --------------------------------------------------------------------------------------------------
# Scope: what is and is not a candidate
# --------------------------------------------------------------------------------------------------


def test_candidate_set_excludes_primary_nested_detached_and_foreign_repos(
    readonly_fx: Fixture, sleeper: int
) -> None:
    live_record(readonly_fx, sleeper, readonly_fx.primary, "cafe0001-0000")
    res = run(readonly_fx, "-IdleHours", "0")
    leaves = {c["Leaf"] for c in res["candidates"]}
    assert leaves == {
        "repo-clean",
        "repo-dirty",
        "repo-untracked",
        "repo-ahead",
        "repo-locked",
        "repo-gone",
        "repo-child",
    }
    assert "nested" not in leaves  # nested under the PRIMARY: not a `<primary>-` sibling
    assert "repo-decoy" not in leaves  # a separate repo that merely shares the name prefix
    assert [e["leaf"] for e in res["excluded"]] == ["repo-detached"]


def test_a_worktree_nested_in_a_SIBLING_is_never_a_candidate(fx: Fixture, sleeper: int) -> None:
    """`<primary>-clean/.claude/worktrees/inner` also starts with `<primary>-`.

    The candidate set was a bare prefix match, so a CLAUDE-MANAGED nested worktree -- the exact place
    EnterWorktree relocates a live session into -- was a candidate in its own right, with none of the
    nested protections applied to it. Nesting under the PRIMARY escaped only by the accident that
    `<primary>/` is not `<primary>-`, which is why the case that was tested was the one that worked.
    """
    live_record(fx, sleeper, fx.primary)
    inner = fx.sibling("clean") / ".claude" / "worktrees" / "inner"
    _add_worktree(fx.primary, inner, "inner-branch")

    res = run(fx, "-Apply", "-IdleHours", "0")
    assert "inner" not in {c["Leaf"] for c in res["candidates"]}
    assert any(e["leaf"] == "inner" and "nested inside" in e["reason"] for e in res["excluded"])
    assert inner.exists()
    assert "inner-branch" in _git(fx.primary, "branch", "--list", "inner-branch")
    # Positive control: with `clean` protected by containment, `gone` still proves the run acted.
    assert by_leaf(res, "gone")["Outcome"] == "removed"


def test_name_cannot_reach_a_nested_worktree(fx: Fixture, sleeper: int) -> None:
    """-Name matched leaves, so it reached the nested population the header promised never to touch."""
    live_record(fx, sleeper, fx.primary)
    inner = fx.sibling("clean") / ".claude" / "worktrees" / "inner"
    _add_worktree(fx.primary, inner, "inner-branch")

    res = run(fx, "-Apply", "-IdleHours", "0", "-Name", "inner")
    assert res["counts"]["candidates"] == 0
    assert res["namedMisses"] == ["inner"]
    assert res["_exit"] == 2, "an instruction that could not be carried out is not a success"
    assert inner.exists()


def test_bracketed_parent_directory_still_matches(tmp_path: Path) -> None:
    """Anti-vacuity control: `-like` reads `[br]` as a character class and matches nothing.

    Every "was not pruned" assertion in this file would pass for free against an empty candidate set.
    """
    fx = _build(tmp_path / "[br]")
    res = run(fx, "-IdleHours", "0")
    assert res["counts"]["candidates"] == 7


# --------------------------------------------------------------------------------------------------
# The rule: prune = merged AND clean AND NOT occupied
# --------------------------------------------------------------------------------------------------


def test_clean_merged_unoccupied_is_pruned(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    res = run(fx, "-Apply", "-IdleHours", "0")
    d = by_leaf(res, "clean")
    assert d["Decision"] == "PRUNE"
    assert d["Outcome"] == "removed"
    assert not fx.sibling("clean").exists()
    # Both merge signals fire here: `clean` has nothing beyond origin/main and `gone`'s own upstream
    # was deleted. Only `clean` is CONTAINED in origin/main, so only its branch may be deleted.
    assert res["counts"]["removed"] == 2
    assert res["counts"]["branchesDeleted"] == 1
    assert res["counts"]["branchesKept"] == 1
    assert res["_exit"] == 0


def test_occupied_worktree_is_never_pruned(fx: Fixture, sleeper: int) -> None:
    """The incident. A worktree can be clean AND merged AND occupied at the same time."""
    live_record(fx, sleeper, fx.sibling("gone"), "bbbbbbbb-2222")
    res = run(fx, "-Apply", "-IdleHours", "0")

    d = by_leaf(res, "gone")
    assert d["Decision"] == "SKIP", "occupancy must be decided BEFORE the removal, not caught by it"
    assert d["Reason"].startswith("occupied by 1 session(s)")
    assert d["Occupants"][0]["State"] == "LIVE"
    assert fx.sibling("gone").exists()

    # Positive control in the same invocation: the run was capable of removing something.
    assert by_leaf(res, "clean")["Outcome"] == "removed"


@pytest.mark.parametrize("case", ["hidden", "bracketed-name"])
def test_a_record_the_registry_skipped_or_read_as_a_pattern_still_vetoes(
    fx: Fixture, sleeper: int, case: str
) -> None:
    """Vault BACKLOG #2985. The session registry listed records without -Force, so it skipped a hidden
    one, and read each with a positional Get-Content, so [1].json was read as 1.json. At 0a7ccdca1c
    either one pruned an occupied tree. The registry lists with -Force and reads literally now."""
    sessions = fx.cfg / "sessions"
    fx.write_session(pid=sleeper, cwd=fx.sibling("gone"), session_id="bbbbbbbb-2222")
    occupant = sessions / ("2.json" if case == "hidden" else "[1].json")
    (sessions / f"{sleeper}.json").rename(occupant)
    live_record(fx, sleeper, fx.primary)
    if case == "hidden":
        subprocess.run(["attrib", "+h", str(occupant)], check=True, capture_output=True)
    else:
        shutil.copyfile(sessions / f"{sleeper}.json", sessions / "1.json")

    res = run(fx, "-Apply", "-IdleHours", "0")
    d = by_leaf(res, "gone")
    assert d["Decision"] == "SKIP", d
    assert d["Occupants"][0]["Short"] == "bbbbbbbb", d
    assert d["Occupants"][0]["State"] == "LIVE", d
    assert fx.sibling("gone").exists()
    # Positive control in the same invocation: the run was capable of removing something.
    assert by_leaf(res, "clean")["Outcome"] == "removed"


def test_vscode_session_vetoes_exactly_like_a_desktop_one(fx: Fixture, sleeper: int) -> None:
    """The fence is path-based; the launching surface is irrelevant to it."""
    fx.write_session(
        pid=sleeper,
        cwd=fx.sibling("gone"),
        session_id="cccccccc-3333",
        entrypoint="claude-vscode",
    )
    res = run(fx, "-IdleHours", "0")
    d = by_leaf(res, "gone")
    assert d["Decision"] == "SKIP"
    assert d["Occupants"][0]["Surface"] == "claude-vscode"
    # LIVE explicitly: a STALE record would also produce SKIP under some other reason, and this test
    # would then be green while proving nothing about the surface.
    assert d["Occupants"][0]["State"] == "LIVE"


def test_session_in_a_nested_worktree_vetoes_its_ancestor(fx: Fixture, sleeper: int) -> None:
    """`<sibling>/.claude/worktrees/<x>` is gitignored, so the PARENT reads perfectly clean.

    Removing the parent with --force deletes the nested checkout too and leaves it registered with no
    directory -- the exact orphan state the incident produced.
    """
    outer = fx.sibling("clean")
    inner = outer / ".claude" / "worktrees" / "inner"
    _add_worktree(fx.primary, inner, "inner-branch")
    live_record(fx, sleeper, inner, "dddddddd-4444")

    res = run(fx, "-Apply", "-IdleHours", "0")
    d = by_leaf(res, "clean")
    assert d["Decision"] == "SKIP"
    assert "nested inner" in d["Reason"]
    assert outer.exists() and inner.exists()


def test_a_worktree_containing_another_is_refused_even_when_empty(
    fx: Fixture, sleeper: int
) -> None:
    """No session in the nested tree at all -- containment alone must disqualify it."""
    live_record(fx, sleeper, fx.primary)
    outer = fx.sibling("clean")
    _add_worktree(fx.primary, outer / ".claude" / "worktrees" / "inner", "inner-branch")

    res = run(fx, "-Apply", "-IdleHours", "0")
    d = by_leaf(res, "clean")
    assert d["Decision"] == "SKIP"
    assert "nested registered worktree" in d["Reason"]
    assert d["NestedWorktrees"] == ["inner"]
    assert outer.exists()
    # The half this used to miss entirely. `<primary>-clean/.claude/worktrees/inner` also starts with
    # `<primary>-`, so it was a CANDIDATE in its own right and was removed with its branch on this very
    # invocation -- while the assertion above watched the parent being protected.
    assert (outer / ".claude" / "worktrees" / "inner").exists(), (
        "the Claude-managed nested worktree was DESTROYED"
    )
    assert "inner-branch" in _git(fx.primary, "branch", "--list", "inner-branch")


def test_a_claude_worktree_under_a_plain_directory_is_still_excluded(
    fx: Fixture, sleeper: int
) -> None:
    """The second, independent half of the candidate-set rule, with no containment to hide behind.

    `<primary>-scratch/` is an ordinary directory, not a registered worktree, so nothing CONTAINS the
    nested checkout inside it -- but the path shape is Claude-managed by construction, whoever owns the
    directory above it. Without this rule the containment check alone lets it through.
    """
    live_record(fx, sleeper, fx.primary)
    plain = fx.sibling("scratch")
    plain.mkdir()
    inner = plain / ".claude" / "worktrees" / "loose"
    _add_worktree(fx.primary, inner, "loose-branch")

    res = run(fx, "-Apply", "-IdleHours", "0")
    assert "loose" not in {c["Leaf"] for c in res["candidates"]}
    assert any(e["leaf"] == "loose" and "Claude-managed" in e["reason"] for e in res["excluded"])
    assert inner.exists()
    assert by_leaf(res, "clean")["Outcome"] == "removed"  # positive control


def test_a_record_with_no_cwd_is_unplaceable_and_refuses_too(fx: Fixture, sleeper: int) -> None:
    """The same defect as the unparseable record, second shape: it PARSES, so it counted as a record --
    and was then dropped by a bare `continue`. A record with no cwd could name any worktree, so it
    clears none of them, and "skipped" is indistinguishable from "that session is not here"."""
    live_record(fx, sleeper, fx.primary)
    (fx.cfg / "sessions" / "9913.json").write_text(
        json.dumps(
            {"pid": sleeper, "sessionId": "n0cwd000-8888", "startedAt": int(time.time() * 1000)}
        ),
        encoding="utf-8",
    )
    res = run(fx, "-Apply", "-IdleHours", "0")
    assert res["_exit"] == 2
    assert res["fence"]["available"] is False
    assert res["fence"]["recordsUnplaceable"] == 1
    assert any("no cwd" in f for f in res["fence"]["unplaceableFiles"])
    assert res["counts"]["removed"] == 0
    assert fx.sibling("clean").exists()


def test_dead_record_is_not_a_veto_and_not_a_permission(fx: Fixture, sleeper: int) -> None:
    """Liveness may only VETO. A DEAD verdict must not authorise the removal by itself."""
    dead = never_live_pid()
    fx.write_session(pid=dead, cwd=fx.sibling("clean"), session_id="eeeeeeee-5555")
    live_record(fx, sleeper, fx.primary)  # keeps the fence available

    res = run(fx)  # default -IdleHours: signal 2 still stands
    d = by_leaf(res, "clean")
    assert d["Occupants"] == []  # not a veto
    assert d["Decision"] == "SKIP"  # and not a green light either
    assert d["Reason"].startswith("recently active")


def _gone_session_fields(state: str) -> tuple[int, int]:
    """The pid and ``startedAt`` that make the fence read a record as ``state``. STALE is this
    running process under a ``startedAt`` long before it began."""
    now_ms = int(time.time() * 1000)
    if state == "DEAD":
        return never_live_pid(), now_ms
    return os.getpid(), now_ms - 48 * 3600 * 1000


@pytest.mark.parametrize(
    ("state", "where"), [("DEAD", "root"), ("STALE", "root"), ("DEAD", "subdirectory")]
)
def test_a_dead_or_stale_record_holds_its_tree_and_the_next_run_still_works(
    fx: Fixture, sleeper: int, state: str, where: str
) -> None:
    """Removing a tree with such a record in it left a record naming a checkout that is gone. The
    fence cannot place that, so the next run refused every candidate, exit 2. The record stays
    untouched, so the tree stays too: it is not a veto, it is not a permission, and -Name does not
    lift it. Red before the fix on the second run's fence. ``repo-gone`` is the positive control."""
    live_record(fx, sleeper, fx.primary)
    clean = fx.sibling("clean")
    cwd = clean if where == "root" else clean / "sub" / "dir"
    pid, started_at = _gone_session_fields(state)
    fx.write_session(pid=pid, cwd=cwd, session_id="eeeeeeee-5555", started_at=started_at)
    record = fx.cfg / "sessions" / f"{pid}.json"
    _backdate(fx.primary, clean, hours=100)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)

    first = run(fx, "-Apply", "-Name", "clean")
    d = by_leaf(first, "clean")
    assert d["Decision"] == "SKIP", d
    assert d["Occupants"] == [], "it is not reported as an occupant"
    assert f"[{state}]" in d["Reason"], d["Reason"]
    assert first["counts"]["removed"] == 0
    assert clean.exists()

    second = run(fx, "-Apply", "-Name", "gone")
    assert second["fence"]["available"] is True, second["fence"]["detail"]
    assert second["fence"]["recordsUnplaceable"] == 0
    assert by_leaf(second, "gone")["Outcome"] == "removed"
    assert second["_exit"] == 0
    assert clean.exists()
    assert record.exists(), "a record this script did not write is not its to delete"


@pytest.mark.parametrize("state", ["DEAD", "STALE"])
def test_a_dead_or_stale_record_arriving_mid_run_holds_the_tree(
    fx: Fixture, sleeper: int, tmp_path: Path, state: str
) -> None:
    """The -Apply re-check reads the same hold: the record lands after the decision pass."""
    merged = _stage_recheck(fx, sleeper)
    pid, started_at = _gone_session_fields(state)
    shim = gh_shim(
        tmp_path,
        payload=merged,
        side_effect=(
            "import json\n"
            f"rec = {{'pid': {pid}, 'sessionId': 'beef0002-2222',"
            f" 'cwd': r'{fx.sibling('clean')}', 'entrypoint': 'claude-desktop',"
            f" 'startedAt': {started_at}}}\n"
            f"pathlib.Path(r'{fx.cfg / 'sessions' / 'beef2.json'}')"
            ".write_text(json.dumps(rec), encoding='utf-8')\n"
        ),
    )
    res = run(fx, "-Apply", skip_gh=False, path_prepend=shim)

    d = by_leaf(res, "clean")
    assert d["Decision"] == "PRUNE", "the decision pass could not have known"
    assert d["Outcome"] == "skipped"
    assert d["OutcomeDetail"].startswith("re-check: "), d["OutcomeDetail"]
    assert f"[{state}]" in d["OutcomeDetail"], d["OutcomeDetail"]
    assert d["Occupants"] == []
    assert fx.sibling("clean").exists()
    assert by_leaf(res, "gone")["Outcome"] == "removed"  # positive control


def test_unreadable_record_vetoes_while_the_fence_stays_available(
    fx: Fixture, sleeper: int
) -> None:
    live_record(fx, sleeper, fx.primary)
    (fx.cfg / "sessions" / "weird.json").write_text(
        json.dumps(
            {
                "pid": "not-a-number",
                "sessionId": "ffffffff-6666",
                "cwd": str(fx.sibling("clean")),
                "startedAt": int(time.time() * 1000),
            }
        ),
        encoding="utf-8",
    )
    res = run(fx, "-IdleHours", "0")
    assert res["fence"]["available"] is True
    assert "[UNREADABLE]" in by_leaf(res, "clean")["Reason"]


# --------------------------------------------------------------------------------------------------
# Fence unavailable => refuse, loudly
# --------------------------------------------------------------------------------------------------


def test_empty_registry_refuses_everything(fx: Fixture) -> None:
    """An empty roster is 'I could not look', not 'nobody is here'. Run with -Apply on purpose."""
    res = run(fx, "-Apply", "-IdleHours", "0")
    assert res["_exit"] == 2
    assert res["fence"]["available"] is False
    assert res["fence"]["recordsExamined"] == 0
    assert res["counts"]["removed"] == 0
    assert all(c["Decision"] == "SKIP" for c in res["candidates"])
    assert all(any("fence unavailable" in r for r in c["Reasons"]) for c in res["candidates"]), (
        "every candidate must name the fence, or a mutant that drops the check still passes"
    )
    assert fx.sibling("clean").exists()


def test_missing_config_root_refuses_everything(fx: Fixture, tmp_path: Path) -> None:
    res = run(fx, "-Apply", "-IdleHours", "0", config_root=tmp_path / "nope")
    assert res["_exit"] == 2
    assert res["fence"]["rootsExamined"] == 0
    assert "no Claude config root" in res["fence"]["detail"]
    assert res["counts"]["removed"] == 0


def test_only_a_malformed_record_is_unavailable_not_empty(fx: Fixture) -> None:
    (fx.cfg / "sessions" / "12345.json").write_text("{not json", encoding="utf-8")
    res = run(fx, "-Apply", "-IdleHours", "0")
    assert res["_exit"] == 2
    assert res["fence"]["recordsExamined"] == 0
    assert res["fence"]["recordsUnplaceable"] == 1
    assert res["fence"]["available"] is False


def test_one_unparseable_record_makes_the_whole_fence_unavailable(
    fx: Fixture, sleeper: int
) -> None:
    """A half-written record is what a session that launched a second ago looks like.

    The reader used to drop it silently, so it appeared in no count: an occupied worktree flipped from
    SKIP to PRUNE purely because the record naming it was caught mid-write, and the availability gate
    was satisfied by some OTHER session's record. Its cwd is unknowable, so no candidate can be cleared.
    """
    live_record(fx, sleeper, fx.primary)  # a perfectly good record: the fence is not "empty"
    (fx.cfg / "sessions" / "9911.json").write_text(
        '{"pid": 4242, "cwd": "C:\\\\so', encoding="utf-8"
    )

    res = run(fx, "-Apply", "-IdleHours", "0")
    assert res["_exit"] == 2
    assert res["fence"]["available"] is False
    assert res["fence"]["recordsExamined"] == 1, "the readable one was still read"
    assert res["fence"]["recordsUnplaceable"] == 1
    assert any("9911.json" in f for f in res["fence"]["unplaceableFiles"])
    assert res["counts"]["removed"] == 0
    assert all(any("fence unavailable" in r for r in c["Reasons"]) for c in res["candidates"])
    assert fx.sibling("clean").exists()


def test_a_record_with_no_pid_vetoes_instead_of_reading_as_dead(fx: Fixture, sleeper: int) -> None:
    """It parsed, so the fence is available -- but it cannot be fenced, so it cannot clear a worktree.

    ``DEAD`` is not in the veto set, so a record whose ``pid`` had not been written yet was a green
    light on the worktree it named.
    """
    live_record(fx, sleeper, fx.primary)
    (fx.cfg / "sessions" / "9912.json").write_text(
        json.dumps(
            {
                "sessionId": "0ddba11a-9999",
                "cwd": str(fx.sibling("clean")),
                "startedAt": int(time.time() * 1000),
            }
        ),
        encoding="utf-8",
    )
    res = run(fx, "-Apply", "-IdleHours", "0")
    assert res["fence"]["available"] is True
    d = by_leaf(res, "clean")
    assert d["Decision"] == "SKIP"
    assert d["Occupants"][0]["State"] == "UNREADABLE"
    assert fx.sibling("clean").exists()
    # Positive control: the run could still remove something.
    assert by_leaf(res, "gone")["Outcome"] == "removed"


def test_negative_idle_hours_is_refused(fx: Fixture, sleeper: int) -> None:
    """A negative cut-off puts the boundary in the FUTURE, disarming signal 2 while looking set."""
    live_record(fx, sleeper, fx.primary)
    res = run(fx, "-Apply", "-IdleHours", "-1")
    assert res["_exit"] == 2
    assert "IdleHours" in res["error"]
    assert fx.sibling("clean").exists()


# --------------------------------------------------------------------------------------------------
# Reduced assurance is announced, never silent
# --------------------------------------------------------------------------------------------------


def test_disabled_activity_veto_is_declared(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    res = run(fx, "-IdleHours", "0")
    assert res["fence"]["activityVeto"] is False
    assert any("recent-activity veto lifted" in r for r in res["fence"]["reducedAssurance"])

    text = run_text(fx, "-IdleHours", "0").stdout
    assert "REDUCED ASSURANCE" in text


def test_explicit_config_root_is_declared_as_fixture_scope(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    res = run(fx, "-IdleHours", "0")
    assert any(
        "real session registry was NOT consulted" in r for r in res["fence"]["reducedAssurance"]
    )


def test_fence_contribution_is_reported_not_implied(fx: Fixture, sleeper: int) -> None:
    """The number that matters is how many candidates signal 1 vetoed -- measured 0 of 4 in the wild."""
    live_record(fx, sleeper, fx.primary)  # in the primary: vetoes no candidate
    res = run(fx, "-IdleHours", "0")
    assert res["fence"]["liveInRepo"] == 1
    assert res["fence"]["vetoedCandidates"] == 0

    text = run_text(fx, "-IdleHours", "0").stdout
    assert "0 of 7 candidate(s) vetoed by signal 1" in text


# --------------------------------------------------------------------------------------------------
# The other disqualifiers
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("slug", "needle"),
    [
        ("dirty", "dirty: 1 uncommitted tracked change(s)"),
        ("untracked", "--force would delete them unrecoverably"),
        ("locked", "locked by git: in use by a bench run"),
        ("ahead", "not merged (no merge signal)"),
        ("child", "not merged"),
    ],
)
def test_disqualifiers(readonly_fx: Fixture, sleeper: int, slug: str, needle: str) -> None:
    live_record(readonly_fx, sleeper, readonly_fx.primary, "cafe0002-0000")
    res = run(readonly_fx, "-IdleHours", "0")
    d = by_leaf(res, slug)
    assert d["Decision"] == "SKIP"
    assert needle in d["Reason"]


def _exclude(fx: Fixture, *patterns: str) -> None:
    """Ignore ``patterns`` through info/exclude, which is in the common git dir, so it ignores them
    in every tree of the family."""
    exclude = fx.primary / ".git" / "info" / "exclude"
    exclude.parent.mkdir(parents=True, exist_ok=True)
    with exclude.open("a", encoding="utf-8") as f:
        f.writelines(f"{p}\n" for p in patterns)


def _hide_work(fx: Fixture, kind: str) -> None:
    """Put work in ``repo-clean`` that ``git status --porcelain`` does not show."""
    wt = fx.sibling("clean")
    if kind in ("skip-worktree", "assume-unchanged"):
        _git(wt, "update-index", f"--{kind}", "seed.txt")
        (wt / "seed.txt").write_text("an edit status cannot see", encoding="utf-8")
    elif kind == "ignored":
        _exclude(fx, "*.db")
        (wt / "dev.db").write_text("a dev store, not regenerable", encoding="utf-8")
    elif kind == "nested":
        # Below an IGNORED (and otherwise tolerated) directory, so status lists only `.venv/`.
        clone = wt / ".venv" / "lib" / "clone"
        clone.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(clone)], check=True, capture_output=True)
        (clone / "work.txt").write_text("uncommitted work in a nested checkout", encoding="utf-8")
    else:
        raise AssertionError(kind)


@pytest.mark.parametrize(
    ("kind", "needle"),
    [
        ("skip-worktree", "1 file(s) flagged skip-worktree or assume-unchanged"),
        ("assume-unchanged", "1 file(s) flagged skip-worktree or assume-unchanged"),
        ("ignored", "ignored entr(ies) that are not a regenerable cache"),
        ("nested", "a nested git checkout at .venv/lib/clone/.git"),
    ],
)
def test_work_git_status_cannot_see_is_never_pruned(
    fx: Fixture, sleeper: int, kind: str, needle: str
) -> None:
    """BACKLOG #5603. Status alone read these trees clean, and --force deletes what it cannot see.

    Positive control in the same run: ``gone`` is still removed, so the skip is not a run refusing
    everything. ``test_clean_merged_unoccupied_is_pruned`` is the same tree with nothing hidden.
    """
    live_record(fx, sleeper, fx.primary)
    _hide_work(fx, kind)
    res = run(fx, "-Apply", "-IdleHours", "0")
    d = by_leaf(res, "clean")
    assert d["Decision"] == "SKIP", d
    assert any(needle in r for r in d["Reasons"]), d["Reasons"]
    assert d["Clean"] is False
    assert fx.sibling("clean").exists()
    assert by_leaf(res, "gone")["Outcome"] == "removed"


def _populate_mypy_cache(fx: Fixture) -> Path:
    """A ``.mypy_cache`` as mypy's SQLite cache leaves it, ignored through info/exclude.

    The names are what a real tree holds, ``cache.db`` and the sharded ``cache.N.db``, in mypy's
    ``<python-version>/`` folder, with no ``-wal``/``-shm`` sidecar, as mypy leaves the cache once it
    has closed it. The info/exclude rule stands
    in for this repository's own top-level ``.mypy_cache/`` rule in ``.gitignore``, which the
    ignored-entry read needs to list the directory as one regenerable entry.
    """
    wt = fx.sibling("clean")
    _exclude(fx, ".mypy_cache/")
    ver = wt / ".mypy_cache" / "3.14"
    ver.mkdir(parents=True)
    for name in ("cache.db", "cache.0.db", "cache.15.db"):
        (ver / name).write_bytes(b"SQLite format 3\x00")
    (wt / ".mypy_cache" / ".gitignore").write_text("*\n", encoding="utf-8")
    return wt


def test_a_populated_mypy_cache_does_not_hold_a_clean_tree(fx: Fixture, sleeper: int) -> None:
    """mypy's own SQLite cache is the regenerable cache ``.mypy_cache`` is tolerated as, not data."""
    live_record(fx, sleeper, fx.primary)
    _populate_mypy_cache(fx)
    res = run(fx, "-Apply", "-IdleHours", "0")
    d = by_leaf(res, "clean")
    assert d["Decision"] == "PRUNE", d
    assert d["Outcome"] == "removed", d
    assert not fx.sibling("clean").exists()


@pytest.mark.parametrize(
    ("planted", "needle"),
    [
        # Inside the cache, beside mypy's files, but not one of mypy's names.
        (
            ".mypy_cache/3.14/dev.db",
            "a data file inside a cache directory at .mypy_cache/3.14/dev.db",
        ),
        # mypy's name and version folder, but in another cache directory.
        (
            ".pytest_cache/3.14/cache.0.db",
            "a data file inside a cache directory at .pytest_cache/3.14/cache.0.db",
        ),
        # mypy's name, but at the cache's top rather than in a version folder.
        (".mypy_cache/cache.db", "a data file inside a cache directory at .mypy_cache/cache.db"),
        # mypy's name, but in a folder not named like a Python version.
        (
            ".mypy_cache/tmp/cache.db",
            "a data file inside a cache directory at .mypy_cache/tmp/cache.db",
        ),
        # The sidecars of mypy's cache: there while a connection holds the cache open.
        (
            ".mypy_cache/3.14/cache.0.db-wal",
            "a data file inside a cache directory at .mypy_cache/3.14/cache.0.db-wal",
        ),
        (
            ".mypy_cache/3.14/cache.0.db-shm",
            "a data file inside a cache directory at .mypy_cache/3.14/cache.0.db-shm",
        ),
        (
            ".mypy_cache/3.14/cache.db-journal",
            "a data file inside a cache directory at .mypy_cache/3.14/cache.db-journal",
        ),
        # mypy's name in another case: the match is case-sensitive.
        (
            ".mypy_cache/3.14/CACHE.7.DB",
            "a data file inside a cache directory at .mypy_cache/3.14/CACHE.7.DB",
        ),
    ],
)
def test_other_data_beside_a_mypy_cache_still_holds_the_tree(
    fx: Fixture, sleeper: int, planted: str, needle: str
) -> None:
    """POSITIVE CONTROL for the exemption: it covers mypy's names in mypy's folder and nothing else.

    ``gone`` is still removed in the same run, so the skip is this tree's own.
    """
    live_record(fx, sleeper, fx.primary)
    wt = _populate_mypy_cache(fx)
    _exclude(fx, ".pytest_cache/")
    target = wt / planted
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("a dev store, not regenerable", encoding="utf-8")
    res = run(fx, "-Apply", "-IdleHours", "0")
    d = by_leaf(res, "clean")
    assert d["Decision"] == "SKIP", d
    assert any(needle in r for r in d["Reasons"]), d["Reasons"]
    assert wt.exists()
    assert by_leaf(res, "gone")["Outcome"] == "removed"


def test_a_db_outside_the_caches_still_holds_a_tree_with_a_mypy_cache(
    fx: Fixture, sleeper: int
) -> None:
    """POSITIVE CONTROL: a real ``.db`` outside every cache, ignored, still refuses the tree."""
    live_record(fx, sleeper, fx.primary)
    wt = _populate_mypy_cache(fx)
    _hide_work(fx, "ignored")
    res = run(fx, "-Apply", "-IdleHours", "0")
    d = by_leaf(res, "clean")
    assert d["Decision"] == "SKIP", d
    # The entry named is dev.db, not one of mypy's files listed one by one.
    assert any(
        "1 ignored entr(ies) that are not a regenerable cache" in r and "dev.db)" in r
        for r in d["Reasons"]
    ), d["Reasons"]
    assert wt.exists()
    assert by_leaf(res, "gone")["Outcome"] == "removed"


def test_a_freshly_written_mypy_cache_holds_a_tree_whose_git_metadata_is_idle(
    fx: Fixture, sleeper: int
) -> None:
    """BACKLOG #5603. A session that ran mypy and no git command moves only mypy's cache files.

    Once the walk stopped reading those files as data, the git metadata was the only idle reading
    left, and it cannot see that run. The working-tree reading can. ``cache.0.db`` is touched in
    place, as a second mypy run leaves it, so neither the top folder nor any entry under it moves:
    only the read inside ``.mypy_cache`` sees it.
    """
    live_record(fx, sleeper, fx.primary)
    wt = _populate_mypy_cache(fx)
    _backdate(fx.primary, wt, hours=100)
    os.utime(wt / ".mypy_cache" / "3.14" / "cache.0.db", None)
    d = by_leaf(run(fx, "-Apply"), "clean")
    assert d["Decision"] == "SKIP", d
    assert d["Reason"].startswith("recently active (the working tree was written"), d["Reasons"]
    assert wt.exists()

    # Control: the same tree, with the cache as old as the rest, prunes in the default window.
    _backdate(fx.primary, wt, hours=100)
    d = by_leaf(run(fx, "-Apply"), "clean")
    assert d["Decision"] == "PRUNE", d
    assert d["Outcome"] == "removed", d
    assert not wt.exists()


def test_the_cache_list_backdate_ages_mirrors_the_gates() -> None:
    """``_backdate`` ages the caches the working-tree reading dates. A cache added to the gates and
    not here would leave every tree planting it read as recently active, for a reason no test names."""
    gates_src = (SCRIPT.parent / "worktree-gates.ps1").read_text(encoding="utf-8")
    ours = re.search(r"\$WORKING_TREE_ACTIVITY_CACHES = @\(([^)]*)\)", gates_src)
    assert ours, "the instrument found no list to compare"
    assert tuple(re.findall(r"'([^']+)'", ours.group(1))) == _ACTIVITY_CACHES


def test_the_working_tree_reading_refuses_an_unset_cache_list(tmp_path: Path) -> None:
    """BACKLOG #5603. A lost cache list would read no cache, so a tree a test run just wrote to would
    read idle: Get-WorkingTreeActivity returns unknown instead. The first call, with the list as the
    gates set it, is the control."""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "f.txt").write_text("x\n", encoding="utf-8")
    command = (
        f". '{SCRIPT.parent / 'worktree-gates.ps1'}'; "
        "$a = Get-WorkingTreeActivity -Path $env:T_TREE; "
        "$WORKING_TREE_ACTIVITY_CACHES = $null; "
        "$b = Get-WorkingTreeActivity -Path $env:T_TREE; "
        "'{0}|{1}' -f ($null -ne $a), ($null -eq $b)"
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, "T_TREE": str(tree)},
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "True|True", (proc.stdout, proc.stderr)


#: What a stood-in Get-Item throws: a file a git command deleted after Test-Path saw it, and a drive
#: that went away between the two.
_GET_ITEM_FAILURES = {
    "vanished-file": "[System.Management.Automation.ItemNotFoundException]::new('stub: deleted')",
    "dropped-drive": "[System.Management.Automation.DriveNotFoundException]::new('stub: no drive')",
}

#: Loads hygiene-report.ps1's Get-PrivateGitActivity alone, lifted from the script by its AST: the
#: script runs a whole report when it is dot-sourced.
_LIFT_PRIVATE_GIT_ACTIVITY = (
    "$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:T_SCRIPT, [ref]$null, "
    "[ref]$null); $fn = $ast.Find({ param($n) $n -is "
    "[System.Management.Automation.Language.FunctionDefinitionAst] -and "
    "$n.Name -eq 'Get-PrivateGitActivity' }, $true); . ([scriptblock]::Create($fn.Extent.Text)); "
)


def _read_with_get_item_failing(
    tmp_path: Path,
    script: Path,
    load: str,
    call: str,
    throw: str,
    *,
    control: str = "($null -ne $a)",
    second: str = "($null -eq $b)",
    only: str = "",
) -> str:
    """Run ``call`` on a linked worktree under $ErrorActionPreference = 'Stop', once as the control
    and once with Get-Item throwing ``throw``, for every file or, with ``only``, for the file whose
    name ends so. Prints ``<control>|<second>``, or ``<control>|threw: ...`` when the throw escaped.
    The tree holds an ORIG_HEAD, so a read that fails there has read ``index`` and ``HEAD`` first."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(
        repo,
        "-c",
        "user.email=t@example.invalid",
        "-c",
        "user.name=t",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "seed",
    )
    linked = tmp_path / "linked"
    _git(repo, "worktree", "add", "-q", "-b", "linked", str(linked))
    (_gitdir(linked) / "ORIG_HEAD").write_text(_head(linked) + "\n", encoding="utf-8")
    stub = (
        "function global:Get-Item { [CmdletBinding()] param([string]$LiteralPath, [switch]$Force) "
        f"if ($LiteralPath -like '*{only}') {{ throw {throw} }}; "
        "Microsoft.PowerShell.Management\\Get-Item @PSBoundParameters }; "
    )
    command = (
        f"$ErrorActionPreference = 'Stop'; {load}"
        f"$a = {call}; {stub}"
        f"try {{ $b = {call}; $r = {second} }} "
        'catch { $r = "threw: $($_.Exception.Message)" }; '
        f"'{{0}}|{{1}}' -f {control}, $r"
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, "T_TREE": str(linked), "T_SCRIPT": str(script)},
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


@pytest.mark.parametrize("failure", sorted(_GET_ITEM_FAILURES))
def test_a_failed_git_file_read_is_an_unknown_reading_not_a_crash(
    tmp_path: Path, failure: str
) -> None:
    """BACKLOG #5603. A git command can delete ORIG_HEAD or MERGE_MSG between Get-WorktreeActivity's
    Test-Path and its Get-Item. Under the callers' $ErrorActionPreference = 'Stop' that used to end
    prune-merged mid -Apply loop with no receipt; it is an unknown reading now, which vetoes.

    The first call, before Get-Item is stood in for, is the control: the same tree reads a date."""
    out = _read_with_get_item_failing(
        tmp_path,
        SCRIPT.parent / "worktree-gates.ps1",
        ". $env:T_SCRIPT; ",
        "Get-WorktreeActivity -Path $env:T_TREE",
        _GET_ITEM_FAILURES[failure],
    )
    assert out == "True|True", out


@pytest.mark.parametrize("failure", sorted(_GET_ITEM_FAILURES))
def test_hygiene_reports_private_git_read_survives_a_failed_git_file_read(
    tmp_path: Path, failure: str
) -> None:
    """BACKLOG #5603. hygiene-report.ps1's twin reader runs under the report's 'Stop' preference, so a
    file deleted between its Test-Path and its Get-Item ended the whole report. It names the file
    now, which the report holds the tree on, and keeps the ``index`` reading taken before it. The
    first call, a clean read, is the control."""
    out = _read_with_get_item_failing(
        tmp_path,
        SCRIPT.parent / "hygiene-report.ps1",
        _LIFT_PRIVATE_GIT_ACTIVITY,
        "Get-PrivateGitActivity $env:T_TREE",
        _GET_ITEM_FAILURES[failure],
        control="('{0}/{1}' -f ($null -ne $a.When), $a.Unreadable)",
        second="('{0}/{1}' -f ($null -ne $b.When), $b.Unreadable)",
        only="ORIG_HEAD",
    )
    assert out == "True/|True/ORIG_HEAD", out


def test_hygiene_reports_private_git_read_holds_on_a_dot_git_that_became_a_directory(
    tmp_path: Path,
) -> None:
    """BACKLOG #5603. Test-Path saw a .git file, and by the read it is a directory: Get-Content
    refuses that with an InvalidOperationException, which the named catch let end the report. Any
    failure of the .git read now names '.git', which the report holds the tree on. Test-Path is stood
    in for, to answer as it did before the swap; the first call, without it, is the control: a .git
    directory is no linked worktree, so nothing is read and nothing failed."""
    tree = tmp_path / "tree"
    (tree / ".git").mkdir(parents=True)
    command = (
        f"$ErrorActionPreference = 'Stop'; {_LIFT_PRIVATE_GIT_ACTIVITY}"
        "$a = Get-PrivateGitActivity $env:T_TREE; "
        "function global:Test-Path { [CmdletBinding()] param([string]$LiteralPath, "
        "[string]$PathType) $true }; "
        "try { $b = Get-PrivateGitActivity $env:T_TREE; "
        "$r = '{0}/{1}/{2}' -f ($null -eq $b.When), $b.Unreadable, $b.Error } "
        'catch { $r = "threw: $($_.Exception.GetType().Name)" }; '
        "'{0}/{1}|{2}' -f ($null -eq $a.When), $a.Unreadable, $r"
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=120,
        env={
            **os.environ,
            "T_TREE": str(tree),
            "T_SCRIPT": str(SCRIPT.parent / "hygiene-report.ps1"),
        },
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "True/|True/.git/InvalidOperationException", (
        proc.stdout,
        proc.stderr,
    )


def test_hygiene_reports_private_git_read_holds_on_a_reflog_that_became_a_directory(
    tmp_path: Path,
) -> None:
    """BACKLOG #5603. The same race on logs/HEAD: Test-Path saw a file, and by the read it is a
    directory, whose InvalidOperationException the named catch let end the report. Any failure of
    that read now names logs/HEAD and the exception's type, and keeps the admin-file reading taken
    before it. Test-Path is stood in for on logs/HEAD alone, to answer as it did before the swap."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(
        repo,
        "-c",
        "user.email=t@example.invalid",
        "-c",
        "user.name=t",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "seed",
    )
    linked = tmp_path / "linked"
    _git(repo, "worktree", "add", "-q", "-b", "linked", str(linked))
    log = _gitdir(linked) / "logs" / "HEAD"
    log.unlink()
    log.mkdir()
    command = (
        f"$ErrorActionPreference = 'Stop'; {_LIFT_PRIVATE_GIT_ACTIVITY}"
        "function global:Test-Path { [CmdletBinding()] param([string]$LiteralPath, "
        "[string]$PathType) if ($LiteralPath -match 'logs[\\\\/]HEAD$') { return $true }; "
        "Microsoft.PowerShell.Management\\Test-Path @PSBoundParameters }; "
        "try { $b = Get-PrivateGitActivity $env:T_TREE; "
        "'{0}/{1}/{2}' -f ($null -ne $b.When), $b.Unreadable, $b.Error } "
        'catch { "threw: $($_.Exception.GetType().Name)" }'
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=120,
        env={
            **os.environ,
            "T_TREE": str(linked),
            "T_SCRIPT": str(SCRIPT.parent / "hygiene-report.ps1"),
        },
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "True/logs/HEAD/InvalidOperationException", (
        proc.stdout,
        proc.stderr,
    )


def test_a_cache_too_big_to_date_holds_the_tree(fx: Fixture, sleeper: int) -> None:
    """BACKLOG #5603. Past its cap the working-tree reading does not sample a cache: the file a run
    just rewrote could be one it never reached, so the tree's activity is unknown and it is held."""
    live_record(fx, sleeper, fx.primary)
    wt = fx.sibling("clean")
    _exclude(fx, ".ruff_cache/")
    cache = wt / ".ruff_cache"
    cache.mkdir()
    for i in range(2001):
        (cache / f"{i}").write_bytes(b"")
    _backdate(fx.primary, wt, hours=100)
    d = by_leaf(run(fx, "-Apply"), "clean")
    assert d["Decision"] == "SKIP", d
    assert any(
        "activity unknown (working tree unreadable, or a cache too big to date)" in r
        for r in d["Reasons"]
    ), d
    assert wt.exists()

    # Control: at the cap, the same tree prunes.
    (cache / "0").unlink()
    _backdate(fx.primary, wt, hours=100)
    d = by_leaf(run(fx, "-Apply"), "clean")
    assert d["Decision"] == "PRUNE", d
    assert d["Outcome"] == "removed", d


def test_an_inherited_git_redirect_refuses_the_tree(fx: Fixture, sleeper: int) -> None:
    """BACKLOG #5603. GIT_INDEX_FILE makes status compare the tree against another index.

    The variable names the tree's OWN index here, so every other reading in the run is unchanged and
    the refusal is the variable's alone; its pair is ``test_clean_merged_unoccupied_is_pruned``.
    """
    live_record(fx, sleeper, fx.primary)
    env = dict(os.environ)
    env["GIT_INDEX_FILE"] = str(_gitdir(fx.sibling("clean")) / "index")
    proc = subprocess.run(
        _argv(
            fx,
            ("-Apply", "-IdleHours", "0"),
            config_root="",
            skip_gh=True,
            skip_fetch=True,
            as_json=True,
        ),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
        env=env,
    )
    res = json.loads(proc.stdout)
    d = by_leaf(res, "clean")
    assert d["Decision"] == "SKIP", d
    assert any("GIT_INDEX_FILE is set" in r for r in d["Reasons"]), d["Reasons"]
    assert fx.sibling("clean").exists()


def test_gone_upstream_of_another_branch_is_not_a_merge_signal(
    readonly_fx: Fixture, sleeper: int
) -> None:
    """`new.ps1 -Base origin/<parent>` leaves the child pointing at the PARENT's upstream."""
    live_record(readonly_fx, sleeper, readonly_fx.primary, "cafe0003-0000")
    d = by_leaf(run(readonly_fx, "-IdleHours", "0"), "child")
    assert d["Decision"] == "SKIP"
    assert any("belongs to ANOTHER branch" in n for n in d["Notes"])


def test_never_used_is_reported_separately_from_merged(readonly_fx: Fixture, sleeper: int) -> None:
    """'0 commits beyond origin/main' is true of a merged branch AND of one that never advanced.

    The second is the incident's shape, so it must not be reported as though something was merged.
    """
    live_record(readonly_fx, sleeper, readonly_fx.primary, "cafe0004-0000")
    d = by_leaf(run(readonly_fx, "-IdleHours", "0"), "clean")
    assert d["Decision"] == "PRUNE"
    assert d["NeverUsed"] is True
    assert "never used" in d["Reason"]


def test_merge_is_not_evaluated_for_a_disqualified_candidate(
    readonly_fx: Fixture, sleeper: int
) -> None:
    """`Merged: false` would claim it was checked and found unmerged. It was never asked."""
    live_record(readonly_fx, sleeper, readonly_fx.primary, "cafe0005-0000")
    d = by_leaf(run(readonly_fx, "-IdleHours", "0"), "dirty")
    assert d["Merged"] is None
    assert d["MergeReason"] == "not evaluated (already disqualified)"


def test_activity_veto_fires_then_releases(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    d = by_leaf(run(fx), "clean")
    assert d["Decision"] == "SKIP"
    assert d["Reason"].startswith("recently active")

    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    d = by_leaf(run(fx), "clean")
    assert d["Decision"] == "PRUNE"
    # Past the DEFAULT window, which is 72h since the 36h one was measured with 1.6h of margin on
    # two occupied worktrees. Pinning the literal keeps this asserting "outside the default" rather
    # than "outside some number that used to be the default".
    assert d["ActivityAgeHours"] > 72


def test_name_overrides_activity_but_never_occupancy_or_a_lock(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.sibling("gone"), "77777777-8888")
    res = run(fx, "-Name", "clean")
    d = by_leaf(res, "clean")
    assert d["Decision"] == "PRUNE"
    assert any("overridden by -Name" in n for n in d["Notes"])
    assert [c["Leaf"] for c in res["candidates"]] == ["repo-clean"]

    for slug in ("gone", "locked"):
        d = by_leaf(run(fx, "-Name", slug), slug)
        assert d["Decision"] == "SKIP", f"-Name must not override {slug}"


def test_unreadable_git_metadata_fails_closed(fx: Fixture, sleeper: int) -> None:
    """A half-removed worktree exits 128 with no output, which used to read as CLEAN."""
    live_record(fx, sleeper, fx.primary)
    victim = fx.sibling("clean")
    (victim / ".git").unlink()  # the orphan shape: directory present, pointer gone

    d = by_leaf(run(fx), "clean")
    assert d["Decision"] == "SKIP"
    assert any("git status failed" in r for r in d["Reasons"])
    assert any("activity unknown" in r for r in d["Reasons"])


# --------------------------------------------------------------------------------------------------
# Outcomes, not intentions
# --------------------------------------------------------------------------------------------------


def test_counts_report_successes_not_candidates(fx: Fixture, sleeper: int) -> None:
    """The original defect: `Done. Pruned 5` after four removals succeeded.

    A held-open file makes `worktree remove --force` fail for real (msvcrt's share mode omits
    FILE_SHARE_DELETE), reproducing the incident's exact error without mocking anything.
    """
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)

    blocker = (fx.sibling("gone") / "seed.txt").open("rb")
    try:
        res = run(fx, "-Apply")
    finally:
        blocker.close()

    assert res["counts"]["prunable"] == 2, "both should have been eligible"
    assert res["counts"]["removed"] == 1
    assert res["counts"]["failed"] == 1
    outcome = by_leaf(res, "gone")["Outcome"]
    assert outcome in {"orphaned", "failed"}
    # 3 is not "worse failure", it is a DIFFERENT outcome: a directory is broken on disk right now.
    assert res["_exit"] == (3 if outcome == "orphaned" else 1)
    assert by_leaf(res, "clean")["Outcome"] == "removed"
    # `orphaned` is a subset of `failed`, and the three outcome buckets partition the candidates.
    assert res["counts"]["orphaned"] + res["counts"]["failedNonOrphan"] == res["counts"]["failed"]
    assert (
        res["counts"]["removed"] + res["counts"]["failed"] + res["counts"]["skipped"]
        == res["counts"]["candidates"]
    )


def test_human_summary_matches_the_counts(fx: Fixture, sleeper: int) -> None:
    """The text surface is what an operator reads, and it can over-report on its own."""
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)

    blocker = (fx.sibling("gone") / "seed.txt").open("rb")
    try:
        proc = run_text(fx, "-Apply")
    finally:
        blocker.close()

    assert "Done. removed 1, failed 1" in proc.stdout
    assert "Pruned 2" not in proc.stdout
    assert proc.returncode in {1, 3}
    # A branch deliberately kept on the failed removal must be counted as kept, not silently dropped.
    assert "branches: 1 deleted, 1 kept." in proc.stdout


def test_failed_removal_is_diagnosed_and_the_branch_survives(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)

    blocker = (fx.sibling("gone") / "seed.txt").open("rb")
    try:
        res = run(fx, "-Apply", "-Name", "gone")
    finally:
        blocker.close()

    d = by_leaf(res, "gone")
    assert d["Outcome"] in {"orphaned", "failed"}
    assert d["BranchOutcome"] == "kept"
    if d["Outcome"] == "orphaned":
        assert "ORPHANED" in d["OutcomeDetail"]
        assert "registered=" in d["OutcomeDetail"]
    branches = _git(fx.primary, "branch", "--list", "gone")
    assert "gone" in branches, "a failed removal must not take the branch with it"


def test_orphan_state_prints_the_recovery_recipe(fx: Fixture, sleeper: int) -> None:
    """The orphaned directory is what nearly cost a session its work.

    Neither ``worktree repair`` nor ``worktree add`` alone recovers it -- only move-aside then re-add
    -- so a red error without the recipe leaves the operator stuck.
    """
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)

    blocker = (fx.sibling("gone") / "seed.txt").open("rb")
    try:
        proc = run_text(fx, "-Apply", "-Name", "gone")
    finally:
        blocker.close()

    if "ORPHANED" not in proc.stdout:
        pytest.skip("git removed the directory despite the open handle on this filesystem")
    assert ".git pointer" in proc.stdout
    assert "registration:" in proc.stdout
    assert "Move-Item" in proc.stdout
    assert "worktree add" in proc.stdout
    assert "'git worktree prune' was NOT run" in proc.stdout
    assert proc.returncode == 3, "an orphan is its own outcome, not a generic failure"


def test_branch_with_unique_commits_is_kept_never_force_deleted(fx: Fixture, sleeper: int) -> None:
    """`gone` is a merge signal for the WORKTREE and never a licence to delete the BRANCH.

    `branch -d` refuses a branch merged only into origin/main whenever local main lags, so `-D` used
    to be the routine path -- overriding git's last protection on a verdict formed seconds earlier.
    """
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    tip = _git(fx.primary, "rev-parse", "gone").strip()

    res = run(fx, "-Apply", "-Name", "gone")
    d = by_leaf(res, "gone")
    assert d["Outcome"] == "removed"
    assert d["BranchOutcome"] == "kept"
    assert "not on origin/main" in d["BranchDetail"]
    assert res["counts"]["branchesKept"] == 1
    assert _git(fx.primary, "rev-parse", "gone").strip() == tip


def test_worktree_prune_is_never_run(fx: Fixture, sleeper: int) -> None:
    """`git worktree prune` deregisters ANY worktree whose directory is momentarily missing.

    That includes the `.claude/worktrees` ones this script must never touch, and it would finish off
    a half-removed tree.
    """
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    nested = fx.primary / ".claude" / "worktrees" / "nested"
    moved = fx.primary.parent / "nested-moved-aside"
    nested.rename(moved)
    try:
        res = run(fx, "-Apply")
        assert res["counts"]["removed"] == 1  # the control still worked
        registered = _git(fx.primary, "worktree", "list")
        assert "nested" in registered, "the missing nested worktree must still be registered"
    finally:
        moved.rename(nested)


def test_dry_run_mutates_nothing_and_does_not_fetch(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    before = sorted(p.name for p in fx.primary.parent.iterdir())

    res = run(fx, config_root=fx.cfg)
    assert by_leaf(res, "clean")["Decision"] == "PRUNE"
    assert by_leaf(res, "clean")["Outcome"] == "not attempted"
    assert res["fetched"] is False
    assert "skipped (-SkipFetch)" in res["refs"]
    assert sorted(p.name for p in fx.primary.parent.iterdir()) == before


# --------------------------------------------------------------------------------------------------
# Refusals about where it is run
# --------------------------------------------------------------------------------------------------


def test_refuses_from_a_linked_worktree(fx: Fixture) -> None:
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(SCRIPT),
            "-RepoRoot",
            str(fx.sibling("clean")),
            "-ConfigRoot",
            str(fx.cfg),
            "-SkipFetch",
            "-SkipGh",
            "-Json",
        ],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["error"] == "not the primary checkout"


def test_refuses_outside_a_repository(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(SCRIPT),
            "-RepoRoot",
            str(plain),
            "-SkipFetch",
            "-SkipGh",
            "-Json",
        ],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["error"] == "not a git repository"


# --------------------------------------------------------------------------------------------------
# Static guard: the defect class where a probe silently never runs
# --------------------------------------------------------------------------------------------------


def test_gh_json_field_list_is_one_argv_entry() -> None:
    """`--json number, headRefOid` is two argv entries; gh rejects the second and the block dies.

    That is the whole exact-tip merge probe silently never running while the receipt still claimed a
    PR probe was scoped -- a green gate that cannot see the thing it guards.
    """
    src = SCRIPT.read_text(encoding="utf-8")
    assert "--json number,headRefOid,baseRefName,isCrossRepository " in src
    assert "--json number, " not in src


def test_the_fetch_passes_no_auto_maintenance() -> None:
    """BACKLOG #7614, pinned in the source too: the behavioural test skips on a git whose fetch does
    not prune worktrees, and there it could not see the flag go missing."""
    src = SCRIPT.read_text(encoding="utf-8")
    fetches = [ln for ln in src.splitlines() if re.search(r"&\s*git\b.*\bfetch\b", ln)]
    assert fetches, "no fetch call found, so this check sees nothing"
    assert all("--no-auto-maintenance" in ln for ln in fetches), fetches


# --------------------------------------------------------------------------------------------------
# The -Apply re-check: the window between reading a candidate and deleting it
#
# Every test below drives it with the gh shim documented at the top of this file. `clean` and `gone`
# are both backdated, so `clean` is decided first and `gone` -- the only one with unique commits -- is
# what triggers the gh call. The side effect therefore lands after `clean`'s decision and before its
# removal, and `gone` is the positive control that the run really was capable of removing something.
# --------------------------------------------------------------------------------------------------


def _stage_recheck(fx: Fixture, sleeper: int) -> str:
    """Returns the gh payload to answer with: ``gone``'s PR merged at its tip, so it stays the
    positive control once the probe answers (BACKLOG #7615 made a gone upstream with an answered
    ``[]`` a SKIP)."""
    live_record(fx, sleeper, fx.primary)
    use_github_remote(fx)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    return json.dumps([_pr(11, _git(fx.primary, "rev-parse", "gone").strip())])


def test_a_session_arriving_mid_run_is_vetoed_and_counted(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """The race the incident description blames, made deterministic.

    The fence receipt must also OWN the save: a re-check veto used to leave `Occupants: []` on the one
    candidate the fence stopped, so `vetoedCandidates` reported 0 for a run signal 1 had rescued.
    """
    merged = _stage_recheck(fx, sleeper)
    shim = gh_shim(
        tmp_path,
        payload=merged,
        side_effect=(
            "import json, time\n"
            f"rec = {{'pid': {sleeper}, 'sessionId': 'beef0001-1111',"
            f" 'cwd': r'{fx.sibling('clean')}', 'entrypoint': 'claude-desktop',"
            " 'startedAt': int(time.time() * 1000)}\n"
            f"pathlib.Path(r'{fx.cfg / 'sessions' / 'beef.json'}')"
            ".write_text(json.dumps(rec), encoding='utf-8')\n"
        ),
    )
    res = run(fx, "-Apply", skip_gh=False, path_prepend=shim)

    d = by_leaf(res, "clean")
    assert d["Decision"] == "PRUNE", "the decision pass could not have known"
    assert d["Outcome"] == "skipped"
    assert d["OutcomeDetail"].startswith("re-check: a session arrived")
    assert d["Occupants"] and d["Occupants"][0]["State"] == "LIVE"
    assert fx.sibling("clean").exists()

    assert res["fence"]["vetoedCandidatesAtDecision"] == 0
    assert res["fence"]["vetoedCandidates"] == 1, "the receipt must count the save it made"
    assert by_leaf(res, "gone")["Outcome"] == "removed"


def test_activity_is_rechecked_before_the_removal(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """Signal 2 was the ONE signal missing from the re-check -- and the only one with real coverage.

    Signal 1 has been measured vetoing 0 of 4 live siblings, so during the apply window the fence was
    effectively down: a git command by the occupant between the decision and the delete changed nothing.
    """
    merged = _stage_recheck(fx, sleeper)
    gitdir = fx.primary / ".git" / "worktrees" / "repo-clean" / "HEAD"
    shim = gh_shim(tmp_path, payload=merged, side_effect=f"os.utime(r'{gitdir}', None)\n")

    res = run(fx, "-Apply", skip_gh=False, path_prepend=shim)
    d = by_leaf(res, "clean")
    assert d["Decision"] == "PRUNE"
    assert d["Outcome"] == "skipped"
    assert d["OutcomeDetail"].startswith("re-check: git metadata was touched")
    assert fx.sibling("clean").exists()
    assert by_leaf(res, "gone")["Outcome"] == "removed"


def test_a_mypy_run_during_the_apply_window_is_caught_by_the_recheck(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """BACKLOG #5603. The re-check reads the working tree too: a mypy run between the decision and
    the delete touches no git metadata, only mypy's cache."""
    wt = _populate_mypy_cache(fx)
    merged = _stage_recheck(fx, sleeper)
    cache = wt / ".mypy_cache" / "3.14" / "cache.0.db"
    shim = gh_shim(tmp_path, payload=merged, side_effect=f"os.utime(r'{cache}', None)\n")

    res = run(fx, "-Apply", skip_gh=False, path_prepend=shim)
    d = by_leaf(res, "clean")
    assert d["Decision"] == "PRUNE"
    assert d["Outcome"] == "skipped"
    assert d["OutcomeDetail"].startswith("re-check: the working tree was written"), d
    assert wt.exists()
    assert by_leaf(res, "gone")["Outcome"] == "removed"


def _grow_past_the_cap(tmp_path: Path, tree: Path, payload: str = "[]") -> Path:
    """A gh shim whose first call grows ``tree``'s .ruff_cache past the working-tree reading's cap,
    which makes that reading unknown: a tree gone unreadable between its decision and its delete."""
    cache = tree / ".ruff_cache"
    return gh_shim(
        tmp_path,
        payload=payload,
        side_effect=(
            f"p = pathlib.Path(r'{cache}')\np.mkdir()\n"
            "for i in range(2001):\n    (p / str(i)).write_bytes(b'')\n"
        ),
    )


def test_a_tree_gone_unreadable_in_the_apply_window_is_skipped_under_idle_hours_zero(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """BACKLOG #5603. -IdleHours 0 lifts a RECENT activity reading, never an unreadable one, in the
    -Apply re-check as in the decision pass.

    Every other sibling is locked, so none reaches its merge test, and the first gh call, which runs
    the side effect, is ``gone``'s, after ``clean``'s decision, as in the default-mode re-check tests.
    """
    _exclude(fx, ".ruff_cache/")
    merged = _stage_recheck(fx, sleeper)
    for other in fx.primary.parent.glob("repo-*"):
        if other.name not in ("repo-clean", "repo-gone"):
            subprocess.run(
                ["git", "-C", str(fx.primary), "worktree", "lock", str(other)],
                capture_output=True,
                check=False,
            )
    shim = _grow_past_the_cap(tmp_path, fx.sibling("clean"), merged)

    res = run(fx, "-Apply", "-IdleHours", "0", skip_gh=False, path_prepend=shim)
    d = by_leaf(res, "clean")
    assert d["Decision"] == "PRUNE", d["Reasons"]
    assert d["Outcome"] == "skipped", d
    assert d["OutcomeDetail"].startswith("re-check: activity became unreadable"), d
    assert fx.sibling("clean").exists()


def test_a_tree_gone_unreadable_in_the_apply_window_is_skipped_under_name(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """BACKLOG #5603. -Name lifts a RECENT activity reading, never an unreadable one, in the -Apply
    re-check as in the decision pass. ``ahead`` is merged by a PR at its exact tip, so its own merge
    test makes the one gh call, after its decision and before its delete."""
    _exclude(fx, ".ruff_cache/")
    live_record(fx, sleeper, fx.primary)
    use_github_remote(fx)
    _backdate(fx.primary, fx.sibling("ahead"), hours=100)
    tip = _git(fx.primary, "rev-parse", "ahead").strip()
    payload = json.dumps([_pr(7, tip)])
    shim = _grow_past_the_cap(tmp_path, fx.sibling("ahead"), payload)

    res = run(fx, "-Apply", "-Name", "ahead", skip_gh=False, path_prepend=shim)
    d = by_leaf(res, "ahead")
    assert d["Decision"] == "PRUNE", d["Reasons"]
    assert d["Outcome"] == "skipped", d
    assert d["OutcomeDetail"].startswith("re-check: activity became unreadable"), d
    assert fx.sibling("ahead").exists()


def test_a_nested_worktree_appearing_mid_run_is_vetoed(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    merged = _stage_recheck(fx, sleeper)
    late = fx.sibling("clean") / ".claude" / "worktrees" / "late"
    shim = gh_shim(
        tmp_path,
        payload=merged,
        side_effect=(
            f"subprocess.run(['git', '-C', r'{fx.primary}', 'worktree', 'add', '-q', '-b',"
            f" 'late-branch', r'{late}'], check=True)\n"
        ),
    )
    res = run(fx, "-Apply", skip_gh=False, path_prepend=shim)
    d = by_leaf(res, "clean")
    assert d["Outcome"] == "skipped"
    assert d["OutcomeDetail"].startswith("re-check: a nested worktree appeared")
    assert late.exists()
    assert by_leaf(res, "gone")["Outcome"] == "removed"


def test_the_clean_recheck_keeps_the_specific_reason(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """It used to flatten four different states into "no longer clean".

    A vanished directory, an exit-128 status, a new untracked file and a real edit are not the same
    event, and the operator is reading this precisely because something moved under a destructive run.
    """
    merged = _stage_recheck(fx, sleeper)
    victim = fx.sibling("clean") / "brand_new.py"
    shim = gh_shim(
        tmp_path,
        payload=merged,
        side_effect=f"pathlib.Path(r'{victim}').write_text('x', encoding='utf-8')\n",
    )

    res = run(fx, "-Apply", skip_gh=False, path_prepend=shim)
    d = by_leaf(res, "clean")
    assert d["Outcome"] == "skipped"
    assert "untracked file(s) present" in d["OutcomeDetail"]
    assert "no longer clean" not in d["OutcomeDetail"]
    assert victim.exists()


def test_a_fence_that_dies_mid_run_refuses_and_says_so(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """Exit 2 used to arrive with a GREEN summary and `fence.available: true` in the same receipt.

    A caller gating on the receipt concluded the fence was fine; a caller gating on the exit code
    concluded a refusal. Both were reading the same run.
    """
    merged = _stage_recheck(fx, sleeper)
    sessions = fx.cfg / "sessions"
    shim = gh_shim(
        tmp_path,
        payload=merged,
        side_effect=f"[p.unlink() for p in pathlib.Path(r'{sessions}').glob('*.json')]\n",
    )
    res = run(fx, "-Apply", skip_gh=False, path_prepend=shim)

    assert res["_exit"] == 2
    assert res["counts"]["removed"] == 0
    assert res["fence"]["availableAtDecision"] is True
    assert res["fence"]["availableAtApply"] is False
    assert res["fence"]["available"] is False, "the headline field must fail closed"
    assert "readable session record" in res["fence"]["detailAtApply"]
    for slug in ("clean", "gone"):
        assert by_leaf(res, slug)["OutcomeDetail"].startswith("re-check: fence became unavailable")
        assert fx.sibling(slug).exists()

    # The text surface is a second invocation, so the registry the first run emptied has to be put back
    # -- otherwise the fence is unavailable from the START and this would prove the wrong branch.
    live_record(fx, sleeper, fx.primary)
    proc = run_text(
        fx,
        "-Apply",
        skip_gh=False,
        path_prepend=gh_shim(
            tmp_path,
            side_effect=f"[p.unlink() for p in pathlib.Path(r'{sessions}').glob('*.json')]\n",
        ),
    )
    assert "Occupancy fence: 1 config root(s)" in proc.stdout, "available at decision time"
    assert "REFUSED:" in proc.stdout, "the summary must explain the refusal it just exited with"
    assert "gone by the time of the removal" in proc.stdout
    assert "Done. removed 0" in proc.stdout


# --------------------------------------------------------------------------------------------------
# The merged-PR probe: the receipt must report what the probe ANSWERED
# --------------------------------------------------------------------------------------------------


def test_a_merged_pr_at_this_exact_tip_is_a_merge_signal(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    live_record(fx, sleeper, fx.primary)
    use_github_remote(fx)
    _backdate(fx.primary, fx.sibling("ahead"), hours=100)
    tip = _git(fx.primary, "rev-parse", "ahead").strip()
    shim = gh_shim(tmp_path, payload=json.dumps([_pr(7, tip)]))

    res = run(fx, skip_gh=False, path_prepend=shim)
    d = by_leaf(res, "ahead")
    assert d["Decision"] == "PRUNE"
    assert d["Reason"] == "PR #7 merged at this exact tip"
    assert res["ghProbes"] == {"attempted": 1, "failed": 0, "firstError": ""}
    assert "1 candidate(s) probed" in res["gh"]


def test_a_pr_merged_at_an_OLDER_tip_is_not_a_merge_signal(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """`--head <branch>` matches by NAME, so a branch continued after its PR merged reads as merged."""
    live_record(fx, sleeper, fx.primary)
    use_github_remote(fx)
    _backdate(fx.primary, fx.sibling("ahead"), hours=100)
    shim = gh_shim(tmp_path, payload=json.dumps([{"number": 9, "headRefOid": "deadbeef" * 5}]))

    res = run(fx, skip_gh=False, path_prepend=shim)
    d = by_leaf(res, "ahead")
    assert d["Decision"] == "SKIP"
    assert any("the branch moved on after that merge" in n for n in d["Notes"]), d["Notes"]


def test_a_failing_gh_probe_is_reported_not_claimed(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """The receipt used to assert "PR probe scoped to <slug>" on a run where every probe errored.

    That is the same defect class -- a receipt claiming a check that never ran -- as the argv bug that
    silently disabled this whole block.
    """
    live_record(fx, sleeper, fx.primary)
    use_github_remote(fx)
    _backdate(fx.primary, fx.sibling("ahead"), hours=100)
    shim = gh_shim(
        tmp_path, payload="", exit_code=1, stderr="GraphQL: Could not resolve to a Repository"
    )

    res = run(fx, skip_gh=False, path_prepend=shim)
    assert res["ghProbes"]["attempted"] == 1
    assert res["ghProbes"]["failed"] == 1
    assert "FAILED on 1 of 1" in res["gh"]
    assert any("merged-PR probe FAILED" in r for r in res["fence"]["reducedAssurance"])
    assert any("probe FAILED for this branch" in n for n in by_leaf(res, "ahead")["Notes"])


@pytest.mark.parametrize(
    "payload", ["not json at all", "", "null", '{"number": 1}', '[{"": 1}]', '[{"a": 1, "A": 2}]']
)
def test_a_gh_answer_that_is_not_a_json_array_is_a_failed_probe(
    fx: Fixture, sleeper: int, tmp_path: Path, payload: str
) -> None:
    """BACKLOG #7615 review. On origin/main, exit 0 with malformed text read as an empty answer
    counted as a successful probe, and a JSON value that is not an array crashed the run. Now it is
    a failed probe in the receipt, but gh did exit 0, so the gone upstream is not re-enabled: the
    crash removed nothing, and this must not remove more."""
    live_record(fx, sleeper, fx.primary)
    use_github_remote(fx)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    shim = gh_shim(tmp_path, payload=payload)

    res = run(fx, skip_gh=False, path_prepend=shim)
    assert res["ghProbes"]["failed"] == res["ghProbes"]["attempted"] > 0, res["ghProbes"]
    d = by_leaf(res, "gone")
    assert any("without a JSON array" in n for n in d["Notes"]), d["Notes"]
    assert d["Decision"] == "SKIP", d


def _pr(number: int, oid: str, *, base: str = "main", fork: bool = False) -> dict[str, Any]:
    """One row of ``gh pr list --json number,headRefOid,baseRefName,isCrossRepository``."""
    return {"number": number, "headRefOid": oid, "baseRefName": base, "isCrossRepository": fork}


@pytest.mark.parametrize(
    ("row", "needle"),
    [
        pytest.param({"base": "release/1"}, "into 'release/1', not 'main'", id="other-base"),
        pytest.param({"fork": True}, "from a fork", id="fork"),
        pytest.param(None, "did not say which base", id="fields-missing"),
    ],
)
def test_a_pr_merged_at_this_tip_but_not_into_main_from_this_repo_is_not_a_merge_signal(
    fx: Fixture, sleeper: int, tmp_path: Path, row: dict[str, Any] | None, needle: str
) -> None:
    """BACKLOG #7615. ``--head <branch>`` matches a PR into ANY base, and a fork's PR from a branch of
    the same name. A stacked PR merged into another feature branch leaves this branch's commits off
    main, so it must not read as merged. A row without the two fields fails closed too."""
    live_record(fx, sleeper, fx.primary)
    use_github_remote(fx)
    _backdate(fx.primary, fx.sibling("ahead"), hours=100)
    tip = _git(fx.primary, "rev-parse", "ahead").strip()
    pr = {"number": 7, "headRefOid": tip} if row is None else _pr(7, tip, **row)
    shim = gh_shim(tmp_path, payload=json.dumps([pr]))

    res = run(fx, skip_gh=False, path_prepend=shim)
    d = by_leaf(res, "ahead")
    assert d["Decision"] == "SKIP", d
    assert d["Reason"] != "PR #7 merged at this exact tip"
    assert any(needle in n for n in d["Notes"]), d["Notes"]
    assert res["ghProbes"] == {"attempted": 1, "failed": 0, "firstError": ""}


@pytest.mark.parametrize(
    ("payload", "decision"),
    [
        pytest.param("[]", "SKIP", id="no-merged-pr"),
        pytest.param("older", "SKIP", id="merged-at-an-older-tip"),
        pytest.param("other-base", "SKIP", id="merged-at-this-tip-into-another-base"),
        pytest.param("fork", "SKIP", id="merged-at-this-tip-from-a-fork"),
        pytest.param("tip", "PRUNE", id="control-merged-at-this-tip"),
    ],
)
def test_a_gone_upstream_is_not_a_merge_signal_when_the_pr_probe_answered_no(
    fx: Fixture, sleeper: int, tmp_path: Path, payload: str, decision: str
) -> None:
    """BACKLOG #7615. ``[gone]`` means the remote ref is absent, which a CLOSED PR or a ``push
    --delete`` leaves as well as a merge. When the probe ANSWERED and found no PR merged into main at
    this tip, the gone upstream is not proof. ``-SkipGh`` keeps the old reading (the control below)."""
    live_record(fx, sleeper, fx.primary)
    use_github_remote(fx)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    tip = _git(fx.primary, "rev-parse", "gone").strip()
    body = {
        "[]": "[]",
        "older": json.dumps([_pr(5, "deadbeef" * 5)]),
        "tip": json.dumps([_pr(6, tip)]),
        "other-base": json.dumps([_pr(6, tip, base="release/1")]),
        "fork": json.dumps([_pr(6, tip, fork=True)]),
    }[payload]
    shim = gh_shim(tmp_path, payload=body)

    d = by_leaf(run(fx, skip_gh=False, path_prepend=shim), "gone")
    assert d["Decision"] == decision, d
    if decision == "SKIP":
        assert any("probe found no PR merged into 'main'" in n for n in d["Notes"]), d["Notes"]
        assert not any("ANOTHER branch" in n for n in d["Notes"]), d["Notes"]
    else:
        assert d["Reason"] == "PR #6 merged at this exact tip"

    if payload != "[]":
        return
    # Control, once: with no probe at all the gone upstream still reads as merged, as before.
    skipped = by_leaf(run(fx), "gone")
    assert skipped["Decision"] == "PRUNE", skipped
    assert "is gone" in skipped["Reason"]


# --------------------------------------------------------------------------------------------------
# Reduced assurance: everything that narrows the fence says so
# --------------------------------------------------------------------------------------------------


def test_a_fractional_idle_window_is_declared_too(fx: Fixture, sleeper: int) -> None:
    """Only the literal 0 used to be declared. `-IdleHours 0.5`, typed for "half an hour", released
    every worktree on the real repo and printed nothing at all."""
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("clean"), hours=1)

    # Control first: at the default window this worktree is protected.
    assert by_leaf(run(fx), "clean")["Decision"] == "SKIP"

    res = run(fx, "-IdleHours", "0.5")
    assert res["fence"]["activityVeto"] is True, "it is nominally ON, which is the trap"
    assert any("activity window NARROWED" in r for r in res["fence"]["reducedAssurance"])
    assert by_leaf(res, "clean")["Decision"] == "PRUNE", "the same tree is now released"
    assert "REDUCED ASSURANCE" in run_text(fx, "-IdleHours", "0.5").stdout


def test_name_is_declared_as_reduced_assurance(fx: Fixture, sleeper: int) -> None:
    """-Name is `-IdleHours 0` scoped to one tree, and -IdleHours 0 gets a red banner.

    It produced only a grey `note:` -- and the SKIP line it overrides is the tool's own recommendation.
    """
    live_record(fx, sleeper, fx.primary)
    res = run(fx, "-Name", "clean")
    assert any("-Name" in r and "repo-clean" in r for r in res["fence"]["reducedAssurance"]), res[
        "fence"
    ]["reducedAssurance"]
    assert "REDUCED ASSURANCE" in run_text(fx, "-Name", "clean").stdout


def test_a_failed_fetch_is_declared_reduced_assurance(
    fx: Fixture, sleeper: int, tmp_path: Path
) -> None:
    """Its own text says merge decisions are resting on stale refs. That IS reduced assurance."""
    live_record(fx, sleeper, fx.primary)
    _git(fx.primary, "remote", "set-url", "origin", str(tmp_path / "no-such-origin.git"))
    res = run(fx, "-Fetch", skip_fetch=False)
    assert "FETCH FAILED" in res["refs"]
    assert res["fetched"] is False
    assert any("FETCH FAILED" in r for r in res["fence"]["reducedAssurance"])


def test_apply_fetches_for_real(fx: Fixture, sleeper: int) -> None:
    """The fetch path itself was never executed by a test: every invocation passed -SkipFetch."""
    live_record(fx, sleeper, fx.primary)
    _git(fx.primary, "push", "-q", "origin", "main")
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    res = run(fx, "-Apply", "-Name", "clean", skip_fetch=False)
    assert res["fetched"] is True
    assert "origin fetched" in res["refs"]
    assert by_leaf(res, "clean")["Outcome"] == "removed"


def test_the_fetch_never_runs_background_maintenance(fx: Fixture, sleeper: int) -> None:
    """BACKLOG #7614. A plain ``git fetch`` ends with ``maintenance run --auto``, which runs ``git
    worktree prune`` and expires registrations in the middle of a pass that is reasoning about them.
    Measured on git 2.55 with default gc settings: one expired prunable registration is enough. The
    control after the run proves a plain fetch really would have pruned it here; a git whose auto
    maintenance does not prune worktrees cannot show the hazard, so the test skips there."""
    live_record(fx, sleeper, fx.primary)
    _git(fx.primary, "push", "-q", "origin", "main")
    far = fx.root / "far-away"
    _add_worktree(fx.primary, far, "far-away")
    shutil.rmtree(far)
    # Expire at once, and run in the foreground so the control reads the end state.
    for key, value in (
        ("gc.autoDetach", "false"),
        ("maintenance.autoDetach", "false"),
        ("gc.worktreePruneExpire", "now"),
    ):
        _git(fx.primary, "config", key, value)

    def registered() -> bool:
        return "far-away" in _git(fx.primary, "worktree", "list", "--porcelain")

    assert registered()
    res = run(fx, "-Fetch", skip_fetch=False)
    assert res["fetched"] is True, res["refs"]
    assert registered(), "the script's fetch ran git's auto maintenance and pruned a registration"

    _git(fx.primary, "fetch", "origin", "--prune", "--quiet")
    if registered():
        pytest.skip("this git's fetch does not prune worktrees, so the hazard cannot be shown here")


# --------------------------------------------------------------------------------------------------
# Outcomes: verification, branch bookkeeping, and orphans that outlive the run
# --------------------------------------------------------------------------------------------------


def test_a_removal_is_verified_not_trusted(fx: Fixture, sleeper: int, tmp_path: Path) -> None:
    """Exit 0 is git's CLAIM. The directory being gone and deregistered is the fact."""
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    res = run(
        fx, "-Apply", "-Name", "clean", path_prepend=git_shim_that_lies_about_removal(tmp_path)
    )

    d = by_leaf(res, "clean")
    assert d["Outcome"] == "failed"
    assert "git reported success" in d["OutcomeDetail"]
    assert res["counts"]["removed"] == 0
    assert res["counts"]["failed"] == 1
    assert res["_exit"] == 1
    assert fx.sibling("clean").exists()
    assert "clean" in _git(fx.primary, "branch", "--list", "clean"), (
        "an unverified removal must not take the branch"
    )
    assert d["BranchOutcome"] == "kept"
    assert res["counts"]["branchesKept"] == 1


def test_a_branch_is_force_deleted_only_after_reverifying_containment(
    fx: Fixture, sleeper: int
) -> None:
    """The permissive half of the branch rule: `-d` refuses, containment holds, so `-D` is lossless.

    This is the arm that actually destroys a ref, and in the base fixture local `main` never lags
    origin/main, so `-d` always succeeded and the force-delete path was unreachable.
    """
    live_record(fx, sleeper, fx.primary)
    wt = fx.sibling("fd")
    _add_worktree(fx.primary, wt, "fd")
    _commit(wt, "fd.txt", "work that IS on origin/main")
    tip = _head(wt)
    _git(fx.primary, "update-ref", "refs/remotes/origin/main", tip)  # local main now lags
    _backdate(fx.primary, wt, hours=100)

    res = run(fx, "-Apply", "-Name", "fd")
    d = by_leaf(res, "fd")
    assert d["Outcome"] == "removed"
    assert d["BranchOutcome"] == "force-deleted"
    assert "0 commits beyond origin/main" in d["BranchDetail"]
    assert res["counts"]["branchesDeleted"] == 1
    assert _git(fx.primary, "rev-parse", "origin/main").strip() == tip, "nothing was lost"


def test_branch_outcome_is_not_a_claim_nobody_made(fx: Fixture, sleeper: int) -> None:
    """`BranchOutcome` defaulted to 'kept', so the JSON reported 7 branches kept on a run whose
    summary said 0 -- the two surfaces of one receipt disagreeing by 7."""
    live_record(fx, sleeper, fx.primary)
    res = run(fx)  # dry run: nothing is attempted at all
    assert {c["BranchOutcome"] for c in res["candidates"]} == {"not attempted"}
    assert res["counts"]["branchesKept"] == 0


def test_an_orphan_is_reported_by_every_later_run(fx: Fixture, sleeper: int) -> None:
    """Git deregisters an orphan, so it leaves the candidate set and the NEXT run printed a green
    all-clear over a directory this script had broken. The recipe lived only in the first run's
    scrollback."""
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)

    blocker = (fx.sibling("gone") / "seed.txt").open("rb")
    try:
        first = run(fx, "-Apply", "-Name", "gone")
    finally:
        blocker.close()
    if by_leaf(first, "gone")["Outcome"] != "orphaned":
        pytest.skip("git removed the directory despite the open handle on this filesystem")

    later = run(fx)  # a plain dry run: it must not report an all-clear
    assert later["counts"]["orphansFromEarlierRuns"] == 1
    assert [o["leaf"] for o in later["orphansFromEarlierRuns"]] == ["repo-gone"]
    assert later["_exit"] == 3
    assert "repo-gone" not in {c["Leaf"] for c in later["candidates"]}, "git no longer lists it"

    text = run_text(fx).stdout
    assert "ORPHANED director" in text
    assert "Move-Item" in text
    assert "DRY RUN - nothing would be removed" in text


def test_a_repaired_orphan_stops_being_reported(fx: Fixture, sleeper: int) -> None:
    """A ledger that cannot clear itself is a nag, and a nagging destructive tool gets ignored."""
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)

    blocker = (fx.sibling("gone") / "seed.txt").open("rb")
    try:
        first = run(fx, "-Apply", "-Name", "gone")
    finally:
        blocker.close()
    if by_leaf(first, "gone")["Outcome"] != "orphaned":
        pytest.skip("git removed the directory despite the open handle on this filesystem")

    shutil.rmtree(fx.sibling("gone"), ignore_errors=True)
    if fx.sibling("gone").exists():
        pytest.skip("the orphaned directory could not be cleaned up on this filesystem")
    later = run(fx)
    assert later["counts"]["orphansFromEarlierRuns"] == 0
    assert later["_exit"] == 0


@pytest.mark.parametrize("relative", [True, False], ids=["relative-gitdir", "absolute-gitdir"])
def test_an_unregistered_sibling_pointing_into_this_repo_is_an_orphan(
    fx: Fixture, sleeper: int, relative: bool
) -> None:
    """BACKLOG #7616. The ledger-free detector compared the raw ``gitdir:`` line against the common
    dir, so a pointer git wrote with ``worktree.useRelativePaths`` never matched and the orphan went
    unreported. The absolute case is the control."""
    live_record(fx, sleeper, fx.primary)
    tree = fx.sibling("lost")
    flag = "true" if relative else "false"
    _git(
        fx.primary,
        "-c",
        f"worktree.useRelativePaths={flag}",
        "worktree",
        "add",
        "-q",
        "-b",
        "lost",
        str(tree),
    )
    pointer = (tree / ".git").read_text(encoding="utf-8")
    if relative and Path(pointer.split("gitdir:", 1)[1].strip()).is_absolute():
        pytest.skip("this git ignores worktree.useRelativePaths (needs 2.48+)")
    assert Path(pointer.split("gitdir:", 1)[1].strip()).is_absolute() is not relative, pointer
    # Deregister it the way a failed removal leaves it: the admin entry gone, the directory and its
    # .git pointer still on disk.
    shutil.rmtree(_gitdir(tree))
    assert "repo-lost" not in _git(fx.primary, "worktree", "list", "--porcelain")

    res = run(fx)
    assert [o["leaf"] for o in res["orphansFromEarlierRuns"]] == ["repo-lost"], res[
        "orphansFromEarlierRuns"
    ]
    assert "git no longer lists it" in res["orphansFromEarlierRuns"][0]["why"]
    assert res["_exit"] == 3


def _write_orphan_ledger(fx: Fixture, *paths: Path) -> None:
    common = Path(
        _git(fx.primary, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    )
    entries = [{"path": str(p), "branch": p.name, "at": "2026-11-01T00:00:00Z"} for p in paths]
    (common / "prune-merged-orphans.json").write_text(json.dumps(entries), encoding="utf-8")


def test_a_fully_deleted_orphan_stops_being_reported(fx: Fixture, sleeper: int) -> None:
    """Red on engine PR 2803 at 210c9cb278: an entry whose directory AND parent are both gone threw
    out of the presence check, read as "not confirmed gone", and exited 3 every night with nothing a
    human could clear. Absent under a folder that is there and lists is confirmed gone. The entry
    still on disk is the control: it shows the ledger was read in the same run."""
    live_record(fx, sleeper, fx.primary)
    gone = fx.root / "wt" / "deleted-parent" / "repo-deleted"
    kept = fx.root / "kept" / "repo-kept"
    kept.mkdir(parents=True)
    assert not gone.parent.exists(), "CONTROL: the parent is gone too"
    _write_orphan_ledger(fx, gone, kept)
    later = run(fx)
    assert [o["path"] for o in later["orphansFromEarlierRuns"]] == [str(kept)], later
    assert later["_exit"] == 3, "CONTROL: the entry still on disk is reported"
    shutil.rmtree(kept.parent)
    assert run(fx)["_exit"] == 0


@contextmanager
def _unlistable(folder: Path) -> Iterator[None]:
    """Deny this user the right to list ``folder``, with the bypass privileges off, and give it back
    afterwards. Skips when the deny does not bind. The probe and the privilege switch are
    ``test_worktree_remove_in_use``'s, so only an access denial counts as the deny binding."""
    from tests.test_worktree_remove_in_use import _privileges_disabled, _run_probe
    from tests.test_worktree_remove_path import _out

    who = subprocess.run(
        ["whoami"], capture_output=True, text=True, check=False, timeout=30
    ).stdout.strip()
    made = subprocess.run(
        ["icacls", str(folder), "/deny", f"{who}:(RD)"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if not who or made.returncode != 0:
        pytest.skip(f"could not deny access with icacls: {made.stdout} {made.stderr}")
    try:
        with _privileges_disabled():
            probe = _run_probe(folder.parent, folder)
            if probe.returncode == 0:
                pytest.skip(f"{who} can still list {folder} after the deny.\n{_out(probe)}")
            assert probe.returncode == 3, f"the probe did not see a denial:\n{_out(probe)}"
            yield
    finally:
        subprocess.run(
            ["icacls", str(folder), "/remove:d", who],
            capture_output=True,
            check=False,
            timeout=30,
        )


@pytest.mark.parametrize("depth", ["parent", "grandparent"])
@pytest.mark.parametrize("ancestor", ["a-file", "denied"])
def test_an_orphan_under_an_unreadable_ancestor_stays_reported(
    fx: Fixture, sleeper: int, ancestor: str, depth: str
) -> None:
    """The other side of the rule above: a not-found under an item that is there but cannot be
    listed (a file standing where the folder should be, or a folder this user may not list) is not
    confirmed gone, so the entry keeps being reported and the run exits 3. The "parent" depth was
    dropped as gone at 210c9cb278, which never listed the parent."""
    live_record(fx, sleeper, fx.primary)
    above = fx.root / "unreadable"
    gone = (
        above / "repo-deleted" if depth == "parent" else above / "deleted-parent" / "repo-deleted"
    )
    _write_orphan_ledger(fx, gone)
    if ancestor == "a-file":
        above.write_text("not a folder", encoding="utf-8")
        later = run(fx)
    else:
        above.mkdir()
        with _unlistable(above):
            later = run(fx)
    assert [o["path"] for o in later["orphansFromEarlierRuns"]] == [str(gone)], later
    why = later["orphansFromEarlierRuns"][0]["why"]
    # The listing step refused, not some other read on the way up.
    assert "not confirmed gone: Could not list the entries above the orphaned directory" in why, why
    assert later["_exit"] == 3


@pytest.mark.parametrize("where", ["claude-worktrees", "sibling"])
def test_an_orphan_under_a_linked_ancestor(fx: Fixture, sleeper: int, where: str) -> None:
    """The nearest item above the orphan that is there is a junction to an empty folder. A
    .claude/worktrees entry is the nightly removal's, which reads that state as ORPHANED, so it stays
    reported: red on engine c91761f75d, which cleared it the next run. A sibling under a linked folder
    (a junctioned D:\\Code, say) still clears once it is gone: red on engine 7c2e9aacd2, which kept it
    reported every run with nothing a human could clear."""
    if os.name != "nt":
        pytest.skip("a directory junction is a Windows construct")
    live_record(fx, sleeper, fx.primary)
    target = fx.root / "link-target"
    target.mkdir()
    linked = fx.root / "linked"
    if where == "claude-worktrees":
        linked = linked / ".claude" / "worktrees"
        linked.parent.mkdir(parents=True)
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(linked), str(target)],
        check=True,
        capture_output=True,
        timeout=60,
    )
    gone = linked / "repo-deleted"
    _write_orphan_ledger(fx, gone)
    later = run(fx)
    if where == "sibling":
        assert later["orphansFromEarlierRuns"] == [], later
        assert later["_exit"] == 0
        return
    assert [o["path"] for o in later["orphansFromEarlierRuns"]] == [str(gone)], later
    assert "is a link" in later["orphansFromEarlierRuns"][0]["why"], later
    assert later["_exit"] == 3


@pytest.mark.parametrize("shape", ["not-found-under-unlistable-parent", "unreadable-leftover"])
def test_an_end_state_it_cannot_confirm_is_not_counted_as_removed(
    fx: Fixture, sleeper: int, tmp_path: Path, shape: str
) -> None:
    """The -Apply end state read the directory with Test-Path. Two shapes, both red before the fix:

    * not found, under a parent this user may not list: Test-Path said false, so the tree counted as
      removed, on a reading the shared "gone" rule does not accept;
    * a leftover this user may not read, under that parent: Test-Path raised access denied, which
      this script's Stop preference made fatal, so the run ended with exit 1 and no JSON receipt
      after git had already run its removal.
    """
    live_record(fx, sleeper, fx.primary)
    leftover = fx.sibling("clean")
    _backdate(fx.primary, leftover, hours=100)
    who = ""
    shim: Path | None = None
    if shape == "unreadable-leftover":
        who = subprocess.run(
            ["whoami"], capture_output=True, text=True, check=False, timeout=30
        ).stdout.strip()
        assert who
        shim = _git_shim(
            tmp_path,
            "    & '{git}' @args\n"
            "    $code = $LASTEXITCODE\n"
            "    $left = [string]$args[-1]\n"
            "    [void][System.IO.Directory]::CreateDirectory($left)\n"
            f"    & icacls $left /deny '{who}:(RA,REA,RD)' | Out-Null\n"
            "    exit $code",
        )
    try:
        with _unlistable(fx.primary.parent):
            res = run(fx, "-Apply", "-Name", "clean", path_prepend=shim)
    finally:
        if shim is not None:
            subprocess.run(
                ["icacls", str(leftover), "/remove:d", who],
                capture_output=True,
                check=False,
                timeout=30,
            )

    d = by_leaf(res, "clean")
    assert d["Outcome"] == "orphaned", d
    assert "not confirmed gone" in d["OutcomeDetail"], d["OutcomeDetail"]
    assert d["BranchOutcome"] == "kept"
    assert "could not be confirmed" in d["BranchDetail"], "git exited 0: it is not a failed removal"
    assert res["counts"]["removed"] == 0
    assert res["_exit"] == 3
    assert "clean" in _git(fx.primary, "branch", "--list", "clean")

    # With the deny lifted the ledger settles it: a leftover stays reported, a gone tree clears.
    later = run(fx)
    expected = [str(leftover)] if shape == "unreadable-leftover" else []
    assert [o["path"].replace("/", "\\") for o in later["orphansFromEarlierRuns"]] == expected


def test_a_name_that_matches_nothing_does_not_exit_green(fx: Fixture, sleeper: int) -> None:
    """The operator asked for a specific destructive action and nothing was even considered."""
    live_record(fx, sleeper, fx.primary)
    res = run(fx, "-Apply", "-Name", "no-such-worktree")
    assert res["namedMisses"] == ["no-such-worktree"]
    assert res["counts"]["candidates"] == 0
    assert res["_exit"] == 2
    assert (
        "matched no PRUNABLE sibling" in run_text(fx, "-Apply", "-Name", "no-such-worktree").stdout
    )


def test_a_clean_run_prints_no_exit_code_line_at_all(fx: Fixture, sleeper: int) -> None:
    """Silence on a green run used to be structural, and the hoist makes it an invariant instead.

    Before, every exit-code line sat inside ``if ($exit -eq $EXIT_REFUSED)`` or its ``elseif``, so a
    run that exited 0 could not reach one. Now each line is keyed on its own condition and stays
    silent on 0 only because the sites that set those conditions also raise the code -- an
    unavailable fence sets 2, a ``-Name`` miss sets 2 or 1. That invariant is load-bearing and was
    asserted nowhere: every ``REFUSED:``/``FAILED:`` assertion in this file is a presence check.

    So this one checks absence. The positive control is in the same invocation: the run really does
    prune two worktrees and exit 0, which is what makes the absence mean "nothing to explain"
    rather than "the run did nothing".
    """
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)

    proc = run_text(fx, "-Apply")

    assert proc.returncode == 0, f"the control: this run must be green, got {proc.returncode}"
    assert "Done. removed 2, failed 0" in proc.stdout, "and it must really have pruned"
    for label in ("REFUSED:", "FAILED:", "ORPHANED:"):
        assert label not in proc.stdout, (
            f"a green run explained a code it did not exit with: {label}\n{proc.stdout}"
        )


def test_run_text_parsed_reports_the_scripts_own_exit_code(fx: Fixture) -> None:
    """The helper's own pin, because `-Command` silently collapses every non-zero code to 1.

    Without the trailing ``exit $LASTEXITCODE`` this returns 1 for a run that exited 2, and every
    ``assert returncode == 1`` written through the helper becomes unfalsifiable. ``-IdleHours -1``
    is the cheapest refusal in the script: it exits 2 from the preamble, before the fence is read
    or a candidate exists, so nothing else in the fixture can move the code.

    The control is the same refusal through ``run_text`` (``-File``), which has always propagated
    faithfully. Both must read 2; if only the ``-File`` one does, the clause has been dropped.
    """
    assert run_text(fx, "-IdleHours", "-1").returncode == 2, "the -File control must refuse with 2"
    assert run_text_parsed(fx, "-IdleHours", "-1").returncode == 2, (
        "-Command reported a different code than the script exited with"
    )


def test_the_name_miss_is_explained_on_the_run_that_reports_FAILED(
    fx: Fixture, sleeper: int
) -> None:
    """The exit-code line naming a ``-Name`` miss was keyed on 2, and the guard moves the run off 2.

    ``-Name clean,no-such-worktree`` is one instruction with two halves. The first half removes a
    worktree, so ``$removed`` is 1 and the miss reports ``$EXIT_FAILED`` rather than
    ``$EXIT_REFUSED`` -- which is right, and is the guard this file already pins for ``-ReapVenvs``
    in ``test_the_venv_refusal_is_explained_on_the_run_that_reports_FAILED``. But the line that
    names the miss AND its code sat inside ``if ($exit -eq $EXIT_REFUSED)``, so it went silent on
    exactly the run where the two halves of the report disagree. The operator saw ``Done. removed
    1`` in red with no exit-code line anywhere saying which half went wrong.

    TWO SURFACES, AND ONLY ONE WAS BROKEN. The unconditional yellow line in the decision table
    ("matched no PRUNABLE sibling worktree") always printed; it is asserted below as the control, so
    a failure here is attributable to the exit-code line and not to the miss having quietly stopped
    being detected. Same shape as the venv pair, where ``VENV REAP COULD NOT RUN`` is the control
    and ``FAILED: -ReapVenvs ...`` is the line under test.

    THE ``-File`` READING IS CARRIED AS A CONTROL, because this test is the one place in the file
    that departs from ``run_text``. Under ``-File`` the same two names arrive as the single value
    ``clean,no-such-worktree``, which matches nothing, removes nothing, and honestly exits 2 -- so
    the departure is doing real work rather than dressing up the same run.
    """
    live_record(fx, sleeper, fx.primary)

    control = run(fx, "-Apply", "-Name", "clean,no-such-worktree")
    assert control["namedMisses"] == ["clean,no-such-worktree"], (
        "-File collapses the array, so this invocation cannot reach the state under test"
    )
    assert control["counts"]["removed"] == 0
    assert control["_exit"] == 2, "nothing was removed, so 2 is honest here"
    assert fx.sibling("clean").exists(), "the control must leave the subject standing"

    proc = run_text_parsed(fx, "-Apply", "-Name", "clean,no-such-worktree")

    assert "Done. removed 1" in proc.stdout, (
        f"the removing half did not happen, so there is nothing to disagree with: {proc.stdout}"
    )
    assert not fx.sibling("clean").exists()
    assert proc.returncode == 1, (
        f"removed a worktree and reported exit {proc.returncode}; the -Name guard should report 1"
    )
    assert "matched no PRUNABLE sibling" in proc.stdout, "the refusing half must still be detected"
    assert "FAILED: -Name named no-such-worktree" in proc.stdout, (
        f"the run removed one worktree and refused half its instruction, and said which "
        f"nowhere in:\n{proc.stdout}"
    )


def test_the_fence_refusal_is_explained_on_a_run_that_reports_ORPHANED(
    fx: Fixture, sleeper: int
) -> None:
    """Same hole, same wrapper, reached without ``-Name``: any higher code silences the fence line.

    ``3`` outranks ``2``, so a run that finds a broken directory from an earlier pass AND cannot
    read the occupancy fence exits 3 -- and the line explaining that nothing was eligible, which is
    why the table is empty, used to disappear. The operator was told a directory is broken and
    nothing at all about the fence that made every candidate ineligible.

    The orphan half is built exactly as ``test_an_orphan_is_reported_by_every_later_run`` builds it,
    including its filesystem skip: an open handle can fail to block the removal, and a test that
    silently examined a healthy tree instead would pass for the wrong reason.

    AND THE LINE SAYS ``REFUSED`` ON A RUN THAT EXITS 3. That is the point rather than an
    oversight: the fence is worth 2, and the broken directory on disk is what makes the run a 3, so
    no line here prefixes the run's code. One that did would send the operator to fix the fence to
    clear a 3 the fence never set.
    """
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)

    blocker = (fx.sibling("gone") / "seed.txt").open("rb")
    try:
        first = run(fx, "-Apply", "-Name", "gone")
    finally:
        blocker.close()
    if by_leaf(first, "gone")["Outcome"] != "orphaned":
        pytest.skip("git removed the directory despite the open handle on this filesystem")

    # Now take the fence away. An empty registry is UNAVAILABLE, not "nobody is here" --
    # test_empty_registry_refuses_everything pins that on its own.
    for record in (fx.cfg / "sessions").glob("*.json"):
        record.unlink()

    later = run(fx)
    assert later["fence"]["available"] is False, "the fence must really be down"
    assert later["counts"]["orphansFromEarlierRuns"] == 1
    assert later["_exit"] == 3, "3 outranks 2, which is what takes the run out of the branch"

    # The human surface is a SECOND process, so read its own code rather than borrowing the JSON
    # run's. run_text goes through -File, which propagates faithfully. The script branches on $Json
    # in its preamble refusals, so equal codes are a reading here, not an assumption.
    proc = run_text(fx)
    assert proc.returncode == 3, "the text run must be in the same state as the JSON one"
    text = proc.stdout
    assert "ORPHANED director" in text, "the control: the tail block keyed on 3 still fires"
    assert "ORPHANED:" in text, "and so does its outcome line"
    assert "REFUSED: the occupancy fence was unavailable" in text, (
        f"nothing said why every candidate was ineligible:\n{text}"
    )


# --------------------------------------------------------------------------------------------------
# Coordination claims stranded by a removal (BACKLOG #345)
#
# A claim lives beside the SHARED object store, so it outlives the worktree that took it. Removing the
# worktree used to leave the claim file behind, and `claim.ps1 -Take` hard-blocks on any claim file that
# exists -- so the key became unclaimable by every future session until a human ran `-Release -Force`.
#
# The dangerous direction here is the FALSE POSITIVE, not the miss: releasing a claim held by a
# different, LIVING worktree hands its key away and invites the duplicate build the registry exists to
# stop. So the negative test below is the load-bearing one, and it carries a positive control in the
# same invocation to prove it did not pass by the run doing nothing at all.
# --------------------------------------------------------------------------------------------------


def _claims_dir(fx: Fixture) -> Path:
    """Where claim.ps1 puts claims: <git-common-dir>/mefor-coord/claims."""
    common = Path(
        subprocess.run(
            [
                "git",
                "-C",
                str(fx.primary),
                "rev-parse",
                "--path-format=absolute",
                "--git-common-dir",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    )
    d = common / "mefor-coord" / "claims"
    d.mkdir(parents=True, exist_ok=True)
    return d


def write_claim(fx: Fixture, key: str, worktree: Path | str, *, note: str = "work") -> Path:
    """Write a claim exactly as claim.ps1 does: folded filename, UTF-8 with NO BOM.

    The BOM matters -- claim.ps1 comments that the python-side gate reads these with
    ``encoding="utf-8"`` and a BOM makes ``json.loads`` raise, which would be swallowed into "not
    claimed" and silently disable the gate. A fixture that wrote one would be testing a file shape the
    real tool never produces.
    """
    safe = re.sub(r"[^a-z0-9._-]+", "-", key.strip().lower()).strip("-")
    f = _claims_dir(fx) / f"{safe}.json"
    f.write_bytes(
        json.dumps(
            {
                "key": key,
                "note": note,
                "branch": "some-branch",
                "worktree": str(worktree),
                "claimed": "2026-08-02T00:00:00.0000000+00:00",
            }
        ).encode("utf-8")
    )
    return f


def test_a_claim_held_by_a_pruned_worktree_is_released(fx: Fixture, sleeper: int) -> None:
    """The orphan this exists to remove.

    Written with BACKSLASHES, which is what `str(Path)` gives on Windows, while claim.ps1 records the
    forward-slash form from `git rev-parse --path-format=absolute`. Both must match the same worktree
    or the release silently does nothing -- a miss that would look exactly like success.
    """
    live_record(fx, sleeper, fx.primary)
    claim = write_claim(fx, "clean-work", fx.sibling("clean"), note="the pruned session's work")

    res = run(fx, "-Apply", "-IdleHours", "0")

    d = by_leaf(res, "clean")
    assert d["Outcome"] == "removed"
    assert d["ClaimsReleased"] == ["clean-work"]
    assert d["ClaimsUnreleased"] == []
    assert not claim.exists(), "the claim file outlived its worktree and now blocks the key forever"
    assert res["counts"]["claimsReleased"] == 1
    assert res["counts"]["claimsUnreleased"] == 0
    assert res["_exit"] == 0


def _ledger_paths(fx: Fixture) -> list[str]:
    """The paths in the orphan ledger, forward-slashed; ``[]`` when there is no ledger file."""
    ledger = fx.primary / ".git" / "prune-merged-orphans.json"
    if not ledger.exists():
        return []
    entries = json.loads(ledger.read_text(encoding="utf-8-sig"))
    return [str(e["path"]).replace("\\", "/") for e in entries]


def _fwd(path: Path) -> str:
    return str(path).replace("\\", "/")


def _held_claims(res: dict[str, Any]) -> list[tuple[str, str, str]]:
    """``(path, key, file name)`` for every claim named by ``ledger.heldForClaims``."""
    return [
        (_fwd(Path(h["path"])), c["key"], Path(c["file"]).name)
        for h in res["ledger"]["heldForClaims"]
        for c in h["claims"]
    ]


def test_an_unknown_end_state_keeps_the_claim_and_its_ledger_entry(
    fx: Fixture, sleeper: int
) -> None:
    """Red before this branch's ledger pass: once the tree read as gone the ledger dropped the
    entry, and the claim stayed with nothing reporting it. The pass releases no claim, ever; it keeps
    the entry and names the claim, on a dry run and under -Apply, for claim.ps1 to release."""
    live_record(fx, sleeper, fx.primary)
    clean = fx.sibling("clean")
    _backdate(fx.primary, clean, hours=100)
    claim = write_claim(fx, "clean-work", clean)
    living = write_claim(fx, "living-work", fx.sibling("dirty"))

    with _unlistable(fx.primary.parent):
        first = run(fx, "-Apply", "-Name", "clean")
        assert by_leaf(first, "clean")["Outcome"] == "orphaned"
        assert by_leaf(first, "clean")["ClaimsReleased"] == []
        assert claim.exists(), "an unknown end state released the claim"
        unconfirmed = run(fx, "-Apply")
        assert unconfirmed["counts"]["claimsReleased"] == 0
        assert claim.exists(), "a run that could not confirm the tree gone released the claim"
        assert _ledger_paths(fx) == [_fwd(clean)]

    named = [(_fwd(clean), "clean-work", claim.name)]
    preview = run(fx)
    assert preview["counts"]["claimsReleased"] == 0
    assert claim.exists(), "a dry run released a claim"
    assert _held_claims(preview) == named, "the dry run did not name the claim"
    assert _ledger_paths(fx) == [_fwd(clean)], "a dry run rewrote the ledger"

    confirmed = run(fx, "-Apply")
    assert claim.exists(), "the ledger pass released a claim"
    assert living.exists()
    assert confirmed["counts"]["claimsReleased"] == 0
    assert _held_claims(confirmed) == named
    assert _ledger_paths(fx) == [_fwd(clean)], "the entry went while a claim still names the tree"
    assert confirmed["_exit"] == 0

    claim.unlink()  # what claim.ps1 -Release -Force does once a seat has checked the holder is gone
    settled = run(fx, "-Apply")
    assert settled["ledger"]["heldForClaims"] == []
    assert _ledger_paths(fx) == []
    assert settled["_exit"] == 0


@pytest.mark.parametrize("claimed_by", ["this-machine", "another-pc", "unreadable-claim"])
def test_a_gone_entry_stays_in_the_ledger_while_a_claim_may_name_it(
    fx: Fixture, sleeper: int, claimed_by: str
) -> None:
    """The claim is named and never released, and the run's code is the one the claims alone earn:
    0, so another PC's claim cannot red every run, or 1 for an unreadable claim as before. Red before
    this branch: the ledger dropped the entry on the first -Apply."""
    live_record(fx, sleeper, fx.primary)
    tree = fx.sibling("deleted")
    _write_orphan_ledger(fx, tree)
    claim = write_claim(fx, "deleted-work", tree)
    if claimed_by == "another-pc":
        rec = json.loads(claim.read_bytes())
        rec["host"] = "OTHER-PC"
        claim.write_bytes(json.dumps(rec).encode("utf-8"))
    corrupt = _claims_dir(fx) / "corrupt.json"
    if claimed_by == "unreadable-claim":
        claim.unlink()
        corrupt.write_bytes(b"{not json at all")

    held = run(fx, "-Apply")
    assert held["counts"]["claimsReleased"] == 0
    assert _ledger_paths(fx) == [_fwd(tree)], "the entry went while a claim may still name it"
    assert [_fwd(Path(h["path"])) for h in held["ledger"]["heldForClaims"]] == [_fwd(tree)]
    if claimed_by == "unreadable-claim":
        assert "could not be read" in held["ledger"]["heldForClaims"][0]["why"]
        assert held["_exit"] == 1
        corrupt.unlink()
    else:
        assert claim.exists()
        assert _held_claims(held) == [(_fwd(tree), "deleted-work", claim.name)]
        assert held["_exit"] == 0
        claim.unlink()

    settled = run(fx, "-Apply")
    assert settled["ledger"]["heldForClaims"] == []
    assert _ledger_paths(fx) == []
    assert settled["_exit"] == 0


@pytest.mark.parametrize(
    ("host", "shown"),
    [("OTHER-PC", "OTHER-PC"), (None, "<no host>"), (42, "<unreadable host>")],
)
def test_the_held_entry_notice_names_the_host_and_prints_no_release_command(
    fx: Fixture, sleeper: int, host: object, shown: str
) -> None:
    """Red on 2d4ef04485: the notice printed one `claim.ps1 -Release '<key>' -Force` recipe for every
    held entry and no host, so it told the operator to force-release another PC's claim from here.
    Whether a claim can be released is claim.ps1's call, so the notice now prints no release command
    for any claim; it names the key, the file and the host, and points at claim.ps1 -List. The text
    and the receipt write the host the same way, a missing or non-string one included."""
    live_record(fx, sleeper, fx.primary)
    tree = fx.sibling("deleted")
    _write_orphan_ledger(fx, tree)
    claim = write_claim(fx, "deleted-work", tree)
    if host is not None:
        rec = json.loads(claim.read_bytes())
        rec["host"] = host
        claim.write_bytes(json.dumps(rec).encode("utf-8"))

    proc = run_text(fx)
    receipt = run(fx)

    assert claim.exists(), "the notice released a claim"
    text = proc.stdout
    start = text.find("ledger entr(ies) kept for a tree read as gone")
    assert start >= 0, text
    notice = text[start:]
    assert "-Release" not in notice, notice
    assert "-Force" not in notice, notice
    claim_lines = [ln for ln in notice.splitlines() if "claim 'deleted-work'" in ln]
    assert len(claim_lines) == 1, notice
    line = claim_lines[0]
    assert claim.name in line, line
    assert f"host {shown}:" in line, line
    assert "claim.ps1 -List" in line, line
    assert "leaves the ledger on the next -Apply once no claim names its tree" in notice, notice
    assert "could not be read in full stays" not in notice, notice
    held = receipt["ledger"]["heldForClaims"]
    assert [c["host"] for h in held for c in h["claims"]] == [shown], held


def test_the_held_entry_footer_for_an_unreadable_registry_does_not_promise_it_clears(
    fx: Fixture, sleeper: int
) -> None:
    """An entry held because a claim file could not be read was never named by a claim, so the
    footer must not say it clears once no claim names its tree; it says what holds it instead."""
    live_record(fx, sleeper, fx.primary)
    _write_orphan_ledger(fx, fx.sibling("deleted"))
    (_claims_dir(fx) / "corrupt.json").write_bytes(b"{not json at all")
    notice = run_text(fx).stdout
    start = notice.find("ledger entr(ies) kept for a tree read as gone")
    assert start >= 0, notice
    notice = notice[start:]
    assert "could not be read in full stays" in notice, notice
    assert "An entry a claim names" not in notice, notice
    assert "-Release" not in notice, notice


def test_a_gone_entry_with_no_claim_still_clears_on_apply(fx: Fixture, sleeper: int) -> None:
    """The control for the hold above: an entry with nothing to release is not kept."""
    live_record(fx, sleeper, fx.primary)
    _write_orphan_ledger(fx, fx.sibling("deleted"))
    other = write_claim(fx, "other-work", fx.sibling("dirty"))
    res = run(fx, "-Apply")
    assert _ledger_paths(fx) == []
    assert res["ledger"]["heldForClaims"] == []
    assert res["counts"]["claimsReleased"] == 0
    assert other.exists()
    assert res["_exit"] == 0


@pytest.mark.parametrize(("git_exit", "surface"), [(1, "json"), (0, "text"), (1, "text")])
def test_an_unknown_end_state_on_a_tree_git_still_lists_is_not_an_orphan(
    fx: Fixture, sleeper: int, tmp_path: Path, git_exit: int, surface: str
) -> None:
    """Red before the fix: it read ORPHANED and printed a recipe for moving a registered checkout
    aside. The run established only git's exit code, that git still lists the tree, and that the
    directory could not be read. A non-zero git exit keeps exit 3, because git may have deleted part
    of the tree before it failed; exit 0 reports 1. The text case with git exit 1 was red a second
    time on 2d4ef04485: exit 3 reached the closing line that says a directory is broken RIGHT NOW and
    points at a recipe the run never printed."""
    live_record(fx, sleeper, fx.primary)
    tree = fx.sibling("clean")
    _backdate(fx.primary, tree, hours=100)
    who = subprocess.run(
        ["whoami"], capture_output=True, text=True, check=False, timeout=30
    ).stdout.strip()
    assert who
    shim = _git_shim(
        tmp_path,
        "    $left = [string]$args[-1]\n"
        f"    & icacls $left /deny '{who}:(RA,REA,RD)' | Out-Null\n"
        f"    exit {git_exit}",
    )
    try:
        with _unlistable(fx.primary.parent):
            if surface == "json":
                res = run(fx, "-Apply", "-Name", "clean", path_prepend=shim)
            else:
                proc = run_text(fx, "-Apply", "-Name", "clean", path_prepend=shim)
    finally:
        subprocess.run(
            ["icacls", str(tree), "/remove:d", who],
            capture_output=True,
            check=False,
            timeout=30,
        )

    assert _ledger_paths(fx) == [], "a tree git still lists is not an orphan to remember"
    assert "clean" in _git(fx.primary, "branch", "--list", "clean")
    if surface == "json":
        d = by_leaf(res, "clean")
        assert d["Outcome"] == "unknown", d["OutcomeDetail"]
        assert d["OutcomeDetail"].startswith("END STATE UNKNOWN"), d["OutcomeDetail"]
        assert "still lists" in d["OutcomeDetail"], d["OutcomeDetail"]
        assert d["BranchOutcome"] == "kept"
        assert res["counts"]["orphaned"] == 0
        assert res["counts"]["failed"] == 1
        assert res["_exit"] == (3 if git_exit else 1)
    else:
        assert "END STATE UNKNOWN" in proc.stdout, proc.stdout
        for wrong in (
            "ORPHANED",
            "Move-Item",
            "FAILED (exit",
            "not a git repository",
            "RIGHT NOW",
            "recipe above",
        ):
            assert wrong not in proc.stdout, f"{wrong!r} in:\n{proc.stdout}"
        # The run's own closing line for this exit, saying what it established and to re-check.
        closing = [ln for ln in proc.stdout.splitlines() if "worktree(s) git still lists" in ln]
        assert len(closing) == 1, proc.stdout
        assert "1 worktree(s)" in closing[0], closing[0]
        assert "Re-check" in closing[0], closing[0]
        assert proc.returncode == (3 if git_exit else 1)


def test_the_orphan_closing_line_still_prints_for_a_real_orphan(fx: Fixture, sleeper: int) -> None:
    """The control for the case above: an orphan the ledger recorded, still on disk, takes the
    closing line and its recipe, and no unknown-end-state line."""
    live_record(fx, sleeper, fx.primary)
    kept = fx.root / "kept" / "repo-kept"
    kept.mkdir(parents=True)
    _write_orphan_ledger(fx, kept)
    proc = run_text(fx)
    assert "RIGHT NOW" in proc.stdout, proc.stdout
    assert "Move-Item" in proc.stdout, proc.stdout
    assert "worktree(s) git still lists" not in proc.stdout, proc.stdout
    assert proc.returncode == 3


def test_a_claim_from_ANOTHER_machine_is_never_reaped_with_the_tree(
    fx: Fixture, sleeper: int
) -> None:
    """docs/COORD-SHARED-ROOT.md: on a shared registry two PCs can each have a tree at one path.

    Removing THIS machine's tree ends nothing on the other PC, so its claim must survive. The legacy
    record beside it has no ``host``, which means this machine, and is the positive control: released
    in the same run, so the survivor did not pass by the sweep doing nothing.
    """
    live_record(fx, sleeper, fx.primary)
    other = write_claim(fx, "other-pc-work", fx.sibling("clean"), note="that PC's work")
    rec = json.loads(other.read_bytes())
    rec["host"] = "OTHER-PC"
    other.write_bytes(json.dumps(rec).encode("utf-8"))
    legacy = write_claim(fx, "legacy-work", fx.sibling("clean"))

    res = run(fx, "-Apply", "-IdleHours", "0")

    d = by_leaf(res, "clean")
    assert d["Outcome"] == "removed"
    assert d["ClaimsReleased"] == ["legacy-work"]
    assert other.exists(), "a removal here reaped another machine's live claim"
    assert not legacy.exists()


def test_a_claim_held_by_a_LIVING_worktree_is_never_released(fx: Fixture, sleeper: int) -> None:
    """The false positive, which is worse than the bug being fixed.

    `dirty` is never pruned (it has modified files), so its claim must survive a run that removes two
    OTHER worktrees. Asserting only "the file still exists" would pass against a script that released
    nothing at all, so this carries `clean`'s release as the positive control in the same invocation.
    """
    live_record(fx, sleeper, fx.primary)
    survivor = write_claim(fx, "dirty-work", fx.sibling("dirty"), note="someone is mid-build")
    control = write_claim(fx, "clean-work", fx.sibling("clean"))

    res = run(fx, "-Apply", "-IdleHours", "0")

    assert by_leaf(res, "dirty")["Decision"] == "SKIP"
    assert survivor.exists(), "a live session's claim was handed to whoever asks for it next"
    assert json.loads(survivor.read_text(encoding="utf-8"))["key"] == "dirty-work"
    # Positive control: the run DID release claims, so the survival above is a decision, not a no-op.
    assert not control.exists()
    assert res["counts"]["claimsReleased"] == 1


def test_a_claim_naming_a_PREFIX_of_the_pruned_path_is_not_released(
    fx: Fixture, sleeper: int
) -> None:
    """Anti-substring control. `<primary>` is a strict prefix of `<primary>-clean`.

    A `StartsWith` or leaf-name match would release the PRIMARY checkout's claim while pruning a
    sibling -- and the primary is where the operator is sitting. Full normalised equality is the only
    match that cannot do this.
    """
    live_record(fx, sleeper, fx.primary)
    primary_claim = write_claim(fx, "primary-work", fx.primary, note="held by the primary checkout")
    control = write_claim(fx, "clean-work", fx.sibling("clean"))

    res = run(fx, "-Apply", "-IdleHours", "0")

    assert primary_claim.exists(), "pruning a sibling released the PRIMARY checkout's claim"
    assert not control.exists()
    assert res["counts"]["claimsReleased"] == 1


def test_a_dry_run_releases_no_claim(fx: Fixture, sleeper: int) -> None:
    """A preview that mutates the shared registry is not a preview.

    The anti-vacuity half matters as much as the assertion: `clean` must come back PRUNE, or this
    passes for free on a run that had no candidates.
    """
    live_record(fx, sleeper, fx.primary)
    claim = write_claim(fx, "clean-work", fx.sibling("clean"))

    res = run(fx, "-IdleHours", "0")  # no -Apply

    assert by_leaf(res, "clean")["Decision"] == "PRUNE", "nothing would have been removed anyway"
    assert claim.exists()
    assert res["counts"]["claimsReleased"] == 0
    assert fx.sibling("clean").exists()


def test_an_unreadable_claim_is_reported_not_silently_swept(fx: Fixture, sleeper: int) -> None:
    """A claim we cannot parse might name this worktree, so we can neither clear it nor ignore it.

    Reporting it is the whole point: a `continue` here would let the receipt describe a clean sweep it
    never made, leaving a permanently-blocked key that nothing mentions again. It must also move the
    exit code -- the condition is exactly the orphan this feature removes.

    It is counted ONCE PER RUN, not once per removal. This run removes two worktrees (`clean` and
    `gone`) and each consults the same claims directory; the first version of this attributed the
    corrupt file to every removal and reported 2 for one blocked key. An unreadable claim belongs to no
    worktree by definition -- not being able to read it is exactly not knowing whose it is.
    """
    live_record(fx, sleeper, fx.primary)
    bad = _claims_dir(fx) / "corrupt.json"
    bad.write_bytes(b"{not json at all")

    res = run(fx, "-Apply", "-IdleHours", "0")

    assert res["counts"]["removed"] == 2, "two removals must both have consulted the registry"
    assert by_leaf(res, "clean")["Outcome"] == "removed", "the run must still have acted"
    assert res["counts"]["claimsUnreadable"] == 1
    assert [u["file"] for u in res["claims"]["unreadable"]] == ["corrupt.json"]
    assert res["claims"]["scanned"] is True
    # Not attributed to a decision: we never learned whose it was.
    assert by_leaf(res, "clean")["ClaimsUnreleased"] == []
    assert by_leaf(res, "gone")["ClaimsUnreleased"] == []
    assert bad.exists(), "an unparseable claim must not be deleted on a guess"
    assert res["_exit"] != 0, "a key left permanently blocked is not a successful prune"


def test_an_unreadable_claim_reds_a_DRY_RUN_too(fx: Fixture, sleeper: int) -> None:
    """The receipt is the surface CI reads, and it exits before the human summary is printed.

    An exit-code decision made after the -Json branch would be reached only on the text path, so the
    receipt would carry exitCode 0 over a key nothing can claim. A dry run finds the same condition
    because the condition belongs to the registry, not to any removal.
    """
    live_record(fx, sleeper, fx.primary)
    (_claims_dir(fx) / "corrupt.json").write_bytes(b"{not json at all")

    res = run(fx, "-IdleHours", "0")  # no -Apply

    assert by_leaf(res, "clean")["Decision"] == "PRUNE", "anti-vacuity: the run had real candidates"
    assert res["counts"]["removed"] == 0
    assert res["counts"]["claimsUnreadable"] == 1
    assert res["_exit"] != 0, "the JSON receipt reported a clean run over an unclaimable key"


def test_the_human_summary_reports_released_claims(fx: Fixture, sleeper: int) -> None:
    """The text surface is separate from the receipt and can lie on its own."""
    live_record(fx, sleeper, fx.primary)
    write_claim(fx, "clean-work", fx.sibling("clean"))

    proc = run_text(fx, "-Apply", "-IdleHours", "0")

    assert "released claim 'clean-work'" in proc.stdout
    assert "claims: 1 released" in proc.stdout


def test_the_summary_stays_silent_when_no_claim_was_involved(fx: Fixture, sleeper: int) -> None:
    """A standing `claims: 0 released` on every run trains the eye to skip the line."""
    live_record(fx, sleeper, fx.primary)
    proc = run_text(fx, "-Apply", "-IdleHours", "0")
    assert "claims:" not in proc.stdout


def test_an_absent_registry_reports_NOT_SCANNED_rather_than_clean(
    fx: Fixture, sleeper: int
) -> None:
    """`unreadable: []` next to `released: 0` reads exactly like a registry checked and found tidy.

    A repo that has never used claim.ps1 has no claims directory at all, so the survey does not run.
    Without `scanned` there is no field distinguishing "read it, nothing wrong" from "never looked" --
    the silent-instrument shape this whole item is about, reintroduced in the receipt.
    """
    live_record(fx, sleeper, fx.primary)
    # Deliberately do NOT call _claims_dir(): it creates the directory as a side effect.
    res = run(fx, "-Apply", "-IdleHours", "0")

    assert res["counts"]["removed"] == 2, "anti-vacuity: the run really did prune"
    assert res["claims"]["scanned"] is False
    assert res["claims"]["unreadable"] == []
    assert res["counts"]["claimsReleased"] == 0
    assert res["_exit"] == 0, "an absent registry is not an error, just an unknown"


def test_an_empty_registry_reports_SCANNED(fx: Fixture, sleeper: int) -> None:
    """The other half of the pair -- without it, `scanned` could be hardcoded false and still pass."""
    live_record(fx, sleeper, fx.primary)
    _claims_dir(fx)  # exists, but holds nothing

    res = run(fx, "-Apply", "-IdleHours", "0")

    assert res["claims"]["scanned"] is True
    assert res["claims"]["unreadable"] == []


# --------------------------------------------------------------------------------------------------
# Signal 2 reads the reflog by CONTENT, not by mtime
#
# MEASURED 2026-08-18 on the real repository: a `git gc` rewrote every reflog in place and left 48 of
# 50 worktree `logs/HEAD` files carrying the IDENTICAL mtime, to the second, while their contents were
# days older. Signal 2 took the newest mtime, so one gc made the entire repository read "recently
# active" for the next 36 hours -- 11 of 14 candidates were vetoed on that basis alone and the tool
# removed nothing.
#
# The pair that matters is the first two tests below. Reading the entry instead of the mtime is only
# correct if it still SEES a real session, so the gc test is worthless without the one directly after
# it, which proves the signal was narrowed rather than deleted.
# --------------------------------------------------------------------------------------------------


def _reflog(worktree: Path) -> Path:
    return _gitdir(worktree) / "logs" / "HEAD"


def _set_mtime(path: Path, when: float) -> None:
    os.utime(path, (when, when))


def test_a_gc_touching_every_reflog_does_not_veto(fx: Fixture, sleeper: int) -> None:
    """The bug, reproduced: a write that appends NOTHING must not read as activity."""
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    assert by_leaf(run(fx), "clean")["Decision"] == "PRUNE", "control: released before the gc"

    # Exactly what `git gc` does to a reflog it expires: same bytes, new mtime.
    before = _reflog(fx.sibling("clean")).read_bytes()
    _set_mtime(_reflog(fx.sibling("clean")), time.time())
    assert _reflog(fx.sibling("clean")).read_bytes() == before, "the fixture must change no content"

    res = run(fx)
    assert by_leaf(res, "clean")["Decision"] == "PRUNE", by_leaf(res, "clean")["Reason"]
    assert by_leaf(res, "gone")["Decision"] == "PRUNE", "anti-vacuity: the pass still prunes"


def test_a_fresh_reflog_entry_vetoes_even_when_every_mtime_is_old(
    fx: Fixture, sleeper: int
) -> None:
    """The other direction, and the one that stops the fix from being a deletion of signal 2.

    A session that ran a real git command appended an entry stamped now. Here every mtime says the
    worktree is 100 hours idle and ONLY the reflog's content says otherwise -- so a script that had
    simply stopped reading `logs/HEAD` would prune a worktree somebody is working in, and pass the
    gc test above while doing it.
    """
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    assert by_leaf(run(fx), "clean")["Decision"] == "PRUNE", "control: released before the entry"

    log = _reflog(fx.sibling("clean"))
    _age_reflog(_gitdir(fx.sibling("clean")), time.time())  # the entry says: used just now
    _set_mtime(log, time.time() - 100 * 3600)  # ...while every timestamp still says old

    res = run(fx)
    d = by_leaf(res, "clean")
    assert d["Decision"] == "SKIP"
    assert d["Reason"].startswith("recently active")
    assert by_leaf(res, "gone")["Decision"] == "PRUNE", "anti-vacuity: the pass still prunes"


def test_an_unparseable_reflog_falls_back_to_the_mtime_and_keeps_vetoing(
    fx: Fixture, sleeper: int
) -> None:
    """A shape this does not recognise is a reason to keep vetoing, never a reason to stop.

    A parse failure that returned "no signal" would make an unreadable reflog the QUIETEST possible
    state -- the one input that removes a worktree instead of protecting it.
    """
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    assert by_leaf(run(fx), "clean")["Decision"] == "PRUNE", "control: released before the damage"

    log = _reflog(fx.sibling("clean"))
    log.write_text("this line is not a reflog entry\n", encoding="utf-8")
    _set_mtime(log, time.time())

    res = run(fx)
    d = by_leaf(res, "clean")
    assert d["Decision"] == "SKIP"
    assert d["Reason"].startswith("recently active")
    assert by_leaf(res, "gone")["Decision"] == "PRUNE", "anti-vacuity: the pass still prunes"


def test_an_empty_reflog_contributes_nothing_rather_than_its_mtime(
    fx: Fixture, sleeper: int
) -> None:
    """Every entry expired: the reflog holds no evidence either way, and the six mtimes still speak.

    Reading its mtime here would reinstate the bug on the OLDEST worktrees in the repository -- the
    ones whose entries a gc has already expired, which are exactly the ones most likely to be
    prunable.
    """
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)
    _backdate(fx.primary, fx.sibling("clean"), hours=100)

    log = _reflog(fx.sibling("clean"))
    log.write_text("", encoding="utf-8")
    _set_mtime(log, time.time())

    res = run(fx)
    assert by_leaf(res, "clean")["Decision"] == "PRUNE", by_leaf(res, "clean")["Reason"]
    assert by_leaf(res, "gone")["Decision"] == "PRUNE", "anti-vacuity: the pass still prunes"


# --- REPORT-ONLY rows (BACKLOG #1294) -------------------------------------------------------------
# The population this script must never remove was previously invisible to every line of its report:
# not a candidate, not an `excluded` row, absent from the JSON. An operator had to assemble the list
# by hand. These cover the reporting path and, more importantly, that it stays a REPORTING path.


def test_a_report_only_tree_with_a_freshly_written_working_tree_is_withheld(
    fx: Fixture, sleeper: int
) -> None:
    """BACKLOG #5603. The report pass reads the working tree too, so a tree whose git metadata is idle
    but whose folder was just written is withheld rather than suggested."""
    live_record(fx, sleeper, fx.primary)
    nested = fx.primary / ".claude" / "worktrees" / "nested"
    _backdate(fx.primary, nested, hours=100)
    res = run(fx)
    # Positive control: idle in both readings, it is reported in the default window.
    assert "nested" in {r["leaf"] for r in res["reportOnly"]}, res["reportOnly"]

    os.utime(nested, None)
    res = run(fx)
    assert "nested" not in {r["leaf"] for r in res["reportOnly"]}
    assert res["counts"]["reportOnlyHeld"] >= 1


def test_a_nested_claude_worktree_is_reported_but_never_a_candidate(
    readonly_fx: Fixture, sleeper: int
) -> None:
    """`.claude/worktrees/nested` must appear in reportOnly and never in candidates.

    The two halves are separately load-bearing. Appearing in `reportOnly` is the whole feature --
    before it, the tree was indistinguishable from one the script had never seen. Staying out of
    `candidates` is the safety property the exclusion exists for, and a reporting feature that
    quietly widened the candidate set would be the exact regression this file's header warns about.
    """
    live_record(readonly_fx, sleeper, readonly_fx.primary, "cafe0002-0000")
    res = run(readonly_fx, "-IdleHours", "0")

    assert "nested" not in {c["Leaf"] for c in res["candidates"]}
    assert "nested" in {r["leaf"] for r in res["reportOnly"]}


def test_report_only_rows_are_never_removed_by_apply(readonly_fx: Fixture, sleeper: int) -> None:
    """-Apply must not act on a reported row. This is the property the whole section rests on."""
    live_record(readonly_fx, sleeper, readonly_fx.primary, "cafe0003-0000")
    res = run(readonly_fx, "-IdleHours", "0", "-Apply")

    reported = {r["path"] for r in res["reportOnly"]}
    assert reported, "nothing was reported, so this asserts nothing -- fixture regression"
    # Every reported path must still be a registered worktree afterwards.
    for path in reported:
        assert Path(path).exists(), f"-Apply removed a REPORT-ONLY worktree: {path}"


def test_a_detached_tree_held_by_no_other_ref_is_withheld_not_reported(
    fx: Fixture, sleeper: int
) -> None:
    """The one case that must never be suggested, and the reason the content test was rewritten.

    `git worktree remove` does NOT delete a branch, so a tree ON A BRANCH keeps its commits through
    the ref and is safe to suggest whatever its merge state. A DETACHED tree is rung 3 of the
    recoverability ladder: once the tree is gone its commits are reachable from nothing and survive
    only until something collects them. So a detached tip that no other ref contains is withheld --
    and it is precisely the tree that looks most finished, being clean and idle.
    """
    live_record(fx, sleeper, fx.primary)
    lone = fx.primary.parent / "detached-unique"
    _add_worktree(fx.primary, lone, "tmp-unique")
    _commit(lone, "only-here.txt", "exists nowhere else")
    tip = _head(lone)
    # Drop the only ref that holds it, leaving the worktree detached at an unreferenced commit.
    _git(lone, "checkout", "--detach", "HEAD")
    _git(fx.primary, "branch", "-D", "tmp-unique")
    _backdate(fx.primary, lone, 200.0)

    # -IdleHours 0, not 1. The fixture's other worktrees are created seconds ago, so at 1 they are all
    # withheld as recently-active and reportOnly comes back EMPTY -- which made every absence
    # assertion below vacuous. The positive control caught exactly that.
    res = run(fx, "-IdleHours", "0")

    # POSITIVE CONTROL FIRST, and it is not decoration. Every other assertion here is of the form
    # "this tree is ABSENT from reportOnly", which is trivially satisfied when reportOnly is empty --
    # so with the feature fully broken this test passed. Measured: neutering the collection reddened
    # the sibling tests and left this one green. Assert the list is populated before reading anything
    # from its absence.
    assert res["reportOnly"], (
        "reportOnly is empty, so the absence assertions below prove nothing -- "
        "either the fixture stopped producing report-only trees or the feature is broken"
    )

    assert tip not in {r.get("safety", "") for r in res["reportOnly"]}
    assert str(lone) not in {r["path"] for r in res["reportOnly"]}, (
        "a detached worktree whose commits exist in no other ref was suggested for removal"
    )
    assert res["counts"]["reportOnlyHeld"] >= 1


def test_a_worktree_holding_a_coordination_claim_is_never_reported(
    fx: Fixture, sleeper: int
) -> None:
    """The commands the report emits are plain `git worktree remove`, which does NOT release claims.

    This script's own -Apply path releases them (``Remove-ClaimsHeldBy``, BACKLOG #345). The reported
    commands do not, so a reported row whose tree holds a claim hands the operator a command that
    strands it -- and a stranded claim is worse than an orphaned worktree, because ``claim.ps1
    -Release`` is worktree-scoped and nobody can release it once the holder is gone. Measured
    2026-08-19: 19 of 28 live claims were already orphaned exactly that way.
    """
    live_record(fx, sleeper, fx.primary)
    nested = fx.primary / ".claude" / "worktrees" / "nested"

    before = run(fx, "-IdleHours", "0")
    assert "nested" in {r["leaf"] for r in before["reportOnly"]}, (
        "fixture regression: 'nested' must be reported BEFORE the claim, or this proves nothing"
    )

    # Derive the common dir, never type `.git/...`: in a worktree `.git` is a FILE, so the bare form
    # resolves against the wrong place and the claim would be written where nothing reads it -- which
    # looks exactly like the feature working.
    common = Path(
        _git(fx.primary, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    )
    claims = common / "mefor-coord" / "claims"
    claims.mkdir(parents=True, exist_ok=True)
    (claims / "9999.json").write_text(
        json.dumps({"key": "9999", "worktree": str(nested).replace("\\", "/"), "note": "held"}),
        encoding="utf-8",
    )

    after = run(fx, "-IdleHours", "0")
    assert "nested" not in {r["leaf"] for r in after["reportOnly"]}, (
        "a worktree holding a coordination claim was suggested for removal"
    )
    assert after["counts"]["reportOnlyHeld"] > before["counts"]["reportOnlyHeld"]


# --------------------------------------------------------------------------------------------------
# -ReapVenvs: the REPORT-ONLY venv pass
#
# A `.venv` is rebuildable state and a worktree is not, so the two have different blast radii. The
# script fences the cheaper loss with the ENTIRE worktree conjunction plus two more (C2 rebuildable,
# C9 unowned) and provides NO deletion path at all -- these tests are the guard on both halves.
#
# EVERY CONJUNCT GETS A PLANTED CANDIDATE THAT SATISFIES ALL THE OTHERS AND IS STOPPED ONLY BY IT.
# A row that fails two conjuncts proves nothing about either: the verdict would survive deleting the
# one under test. ``_plant_venv_tree`` exists to make the single-variable shape the default, and
# every test below carries ``reap-aa11bb`` as a POSITIVE CONTROL in the SAME invocation -- without
# it, a run that refused for an unrelated reason satisfies every "was not reapable" assertion for
# free.
# --------------------------------------------------------------------------------------------------

_VENV_CFG_BYTES = 4096
_VENV_PKG_BYTES = 1024
# What a correctly-walked `.venv` weighs in these fixtures: the top-level file plus one nested two
# directories down, so a size walk that forgot -Recurse reports 4096 and fails rather than passing.
_VENV_TOTAL_BYTES = _VENV_CFG_BYTES + _VENV_PKG_BYTES


def _plant_venv_tree(
    fx: Fixture,
    slug: str,
    *,
    lock_name: str | None = "constraints.lock",
    idle_hours: float = 500.0,
    transcript_hours: float | None = 500.0,
    project_dir: str | None = None,
    with_venv: bool = True,
) -> Path:
    """A nested worktree carrying a venv that satisfies every conjunct, unless told otherwise.

    NESTED under the primary, at ``.claude/worktrees/<slug>``, for two reasons. It is the population
    the venv pass reaches and ``-Apply`` never will, so planting here exercises that reach. And it
    leaves the sibling decision table -- which several other tests assert exactly -- untouched.

    The branch is cut from the primary's HEAD, which IS ``origin/main`` in this fixture, so C8 passes
    by construction ("never used: 0 commits"). ``idle_hours`` backdates the private git metadata for
    C7; ``transcript_hours`` writes and backdates a ``*.jsonl`` for C9. ``transcript_hours=None``
    writes no transcript at all, which is C9's "found nothing" arm rather than a fresh one.
    """
    path = fx.primary / ".claude" / "worktrees" / slug
    _add_worktree(fx.primary, path, slug)

    if with_venv:
        venv = path / ".venv"
        (venv / "Lib" / "site-packages").mkdir(parents=True)
        (venv / "pyvenv.cfg").write_bytes(b"c" * _VENV_CFG_BYTES)
        (venv / "Lib" / "site-packages" / "mod.py").write_bytes(b"m" * _VENV_PKG_BYTES)
    if lock_name:
        (path / lock_name).write_text("pinned==1.0\n", encoding="utf-8")

    if transcript_hours is not None:
        # A project directory's name is the session's encoded cwd, and the script globs it as
        # `*<id>*` -- so the slug's own six-hex token is what has to appear in it.
        d = fx.cfg / "projects" / (project_dir or f"C--fixture-worktrees-{slug}")
        d.mkdir(parents=True, exist_ok=True)
        f = d / "1c0ffee0-0000-4000-8000-000000000001.jsonl"
        f.write_text('{"type":"user"}\n', encoding="utf-8")
        when = time.time() - transcript_hours * 3600
        os.utime(f, (when, when))

    # LAST: `worktree add` and the writes above both move the metadata this backdates.
    _backdate(fx.primary, path, hours=idle_hours)
    return path


def venv_row(res: dict[str, Any], slug: str) -> dict[str, Any]:
    reap = res["venvReap"]
    assert reap is not None, "-ReapVenvs produced no venvReap object at all"
    assert reap["ran"], f"the venv pass did not run: {reap['cannotRun']}"
    hits: list[dict[str, Any]] = [r for r in reap["rows"] if r["leaf"] == slug]
    assert hits, f"{slug} was not a venv candidate; got {[r['leaf'] for r in reap['rows']]}"
    return hits[0]


def assert_control_is_reapable(res: dict[str, Any]) -> None:
    """The positive control, asserted in every SKIP test in this block."""
    ctl = venv_row(res, "reap-aa11bb")
    assert ctl["verdict"] == "REAPABLE", (
        f"the control was not reapable ({ctl['stoppedBy']}: {ctl['stoppedDetail']}), so this "
        "invocation could not have cleared anything and the SKIP under test proves nothing"
    )


def plant_control(fx: Fixture) -> Path:
    return _plant_venv_tree(fx, "reap-aa11bb")


def only_failing(row: dict[str, Any]) -> list[str]:
    return [c["id"] for c in row["conjuncts"] if c["verdict"] == "FAIL"]


def test_a_venv_satisfying_every_conjunct_is_reported_reapable(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "reap-aa11bb")
    assert row["verdict"] == "REAPABLE"
    assert row["stoppedBy"] == ""
    # Every conjunct's verdict, not only the failures: a row reporting just what said no cannot be
    # told from one where the rest were never asked.
    assert [c["id"] for c in row["conjuncts"]] == [f"C{n}" for n in range(1, 10)]
    assert {c["verdict"] for c in row["conjuncts"]} == {"PASS"}
    assert row["bytes"] == _VENV_TOTAL_BYTES
    assert res["venvReap"]["reapableBytes"] == _VENV_TOTAL_BYTES
    assert res["venvReap"]["reapable"] == 1


def test_c1_a_worktree_without_a_venv_is_not_a_candidate(fx: Fixture, sleeper: int) -> None:
    """C1 is the population gate, so its failure is ABSENCE from the table, not a SKIP row."""
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    _plant_venv_tree(fx, "novenv-bb22cc", with_venv=False)

    res = run(fx, "-ReapVenvs")
    assert "novenv-bb22cc" not in {r["leaf"] for r in res["venvReap"]["rows"]}
    assert_control_is_reapable(res)


def test_c2_uv_lock_is_not_constraints_lock(fx: Fixture, sleeper: int) -> None:
    """The rebuild predicate is `constraints.lock`, which is what new.ps1 installs from.

    `uv.lock` sits right beside it, is also a real lockfile, and is read by no install in this repo.
    A predicate on it is green here and measures something else -- so this plants `uv.lock` ALONE
    and requires the tree to be held.
    """
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    _plant_venv_tree(fx, "uvonly-cc33dd", lock_name="uv.lock")

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "uvonly-cc33dd")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C2 rebuildable"
    assert "constraints.lock" in row["stoppedDetail"]
    assert only_failing(row) == ["C2"], (
        "C2 must be the ONLY failing conjunct, or deleting it would not change this verdict"
    )
    assert_control_is_reapable(res)


def test_c3_an_unavailable_fence_stops_the_whole_pass(fx: Fixture) -> None:
    """No session record at all: the fence could not look, so nothing may be cleared.

    No positive control is possible here, by design -- the refusal is run-wide. The decision, the
    reason and the exit code are asserted instead.
    """
    plant_control(fx)
    res = run(fx, "-ReapVenvs")
    assert res["venvReap"]["ran"] is False
    assert any(c.startswith("C3") for c in res["venvReap"]["cannotRun"])
    assert res["venvReap"]["rows"] == []
    assert res["_exit"] == 2, "a reading that could not be taken must not exit green"


def test_c4_a_git_locked_worktree_is_held(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    victim = _plant_venv_tree(fx, "locked-dd44ee")
    _git(fx.primary, "worktree", "lock", "--reason", "in use by a bench run", str(victim))

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "locked-dd44ee")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C4 unlocked"
    assert "in use by a bench run" in row["stoppedDetail"]
    assert only_failing(row) == ["C4"]
    assert_control_is_reapable(res)


def test_c5_a_live_session_in_the_tree_holds_its_venv(fx: Fixture, sleeper: int) -> None:
    plant_control(fx)
    victim = _plant_venv_tree(fx, "busy-ee55ff")
    live_record(fx, sleeper, victim, "beef0001-1111")

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "busy-ee55ff")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C5 unoccupied"
    # LIVE explicitly. A STALE record would also produce a SKIP, under some other conjunct, and this
    # test would then be green while proving nothing about the fence.
    assert "[LIVE]" in row["stoppedDetail"]
    assert only_failing(row) == ["C5"]
    assert_control_is_reapable(res)


def test_c6_an_untracked_file_holds_the_venv(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    victim = _plant_venv_tree(fx, "messy-ff6600")
    (victim / "brand_new_module.py").write_text("# never committed anywhere\n", encoding="utf-8")
    # Old untracked work: C7 reads the working tree too (BACKLOG #5603), so a fresh write would also
    # fail C7 and the row would no longer isolate C6.
    _backdate(fx.primary, victim, hours=500.0)

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "messy-ff6600")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C6 clean"
    assert "untracked" in row["stoppedDetail"]
    assert only_failing(row) == ["C6"]
    assert_control_is_reapable(res)


def test_c7_a_freshly_written_working_tree_holds_the_venv(fx: Fixture, sleeper: int) -> None:
    """BACKLOG #5603. C7 reads the working tree too: the git metadata here is 500 h idle."""
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    victim = _plant_venv_tree(fx, "wrote-0b0b0b")
    os.utime(victim, None)  # the tree's own folder, as a file created and deleted there leaves it

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "wrote-0b0b0b")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C7 idle"
    assert row["stoppedDetail"].startswith("the working tree was written"), row
    assert only_failing(row) == ["C7"]
    assert_control_is_reapable(res)


def test_c7_recent_git_metadata_holds_the_venv(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    # The working tree 500 h idle and only the git metadata fresh, so the git reading alone holds it:
    # its pair, test_c7_a_freshly_written_working_tree_holds_the_venv, isolates the other reading.
    victim = _plant_venv_tree(fx, "fresh-006611")
    os.utime(_gitdir(victim) / "HEAD", None)

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "fresh-006611")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C7 idle"
    assert row["stoppedDetail"].startswith("git metadata was touched"), row
    assert "inside the 72 h window" in row["stoppedDetail"]
    assert only_failing(row) == ["C7"]
    assert_control_is_reapable(res)


def test_c8_an_unmerged_branch_holds_the_venv(fx: Fixture, sleeper: int) -> None:
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    victim = _plant_venv_tree(fx, "ahead-117722")
    _commit(victim, "ahead.txt", "unique work")
    _backdate(fx.primary, victim, hours=500.0)  # the commit re-stamped the metadata C7 reads

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "ahead-117722")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C8 merged"
    assert "no merge signal" in row["stoppedDetail"]
    assert only_failing(row) == ["C8"]
    assert_control_is_reapable(res)


def test_c9_a_recent_transcript_holds_the_venv(fx: Fixture, sleeper: int) -> None:
    """The measured case: nine idle venvs of about 8.0 GB whose owner wrote 4.4h before the sweep.

    Every other conjunct clears this tree. C7 cannot see the owner at all -- that session was
    writing from somewhere else -- so without C9 the venv reads as abandoned.
    """
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    _plant_venv_tree(fx, "owned-228833", transcript_hours=4.4)

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "owned-228833")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C9 unowned"
    assert "wrote a transcript 4.4" in row["stoppedDetail"]
    assert only_failing(row) == ["C9"]
    assert row["sessionIds"] == ["228833"]
    assert_control_is_reapable(res)


def test_c9_no_transcript_found_is_a_skip_not_a_clearance(fx: Fixture, sleeper: int) -> None:
    """Absence of a transcript is not proof of death, so it must hold the venv, not release it."""
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    _plant_venv_tree(fx, "silent-339944", transcript_hours=None)

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "silent-339944")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C9 unowned"
    assert "no transcript found is not proof the session is gone" in row["stoppedDetail"]
    # The denominators travel with the verdict, so a reader can see the search really ran.
    assert "matched 0 of" in row["stoppedDetail"]
    assert only_failing(row) == ["C9"]
    assert_control_is_reapable(res)


def test_c9_no_session_id_in_the_name_is_a_skip_too(fx: Fixture, sleeper: int) -> None:
    """`agent-a050617fac2865a9d` carries no six-hex token, so its owner is UNKNOWN.

    Unknown is not absent. This is the second of C9's two empty answers and it has to SKIP as
    firmly as the first, because an unparsed name is a fence that could not look at all.
    """
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    _plant_venv_tree(fx, "agent-a050617fac2865a9d", transcript_hours=None)

    res = run(fx, "-ReapVenvs")
    row = venv_row(res, "agent-a050617fac2865a9d")
    assert row["verdict"] == "SKIP"
    assert row["stoppedBy"] == "C9 unowned"
    assert "no session id could be parsed" in row["stoppedDetail"]
    assert row["sessionIds"] == []
    assert only_failing(row) == ["C9"]
    assert_control_is_reapable(res)


def test_c9_an_absent_transcript_store_refuses_the_whole_pass(fx: Fixture, sleeper: int) -> None:
    """No projects/ directory anywhere: C9 can never clear anybody, so nothing may be reported."""
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    shutil.rmtree(fx.cfg / "projects")

    res = run(fx, "-ReapVenvs")
    assert res["venvReap"]["ran"] is False
    assert any("projects/" in c for c in res["venvReap"]["cannotRun"])
    assert res["venvReap"]["rows"] == []
    assert res["_exit"] == 2


def test_a_refused_venv_pass_that_removed_a_worktree_is_FAILED_not_REFUSED(
    fx: Fixture, sleeper: int
) -> None:
    """Exit 2 is this script's own "nothing was removed", so a run that pruned must not claim it.

    The venv pass computes its verdict BEFORE the apply loop and used to set the refusal code from
    there -- where ``$removed`` does not exist yet, so the guard the ``-Name`` path has always
    carried could not be applied. ``-ReapVenvs -Apply`` could therefore remove worktrees and still
    exit 2, which is the code an automated caller reads as "safe, nothing happened".

    THE REFUSAL CAUSE IS C9's ABSENT TRANSCRIPT STORE, NOT ``-IdleHours 0``. The fence stays
    available and the activity window stays armed, so the removing half and the refusing half move
    independently; one flag doing both jobs would make this a single-variable test of nothing.

    THE CONTROL IS ``test_c9_an_absent_transcript_store_refuses_the_whole_pass`` -- the same refusal
    on a dry run, still exiting 2. So a 1 here comes from the removals, not from the refusal having
    quietly stopped happening.
    """
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    shutil.rmtree(fx.cfg / "projects")
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)

    res = run(fx, "-Apply", "-ReapVenvs")

    # Both halves, asserted in the SAME run. Either one alone says nothing about the join.
    assert res["venvReap"]["ran"] is False, "the venv pass was supposed to refuse"
    assert any("projects/" in c for c in res["venvReap"]["cannotRun"])
    assert res["counts"]["removed"] == 2, "nothing was removed, so exit 2 would have been honest"
    assert not fx.sibling("clean").exists()

    assert res["_exit"] == 1, (
        f"removed {res['counts']['removed']} worktree(s) and reported exit {res['_exit']}; "
        "2 is documented as REFUSED, which promises nothing was removed"
    )


def test_the_venv_refusal_is_explained_on_the_run_that_reports_FAILED(
    fx: Fixture, sleeper: int
) -> None:
    """The human surface is a separate surface and can go silent on its own.

    The line naming the venv refusal used to be nested under "if the code is 2", which is exactly
    the branch the guard above takes the run out of. An operator would then read ``Done. removed 2``
    in red with nothing anywhere saying which half of the run went wrong.
    """
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    shutil.rmtree(fx.cfg / "projects")
    _backdate(fx.primary, fx.sibling("clean"), hours=100)
    _backdate(fx.primary, fx.sibling("gone"), hours=100)

    proc = run_text(fx, "-Apply", "-ReapVenvs")
    assert proc.returncode == 1
    assert "Done. removed 2" in proc.stdout
    assert "VENV REAP COULD NOT RUN" in proc.stdout
    assert "FAILED: -ReapVenvs was asked for and could not answer" in proc.stdout


def test_idle_hours_zero_refuses_the_venv_pass(fx: Fixture, sleeper: int) -> None:
    """-IdleHours 0 empties BOTH idle windows, and an empty C9 window clears every tree.

    That is an inverted guard, not a narrowed one -- "older than 0 hours ago" is true of every
    transcript ever written -- so it refuses instead of merely declaring reduced assurance.
    """
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)

    res = run(fx, "-ReapVenvs", "-IdleHours", "0")
    assert res["venvReap"]["ran"] is False
    assert any("C7/C9" in c for c in res["venvReap"]["cannotRun"])
    assert res["_exit"] == 2


def test_nothing_reapable_and_could_not_run_do_not_print_the_same_thing(
    fx: Fixture, sleeper: int
) -> None:
    """The whole point of the receipt. Both produce an empty list; they must not read alike."""
    live_record(fx, sleeper, fx.primary)
    _plant_venv_tree(fx, "fresh-4a4a4a", idle_hours=0.0)  # a candidate, held by C7

    ran = run_text(fx, "-ReapVenvs").stdout
    assert "0 of 1 venv(s) reapable" in ran
    assert "COULD NOT RUN" not in ran

    shutil.rmtree(fx.cfg / "projects")
    refused = run_text(fx, "-ReapVenvs").stdout
    assert "VENV REAP COULD NOT RUN" in refused
    assert "This is NOT 'nothing is reapable'" in refused
    assert "venv(s) reapable" not in refused


def test_every_count_the_receipt_prints_carries_its_denominator(fx: Fixture, sleeper: int) -> None:
    """A bare zero cannot be told from a detector that never fired.

    The measured case this exists for: "462 of 462 process module lists read, 0 unreadable" did not
    survive re-measurement, which found 464 processes, 222 readable and 242 unreadable.
    """
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    _plant_venv_tree(fx, "fresh-5b5b5b", idle_hours=0.0)

    reap = run(fx, "-ReapVenvs")["venvReap"]
    # A numerator and a denominator for every population the pass inspects.
    assert reap["venvsFound"] == 2
    assert reap["worktreesExamined"] < reap["worktreesTotal"]  # the primary is never examined
    assert reap["reapable"] + reap["skipped"] == reap["venvsFound"]
    assert reap["configRootsWithProjects"] == 1
    assert reap["configRootsSeen"] == 1
    assert reap["configRootsUnreadable"] == 0
    assert len(reap["configRootsRead"]) == reap["configRootsWithProjects"]
    assert reap["projectDirsScanned"] >= 1
    assert reap["sizeWalkFaults"] == 0
    assert "SKIP" in reap["failsClosedToward"]

    text = run_text(fx, "-ReapVenvs").stdout
    assert "of 1 config root(s)" in text
    assert "1 of 2 venv(s) reapable" in text
    assert "1 of 2 skipped" in text
    assert "registered worktree(s)" in text


def test_the_receipt_names_the_conjunct_that_stopped_each_skip(fx: Fixture, sleeper: int) -> None:
    """A SKIP that does not say which conjunct stopped it is not actionable."""
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    _plant_venv_tree(fx, "uvonly-6c6c6c", lock_name="uv.lock")

    text = run_text(fx, "-ReapVenvs").stdout
    assert "SKIP - C2 rebuildable:" in text
    assert "stopped by C2 rebuildable: 1" in text
    assert "REAPABLE" in text


def test_there_is_no_venv_deletion_path_anywhere_in_the_script(fx: Fixture, sleeper: int) -> None:
    """-ReapVenvs deletes nothing, and -Apply does not change that.

    Asserted on the DISK, not on the report: a report saying REAPABLE beside a venv that is gone
    would be the exact defect this guard exists to make impossible. -Apply is included because the
    switch must not become destructive by being combined with the destructive one.
    """
    live_record(fx, sleeper, fx.primary)
    venv = plant_control(fx) / ".venv"

    res = run(fx, "-ReapVenvs", "-Apply")
    assert venv_row(res, "reap-aa11bb")["verdict"] == "REAPABLE"
    assert (venv / "pyvenv.cfg").exists(), "-ReapVenvs -Apply deleted a venv it only reported"
    assert (venv / "Lib" / "site-packages" / "mod.py").exists()

    # And the source carries no call that could. `Remove-Item` appears in this script for the orphan
    # ledger and for coordination claims; neither may ever be pointed at a venv path.
    src = SCRIPT.read_text(encoding="utf-8")
    for line in src.splitlines():
        if "Remove-Item" in line or "worktree remove" in line:
            assert ".venv" not in line and "VenvPath" not in line, (
                f"a removal call names a venv path: {line.strip()}"
            )


def test_venv_reap_is_null_when_it_was_not_asked_for(fx: Fixture, sleeper: int) -> None:
    """`null` is "not requested"; an object with `ran: false` is "requested and refused"."""
    live_record(fx, sleeper, fx.primary)
    plant_control(fx)
    assert run(fx)["venvReap"] is None


# --- One scan, and console progress (2026-12-04) ---------------------------------------------------
# run-daily-prune.ps1 -RemoveFinishedClaudeWorktrees used to run this script a second time with -Json
# for its list. It now passes -ReceiptPath to the one run and reads the list from there, so the file
# must hold the receipt -Json prints. The run prints `[progress] ` lines on stderr only, so -Json's
# stdout stays one parseable receipt.


def _run_raw(fx: Fixture, *extra: str, as_json: bool) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        _argv(fx, extra, config_root=fx.cfg, skip_gh=True, skip_fetch=True, as_json=as_json),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def test_the_receipt_file_holds_the_receipt_json_prints(fx: Fixture, sleeper: int) -> None:
    """-ReceiptPath writes the -Json receipt to the file, with -Json and without it, reportOnly rows
    included, and the human report on stdout still prints."""
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.primary / ".claude" / "worktrees" / "nested", hours=100)
    with_json = fx.root / "receipt-json.json"
    proc = _run_raw(fx, "-ReceiptPath", str(with_json), as_json=True)
    printed = json.loads(proc.stdout)
    written = json.loads(with_json.read_text(encoding="utf-8-sig"))
    assert written == printed
    assert "nested" in {r["leaf"] for r in written["reportOnly"]}, written["reportOnly"]

    human = fx.root / "receipt-human.json"
    text = _run_raw(fx, "-ReceiptPath", str(human), as_json=False)
    assert "REPORT-ONLY" in text.stdout, text.stdout
    from_human = json.loads(human.read_text(encoding="utf-8-sig"))
    # Two runs, so the activity ages differ; what was decided and listed must not.
    assert [r["path"] for r in from_human["reportOnly"]] == [
        r["path"] for r in printed["reportOnly"]
    ]
    assert [(c["Leaf"], c["Decision"]) for c in from_human["candidates"]] == [
        (c["Leaf"], c["Decision"]) for c in printed["candidates"]
    ]
    assert from_human["counts"] == printed["counts"]
    assert from_human["fence"]["idleHours"] == printed["fence"]["idleHours"]
    assert from_human["exitCode"] == text.returncode


def test_a_preamble_refusal_writes_its_receipt_too(fx: Fixture) -> None:
    """A refusal before any scan leaves a receipt with no fence, which the runner reads as no list."""
    receipt = fx.root / "refused.json"
    proc = _run_raw(fx, "-IdleHours", "-1", "-ReceiptPath", str(receipt), as_json=False)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    written = json.loads(receipt.read_text(encoding="utf-8-sig"))
    assert written["exitCode"] == 2
    assert "fence" not in written


def test_progress_goes_to_stderr_and_json_stays_parseable(fx: Fixture, sleeper: int) -> None:
    """Each phase says when it starts and ends with the elapsed time, and the report-only pass ends
    with its count; none of it reaches stdout, so -Json still prints one receipt."""
    live_record(fx, sleeper, fx.primary)
    proc = _run_raw(fx, as_json=True)
    receipt = json.loads(proc.stdout)
    progress = [line for line in proc.stderr.splitlines() if line.startswith("[progress] ")]
    assert progress, proc.stderr
    assert all(re.search(r" \(\+\d+\.\d s\)$", line) for line in progress), progress
    joined = "\n".join(progress)
    total = len(_git(fx.primary, "worktree", "list", "--porcelain").split("\nworktree "))
    for needle in (
        "[progress] prune-merged: started (mode DRYRUN",
        "[progress] prune-merged: decision pass: started, ",
        f"[progress] prune-merged: decision pass: done, checked {receipt['counts']['candidates']} "
        f"of {receipt['counts']['candidates']}",
        "[progress] prune-merged: report-only pass: started, ",
        f"[progress] prune-merged: report-only pass: done, checked {total} of {total} ",
        f"[progress] prune-merged: done, exit {proc.returncode}",
    ):
        assert needle in joined, f"{needle!r} not in:\n{joined}"
    assert "[progress]" not in proc.stdout


def test_progress_names_each_tree_the_apply_loop_handles(fx: Fixture, sleeper: int) -> None:
    """One line per tree the apply loop handles, with its outcome, and the loop's start and end."""
    live_record(fx, sleeper, fx.primary)
    proc = _run_raw(fx, "-Apply", "-IdleHours", "0", as_json=False)
    assert re.search(
        r"^\[progress\] prune-merged: apply: started, \d+ prunable", proc.stderr, re.MULTILINE
    ), proc.stderr
    assert re.search(
        r"^\[progress\] prune-merged: apply: removed repo-clean \[clean\] \(\d+ of \d+\)",
        proc.stderr,
        re.MULTILINE,
    ), proc.stderr
    assert re.search(r"^\[progress\] prune-merged: apply: done, removed \d+", proc.stderr, re.M)
    assert not fx.sibling("clean").exists()


#: Replaces this process's stderr with a writer that throws on every write, and proves that it throws.
THROWING_STDERR = (
    "$__w = [System.IO.StreamWriter]::new([System.IO.MemoryStream]::new()); $__w.Dispose(); "
    "[Console]::SetError($__w); $__threw = $false; "
    "try { [Console]::Error.WriteLine('probe') } catch { $__threw = $true }; "
    "if (-not $__threw) { throw 'control: the replaced stderr did not throw' }"
)


def test_a_progress_write_that_throws_changes_neither_receipt_nor_exit_code(
    fx: Fixture, sleeper: int
) -> None:
    """Every progress write is guarded: run in a process whose stderr throws on every write, the
    script still writes its receipt and exits as the same run does with a working stderr."""
    live_record(fx, sleeper, fx.primary)
    _backdate(fx.primary, fx.primary / ".claude" / "worktrees" / "nested", hours=100)
    control_file = fx.root / "control.json"
    control = _run_raw(fx, "-ReceiptPath", str(control_file), as_json=False)
    expected = json.loads(control_file.read_text(encoding="utf-8-sig"))

    broken_file = fx.root / "broken.json"
    env = {
        **os.environ,
        "T_SCRIPT": str(SCRIPT),
        "T_REPO": str(fx.primary),
        "T_CFG": str(fx.cfg),
        "T_RECEIPT": str(broken_file),
    }
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"{THROWING_STDERR}; & $env:T_SCRIPT -RepoRoot $env:T_REPO -SkipFetch -SkipGh "
            "-ConfigRoot $env:T_CFG -ReceiptPath $env:T_RECEIPT; exit $LASTEXITCODE",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        env=env,
        check=False,
    )
    assert broken_file.is_file(), proc.stdout + proc.stderr
    got = json.loads(broken_file.read_text(encoding="utf-8-sig"))
    assert proc.returncode == control.returncode, proc.stdout + proc.stderr
    assert got["exitCode"] == expected["exitCode"]
    assert got["counts"] == expected["counts"]
    assert [r["path"] for r in got["reportOnly"]] == [r["path"] for r in expected["reportOnly"]]
    assert expected["reportOnly"], "anti-vacuity: the control listed nothing"


def test_a_positional_repo_root_still_binds_as_repo_root(readonly_fx: Fixture) -> None:
    """Positions 0 to 5 are explicit and match origin/main's: the first positional argument is -Name
    and the second -RepoRoot. Had -ReceiptPath taken -RepoRoot's position,
    `prune-merged.ps1 -Apply foo D:\\other` would have pruned the script's own checkout."""
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(SCRIPT),
            "-SkipFetch",
            "-SkipGh",
            "-Json",
            "-ConfigRoot",
            str(readonly_fx.cfg),
            "nomatch-xyz",
            str(readonly_fx.primary),
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    receipt = json.loads(proc.stdout)
    assert Path(receipt["repoRoot"]) == readonly_fx.primary, receipt["repoRoot"]
    assert receipt["namedMisses"] == ["nomatch-xyz"], receipt["namedMisses"]


def test_a_seventh_positional_argument_is_refused_at_binding(readonly_fx: Fixture) -> None:
    """-ReceiptPath is named-only. origin/main had six positional parameters and refused a seventh
    positional argument at binding; with -ReceiptPath implicitly positional that line would run and
    write the receipt to the stray path. The control proves the six positions themselves still bind."""
    stray = readonly_fx.root / "stray-receipt.json"
    six = [
        "nomatch-xyz",
        str(readonly_fx.primary),
        str(readonly_fx.cfg),
        "72",
        "5",
        "origin/main",
    ]
    base = ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(SCRIPT), "-SkipFetch", "-SkipGh"]

    control = subprocess.run(
        [*base, "-Json", *six],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    receipt = json.loads(control.stdout)
    assert Path(receipt["repoRoot"]) == readonly_fx.primary, receipt["repoRoot"]

    proc = subprocess.run(
        [*base, *six, str(stray)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert "positional parameter cannot be found" in proc.stderr, proc.stderr
    assert not stray.exists()


def test_a_failed_receipt_write_leaves_the_file_at_the_path_untouched(
    fx: Fixture, sleeper: int
) -> None:
    """The receipt goes to a temp file and is renamed onto the path; a failure removes only that temp
    file. A read-only file standing at the path refuses the rename, and must survive as it was: the
    old cleanup ran Remove-Item -Force on the caller's path and deleted it."""
    live_record(fx, sleeper, fx.primary)
    folder = fx.root / "receipts"
    folder.mkdir()
    existing = folder / "receipt.json"
    existing.write_text("not ours", encoding="utf-8")
    os.chmod(existing, stat.S_IREAD)
    try:
        proc = _run_raw(fx, "-ReceiptPath", str(existing), as_json=False)
        assert "could not write the receipt" in proc.stderr, proc.stderr
        assert existing.read_text(encoding="utf-8") == "not ours"
        assert sorted(p.name for p in folder.iterdir()) == ["receipt.json"], list(folder.iterdir())
    finally:
        os.chmod(existing, stat.S_IREAD | stat.S_IWRITE)
    # Control: a writable path takes the receipt, and leaves no temp file beside it.
    proc = _run_raw(fx, "-ReceiptPath", str(existing), as_json=False)
    assert json.loads(existing.read_text(encoding="utf-8-sig"))["exitCode"] == proc.returncode
    assert sorted(p.name for p in folder.iterdir()) == ["receipt.json"], list(folder.iterdir())


def test_a_receipt_that_cannot_be_built_keeps_the_exit_code() -> None:
    """The receipt is built after the removals, the ledger and $exit are settled, so a failure to build
    it must not turn the run's code into a crash's 1. Pinned on the source, since no fixture makes the
    construction throw: it sits in a try whose catch rethrows only under -Json (where the receipt is the
    output) and otherwise writes a note and no receipt, and the human path still ends `exit $exit`."""
    src = SCRIPT.read_text(encoding="utf-8")
    block = src[src.index("if ($Json -or $ReceiptPath) {") :]
    block = block[: block.index("# --- REPORT-ONLY rows")]
    assert re.search(r"\n    try \{\n    \$receipt = \[pscustomobject\]@\{", block), block[:400]
    catch = block[block.index("    catch {") :]
    assert catch.splitlines()[1].strip() == "if ($Json) { throw }", catch[:300]
    assert "the receipt could not be built, so none was written" in catch
    assert src.rstrip().endswith("exit $exit")


def test_the_report_pass_progress_interval_is_fifty() -> None:
    """A running count at least every 50 trees: the interval is one constant, read by every loop."""
    src = SCRIPT.read_text(encoding="utf-8")
    assert re.search(r"^\$PROGRESS_EVERY = 50$", src, re.MULTILINE)
    assert src.count("% $PROGRESS_EVERY -eq 0") >= 3


NESTED_INDEX_PROBE = (
    ". $env:T_OCC; "
    "$paths = @($env:T_PATHS | ConvertFrom-Json); "
    "$occ = [pscustomobject]@{ Worktrees = @($paths | ForEach-Object { [pscustomobject]@{ Path = $_ } }) }; "
    "$set = New-NestedWorktreeIndex -Occupancy $occ; "
    "$rows = foreach ($p in $paths) { [pscustomobject]@{ path = $p; "
    "slow = (@(Get-NestedWorktrees -Occupancy $occ -Path $p).Count -gt 0); "
    "fast = $(if ($null -eq $set) { $null } else { $set.Contains((ConvertTo-Norm $p)) }) } }; "
    "ConvertTo-Json -InputObject @{ isNull = ($null -eq $set); rows = @($rows) } -Depth 4"
)


@pytest.mark.parametrize(
    ("paths", "ascii"),
    [
        (
            [
                "C:\\r\\repo",
                "C:\\r\\repo\\.claude\\worktrees\\a",
                "C:\\r\\repo\\.claude\\worktrees\\a\\.claude\\worktrees\\b",
                "C:\\r\\repo-a",
                "C:\\r\\repo-ab",
                "C:/R/Repo-A/",
                "C:\\r\\repo-a\\inner",
                "\\\\host\\share\\x",
                "\\\\host\\share\\x\\y",
                "C:\\r\\other\\.claude\\worktrees\\lone",
            ],
            True,
        ),
        (["C:\\r\\repo", "C:\\r\\repo\\caf\u00e9", "C:\\r\\repo\\caf\u00e9\\n"], False),
    ],
    ids=["ascii", "non-ascii-falls-back"],
)
def test_the_nested_index_answers_as_get_nested_worktrees_does(
    paths: list[str], ascii: bool
) -> None:
    """New-NestedWorktreeIndex replaced a scan of every worktree per tree (40 s per pass on ~1,580
    worktrees) in the report-only pass. Its answer must be Get-NestedWorktrees's for every tree,
    prefix-sharing siblings, a duplicate spelling, a UNC path and a tree inside a nested one included;
    a list with a path that is not printable ASCII gets $null, so the caller asks the old way."""
    env = {
        **os.environ,
        "T_OCC": str(SCRIPT.parent.parent / "coord" / "occupancy.ps1"),
        "T_PATHS": json.dumps(paths),
    }
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", NESTED_INDEX_PROBE],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["isNull"] is (not ascii), out
    if ascii:
        for row in out["rows"]:
            assert row["fast"] == row["slow"], row
        # Anti-vacuity: both answers occur.
        assert {row["slow"] for row in out["rows"]} == {True, False}, out["rows"]
