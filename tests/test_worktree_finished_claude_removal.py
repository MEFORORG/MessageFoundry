# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The opt-in nightly removal of finished ``.claude/worktrees`` trees (owner request, 2026-11-05).

``prune-merged.ps1`` lists the trees under ``.claude/worktrees`` that look finished and removes none of
them, by design. ``run-daily-prune.ps1 -RemoveFinishedClaudeWorktrees`` acts on that list, as its one
prune run wrote it to ``-ReceiptPath``, through ``finished-worktree-removal.ps1``, which re-checks every
tree immediately before a plain
``git worktree remove``. These tests pin, at least:

* a dry run removes nothing and says what it would remove;
* a clean, idle, unlocked, unoccupied tree is removed, ignored files (a ``.venv``) and all, and its
  branch survives;
* a dirty, untracked-file, locked, recently-active, occupied, no-longer-registered, stranded-detached,
  protected or out-of-scope tree is REFUSED, with the reason, and left on disk;
* no removal command ever carries ``--force``;
* the runner takes its list from its one ``prune-merged.ps1`` run's receipt and logs every outcome;
* the re-checks, and their order, are the ones the helper's header lists.

Every test drives the real scripts against a synthetic repo under ``tmp_path``. The liveness fence reads
``$env:USERPROFILE\\.claude*\\sessions``, so each run points ``USERPROFILE`` at a fixture home holding one
DEAD record (an empty registry makes the fence unavailable, which refuses everything for the wrong
reason), and ``MEFOR_COORD_ROOT`` at a fixture coordination root, so no real claim is read.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests._dead_pid import never_live_pid
from tests.test_worktree_prune_merged import _backdate, _git

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts" / "worktree" / "finished-worktree-removal.ps1"
RUNNER = ROOT / "scripts" / "worktree" / "run-daily-prune.ps1"
INSTALLER = ROOT / "scripts" / "worktree" / "install-daily-prune.ps1"

pytestmark = [
    pytest.mark.skipif(
        shutil.which("pwsh") is None or os.name != "nt",
        reason="the liveness fence needs pwsh on Windows (Process.StartTime)",
    ),
    # A prune-merged.ps1 run plus the removal pass; the subprocess waits below are 300 s.
    pytest.mark.timeout(360),
]

# Trees the fixture builds under <primary>/.claude/worktrees.
FINISHED = ("clean", "venv")
UNSAFE = (
    "dirty",
    "untracked",
    "locked",
    "active",
    "touched",
    "occupied",
    "stranded",
    "flagged",
    "rewritten",
    "claimed",
    "cloned",
    "deepclone",
    "hiddenclone",
    "allocated",
    "dotenv",
)


class Fx:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.primary = root / "repo"
        self.home = root / "home"
        self.coord = root / "coord"
        self.sessions = self.home / ".claude" / "sessions"

    def tree(self, name: str) -> Path:
        return self.primary / ".claude" / "worktrees" / name

    def env(self, *, claudecode: bool = False) -> dict[str, str]:
        # Without the git config carriers the step refuses on, so an inherited one (git exports
        # GIT_CONFIG_PARAMETERS to a hook run under `git -c`) cannot fail every positive control.
        env = {k: v for k, v in os.environ.items() if not re.match(r"GIT_CONFIG(_|$)", k, re.I)}
        env["USERPROFILE"] = str(self.home)
        env["MEFOR_COORD_ROOT"] = str(self.coord)
        if claudecode:
            env["CLAUDECODE"] = "1"
        else:
            env.pop("CLAUDECODE", None)
        return env

    def registered(self) -> set[str]:
        out = _git(self.primary, "worktree", "list", "--porcelain")
        return {
            os.path.normcase(os.path.normpath(line[len("worktree ") :]))
            for line in out.splitlines()
            if line.startswith("worktree ")
        }

    def is_registered(self, p: Path) -> bool:
        return os.path.normcase(os.path.normpath(p)) in self.registered()


def _session(fx: Fx, pid: int, cwd: Path, sid: str) -> None:
    rec = {
        "pid": pid,
        "sessionId": sid,
        "cwd": str(cwd),
        "startedAt": int(time.time() * 1000),
        "version": "2.1.220",
        "kind": "interactive",
        "entrypoint": "claude-desktop",
    }
    (fx.sessions / f"{pid}.json").write_text(json.dumps(rec), encoding="utf-8")


def _age(primary: Path, tree: Path, hours: float) -> None:
    """Age the git metadata AND the working tree's top level, the two idle readings."""
    _backdate(primary, tree, hours)
    when = time.time() - hours * 3600
    for entry in (tree, *tree.iterdir()):
        os.utime(entry, (when, when))


@pytest.fixture
def fx(tmp_path: Path) -> Fx:
    f = Fx(tmp_path.resolve())
    origin = f.root / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True, capture_output=True)
    f.primary.mkdir()
    _git(f.primary, "init", "-q", "-b", "main")
    _git(f.primary, "config", "user.email", "t@example.invalid")
    _git(f.primary, "config", "user.name", "t")
    _git(f.primary, "remote", "add", "origin", str(origin))
    (f.primary / ".gitignore").write_text(
        ".venv/\nnode_modules/\n__pycache__/\n.env\n*.db\n/.claude/\n", encoding="utf-8"
    )
    (f.primary / "seed.txt").write_text("seed", encoding="utf-8")
    # One ADR on origin/main, so an allocation check has a file to match, and to mismatch.
    (f.primary / "docs" / "adr").mkdir(parents=True)
    (f.primary / "docs" / "adr" / "0001-seed.md").write_text("# seed\n", encoding="utf-8")
    _git(f.primary, "add", "--", ".gitignore", "seed.txt", "docs/adr/0001-seed.md")
    _git(f.primary, "commit", "-qm", "seed")
    _git(f.primary, "push", "-q", "origin", "main")
    _git(f.primary, "fetch", "-q", "origin")

    for name in (*FINISHED, *UNSAFE):
        _git(f.primary, "worktree", "add", "-q", "-b", name, str(f.tree(name)))

    venv = f.tree("venv") / ".venv"
    venv.mkdir()
    (venv / "pyvenv.cfg").write_text("home = nowhere\n", encoding="utf-8")
    # Regenerable caches deeper down: the allowlist covers these at any depth, so they do not refuse.
    (f.tree("venv") / "pkg" / "__pycache__").mkdir(parents=True)
    (f.tree("venv") / "pkg" / "__pycache__" / "m.pyc").write_bytes(b"\0")
    (f.tree("venv") / "ide" / "node_modules" / "left-pad").mkdir(parents=True)
    (f.tree("venv") / "ide" / "node_modules" / "left-pad" / "index.js").write_text("//\n", "utf-8")
    # An ignored file that is not a cache: the removal would delete it, so it refuses.
    (f.tree("dotenv") / ".env").write_text("MEFOR_X=1\n", encoding="utf-8")
    (f.tree("dirty") / "seed.txt").write_text("modified", encoding="utf-8")
    (f.tree("untracked") / "deep" / "er").mkdir(parents=True)
    (f.tree("untracked") / "deep" / "er" / "never_committed.py").write_text("#\n", encoding="utf-8")
    _git(f.primary, "worktree", "lock", "--reason", "in use by a bench run", str(f.tree("locked")))

    # Detached, with a commit no ref holds: removing it would strand that commit.
    stranded = f.tree("stranded")
    _git(stranded, "checkout", "-q", "--detach")
    (stranded / "lone.txt").write_text("only here", encoding="utf-8")
    _git(stranded, "add", "--", "lone.txt")
    _git(stranded, "commit", "-qm", "lone")
    _git(f.primary, "branch", "-q", "-D", "stranded")

    # An edit git status cannot see: the file is flagged skip-worktree first.
    flagged = f.tree("flagged")
    _git(flagged, "update-index", "--skip-worktree", "seed.txt")
    (flagged / "seed.txt").write_text("edited under a flag", encoding="utf-8")

    # Back on its branch, with a commit made while detached that only the tree's own HEAD reflog holds.
    rewritten = f.tree("rewritten")
    _git(rewritten, "checkout", "-q", "--detach")
    (rewritten / "gone.txt").write_text("detached work", encoding="utf-8")
    _git(rewritten, "add", "--", "gone.txt")
    _git(rewritten, "commit", "-qm", "detached work")
    _git(rewritten, "checkout", "-q", "rewritten")

    # An amend on the branch: the old commit is held by the branch's own reflog, which survives the
    # removal, so it must NOT refuse. Built in a FINISHED tree so the positive control carries it.
    clean = f.tree("clean")
    (clean / "amended.txt").write_text("v1", encoding="utf-8")
    _git(clean, "add", "--", "amended.txt")
    _git(clean, "commit", "-qm", "v1")
    _git(clean, "commit", "-q", "--amend", "-m", "v1 amended")

    # A git clone inside an ignored .venv/src, where pip puts an editable install.
    clone = f.tree("cloned") / ".venv" / "src" / "pkg"
    clone.mkdir(parents=True)
    _git(clone, "init", "-q")
    # Deeper than the old one-level look reached: a clone two levels inside a nested node_modules.
    deep = f.tree("deepclone") / "ide" / "node_modules" / "pkg" / "vendor" / "lib"
    deep.mkdir(parents=True)
    _git(deep, "init", "-q")
    # A checkout under an ignored .claude/, where git status lists nothing at all.
    hidden = f.tree("hiddenclone") / ".claude" / "worktrees" / "inner"
    hidden.mkdir(parents=True)
    _git(hidden, "init", "-q")

    for name in (*FINISHED, *UNSAFE):
        if name == "touched":
            # Git metadata idle, but the working tree written just now.
            _backdate(f.primary, f.tree(name), 200, working_tree=False)
        elif name != "active":
            _age(f.primary, f.tree(name), 200)

    f.sessions.mkdir(parents=True)
    (f.coord / "claims").mkdir(parents=True)
    claim = {"key": "row-1", "worktree": str(f.tree("claimed"))}
    (f.coord / "claims" / "row-1.json").write_text(json.dumps(claim), encoding="utf-8")
    # An ADR number allocated in the tree, whose file is not on origin/main.
    (f.coord / "alloc" / "adr").mkdir(parents=True)
    alloc = {"number": "9999", "kind": "adr", "title": "t", "worktree": str(f.tree("allocated"))}
    (f.coord / "alloc" / "adr" / "9999.json").write_text(json.dumps(alloc), encoding="utf-8")
    # One readable DEAD record outside the repo, so the fence is available and vetoes nothing.
    _session(f, never_live_pid(), f.root, "dead0000-0000")
    return f


@pytest.fixture
def sleeper() -> Iterator[int]:
    """A pid that is LIVE for the fence. Function-scoped so its start time matches ``startedAt``."""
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


def remove(
    fx: Fx,
    paths: list[Path],
    *,
    apply: bool,
    idle_hours: str = "72",
    protect: list[Path] | None = None,
    prelude: str = "",
    env_extra: dict[str, str | None] | None = None,
    stop_at: str = "",
) -> dict[str, dict[str, Any]]:
    """Call Invoke-FinishedWorktreeRemoval directly, keyed by tree name.

    Inputs travel as environment JSON, never spliced into the command text, so no path needs quoting.
    ``prelude`` runs after the helper is dot-sourced, so a test can stand a function in for git.
    ``env_extra`` sets a variable, or removes it where the value is None. ``stop_at`` is a PowerShell
    expression passed as -StopAt (a fixed literal from the test, not data).
    """
    env = fx.env()
    for key, value in (env_extra or {}).items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    env["T_PRIMARY"] = str(fx.primary)
    env["T_PATHS"] = json.dumps([str(p) for p in paths])
    env["T_PROTECT"] = json.dumps([str(p) for p in protect or []])
    command = (
        f". '{HELPER}'; {prelude}; "
        "$r = Invoke-FinishedWorktreeRemoval -Primary $env:T_PRIMARY "
        "-Paths @($env:T_PATHS | ConvertFrom-Json) -Protect @($env:T_PROTECT | ConvertFrom-Json) "
        f"-IdleHours {idle_hours} -Apply:${'true' if apply else 'false'}"
        f"{f' -StopAt {stop_at}' if stop_at else ''}; "
        "ConvertTo-Json -InputObject @($r) -Depth 4"
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=300,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    rows: list[dict[str, Any]] = json.loads(proc.stdout)
    assert len(rows) == len(paths), f"one row per path expected: {rows}"
    return {Path(r["Path"]).name: r for r in rows}


def test_dry_run_removes_nothing_and_reports_what_it_would(fx: Fx) -> None:
    rows = remove(fx, [fx.tree(n) for n in FINISHED], apply=False)
    for name in FINISHED:
        assert rows[name]["Outcome"] == "WOULD-REMOVE", rows[name]
        assert fx.tree(name).is_dir()
        assert fx.is_registered(fx.tree(name))


def test_apply_removes_a_finished_tree_and_keeps_its_branch(fx: Fx) -> None:
    rows = remove(fx, [fx.tree(n) for n in FINISHED], apply=True)
    for name in FINISHED:
        assert rows[name]["Outcome"] == "REMOVED", rows[name]
        assert not fx.tree(name).exists()
        assert not fx.is_registered(fx.tree(name))
        # `git worktree remove` deletes no branch, so the commits stay reachable.
        _git(fx.primary, "rev-parse", "--verify", "-q", f"refs/heads/{name}")


def test_apply_refuses_every_unsafe_tree_and_leaves_it(fx: Fx, sleeper: int) -> None:
    _session(fx, sleeper, fx.tree("occupied"), "live0000-0000")
    gone = fx.tree("gone")
    _git(fx.primary, "worktree", "add", "-q", "-b", "gone", str(gone))
    _git(fx.primary, "worktree", "remove", str(gone))
    outside = fx.root / "repo-sibling"
    _git(fx.primary, "worktree", "add", "-q", "-b", "sibling", str(outside))
    _backdate(fx.primary, outside, 200)

    trees = [fx.tree(n) for n in UNSAFE] + [gone, outside, fx.tree("clean")]
    rows = remove(fx, trees, apply=True, protect=[fx.tree("clean")])

    expected = {
        "dirty": r"dirty: 1 uncommitted tracked change",
        "untracked": r"1 untracked file\(s\) present",
        "locked": r"locked: in use by a bench run",
        "active": r"recently active: git metadata",
        "touched": r"recently active: the working tree was written",
        "flagged": r"1 file\(s\) flagged skip-worktree",
        "rewritten": r"1 commit\(s\) held only by its HEAD reflog",
        "claimed": r"a coordination claim names it",
        "occupied": r"occupied: live0000 LIVE",
        "stranded": r"1 commit\(s\) held only by its HEAD reflog",
        "cloned": r"a nested git checkout at \.venv/src/pkg/\.git",
        "deepclone": r"a nested git checkout at ide/node_modules/pkg/vendor/lib/\.git",
        # The ignored-entry check runs first and lists .claude/ itself; the nested walk would also refuse.
        "hiddenclone": r"ignored entr\(ies\) that are not a regenerable cache.*!! \.claude/",
        "dotenv": r"1 ignored entr\(ies\) that are not a regenerable cache.*!! \.env",
        "allocated": r"owns allocation\(s\) not provably on origin/main \(adr #9999\)",
        "gone": r"no longer a registered worktree",
        "repo-sibling": r"outside \.claude/worktrees",
        "clean": r"executing from",
    }
    for name, pattern in expected.items():
        assert rows[name]["Outcome"] == "REFUSED", rows[name]
        assert re.search(pattern, rows[name]["Reason"]), rows[name]
    for p in trees:
        if p != gone:
            assert p.is_dir(), f"a refused tree was touched: {p}"
            assert fx.is_registered(p)


def test_a_live_process_that_started_long_before_its_session_registered_occupies(
    fx: Fx, sleeper: int
) -> None:
    """Vault BACKLOG #2985, added item 4 (item 9 carried to the nightly). The registry's default skew
    reads a record as STALE, which vetoes nothing, when its live process started more than 15 minutes
    before the session registered: a long-running process that starts a new session does that. Red
    before the fix: the tree went. The prelude stands a Get-Process in that dates the sleeper two hours
    back, so the record's startedAt is now and still a real registration, never a future one."""
    tree = fx.tree("clean")
    _session(fx, sleeper, tree, "late2222-0000")
    prelude = (
        "function Get-Process { [CmdletBinding()] param([int]$Id) "
        "$p = Microsoft.PowerShell.Management\\Get-Process -Id $Id -ErrorAction SilentlyContinue; "
        f"if ($p -and $Id -eq {sleeper}) {{ [pscustomobject]@{{ Id = $Id; StartTime = (Get-Date).AddHours(-2) }} }} "
        "else { $p } }"
    )
    rows = remove(fx, [tree], apply=True, prelude=prelude)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "occupied: late2222 LIVE" in rows["clean"]["Reason"], rows["clean"]
    assert tree.is_dir() and fx.is_registered(tree)

    # Control: without that record, the same pass removes the tree.
    (fx.sessions / f"{sleeper}.json").unlink()
    rows = remove(fx, [tree], apply=True, prelude=prelude)
    assert rows["clean"]["Outcome"] == "REMOVED", rows["clean"]
    assert not tree.exists()


@pytest.mark.parametrize("idle", ["6", "0", "([double]::NaN)", "([double]::PositiveInfinity)"])
def test_a_window_under_the_floor_or_not_a_number_refuses_everything(fx: Fx, idle: str) -> None:
    """NaN compares false both ways, so a `-lt` guard alone would wave it through."""
    rows = remove(fx, [fx.tree("clean")], apply=True, idle_hours=idle)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "floor" in rows["clean"]["Reason"]
    assert fx.tree("clean").is_dir()


def test_no_removal_command_carries_force(fx: Fx) -> None:
    # The command is built before any re-check, so a floor refusal (no git reads) still carries it.
    rows = remove(fx, [fx.tree(n) for n in (*FINISHED, *UNSAFE)], apply=False, idle_hours="6")
    for r in rows.values():
        assert "worktree remove" in r["Command"]
        assert not re.search(r"\s(--force|-f)\b", r["Command"]), r
    # And in the source: no `worktree remove` invocation in any of the three scripts names a force flag.
    # Comments are stripped first, block and line, because the headers say "never --force" in prose.
    for script in (HELPER, RUNNER, INSTALLER):
        source = re.sub(r"<#.*?#>", "", script.read_text(encoding="utf-8"), flags=re.DOTALL)
        hits = 0
        for line in source.splitlines():
            code = line.split("#", 1)[0]
            if "worktree remove" in code:
                hits += 1
                assert not re.search(r"(--force|\s-f\b)", code), f"{script.name}: {line}"
        if script == HELPER:
            assert hits >= 1, (
                "the instrument found no removal call in the helper -- it is reading nothing"
            )


def test_the_helper_prints_progress_on_stderr_and_keeps_its_rows_on_stdout(fx: Fx) -> None:
    """A start and an end line with the elapsed time, and one line per tree decided, on stderr only:
    the rows, which ``remove`` parses from stdout, are the function's only output."""
    env = {
        **fx.env(),
        "T_PRIMARY": str(fx.primary),
        "T_PATHS": json.dumps([str(fx.tree("clean")), str(fx.tree("dirty"))]),
    }
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f". '{HELPER}'; $r = Invoke-FinishedWorktreeRemoval -Primary $env:T_PRIMARY "
            "-Paths @($env:T_PATHS | ConvertFrom-Json) -IdleHours 72; "
            "ConvertTo-Json -InputObject @($r) -Depth 4",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    rows = json.loads(proc.stdout)
    assert [r["Outcome"] for r in rows] == ["WOULD-REMOVE", "REFUSED"], rows
    progress = [line for line in proc.stderr.splitlines() if line.startswith("[progress] ")]
    assert all(re.search(r" \(\+\d+\.\d s\)$", line) for line in progress), progress
    head = "[progress] finished-worktree-removal: "
    assert progress[0].startswith(f"{head}started, 2 tree(s) to re-check, mode DRYRUN"), progress
    assert progress[1].startswith(f"{head}WOULD-REMOVE {fx.tree('clean')} (1 of 2) -- "), progress
    assert progress[2].startswith(
        f"{head}REFUSED {fx.tree('dirty')} (2 of 2) -- not clean: dirty: "
    ), progress
    assert progress[3].startswith(f"{head}done, decided 2 of 2 (WOULD-REMOVE 1, REFUSED 1)"), (
        progress
    )
    assert len(progress) == 4, progress


def test_the_re_checks_and_their_order_are_unchanged() -> None:
    """The progress and speed work of 2026-12-04 changed no re-check. Pinned on the source, in order:
    the first pass (Get-FinishedWorktreeRefusal) and the late pass immediately before the removal
    (Invoke-OneRemoval), as the header lists them. The behaviour of each is pinned by the tests above."""
    src = HELPER.read_text(encoding="utf-8")

    def body(name: str) -> str:
        start = src.index(f"function {name}")
        end = src.find("\nfunction ", start + 1)
        return src[start : end if end != -1 else len(src)]

    first = re.findall(
        r"(Get-TreeRootRefusal|Test-ClaudeManagedPath|Get-RepoWorktrees|\.Locked|\.Prunable"
        r"|Get-ContentRefusal|Get-OwnershipRefusal|Get-FenceRefusal)",
        body("Get-FinishedWorktreeRefusal"),
    )
    assert first == [
        "Get-TreeRootRefusal",
        "Test-ClaudeManagedPath",
        "Get-RepoWorktrees",
        ".Locked",
        ".Prunable",
        ".Prunable",
        "Get-ContentRefusal",
        "Get-OwnershipRefusal",
        "Get-FenceRefusal",
    ], first
    late = re.findall(
        r"^\s*if \(-not \$late\) \{ \$late = (Get-\w+)", body("Invoke-OneRemoval"), re.M
    )
    assert re.search(
        r"^\s*\$late = Get-TreeRootRefusal \$path -Late$", body("Invoke-OneRemoval"), re.M
    )
    assert late == [
        "Get-OwnershipRefusal",
        "Get-TreeRootRefusal",
        "Get-ContentRefusal",
        "Get-FenceRefusal",
        "Get-TreeRootRefusal",
    ], late
    # Each pass reads the worktree list and the fence fresh, never from the list the runner passed.
    assert "Get-WorktreeOccupancy -Repo $Primary" in body("Get-FenceRefusal")
    assert "-Worktrees" not in body("Get-FenceRefusal")


def run_runner(
    fx: Fx,
    log_dir: Path,
    *args: str,
    claudecode: bool = False,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(RUNNER),
            "-RepoRoot",
            str(fx.primary),
            "-LogDir",
            str(log_dir),
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=300,
        env={**fx.env(claudecode=claudecode), **(env_extra or {})},
        check=False,
    )


def run_logged(fx: Fx, log_dir: Path, *args: str, claudecode: bool = False) -> tuple[int, str]:
    proc = run_runner(fx, log_dir, *args, claudecode=claudecode)
    logs = sorted(log_dir.glob("prune-*.log"))
    assert logs, f"no log written (exit {proc.returncode}): {proc.stderr}"
    return proc.returncode, logs[-1].read_text(encoding="utf-8")


def _outcome(log: str, outcome: str, tree: Path) -> bool:
    norm = str(tree).replace("\\", "/").lower()
    return any(
        line.strip().startswith(outcome) and norm in line.replace("\\", "/").lower()
        for line in log.splitlines()
    )


def test_runner_without_the_switch_does_not_touch_claude_worktrees(fx: Fx, tmp_path: Path) -> None:
    _, log = run_logged(fx, tmp_path / "logs-off", "-Apply")
    assert "finished .claude/worktrees" not in log
    for name in FINISHED:
        assert fx.tree(name).is_dir()


def test_runner_dry_run_lists_from_its_prune_merged_run_and_removes_nothing(
    fx: Fx, tmp_path: Path, sleeper: int
) -> None:
    _session(fx, sleeper, fx.tree("occupied"), "live0000-0000")
    # Under CLAUDECODE on purpose: the dry run must stay usable in-session; only -Apply is refused.
    code, log = run_logged(
        fx, tmp_path / "logs-dry", "-RemoveFinishedClaudeWorktrees", claudecode=True
    )
    assert "--- finished .claude/worktrees: mode=DRYRUN ---" in log
    for name in FINISHED:
        assert _outcome(log, "WOULD-REMOVE", fx.tree(name)), log
        assert fx.tree(name).is_dir()
    # prune-merged.ps1's list does not read the lock; the re-check does.
    assert _outcome(log, "REFUSED", fx.tree("locked")), log
    assert re.search(r"mode=DRYRUN listed=\d+ removed=0 wouldRemove=2 ", log), log
    assert re.search(r"GB free on ", log), log
    assert code in (0, 2), log


def test_runner_apply_removes_the_finished_trees_and_logs_each(
    fx: Fx, tmp_path: Path, sleeper: int
) -> None:
    _session(fx, sleeper, fx.tree("occupied"), "live0000-0000")
    log_dir = tmp_path / "logs-apply"
    proc = run_runner(fx, log_dir, "-Apply", "-RemoveFinishedClaudeWorktrees")
    log = sorted(log_dir.glob("prune-*.log"))[-1].read_text(encoding="utf-8")
    for name in FINISHED:
        assert _outcome(log, "REMOVED", fx.tree(name)), log
        assert not fx.tree(name).exists()
    for name in UNSAFE:
        assert fx.tree(name).is_dir(), f"{name} was removed: {log}"
    assert re.search(r"mode=APPLY listed=\d+ removed=2 wouldRemove=0 ", log), log
    assert "notReached=0;" in log, log
    # The one prune run's progress, the step's, and one line per tree removed, on the console only.
    for needle in (
        "[progress] prune-merged: report-only pass: done, checked ",
        "[progress] run-daily-prune: finished step: started, ",
        "[progress] run-daily-prune: finished step: done, listed ",
    ):
        assert needle in proc.stderr, f"{needle!r} not in:\n{proc.stderr}"
    for name in FINISHED:
        assert _outcome(
            proc.stderr.replace("[progress] finished-worktree-removal: ", ""),
            "REMOVED",
            fx.tree(name),
        ), proc.stderr
    assert "[progress]" not in log, log
    assert not list(log_dir.glob("prune-receipt-*")), "the receipt file was left"


def test_runner_past_its_deadline_skips_the_step_and_still_writes_its_exit_line(
    fx: Fx, tmp_path: Path
) -> None:
    """The task's time limit kills the run with nothing written (2026-11-18), so the runner stops first.

    A deadline already gone when the run reaches its prune-merged.ps1 run: that run is not started, so
    no list exists, no tree is touched, and the exit line is still written, with 4, DEADLINE.
    """
    code, log = run_logged(
        fx,
        tmp_path / "logs-deadline",
        "-Apply",
        "-RemoveFinishedClaudeWorktrees",
        "-StopAfterMinutes",
        "0.0001",
    )
    for name in FINISHED:
        assert fx.tree(name).is_dir(), f"{name} was removed past the deadline: {log}"
    assert "SKIPPED, the run's deadline (stopAfter=" in log, log
    assert "listed finished:" not in log, "no list may be read past the deadline"
    assert "--- prune-merged.ps1 NOT STARTED, the run's deadline (stopAfter=" in log, log
    assert "--- prune-merged.ps1 running ---" not in log, log
    assert re.search(r"^=== exit 4 \(DEADLINE .*\) at \d\d:\d\d:\d\d ===$", log.splitlines()[-1]), (
        log
    )
    assert code == 4, log


def test_the_helper_past_its_stop_time_attempts_no_path_and_says_so(fx: Fx) -> None:
    """Each path left at -StopAt gets a NOT-REACHED row, so the runner's summary counts it."""
    rows = remove(
        fx,
        [fx.tree(name) for name in FINISHED],
        apply=True,
        stop_at="([DateTime]::UtcNow.AddMinutes(-1))",
    )
    for name in FINISHED:
        assert rows[name]["Outcome"] == "NOT-REACHED", rows[name]
        assert "nothing was attempted" in rows[name]["Reason"]
        assert fx.tree(name).is_dir()
        assert fx.is_registered(fx.tree(name))


def test_runner_refuses_apply_with_the_step_inside_claude_code(fx: Fx, tmp_path: Path) -> None:
    """The other arm of the dry-run test above: same switch, -Apply added, CLAUDECODE set."""
    proc = run_runner(
        fx, tmp_path / "logs-cc", "-Apply", "-RemoveFinishedClaudeWorktrees", claudecode=True
    )
    assert proc.returncode != 0
    assert "Refusing -Apply -RemoveFinishedClaudeWorktrees inside Claude Code" in (
        proc.stderr + proc.stdout
    )
    for name in FINISHED:
        assert fx.tree(name).is_dir()


def test_an_unreadable_claim_refuses_every_tree(fx: Fx) -> None:
    """Cannot-tell is not absent: a claim file of the wrong shape might name any tree."""
    (fx.coord / "claims" / "bad.json").write_text("[1, 2]", encoding="utf-8")
    rows = remove(fx, [fx.tree("clean")], apply=True)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "claim file or directory could not be read" in rows["clean"]["Reason"]
    assert fx.tree("clean").is_dir()


def _helper_apply(fx: Fx, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """The helper called directly with -Apply on the clean tree, for a refusal that throws."""
    env = {**env, "T_PRIMARY": str(fx.primary), "T_PATH": str(fx.tree("clean"))}
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f". '{HELPER}'; Invoke-FinishedWorktreeRemoval -Primary $env:T_PRIMARY "
            "-Paths @($env:T_PATH) -IdleHours 72 -Apply",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        env=env,
        check=False,
    )


def test_the_helper_refuses_apply_inside_claude_code(fx: Fx) -> None:
    """Dot-sourcing the helper must not be a way around the runner's refusal."""
    proc = _helper_apply(fx, fx.env(claudecode=True))
    assert proc.returncode != 0
    assert "Refusing Invoke-FinishedWorktreeRemoval -Apply inside Claude Code" in (
        proc.stderr + proc.stdout
    )
    assert fx.tree("clean").is_dir()


@pytest.mark.parametrize(
    "marker",
    [
        "rebase-merge",
        "rebase-apply",
        "CHERRY_PICK_HEAD",
        "MERGE_HEAD",
        "REVERT_HEAD",
        "BISECT_LOG",
        "BISECT_START",
        "sequencer",
    ],
)
def test_an_operation_in_progress_refuses(fx: Fx, marker: str) -> None:
    """Its state lives in the tree's own git dir, which the removal deletes."""
    gitdir = Path(_git(fx.tree("clean"), "rev-parse", "--absolute-git-dir").strip())
    if marker.startswith("rebase-") or marker == "sequencer":
        (gitdir / marker).mkdir()
    else:
        (gitdir / marker).write_text("0" * 40 + "\n", encoding="utf-8")
    rows = remove(fx, [fx.tree("clean")], apply=True)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert f"operation is in progress in its git dir ({marker})" in rows["clean"]["Reason"]
    assert fx.tree("clean").is_dir()


def _allocate(fx: Fx, number: str, tree: Path) -> None:
    rec = {"number": number, "kind": "adr", "title": "t", "worktree": str(tree)}
    (fx.coord / "alloc" / "adr" / f"x{len(number)}.json").write_text(json.dumps(rec), "utf-8")


def test_an_allocation_number_is_never_read_as_a_pattern(fx: Fx) -> None:
    """Red before the fix: ".*" padded to "00.*" matched docs/adr/0001-seed.md, so it read as landed."""
    _allocate(fx, ".*", fx.tree("clean"))
    rows = remove(fx, [fx.tree("clean")], apply=True)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "(adr #.*)" in rows["clean"]["Reason"]
    assert fx.tree("clean").is_dir()


def test_an_allocation_whose_adr_is_on_origin_main_does_not_refuse(fx: Fx) -> None:
    """The positive control for the test above: the same check, on a number that has landed."""
    _allocate(fx, "1", fx.tree("clean"))
    rows = remove(fx, [fx.tree("clean")], apply=False)
    assert rows["clean"]["Outcome"] == "WOULD-REMOVE", rows["clean"]


@pytest.mark.parametrize("registry", ["claims", "alloc"])
def test_a_registry_that_cannot_be_listed_refuses(fx: Fx, registry: str) -> None:
    """Red before the fix: Test-Path saw the entry and Get-ChildItem listed a FILE standing where the
    directory should be as no records, so claims or allocations read as none."""
    shutil.rmtree(fx.coord / registry)
    (fx.coord / registry).write_text("not a directory", encoding="utf-8")
    rows = remove(fx, [fx.tree("clean")], apply=True)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "could not be read" in rows["clean"]["Reason"], rows["clean"]
    assert fx.tree("clean").is_dir()


#: A function named git takes precedence over git.exe, so it intercepts only the removal call, which
#: the helper runs as `git -C <primary> worktree remove <path>`, and passes every other call through.
_GIT_SHIM = (
    "function global:git {{ "
    "if ($args.Count -ge 5 -and $args[2] -eq 'worktree' -and $args[3] -eq 'remove') {{ {body} }} "
    "else {{ & git.exe @args }} }}"
)


def test_git_declining_a_tree_every_check_passed_is_declined_not_refused(fx: Fx) -> None:
    """A race: the tree is locked between the last re-check and the removal, and git refuses."""
    shim = _GIT_SHIM.format(
        body="& git.exe -C $args[1] worktree lock --reason race $args[4]; & git.exe @args"
    )
    rows = remove(fx, [fx.tree("clean")], apply=True, prelude=shim)
    assert rows["clean"]["Outcome"] == "DECLINED", rows["clean"]
    assert "git declined" in rows["clean"]["Reason"]
    assert fx.tree("clean").is_dir()
    assert fx.is_registered(fx.tree("clean"))


#: The real removal, then the directory put back: deregistered, still on disk.
_ORPHAN_SHIM = _GIT_SHIM.format(
    body="& git.exe @args; $c = $LASTEXITCODE; "
    "$null = New-Item -ItemType Directory -Path $args[4]; $global:LASTEXITCODE = $c"
)


def test_a_tree_left_on_disk_after_deregistering_is_orphaned_and_ledgered(fx: Fx) -> None:
    rows = remove(fx, [fx.tree("clean")], apply=True, prelude=_ORPHAN_SHIM)
    assert rows["clean"]["Outcome"] == "ORPHANED", rows["clean"]
    assert not fx.is_registered(fx.tree("clean"))
    common = Path(
        _git(fx.primary, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    )
    ledger = json.loads((common / "prune-merged-orphans.json").read_text(encoding="utf-8"))
    assert any(Path(e["path"]).name == "clean" for e in ledger), ledger


def test_an_error_after_the_orphaned_verdict_keeps_it(fx: Fx) -> None:
    """Red before the fix: the throw relabelled the row REFUSED, and the runner's exit 3 was lost."""
    prelude = _ORPHAN_SHIM + "; function Add-OrphanLedgerEntry { throw 'ledger boom' }"
    rows = remove(fx, [fx.tree("clean")], apply=True, prelude=prelude)
    assert rows["clean"]["Outcome"] == "ORPHANED", rows["clean"]
    assert "ledger boom" in rows["clean"]["Reason"]


#: Replaces this process's stderr with a writer that throws on every write, and proves that it throws,
#: so a progress line that is not guarded ends the run here as a broken stderr pipe would.
THROWING_STDERR = (
    "$__w = [System.IO.StreamWriter]::new([System.IO.MemoryStream]::new()); $__w.Dispose(); "
    "[Console]::SetError($__w); $__threw = $false; "
    "try { [Console]::Error.WriteLine('probe') } catch { $__threw = $true }; "
    "if (-not $__threw) { throw 'control: the replaced stderr did not throw' }"
)


def test_a_progress_write_that_throws_loses_no_row_and_no_ledger_entry(fx: Fx) -> None:
    """Every progress write is guarded, so a stderr that throws changes nothing the step decides or
    records: the REMOVED row, and the ORPHANED row with its orphan-ledger entry, come out as before."""
    rows = remove(fx, [fx.tree("venv")], apply=True, prelude=THROWING_STDERR)
    assert rows["venv"]["Outcome"] == "REMOVED", rows["venv"]
    assert not fx.tree("venv").exists()

    rows = remove(fx, [fx.tree("clean")], apply=True, prelude=f"{THROWING_STDERR}; {_ORPHAN_SHIM}")
    assert rows["clean"]["Outcome"] == "ORPHANED", rows["clean"]
    common = Path(
        _git(fx.primary, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    )
    ledger = json.loads((common / "prune-merged-orphans.json").read_text(encoding="utf-8"))
    assert any(Path(e["path"]).name == "clean" for e in ledger), ledger


def _junction(link: Path, target: Path) -> None:
    subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "New-Item -ItemType Junction -Path $env:T_LINK -Target $env:T_TARGET | Out-Null",
        ],
        check=True,
        capture_output=True,
        timeout=60,
        env={**os.environ, "T_LINK": str(link), "T_TARGET": str(target)},
    )


def _file_symlink(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except OSError as exc:
        pytest.skip(f"this account cannot create a file symlink: {exc}")


def test_a_link_inside_a_tolerated_cache_refuses(fx: Fx) -> None:
    """git does not delete through a link, so the removal would end ORPHANED (npm link makes these)."""
    elsewhere = fx.root / "elsewhere"
    elsewhere.mkdir()
    modules = fx.tree("clean") / "ide" / "node_modules"
    modules.mkdir(parents=True)
    _junction(modules / "linked", elsewhere)
    _age(fx.primary, fx.tree("clean"), 200)
    rows = remove(fx, [fx.tree("clean")], apply=True)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "a link at ide/node_modules/linked" in rows["clean"]["Reason"]
    assert fx.tree("clean").is_dir()


@pytest.mark.parametrize("name", [".env", "store.db", "store.db-wal", ".env.local", "x.sqlite3"])
def test_a_data_file_inside_a_tolerated_cache_refuses(fx: Fx, name: str) -> None:
    """git lists the cache folder as one ignored line and never reads into it."""
    modules = fx.tree("clean") / "ide" / "node_modules"
    modules.mkdir(parents=True)
    (modules / name).write_text("x\n", encoding="utf-8")
    _age(fx.primary, fx.tree("clean"), 200)
    rows = remove(fx, [fx.tree("clean")], apply=True)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert (
        f"a data file inside a cache directory at ide/node_modules/{name}"
        in rows["clean"]["Reason"]
    )
    assert fx.tree("clean").is_dir()


def test_a_mypy_run_in_an_idle_tree_refuses_as_recent_activity(fx: Fx) -> None:
    """BACKLOG #5603. The working-tree reading looks inside ``.mypy_cache``.

    A session that ran mypy and no git command moves only mypy's cache files, which the walk no
    longer reads as data. ``cache.0.db`` is touched in place, as a second run leaves it, so neither
    the top folder nor any entry under it moves: only the read inside ``.mypy_cache`` sees it.
    """
    tree = fx.tree("clean")
    with (fx.primary / ".git" / "info" / "exclude").open("a", encoding="utf-8") as f:
        f.write(".mypy_cache/\n")
    ver = tree / ".mypy_cache" / "3.14"
    ver.mkdir(parents=True)
    for name in ("cache.db", "cache.0.db"):
        (ver / name).write_bytes(b"SQLite format 3\x00")
    (tree / ".mypy_cache" / ".gitignore").write_text("*\n", encoding="utf-8")
    _age(fx.primary, tree, 200)
    os.utime(ver / "cache.0.db", None)

    rows = remove(fx, [tree], apply=True)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "recently active: the working tree was written" in rows["clean"]["Reason"]
    assert tree.is_dir()

    # Control: the same tree, with the cache as old as the rest, is removed.
    _age(fx.primary, tree, 200)
    rows = remove(fx, [tree], apply=True)
    assert rows["clean"]["Outcome"] == "REMOVED", rows["clean"]
    assert not tree.exists()


def test_a_registry_whose_holding_folder_is_gone_reads_as_unreadable(fx: Fx) -> None:
    """Red before the fix: an unreachable share raises the same ItemNotFoundException as a missing
    folder, so a root that dropped after the run's one probe read as "no claims, no allocations"."""
    env = fx.env()
    env["T_GONE"] = str(fx.root / "gone-root")
    env["T_HERE"] = str(fx.coord)
    command = (
        f". '{HELPER}'; "
        "$a = (Get-ClaimedWorktreeIndex @(Join-Path $env:T_GONE 'claims') -RequireParent).Unreadable; "
        "$b = (Get-ClaimedWorktreeIndex @(Join-Path $env:T_HERE 'no-claims-yet') -RequireParent).Unreadable; "
        "$c = Get-AllocationRefusal -Primary . -Norms @('x') -AllocDir (Join-Path $env:T_GONE 'alloc'); "
        "ConvertTo-Json -InputObject @{ gone = $a; here = $b; alloc = $c }"
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["gone"] is True, out
    # The control: a registry not made yet, under a folder that is there, holds no claim.
    assert out["here"] is False, out
    assert "allocation registry could not be read" in out["alloc"], out


# --- The five fail-open findings left on PR 2802. Each test below was red on that PR's code. ---

#: Writes into the tree from inside the fence, the LAST gate of the first pass, which is the window
#: the re-check just before the removal exists for. ``{write}`` runs once, in the tree ``T_TREE``.
_LATE_WRITE = (
    "$global:fence = ${{function:Get-WorktreeOccupancy}}; "
    "function global:Get-WorktreeOccupancy {{ param($Repo) "
    "if (-not $global:wrote) {{ $global:wrote = $true; {write} }}; & $global:fence -Repo $Repo }}"
)

#: Puts every top-level mtime of the tree back 30 days, so the idle reading does not refuse first and
#: the gate under test is the one that has to see the write.
_BACKDATE = (
    "; $old = (Get-Date).AddDays(-30); "
    "foreach ($p in @($env:T_TREE) + @(Get-ChildItem -LiteralPath $env:T_TREE -Force | "
    "ForEach-Object FullName)) { (Get-Item -LiteralPath $p -Force).LastWriteTime = $old }"
)

_WRITE_ENV = "Set-Content -LiteralPath (Join-Path $env:T_TREE '.env') -Value 'MEFOR_X=1'"
_WRITE_CLONE = "$null = & git.exe init -q (Join-Path $env:T_TREE 'ide/node_modules/pkg')"
#: A commit no shared ref holds, kept by a per-worktree ref: it moves none of the idle readings.
_WRITE_REF = (
    "$c = & git.exe -C $env:T_TREE commit-tree 'HEAD^{tree}' -p HEAD -m keep; "
    "& git.exe -C $env:T_TREE update-ref refs/worktree/keep $c"
)
#: A claim taken in the window, which nothing inside the tree records.
_WRITE_CLAIM = (
    "@{ key = 'late'; worktree = $env:T_TREE } | ConvertTo-Json | "
    "Set-Content -LiteralPath $env:T_CLAIM"
)


@pytest.mark.parametrize(
    ("write", "made", "pattern"),
    [
        (_WRITE_ENV + _BACKDATE, ".env", r"ignored entr\(ies\).*!! \.env"),
        (_WRITE_CLONE + _BACKDATE, "ide/node_modules/pkg/.git", r"nested git checkout at ide/"),
        (_WRITE_ENV, ".env", r"recently active: the working tree was written"),
        (_WRITE_REF, "seed.txt", r"1 commit\(s\) held only by its HEAD reflog or its own refs"),
        (_WRITE_CLAIM, "seed.txt", r"a coordination claim names it"),
    ],
    ids=["ignored-file", "nested-clone", "recent-write", "worktree-ref", "late-claim"],
)
def test_a_write_after_the_first_pass_refuses_at_the_last_recheck(
    fx: Fx, write: str, made: str, pattern: str
) -> None:
    """Red on PR 2802: the content gates ran once, before the claim, allocation and fence reads, so a
    write in that window went with the tree (a plain worktree remove deletes an ignored .env)."""
    tree = fx.tree("clean")
    rows = remove(
        fx,
        [tree],
        apply=True,
        prelude=_LATE_WRITE.format(write=write),
        env_extra={"T_TREE": str(tree), "T_CLAIM": str(fx.coord / "claims" / "late.json")},
    )
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "just before the removal" in rows["clean"]["Reason"], rows["clean"]
    assert re.search(pattern, rows["clean"]["Reason"]), rows["clean"]
    assert (tree / made).exists()
    assert fx.is_registered(tree)


_REDIRECT_NAMES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE")


def _redirect_value(fx: Fx, var: str) -> str:
    other = fx.root / "other"
    if not other.exists():
        other.mkdir()
        _git(other, "init", "-q")
    return {
        "GIT_DIR": str(other / ".git"),
        "GIT_WORK_TREE": str(other),
        "GIT_COMMON_DIR": str(other / ".git"),
        "GIT_INDEX_FILE": str(fx.root / "stray.index"),
    }[var]


@pytest.mark.parametrize("var", _REDIRECT_NAMES)
def test_a_git_redirect_in_the_environment_refuses_the_whole_run(fx: Fx, var: str) -> None:
    """Red on PR 2802: each makes `git -C <tree>` answer for another checkout, and nothing refused."""
    proc = _helper_apply(fx, {**fx.env(), var: _redirect_value(fx, var)})
    assert proc.returncode != 0, proc.stdout
    assert f"{var} is set" in proc.stderr + proc.stdout
    assert fx.tree("clean").is_dir()
    assert fx.is_registered(fx.tree("clean"))


def test_the_runner_refuses_a_git_redirect_before_it_prunes(fx: Fx, tmp_path: Path) -> None:
    log_dir = tmp_path / "logs-redirect"
    proc = run_runner(
        fx,
        log_dir,
        "-RemoveFinishedClaudeWorktrees",
        env_extra={"GIT_DIR": _redirect_value(fx, "GIT_DIR")},
    )
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "GIT_DIR is set" in proc.stderr + proc.stdout
    # Up front, and into the log: a scheduled run leaves the reason, and no prune or step ran.
    (log,) = log_dir.glob("prune-*.log")
    text = log.read_text(encoding="utf-8")
    assert "REFUSED before the prune; nothing was attempted" in text, text
    assert "GIT_DIR is set" in text
    assert "=== exit 2 " in text
    assert "finished .claude/worktrees" not in text


def test_the_runner_refuses_a_git_redirect_before_resolving_the_primary(
    fx: Fx, tmp_path: Path
) -> None:
    """The scheduled task passes no -RepoRoot, so the runner resolves the primary itself, through git.
    Under a GIT_DIR naming no repository that read used to throw before the log existed."""
    log_dir = tmp_path / "logs-noroot"
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(RUNNER),
            "-LogDir",
            str(log_dir),
            "-RemoveFinishedClaudeWorktrees",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        env={**fx.env(), "GIT_DIR": str(fx.root / "not-a-repo")},
        check=False,
    )
    assert proc.returncode == 2, proc.stdout + proc.stderr
    (log,) = log_dir.glob("prune-*.log")
    text = log.read_text(encoding="utf-8")
    assert "REFUSED before the prune; nothing was attempted" in text, text
    assert "GIT_DIR is set" in text


def test_the_redirect_list_mirrors_remove_ps1() -> None:
    """The nightly removal refuses exactly the base names remove.ps1 refuses on -Path and -List."""
    names = re.compile(r"'([A-Z_]+)'")
    remove_src = (ROOT / "scripts" / "worktree" / "remove.ps1").read_text(encoding="utf-8")
    gates_src = (ROOT / "scripts" / "worktree" / "worktree-gates.ps1").read_text(encoding="utf-8")
    theirs = re.search(r"\$redirectNames = @\(([^)]*)\)", remove_src)
    ours = re.search(r"\$GIT_REDIRECT_NAMES = @\(([^)]*)\)", gates_src)
    assert theirs and ours, "the instrument found no list to compare"
    assert names.findall(theirs.group(1)) == list(_REDIRECT_NAMES)
    assert names.findall(ours.group(1)) == list(_REDIRECT_NAMES)


#: The real removal, then a flag the read stub below waits on, so every gate before it reads truly.
_AFTER_REMOVAL = _GIT_SHIM.format(
    body="& git.exe @args; $c = $LASTEXITCODE; $global:T_REMOVED = $true; $global:LASTEXITCODE = $c"
)
#: Get-Item cannot read the tree: access denied, which is neither present nor absent.
_GET_ITEM_DENIED = (
    "function global:Get-Item { if ($global:T_REMOVED -and $args -contains $env:T_HIDE) "
    "{ throw [System.UnauthorizedAccessException]::new('stub: access to the path is denied') }; "
    "Microsoft.PowerShell.Management\\Get-Item @args }"
)


def test_an_end_state_that_cannot_be_confirmed_absent_is_never_removed(fx: Fx) -> None:
    """Red on PR 2802: the end state was read with Test-Path, so a leftover it could not read was
    REMOVED. Only a confirmed absence, under a folder that is there, reads as gone. The leftover that
    is plainly still there is test_a_tree_left_on_disk_after_deregistering_is_orphaned_and_ledgered."""
    tree = fx.tree("clean")
    prelude = _AFTER_REMOVAL + "; " + _GET_ITEM_DENIED
    rows = remove(fx, [tree], apply=True, prelude=prelude, env_extra={"T_HIDE": str(tree)})
    assert rows["clean"]["Outcome"] == "ORPHANED", rows["clean"]
    # The readers' "Nothing was removed." is false once git has run, so it must not reach the row.
    assert "Nothing was removed" not in rows["clean"]["Reason"], rows["clean"]
    assert not fx.is_registered(tree)


def _coord_not_plain(fx: Fx, case: str) -> dict[str, str | None]:
    if case == "local-root-is-a-file":
        common = Path(
            _git(fx.primary, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        )
        (common / "mefor-coord").write_text("not a directory", encoding="utf-8")
        return {"MEFOR_COORD_ROOT": None}
    if case == "shared-root-is-a-junction":
        # The registries under it are plain; only the folder holding them is a link.
        link = fx.root / "coord-link"
        _junction(link, fx.coord)
        return {"MEFOR_COORD_ROOT": str(link)}
    sub = {"alloc-kind-is-a-junction": "alloc/adr"}.get(case, case.split("-", 1)[0])
    shutil.rmtree(fx.coord / sub)
    empty = fx.root / f"empty-{sub.replace('/', '-')}"
    empty.mkdir()
    _junction(fx.coord / sub, empty)
    return {}


#: The text only the plain-directory gate writes, per case, so another gate's "could not be read"
#: cannot pass for it. The allocation registry is read first, so its cases carry the gate's own text.
_NOT_PLAIN = {
    "local-root-is-a-file": r"allocation registry could not be read.*\('[^']*mefor-coord'\) exists but is not a plain directory",
    "shared-root-is-a-junction": r"allocation registry could not be read.*folder that holds the allocation directory .* exists but is not a plain directory",
    "alloc-is-a-junction": r"allocation registry could not be read.*the allocation directory .* exists but is not a plain directory",
    "alloc-kind-is-a-junction": r"allocation registry could not be read in full: .*adr is a link, which the walk does not follow",
}


@pytest.mark.parametrize(
    "case",
    [
        "local-root-is-a-file",
        "shared-root-is-a-junction",
        "claims-is-a-junction",
        "alloc-is-a-junction",
        "alloc-kind-is-a-junction",
    ],
)
def test_a_coordination_folder_that_is_not_a_plain_directory_refuses(fx: Fx, case: str) -> None:
    """Red on PR 2802: a file standing where mefor-coord should be read as a present parent, so its
    claims and allocations read as none; a junction was listed through, wherever it pointed."""
    env_extra = _coord_not_plain(fx, case)
    rows = remove(fx, [fx.tree("clean")], apply=False, env_extra=env_extra)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    if case != "claims-is-a-junction":
        assert re.search(_NOT_PLAIN[case], rows["clean"]["Reason"]), rows["clean"]
        return
    # The claim reader folds every failure into one "could not be read" verdict, so the gate is asked
    # directly for its own text.
    assert "a claim file or directory could not be read" in rows["clean"]["Reason"], rows["clean"]
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f". '{HELPER}'; try {{ Test-RegistryPresentOrThrow $env:T_DIR 'the claims directory' }} "
            "catch { $_.Exception.Message }",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env={**fx.env(), "T_DIR": str(fx.coord / "claims")},
        check=False,
    )
    assert "the claims directory" in proc.stdout, proc.stdout + proc.stderr
    assert "exists but is not a plain directory" in proc.stdout, proc.stdout + proc.stderr


def test_a_tree_root_that_is_a_junction_refuses_before_any_other_gate(fx: Fx) -> None:
    """Red on PR 2802: the root was never checked, so every gate and the removal read through it."""
    tree = fx.tree("clean")
    real = fx.root / "clean-real"
    tree.rename(real)
    _junction(tree, real)
    # The junction's own mtime is new and the link itself cannot be aged from here, so the working-tree
    # reading is held idle; without that, PR 2802's code refused it as recently active instead.
    prelude = "function Get-WorkingTreeActivity { (Get-Date).AddDays(-30) }"
    rows = remove(fx, [tree], apply=False, prelude=prelude)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "its root is a junction or link" in rows["clean"]["Reason"], rows["clean"]
    assert (real / "seed.txt").is_file()


def test_a_root_swapped_for_a_junction_refuses_before_the_late_ownership_reads(fx: Fx) -> None:
    """Red on 6b70161e6a: the late pass read ownership through the root before its link check, so a
    root swapped for a junction during the first pass was read through (here into another repository,
    whose own refusal came first) before the root check could refuse it."""
    tree = fx.tree("clean")
    other = fx.root / "swapped-in"
    other.mkdir()
    _git(other, "init", "-q", "-b", "main")
    _git(other, "config", "user.email", "t@example.invalid")
    _git(other, "config", "user.name", "t")
    (other / "x.txt").write_text("x", encoding="utf-8")
    _git(other, "add", "--", "x.txt")
    _git(other, "commit", "-qm", "x")
    swap = (
        "Move-Item -LiteralPath $env:T_TREE -Destination $env:T_AWAY; "
        "$null = New-Item -ItemType Junction -Path $env:T_TREE -Target $env:T_OTHER"
    )
    rows = remove(
        fx,
        [tree],
        apply=True,
        prelude=_LATE_WRITE.format(write=swap),
        env_extra={
            "T_TREE": str(tree),
            "T_AWAY": str(fx.root / "clean-away"),
            "T_OTHER": str(other),
        },
    )
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert (
        "re-checked just before the removal: its root is a junction or link"
        in (rows["clean"]["Reason"])
    ), rows["clean"]
    assert (fx.root / "clean-away" / "seed.txt").is_file()
    assert (other / "x.txt").is_file()


def test_a_file_link_in_the_allocation_registry_is_read_not_refused(fx: Fx) -> None:
    """Red on 6b70161e6a: every reparse point refused, files included, but the walk reads a linked
    FILE like any other record; only a linked directory hides records. The record here names another
    tree, so the clean tree is not refused by it."""
    target = fx.root / "linked-record.json"
    rec = {"number": "1", "kind": "adr", "title": "t", "worktree": str(fx.tree("venv"))}
    target.write_text(json.dumps(rec), encoding="utf-8")
    _file_symlink(fx.coord / "alloc" / "adr" / "linked.json", target)
    rows = remove(fx, [fx.tree("clean")], apply=False)
    assert rows["clean"]["Outcome"] == "WOULD-REMOVE", rows["clean"]


def test_the_header_states_the_allocation_link_rule_the_code_applies() -> None:
    """Red on engine PR 2803 at 210c9cb278: the header, the one statement of the re-check list, said
    a link of any kind below the allocation registry refuses, while the code and the test above read
    a linked file as a record. Only a linked folder refuses."""
    header = " ".join(HELPER.read_text(encoding="utf-8").split("#>", 1)[0].split())
    assert "a link anywhere below the allocation registry" not in header
    assert "a linked folder anywhere below the allocation registry" in header
    assert "a linked file there is read as a record" in header


def test_a_junction_above_the_tree_inside_its_claude_segment_refuses(fx: Fx) -> None:
    """The tree root is plain, but .claude/worktrees is a link, so the tree lives elsewhere and the
    path-shape gate would accept it."""
    worktrees = fx.primary / ".claude" / "worktrees"
    real = fx.root / "worktrees-real"
    worktrees.rename(real)
    _junction(worktrees, real)
    rows = remove(fx, [fx.tree("clean")], apply=False)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "a folder above it" in rows["clean"]["Reason"], rows["clean"]
    assert (real / "clean" / "seed.txt").is_file()


# --- Engine PR 2803's open findings 11, 12, 15 and 21. Each test below was red on a1a686e0a1. ---

#: git config carried in the environment, by variable name: each one reaches every `git -C <tree>`
#: gate, so a core.fsmonitor hook, say, could make a dirty tree read clean. Values point nowhere real.
_CONFIG_ENV: dict[str, dict[str, str | None]] = {
    "GIT_CONFIG_COUNT": {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.fsmonitor",
        "GIT_CONFIG_VALUE_0": "false",
    },
    "GIT_CONFIG_KEY_0": {"GIT_CONFIG_KEY_0": "core.fsmonitor"},
    "GIT_CONFIG_PARAMETERS": {"GIT_CONFIG_PARAMETERS": "'core.fsmonitor'='false'"},
    "GIT_CONFIG_GLOBAL": {"GIT_CONFIG_GLOBAL": "stray-global.gitconfig"},
    "GIT_CONFIG_SYSTEM": {"GIT_CONFIG_SYSTEM": "stray-system.gitconfig"},
    "GIT_CONFIG_NOSYSTEM": {"GIT_CONFIG_NOSYSTEM": "1"},
    "GIT_CONFIG": {"GIT_CONFIG": "stray.gitconfig"},
}


@pytest.mark.parametrize("var", sorted(_CONFIG_ENV))
def test_git_config_in_the_environment_refuses_every_tree(fx: Fx, var: str) -> None:
    """Red on a1a686e0a1: only the four redirect names refused, so git config injected through the
    environment reached every git gate and the removal ran. GIT_CONFIG_GLOBAL is refused on purpose:
    it swaps the global config for a file nothing in the step has read."""
    rows = remove(fx, [fx.tree("clean")], apply=True, env_extra=_CONFIG_ENV[var])
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    pattern = rf"\b{var}\b[^.]* is set, so git config from the environment"
    assert re.search(pattern, rows["clean"]["Reason"]), rows["clean"]
    assert fx.tree("clean").is_dir()
    assert fx.is_registered(fx.tree("clean"))


def test_the_runner_still_prunes_under_git_config_and_logs_the_refusal(
    fx: Fx, tmp_path: Path
) -> None:
    """The refusal is the step's alone: unlike a redirect, it does not stop the core prune before it,
    which is logged as run, and the step logs each tree REFUSED with the reason."""
    log_dir = tmp_path / "logs-config"
    proc = run_runner(
        fx,
        log_dir,
        "-RemoveFinishedClaudeWorktrees",
        env_extra={"GIT_CONFIG_PARAMETERS": "'core.fsmonitor'='false'"},
    )
    (log,) = log_dir.glob("prune-*.log")
    text = log.read_text(encoding="utf-8")
    assert "REFUSED before the prune" not in text, text
    assert "--- finished .claude/worktrees: mode=DRYRUN ---" in text, text
    for name in FINISHED:
        assert _outcome(text, "REFUSED", fx.tree(name)), text
    assert "GIT_CONFIG_PARAMETERS is set" in text, text
    assert re.search(r"mode=DRYRUN listed=\d+ removed=0 wouldRemove=0 ", text), text
    assert proc.returncode in (0, 2), proc.stdout + proc.stderr


#: The tree's own .git file swapped for a junction to the tree's admin dir. git reads that as the same
#: worktree, so every gate passes through it; a junction elsewhere would read another repository.
_LINK_DOT_GIT = (
    "$g = Join-Path $env:T_TREE '.git'; "
    "$admin = (Get-Content -LiteralPath $g -Raw).Trim() -replace '^gitdir:\\s*', ''; "
    "Move-Item -LiteralPath $g -Destination $env:T_AWAY; "
    "$null = New-Item -ItemType Junction -Path $g -Target $admin"
)
#: Both idle readings held idle: the junction's own mtime is new and cannot be aged from here, as in
#: the root-junction test above, and git's first reads through the new .git read as fresh metadata.
#: Without this the tree is refused as recently active, and the .git gate is never the one that speaks.
_HOLD_IDLE = (
    "function global:Get-WorkingTreeActivity { (Get-Date).AddDays(-30) }; "
    "function global:Get-WorktreeActivity { (Get-Date).AddDays(-30) }"
)


@pytest.mark.parametrize("when", ["first-pass", "late-pass"])
def test_a_tree_whose_dot_git_is_a_link_refuses(fx: Fx, when: str) -> None:
    """Red on a1a686e0a1: the root check read the root and the folders above it, never the tree's own
    .git entry, which every `git -C <tree>` gate reads through."""
    tree = fx.tree("clean")
    env_extra: dict[str, str | None] = {
        "T_TREE": str(tree),
        "T_AWAY": str(fx.root / "clean.gitfile"),
    }
    if when == "first-pass":
        prelude = _HOLD_IDLE + "; " + _LINK_DOT_GIT
        rows = remove(fx, [tree], apply=False, prelude=prelude, env_extra=env_extra)
        expected = "its .git entry is not a plain file"
    else:
        prelude = _HOLD_IDLE + "; " + _LATE_WRITE.format(write=_LINK_DOT_GIT)
        rows = remove(fx, [tree], apply=True, prelude=prelude, env_extra=env_extra)
        expected = "re-checked just before the removal: its .git entry is not a plain file"
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert expected in rows["clean"]["Reason"], rows["clean"]
    assert (tree / "seed.txt").is_file()
    assert fx.is_registered(tree)


#: Runs {write} once, right AFTER the second fence read: the late pass's, the last gate before the
#: removal, so only a check after the fence can see it.
_AFTER_LATE_FENCE = (
    "$global:fence = ${{function:Get-WorktreeOccupancy}}; "
    "function global:Get-WorktreeOccupancy {{ param($Repo) $r = & $global:fence -Repo $Repo; "
    "$global:fenceReads++; if ($global:fenceReads -eq 2) {{ {write} }}; $r }}"
)


def test_a_root_swapped_after_the_late_fence_refuses(fx: Fx) -> None:
    """Red on a1a686e0a1: the late pass's last root check ran before the slow walk and the fence, so a
    root swapped for a junction during those reads was removed through."""
    tree = fx.tree("clean")
    away = fx.root / "clean-away"
    swap = (
        "Move-Item -LiteralPath $env:T_TREE -Destination $env:T_AWAY; "
        "$null = New-Item -ItemType Junction -Path $env:T_TREE -Target $env:T_AWAY"
    )
    rows = remove(
        fx,
        [tree],
        apply=True,
        prelude=_AFTER_LATE_FENCE.format(write=swap),
        env_extra={"T_TREE": str(tree), "T_AWAY": str(away)},
    )
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert (
        "re-checked just before the removal: its root is a junction or link"
        in rows["clean"]["Reason"]
    ), rows["clean"]
    assert (away / "seed.txt").is_file()
    assert fx.is_registered(tree)


def test_a_root_moved_away_after_the_late_fence_refuses(fx: Fx) -> None:
    """Red on c91761f75d: the last root check passed a root that was not there, and no gate followed
    it, so git deregistered the moved tree and deleted its admin dir, its reflog and refs with it."""
    tree = fx.tree("clean")
    away = fx.root / "clean-moved"
    rows = remove(
        fx,
        [tree],
        apply=True,
        prelude=_AFTER_LATE_FENCE.format(
            write="Move-Item -LiteralPath $env:T_TREE -Destination $env:T_AWAY"
        ),
        env_extra={"T_TREE": str(tree), "T_AWAY": str(away)},
    )
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert (
        "re-checked just before the removal: its root is no longer there" in rows["clean"]["Reason"]
    ), rows["clean"]
    assert fx.is_registered(tree)
    assert (away / "seed.txt").is_file()


#: The real removal, then the directory put back and its parent folder renamed away, nothing in its
#: place: the leftover now sits under the moved folder.
_PARENT_GONE = _GIT_SHIM.format(
    body="& git.exe @args; $c = $LASTEXITCODE; "
    "$null = New-Item -ItemType Directory -Path $args[4]; "
    "Move-Item -LiteralPath (Split-Path -Parent $args[4]) -Destination $env:T_MOVED; "
    "$global:LASTEXITCODE = $c"
)


def test_an_end_state_whose_parent_is_gone_is_never_removed(fx: Fx) -> None:
    """Red on c91761f75d: the end state walked up past a parent that was gone, read the tree as gone
    because .claude listed without `worktrees`, and the leftover under the moved folder went
    unreported. The end state still needs the tree's own parent to be there."""
    tree = fx.tree("clean")
    moved = fx.root / "worktrees-moved"
    rows = remove(fx, [tree], apply=True, prelude=_PARENT_GONE, env_extra={"T_MOVED": str(moved)})
    assert rows["clean"]["Outcome"] == "ORPHANED", rows["clean"]
    assert (moved / "clean").is_dir()


#: The real removal, then .claude/worktrees swapped for a junction: to a folder that is then deleted
#: (a dead link), or to an empty one. Either way the tree reads not-found under a parent that is there.
_PARENT_SWAP = _GIT_SHIM.format(
    body="& git.exe @args; $c = $LASTEXITCODE; "
    "$wt = Split-Path -Parent $args[4]; "
    "Move-Item -LiteralPath $wt -Destination $env:T_MOVED; "
    "$null = New-Item -ItemType Directory -Path $env:T_TARGET; "
    "$null = New-Item -ItemType Junction -Path $wt -Target $env:T_TARGET; "
    "if ($env:T_DEAD) { Remove-Item -LiteralPath $env:T_TARGET }; "
    "$global:LASTEXITCODE = $c"
)


@pytest.mark.parametrize("parent", ["dead-junction", "junction-to-empty"])
def test_an_end_state_under_a_linked_parent_is_never_removed(fx: Fx, parent: str) -> None:
    """Red on a1a686e0a1: the end state was a not-found under a parent Get-Item could find, and the
    parent was never listed, so a tree not-found under a dead junction read REMOVED. The end state now
    takes the walk-and-list rule prune-merged.ps1's orphan ledger takes, and the folder it lists must
    be a plain directory, as the root check already required of that folder."""
    tree = fx.tree("clean")
    rows = remove(
        fx,
        [tree],
        apply=True,
        prelude=_PARENT_SWAP,
        env_extra={
            "T_MOVED": str(fx.root / "worktrees-moved"),
            "T_TARGET": str(fx.root / "link-target"),
            "T_DEAD": "1" if parent == "dead-junction" else None,
        },
    )
    assert rows["clean"]["Outcome"] == "ORPHANED", rows["clean"]
    assert "not confirmed gone" in rows["clean"]["Reason"], rows["clean"]
    assert not fx.is_registered(tree)


def _ignore_like_the_engine(fx: Fx, tree: Path) -> None:
    """Commit, on the tree's branch, the engine's own ignore shape for the two local files: `/.claude/*`
    rather than the fixture's `/.claude/`, so git lists `.claude/seat.local.txt` by name, and
    scan-tokens.local.txt by its path."""
    ignore = tree / ".gitignore"
    text = ignore.read_text(encoding="utf-8").replace("/.claude/\n", "/.claude/*\n")
    ignore.write_text(text + "scripts/security/scan-tokens.local.txt\n", encoding="utf-8")
    _git(tree, "add", "--", ".gitignore")
    _git(tree, "commit", "-qm", "ignore like the engine")


@pytest.mark.parametrize(
    ("case", "outcome"),
    [
        ("seat-file", "WOULD-REMOVE"),
        ("seat-folder", "REFUSED"),
        ("seat-link", "REFUSED"),
    ],
)
def test_only_a_plain_seat_local_file_is_tolerated(fx: Fx, case: str, outcome: str) -> None:
    """The owner's ruling of 2026-11-06, "seat.local.txt only (Recommended)": a tree whose only
    blocking ignored entry is `.claude/seat.local.txt`, a plain file, no longer refuses on that
    account. Red on a1a686e0a1 for "seat-file". A seat.local.txt that is a folder or a link still
    refuses; those two are the controls. scan-tokens.local.txt has its own rule, in the test below."""
    tree = fx.tree("clean")
    _ignore_like_the_engine(fx, tree)
    seat = tree / ".claude" / "seat.local.txt"
    seat.parent.mkdir()
    if case == "seat-file":
        seat.write_text("builder\n", encoding="utf-8")
    elif case == "seat-folder":
        seat.mkdir()
        (seat / "x.txt").write_text("x\n", encoding="utf-8")
    else:
        target = fx.root / "seat-target"
        target.mkdir()
        _junction(seat, target)
    _age(fx.primary, tree, 200)
    rows = remove(fx, [tree], apply=False)
    assert rows["clean"]["Outcome"] == outcome, rows["clean"]
    if outcome == "REFUSED":
        assert "ignored entr(ies) that are not a regenerable cache" in rows["clean"]["Reason"]


_TOKENS_REL = Path("scripts") / "security" / "scan-tokens.local.txt"
#: SYNTHETIC: never the real token list, which must not be read, copied or printed by a test.
_SYNTHETIC_TOKENS = b"# synthetic\nACME-SYNTHETIC-TOKEN-0001\n"


@pytest.mark.parametrize(
    "case",
    [
        "identical",
        "differing",
        "primary-missing",
        "primary-folder",
        "primary-link",
        "primary-folder-linked",
        "tree-folder",
        "tree-link",
        "tree-junction",
        "tree-folder-linked",
    ],
)
def test_a_scan_tokens_copy_is_tolerated_only_when_identical_to_the_primarys(
    fx: Fx, case: str
) -> None:
    """The owner's ruling of 2026-11-14, asked "Should the prune accept a scan-tokens copy identical
    to the primary checkout's?" and answering "Yes, brief a fix": Claude Code (.worktreeinclude) and
    new.ps1 copy the ignored leak-gate token list into the worktrees they make, so a finished tree
    whose copy is a plain file byte-identical to the primary checkout's own plain copy loses nothing
    when it goes. Red on 8274fc4ad7 for "identical", which refused. Every other case is a control
    that still refuses: a copy that differs, a primary copy that is missing, a folder or a link, a
    copy reached through a linked folder on either side (so both paths are one file, and the removal
    would delete the only copy), and a tree copy that is a folder, a file symlink or a junction. The
    token text never reaches a row."""
    tree = fx.tree("clean")
    _ignore_like_the_engine(fx, tree)
    mine = tree / _TOKENS_REL
    theirs = fx.primary / _TOKENS_REL
    if case == "primary-folder-linked":
        # The primary's scripts/security is a junction into the tree's, so its copy IS the tree's.
        mine.parent.mkdir(parents=True)
        theirs.parent.parent.mkdir()
        _junction(theirs.parent, mine.parent)
    elif case == "tree-folder-linked":
        # The tree's scripts/security is a junction into the primary's: the same one file again.
        theirs.parent.mkdir(parents=True)
        mine.parent.parent.mkdir()
        _junction(mine.parent, theirs.parent)
    else:
        mine.parent.mkdir(parents=True)
        theirs.parent.mkdir(parents=True)
    # The tree's copy.
    if case == "tree-folder":
        mine.mkdir()
        (mine / "x.txt").write_bytes(_SYNTHETIC_TOKENS)
    elif case == "tree-link":
        _file_symlink(mine, theirs)
    elif case == "tree-junction":
        target = fx.root / "tokens-target"
        target.mkdir()
        _junction(mine, target)
    else:
        mine.write_bytes(_SYNTHETIC_TOKENS)
    # The primary checkout's copy.
    if case in ("identical", "tree-folder", "tree-link", "tree-junction", "tree-folder-linked"):
        theirs.write_bytes(_SYNTHETIC_TOKENS)
    elif case == "differing":
        # Same length, one byte apart, so only a content comparison tells them apart.
        theirs.write_bytes(_SYNTHETIC_TOKENS.replace(b"0001", b"0002"))
    elif case == "primary-folder":
        theirs.mkdir()
    elif case == "primary-link":
        elsewhere = fx.root / "tokens-elsewhere.txt"
        elsewhere.write_bytes(_SYNTHETIC_TOKENS)
        _file_symlink(theirs, elsewhere)
    _age(fx.primary, tree, 200)
    rows = remove(fx, [tree], apply=case == "identical")
    row = rows["clean"]
    assert "ACME-SYNTHETIC-TOKEN" not in json.dumps(row)
    if case == "identical":
        assert row["Outcome"] == "REMOVED", row
        assert not tree.exists()
        assert theirs.read_bytes() == _SYNTHETIC_TOKENS
        return
    assert row["Outcome"] == "REFUSED", row
    assert tree.is_dir()
    if case != "tree-folder-linked":
        # git may list a linked folder in the tree as an untracked link, refused before this gate.
        assert "ignored entr(ies) that are not a regenerable cache" in row["Reason"], row
        assert "scan-tokens.local.txt" in row["Reason"], row


@pytest.mark.parametrize(
    ("case", "same"),
    [("identical", True), ("tree-folder-linked", False), ("primary-folder-linked", False)],
)
def test_the_copy_comparison_refuses_a_linked_folder_on_either_side(
    tmp_path: Path, case: str, same: bool
) -> None:
    """Test-SameAsPrimaryCopy on its own, since through the removal a linked folder in the tree is
    refused first by git status or the walk. A junction on either side makes the two paths one file,
    so it must read as not the same copy; "identical", two separate plain files, is the control."""
    tree, primary = tmp_path / "tree", tmp_path / "primary"
    linked, real = (tree, primary) if case == "tree-folder-linked" else (primary, tree)
    (real / _TOKENS_REL).parent.mkdir(parents=True)
    (real / _TOKENS_REL).write_bytes(_SYNTHETIC_TOKENS)
    if case == "identical":
        (linked / _TOKENS_REL).parent.mkdir(parents=True)
        (linked / _TOKENS_REL).write_bytes(_SYNTHETIC_TOKENS)
    else:
        (linked / _TOKENS_REL).parent.parent.mkdir(parents=True)
        _junction((linked / _TOKENS_REL).parent, (real / _TOKENS_REL).parent)
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f". '{HELPER}'; Test-SameAsPrimaryCopy $env:T_TREE $env:T_PRIMARY '{_TOKENS_REL.as_posix()}'",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, "T_TREE": str(tree), "T_PRIMARY": str(primary)},
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == str(same), proc.stdout


def test_a_copy_that_cannot_be_compared_refuses_with_the_read_error(fx: Fx) -> None:
    """A read error is reported as one, not as a copy that differs, so one fault on the primary is told
    from many differing copies. The stub's marker reaching the row is also the positive control for
    the no-token-text assertions above: exception text is the one route a reason takes from a read."""
    tree = fx.tree("clean")
    _ignore_like_the_engine(fx, tree)
    for root in (tree, fx.primary):
        (root / _TOKENS_REL).parent.mkdir(parents=True)
        (root / _TOKENS_REL).write_bytes(_SYNTHETIC_TOKENS)
    _age(fx.primary, tree, 200)
    prelude = "function Test-SameAsPrimaryCopy { throw 'MARKER-read-failed' }"
    rows = remove(fx, [tree], apply=False, prelude=prelude)
    row = rows["clean"]
    assert row["Outcome"] == "REFUSED", row
    assert "could not be compared: MARKER-read-failed" in row["Reason"], row


def test_a_primary_copy_changed_after_the_first_pass_refuses_in_the_late_pass(fx: Fx) -> None:
    """The late pass compares the token list again: here the primary's copy is rewritten while the
    first pass reads the fence, after its own comparison passed, so only the late one can see it."""
    tree = fx.tree("clean")
    _ignore_like_the_engine(fx, tree)
    for root in (tree, fx.primary):
        (root / _TOKENS_REL).parent.mkdir(parents=True)
        (root / _TOKENS_REL).write_bytes(_SYNTHETIC_TOKENS)
    _age(fx.primary, tree, 200)
    rows = remove(
        fx,
        [tree],
        apply=True,
        prelude=_LATE_WRITE.format(write="[IO.File]::WriteAllText($env:T_THEIRS, 'changed')"),
        env_extra={"T_THEIRS": str(fx.primary / _TOKENS_REL)},
    )
    row = rows["clean"]
    assert row["Outcome"] == "REFUSED", row
    assert "re-checked just before the removal" in row["Reason"], row
    assert "scan-tokens.local.txt" in row["Reason"], row
    assert "ACME-SYNTHETIC-TOKEN" not in json.dumps(row)
    assert (tree / _TOKENS_REL).read_bytes() == _SYNTHETIC_TOKENS


def test_a_removed_tree_under_a_plain_parent_still_reads_removed(fx: Fx) -> None:
    """The control for the test above: the same removal, the parent left alone, reads REMOVED."""
    rows = remove(fx, [fx.tree("clean")], apply=True, prelude=_AFTER_REMOVAL)
    assert rows["clean"]["Outcome"] == "REMOVED", rows["clean"]
    assert not fx.tree("clean").exists()


@pytest.mark.parametrize("case", ["hidden", "bracketed-name", "backtick-root", "bracketed-root"])
def test_a_session_record_the_registry_read_as_a_pattern_or_skipped_occupies(
    fx: Fx, sleeper: int, case: str
) -> None:
    """Vault BACKLOG #2985. The session registry skipped a hidden record, read [1].json as 1.json,
    read a root named .claude``x as its sibling .claude`x, and dropped a root named .claude[1],
    whose sessions directory it tested as the pattern .claude1\\sessions. This pass has no second
    listing to catch any of them, so at 0a7ccdca1c each removed a tree a live session was recorded
    in. The registry lists with -Force and reads every path literally now."""
    tree = fx.tree("clean")
    _session(fx, sleeper, tree, "live1111-0000")
    occupant = fx.sessions / f"{sleeper}.json"
    if case == "hidden":
        subprocess.run(["attrib", "+h", str(occupant)], check=True, capture_output=True)
    elif case == "bracketed-root":
        # No .claude1 beside it, so the pattern test finds nothing and the root is dropped.
        moved = fx.home / ".claude[1]" / "sessions" / "9.json"
        moved.parent.mkdir(parents=True)
        occupant = occupant.rename(moved)
    else:
        # A record in a decoy the old read substituted for the occupant's own name.
        dead = {"cwd": str(fx.root), "pid": never_live_pid(), "sessionId": "d", "startedAt": 0}
        if case == "bracketed-name":
            decoy, moved = fx.sessions / "1.json", fx.sessions / "[1].json"
        else:
            decoy = fx.home / ".claude`x" / "sessions" / "9.json"
            moved = fx.home / ".claude``x" / "sessions" / "9.json"
        for p in (decoy, moved):
            p.parent.mkdir(parents=True, exist_ok=True)
        decoy.write_text(json.dumps(dead), encoding="utf-8")
        occupant = occupant.rename(moved)

    rows = remove(fx, [tree], apply=True)
    assert rows["clean"]["Outcome"] == "REFUSED", rows["clean"]
    assert "occupied: live1111 LIVE" in rows["clean"]["Reason"], rows["clean"]
    assert tree.is_dir() and fx.is_registered(tree)

    # Control: without that record, the same pass removes the tree. A hidden file deletes as is.
    occupant.unlink()
    rows = remove(fx, [tree], apply=True)
    assert rows["clean"]["Outcome"] == "REMOVED", rows["clean"]
    assert not tree.exists()


def test_the_tree_activity_reading_has_one_definition_both_removals_call() -> None:
    """#8251 item 44. Get-TreeActivity lived only in prune-merged.ps1, and this removal combined the
    git and working-tree readings by hand, so the two could drift apart. It is defined once, in
    worktree-gates.ps1, which both dot-source, and both call it."""
    worktree = ROOT / "scripts" / "worktree"
    definition = re.compile(r"^\s*function\s+Get-TreeActivity\b", re.M | re.I)
    defined_in = sorted(
        p.relative_to(ROOT).as_posix()
        for p in (ROOT / "scripts").rglob("*.ps1")
        if definition.search(p.read_text(encoding="utf-8"))
    )
    assert defined_in == ["scripts/worktree/worktree-gates.ps1"], defined_in
    for name in ("prune-merged.ps1", "finished-worktree-removal.ps1"):
        assert "Get-TreeActivity -Path" in (worktree / name).read_text(encoding="utf-8"), name
    # The hand-combined reads are gone from the removal's refusal, which now reads the shared one.
    src = HELPER.read_text(encoding="utf-8")
    body = re.search(r"^function Get-ContentRefusal \{.*?^\}", src, re.M | re.S)
    assert body, "the instrument found no Get-ContentRefusal"
    for direct in ("Get-WorktreeActivity", "Get-WorkingTreeActivity"):
        assert direct not in body.group(0), direct
