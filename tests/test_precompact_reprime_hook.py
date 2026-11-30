# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The compaction reprime hook must actually reach context, and nothing checked that it ever did.

WHY THIS FILE EXISTS. `scripts/hooks/precompact-reprime.ps1` shipped registered on `PreCompact` and
emitting `{"hookSpecificOutput":{"hookEventName":"PreCompact",...}}`. The harness rejected that
payload on every single fire:

    Hook JSON output validation failed - hookSpecificOutput.hookEventName:
    expected one of "PreToolUse" | "UserPromptSubmit" | "UserPromptExpansion" |
    "SessionStart" | "Setup" | "PreModelSwitch" | ...

Measured live 2026-09-15. `PreCompact` is a real EVENT and is not an accepted
`hookSpecificOutput.hookEventName`, so the reprime text never landed once. The hook was wired, it
ran, it exited 0, and it put nothing back.

NOTHING COULD SEE IT, AND THAT IS THE ACTUAL DEFECT. Before this file, `grep -ri precompact` over the
whole repository returned exactly two paths: the script and `.claude/settings.json`. The script's own
header said "WIRING IS NOT ASSERTED HERE ON PURPOSE", which was true and was read as "not asserted".
A hook that fires and is ignored is indistinguishable from a hook that fires and has nothing to say,
so the only way to tell them apart is to drive the script and read what comes out.

THE SHAPE IS NOT HYPOTHETICAL AND IT RECURRED WHILE THIS FILE WAS BEING WRITTEN. A refactor deleted a
function the script still called; the call threw, the script's own outer handler swallowed it, and
the hook exited 0 in perfect silence. `test_the_output_is_plain_text_and_not_a_rejected_envelope` is
what fails on that, and it fails because it asserts on OUTPUT rather than on exit status.

WHAT IS PINNED, and each is a POSTCONDITION -- the real script is run and its actual output read,
never a re-prediction of what the source ought to print:

  * the payload is plain text, not a hook-output envelope naming an event the harness refuses;
  * it is wired on an event whose exit-0 stdout the vendor documents as reaching context;
  * it speaks on a compaction restart and stays quiet on every other start, which are two arms that
    control each other -- a hook that never spoke would fail the first, and a hook whose scope guard
    was deleted would fail the second;
  * it fails OPEN on an unreadable payload, and DEGRADES rather than dying when a shared library it
    reads is absent, because going silently dead is the fault above;
  * the age it reports is never negative.

Every absence assertion here is paired with a planted positive control, because a detector that
returns nothing over a correct tree is the same observation as a detector that is broken.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
HOOK = _ROOT / "scripts" / "hooks" / "precompact-reprime.ps1"
_SEAT = _ROOT / "scripts" / "coord" / "seat.ps1"
_SETTINGS = _ROOT / ".claude" / "settings.json"
PWSH = shutil.which("pwsh") or shutil.which("powershell")

# The `tooling` marker is NOT written here. tests/conftest.py applies it from
# tests/tooling_manifest.txt, so that one reviewed list is the single definition of the tier.
pytestmark = pytest.mark.skipif(PWSH is None, reason="PowerShell is not on PATH")

_BRANCH = "reprime-fixture"

# The payload a compaction restart delivers. One constant rather than nine copies, so the three
# tests that deliberately vary it read as different at a glance.
_COMPACT_RESTART: dict[str, object] = {"source": "compact", "hook_event_name": "SessionStart"}

# THE EVENTS WHOSE EXIT-0 STDOUT IS ADDED TO CONTEXT, transcribed from the hooks reference:
#
#   "For `UserPromptSubmit`, `UserPromptExpansion`, `SessionStart`, and `PostModelSwitch` hooks,
#    Claude Code adds stdout it treats as plain text to Claude's context."
#
# This is a quoted list from the document that defines it, not an inventory somebody assembled, so
# enumerating it here does not make the completeness claim SDS-3.6 warns about. `PreCompact` is
# absent from it, and the reference documents no context-injection schema for `PreCompact` at all.
#
# `Stop` IS ABSENT AND THAT IS AN OPEN QUESTION, recorded rather than quietly decided. The reference
# does not list it here, while `scripts/hooks/seat-record.ps1` states in its own header that Stop
# output is shown to the model and relies on plain stdout for a diagnostic. Both cannot be right.
# Nothing in this module turns on the answer -- the hook under test is wired on SessionStart, which
# is listed -- so the set stays as quoted and the discrepancy is somebody's follow-up, not a guess
# made here.
_STDOUT_REACHES_CONTEXT = frozenset(
    {"UserPromptSubmit", "UserPromptExpansion", "SessionStart", "PostModelSwitch"}
)

# The exact payload the script used to emit. Kept verbatim as the planted defect for the controls
# below: a detector that cannot find the bug that actually shipped is not protecting anything.
_REJECTED_PAYLOAD = json.dumps(
    {"hookSpecificOutput": {"hookEventName": "PreCompact", "additionalContext": "seat: builder"}}
)

_EVENT_NAME_ASSIGNMENT = re.compile(r"hookEventName\s*=\s*'([^']*)'")
_AGE_LINE = re.compile(r"declared at (\S+) \(([^)]*)\)")


# --------------------------------------------------------------------------- driving the script


@dataclass(frozen=True)
class Worktree:
    """A throwaway git worktree, with the two paths the hook derives cached once.

    Both are constant for the life of the repository and each costs a process spawn, so resolving
    them per call made the suite shell out to git dozens of times for the same two strings.
    """

    path: Path
    top: str
    common: Path


def _git(cwd: Path, *args: str) -> str:
    # git prints paths in UTF-8, so a non-ASCII worktree must not decode in the locale's code page.
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        encoding="utf-8",
        timeout=120,
        check=True,
    )
    return proc.stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Worktree:
    """A real git worktree with one commit, which is what the hook reads its facts out of.

    The commit is not decoration: the hook asks `git rev-list --count HEAD`, which fails on a
    repository with no commits. `--allow-empty` buys that for one spawn, with no file to write and
    nothing to stage, and `-c` supplies the identity without two more `git config` calls.
    """
    root = tmp_path / "wt"
    root.mkdir()
    return _make_repo(root)


def _make_repo(root: Path) -> Worktree:
    """Initialise `root` as a one-commit repository and resolve the two paths the hook derives."""
    _git(root, "init", "-b", _BRANCH)
    _git(
        root,
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "user.name=Fixture",
        "commit",
        "--allow-empty",
        "-m",
        "fixture",
    )
    return Worktree(
        path=root,
        top=_git(root, "rev-parse", "--path-format=absolute", "--show-toplevel"),
        common=Path(_git(root, "rev-parse", "--path-format=absolute", "--git-common-dir")),
    )


# Sets [Console]::OutputEncoding, which is what the hook reads, then runs the hook in the same process.
# It does not check the page the console itself took: reading the property back returns the value just
# set. `Stop` makes a hook that is missing or will not parse exit non-zero, as it does run directly.
_NO_SUCH_PAGE = 90
_ON_PAGE = f"""param([string]$Hook, [int]$Page)
$ErrorActionPreference = 'Stop'
try {{
    [Console]::OutputEncoding = [System.Text.Encoding]::GetEncoding($Page)
}} catch {{
    [Console]::Error.WriteLine("cannot set console code page ${{Page}}: $_")
    exit {_NO_SUCH_PAGE}
}}
& $Hook
exit $LASTEXITCODE
"""


def run_hook(
    repo: Worktree,
    payload: dict[str, object] | None,
    script: Path = HOOK,
    page: int | None = None,
) -> str:
    """Run the hook inside `repo` with `payload` on stdin, and return its raw stdout.

    `payload=None` sends an empty stdin, which is the shape a caller that pipes nothing produces.
    `script` is varied by exactly one test, which runs a COPY planted where the shared library the
    hook dot-sources cannot be reached. `page` runs the hook on that console code page, or skips on
    a platform other than Windows that cannot set it. Windows can, so there that fails instead.
    """
    assert PWSH is not None  # the module-level skipif guarantees this at runtime
    argv = [PWSH, "-NoProfile", "-File", str(script)]
    flags = 0
    if page is not None:
        wrapper = repo.path.parent / "on-page.ps1"
        wrapper.write_text(_ON_PAGE, encoding="ascii")
        argv = [PWSH, "-NoProfile", "-File", str(wrapper), str(script), str(page)]
        # A console of its own, so that on Windows the page does not change under another process.
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(
        argv,
        input=b"" if payload is None else json.dumps(payload).encode("utf-8"),
        capture_output=True,
        cwd=repo.path,
        timeout=180,
        creationflags=flags,
    )
    stderr = proc.stderr.decode("utf-8", "replace")
    if page is not None and proc.returncode == _NO_SUCH_PAGE:
        assert os.name != "nt", f"the hook never started: {stderr}"
        pytest.skip(f"the hook never started: {stderr}")
    # Never failing the turn is a hard property of this hook, asserted on every call rather than
    # once, so no arm below can pass while the script is crashing on that input.
    assert proc.returncode == 0, f"hook exited {proc.returncode}: {stderr}"
    # STRICT UTF-8, because the harness reads the restore as UTF-8. A console code page write turns a
    # non-ASCII goal into bytes that are not UTF-8 at all (BACKLOG #5865), and this decode is what
    # makes every arm in this file notice that rather than compare mojibake.
    return proc.stdout.decode("utf-8")


def _declaration(
    repo: Worktree,
    *,
    goal: str = "fix the reprime hook",
    branch: str = _BRANCH,
    declared_at: datetime | None = None,
) -> None:
    """Write a declaration for `repo` in the shape `scripts/coord/seat.ps1` writes.

    `declaredAt` is stored as UTC with a trailing `Z`, which is what seat.ps1 emits and what the age
    arithmetic has to survive. The hand-built record is what lets the clock arms below choose an
    age; `test_the_hook_reads_the_record_seat_ps1_actually_writes` is the arm that checks this shape
    against the real writer rather than against itself.
    """
    when = declared_at or (datetime.now(UTC) - timedelta(hours=3))
    seat_dir = repo.common / "mefor-coord" / "seats" / "box"
    seat_dir.mkdir(parents=True, exist_ok=True)
    (seat_dir / "declared.json").write_text(
        json.dumps(
            {
                "seat": "builder",
                "goal": goal,
                "branch": branch,
                "declaredAt": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "worktree": repo.top,
            }
        ),
        encoding="utf-8",
    )


def _age_line(out: str) -> tuple[str, str]:
    """The reported timestamp and age text, or a failure naming what was actually printed."""
    found = _AGE_LINE.search(out)
    assert found is not None, f"no 'declared at ... (...)' line was reported at all: {out}"
    return found.group(1), found.group(2)


# ------------------------------------------------------------------- the payload the harness takes


def _hook_envelope_event(stdout: str) -> str | None:
    """The `hookSpecificOutput.hookEventName` in `stdout`, or None if it is not such an envelope."""
    try:
        parsed = json.loads(stdout)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    specific = parsed.get("hookSpecificOutput")
    if not isinstance(specific, dict):
        return None
    name = specific.get("hookEventName")
    return name if isinstance(name, str) else None


def test_the_output_is_plain_text_and_not_a_rejected_envelope(repo: Worktree) -> None:
    """The regression itself, read off the script's actual stdout.

    Asserting "not an envelope" rather than "the event name is in some accepted set" is deliberate.
    The accepted set was only ever observed TRUNCATED, in an error message ending in `| ...`, so any
    list of it written here would be a completeness claim nobody can stand behind. What this hook
    decided instead is checkable with no such list: it emits plain text.

    The non-empty assertion is the one that earns its keep twice. It caught the original defect, and
    it caught a refactor that left the script calling a function that no longer existed.
    """
    _declaration(repo)
    out = run_hook(repo, _COMPACT_RESTART)

    assert out.strip(), "the hook said nothing on a compaction restart; that is the whole defect"
    # The catch now prints what it gathered, so non-empty alone no longer detects a throw.
    assert "RESTORE INCOMPLETE" not in out, f"the normal path threw: {out}"
    event = _hook_envelope_event(out)
    assert event is None, (
        f"the hook emitted a hook-output envelope naming {event!r}. Exit-0 stdout is added to "
        "context as PLAIN TEXT for the events that support it, and an envelope naming an event the "
        "harness does not accept is rejected wholesale -- which is how this hook spent its entire "
        "life putting nothing back."
    )


def test_the_envelope_detector_can_actually_fail() -> None:
    """The positive control for the check above.

    Run against the exact payload that shipped. A detector that returns None here cannot see the bug
    it was written for, and the assertion above is passing over a correct file for the wrong reason.
    """
    assert _hook_envelope_event(_REJECTED_PAYLOAD) == "PreCompact"


def test_the_source_names_no_hook_event_at_all() -> None:
    """Grep for the one edit that would put the rejected envelope back.

    The behavioural test above catches the current script, and it cannot see INTENT. The tempting
    change here is small and looks like a fix -- re-adding `hookEventName` with `SessionStart` in it,
    now that the event is right. That would still be wrong: this hook is wired alongside others on
    the same event, and an envelope replaces the plain-text path rather than adding to it.
    """
    names = _EVENT_NAME_ASSIGNMENT.findall(HOOK.read_text(encoding="utf-8"))
    assert not names, f"the script assigns hookEventName again: {names}"


def test_the_source_grep_can_actually_fail(tmp_path: Path) -> None:
    """Positive control for the grep above, against the assignment that shipped."""
    planted = tmp_path / "planted.ps1"
    planted.write_text("    hookEventName     = 'PreCompact'\n", encoding="utf-8")
    assert _EVENT_NAME_ASSIGNMENT.findall(planted.read_text(encoding="utf-8")) == ["PreCompact"]


# ------------------------------------------------------------------------------------ the wiring


def _events_wiring_the_hook() -> list[str]:
    """Every settings.json hook event whose handler list references this script."""
    settings = json.loads(_SETTINGS.read_text(encoding="utf-8"))
    return [
        event
        for event, groups in settings.get("hooks", {}).items()
        for group in groups
        for handler in group.get("hooks", [])
        for token in [handler.get("command", ""), *handler.get("args", [])]
        if isinstance(token, str) and HOOK.name in token
    ]


def test_the_hook_is_wired_on_an_event_whose_stdout_reaches_context() -> None:
    """Being wired is not the property that matters; being wired somewhere the output LANDS is.

    This is deliberately not an assertion that `PreCompact` is absent from the file. A leftover
    registration on an event that cannot carry stdout is harmless once the script keeps quiet there,
    and `test_a_leftover_registration_on_another_event_stays_quiet` is what pins that. Asserting the
    file's shape instead of the behaviour would fail for a reason nobody has to care about.
    """
    events = _events_wiring_the_hook()
    assert events, f"{HOOK.name} is referenced by no hook handler in {_SETTINGS}"
    assert set(events) & _STDOUT_REACHES_CONTEXT, (
        f"{HOOK.name} is wired only on {sorted(set(events))}, and none of those events add exit-0 "
        f"stdout to context. The documented set is {sorted(_STDOUT_REACHES_CONTEXT)}. A hook wired "
        "outside it runs, exits 0, and is discarded -- with no error anywhere."
    )


def test_precompact_is_not_an_event_that_can_carry_this_output() -> None:
    """The fact the whole change turns on, stated once so a future edit cannot quietly assume it.

    Without this, widening the set to include `PreCompact` would let the wiring test above pass over
    a PreCompact-only registration, which is the exact arrangement that shipped.
    """
    assert "PreCompact" not in _STDOUT_REACHES_CONTEXT


# ------------------------------------------------------------------------------------- the scope


def test_a_compaction_restart_restores_the_seat_and_goal(repo: Worktree) -> None:
    _declaration(repo, goal="fix the reprime hook")
    out = run_hook(repo, _COMPACT_RESTART)

    assert "SEAT: builder" in out, f"the seat was not restored: {out}"
    assert "GOAL: fix the reprime hook" in out, f"the goal was not restored: {out}"


def test_every_other_kind_of_start_says_nothing(repo: Worktree) -> None:
    """The other arm of the discriminating pair.

    Together with the test above this separates a working scope guard from both failure shapes: a
    hook that says nothing ever passes this one and fails that one, and a hook with no guard at all
    passes that one and fails this one. Neither test is worth much alone.

    `fork` is here because the guard's property is "not a compaction", not "one of the three starts
    somebody listed" -- a list of the others is one short the day the harness adds another source.
    """
    _declaration(repo)
    for source in ("startup", "resume", "clear", "fork"):
        out = run_hook(repo, {"source": source, "hook_event_name": "SessionStart"})
        assert out == "", f"the hook spoke on a {source} start, which seat-declare-prompt.ps1 owns"


def test_a_leftover_registration_on_another_event_stays_quiet(repo: Worktree) -> None:
    """A PreCompact payload carries no `source`, so the event name is what has to stop it."""
    _declaration(repo)
    out = run_hook(repo, {"hook_event_name": "PreCompact", "trigger": "auto"})
    assert out == "", f"the hook spoke on PreCompact, where its stdout is discarded: {out}"


@pytest.mark.parametrize(
    ("payload", "why"),
    [
        (None, "nothing on stdin at all"),
        ({}, "a payload naming neither the source nor the event"),
        ({"source": "", "hook_event_name": ""}, "both discriminators present and empty"),
    ],
    ids=["no-stdin", "empty-object", "empty-strings"],
)
def test_an_unreadable_payload_fails_open(
    repo: Worktree, payload: dict[str, object] | None, why: str
) -> None:
    """Silence must be a DECISION the hook can defend, never the residue of a failed read.

    The guard goes quiet only when it can positively read a payload saying this is not a compaction.
    A hook that says something unnecessary is a nuisance somebody notices; a hook that silently says
    nothing is the defect this whole module exists to catch.
    """
    _declaration(repo)
    out = run_hook(repo, payload)
    assert out.strip(), f"the hook went silent on {why}, which is the fail-CLOSED direction"


def _planted_hook(tmp_path: Path, source: str) -> Path:
    """`source` as the hook, beside the shared-root resolver and without config-roots.ps1."""
    planted = tmp_path / "scripts" / "hooks" / HOOK.name
    planted.parent.mkdir(parents=True)
    planted.write_text(source, encoding="utf-8")
    (tmp_path / "scripts" / "coord").mkdir()
    shutil.copy2(HOOK.parents[1] / "coord" / "coord-root.ps1", tmp_path / "scripts" / "coord")
    return planted


def test_a_missing_shared_library_costs_the_age_and_not_the_reprime(
    repo: Worktree, tmp_path: Path
) -> None:
    """The hook dot-sources `coord/config-roots.ps1` for its UTC helper. A checkout without it must
    still restore the seat, the goal and any held ledger numbers.

    THIS IS NOT A THEORETICAL ARM. Exactly this shape fired while the hook was being written: the
    call to the shared helper threw, the script's outer handler swallowed it, and the whole reprime
    vanished in silence. Running a COPY of the script from a directory with no sibling `coord/` is
    what reproduces a missing library without touching the real tree.
    """
    # The resolver comes along, so this arm still measures what it was written for: the UTC helper's
    # absence. A missing resolver is a different, deliberate skip (docs/COORD-SHARED-ROOT.md).
    planted = _planted_hook(tmp_path, HOOK.read_text(encoding="utf-8"))
    assert not (tmp_path / "scripts" / "coord" / "config-roots.ps1").exists(), (
        "the library must be unreachable"
    )

    _declaration(repo, goal="survive a missing library")
    out = run_hook(repo, _COMPACT_RESTART, script=planted)

    assert "SEAT: builder" in out, f"the seat was lost with the library: {out}"
    assert "GOAL: survive a missing library" in out, f"the goal was lost with the library: {out}"
    assert "declared at" not in out, f"an age was reported with no helper to compute it: {out}"


# ------------------------------------------------------------- the facts it puts back


def test_the_hook_reads_the_record_seat_ps1_actually_writes(repo: Worktree) -> None:
    """The one arm that does not write its own record, so the two halves cannot drift apart.

    Every other test here hand-builds the declaration in the shape the hook expects, which proves
    the reader is self-consistent and nothing about the writer. If `seat.ps1` renamed a field, the
    hook would stop finding declarations and this module would stay green. Driving the real writer
    once closes that: the record under test is the record the fleet actually produces.
    """
    assert PWSH is not None
    declared = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(_SEAT)]
        + ["-Declare", "-Seat", "builder", "-Goal", "written by the real seat.ps1"],
        cwd=repo.path,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert declared.returncode == 0, f"seat.ps1 -Declare failed: {declared.stderr}"

    out = run_hook(repo, _COMPACT_RESTART)
    assert "GOAL: written by the real seat.ps1" in out, (
        f"the hook could not read a record seat.ps1 wrote. The two halves have drifted: {out}"
    )


def test_a_held_ledger_number_is_reported(repo: Worktree) -> None:
    """The one restored fact with a permanent cost attached: an unfiled number burns with the tree."""
    _declaration(repo)
    _good_allocation(repo, title="a held allocation")

    out = run_hook(repo, _COMPACT_RESTART)
    assert "#4242" in out, f"the held ledger number was not restored: {out}"
    assert "a held allocation" in out, f"the allocation's title was not restored: {out}"


def test_an_undeclared_worktree_says_so_rather_than_nothing(repo: Worktree) -> None:
    """Legible silence. "Never declared" and "declared, then compacted away" have opposite fixes."""
    (repo.common / "mefor-coord").mkdir(parents=True, exist_ok=True)

    out = run_hook(repo, _COMPACT_RESTART)
    assert "not declared" in out, f"an undeclared worktree rendered as blank: {out}"
    assert "seat.ps1 -Declare" in out, "the hook must repeat the command that fixes it"


def test_a_declaration_from_another_branch_is_flagged_rather_than_adopted(repo: Worktree) -> None:
    """A worktree outlives the session that declared in it, and a stale goal reads as authoritative."""
    _declaration(repo, goal="somebody else's work", branch="a-previous-occupant")

    out = run_hook(repo, _COMPACT_RESTART)
    assert "NOT YOURS" in out, f"a previous occupant's goal was restored as current: {out}"
    assert "a-previous-occupant" in out, "the branch that discriminates them must be named"


# ------------------------------------------------------------- one bad record among good ones

# BACKLOG #5865: under strict mode each of these threw to the outer catch, which exits 0 with no
# output, so one bad file cost the seat, the goal and the held numbers.
_BAD_BODIES = {
    "zero-byte": "",
    "empty-object": "{}",
    "json-null": "null",
    "empty-array": "[]",
    "bare-number": "5",
}
# These only reach the unguarded reads when the record names this worktree.
_BAD_FOR_THIS_TREE: dict[str, dict[str, str]] = {
    "worktree-only": {},
    "goal-without-seat": {"goal": "BAD-RECORD-GOAL"},
}
# The allocation reader never reads `goal`, so that shape would only repeat worktree-only there.
_BAD_CASES = [
    (kind, shape)
    for kind in ("seats", "alloc")
    for shape in (*_BAD_BODIES, *_BAD_FOR_THIS_TREE)
    if (kind, shape) != ("alloc", "goal-without-seat")
]
_UNREADABLE_ALLOC = "UNREADABLE LEDGER RECORD"
_UNATTRIBUTED_ALLOC = "LEDGER RECORDS NOT ATTRIBUTED"


def _good_allocation(repo: Worktree, title: str = "a held one") -> None:
    alloc = repo.common / "mefor-coord" / "alloc" / "adr"
    alloc.mkdir(parents=True, exist_ok=True)
    (alloc / "4242.json").write_text(
        json.dumps({"number": 4242, "kind": "adr", "title": title, "worktree": repo.top}),
        encoding="utf-8",
    )


def _plant_newest(directory: Path, name: str, body: str) -> Path:
    """Write `body` with a modified time ahead of every other record, so it is read first."""
    directory.mkdir(parents=True, exist_ok=True)
    planted = directory / name
    planted.write_text(body, encoding="utf-8")
    ahead = time.time() + 60
    os.utime(planted, (ahead, ahead))
    return planted


@pytest.mark.parametrize(("kind", "shape"), _BAD_CASES)
def test_one_bad_record_does_not_cost_the_restore(repo: Worktree, kind: str, shape: str) -> None:
    """The good declaration and the good held number both survive a bad record beside them."""
    _declaration(repo, goal="the good goal")
    _good_allocation(repo)
    subdir = "box" if kind == "seats" else "adr"
    body = (
        _BAD_BODIES[shape]
        if shape in _BAD_BODIES
        else json.dumps({**_BAD_FOR_THIS_TREE[shape], "worktree": repo.top})
    )
    _plant_newest(repo.common / "mefor-coord" / kind / subdir, "9999.json", body)

    out = run_hook(repo, _COMPACT_RESTART)

    assert "SEAT: builder" in out, f"{kind}/{shape} cost the seat: {out!r}"
    assert "GOAL: the good goal" in out, f"{kind}/{shape} cost the goal: {out!r}"
    assert "#4242" in out, f"{kind}/{shape} cost the held number: {out!r}"
    if kind == "alloc" and shape in _BAD_FOR_THIS_TREE:
        assert "#9999" in out, f"the filename names this held number, and it vanished: {out!r}"
    if kind == "alloc" and shape in _BAD_BODIES:
        assert _UNATTRIBUTED_ALLOC in out, f"a record that could be this tree's vanished: {out!r}"


def test_the_retired_allocator_tombstone_is_not_counted(repo: Worktree) -> None:
    """The ownerless record that exists on purpose, and the near miss that must still count."""
    _declaration(repo)
    alloc = repo.common / "mefor-coord" / "alloc" / "adr"
    tombstone = {"tombstone": True, "worktree": "", "branch": ""}
    _plant_newest(alloc, "1000000.json", json.dumps(tombstone))
    assert _UNATTRIBUTED_ALLOC not in run_hook(repo, _COMPACT_RESTART)

    _plant_newest(alloc, "1000000.json", json.dumps({**tombstone, "tombstone": "true"}))
    assert _UNATTRIBUTED_ALLOC in run_hook(repo, _COMPACT_RESTART)


def test_a_line_break_in_a_record_cannot_forge_a_restored_line(repo: Worktree) -> None:
    _declaration(repo)
    _good_allocation(repo, title="t\n\nSEAT: FORGED\nGOAL: FORGED")

    out = run_hook(repo, _COMPACT_RESTART)

    assert "#4242" in out, out
    assert not re.search(r"^(SEAT|GOAL): FORGED", out, re.MULTILINE), out


def test_a_non_ascii_digit_filename_is_not_a_held_number(repo: Worktree) -> None:
    _declaration(repo)
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "\u0664\u0662.json",
        json.dumps({"worktree": repo.top}),
    )

    assert _UNREADABLE_ALLOC in run_hook(repo, _COMPACT_RESTART)


@pytest.mark.parametrize("fields", [{}, {"number": 5}], ids=["no-number", "body-number"])
def test_a_record_of_this_tree_with_no_numeric_filename_is_reported(
    repo: Worktree, fields: dict[str, int]
) -> None:
    """The filename is the number (alloc.ps1), so a body's number does not make this one readable."""
    _declaration(repo)
    planted = _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "notes.json",
        json.dumps({**fields, "worktree": repo.top}),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert _UNREADABLE_ALLOC in out, f"a record this tree may hold vanished: {out!r}"
    assert planted.name in out, f"the line does not name the file to read: {out!r}"


def test_another_worktrees_unreadable_allocation_is_not_reported(repo: Worktree) -> None:
    """The control for the test above: it is about THIS tree's records, not every bad file."""
    _declaration(repo)
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "notes.json",
        json.dumps({"worktree": repo.top + "-sibling"}),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "GOAL:" in out, out
    assert _UNREADABLE_ALLOC not in out, f"another tree's record was claimed: {out!r}"


def test_a_newer_goal_with_no_seat_is_restored(repo: Worktree) -> None:
    """`seat.ps1 -Declare -Goal` without -Seat writes this, so it is the newest stated intent."""
    _declaration(repo, goal="an older goal")
    _plant_newest(
        repo.common / "mefor-coord" / "seats" / "box",
        "newer.json",
        json.dumps(
            {"seat": None, "goal": "a goal with no seat", "branch": _BRANCH, "worktree": repo.top}
        ),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "GOAL: a goal with no seat" in out, out
    assert "SEAT: (none recorded)" in out, out
    assert "an older goal" not in out, out


@pytest.mark.parametrize("goal", ["   ", "\n", 5, {"k": 1}], ids=["blank", "newline", "int", "obj"])
def test_a_damaged_goal_does_not_displace_a_good_declaration(repo: Worktree, goal: object) -> None:
    _declaration(repo, goal="the good goal")
    _plant_newest(
        repo.common / "mefor-coord" / "seats" / "box",
        "newer.json",
        json.dumps({"seat": "builder", "goal": goal, "branch": _BRANCH, "worktree": repo.top}),
    )

    assert "GOAL: the good goal" in run_hook(repo, _COMPACT_RESTART)


@pytest.mark.parametrize("worktree", [5, True, {"p": "x"}], ids=["int", "bool", "object"])
def test_a_non_string_worktree_is_counted_not_lost(repo: Worktree, worktree: object) -> None:
    _declaration(repo)
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "7001.json",
        json.dumps({"worktree": worktree}),
    )

    assert _UNATTRIBUTED_ALLOC in run_hook(repo, _COMPACT_RESTART)


@pytest.mark.parametrize("extra", ["\u200b", "\u200d", "\x01"], ids=["zwsp", "zwj", "control"])
def test_a_path_differing_by_an_ignorable_character_is_another_tree(
    repo: Worktree, extra: str
) -> None:
    """A culture-sensitive compare ignores these characters, so it would call the paths equal."""
    _declaration(repo, goal="the good goal")
    other = repo.top + extra
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "7004.json",
        json.dumps({"worktree": other}),
    )
    _plant_newest(
        repo.common / "mefor-coord" / "seats" / "box",
        "newer.json",
        json.dumps({"seat": "builder", "goal": "ANOTHER-TREE", "worktree": other}),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "#7004" not in out, out
    assert "ANOTHER-TREE" not in out, out
    assert "GOAL: the good goal" in out, out


def test_the_identity_compare_keeps_case_and_separator_folding(repo: Worktree) -> None:
    """The control for the test above: an ordinal compare must not start refusing this tree."""
    same = repo.top.swapcase().replace("/", "\\") + "\\"
    _declaration(repo, goal="the good goal")
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "7006.json",
        json.dumps({"worktree": same}),
    )
    _plant_newest(
        repo.common / "mefor-coord" / "seats" / "box",
        "newer.json",
        json.dumps({"seat": "builder", "goal": "same tree", "branch": _BRANCH, "worktree": same}),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "#7006" in out, out
    assert "GOAL: same tree" in out, out


@pytest.mark.parametrize(
    "goal",
    ["2026-11-22T10:00:00Z", "2026-11-22T10:00:00+05:00", "2026-11-22T10:00:00"],
    ids=["utc", "offset", "no-zone"],
)
def test_a_goal_that_parses_as_a_date_is_restored_as_written(repo: Worktree, goal: str) -> None:
    """ConvertFrom-Json turns this text into a [datetime], and it is still the stated goal."""
    _declaration(repo, goal=goal)

    assert f"GOAL: {goal}\n" in run_hook(repo, _COMPACT_RESTART)


@pytest.mark.parametrize(
    ("fields", "shown"),
    [
        ({"goal": "a goal with no seat key"}, "a goal with no seat key"),
        ({"goal": "2026-11-22T10:00:00Z"}, "2026-11-22T10:00:00Z"),
        ({"seat": "builder", "goal": 5}, "5"),
        ({"seat": "builder", "goal": "   "}, None),
        ({}, None),
    ],
    ids=["seatless", "seatless-date", "non-string", "blank", "worktree-only"],
)
def test_only_damaged_records_are_not_reported_as_never_declared(
    repo: Worktree, fields: dict[str, object], shown: str | None
) -> None:
    """A damaged record is not the never-declared case, and any goal it holds is still shown."""
    planted = _plant_newest(
        repo.common / "mefor-coord" / "seats" / "box",
        "damaged.json",
        json.dumps({**fields, "worktree": repo.top}),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "SEAT: not declared" not in out, out
    assert "never asked" not in out, out
    assert "DAMAGED" in out, out
    assert planted.name in out, f"the line does not name the file to read: {out!r}"
    assert "seat.ps1 -Declare" in out, out
    if shown is not None:
        assert shown in out, f"a goal the record holds was lost: {out!r}"


def test_a_newer_damaged_goal_is_shown_beside_an_older_declaration(repo: Worktree) -> None:
    """The record is newest, so its goal may supersede the good one and must not vanish."""
    _declaration(repo, goal="an older good goal")
    _plant_newest(
        repo.common / "mefor-coord" / "seats" / "box",
        "damaged.json",
        json.dumps({"goal": "a newer damaged goal", "worktree": repo.top}),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "GOAL: an older good goal" in out, out
    assert "UNVERIFIED: a newer damaged goal" in out, out
    assert not re.search(r"^GOAL: a newer damaged goal", out, re.MULTILINE), out


@pytest.mark.parametrize("body", ["", '{"seat":"builder","goal":"torn'], ids=["empty", "torn"])
def test_an_unreadable_seat_record_is_not_called_never_declared(repo: Worktree, body: str) -> None:
    """It could be this tree's, so the hook cannot say that nothing on disk carries a goal."""
    _plant_newest(repo.common / "mefor-coord" / "seats" / "box", "torn.json", body)

    out = run_hook(repo, _COMPACT_RESTART)

    assert "Nothing on disk carries a goal" not in out, out
    assert "1 seat record(s) cannot be read" in out, out
    assert "seat.ps1 -Declare" in out, out


def test_a_seat_record_with_a_null_goal_is_still_never_declared(repo: Worktree) -> None:
    """The control: seat.ps1 writes this shape before any declaration, so it is not damage."""
    _plant_newest(
        repo.common / "mefor-coord" / "seats" / "box",
        "heartbeat.json",
        json.dumps({"seat": None, "goal": None, "worktree": repo.top}),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "SEAT: not declared" in out, out
    assert "DAMAGED" not in out, out


def test_a_one_element_array_allocation_is_not_a_held_number(repo: Worktree) -> None:
    """remove.ps1 reads this as 'is not one JSON object', so it must not read as a normal hold."""
    _declaration(repo)
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "7005.json",
        json.dumps([{"worktree": repo.top, "title": "wrapped"}]),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "#7005" not in out, out
    assert _UNATTRIBUTED_ALLOC in out, out


def test_a_throwing_ledger_renderer_keeps_the_held_numbers(repo: Worktree, tmp_path: Path) -> None:
    """The block never printed, so the raw facts and the caveat must both still reach context."""
    marker = "function Get-LedgerLines {\n"
    source = HOOK.read_text(encoding="utf-8")
    assert source.count(marker) == 1
    planted = _planted_hook(tmp_path, source.replace(marker, f"{marker}    throw 'planted'\n"))
    _declaration(repo)
    _good_allocation(repo)
    alloc = repo.common / "mefor-coord" / "alloc" / "adr"
    _plant_newest(alloc, "notes.json", json.dumps({"worktree": repo.top}))
    _plant_newest(alloc, "7007.json", "{not json")

    out = run_hook(repo, _COMPACT_RESTART, script=planted)

    assert "#4242" in out, out
    assert "notes.json" in out, out
    assert _UNATTRIBUTED_ALLOC in out, out
    assert "LEDGER NUMBERS: not fully checked" in out, out
    assert "RESTORE INCOMPLETE" in out, out


def test_another_hosts_blank_worktree_record_is_not_counted(repo: Worktree) -> None:
    _declaration(repo)
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "7003.json",
        json.dumps({"worktree": "", "host": "OTHERPC"}),
    )

    assert _UNATTRIBUTED_ALLOC not in run_hook(repo, _COMPACT_RESTART)


def test_a_throw_before_the_ledger_scan_says_it_was_not_checked(
    repo: Worktree, tmp_path: Path
) -> None:
    marker = "\n    if ($declared) {"
    source = HOOK.read_text(encoding="utf-8")
    assert source.count(marker) == 1
    planted = _planted_hook(tmp_path, source.replace(marker, f"\n    throw 'planted'{marker}"))
    _declaration(repo)

    assert "LEDGER NUMBERS: not fully checked" in run_hook(repo, _COMPACT_RESTART, script=planted)


def test_a_throwing_ledger_helper_does_not_empty_the_catch(repo: Worktree, tmp_path: Path) -> None:
    """The helper the catch itself calls can be the one that threw on the main path."""
    marker = "function Get-LedgerLines {\n"
    source = HOOK.read_text(encoding="utf-8")
    assert source.count(marker) == 1
    planted = _planted_hook(tmp_path, source.replace(marker, f"{marker}    throw 'planted'\n"))
    _declaration(repo, goal="survive a helper throw")

    out = run_hook(repo, _COMPACT_RESTART, script=planted)

    assert "GOAL: survive a helper throw" in out, out
    assert "RESTORE INCOMPLETE" in out, out
    assert f"BRANCH: {_BRANCH}" in out, out


@pytest.mark.parametrize(
    ("marker", "goal_gathered", "number_gathered"),
    [
        ("\n    if ($declared) {", False, False),
        ("\n    $lines += @(Get-LedgerLines $held $unreadable", True, True),
    ],
    ids=["before-the-first-line", "after-the-allocation-loop"],
)
def test_a_throw_keeps_what_was_already_gathered(
    repo: Worktree, tmp_path: Path, marker: str, goal_gathered: bool, number_gathered: bool
) -> None:
    """Any throw past the guarded reads must degrade the restore, never empty it."""
    source = HOOK.read_text(encoding="utf-8")
    assert source.count(marker) == 1
    planted = _planted_hook(tmp_path, source.replace(marker, f"\n    throw 'planted'{marker}"))
    _declaration(repo, goal="survive a throw")
    _good_allocation(repo)

    out = run_hook(repo, _COMPACT_RESTART, script=planted)

    assert "RESTORE INCOMPLETE" in out, out
    assert f"BRANCH: {_BRANCH}" in out, out
    assert ("GOAL: survive a throw" in out) is goal_gathered, out
    assert ("#4242" in out) is number_gathered, out


# ----------------------------------------------------------------------------- the reported age


def test_a_fresh_declaration_is_not_reported_as_negative(repo: Worktree) -> None:
    """A six-minute-old declaration reported "-0.2 days old". Measured 2026-09-15.

    `ConvertFrom-Json` hands back `declaredAt` as a [datetime] with Kind=Utc, and casting it to a
    string renders the UTC WALL CLOCK with no zone marker. Re-parsing that gives Kind=Unspecified,
    which subtracts as though it were local -- so the age was wrong by exactly the UTC offset, and
    negative anywhere west of Greenwich. The number stayed plausible, which is why it survived.
    """
    _declaration(repo, declared_at=datetime.now(UTC) - timedelta(minutes=6))
    _stamp, age = _age_line(run_hook(repo, _COMPACT_RESTART))

    assert not age.lstrip().startswith("-"), (
        f"a declaration made six minutes ago reports a negative age: {age!r}. "
        "The UTC instant is being compared against a local clock."
    )
    assert "minutes old" in age, f"six minutes should read in minutes: {age!r}"


def test_an_hours_old_declaration_reads_in_hours(repo: Worktree) -> None:
    """The discriminating arm. A hook that printed one constant cannot pass this and the one above."""
    _declaration(repo, declared_at=datetime.now(UTC) - timedelta(hours=5))
    _stamp, age = _age_line(run_hook(repo, _COMPACT_RESTART))

    assert "5 hours old" in age, f"expected roughly five hours: {age!r}"


def test_a_future_timestamp_is_named_as_clock_skew(repo: Worktree) -> None:
    """A negative age is not a small age, and rounding it to zero hides the only fault in the line."""
    _declaration(repo, declared_at=datetime.now(UTC) + timedelta(hours=4))
    out = run_hook(repo, _COMPACT_RESTART)

    assert "FUTURE" in out, f"a timestamp ahead of this clock was not reported as such: {out}"


def test_the_reported_timestamp_carries_its_offset(repo: Worktree) -> None:
    """A bare wall clock for a UTC instant reads as local and is wrong by the offset."""
    _declaration(repo)
    stamp, _age = _age_line(run_hook(repo, _COMPACT_RESTART))

    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})", stamp), (
        f"the timestamp carries no zone and cannot be read unambiguously: {stamp!r}"
    )


def _record(common: Path, box: str, *, worktree: str, branch: str, goal: str) -> None:
    seat_dir = common / "mefor-coord" / "seats" / box
    seat_dir.mkdir(parents=True, exist_ok=True)
    (seat_dir / "declared.json").write_text(
        json.dumps(
            {
                "seat": "builder",
                "goal": goal,
                "branch": branch,
                "declaredAt": (datetime.now(UTC) - timedelta(hours=1)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
                "worktree": worktree,
            }
        ),
        encoding="utf-8",
    )


@pytest.fixture
def primary_and_worktree(repo: Worktree, tmp_path: Path) -> tuple[Worktree, str]:
    """`repo` as a primary checkout, plus a linked worktree with its own declaration."""
    wt = tmp_path / "linked"
    _git(repo.path, "worktree", "add", "-q", "-b", "linked", str(wt))
    wt_top = _git(wt, "rev-parse", "--path-format=absolute", "--show-toplevel")
    _record(repo.common, "primary", worktree=repo.top, branch=_BRANCH, goal="PRIMARY-GOAL")
    _record(repo.common, "linked", worktree=wt_top, branch="linked", goal="WORKTREE-GOAL")
    return repo, wt_top


def test_the_payload_cwd_names_the_worktree_it_restores(primary_and_worktree) -> None:
    """THE DESKTOP APP STARTS A WORKTREE SESSION'S HOOKS IN THE PRIMARY CHECKOUT.

    Measured 2026-10-12: it passes `--project-config-root <primary>`, and a hook's working directory
    followed it. Only the payload `cwd` named the worktree. So at each compaction of session 07991bb9
    this hook restored the PRIMARY's batch-189 declaration into a Lander's context, beside the
    worktree's own role card. The hook now moves to the payload `cwd` before any git read.
    """
    repo, wt_top = primary_and_worktree
    out = run_hook(repo, {**_COMPACT_RESTART, "cwd": wt_top})
    assert "GOAL: WORKTREE-GOAL" in out, out
    assert "PRIMARY-GOAL" not in out, out


def test_without_a_payload_cwd_it_reads_where_it_runs(primary_and_worktree) -> None:
    """The control: with no `cwd` the same call reads the primary, so the arm above can fail."""
    repo, _ = primary_and_worktree
    out = run_hook(repo, _COMPACT_RESTART)
    assert "GOAL: PRIMARY-GOAL" in out, out
    assert "WORKTREE-GOAL" not in out, out


# ------------------------------------- what a restored declaration must not pass over in silence
# BACKLOG #5865, the remainder engine PR 3148 left. Each arm below plants a record NEWER than a good
# declaration and asserts it is named beside the restored goal, with the same record planted OLDER
# as the control: the seat loop stops at the declaration, so only newer records can supersede it.

_SEATS_BOX = ("mefor-coord", "seats", "box")
_NEWER_UNATTRIBUTED_SEAT = "NEWER seat record(s) cannot be read"
_NEWER_GOALLESS = "NEWER record(s) for this worktree carry no goal"


def _plant_older(directory: Path, name: str, body: str) -> Path:
    """Write `body` with a modified time behind the declaration, so the loop stops before it."""
    planted = _plant_newest(directory, name, body)
    behind = time.time() - 3600
    os.utime(planted, (behind, behind))
    return planted


@pytest.mark.parametrize("body", ["", '{"seat":"lander","goal":"newer torn'], ids=["empty", "torn"])
def test_a_newer_unreadable_seat_record_is_named_beside_the_declaration(
    repo: Worktree, body: str
) -> None:
    """It could be this tree's newer goal, so the older one is not restored as the whole story."""
    _declaration(repo, goal="an older good goal")
    seats = repo.common.joinpath(*_SEATS_BOX)
    _plant_older(seats, "torn.json", body)
    assert _NEWER_UNATTRIBUTED_SEAT not in run_hook(repo, _COMPACT_RESTART)

    _plant_newest(seats, "torn.json", body)
    out = run_hook(repo, _COMPACT_RESTART)

    assert "GOAL: an older good goal" in out, out
    assert f"1 {_NEWER_UNATTRIBUTED_SEAT}" in out, out
    assert "torn.json" in out, f"the line does not name the file to read: {out!r}"


@pytest.mark.parametrize(
    ("fields", "seat"),
    [
        ({"seat": "lander", "goal": None, "declaredAt": "2026-11-29T00:00:00Z"}, "lander"),
        ({"seat": None, "goal": None}, None),
        ({"seat": "lander"}, "lander"),
    ],
    ids=["declared-without-goal", "heartbeat", "no-goal-key"],
)
def test_a_newer_goalless_record_is_named_beside_the_declaration(
    repo: Worktree, fields: dict[str, object], seat: str | None
) -> None:
    """`seat.ps1 -Declare -Seat` with no -Goal, or a later session that never declared."""
    _declaration(repo, goal="an older good goal")
    seats = repo.common.joinpath(*_SEATS_BOX)
    body = json.dumps({**fields, "branch": _BRANCH, "worktree": repo.top})
    _plant_older(seats, "later.json", body)
    assert _NEWER_GOALLESS not in run_hook(repo, _COMPACT_RESTART)

    planted = _plant_newest(seats, "later.json", body)
    out = run_hook(repo, _COMPACT_RESTART)

    assert "GOAL: an older good goal" in out, out
    assert f"1 {_NEWER_GOALLESS}" in out, out
    assert planted.name in out, f"the line does not name the file to read: {out!r}"
    if seat:
        assert f"seat '{seat}'" in out, out


@pytest.mark.parametrize("host", [5, True, {"name": "x"}], ids=["int", "bool", "object"])
def test_a_damaged_host_allocation_of_this_tree_is_listed(repo: Worktree, host: object) -> None:
    """A host that is not text is not checkable here, which is not the same as another machine's."""
    _declaration(repo)
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "7100.json",
        json.dumps({"title": "held", "worktree": repo.top, "host": host}),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "LEDGER RECORD WITH NO READABLE HOST" in out, out
    assert "7100.json held" in out, f"the record and its number were not named: {out!r}"


@pytest.mark.parametrize("host", [5, True, {"name": "x"}], ids=["int", "bool", "object"])
def test_a_damaged_host_allocation_naming_no_tree_is_counted(repo: Worktree, host: object) -> None:
    _declaration(repo)
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "7100.json",
        json.dumps({"title": "held", "worktree": "", "host": host}),
    )

    assert _UNATTRIBUTED_ALLOC in run_hook(repo, _COMPACT_RESTART)


def test_a_damaged_host_tombstone_is_still_a_tombstone(repo: Worktree) -> None:
    """The exact retired-allocator record exists on purpose; its near miss must still count."""
    _declaration(repo)
    alloc = repo.common / "mefor-coord" / "alloc" / "adr"
    tombstone = {"tombstone": True, "worktree": "", "branch": "", "host": 5}
    _plant_newest(alloc, "1000000.json", json.dumps(tombstone))
    assert _UNATTRIBUTED_ALLOC not in run_hook(repo, _COMPACT_RESTART)

    _plant_newest(alloc, "1000000.json", json.dumps({**tombstone, "tombstone": "true"}))
    assert _UNATTRIBUTED_ALLOC in run_hook(repo, _COMPACT_RESTART)


@pytest.mark.parametrize(
    "record",
    [{"worktree": "SIBLING", "host": 5}, {"worktree": "THIS", "host": "OTHERPC"}],
    ids=["damaged-host-other-tree", "other-host-this-tree"],
)
def test_the_damaged_host_count_keeps_its_controls(
    repo: Worktree, record: dict[str, object]
) -> None:
    """Another tree's path is another tree on any machine, and a readable other host is not here."""
    _declaration(repo)
    _good_allocation(repo)
    worktree = repo.top + "-sibling" if record["worktree"] == "SIBLING" else repo.top
    _plant_newest(
        repo.common / "mefor-coord" / "alloc" / "adr",
        "7101.json",
        json.dumps({**record, "worktree": worktree}),
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "#4242" in out, f"the scan did not run, so the absences below prove nothing: {out!r}"
    assert _UNATTRIBUTED_ALLOC not in out, out
    assert "NO READABLE HOST" not in out, out
    assert "7101" not in out, out


def test_a_damaged_host_seat_record_is_named_as_damage(repo: Worktree) -> None:
    """Its goal and file are shown, never hidden in a count and never restored as the declaration."""
    seats = repo.common.joinpath(*_SEATS_BOX)
    body = json.dumps(
        {
            "seat": "lander",
            "goal": "a hosted goal",
            "branch": _BRANCH,
            "worktree": repo.top,
            "host": 5,
        }
    )
    _plant_newest(seats, "hosted.json", body)
    alone = run_hook(repo, _COMPACT_RESTART)

    assert "Nothing on disk carries a goal" not in alone, alone
    assert "1 DAMAGED record(s)" in alone, alone
    assert "hosted.json" in alone, alone
    assert "UNVERIFIED" in alone and "a hosted goal" in alone, alone
    assert not re.search(r"^GOAL: a hosted goal", alone, re.MULTILINE), alone

    _declaration(repo, goal="an older good goal")
    _plant_newest(seats, "hosted.json", body)
    out = run_hook(repo, _COMPACT_RESTART)

    assert "GOAL: an older good goal" in out, out
    assert "A NEWER record naming this worktree is DAMAGED" in out, out
    assert "UNVERIFIED" in out and "a hosted goal" in out, out


def test_a_newer_damaged_record_with_no_goal_is_named(repo: Worktree) -> None:
    """origin/main named a newer damaged record beside a declaration only when it held a goal."""
    _declaration(repo, goal="an older good goal")
    _plant_newest(
        repo.common.joinpath(*_SEATS_BOX), "damaged.json", json.dumps({"worktree": repo.top})
    )

    out = run_hook(repo, _COMPACT_RESTART)

    assert "GOAL: an older good goal" in out, out
    assert "A NEWER record naming this worktree is DAMAGED" in out, out
    assert "damaged.json" in out, out


def test_records_passed_over_are_named_when_only_damage_remains(repo: Worktree) -> None:
    """The damaged arm used to drop the unreadable and goal-less counts the loop had gathered."""
    seats = repo.common.joinpath(*_SEATS_BOX)
    _plant_older(seats, "damaged.json", json.dumps({"worktree": repo.top}))
    _plant_newest(seats, "torn.json", '{"seat":"lander","goal":"torn')
    later = json.dumps({"seat": "lander", "goal": None, "worktree": repo.top})
    _plant_newest(seats, "later.json", later)

    out = run_hook(repo, _COMPACT_RESTART)

    assert "1 DAMAGED record(s)" in out, out
    assert "1 seat record(s) cannot be read" in out, out
    assert "1 record(s) for this worktree carry no goal" in out, out
    assert "later.json" in out, out


def test_the_restore_reaches_stdout_as_utf8(repo: Worktree) -> None:
    """The console code page wrote e-acute as 0x82 and CJK as '?' (measured 2026-11-29)."""
    goal = "caf\u00e9 \u4e2d\u6587 goal"
    _declaration(repo, goal=goal)

    assert f"GOAL: {goal}\n" in run_hook(repo, _COMPACT_RESTART)


def test_a_non_ascii_branch_reaches_stdout_as_git_wrote_it(repo: Worktree) -> None:
    """git's UTF-8 bytes decode in the console's page, so they are re-encoded before the UTF-8 write.

    Without that, the branch would be written twice-encoded, where the old console write happened to
    emit git's own bytes. This is a CONTROL: it passes on origin/main too, and fails only if the UTF-8
    write starts printing a git-derived string worse than the console write did. The declaration's
    own branch is ASCII so that no record text, which origin/main did mangle, is in the output.
    """
    branch = "caf\u00e9-branch"
    _git(repo.path, "switch", "-q", "-c", branch)
    _declaration(repo)

    out = run_hook(repo, _COMPACT_RESTART)

    assert f"BRANCH: {branch} --" in out, out
    assert f"this session is on '{branch}'" in out, out


def _as_seat_ps1_stores(text: str) -> str:
    """`text` as seat.ps1 records a git-derived field: git's UTF-8 decoded in the console's page.

    The page is read from pwsh in the same environment the hook runs in. Where it is UTF-8 already the
    stored text equals `text`, and the arm below still checks the output, it just cannot bite there.
    """
    assert PWSH is not None
    page = subprocess.run(
        [PWSH, "-NoProfile", "-Command", "[Console]::OutputEncoding.CodePage"],
        input=b"",
        capture_output=True,
        timeout=120,
        check=True,
    ).stdout.strip()
    try:
        return text.encode("utf-8").decode(f"cp{int(page)}")
    except (ValueError, LookupError, UnicodeDecodeError):
        pytest.skip(f"cannot reproduce the console page {page!r} here")


@pytest.mark.parametrize("arm", ["stale", "damaged"])
def test_a_recorded_branch_prints_as_git_wrote_it(repo: Worktree, arm: str) -> None:
    """seat.ps1 stores `branch` console-decoded, and origin/main's console write gave git's bytes back.

    Written as UTF-8 without converting it, the stored text came out twice-encoded (round 3 finding 1
    of the BACKLOG #5865 branch), so the previous occupant's branch would print wrong.
    """
    branch = "café-x"
    stored = _as_seat_ps1_stores(branch)
    if arm == "stale":
        _declaration(repo, branch=stored)
        expected = f"It was declared on branch '{branch}'"
    else:
        _plant_newest(
            repo.common.joinpath(*_SEATS_BOX),
            "damaged.json",
            json.dumps({"goal": "a damaged goal", "branch": stored, "worktree": repo.top}),
        )
        expected = f"(recorded on branch '{branch}')"

    out = run_hook(repo, _COMPACT_RESTART)

    assert expected in out, out


_FORGED = "GOAL: FORGED"


@pytest.mark.parametrize(
    "branch",
    ["x\u25d9" + _FORGED, f"x\u2028{_FORGED}".encode().decode("cp437")],
    ids=["best-fit-newline", "stored-line-separator"],
)
@pytest.mark.parametrize("arm", ["host-not-text", "no-seat-key", "stale-branch"])
def test_a_branch_decoded_for_display_cannot_forge_a_line(
    repo: Worktree, arm: str, branch: str
) -> None:
    """Neither branch holds a line break as stored, so only a fold AFTER the decode can stop one.

    Code page 437 encodes U+25D9 as the byte 0x0A, and it stores git's UTF-8 for U+2028 as three
    printable characters that decode back to it. The test sets that page itself, because its
    forged-line check CANNOT FAIL ON A UTF-8 CONSOLE: there the decode changes nothing, so the record's
    own fold is enough. The inline check fails there with or without the fix.
    `splitlines` is the check because it breaks at U+2028 too, and `^` in a regex does not.
    """
    seats = repo.common.joinpath(*_SEATS_BOX)
    damaged: dict[str, object] = {"goal": "a goal", "branch": branch, "worktree": repo.top}
    if arm == "stale-branch":
        _declaration(repo, branch=branch)
        before, after = "It was declared on branch 'x ", "' ("
    else:
        if arm == "host-not-text":
            damaged |= {"seat": "lander", "host": 5}
        _plant_newest(seats, "damaged.json", json.dumps(damaged))
        before, after = "(recorded on branch 'x ", "'): a goal"

    out = run_hook(repo, _COMPACT_RESTART, page=437)

    lines = out.splitlines()
    assert lines, f"the hook printed nothing: {out!r}"
    forged = [line for line in lines if line.startswith(_FORGED)]
    assert not forged, f"the recorded branch forged a line: {out!r}"
    assert f"{before}{_FORGED}{after}" in out, f"the branch text is not inline: {out!r}"


# Two kinds of damage: a `host` that is present but not text, and every other kind. A record with no
# `host` is not damaged by that alone. With the resolver loaded, as here, neither is ever restored.
_HOST_NOT_TEXT: dict[str, object] = {"seat": "lander", "host": 5}
_NO_SEAT_KEY: dict[str, object] = {}


def _plant_damage(repo: Worktree, records: list[tuple[str, dict[str, object]]]) -> None:
    """Plant each named record for this tree, newest first and all ahead of any declaration."""
    seats = repo.common.joinpath(*_SEATS_BOX)
    for age, (name, fields) in enumerate(records):
        body = json.dumps({**fields, "worktree": repo.top})
        planted = _plant_newest(seats, name, body)
        stamp = time.time() + 600 - 60 * age
        os.utime(planted, (stamp, stamp))


def _names_file(line: str, lead: str, file: str) -> bool:
    """True when `line` starts with `lead` and ends by naming `file`, whatever the path above it."""
    return line.startswith(lead) and line.endswith(file)


def _damage_block(out: str, declared: bool) -> list[str]:
    """The lines about damage, from the one that names the newest file to the last indented one."""
    lines = out.split("\n")
    lead = (
        "A NEWER record naming this worktree" if declared else "have been lost. This is not known"
    )
    start = next((n for n, line in enumerate(lines) if line.startswith(lead)), None)
    assert start is not None, f"no damage was reported at all: {out!r}"
    stop = start + 1
    while stop < len(lines) and lines[stop].startswith("    "):
        stop += 1
    return lines[start:stop]


@pytest.mark.parametrize("declared", [False, True], ids=["no-declaration", "older-declaration"])
@pytest.mark.parametrize("newest", ["host-not-text", "no-seat-key"])
def test_neither_kind_of_damage_hides_the_other(
    repo: Worktree, newest: str, declared: bool
) -> None:
    """With `host-not-text` newest, the hook at 5157f382002 printed the older record's facts.

    It took a host that is not text for another PC's, so it never printed the newer record. The
    assertions on the older record come first, and with `host-not-text` newest they pass there.
    """
    hosted = ("hosted.json", {**_HOST_NOT_TEXT, "goal": "hosted goal", "branch": "hosted-branch"})
    seatless = ("seatless.json", {**_NO_SEAT_KEY, "goal": "other goal", "branch": "other-branch"})
    records = [hosted, seatless] if newest == "host-not-text" else [seatless, hosted]
    _plant_damage(repo, records)
    if declared:
        _declaration(repo, goal="an older good goal")

    out = run_hook(repo, _COMPACT_RESTART)

    marked = "goal in a damaged record, UNVERIFIED (recorded on branch"
    (newer_file, newer), (older_file, older) = records
    assert f"{marked} '{older['branch']}'): {older['goal']}\n" in out, out
    assert f"{older_file}\n" in out, out
    block = _damage_block(out, declared)
    assert block[0].endswith(newer_file), block
    if declared:
        assert block.pop(1) == "    (2 newer damaged records in all)", out
    else:
        assert "SEAT: not restored. 2 DAMAGED record(s)" in out, out
    # Each goal here comes from its kind's newest file, so it sits under that file.
    assert block[1] == f"    {marked} '{newer['branch']}'): {newer['goal']}", block
    assert _names_file(block[2], "    also DAMAGED: ", older_file), block
    assert block[3:] == [f"    {marked} '{older['branch']}'): {older['goal']}"], block
    # Damage is never restored as the declaration.
    restored = re.findall(r"^GOAL: (.*)$", out, re.MULTILINE)
    assert restored == (["an older good goal"] if declared else []), out


@pytest.mark.parametrize("declared", [False, True], ids=["no-declaration", "older-declaration"])
def test_both_kinds_of_damage_are_named_when_neither_holds_a_goal(
    repo: Worktree, declared: bool
) -> None:
    """The hook at 5157f382002 named the older file with no declaration, and neither beside one."""
    _plant_damage(repo, [("hosted.json", _HOST_NOT_TEXT), ("seatless.json", _NO_SEAT_KEY)])
    if declared:
        _declaration(repo, goal="an older good goal")

    out = run_hook(repo, _COMPACT_RESTART)

    assert "seatless.json" in out, out
    block = _damage_block(out, declared)
    assert block[0].endswith("hosted.json"), block
    assert _names_file(block[-1], "    also DAMAGED: ", "seatless.json"), block
    assert "UNVERIFIED" not in out, out


@pytest.mark.parametrize("declared", [False, True], ids=["no-declaration", "older-declaration"])
def test_a_goal_from_an_older_record_is_tied_to_its_own_kind(
    repo: Worktree, declared: bool
) -> None:
    """In each kind the newest record has no goal and an older one does, so each goal names its file."""
    records = [
        ("hosted-new.json", _HOST_NOT_TEXT),
        ("seatless-new.json", _NO_SEAT_KEY),
        ("hosted-old.json", {**_HOST_NOT_TEXT, "goal": "hosted goal"}),
        ("seatless-old.json", {**_NO_SEAT_KEY, "goal": "other goal"}),
    ]
    _plant_damage(repo, records)
    if declared:
        _declaration(repo, goal="an older good goal")

    out = run_hook(repo, _COMPACT_RESTART)

    block = _damage_block(out, declared)
    assert block[0].endswith("hosted-new.json"), block
    if declared:
        assert block.pop(1) == "    (4 newer damaged records in all)", out
    assert block[1] == "    goal in a damaged record, UNVERIFIED: hosted goal", block
    assert _names_file(block[2], "    that goal is in: ", "hosted-old.json"), block
    assert _names_file(block[3], "    also DAMAGED: ", "seatless-new.json"), block
    assert block[4] == "    goal in a damaged record, UNVERIFIED: other goal", block
    assert _names_file(block[5], "    that goal is in: ", "seatless-old.json"), block
    assert len(block) == 6, block


@pytest.mark.parametrize("declared", [False, True], ids=["no-declaration", "older-declaration"])
@pytest.mark.parametrize("newest", ["host-not-text", "no-seat-key"])
def test_the_newer_damaged_goal_prints_first(repo: Worktree, newest: str, declared: bool) -> None:
    """The kind with the newest file can hold the OLDER goal, and no line says how old a goal is.

    With `host-not-text` newest, the hook at 5157f382002 printed only the newer goal. The older goal
    prints second here, so it must name its own file: the lines above it belong to the other kind.
    """
    kinds = [("hosted", _HOST_NOT_TEXT), ("seatless", _NO_SEAT_KEY)]
    if newest == "no-seat-key":
        kinds.reverse()
    (first, first_fields), (other, other_fields) = kinds
    _plant_damage(
        repo,
        [
            (f"{first}-new.json", first_fields),
            (f"{other}-new.json", other_fields),
            (f"{other}-old.json", {**other_fields, "goal": "the newer goal"}),
            (f"{first}-old.json", {**first_fields, "goal": "the older goal"}),
        ],
    )
    if declared:
        _declaration(repo, goal="an older good goal")

    out = run_hook(repo, _COMPACT_RESTART)

    block = _damage_block(out, declared)
    assert block[0].endswith(f"{first}-new.json"), block
    if declared:
        assert block.pop(1) == "    (4 newer damaged records in all)", out
    assert _names_file(block[1], "    also DAMAGED: ", f"{other}-new.json"), block
    assert block[2] == "    goal in a damaged record, UNVERIFIED: the newer goal", block
    assert _names_file(block[3], "    that goal is in: ", f"{other}-old.json"), block
    assert block[4] == "    goal in a damaged record, UNVERIFIED: the older goal", block
    assert _names_file(block[5], "    that goal is in: ", f"{first}-old.json"), block
    assert len(block) == 6, block


def test_a_kind_with_no_goal_does_not_move_above_the_other_kinds_goal(repo: Worktree) -> None:
    """A CONTROL: this goal has no file line of its own, so it must stay under the newest file."""
    _plant_damage(
        repo,
        [
            ("hosted.json", {**_HOST_NOT_TEXT, "goal": "hosted goal"}),
            ("seatless.json", _NO_SEAT_KEY),
        ],
    )

    block = _damage_block(run_hook(repo, _COMPACT_RESTART), declared=False)

    assert block[0].endswith("hosted.json"), block
    assert block[1] == "    goal in a damaged record, UNVERIFIED: hosted goal", block
    assert _names_file(block[2], "    also DAMAGED: ", "seatless.json"), block
    assert len(block) == 3, block


class _Denied:
    """Deny `rights` on one directory to the current user, and undo it, or skip where it cannot be.

    The denial is checked with os.listdir before any assertion relies on it, because an account
    that can list anything (root, or an administrator's override) would otherwise pass the arm
    without ever reaching the error path. POSIX has no separate rights, so it denies everything.
    """

    def __init__(self, directory: Path, rights: str = "(RD)") -> None:
        self.directory = directory
        self.rights = rights
        self.user = ""

    def __enter__(self) -> _Denied:
        if os.name == "nt":
            self.user = subprocess.run(
                ["whoami"], capture_output=True, text=True, check=True, timeout=60
            ).stdout.strip()
            subprocess.run(
                ["icacls", str(self.directory), "/deny", f"{self.user}:{self.rights}"],
                capture_output=True,
                check=True,
                timeout=60,
            )
        else:
            self.directory.chmod(0)
        try:
            os.listdir(self.directory)
        except PermissionError:
            return self
        self.__exit__()
        pytest.skip("this account can list a directory denied to it")

    def __exit__(self, *_: object) -> None:
        if os.name == "nt":
            subprocess.run(
                ["icacls", str(self.directory), "/remove:d", self.user],
                capture_output=True,
                check=False,
                timeout=60,
            )
        else:
            self.directory.chmod(0o755)


def test_an_unlistable_allocation_folder_is_named(repo: Worktree) -> None:
    """A folder that cannot be listed used to read as 'no held numbers', with no caveat at all."""
    _declaration(repo)
    _good_allocation(repo)
    locked = repo.common / "mefor-coord" / "alloc" / "locked"
    locked.mkdir(parents=True)
    (locked / "4243.json").write_text(json.dumps({"worktree": repo.top}), encoding="utf-8")
    listable = run_hook(repo, _COMPACT_RESTART)
    assert "#4243" in listable, listable
    assert "NOT ALL LISTED" not in listable, listable

    with _Denied(locked):
        out = run_hook(repo, _COMPACT_RESTART)

    assert "#4242" in out, f"the readable folder's number was lost: {out!r}"
    assert "LEDGER RECORDS NOT ALL LISTED" in out, out
    assert "1 listing error(s)" in out, out


def test_an_unlistable_seat_folder_is_named(repo: Worktree) -> None:
    """A newer declaration may be in the folder that could not be read."""
    locked = repo.common / "mefor-coord" / "seats" / "locked"
    locked.mkdir(parents=True)
    assert "NOT ALL LISTED" not in run_hook(repo, _COMPACT_RESTART)

    with _Denied(locked):
        undeclared = run_hook(repo, _COMPACT_RESTART)
        _declaration(repo, goal="an older good goal")
        declared = run_hook(repo, _COMPACT_RESTART)

    assert "Nothing on disk carries a goal" not in undeclared, undeclared
    assert "seat.ps1 -Declare" in undeclared, undeclared
    for out in (undeclared, declared):
        assert "SEAT RECORDS NOT ALL LISTED" in out, out
    assert "GOAL: an older good goal" in declared, declared


@pytest.mark.skipif(os.name != "nt", reason="the probe throw is a Windows access-control shape")
def test_a_folder_probe_that_throws_does_not_cost_the_restore(repo: Worktree) -> None:
    """Test-Path throws under -EA Stop when the registry above denies listing (measured 2026-11-29)."""
    _declaration(repo, goal="the good goal")
    _good_allocation(repo)
    coord = repo.common / "mefor-coord"
    seats = coord / "seats"

    with _Denied(seats, "(RD,RA)"), _Denied(coord):
        out = run_hook(repo, _COMPACT_RESTART)

    assert "SEAT RECORDS NOT ALL LISTED" in out, out
    assert "RESTORE INCOMPLETE" not in out, f"the probe's throw still ended the restore: {out!r}"
    # alloc/ itself lists cleanly, so its number shows and no fault is claimed over it.
    assert "#4242" in out, out
    assert "LEDGER RECORDS NOT ALL LISTED" not in out, out
