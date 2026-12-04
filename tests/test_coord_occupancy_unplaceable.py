# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The occupancy fence must be able to report UNAVAILABLE, or its green light proves nothing.

``scripts/coord/occupancy.ps1`` returns ``Available`` beside its rows precisely so that "the fence
ran and nobody is here" stops looking like "the fence could not look". Its own header states the
rule: an unplaceable record makes the whole fence unavailable, because such a record could name ANY
worktree and therefore clears none of them.

**The header promised it and the matcher dropped one shape on the floor.** A record whose cwd matched
no registered worktree left the loop on a bare ``continue`` and reached no counter, so a session
sitting in a checkout git no longer lists -- which is exactly what the incident in
``prune-merged.ps1``'s header produced, a worktree deregistered with somebody still working in it --
was INVISIBLE rather than UNPLACEABLE. ``RecordsUnplaceable`` could not rise past the two shapes the
matcher did count, and no third shape could ever make ``Available`` false.

That is a control that cannot fail, so it measured nothing, and the two reapers gated on it inherited
the same hole.

**Every test here is one half of a pair.** Asserting only that a planted record makes the fence
unavailable would pass against a matcher that refuses unconditionally, which is the safest possible
wrong answer and would quietly disarm every caller. So each direction is asserted:

* a planted record whose worktree is gone MUST make the fence unavailable;
* the clean case, and a session belonging to some OTHER repository on the same host, MUST leave it
  available. Over-flagging costs the fence in the other direction: most records on this machine
  belong to other repos, and faulting them would leave the fence permanently refusing.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests._dead_pid import never_live_pid

ROOT = Path(__file__).resolve().parents[1]
COORD = ROOT / "scripts" / "coord"
LIB = ("occupancy.ps1", "session-registry.ps1")
TIMEOUT = 120

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None or os.name != "nt",
    reason="occupancy.ps1 needs pwsh on Windows (Get-Process / Process.StartTime)",
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


class Fixture:
    """A throwaway repo, a throwaway config root, and a COPY of the scripts under test.

    Never the live tree: ``test_coord_seat_prompt.py`` records two stray claims that landed in the
    real registry because a test ran against it.
    """

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.box = tmp_path / "scripts" / "coord"
        self.box.mkdir(parents=True)
        for name in LIB:
            shutil.copy2(COORD / name, self.box / name)

        self.repo = tmp_path / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-q", "-b", "main")
        _git(self.repo, "config", "user.email", "t@example.invalid")
        _git(self.repo, "config", "user.name", "t")
        (self.repo / "f.txt").write_text("x", encoding="utf-8")
        _git(self.repo, "add", "f.txt")
        _git(self.repo, "commit", "-qm", "init")

        self.root = tmp_path / "root"
        (self.root / "sessions").mkdir(parents=True)

    def sibling(self, name: str) -> Path:
        """The path ``scripts/worktree/new.ps1`` gives a sibling worktree: ``<primary>-<name>``."""
        return self.repo.parent / f"{self.repo.name}-{name}"

    def write_session(
        self,
        *,
        cwd: Path | str | bool | int,
        session_id: str,
        pid: int | list[int] | None = None,
        drop: tuple[str, ...] = (),
        started_at: object = 1767225600000,
    ) -> Path:
        """A registry record. The pid is dead by construction: faults are counted before the
        liveness fence runs, so no test here needs a live process."""
        procid = never_live_pid() if pid is None else pid
        rec = {
            "pid": procid,
            "sessionId": session_id,
            # A bool or an int is written as itself, the shape a non-string cwd takes in JSON.
            "cwd": cwd if isinstance(cwd, (bool, int)) else str(cwd),
            "startedAt": started_at,
            "version": "2.1.219",
            "peerProtocol": 1,
            "kind": "interactive",
            "entrypoint": "claude-desktop",
            "name": session_id[:8],
            "nameSource": "derived",
        }
        for key in drop:
            del rec[key]
        f = self.root / "sessions" / f"{session_id}.json"
        f.write_text(json.dumps(rec), encoding="utf-8")
        return f

    def occupancy(self, *, strict: bool = False, stop: bool = False) -> dict[str, Any]:
        ps = (
            ("Set-StrictMode -Version Latest; " if strict else "")
            + ("$ErrorActionPreference = 'Stop'; " if stop else "")
            + f". '{self.box / 'occupancy.ps1'}'; "
            f"Get-WorktreeOccupancy -Repo '{self.repo}' -ConfigRoot '{self.root}' "
            "| ConvertTo-Json -Depth 6"
        )
        proc = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=False,
        )
        assert proc.returncode == 0, f"rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
        parsed: dict[str, Any] = json.loads(proc.stdout)
        return parsed


@pytest.fixture
def fx(tmp_path: Path) -> Fixture:
    return Fixture(tmp_path)


def test_the_clean_case_reads_available(fx: Fixture) -> None:
    """The positive control. Without this, every assertion below passes against a fence that has
    simply been wired shut, and a fence that always refuses is as useless as one that never can."""
    fx.write_session(cwd=fx.repo, session_id="aaaaaaaa-1111")
    occ = fx.occupancy()

    assert occ["Available"] is True, occ["Detail"]
    assert occ["RecordsUnplaceable"] == 0
    assert occ["RecordsExamined"] == 1
    assert occ["Detail"] == ""


def test_a_session_whose_worktree_is_gone_is_unplaceable_not_invisible(fx: Fixture) -> None:
    """The defect. ``EnterWorktree`` relocates a live session into
    ``<checkout>/.claude/worktrees/<slug>``; ``prune-merged.ps1``'s header records a run that
    deregistered a worktree with somebody still working in it and failed to delete the directory.

    After that, the session's recorded cwd names a checkout ``git worktree list`` does not carry. The
    matcher fell out of the loop on a bare ``continue``, so the record reached no counter at all: the
    fence reported one fewer record than existed and still called itself Available.
    """
    relocated = fx.sibling("relocated") / ".claude" / "worktrees" / "inner"
    planted = fx.write_session(cwd=relocated, session_id="bbbbbbbb-2222")
    assert not relocated.exists(), "the point of the test is a cwd that is no longer on disk"

    occ = fx.occupancy()

    assert occ["RecordsUnplaceable"] >= 1, (
        "a record naming a checkout of this repo that git no longer lists reached no counter, so "
        f"the receipt under-reports what exists: {occ}"
    )
    assert occ["Available"] is False, (
        f"the fence cleared every worktree while a session it could not place existed: {occ}"
    )
    assert str(planted) in " ".join(occ["UnplaceableFiles"]), (
        f"the operator is told the fence refused but not which file to go and look at: {occ}"
    )
    # It must not be attributed to a worktree either. An unplaceable record clears none of them and
    # belongs to none of them; inventing an owner would be worse than the silence it replaces.
    assert occ["Sessions"] == []


def test_a_deregistered_checkout_still_on_disk_is_unplaceable(fx: Fixture) -> None:
    """The same defect with the directory left behind, which is the state the incident actually
    produced: ``git worktree remove --force`` deregistered the tree and then failed to delete it.

    The directory and its ``.git`` pointer still name this repository's worktree admin area, so the
    evidence that it belongs to this repo is on disk -- and git does not list it.
    """
    orphan = fx.sibling("orphan")
    _git(fx.repo, "worktree", "add", "-q", "-b", "orphan-branch", str(orphan))
    admin = fx.repo / ".git" / "worktrees" / orphan.name
    assert admin.is_dir(), f"git did not register the worktree where expected: {admin}"
    shutil.rmtree(admin)  # deregistered; the checkout and its .git file stay put

    listed = subprocess.run(
        ["git", "-C", str(fx.repo), "worktree", "list", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert orphan.name not in listed, (
        f"git still lists it, so this is not the state under test:\n{listed}"
    )

    fx.write_session(cwd=orphan, session_id="cccccccc-3333")
    occ = fx.occupancy()

    assert occ["RecordsUnplaceable"] >= 1, occ
    assert occ["Available"] is False, occ


def test_another_repositorys_session_does_not_make_this_fence_unavailable(fx: Fixture) -> None:
    """The other direction, and the one that decides whether the fault is worth having.

    Most records on this host belong to other repositories. Faulting them would leave the fence
    permanently refusing, which disarms it exactly as thoroughly as never refusing at all -- a caller
    that always reads UNAVAILABLE stops reading it.

    Three shapes that are NOT this repo's business, planted together:

    * a session in a different git repository;
    * a session in a plain directory that merely shares the ``<primary>-`` name prefix. This is the
      sibling-prefix trap ``test_coord_presence.py`` already pins for attribution, and the fault must
      not reintroduce it by another route;
    * a session at a path that does not exist and is nowhere near this repo's naming.
    """
    other = fx.tmp / "other-repo"
    other.mkdir()
    _git(other, "init", "-q", "-b", "main")

    lookalike = fx.sibling("sweep")  # a plain directory, not a checkout of anything
    lookalike.mkdir()

    fx.write_session(cwd=fx.repo, session_id="dddddddd-4444")
    fx.write_session(cwd=other, session_id="eeeeeeee-5555")
    fx.write_session(cwd=lookalike, session_id="ffffffff-6666")
    fx.write_session(cwd=fx.tmp / "somewhere-else", session_id="99999999-7777")

    occ = fx.occupancy()

    assert occ["RecordsUnplaceable"] == 0, (
        "a record belonging to another repository was counted as this fence's fault, so the fence "
        f"now refuses whenever anyone works anywhere else on this host: {occ['UnplaceableFiles']}"
    )
    assert occ["Available"] is True, occ["Detail"]
    assert occ["RecordsExamined"] == 4


# --- BACKLOG #5599: a deregistered worktree NESTED inside a listed one ------------------------------


def _deregister(fx: Fixture, path: Path, branch: str) -> None:
    """Add ``path`` as a worktree, then remove its admin entry, as a failed ``remove --force`` does."""
    _git(fx.repo, "worktree", "add", "-q", "-b", branch, str(path))
    admin = fx.repo / ".git" / "worktrees" / path.name
    assert admin.is_dir(), f"git did not register the worktree where expected: {admin}"
    shutil.rmtree(admin)


def _assert_faulted_but_still_placed(occ: dict[str, Any], planted: Path, session_id: str) -> None:
    """The fence goes unavailable on the record, and the record stays placed in the primary, so the
    veto the outer worktree had before the fix does not rest on every caller reading Available."""
    assert occ["Available"] is False, occ
    assert occ["RecordsUnplaceable"] == 1, occ
    assert str(planted) in " ".join(occ["UnplaceableFiles"]), occ
    assert [(s["SessionId"], s["Worktree"]) for s in occ["Sessions"]] == [(session_id, "primary")]


def test_a_deregistered_nested_worktree_on_disk_is_unplaceable(fx: Fixture) -> None:
    """``EnterWorktree`` nests a worktree at ``<primary>/.claude/worktrees/<slug>``. Once git stops
    listing it, its path still starts with the primary's, and the prefix match folded the session
    into the primary: placed, counted, and the fence Available on a roster with no entry for it."""
    inner = fx.repo / ".claude" / "worktrees" / "inner"
    _deregister(fx, inner, "inner-branch")
    planted = fx.write_session(cwd=inner, session_id="abababab-1111")

    _assert_faulted_but_still_placed(fx.occupancy(), planted, "abababab-1111")


def test_a_gone_folder_inside_a_deregistered_nested_worktree_is_unplaceable(fx: Fixture) -> None:
    """The session's own folder was deleted, but the deregistered checkout around it is still on
    disk. A walk that gave up on a missing cwd read that as a gone nested worktree and kept the fold."""
    inner = fx.repo / ".claude" / "worktrees" / "inner2"
    _deregister(fx, inner, "inner2-branch")
    planted = fx.write_session(cwd=inner / "deleted" / "sub", session_id="abababab-1212")

    _assert_faulted_but_still_placed(fx.occupancy(), planted, "abababab-1212")


def test_a_foreign_clone_inside_a_deregistered_nested_worktree_does_not_hide_it(
    fx: Fixture,
) -> None:
    """A clone of another repository inside the deregistered checkout stops a walk that takes the
    first ``.git`` it meets; that walk then never sees the checkout of this repository above it."""
    inner = fx.repo / ".claude" / "worktrees" / "inner3"
    _deregister(fx, inner, "inner3-branch")
    clone = inner / "vendor" / "lib"
    clone.mkdir(parents=True)
    _git(clone, "init", "-q", "-b", "main")
    planted = fx.write_session(cwd=clone, session_id="abababab-1313")

    _assert_faulted_but_still_placed(fx.occupancy(), planted, "abababab-1313")


def test_a_gone_nested_worktree_stays_placed_in_the_outer_one(fx: Fixture) -> None:
    """With the directory gone the match stands, by design: the session is placed in the outer
    worktree and fenced for liveness there, so a live one vetoes it and a dead one vetoes nothing.
    Faulting it would make every stale record of a nested worktree removed in the ordinary way hold
    the whole fence unavailable until someone deleted the record by hand."""
    gone = fx.repo / ".claude" / "worktrees" / "gone" / "sub"
    fx.write_session(cwd=gone, session_id="acacacac-2222")

    occ = fx.occupancy()

    assert occ["Available"] is True, occ["Detail"]
    assert occ["RecordsUnplaceable"] == 0, occ["UnplaceableFiles"]
    assert [s["Worktree"] for s in occ["Sessions"]] == ["primary"]


def test_a_listed_nested_worktree_and_a_primary_subdirectory_still_place(fx: Fixture) -> None:
    """The other direction. A nested worktree git still lists, the same one spelled with ``.`` and
    ``..`` segments, a listed nested worktree whose own ``.git`` file has gone, a subdirectory of the
    primary, and a clone of another repository inside the primary all place as before, and the fence
    stays available. Without this the tests above pass against a matcher that faults everything."""
    listed = fx.repo / ".claude" / "worktrees" / "listed"
    _git(fx.repo, "worktree", "add", "-q", "-b", "listed-branch", str(listed))
    bare = fx.repo / ".claude" / "worktrees" / "bare"
    _git(fx.repo, "worktree", "add", "-q", "-b", "bare-branch", str(bare))
    (bare / ".git").unlink()
    subdir = fx.repo / "docs"
    subdir.mkdir()
    clone = fx.repo / "vendor" / "other"
    clone.mkdir(parents=True)
    _git(clone, "init", "-q", "-b", "main")

    fx.write_session(cwd=listed, session_id="adadadad-3333")
    fx.write_session(cwd=subdir, session_id="aeaeaeae-4444")
    fx.write_session(cwd=clone, session_id="afafafaf-5555")
    fx.write_session(cwd=f"{listed}\\sub\\..", session_id="a0a0a0a0-5656")
    fx.write_session(cwd=f"{listed}\\.", session_id="a1a1a1a1-5757")
    fx.write_session(cwd=bare / "src", session_id="a2a2a2a2-5858")

    occ = fx.occupancy()

    assert occ["Available"] is True, occ["Detail"]
    assert occ["RecordsUnplaceable"] == 0, occ["UnplaceableFiles"]
    where = {s["SessionId"]: s["Worktree"] for s in occ["Sessions"]}
    assert where == {
        "adadadad-3333": "listed",
        "aeaeaeae-4444": "primary",
        "afafafaf-5555": "primary",
        "a0a0a0a0-5656": "listed",
        "a1a1a1a1-5757": "listed",
        "a2a2a2a2-5858": "bare",
    }


def test_a_record_with_missing_or_bad_fields_does_not_throw_under_strict_mode(fx: Fixture) -> None:
    """S33-78. A caller that sets ``Set-StrictMode`` and dot-sources this library made a missing
    ``kind`` or ``entrypoint`` throw, and a ``startedAt`` that is not a usable time threw from the
    cast outside any ``try``, taking the whole roster down rather than reporting the record. That
    throw was a refusal for every destructive caller, so a placed record with such a ``startedAt``
    is now a FAULT, and its row still vetoes where it sits, as UNREADABLE, whatever its pid says."""
    fx.write_session(cwd=fx.repo, session_id="babababa-6666", drop=("kind", "entrypoint"))
    out_of_range = fx.write_session(cwd=fx.repo, session_id="bcbcbcbc-7777", started_at=10**30)
    not_a_number = fx.write_session(cwd=fx.repo, session_id="bdbdbdbd-7878", started_at="abc")

    occ = fx.occupancy(strict=True)

    assert occ["Available"] is False, occ
    assert occ["RecordsUnplaceable"] == 2, occ["UnplaceableFiles"]
    named = " ".join(occ["UnplaceableFiles"])
    assert str(out_of_range) in named and str(not_a_number) in named, named
    rows = {s["SessionId"]: s for s in occ["Sessions"]}
    assert rows["babababa-6666"]["Kind"] == "" and rows["babababa-6666"]["Entrypoint"] == ""
    assert rows["babababa-6666"]["State"] == "DEAD"
    for sid in ("bcbcbcbc-7777", "bdbdbdbd-7878"):
        assert rows[sid]["StartedAt"] == ""
        assert rows[sid]["State"] == "UNREADABLE", rows[sid]


def test_a_record_missing_only_kind_and_entrypoint_leaves_the_fence_available(fx: Fixture) -> None:
    """The other direction of the test above: StrictMode no longer throws on the optional fields,
    and a record missing them alone is not a fault."""
    fx.write_session(cwd=fx.repo, session_id="babababa-6767", drop=("kind", "entrypoint"))

    occ = fx.occupancy(strict=True)

    assert occ["Available"] is True, occ["Detail"]
    assert [s["SessionId"] for s in occ["Sessions"]] == ["babababa-6767"]


# --- Spellings: no fault origin/main gave may be lost (round-3 findings on the #5599 branch) ------


def test_a_cwd_whose_dotdot_moves_it_to_another_worktree_is_a_fault(fx: Fixture) -> None:
    """``<wa>\\..\\<wb>`` places in wa as written and sits in wb on disk. origin/main placed it in wa
    by its spelling, so wa kept a veto, and Available stayed true. Placing by the canonical form
    alone moved the row to wb and left wa clearable. Now the record stays placed in wa AND is a
    fault, so neither worktree can be cleared: at least as strict as origin/main."""
    wa, wb = fx.sibling("wa"), fx.sibling("wb")
    _git(fx.repo, "worktree", "add", "-q", "-b", "wa-branch", str(wa))
    _git(fx.repo, "worktree", "add", "-q", "-b", "wb-branch", str(wb))
    planted = fx.write_session(cwd=f"{wa}\\..\\{wb.name}", session_id="c1c1c1c1-0101")

    occ = fx.occupancy()

    assert occ["Available"] is False, occ
    assert occ["RecordsUnplaceable"] == 1, occ["UnplaceableFiles"]
    assert str(planted) in " ".join(occ["UnplaceableFiles"])
    assert [s["Worktree"] for s in occ["Sessions"]] == [wa.name]


def test_a_gone_sibling_spelled_with_dotdot_is_a_fault(fx: Fixture) -> None:
    """``<parent>\\x\\..\\<primary>-gone`` matches no worktree either way. Its raw spelling fails the
    ``<primary>-`` name test, so origin/main dropped it from every count (Available true), and so did
    a check fed only the raw spelling. The canonical spelling names a gone sibling: a fault."""
    gone = fx.sibling("gone")
    planted = fx.write_session(
        cwd=f"{fx.repo.parent}\\x\\..\\{gone.name}", session_id="c2c2c2c2-0202"
    )

    occ = fx.occupancy()

    assert occ["Available"] is False, occ
    assert occ["RecordsUnplaceable"] == 1, occ["UnplaceableFiles"]
    assert str(planted) in " ".join(occ["UnplaceableFiles"])
    assert occ["Sessions"] == []


def test_a_drive_relative_cwd_is_a_fault(fx: Fixture) -> None:
    """``\\Users\\...`` and ``C:foo`` are rooted but not fully qualified: they resolve against the
    caller's own drive and directory. origin/main faulted the first only when the caller's drive
    happened to hold the checkout, and dropped ``C:foo``; IsPathRooted let both through to be placed
    or dropped. IsPathFullyQualified faults both, wherever the caller runs."""
    repo = str(fx.repo)
    assert repo[1] == ":", repo
    no_drive = fx.write_session(cwd=repo[2:], session_id="c3c3c3c3-0303")
    drive_relative = fx.write_session(cwd=f"{repo[:2]}somewhere", session_id="c4c4c4c4-0404")

    occ = fx.occupancy()

    assert occ["Available"] is False, occ
    assert occ["RecordsUnplaceable"] == 2, occ["UnplaceableFiles"]
    named = " ".join(occ["UnplaceableFiles"])
    assert str(no_drive) in named and str(drive_relative) in named, named
    assert occ["Sessions"] == []


def test_the_nested_check_does_not_throw_on_a_drive_that_no_longer_exists(fx: Fixture) -> None:
    """git keeps listing a worktree whose drive is gone (a disconnected mapped or subst drive), so
    a record under it reaches the nested check. Join-Path throws on a missing drive, which took the
    whole roster down; the walk now uses .NET path calls and answers that the match stands."""
    absent = next(
        (f"{c}:" for c in "QRSTUVWXYZ" if not os.path.exists(f"{c}:\\")),
        None,
    )
    if absent is None:
        pytest.skip("every drive letter from Q to Z exists on this host")
    ps = (
        "$ErrorActionPreference = 'Stop'; "
        f". '{fx.box / 'occupancy.ps1'}'; "
        f"$r = Get-NestedUnplaceableReason -Cwd '{absent}\\wt\\sub\\deeper' "
        f"-MatchNorm '{absent.lower()}/wt' -RepoCommonNorm 'c:/nowhere/.git'; "
        "'[' + $r + ']'"
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", ps],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "[]", proc.stdout


@pytest.mark.parametrize("strict", [False, True])
def test_a_missing_or_unusable_cwd_is_a_fault(fx: Fixture, strict: bool) -> None:
    """A record with no cwd, or one whose cwd is not an absolute path string, cannot be placed.
    Under StrictMode the missing field threw on origin/main. A JSON ``true`` or a number was cast
    to ``'True'`` or ``'5'``, and a relative path was tested against the caller's own location, so
    each matched no worktree and dropped out of every count. A JSON ``false`` pins the emptiness
    test to the raw value: cast to ``[string]`` first, it would read as the non-empty ``'False'``."""
    planted = [
        fx.write_session(cwd=fx.repo, session_id="bebebebe-8888", drop=("cwd",)),
        fx.write_session(cwd=False, session_id="bfbfbfbf-9999"),
        fx.write_session(cwd=True, session_id="b0b0b0b0-9a9a"),
        fx.write_session(cwd=5, session_id="b1b1b1b1-9b9b"),
        fx.write_session(cwd="relative\\dir", session_id="b2b2b2b2-9c9c"),
    ]

    occ = fx.occupancy(strict=strict)

    assert occ["Available"] is False, occ
    assert occ["RecordsUnplaceable"] == len(planted), occ["UnplaceableFiles"]
    named = " ".join(occ["UnplaceableFiles"])
    for f in planted:
        assert str(f) in named, named
    assert occ["Sessions"] == []


# --- Lander hold at 47f97de776b: array fields and the fault texts ------------------------------------

_VETO = {"LIVE", "UNVERIFIED", "UNREADABLE"}


def _start_ms(pid: int) -> int:
    """A process's start, in ms, a second later: a record that reads LIVE for its pid."""
    import psutil

    return int(psutil.Process(pid).create_time() * 1000) + 1000


def _own_start_ms() -> int:
    """``_start_ms`` for this pytest process."""
    return _start_ms(os.getpid())


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("pid_kind", ["dead", "reused"])
@pytest.mark.parametrize(
    "started_at", [[], [None], [1767225600000]], ids=["empty", "null", "number"]
)
def test_an_array_started_at_is_a_fault_and_its_row_vetoes(
    fx: Fixture, started_at: list[Any], pid_kind: str, strict: bool
) -> None:
    """Item 1 of the hold. ``Get-RecordField`` returns its value, and PowerShell unrolls an array on
    return, so ``[]`` and ``[null]`` read as a MISSING startedAt and ``[n]`` as a plain number: no
    fault, and a dead or reused pid cleared the worktree. origin/main's ``[int64]`` cast threw on all
    three, and that throw was a refusal for every destructive caller. An array is present but never a
    usable time: a fault, and its row vetoes. The reused pid is this pytest process, which started
    long after the record's time, so its own fence reads it STALE, or UNVERIFIED with no time."""
    pid = never_live_pid() if pid_kind == "dead" else os.getpid()
    planted = fx.write_session(
        cwd=fx.repo, session_id="d1d1d1d1-0101", pid=pid, started_at=started_at
    )

    occ = fx.occupancy(strict=strict)

    assert occ["Available"] is False, occ
    assert occ["RecordsUnplaceable"] == 1, occ["UnplaceableFiles"]
    assert str(planted) in " ".join(occ["UnplaceableFiles"]), occ
    assert "startedAt is present but not a usable time" in " ".join(occ["UnplaceableFiles"])
    [row] = occ["Sessions"]
    assert row["State"] in _VETO, row
    assert row["StartedAt"] == "", row


def test_an_array_pid_is_not_read_as_the_real_pid(fx: Fixture) -> None:
    """``pid: [n]`` came back from ``Get-RecordField`` as a bare n, so the row's Pid read as the real
    pid where origin/main's ``[int]`` cast of the array failed to 0. The seat lock excludes its own
    process by that Pid, so the record could be taken for the caller's own session. The row keeps
    origin/main's 0, and the state its own fence gave it: DEAD here, as on origin/main."""
    fx.write_session(cwd=fx.repo, session_id="d2d2d2d2-0202", pid=[never_live_pid()])

    occ = fx.occupancy()

    [row] = occ["Sessions"]
    assert row["Pid"] == 0, row
    assert row["State"] == "DEAD", row


def _seat_lock_veto(fx: Fixture) -> str:
    """``Get-SeatLockHandoverVeto``'s answer for the key ``ffffffff-0000``, in brackets: ``[]`` is a
    clear. It reads the fixture registry and takes no lock."""
    seat_lock = ROOT / "scripts" / "worktree" / "seat-lock.ps1"
    ps = (
        "Set-StrictMode -Version Latest; $ErrorActionPreference = 'Stop'; "
        f". '{seat_lock}'; "
        f"$v = Get-SeatLockHandoverVeto -Worktree '{fx.repo}' -SessionKey 'ffffffff-0000' "
        f"-ConfigRoot '{fx.root}'; '[' + $v + ']'"
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", ps],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def test_the_seat_lock_does_not_take_an_array_pid_record_for_its_own_session(fx: Fixture) -> None:
    """The hold's question on ``pid: [own]``, run. ``Get-SeatLockHandoverVeto`` drops a row whose Pid
    is in its own process chain, which includes this pytest process. With the real pid in the row,
    a LIVE record of ANOTHER session id in the tree was dropped as this session's own, and the
    handover went ahead; origin/main read Pid 0 and vetoed it."""
    fx.write_session(
        cwd=fx.repo, session_id="d3d3d3d3-0303", pid=[os.getpid()], started_at=_own_start_ms()
    )

    out = _seat_lock_veto(fx)

    assert out.startswith("[another session is in this tree: d3d3d3d3"), out


def test_the_detail_counts_faults_not_records(fx: Fixture) -> None:
    """Item 4 of the hold. A placed record whose startedAt is unusable was reported as one that
    "could not be placed", and one record can carry two faults, so the count is of faults."""
    fx.write_session(cwd=fx.repo, session_id="d4d4d4d4-0404", started_at="abc")

    occ = fx.occupancy()

    assert occ["Available"] is False, occ
    assert occ["Detail"].startswith(
        "1 fault(s) in session records that could not be placed or fenced, so the roster is "
        "incomplete and no worktree can be cleared: "
    ), occ["Detail"]


def test_the_nested_fault_says_git_does_not_list_it_under_this_path(fx: Fixture) -> None:
    """Item 2 of the hold. git may still list the nested checkout under another spelling, such as a
    junction or an 8.3 name, so "no longer carries" was false there, and the text named no remedy."""
    inner = fx.repo / ".claude" / "worktrees" / "inner4"
    _deregister(fx, inner, "inner4-branch")
    fx.write_session(cwd=inner, session_id="d5d5d5d5-0505")

    why = " ".join(fx.occupancy()["UnplaceableFiles"])

    assert "no longer carries" not in why, why
    assert "git does not list that checkout under this path" in why, why
    assert "a junction or an 8.3 name" in why, why
    assert "Check the named record and that path, then run again" in why, why


def test_the_normalisation_fault_names_an_empty_side_and_a_remedy(fx: Fixture) -> None:
    """Item 3 of the hold. More than `.` and `..` segments move a path once it is normalised (a
    trailing space, a doubled separator), and an empty side printed as ``''``."""
    wn = fx.sibling("wn")
    _git(fx.repo, "worktree", "add", "-q", "-b", "wn-branch", str(wn))
    fx.write_session(cwd=f"{wn}\\..\\elsewhere", session_id="d6d6d6d6-0606")

    why = " ".join(fx.occupancy()["UnplaceableFiles"])

    assert "once the path is normalised" in why, why
    assert "no listed worktree" in why, why
    assert "''" not in why, why
    assert "Check the named record and both paths, then run again" in why, why


# --- Lander hold at b054a441b84: the nested sessionId and the remedies ------------------------------


@pytest.fixture
def outside_pid() -> Iterator[int]:
    """A live pid OUTSIDE the process chain of the pwsh under test: a child of this pytest process,
    not one of that pwsh's ancestors. It is this fixture's own process, the only one it stops."""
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


def test_the_seat_lock_does_not_take_a_nested_array_session_id_for_its_own(
    fx: Fixture, outside_pid: int
) -> None:
    """Item 1 of the hold. ``Get-RecordField`` unrolled ``[["<key>"]]`` to ``["<key>"]``, which casts
    to the plain id, so ``Get-SeatLockHandoverVeto`` dropped a live peer's row as its own session and
    the handover went ahead. origin/main reads ``System.Object[]`` there and vetoes. The plain-id
    control clears, so the refusal comes from the sessionId, not from the pid or the fence."""
    planted = fx.write_session(
        cwd=fx.repo,
        session_id="ffffffff-0000",
        pid=outside_pid,
        started_at=_start_ms(outside_pid),
    )
    assert _seat_lock_veto(fx) == "[]"

    rec = json.loads(planted.read_text(encoding="utf-8"))
    rec["sessionId"] = [["ffffffff-0000"]]
    planted.write_text(json.dumps(rec), encoding="utf-8")

    # LIVE, so the pid was outside the chain and its own fence passed; "System.O" is the short id.
    assert _seat_lock_veto(fx) == "[another session is in this tree: System.O LIVE]"


@pytest.mark.parametrize("strict", [False, True])
def test_a_missing_session_id_reads_as_empty(fx: Fixture, strict: bool) -> None:
    """The in-place read of a MISSING sessionId answers '' and does not throw under StrictMode."""
    fx.write_session(cwd=fx.repo, session_id="d7d7d7d7-0707", drop=("sessionId",))

    occ = fx.occupancy(strict=strict)

    assert occ["Available"] is True, occ["Detail"]
    [row] = occ["Sessions"]
    assert (row["SessionId"], row["Short"]) == ("", "?"), row


def test_the_cwd_started_at_and_nested_check_faults_name_a_remedy(fx: Fixture) -> None:
    """Item 4 of the hold. Each refusal here is one origin/main did not make, and its text named no
    remedy. Under ErrorAction Stop, as in remove.ps1 and prune-merged.ps1, a NUL below the listed
    worktree makes the nested check's ``Test-Path`` throw, so the record reaches that check's catch."""
    relative = fx.write_session(cwd="relative\\dir", session_id="d8d8d8d8-0808")
    no_time = fx.write_session(cwd=fx.repo, session_id="d9d9d9d9-0909", started_at=True)
    nul = fx.write_session(cwd=f"{fx.repo}\\sub\0", session_id="dadadada-0a0a")

    occ = fx.occupancy(stop=True)

    assert occ["Available"] is False, occ
    assert occ["RecordsUnplaceable"] == 3, occ["UnplaceableFiles"]
    why = dict(f.split(" -- ", 1) for f in occ["UnplaceableFiles"])
    assert why[str(relative)] == (
        "cwd in the record is not a fully qualified path, so it cannot be placed in any worktree. "
        "Check the named record, then run again"
    )
    assert why[str(no_time)] == (
        "record's startedAt is present but not a usable time, so the session in it cannot be "
        "fenced. Check the named record, then run again"
    )
    assert why[str(nul)].startswith("cwd could not be checked for a deregistered checkout nested")
    assert why[str(nul)].endswith(" Check the named record and its cwd, then run again")


# --- Lander hold at 64cd060f6fd: the unlisted checkout and the cwd the fence cannot use --------------


def test_the_unlisted_checkout_and_unusable_cwd_faults_name_a_cause_and_remedy(
    fx: Fixture,
) -> None:
    """Seven faults, three texts, and one caution on the whole refusal. On origin/main the two gone
    siblings, the nested-array cwds and the two-record file cost no refusal. A list of two records
    whose cwds are good has cwds, so a text that says only "no cwd in the record" is false for it. A
    list of exactly one record is read as that record."""
    sessions = fx.root / "sessions"
    gone = [
        fx.write_session(cwd=f"{fx.repo.parent}{gap}\\{fx.repo.name}-gone", session_id=sid)
        for gap, sid in ((r"\x\..", "e1e1e1e1-0101"), ("\\", "e2e2e2e2-0202"))
    ]
    missing = fx.write_session(cwd=fx.repo, session_id="e3e3e3e3-0303", drop=("cwd",))
    rec = json.loads(missing.read_text(encoding="utf-8")) | {"cwd": str(fx.repo)}
    unusable = [missing]
    for name, value in (
        ("e4e4e4e4-0404", rec | {"cwd": [[None]]}),
        ("e5e5e5e5-0505", rec | {"cwd": [[0]]}),
        ("e6e6e6e6-0606", [rec, rec]),
    ):
        unusable.append(sessions / f"{name}.json")
        unusable[-1].write_text(json.dumps(value), encoding="utf-8")
    one = rec | {"sessionId": "e7e7e7e7-0707"}
    (sessions / "e7e7e7e7-0707.json").write_text(json.dumps([one]), encoding="utf-8")
    orphan = fx.sibling("orphan")
    _deregister(fx, orphan, "orphan-branch")
    on_disk = fx.write_session(cwd=orphan, session_id="e8e8e8e8-0808")

    occ = fx.occupancy(stop=True)

    assert occ["Available"] is False, occ
    assert occ["RecordsUnplaceable"] == 7, occ["UnplaceableFiles"]
    assert [s["SessionId"] for s in occ["Sessions"]] == ["e7e7e7e7-0707"], occ["Sessions"]
    why = dict(f.split(" -- ", 1) for f in occ["UnplaceableFiles"])
    expected = {
        str(f): (
            "no cwd this fence can use (it is missing, empty or not a path, or the file holds a "
            "list instead of one record), so it cannot be placed in any worktree. Check the named "
            "record, then run again"
        )
        for f in unusable
    }
    for f in gone:
        expected[str(f)] = (
            "cwd no longer exists and is named as a worktree of this repository, so the session in "
            "it can be attributed to no worktree and clears none. Check the named record and its "
            "cwd, then run again"
        )
    expected[str(on_disk)] = (
        "cwd is a checkout of this repository that `git worktree list` no longer carries, so it "
        "can be attributed to no worktree and clears none. Check the named record and its cwd, "
        "then run again"
    )
    assert why == expected
    assert occ["Detail"].endswith(
        ". Change or remove a named record only when you know its session has ended; otherwise "
        "leave it, because the fence may not see a live session whose record is changed or removed"
    ), occ["Detail"]


# --- 2026-12-04: the fence's longest-root match is indexed, and must answer as the scan did -------

#: Normalised worktree roots and cwds the two ways of finding the longest match must agree on: exact
#: roots, descendants, nested roots, a sibling sharing a prefix, a drive root, a UNC root, doubled
#: slashes, and cwds that match nothing.
_MATCH_KEYS = [
    "c:/code/repo",
    "c:/code/repo-pins",
    "c:/code/repo/.claude/worktrees/a",
    "c:/code/repo/.claude/worktrees/a/.claude/worktrees/b",
    "c:/code/repo-pins/.claude/worktrees/x",
    "d:",
    "//host/share/repo",
    "c:/code/re",
]
_MATCH_CWDS = [
    "c:/code/repo",
    "c:/code/repo/src/pkg",
    "c:/code/repo-pins",
    "c:/code/repo-pins/x/y",
    "c:/code/repo-pinsx",
    "c:/code/repo/.claude/worktrees/a",
    "c:/code/repo/.claude/worktrees/ab",
    "c:/code/repo/.claude/worktrees/a/deep/er",
    "c:/code/repo/.claude/worktrees/a/.claude/worktrees/b/z",
    "c:/code/repo-pins/.claude/worktrees/x",
    "c:/code/repo//double/slash",
    "c:/code/rep",
    "c:/code/re/x",
    "d:/anything/at/all",
    "d:",
    "//host/share/repo/sub",
    "//host/share/repox",
    "e:/elsewhere",
    "/",
]


def test_the_indexed_longest_match_agrees_with_the_full_scan() -> None:
    """The fence's longest-root match answers by lookup now; it must name the same worktree.

    Get-LongestWorktreeMatch compared every key for every record, which on ~1,700 worktrees made each
    fence read slow. With -AsciiKeys it looks up the cwd and each '/'-prefix of it instead. Every cwd
    here is asked both ways, against the same index, and the two answers must be the same key.
    """
    script = (
        f". '{COORD / 'occupancy.ps1'}'; "
        "$keys = $env:T_KEYS | ConvertFrom-Json; $cwds = $env:T_CWDS | ConvertFrom-Json; "
        "$idx = @{}; foreach ($k in $keys) { $idx[$k] = [pscustomobject]@{ Key = $k } }; "
        "$out = foreach ($c in $cwds) { "
        "$slow = Get-LongestWorktreeMatch -WtIndex $idx -CwdNorm $c; "
        "$fast = Get-LongestWorktreeMatch -WtIndex $idx -CwdNorm $c -AsciiKeys; "
        "[pscustomobject]@{ cwd = $c; slow = $(if ($slow) { $slow.Key } else { $null }); "
        "fast = $(if ($fast) { $fast.Key } else { $null }) } }; "
        "ConvertTo-Json -InputObject @($out) -Depth 3"
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        env={**os.environ, "T_KEYS": json.dumps(_MATCH_KEYS), "T_CWDS": json.dumps(_MATCH_CWDS)},
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    rows = json.loads(proc.stdout)
    assert len(rows) == len(_MATCH_CWDS), rows
    # The control: the scan must find matches here, or the agreement below would be vacuous.
    assert sum(1 for r in rows if r["slow"]) >= 10, rows
    assert [r for r in rows if r["slow"] != r["fast"]] == [], rows
