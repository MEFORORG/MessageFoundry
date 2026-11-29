# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``seat.ps1 -Prompt`` records that a seat was ASKED for a goal, and never invents one.

seat.ps1 has carried ``-Declare -Seat -Goal`` since it was written, and the mechanical half of the
episode record has always worked -- a Stop hook fires ``-Record`` and every episode carries writes,
touchedPaths, dirty, unpushed and tip. The declared half did not. Measured across the live seats
directory on 2026-08-18: **22 records, 1 with a goal, 1 with a seat, 22 reading lifecycle:open**.

So the fleet could answer "is this seat alive and writing" and could not answer "what is it trying
to do", which is the question a person actually asks. The schema was never the problem; nothing fed
it.

``-Prompt`` is the hook path. It cannot write a goal -- a goal is intent, and a machine that invents
one produces a record that looks declared and says nothing. What it does is make the silence
legible, because "no goal" previously covered two states with opposite fixes:

    never asked     -> the fleet has no declaration habit; fix the setup
    asked, ignored  -> this seat chose not to; fix the seat

The property under test throughout is that a DERIVED label can never be read as a DECLARED one. A
measurement and a statement of intent are different facts, and the moment one can wear the other's
clothes the record stops being evidence.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import BinaryIO

import pytest

from tests._session_pin import seed_pin

ROOT = Path(__file__).resolve().parents[1]
SEAT = ROOT / "scripts" / "coord" / "seat.ps1"
MAILKEY = ROOT / "scripts" / "coord" / "mail-key.ps1"
HOOK = ROOT / "scripts" / "hooks" / "seat-declare-prompt.ps1"
TIMEOUT = 90

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None or os.name != "nt",
    reason="seat.ps1 needs pwsh on Windows",
)


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=TIMEOUT, check=True
    )
    return proc.stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A throwaway checkout carrying its OWN copy of the script under test.

    seat.ps1 anchors on where it LIVES, not on the cwd, so copying it in is what makes the sandbox
    structural rather than ambient -- the same lesson test_coord_claim_refresh.py records after two
    stray claims landed in the real registry.
    """
    r = tmp_path / "repo"
    (r / "scripts" / "coord").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(r)], check=True, capture_output=True)
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    shutil.copy2(SEAT, r / "scripts" / "coord" / "seat.ps1")
    shutil.copy2(MAILKEY, r / "scripts" / "coord" / "mail-key.ps1")
    shutil.copy2(MAILKEY.parent / "coord-root.ps1", r / "scripts" / "coord" / "coord-root.ps1")
    (r / "f.txt").write_text("x", encoding="utf-8")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "base")
    return r


def seat(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(cwd / "scripts" / "coord" / "seat.ps1"),
            *args,
        ],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )


def record(repo: Path) -> dict:
    common = git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    found = sorted(Path(common).joinpath("mefor-coord", "seats").rglob("*.json"))
    assert found, "no episode record was written"
    return json.loads(found[-1].read_text(encoding="utf-8"))


class TestPromptRecordsTheQuestion:
    def test_prompt_stamps_when_no_goal_exists(self, repo: Path) -> None:
        seat(repo, "-Prompt", "-SessionId", "s1")
        assert record(repo)["goalPromptedAt"], "asking must leave a trace or it cannot be audited"

    def test_prompt_never_invents_a_goal(self, repo: Path) -> None:
        """The whole point. A goal a machine wrote is not a declaration of anything."""
        seat(repo, "-Prompt", "-SessionId", "s1")
        assert record(repo)["goal"] is None

    def test_prompt_is_silent(self, repo: Path) -> None:
        """It is a hook path like -Record; the session's context is not its to narrate."""
        proc = seat(repo, "-Prompt", "-SessionId", "s1")
        assert "wrote " not in proc.stdout

    def test_a_second_prompt_after_a_goal_does_not_restamp(self, repo: Path) -> None:
        """Once the question is answered, re-stamping turns a silence into noise."""
        seat(repo, "-Prompt", "-SessionId", "s1")
        first = record(repo)["goalPromptedAt"]
        seat(repo, "-Declare", "-Seat", "builder9", "-Goal", "a real goal", "-SessionId", "s1")
        seat(repo, "-Prompt", "-SessionId", "s1")
        assert record(repo)["goalPromptedAt"] == first


class TestDerivedIsNeverDeclared:
    """A measurement must not be readable as a statement of intent."""

    def test_a_derived_seat_is_marked_derived(self, repo: Path) -> None:
        seat(repo, "-Prompt", "-DerivedSeat", "tracker-board-f5", "-SessionId", "s1")
        rec = record(repo)
        assert rec["seat"] == "tracker-board-f5"
        assert rec["seatSource"] == "derived:caller"

    def test_a_derived_seat_leaves_declaredAt_null(self, repo: Path) -> None:
        """declaredAt answers 'did somebody SAY what this is for'. Deriving is not saying."""
        seat(repo, "-Prompt", "-DerivedSeat", "tracker-board-f5", "-SessionId", "s1")
        assert record(repo)["declaredAt"] is None

    def test_declaring_overwrites_a_derived_label(self, repo: Path) -> None:
        seat(repo, "-Prompt", "-DerivedSeat", "guessed", "-SessionId", "s1")
        seat(repo, "-Declare", "-Seat", "builder9", "-Goal", "g", "-SessionId", "s1")
        rec = record(repo)
        assert rec["seat"] == "builder9"
        assert rec["seatSource"] == "declared"
        assert rec["declaredAt"]

    def test_a_derived_label_never_overwrites_a_declaration(self, repo: Path) -> None:
        """The regression that would matter: a hook quietly relabelling a seat somebody named."""
        seat(repo, "-Declare", "-Seat", "builder9", "-Goal", "g", "-SessionId", "s1")
        seat(repo, "-Prompt", "-DerivedSeat", "SHOULD-NOT-WIN", "-SessionId", "s1")
        rec = record(repo)
        assert rec["seat"] == "builder9"
        assert rec["seatSource"] == "declared"
        assert rec["goal"] == "g"


class TestExistingPathsAreUnchanged:
    """-Prompt is additive. The two paths the fleet already depends on must not move."""

    def test_record_still_writes_a_record_and_says_nothing(self, repo: Path) -> None:
        proc = seat(repo, "-Record", "-SessionId", "s1")
        assert proc.returncode == 0
        assert record(repo)["lifecycle"] == "open"
        assert "wrote " not in proc.stdout

    def test_record_does_not_stamp_the_prompt_field(self, repo: Path) -> None:
        """Only asking counts as asking. A Stop hook is not a question."""
        seat(repo, "-Record", "-SessionId", "s1")
        assert record(repo).get("goalPromptedAt") is None

    def test_declare_still_sets_everything_it_did_before(self, repo: Path) -> None:
        seat(
            repo,
            "-Declare",
            "-Seat",
            "builder9",
            "-Goal",
            "g",
            "-Done",
            "d",
            "-OutOfScope",
            "o",
            "-SessionId",
            "s1",
        )
        rec = record(repo)
        assert (rec["seat"], rec["goal"], rec["done"], rec["outOfScope"]) == (
            "builder9",
            "g",
            "d",
            "o",
        )


class TestTheHookCannotBreakATurn:
    """It runs at SessionStart in every worktree of a repo with a live fleet in it."""

    def test_the_hook_exits_zero_with_no_payload(self, repo: Path) -> None:
        proc = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(HOOK)],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=False,
            input="",
        )
        assert proc.returncode == 0

    def test_the_hook_exits_zero_on_malformed_payload(self, repo: Path) -> None:
        proc = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(HOOK)],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=False,
            input="{not json at all",
        )
        assert proc.returncode == 0

    def test_the_hook_says_what_to_run(self, repo: Path) -> None:
        """A prompt nobody can act on is decoration."""
        proc = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(HOOK)],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=False,
            input="",
        )
        assert "-Declare" in proc.stdout
        assert "-Goal" in proc.stdout


# --------------------------------------------------------------------------------------------------
# Which worktree the prompt is stamped on.
#
# seat.ps1 -Prompt reads no payload and finds its worktree from its own directory. Measured
# 2026-10-12: the desktop app starts a worktree session's CLI with `--project-config-root <primary
# checkout>`, and a hook then runs in the PRIMARY, so every worktree session's goalPromptedAt landed
# on the primary's record. Only the hook input's `cwd` names the worktree. These tests run the hook IN
# the primary, as the app does, and vary only that field.
# --------------------------------------------------------------------------------------------------


def _same_dir(a: str, b: Path) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


@pytest.fixture
def linked(repo: Path, tmp_path: Path) -> Path:
    """A worktree linked to ``repo``, so ``repo`` plays the primary checkout."""
    wt = Path(os.path.realpath(tmp_path)) / "linked"
    git(repo, "worktree", "add", "-q", "-b", "linked", str(wt))
    return wt


def _prompt_in_primary(
    repo: Path, payload: dict[str, str] | None = None, stdin: BinaryIO | None = None
) -> subprocess.CompletedProcess[str]:
    """Run the hook in ``repo`` with ``payload`` as its input, or with ``stdin`` as the handle."""
    assert (payload is None) != (stdin is None), "pass exactly one of payload and stdin"
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(HOOK)],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
        stdin=stdin,
        input=None if stdin is not None else json.dumps(payload),
    )
    assert proc.returncode == 0, proc.stderr
    return proc


class TestThePromptLandsOnTheSessionsWorktree:
    def test_the_record_names_the_worktree_the_hook_input_names(
        self, repo: Path, linked: Path
    ) -> None:
        """A launch pinned the session to ``linked``; tests/_session_pin.py stands in for it."""
        seed_pin(repo, linked, "s1")
        _prompt_in_primary(repo, {"session_id": "s1", "cwd": str(linked)})
        rec = record(repo)
        assert _same_dir(rec["worktree"], linked), rec["worktree"]
        assert rec["goalPromptedAt"]

    def test_an_unpinned_worktree_cwd_stamps_nothing_and_says_so(
        self, repo: Path, linked: Path
    ) -> None:
        """With no pin the hook cannot tell the session's worktree from a sibling it moved into, so
        it stamps neither, and never the primary. The arm above is its control."""
        proc = _prompt_in_primary(repo, {"session_id": "s1", "cwd": str(linked)})
        assert "no pin records that this session started in" in proc.stdout, proc.stdout
        assert "No record was stamped" in proc.stdout, proc.stdout
        common = git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        assert not list((Path(common) / "mefor-coord" / "seats").rglob("s1.json"))

    def test_without_a_cwd_the_record_names_where_the_hook_runs(
        self, repo: Path, linked: Path
    ) -> None:
        """The control. With no `cwd` the same call stamps the primary, so the arm above can fail."""
        _prompt_in_primary(repo, {"session_id": "s1"})
        assert _same_dir(record(repo)["worktree"], repo), record(repo)["worktree"]

    def test_a_cwd_that_does_not_exist_stamps_nothing_and_says_so(
        self, repo: Path, linked: Path, tmp_path: Path
    ) -> None:
        """The only record left to stamp is the primary's, and a record there would say this
        session sits in the primary. The prompt itself is still printed."""
        gone = str(Path(os.path.realpath(tmp_path)) / "deleted-worktree")
        proc = _prompt_in_primary(repo, {"session_id": "s1", "cwd": gone})
        assert "[seat] could not read this session's worktree" in proc.stdout, proc.stdout
        assert "deleted-worktree, which does not exist" in proc.stdout, proc.stdout
        assert "No record was stamped" in proc.stdout, proc.stdout
        assert "-Declare" in proc.stdout, "the declaration prompt is still printed"
        common = git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        seats = Path(common) / "mefor-coord" / "seats"
        assert not list(seats.rglob("s1.json")), "a record was stamped for a checkout nobody named"

    def test_a_stdin_read_that_throws_stamps_nothing_and_says_so(
        self, repo: Path, tmp_path: Path
    ) -> None:
        """BACKLOG #5586. A read that threw left no input, and the hook resolved only non-empty
        input, so it stamped the checkout it runs in: the primary under the desktop app. A
        write-only handle as stdin makes the read throw."""
        sink = tmp_path / "write-only.bin"
        with sink.open("wb") as handle:
            proc = _prompt_in_primary(repo, stdin=handle)
        assert "the hook input could not be read" in proc.stdout, (proc.stdout, proc.stderr)
        assert "No record was stamped" in proc.stdout, proc.stdout
        assert "-Declare" in proc.stdout, "the declaration prompt is still printed"
        common = git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
        stamped = list((Path(common) / "mefor-coord" / "seats").rglob("*.json"))
        assert not stamped, f"a record was stamped for the checkout the hook runs in: {stamped}"


class TestNotesCapReadsTheCollapsedLength:
    """BACKLOG #5764: the -Notes cap took Substring(0, Min(2000, raw length)) of the
    whitespace-collapsed string, so notes under 2000 characters with a whitespace run asked for
    more characters than they held, the Substring threw, and no declaration was written."""

    @staticmethod
    def declare(repo: Path, notes: str) -> dict:
        proc = seat(
            repo, "-Declare", "-Seat", "builder9", "-Goal", "g", "-SessionId", "s1", "-Notes", notes
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        return record(repo)

    def test_short_notes_with_a_whitespace_run_are_collapsed_and_written(self, repo: Path) -> None:
        assert self.declare(repo, "a    b\t\tc")["notes"] == "a b c"

    def test_long_notes_are_capped_at_2000_after_collapsing(self, repo: Path) -> None:
        # 3001 characters collapse to 2001 ("a " * 1000 + "b"), so the cap still bites, at 2000.
        got = self.declare(repo, "a  " * 1000 + "b")["notes"]
        assert got == ("a " * 1000)[:2000]

    def test_the_cap_does_not_split_a_surrogate_pair(self, repo: Path) -> None:
        # 1999 code units, then an astral (non-BMP) character whose two halves sit at 1999 and 2000.
        got = self.declare(repo, "x" * 1999 + chr(0x10400) + "tail")["notes"]
        assert got == "x" * 1999
