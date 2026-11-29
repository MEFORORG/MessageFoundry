# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Retiring a handoff must refuse before it moves, and moving must never lose bytes.

``handoff.ps1 -Report`` is read-only. ``-Retire`` is the only thing that moves, one entry at a time,
with four holds in the way. There is no ``-Delete`` and no bulk mode, and that is a design decision
rather than an omission: measured 2026-08-22 over the real directory, ownership cannot be recovered
after the fact. 23 of 37 entries carried no owner evidence at all, and the two independent
derivation instruments tried disagreed with each other while both sounded confident.

**Every refusal test is a PAIR.** Assert the refusal, then remove the cause and assert it moves. A
one-sided test passes against a script that refuses everything, which is the safest wrong answer and
would make the tool useless without failing anything. The unflagged-move test runs first for the
same reason -- if that cannot pass, every refusal below it is vacuous.

The holds, and what each was measured at on the day this was written:

    CITED                17 of 42   a sibling names it; moving it breaks a live-looking reference
    POINTED-AT            2 of 42   a seat record names it, so fleet.ps1 sends a seat there
    READS-AS-LIVE         5 of 42   undated name, instruction-shaped opening
    STALE-IN-A-LIVE-BOX   0 of 42   the harm a liveness fence structurally cannot see

The CITED hold is not hypothetical. ``2026-08-22-ROLES-HANDOVER-common-split.md`` names the 432 KB
``2026-08-22-ROLES-common-split-and-trap-retraction.patch`` beside it, so retiring the patch alone
leaves a handover document telling a reader to apply a file that is no longer there.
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

import pytest

from tests._dead_pid import never_live_pid
from tests._no_prompt import run_holding_stdin_open

ROOT = Path(__file__).resolve().parents[1]
COORD = ROOT / "scripts" / "coord"
LIB = (
    "handoff.ps1",
    "box-activity.ps1",
    "session-registry.ps1",
    "occupancy.ps1",
    "mail-key.ps1",
    "coord-root.ps1",
)
TIMEOUT = 120

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None or os.name != "nt",
    reason="handoff.ps1 needs pwsh on Windows",
)


@pytest.fixture
def sandbox(tmp_path: Path) -> Path:
    """Scripts and a coordination directory that are not the real ones.

    No test here touches the live mefor-coord. test_coord_seat_prompt.py records why: two stray
    claims once landed in the live registry because a test ran against the live tree.
    """
    box = tmp_path / "scripts" / "coord"
    box.mkdir(parents=True)
    for name in LIB:
        shutil.copy2(COORD / name, box / name)
    (tmp_path / "coord" / "handoffs").mkdir(parents=True)
    (tmp_path / "coord" / "seats").mkdir(parents=True)
    return tmp_path


def run(
    sandbox: Path, *args: str, config_root: Path | None = None
) -> subprocess.CompletedProcess[str]:
    """``config_root`` is a root the box-activity reads can find transcripts under."""
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(sandbox / "scripts" / "coord" / "handoff.ps1"),
            *args,
            "-CoordDir",
            str(sandbox / "coord"),
            "-ConfigRoot",
            str(config_root or sandbox / "noroot"),
        ],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )


def put(sandbox: Path, name: str, body: str = "plain body, nothing imperative here\n") -> Path:
    f = sandbox / "coord" / "handoffs" / name
    f.write_text(body, encoding="utf-8")
    return f


def point_at(sandbox: Path, name: str) -> None:
    d = sandbox / "coord" / "seats" / "some-box-0000"
    d.mkdir(parents=True, exist_ok=True)
    (d / "sess.json").write_text(
        json.dumps({"handoff": {"path": str(sandbox / "coord" / "handoffs" / name), "bytes": 1}}),
        encoding="utf-8",
    )


def retired_dir(sandbox: Path) -> Path:
    hits = [p for p in (sandbox / "coord").glob("_retired-*") if p.is_dir()]
    assert len(hits) == 1, f"expected one retirement directory, found {hits}"
    return hits[0]


class TestRetireMovesWhatIsNotHeld:
    def test_retire_moves_an_unflagged_entry(self, sandbox: Path) -> None:
        """FIRST, AND IT MUST PASS. Every refusal below is vacuous if the tool never moves anything."""
        src = put(sandbox, "2026-08-13-old-note.md")
        proc = run(sandbox, "-Retire", "2026-08-13-old-note.md")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert not src.exists()
        assert (retired_dir(sandbox) / "handoffs" / "2026-08-13-old-note.md").is_file()

    def test_retire_never_deletes(self, sandbox: Path) -> None:
        """Byte-for-byte at the destination. A short copy reported as success is the one
        unrecoverable outcome this tool exists to avoid, so the move verifies before it removes."""
        body = "x" * 5000
        put(sandbox, "2026-08-13-old-note.md", body)
        run(sandbox, "-Retire", "2026-08-13-old-note.md")
        dest = retired_dir(sandbox) / "handoffs" / "2026-08-13-old-note.md"
        assert dest.read_text(encoding="utf-8") == body

    def test_the_manifest_lists_every_name(self, sandbox: Path) -> None:
        """The improvement on the 2026-08-22 precedent, whose README named a tarball and not the 224
        names inside it -- which is exactly why a dangling seat pointer could not be resolved."""
        put(sandbox, "2026-08-13-a.md")
        put(sandbox, "2026-08-13-b.md")
        run(sandbox, "-Retire", "2026-08-13-a.md")
        run(sandbox, "-Retire", "2026-08-13-b.md")
        rows = (retired_dir(sandbox) / "MANIFEST.tsv").read_text(encoding="utf-8")
        assert "2026-08-13-a.md" in rows
        assert "2026-08-13-b.md" in rows

    def test_readme_restore_command_round_trips(self, sandbox: Path) -> None:
        """The restore line is not decoration. Parse it out and run it."""
        put(sandbox, "2026-08-13-old-note.md", "body")
        run(sandbox, "-Retire", "2026-08-13-old-note.md")
        readme = (retired_dir(sandbox) / "README.md").read_text(encoding="utf-8")
        line = next(x for x in readme.splitlines() if x.strip().startswith("Restore:"))
        cmd = line.split("Restore:", 1)[1].strip().strip("`")
        proc = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert (sandbox / "coord" / "handoffs" / "2026-08-13-old-note.md").is_file()

    def test_a_retired_name_is_resolvable_afterwards(self, sandbox: Path) -> None:
        """Asking to retire something already retired must say where it went, not just say no."""
        put(sandbox, "2026-08-13-old-note.md")
        run(sandbox, "-Retire", "2026-08-13-old-note.md")
        proc = run(sandbox, "-Retire", "2026-08-13-old-note.md")
        assert proc.returncode == 0
        assert "ALREADY RETIRED" in proc.stdout
        assert "MANIFEST.tsv" in proc.stdout


class TestTheFourHolds:
    def test_retire_refuses_a_cited_entry(self, sandbox: Path) -> None:
        put(sandbox, "2026-08-13-target.md")
        put(sandbox, "2026-08-13-citer.md", "apply 2026-08-13-target.md before you start\n")
        proc = run(sandbox, "-Retire", "2026-08-13-target.md")
        assert proc.returncode == 1, proc.stdout
        assert "CITED" in proc.stdout
        assert (sandbox / "coord" / "handoffs" / "2026-08-13-target.md").exists()

    def test_and_it_moves_once_the_citation_is_gone(self, sandbox: Path) -> None:
        """PAIR. Without this, the refusal above passes against a script that refuses everything."""
        put(sandbox, "2026-08-13-target.md")
        citer = put(sandbox, "2026-08-13-citer.md", "apply 2026-08-13-target.md\n")
        citer.write_text("nothing named here\n", encoding="utf-8")
        assert run(sandbox, "-Retire", "2026-08-13-target.md").returncode == 0

    def test_retire_refuses_a_pointed_at_entry(self, sandbox: Path) -> None:
        put(sandbox, "2026-08-13-target.md")
        point_at(sandbox, "2026-08-13-target.md")
        proc = run(sandbox, "-Retire", "2026-08-13-target.md")
        assert proc.returncode == 1
        assert "POINTED-AT" in proc.stdout

    def test_and_it_moves_once_nothing_points_at_it(self, sandbox: Path) -> None:
        """PAIR."""
        put(sandbox, "2026-08-13-target.md")
        point_at(sandbox, "2026-08-13-somethingelse.md")
        assert run(sandbox, "-Retire", "2026-08-13-target.md").returncode == 0

    def test_retire_refuses_an_instruction_shaped_entry(self, sandbox: Path) -> None:
        """Undated name plus an imperative opening. This is the shape an arriving seat obeys."""
        put(sandbox, "RESUME-HERE.md", "# Resume here\n\nRead this first before you do anything.\n")
        proc = run(sandbox, "-Retire", "RESUME-HERE.md")
        assert proc.returncode == 1
        assert "READS-AS-LIVE" in proc.stdout

    def test_and_a_dated_name_with_the_same_body_moves(self, sandbox: Path) -> None:
        """PAIR, and it pins WHICH half of the predicate is doing the work.

        The date in the name is the convention's own signal that a document is a dated record rather
        than standing instruction. Same body, different name, opposite answer.
        """
        put(
            sandbox,
            "2026-08-13-RESUME.md",
            "# Resume here\n\nRead this first before you do anything.\n",
        )
        assert run(sandbox, "-Retire", "2026-08-13-RESUME.md").returncode == 0

    def test_an_imperative_deep_in_the_body_does_not_flag(self, sandbox: Path) -> None:
        """The over-flagging the first draft had. Calibrated: 5 hits at a 300-byte head, 10 at 4000.

        A document that says "pending" in paragraph nine is narrating, not instructing.
        """
        body = "# A report\n\n" + ("filler prose that instructs nobody. " * 200) + "\nstill open\n"
        put(sandbox, "SOME-REPORT.md", body)
        assert run(sandbox, "-Retire", "SOME-REPORT.md").returncode == 0

    def test_force_names_the_flag_it_overrode(self, sandbox: Path) -> None:
        """An override that does not say what it overrode is indistinguishable from no hold."""
        put(sandbox, "2026-08-13-target.md")
        put(sandbox, "2026-08-13-citer.md", "see 2026-08-13-target.md\n")
        proc = run(sandbox, "-Retire", "2026-08-13-target.md", "-Force")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "FORCED OVER" in proc.stdout
        assert "CITED" in proc.stdout
        assert (
            "forced"
            in (retired_dir(sandbox) / "MANIFEST.tsv").read_text(encoding="utf-8").splitlines()[0]
        )

    def test_reads_as_live_entry_is_compressed_not_moved_loose(self, sandbox: Path) -> None:
        """A loose move relocates the harm rather than removing it.

        The precedent proves it: COORDINATOR-HANDOFF-LIVE.md, the file its own retirement README
        singles out as the worst offender, is sitting uncompressed in _retired-2026-08-22/ where it
        still reads exactly as it did before.
        """
        put(sandbox, "RESUME-HERE.md", "# Resume here\n\nRead this first.\n")
        proc = run(sandbox, "-Retire", "RESUME-HERE.md", "-Force")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        dest = retired_dir(sandbox) / "handoffs"
        assert (dest / "RESUME-HERE.md.zip").is_file()
        assert not (dest / "RESUME-HERE.md").exists()


def put_box(sandbox: Path, box: str, age_hours: float = 0.0) -> Path:
    """A per-box handoff directory holding its own HANDOFF.md, aged by ``age_hours``."""
    d = sandbox / "coord" / "handoffs" / box
    d.mkdir(parents=True)
    doc = d / "HANDOFF.md"
    doc.write_text("plain body, nothing imperative here\n", encoding="utf-8")
    if age_hours:
        when = time.time() - age_hours * 3600
        os.utime(doc, (when, when))
    return d


class TestPerBoxDirectoriesAreHeld:
    """BACKLOG #5598. A per-box directory is one entry, ``handoffs/<box>/``, but a seat points at the
    document INSIDE it, so a pointer keyed by its leaf (``HANDOFF.md``) never named the entry. And
    the live-box hold read the box's activity with no worktree and no session, so the transcript
    signal, the one that survives disabled hooks, was never read, and the fence on the box's session
    never ran.

    The pointer refusals pair with ``test_and_a_box_nobody_points_into_moves``; the fresh-transcript
    refusal with ``test_and_it_moves_once_the_transcript_is_as_old_as_the_document``; each
    no-worktree body with the same body in ``test_and_the_same_box_moves_once_its_transcript_is_old``;
    the live-session refusal with the dead-session and other-session pairs. The no-session bodies of
    ``test_a_newer_seat_file_naming_no_session_does_not_empty_the_box_session`` have no per-body
    pair.
    """

    def test_a_pointer_into_a_box_directory_holds_the_box(self, sandbox: Path) -> None:
        put_box(sandbox, "box-aaaa")
        d = sandbox / "coord" / "seats" / "other-box"
        d.mkdir(parents=True)
        # Another spelling of the same path: forward slashes, a different case. Windows paths are
        # case-insensitive, so this names the same file.
        pointer = str(sandbox / "coord" / "handoffs" / "BOX-AAAA" / "HANDOFF.md").replace("\\", "/")
        (d / "sess.json").write_text(
            json.dumps({"handoff": {"path": pointer, "bytes": 1}}), encoding="utf-8"
        )
        proc = run(sandbox, "-Retire", "box-aaaa")
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "POINTED-AT" in proc.stdout
        assert (sandbox / "coord" / "handoffs" / "box-aaaa" / "HANDOFF.md").is_file()

    def test_a_pointer_through_another_root_still_holds_the_box(self, sandbox: Path) -> None:
        """Another PC's name for the share does not resolve under this handoffs/, so the segment
        after the pointer's last ``handoffs`` folder is keyed too."""
        put_box(sandbox, "box-aaaa")
        d = sandbox / "coord" / "seats" / "other-box"
        d.mkdir(parents=True)
        pointer = r"\\otherhost\Shared\mefor-coord\handoffs\box-aaaa\HANDOFF.md"
        (d / "sess.json").write_text(
            json.dumps({"handoff": {"path": pointer, "bytes": 1}}), encoding="utf-8"
        )
        proc = run(sandbox, "-Retire", "box-aaaa")
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "POINTED-AT" in proc.stdout

    def test_and_a_box_nobody_points_into_moves(self, sandbox: Path) -> None:
        """PAIR: a pointer into a DIFFERENT box does not hold this one."""
        put_box(sandbox, "box-aaaa")
        put_box(sandbox, "box-bbbb")
        point_at(sandbox, "box-bbbb/HANDOFF.md")
        proc = run(sandbox, "-Retire", "box-aaaa")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert not (sandbox / "coord" / "handoffs" / "box-aaaa").exists()

    def _live_box(
        self, sandbox: Path, transcript_age_hours: float, session_id: str | None = None
    ) -> Path:
        """A box whose seat record names its worktree, and ``session_id`` when given, with no
        heartbeat and a transcript aged by ``transcript_age_hours``. Returns the config root."""
        wt = sandbox / "wt-of-box"
        d = sandbox / "coord" / "seats" / "box-aaaa"
        d.mkdir(parents=True)
        rec = {"boxKey": "box-aaaa", "worktree": str(wt), "asOf": "2026-11-14T00:00:00Z"}
        if session_id:
            rec["sessionId"] = session_id
        (d / "sess.json").write_text(json.dumps(rec), encoding="utf-8")
        root = sandbox / "cfg"
        slug = re.sub(r"[:\\/.]", "-", str(wt))
        proj = root / "projects" / slug
        proj.mkdir(parents=True)
        t = proj / "s.jsonl"
        t.write_text("{}\n", encoding="utf-8")
        when = time.time() - transcript_age_hours * 3600
        os.utime(t, (when, when))
        return root

    def test_a_stale_document_in_a_box_with_a_fresh_transcript_is_held(self, sandbox: Path) -> None:
        """No heartbeat (hooks off), a transcript an hour old, a document three days old."""
        put_box(sandbox, "box-aaaa", age_hours=72)
        root = self._live_box(sandbox, transcript_age_hours=1)
        proc = run(sandbox, "-Retire", "box-aaaa", config_root=root)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "STALE-IN-A-LIVE-BOX" in proc.stdout

    _BOX_SESSION = "5598aaaa-1111-2222-3333-444444444444"

    @pytest.fixture
    def sleeper(self) -> Iterator[subprocess.Popen[bytes]]:
        """A process started just now, so a record registered now reads LIVE under the fence's
        default start skew (tests/test_seat_worktree_lock.py live_record). No test asserts LIVE: a
        hold here shows only that the fence returned a vetoing state. Killed after the test."""
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(240)"])
        try:
            yield proc
        finally:
            proc.kill()
            proc.wait(timeout=30)

    def _register(self, root: Path, session_id: str, pid: int) -> None:
        """A registry record for ``session_id`` with ``pid``, registered now."""
        sessions = root / "sessions"
        sessions.mkdir(parents=True)
        (sessions / "1.json").write_text(
            json.dumps({"pid": pid, "sessionId": session_id, "startedAt": int(time.time() * 1000)}),
            encoding="utf-8",
        )

    def test_a_stale_document_in_a_box_whose_session_is_live_is_held(
        self, sandbox: Path, sleeper: subprocess.Popen[bytes]
    ) -> None:
        """The session half of the hold: the transcript is as old as the document, so only the
        fence on the session the box's seat record names can hold it. Read with no session, the
        fence never ran, and the stale document retired (BACKLOG #5598)."""
        put_box(sandbox, "box-aaaa", age_hours=72)
        root = self._live_box(sandbox, transcript_age_hours=72, session_id=self._BOX_SESSION)
        self._register(root, self._BOX_SESSION, sleeper.pid)
        proc = run(sandbox, "-Retire", "box-aaaa", config_root=root)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "STALE-IN-A-LIVE-BOX" in proc.stdout
        assert (sandbox / "coord" / "handoffs" / "box-aaaa" / "HANDOFF.md").is_file()

    @pytest.mark.parametrize("body", ("null", "{}", '{"sessionId": "   "}', '{"sessionId": false}'))
    def test_a_newer_seat_file_naming_no_session_does_not_empty_the_box_session(
        self, sandbox: Path, sleeper: subprocess.Popen[bytes], body: str
    ) -> None:
        """A newer seat file in the box that names no session does not empty the session an older
        record named, so the fence still runs on the live session and holds the box."""
        put_box(sandbox, "box-aaaa", age_hours=72)
        root = self._live_box(sandbox, transcript_age_hours=72, session_id=self._BOX_SESSION)
        self._register(root, self._BOX_SESSION, sleeper.pid)
        self._plant_newer(sandbox, body)
        proc = run(sandbox, "-Retire", "box-aaaa", config_root=root)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "STALE-IN-A-LIVE-BOX" in proc.stdout
        assert (sandbox / "coord" / "handoffs" / "box-aaaa" / "HANDOFF.md").is_file()

    def test_and_it_moves_when_the_box_session_is_dead(self, sandbox: Path) -> None:
        """PAIR: the same session id, registered under a pid no process holds, reads DEAD. A DEAD
        record does not hold the box. UNVERIFIED and UNREADABLE are not LIVE but do veto, and this
        case does not test them."""
        put_box(sandbox, "box-aaaa", age_hours=72)
        root = self._live_box(sandbox, transcript_age_hours=72, session_id=self._BOX_SESSION)
        self._register(root, self._BOX_SESSION, never_live_pid())
        proc = run(sandbox, "-Retire", "box-aaaa", config_root=root)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "STALE-IN-A-LIVE-BOX" not in proc.stdout
        assert not (sandbox / "coord" / "handoffs" / "box-aaaa").exists()

    def test_and_it_moves_when_the_live_session_is_another_session(
        self, sandbox: Path, sleeper: subprocess.Popen[bytes]
    ) -> None:
        """PAIR: the box's seat record still names its session, but the live registry record
        carries another session id, so the fence reads no record for the box's session and nothing
        holds the box."""
        put_box(sandbox, "box-aaaa", age_hours=72)
        root = self._live_box(sandbox, transcript_age_hours=72, session_id=self._BOX_SESSION)
        self._register(root, "5598bbbb-1111-2222-3333-444444444444", sleeper.pid)
        proc = run(sandbox, "-Retire", "box-aaaa", config_root=root)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "STALE-IN-A-LIVE-BOX" not in proc.stdout
        assert not (sandbox / "coord" / "handoffs" / "box-aaaa").exists()

    _NO_WORKTREE_BODIES = (
        "null",
        "",
        "{}",
        '{"sessionId": "11111111-2222-3333-4444-555555555555"}',
        '{"worktree": "   "}',
        '{"worktree": false}',
    )

    def _plant_newer(self, sandbox: Path, body: str) -> None:
        """A seat file in the box, written after the box's real record."""
        newer = sandbox / "coord" / "seats" / "box-aaaa" / "zz-newer.json"
        newer.write_text(body, encoding="utf-8")
        when = time.time() + 60
        os.utime(newer, (when, when))

    @pytest.mark.parametrize("body", _NO_WORKTREE_BODIES)
    def test_a_newer_seat_file_naming_no_worktree_does_not_empty_the_box_worktree(
        self, sandbox: Path, body: str
    ) -> None:
        """A newer seat file that parses to null, or names no worktree, does not empty the worktree
        an older record named. Taken as the box's record, it did, so the fresh transcript went unread
        and the stale document retired (BACKLOG #5598)."""
        put_box(sandbox, "box-aaaa", age_hours=72)
        root = self._live_box(sandbox, transcript_age_hours=1)
        self._plant_newer(sandbox, body)
        proc = run(sandbox, "-Retire", "box-aaaa", config_root=root)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "STALE-IN-A-LIVE-BOX" in proc.stdout
        assert (sandbox / "coord" / "handoffs" / "box-aaaa" / "HANDOFF.md").is_file()

    @pytest.mark.parametrize("body", _NO_WORKTREE_BODIES)
    def test_and_the_same_box_moves_once_its_transcript_is_old(
        self, sandbox: Path, body: str
    ) -> None:
        """PAIR: the newer seat file does not hold the box by itself."""
        put_box(sandbox, "box-aaaa", age_hours=72)
        root = self._live_box(sandbox, transcript_age_hours=72)
        self._plant_newer(sandbox, body)
        proc = run(sandbox, "-Retire", "box-aaaa", config_root=root)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "STALE-IN-A-LIVE-BOX" not in proc.stdout
        assert not (sandbox / "coord" / "handoffs" / "box-aaaa").exists()

    def test_and_it_moves_once_the_transcript_is_as_old_as_the_document(
        self, sandbox: Path
    ) -> None:
        """PAIR: the same box, its transcript as old as its document, is not a live box."""
        put_box(sandbox, "box-aaaa", age_hours=72)
        root = self._live_box(sandbox, transcript_age_hours=72)
        proc = run(sandbox, "-Retire", "box-aaaa", config_root=root)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "STALE-IN-A-LIVE-BOX" not in proc.stdout
        assert not (sandbox / "coord" / "handoffs" / "box-aaaa").exists()


class TestWriteCopiesOneDocumentIn:
    """``-Write`` exists because the desktop app's worktree guard refuses the edit tools here.

    Same rule as the holds above: every refusal is paired with the case that writes, so a script
    that refuses everything fails this class.
    """

    def draft(self, sandbox: Path, body: str = "# Handoff\n\nbody\n") -> Path:
        f = sandbox / "draft.md"
        f.write_bytes(body.encode("utf-8"))
        return f

    def test_write_copies_the_bytes_and_prints_the_path(self, sandbox: Path) -> None:
        """FIRST, AND IT MUST PASS. Byte-for-byte, including a non-ASCII character and CRLF."""
        body = "# Handoff\r\n\r\nCafé status: done\r\n"
        src = self.draft(sandbox, body)
        proc = run(sandbox, "-Write", "MANAGER-2026-10-06-HANDOFF-SEAT.md", "-From", str(src))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        dest = sandbox / "coord" / "handoffs" / "MANAGER-2026-10-06-HANDOFF-SEAT.md"
        assert dest.read_bytes() == body.encode("utf-8")
        assert proc.stdout.strip() == str(dest)
        assert not list((sandbox / "coord" / "handoffs").glob("*.tmp"))

    def test_write_creates_a_missing_handoffs_directory(self, sandbox: Path) -> None:
        shutil.rmtree(sandbox / "coord" / "handoffs")
        proc = run(sandbox, "-Write", "a.md", "-From", str(self.draft(sandbox)))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert (sandbox / "coord" / "handoffs" / "a.md").is_file()

    def test_write_refuses_an_existing_name(self, sandbox: Path) -> None:
        existing = put(sandbox, "a.md", "someone else's handoff\n")
        proc = run(sandbox, "-Write", "a.md", "-From", str(self.draft(sandbox)))
        assert proc.returncode == 1
        assert "already exists" in proc.stdout
        assert existing.read_text(encoding="utf-8") == "someone else's handoff\n"

    def test_and_replace_overwrites_it(self, sandbox: Path) -> None:
        """PAIR."""
        existing = put(sandbox, "a.md", "old\n")
        proc = run(
            sandbox, "-Write", "a.md", "-From", str(self.draft(sandbox, "new\n")), "-Replace"
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert existing.read_text(encoding="utf-8") == "new\n"

    @pytest.mark.parametrize(
        "name",
        [
            "../escape.md",
            "sub/inner.md",
            "sub\\inner.md",
            "state.json",
            "noext",
            "doc.md:stream.md",
            ".hidden.md",
            "a..b.md",
            "a.md\n",
            "CON.md",
            "nul.txt",
            "com1.notes.md",
        ],
    )
    def test_write_refuses_a_name_that_is_not_a_plain_document(
        self, sandbox: Path, name: str
    ) -> None:
        """The good name is the first test in this class; these differ from it only in the name."""
        proc = run(sandbox, "-Write", name, "-From", str(self.draft(sandbox)))
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "REFUSED" in proc.stdout
        assert not (sandbox / "escape.md").exists()
        assert not list((sandbox / "coord").rglob("*.md"))
        assert not list((sandbox / "coord").rglob("*.json"))

    def test_write_refuses_a_missing_or_empty_source(self, sandbox: Path) -> None:
        missing = run(sandbox, "-Write", "a.md", "-From", str(sandbox / "nope.md"))
        assert missing.returncode == 1
        assert "is not a file" in missing.stdout
        empty = sandbox / "empty.md"
        empty.write_bytes(b"")
        proc = run(sandbox, "-Write", "a.md", "-From", str(empty))
        assert proc.returncode == 1
        assert "is empty" in proc.stdout
        assert not (sandbox / "coord" / "handoffs" / "a.md").exists()


class TestReportTellsEmptyFromUnlooked:
    def test_report_distinguishes_nothing_found_from_nothing_looked(self, sandbox: Path) -> None:
        """Two states with opposite fixes that render identically without this branch."""
        empty = run(sandbox, "-Report")
        assert empty.returncode == 0
        assert "EMPTY" in empty.stdout
        assert "DOES NOT EXIST" not in empty.stdout

        shutil.rmtree(sandbox / "coord" / "handoffs")
        gone = run(sandbox, "-Report")
        assert gone.returncode == 0
        assert "DOES NOT EXIST" in gone.stdout
        assert "not the same as it being empty" in gone.stdout

    def test_report_prints_its_denominators_before_any_verdict(self, sandbox: Path) -> None:
        """fleet.ps1's receipt rule. A verdict with no denominator cannot be read."""
        put(sandbox, "2026-08-13-a.md")
        out = run(sandbox, "-Report").stdout
        head = out.splitlines()[:5]
        assert any("scanned" in x for x in head), head
        assert any("fence" in x for x in head), head
        assert any("holds" in x for x in head), head

    def test_report_moves_nothing(self, sandbox: Path) -> None:
        put(sandbox, "RESUME-HERE.md", "# Resume here\n\nRead this first.\n")
        put(sandbox, "2026-08-13-a.md")
        run(sandbox, "-Report")
        assert (sandbox / "coord" / "handoffs" / "RESUME-HERE.md").exists()
        assert (sandbox / "coord" / "handoffs" / "2026-08-13-a.md").exists()
        assert not list((sandbox / "coord").glob("_retired-*"))

    def test_json_carries_the_same_holds_as_the_text(self, sandbox: Path) -> None:
        put(sandbox, "2026-08-13-target.md")
        put(sandbox, "2026-08-13-citer.md", "see 2026-08-13-target.md\n")
        data = json.loads(run(sandbox, "-Json").stdout)
        assert data["receipt"]["cited"] == 1
        held = [e for e in data["entries"] if e["Flags"]]
        assert held and held[0]["Name"] == "2026-08-13-target.md"

    def test_the_marker_list_is_reported_as_a_floor(self, sandbox: Path) -> None:
        """Section 11: prefer "at least" to an enumeration. A closed-set claim here would be false."""
        put(sandbox, "2026-08-13-a.md")
        assert "A FLOOR, not a closed set" in run(sandbox, "-Report").stdout


@pytest.mark.parametrize(
    ("args", "missing"),
    [
        (("-Force",), "-Retire"),
        (("-From", "draft.md"), "-Write"),
        (("-Write", "a.md"), "-From"),
    ],
    ids=["force-only", "from-only", "write-without-from"],
)
def test_a_partial_retire_or_write_refuses_instead_of_prompting(
    sandbox: Path, args: tuple[str, ...], missing: str
) -> None:
    """Vault BACKLOG #3627: the ``Retire`` or ``Write`` set bound without its name. Red pre-fix."""
    target = put(sandbox, "2026-08-13-old-note.md")
    rc, err = run_holding_stdin_open(
        [
            "pwsh", "-NoProfile", "-File", str(sandbox / "scripts" / "coord" / "handoff.ps1"),
            *args, "-CoordDir", str(sandbox / "coord"), "-ConfigRoot", str(sandbox / "noroot"),
        ],
        cwd=sandbox,
    )  # fmt: skip
    assert rc != 0, "a partial -Retire or -Write call must be refused, not acted on"
    assert missing in err, err
    # Refused means NOTHING moved and NOTHING written.
    assert [p.name for p in (sandbox / "coord" / "handoffs").iterdir()] == [target.name]
    assert not list((sandbox / "coord").glob("_retired-*"))
