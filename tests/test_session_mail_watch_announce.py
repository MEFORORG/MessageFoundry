# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""mail-watch.ps1 does not wake a session for a [SESSION-ANNOUNCE] broadcast; any other arrival wakes it.

Measured 2026-11-29, once the urgent tier (ADR 0161, BACKLOG #1215) was installed on every config
root: an announce from another worktree woke an idle session, and each wake costs one or two turns,
so every announce woke every idle peer. The watcher now leaves announce-session.ps1's broadcasts out
of what it acts on, and they wait in the inbox for the boundary drain.

Each test that asserts no wake is paired with one that asserts a wake, because a watcher that never
woke at all would pass the first half alone. The shape tested is the announce header the drain keys
on: kind ``broadcast`` AND a first line that is exactly ``<tag> <worktree> (<branch>)``. Anything
short of that, a file too long to be an announce, and a cached announce rewritten as a note, still
wake.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest
from _session_mail_harness import (
    PEER_BRANCH,
    PEER_CWD,
    SELF_ID,
    box_files,
    mail_root,
    repo,
    requires_pwsh_on_windows,
    seed,
)

from tests.test_session_mail_watch_prompt_arming import (
    WATCH,
    _finish,
    _inbox,
    _start,
    _wait_armed,
)

__all__ = ["repo"]  # re-exported so pytest resolves the fixture in this module

pytestmark = requires_pwsh_on_windows

VIA = "via: the announce hook over the mail lane; your MCP cannot reach this session. No reply."


def _announce(worktree: str = PEER_CWD) -> str:
    """The body announce-session.ps1 builds (Format-AnnounceBody): tag line, intent, via line."""
    return f"[SESSION-ANNOUNCE] {worktree} ({PEER_BRANCH})\nintent: tidy the docs [claim note written 1h ago]\n{VIA}"


ANNOUNCE_BODY = _announce()


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(ANNOUNCE_BODY, id="hook-shape"),
        # The drain's one-line render refuses a path with a space; the watcher must still not wake.
        pytest.param(_announce("C:\\Users\\Jane Doe\\wt"), id="spaced-worktree-path"),
    ],
)
def test_an_announce_arrival_does_not_wake_and_stays_for_the_boundary_drain(
    repo: Path, tmp_path: Path, body: str
) -> None:
    proc = _start(repo, "Stop", max_wait=20)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [{"kind": "broadcast", "body": body}])
        # Several polls with the announce in place, and the watcher must still be running: a watcher
        # that reached its deadline first would also exit 0 and leave the inbox alone.
        time.sleep(4)
        assert proc.poll() is None, "the watcher ended on an announce"
    finally:
        rc, err = _finish(proc)
    assert rc == 0, err
    assert "SESSION-ANNOUNCE" not in err and "announce:" not in err, err
    assert len(_inbox(repo)) == 1, (
        "the announce left the inbox; the boundary drain would never show it"
    )
    boxes = list((mail_root(repo) / "box").glob("*"))
    assert not box_files(repo, boxes[0].name, "shown", "*.marker"), (
        "the announce was marked shown, so the next prompt's drain would skip it"
    )


def test_a_note_after_an_announce_wakes_and_shows_only_the_note(repo: Path, tmp_path: Path) -> None:
    """The control: the same watcher still wakes, and the announce is not named to the wake drain."""
    proc = _start(repo, "Stop", max_wait=40)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [{"kind": "broadcast", "body": ANNOUNCE_BODY}])
        time.sleep(4)
        assert proc.poll() is None, "the watcher ended on an announce"
        seed(repo, tmp_path, [{"body": "a real note"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "a real note" in err, err
    assert "SESSION-ANNOUNCE" not in err and "tidy the docs" not in err, err


@pytest.mark.parametrize(
    ("kind", "body", "shown"),
    [
        # A hand-sent `-Kind broadcast` is not an announce, and may be the owner telling the fleet
        # something.
        pytest.param("broadcast", "everyone: stop merging", "stop merging", id="no-tag"),
        # The tag with no hook envelope is a hand-sent broadcast, rendered in full as ordinary mail.
        pytest.param(
            "broadcast",
            "[SESSION-ANNOUNCE] URGENT: stop merging, main is red",
            "main is red",
            id="tag-without-the-via-line",
        ),
        # Text after the via line is not the hook's envelope either.
        pytest.param(
            "broadcast", ANNOUNCE_BODY + "\nplease hold", "please hold", id="text-after-via"
        ),
        # The tag alone is not the announce shape: a note that quotes it is still mail for this session.
        pytest.param(
            "note", f"[SESSION-ANNOUNCE] {PEER_CWD} ({PEER_BRANCH})", PEER_BRANCH, id="note-kind"
        ),
        # Too long to be an announce, so it is not read, and counts as wake-worthy unread.
        pytest.param(
            "broadcast",
            ANNOUNCE_BODY + "\n" + "\n".join(f"pad {i:04d} " + "x" * 60 for i in range(140)),
            "pad 0000",
            id="oversized",
        ),
    ],
)
def test_anything_short_of_the_announce_shape_still_wakes(
    repo: Path, tmp_path: Path, kind: str, body: str, shown: str
) -> None:
    proc = _start(repo, "Stop", max_wait=30)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [{"kind": kind, "body": body}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert shown in err, err


def test_an_announce_rewritten_as_a_note_wakes(repo: Path, tmp_path: Path) -> None:
    """The cached verdict is keyed on the write, so a file rewritten under the same name is read again."""
    proc = _start(repo, "Stop", max_wait=40)
    try:
        _wait_armed(repo)
        (row,) = seed(repo, tmp_path, [{"kind": "broadcast", "body": ANNOUNCE_BODY}])["rows"]
        time.sleep(4)
        assert proc.poll() is None, "the watcher ended on an announce"
        seed(repo, tmp_path, [{"name": row["name"], "stem": row["stem"], "body": "rewritten note"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "rewritten note" in err, err


def test_an_unmarkable_session_keeps_the_short_wait(repo: Path) -> None:
    """No claim stands an unmarkable session's watchers down, so hours of them would pile up."""
    payload = json.dumps(
        {"cwd": str(repo), "session_id": "not a session id", "hook_event_name": "Stop"}
    )
    started = time.monotonic()
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(WATCH),
            "-MaxWaitSeconds",
            "14100",
            "-UnmarkableMaxWaitSeconds",
            "3",
            "-PollSeconds",
            "1",
        ],
        cwd=str(repo),
        input=payload,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert time.monotonic() - started < 45, "the unmarkable session's watcher ran past its cap"


def test_control_a_marked_session_keeps_the_long_wait(repo: Path) -> None:
    """The cap must not reach a session that publishes a claim: it is still running past the cap."""
    proc = subprocess.Popen(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(WATCH),
            "-MaxWaitSeconds",
            "14100",
            "-UnmarkableMaxWaitSeconds",
            "3",
            "-PollSeconds",
            "1",
        ],
        cwd=str(repo),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None
    proc.stdin.write(
        json.dumps({"cwd": str(repo), "session_id": SELF_ID, "hook_event_name": "Stop"})
    )
    proc.stdin.close()
    try:
        _wait_armed(repo)
        time.sleep(5)
        assert proc.poll() is None, "a marked session's watcher stopped at the unmarkable cap"
    finally:
        proc.kill()
        proc.communicate()
