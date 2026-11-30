# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""mail-watch.ps1 does not wake a session for a broadcast its sender marked no-wake; other mail wakes it.

Measured 2026-11-29 (ADR 0161, BACKLOG #1215): announces woke the one idle probe session, and each
wake costs one or two turns. ``announce-session.ps1`` now sends with ``mail.ps1 -NoWake``, which writes
``noWake`` true on a broadcast and refuses any other kind. The watcher leaves out only a message that
is one JSON object of that kind with that mark, and it waits in the inbox for the boundary drain.

THE MARK DECIDES, NEVER THE BODY. An earlier version matched the announce's text, so a hand-typed
message in the same shape did not wake. The cases below include the announce's exact text with no
mark, and each of them must wake. The announce hook's own use of the switch is tested in
``test_announce_hook.py``.

Each test that asserts no wake is paired with one that asserts a wake, because a watcher that never
woke at all would pass the first half alone.

The later tests cover the watcher's hours-long wait: its cap for a session id that cannot be marked,
the end of the process that started it, and the folder it started in or the payload names. The last
covers a no-wake broadcast that shares a stem with an alert.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from _session_mail_harness import (
    MAIL,
    PEER_BRANCH,
    PEER_CWD,
    SELF_ID,
    TIMEOUT,
    box_files,
    mail_root,
    receipts,
    repo,
    requires_pwsh_on_windows,
    seed,
)

from tests._session_pin import seed_pin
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

# The body announce-session.ps1 builds (Get-AnnounceBody): tag line, intent, via line.
ANNOUNCE_BODY = (
    f"[SESSION-ANNOUNCE] {PEER_CWD} ({PEER_BRANCH})\n"
    f"intent: tidy the docs [claim note written 1h ago]\n{VIA}"
)

ANNOUNCE: dict[str, Any] = {"kind": "broadcast", "noWake": True, "body": ANNOUNCE_BODY}


def _raw(body: str, **fields: object) -> dict[str, object]:
    """One message as the JSON object mail.ps1 writes, for a case whose file is not that object."""
    return {
        "v": 1,
        "kind": "broadcast",
        "createdUtc": "2026-11-29T00:00:00Z",
        "expiresUtc": "2099-01-01T00:00:00Z",
        "from": {"sessionId": "", "cwd": PEER_CWD, "branch": PEER_BRANCH, "host": "TESTBOX"},
        "to": {"cwd": "", "sessionId": ""},
        "body": body,
        **fields,
    }


def _send(repo: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    """Run the REAL sender against the fixture queue."""
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(MAIL),
            "-Send",
            "-MailRoot",
            str(mail_root(repo)),
            "-To",
            str(repo),
            "-Body",
            "the sender typed this",
            *extra,
        ],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )


def _assert_no_wake(repo: Path, proc: subprocess.Popen[str]) -> None:
    # Several polls with the message in place, and the watcher must still be running: a watcher that
    # reached its deadline first would also exit 0 and leave the inbox alone.
    time.sleep(4)
    assert proc.poll() is None, "the watcher ended on a no-wake broadcast"
    rc, err = _finish(proc)
    assert rc == 0, err
    assert not err.strip(), err
    assert len(_inbox(repo)) == 1, (
        "the message left the inbox; the boundary drain would never show it"
    )
    boxes = list((mail_root(repo) / "box").glob("*"))
    assert not box_files(repo, boxes[0].name, "shown", "*.marker"), (
        "the message was marked shown, so the next prompt's drain would skip it"
    )
    assert not receipts(repo), "a message nobody was shown has a receipt"


@pytest.mark.parametrize(
    "spec",
    [
        pytest.param(ANNOUNCE, id="announce"),
        # The mark decides, so none of these shapes matters.
        pytest.param(
            {**ANNOUNCE, "body": ANNOUNCE_BODY.replace(PEER_BRANCH, "fix (one)\r") + "\r\n\n"},
            id="parentheses-crlf-and-trailing-lines",
        ),
        pytest.param({**ANNOUNCE, "kind": "Broadcast"}, id="kind-as-mail-ps1-may-store-it"),
    ],
)
def test_a_no_wake_broadcast_does_not_wake_and_stays_for_the_boundary_drain(
    repo: Path, tmp_path: Path, spec: dict[str, Any]
) -> None:
    proc = _start(repo, "Stop", max_wait=20)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [spec])
        _assert_no_wake(repo, proc)
    finally:
        _finish(proc)


def test_the_senders_switch_is_the_mark_the_watcher_reads(repo: Path) -> None:
    """End to end from the real sender, so its field and the watcher's test cannot drift apart."""
    proc = _start(repo, "Stop", max_wait=25)
    try:
        _wait_armed(repo)
        sent = _send(repo, "-Kind", "broadcast", "-NoWake")
        assert sent.returncode == 0, sent.stderr
        _assert_no_wake(repo, proc)
    finally:
        _finish(proc)


def test_control_the_same_send_without_the_switch_wakes(repo: Path) -> None:
    proc = _start(repo, "Stop", max_wait=30)
    try:
        _wait_armed(repo)
        sent = _send(repo, "-Kind", "broadcast")
        assert sent.returncode == 0, sent.stderr
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "the sender typed this" in err, err


@pytest.mark.parametrize("kind", ["note", "handoff", "alert"])
def test_the_sender_refuses_no_wake_on_any_other_kind(repo: Path, kind: str) -> None:
    sent = _send(repo, "-Kind", kind, "-NoWake")
    assert sent.returncode != 0
    assert "-NoWake is only for -Kind broadcast" in sent.stdout + sent.stderr, sent.stderr
    assert not list(mail_root(repo).rglob("*.json")), "a refused send queued a message"


def test_a_note_after_an_announce_wakes_and_shows_only_the_note(repo: Path, tmp_path: Path) -> None:
    """The control: the same watcher still wakes, and the announce is not named to the wake drain."""
    proc = _start(repo, "Stop", max_wait=40)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [ANNOUNCE])
        time.sleep(4)
        assert proc.poll() is None, "the watcher ended on an announce"
        seed(repo, tmp_path, [{"body": "a real note"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "a real note" in err, err
    assert "SESSION-ANNOUNCE" not in err and "tidy the docs" not in err, err


@pytest.mark.parametrize(
    ("spec", "shown"),
    [
        # The announce's exact text with no mark: typed by hand, or sent by an older checkout.
        pytest.param(
            {"kind": "broadcast", "body": ANNOUNCE_BODY}, "tidy the docs", id="text-without-mark"
        ),
        # Urgent words inside the announce's shape.
        pytest.param(
            {
                "kind": "broadcast",
                "body": ANNOUNCE_BODY.replace(VIA, f"STOP, main is red\n{VIA}"),
            },
            "main is red",
            id="urgent-text-in-the-announce-shape",
        ),
        pytest.param(
            {"kind": "broadcast", "body": f"[SESSION-ANNOUNCE] URGENT: main is red\n{VIA}"},
            "main is red",
            id="urgent-text-with-the-via-line",
        ),
        pytest.param(
            {"kind": "broadcast", "body": "everyone: stop merging"}, "stop merging", id="no-tag"
        ),
        # A mark on any other kind is not honoured, whoever wrote the file.
        pytest.param({**ANNOUNCE, "kind": "note"}, "tidy the docs", id="note-kind"),
        pytest.param({**ANNOUNCE, "kind": "alert"}, "tidy the docs", id="alert-kind"),
        # Only the JSON value true is the mark.
        pytest.param({**ANNOUNCE, "noWake": "true"}, "tidy the docs", id="mark-as-text"),
        pytest.param({**ANNOUNCE, "noWake": 1}, "tidy the docs", id="mark-as-a-number"),
        pytest.param({**ANNOUNCE, "noWake": False}, "tidy the docs", id="mark-false"),
        pytest.param(
            {"raw": json.dumps(_raw("a kind in a list", kind=["broadcast"], noWake=True))},
            "a kind in a list",
            id="kind-in-a-list",
        ),
        # PowerShell unwraps a one-element array into the object inside it unless told not to.
        pytest.param(
            {"raw": json.dumps([_raw("in a list of one", noWake=True)])},
            "in a list of one",
            id="one-element-array",
        ),
        # Marked, but too long to be an announce, so it is not read.
        pytest.param(
            {
                **ANNOUNCE,
                "body": "\n".join(f"pad {i:04d} " + "x" * 60 for i in range(140)) + "\n" + VIA,
            },
            "pad 0000",
            id="oversized",
        ),
    ],
)
def test_anything_short_of_the_mark_still_wakes(
    repo: Path, tmp_path: Path, spec: dict[str, Any], shown: str
) -> None:
    proc = _start(repo, "Stop", max_wait=30)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [spec])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert shown in err, err


def test_an_announce_rewritten_as_a_note_wakes(repo: Path, tmp_path: Path) -> None:
    """The cached verdict is keyed on the write, so a file rewritten under the same name is read again."""
    proc = _start(repo, "Stop", max_wait=40)
    try:
        _wait_armed(repo)
        (row,) = seed(repo, tmp_path, [ANNOUNCE])["rows"]
        time.sleep(4)
        assert proc.poll() is None, "the watcher ended on an announce"
        seed(repo, tmp_path, [{"name": row["name"], "stem": row["stem"], "body": "rewritten note"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "rewritten note" in err, err


def _capped(cap: int) -> list[str]:
    return [
        "pwsh",
        "-NoProfile",
        "-NonInteractive",
        "-File",
        str(WATCH),
        "-MaxWaitSeconds",
        "14100",
        "-UnmarkableMaxWaitSeconds",
        str(cap),
        "-PollSeconds",
        "1",
    ]


def test_an_unmarkable_session_keeps_the_short_wait(repo: Path) -> None:
    """No claim stands an unmarkable session's watchers down, so hours of them would pile up.

    Both ends are checked: the watcher waits its cap, so it did not give up at once, and it ends soon
    after, or ``subprocess.run`` kills it and raises. The cap is well over pwsh's startup, so a
    watcher that gave up at once cannot look like one that waited. The second of slack is for two
    clocks: the watcher's deadline is wall-clock time, and this measures monotonic time.
    """
    cap = 15
    payload = json.dumps(
        {"cwd": str(repo), "session_id": "not a session id", "hook_event_name": "Stop"}
    )
    started = time.monotonic()
    proc = subprocess.run(
        _capped(cap), cwd=str(repo), input=payload, capture_output=True, text=True, timeout=45
    )
    elapsed = time.monotonic() - started
    assert proc.returncode == 0, proc.stderr
    assert elapsed >= cap - 1, f"the watcher gave up after {elapsed:.1f}s of its {cap}s cap"


def test_control_a_marked_session_keeps_the_long_wait(repo: Path) -> None:
    """The cap must not reach a session that publishes a claim: it is still running past the cap."""
    proc = subprocess.Popen(
        _capped(3),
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


# Stands in for the process that starts the hook: it starts the watcher on the output streams it was
# given, hands it the payload, and ends when its own input closes.
PARENT = """
import os, subprocess, sys
watcher = subprocess.Popen(sys.argv[2:], stdin=subprocess.PIPE, text=True)
watcher.stdin.write(sys.argv[1])
watcher.stdin.close()
sys.stdin.read()
os._exit(0)
"""


def test_the_watcher_stops_when_the_process_that_started_it_ends(
    repo: Path, tmp_path: Path
) -> None:
    """Nobody reads its exit code by then, and its drain would still record the mail as shown."""
    max_wait = 40
    payload = json.dumps({"cwd": str(repo), "session_id": SELF_ID, "hook_event_name": "Stop"})
    watcher = [
        "pwsh",
        "-NoProfile",
        "-NonInteractive",
        "-File",
        str(WATCH),
        "-MaxWaitSeconds",
        str(max_wait),
        "-PollSeconds",
        "1",
    ]
    parent = subprocess.Popen(
        [sys.executable, "-c", PARENT, payload, *watcher],
        cwd=str(repo),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert parent.stdin is not None and parent.stdout is not None
    try:
        _wait_armed(repo)
        assert parent.poll() is None
        parent.stdin.close()
        parent.wait(timeout=TIMEOUT)
        ended = time.monotonic()
        # The watcher holds the write end too, so this returns only once the watcher has ended.
        out = parent.stdout.read()
        waited = time.monotonic() - ended
    finally:
        if parent.poll() is None:
            parent.kill()
        parent.stdout.close()
    assert not out.strip(), out
    assert waited < max_wait / 2, f"the watcher ran on for {waited:.1f}s after its parent ended"
    seed(repo, tmp_path, [{"body": "nobody is here to be shown this"}])
    assert len(_inbox(repo)) == 1 and not receipts(repo)


@pytest.mark.parametrize(
    "by_file", [pytest.param(False, id="deleted"), pytest.param(True, id="replaced-by-file")]
)
def test_the_starting_folder_can_be_deleted_and_mail_still_wakes(
    repo: Path, tmp_path: Path, by_file: bool
) -> None:
    """Windows will not delete a live process's current directory, and a wake must survive the delete.

    A file can take the deleted folder's name. A drain started there cannot run, so the watcher must
    treat that name as gone too; the plain delete is the control.
    """
    start = repo / "start"
    start.mkdir()
    proc = _start(start, "Stop", max_wait=30, cwd=repo)
    try:
        _wait_armed(repo)
        start.rmdir()
        assert not start.exists()
        if by_file:
            start.write_text("a file took the folder's name\n", encoding="utf-8")
            assert start.is_file()
        assert proc.poll() is None, "the watcher ended before the folder was deleted"
        seed(repo, tmp_path, [{"body": "sent after the delete"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "sent after the delete" in err, err


@pytest.mark.parametrize(
    "by_file", [pytest.param(False, id="deleted"), pytest.param(True, id="replaced-by-file")]
)
@pytest.mark.parametrize("pinned", [pytest.param(False, id="no-pin"), pytest.param(True, id="pin")])
def test_mail_still_wakes_once_the_folder_the_payload_names_is_deleted(
    repo: Path, tmp_path: Path, pinned: bool, by_file: bool
) -> None:
    """The drain refuses a payload cwd that is gone, so the watcher names the box folder instead.

    On main the delete fails while the watcher holds the folder, and the alert wakes the session.
    With no pin the drain has nothing else to answer for, so only the watcher's substitute can wake
    it. The pinned case is the control: its pin answers either way. A file that takes the folder's
    name leaves both the payload's folder and the watcher's own starting folder gone.
    """
    start = repo / "start"
    start.mkdir()
    if pinned:
        seed_pin(repo, repo, SELF_ID)
    proc = _start(start, "Stop", max_wait=30)
    try:
        _wait_armed(repo)
        start.rmdir()
        assert not start.exists()
        if by_file:
            start.write_text("a file took the folder's name\n", encoding="utf-8")
            assert start.is_file()
        assert proc.poll() is None, "the watcher ended before the folder was deleted"
        seed(repo, tmp_path, [{"kind": "alert", "body": "sent after the payload folder went"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "sent after the payload folder went" in err, err


# A stem and two claim tokens in a fixed sort order, so the test chooses which file the drain meets
# first. The drain keeps the first file of a stem and drops the rest as duplicates.
SHARED_STEM = "20261129T120000000-abc123"
FIRST_TOKEN = "aaaa-1-1-1-00000001"
SECOND_TOKEN = "aaaa-1-1-1-00000002"


@pytest.mark.parametrize(
    "marked_first",
    [pytest.param(True, id="marked-file-first"), pytest.param(False, id="unmarked-file-first")],
)
def test_a_marked_broadcast_sharing_a_stem_with_an_alert_still_lets_it_wake(
    repo: Path, tmp_path: Path, marked_first: bool
) -> None:
    """As on main, the session wakes in both orders, and the drain shows the first file of the stem.

    With the marked file first, main shows the broadcast and the alert stays in the inbox for the
    boundary drain. A watcher that left the marked file out of the names it hands the drain, and
    did nothing else, made the drain drop the alert as a duplicate, so the session did not wake.
    """
    marked_token, alert_token = (
        (FIRST_TOKEN, SECOND_TOKEN) if marked_first else (SECOND_TOKEN, FIRST_TOKEN)
    )
    specs: list[dict[str, Any]] = [
        {**ANNOUNCE, "stem": SHARED_STEM, "token": marked_token},
        {
            "kind": "alert",
            "body": "an alert under a shared stem",
            "stem": SHARED_STEM,
            "token": alert_token,
        },
    ]
    # Written in sort order, so a poll between the two writes sees the file the drain meets first.
    specs.sort(key=lambda s: str(s["token"]))
    proc = _start(repo, "Stop", max_wait=30)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, specs)
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert ("tidy the docs" if marked_first else "an alert under a shared stem") in err, err
    assert len(_inbox(repo)) == 2, "a wake consumed mail; the boundary drain would not show it"
