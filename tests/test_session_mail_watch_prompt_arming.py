# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""mail-watch.ps1 armed at UserPromptSubmit wakes on ARRIVALS only, says it is a wake, and consumes nothing.

The 2026-11-29 revival (ADR 0161, BACKLOG #1215) arms the watcher on UserPromptSubmit, beside that
event's own drain. The properties pinned here, each with a control where one is meaningful:

- Mail already in the inbox at arm time is the prompt drain's, so it must not spend the one-shot
  watcher. The control is the same mail with no event, which still wakes (the earlier behaviour).
  The cutoff is the watcher's own start time, not the listing: a file in the arm-time listing whose
  write time is at or after that start is an arrival, so mail landing during arming may be shown
  twice but is never skipped.
- A wake leads with a line saying it is a wake, because the drain's UserPromptSubmit frame says the
  mail arrived before the prompt. The drain stays non-consuming, so a wake that never reaches the
  session leaves the mail in the inbox for the next drain.
- Mail the drain will not show this session (addressed to another session sharing the box) must not
  end the watch, and must not produce a wake that only repeats mail the prompt already showed.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest
from _session_mail_harness import (
    HOOKS,
    SELF_ID,
    box_files,
    mail_root,
    repo,
    requires_pwsh_on_windows,
    run_drain,
    seed,
)

from tests._session_pin import seed_pin

__all__ = ["repo"]  # re-exported so pytest resolves the fixture in this module

pytestmark = requires_pwsh_on_windows

WATCH = HOOKS / "mail-watch.ps1"
OTHER_SESSION = "99999999-8888-7777-6666-555555555555"


def _start(
    repo_path: Path,
    event: str | None,
    max_wait: int,
    *,
    cwd: Path | None = None,
) -> subprocess.Popen[str]:
    """``cwd`` is the payload's, where the session is NOW; the process runs in ``repo_path``."""
    payload: dict[str, str] = {"cwd": str(cwd or repo_path), "session_id": SELF_ID}
    if event:
        payload["hook_event_name"] = event
    proc = subprocess.Popen(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(WATCH),
            "-MaxWaitSeconds",
            str(max_wait),
            "-PollSeconds",
            "1",
        ],
        cwd=str(repo_path),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(payload))
    proc.stdin.close()
    return proc


def _wait_armed(repo_path: Path) -> None:
    """The claim file is written just before the arm-time snapshot; allow the snapshot to finish."""
    owner = mail_root(repo_path) / "watch" / f"{SELF_ID}.owner"
    deadline = time.monotonic() + 30
    while not owner.exists():
        assert time.monotonic() < deadline, "the watcher never armed"
        time.sleep(0.2)
    time.sleep(2)


def _finish(proc: subprocess.Popen[str], timeout: int = 60) -> tuple[int, str]:
    """communicate(), so a large injection cannot fill the pipe; a kill, so a failure leaks nothing."""
    try:
        _, err = proc.communicate(timeout=timeout)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    return proc.returncode, err


def _inbox(repo_path: Path) -> list[str]:
    boxes = list((mail_root(repo_path) / "box").glob("*"))
    assert len(boxes) == 1, boxes
    return box_files(repo_path, boxes[0].name, "inbox")


@pytest.mark.parametrize("event", ["UserPromptSubmit", "Stop"])
def test_mail_waiting_at_a_turn_boundary_arming_does_not_wake(
    repo: Path, tmp_path: Path, event: str
) -> None:
    seed(repo, tmp_path, [{"body": "already waiting"}])
    rc, err = _finish(_start(repo, event, max_wait=5))
    assert rc == 0, err
    assert "already waiting" not in err


def _set_write_time(repo_path: Path, offset_seconds: float) -> None:
    """Set every inbox file's write time ``offset_seconds`` from now, before the watcher starts."""
    stamp = time.time() + offset_seconds
    boxes = list((mail_root(repo_path) / "box").glob("*"))
    assert len(boxes) == 1, boxes
    files = list((boxes[0] / "inbox").glob("*.json"))
    assert files, "seed wrote nothing"
    for f in files:
        os.utime(f, (stamp, stamp))


@pytest.mark.parametrize("event", ["UserPromptSubmit", "Stop"])
def test_a_file_written_after_the_watcher_starts_wakes_even_if_present_at_arm_time(
    repo: Path, tmp_path: Path, event: str
) -> None:
    """Duplicates over loss (Manager decision d20261129T062131653-5f1d2f).

    Mail landing while the watcher arms is in the arm-time listing, but its write time is not before
    the watcher's own start. A write time in the future stands in for that race deterministically:
    the file is present when the snapshot runs and still counts as an arrival.
    """
    seed(repo, tmp_path, [{"body": "landed while arming"}])
    _set_write_time(repo, 120)
    rc, err = _finish(_start(repo, event, max_wait=15))
    assert rc == 2, err
    assert "landed while arming" in err, err


@pytest.mark.parametrize("event", ["UserPromptSubmit", "Stop"])
def test_control_a_file_written_before_the_watcher_starts_does_not_wake(
    repo: Path, tmp_path: Path, event: str
) -> None:
    seed(repo, tmp_path, [{"body": "written before"}])
    _set_write_time(repo, -120)
    rc, err = _finish(_start(repo, event, max_wait=5))
    assert rc == 0, err
    assert "written before" not in err


def test_a_file_skipped_at_arm_time_is_watched_again_once_its_write_time_changes(
    repo: Path, tmp_path: Path
) -> None:
    """The arm-time skip holds only while the write time is the one the snapshot saw.

    mail.ps1 stamps a send's write time after its move into the inbox, so a send moved in during
    arming but stamped after the snapshot is an arrival; a rewritten file is one too.
    """
    seed(repo, tmp_path, [{"body": "stamped after the snapshot"}])
    _set_write_time(repo, -120)
    proc = _start(repo, "Stop", max_wait=30)
    try:
        _wait_armed(repo)
        assert proc.poll() is None, "the watcher woke on mail written before it started"
        # Still before the watcher's start, so only the changed write time can make it an arrival.
        _set_write_time(repo, -60)
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "stamped after the snapshot" in err, err


def _wait_owned_by(repo_path: Path, proc: subprocess.Popen[str]) -> None:
    """Until the session's claim names ``proc``: that watcher has armed and taken the session."""
    owner = mail_root(repo_path) / "watch" / f"{SELF_ID}.owner"
    deadline = time.monotonic() + 30
    while not (owner.exists() and owner.read_text(encoding="utf-8").startswith(f"{proc.pid} ")):
        assert proc.poll() is None, "the watcher exited before it armed"
        assert time.monotonic() < deadline, "the watcher never armed"
        time.sleep(0.2)


def test_a_stop_then_a_prompt_leaves_one_watcher_and_the_newest_wakes(
    repo: Path, tmp_path: Path
) -> None:
    """Arming at both boundaries must not hold two watchers for one session."""
    at_stop = _start(repo, "Stop", max_wait=40)
    at_prompt: subprocess.Popen[str] | None = None
    try:
        _wait_owned_by(repo, at_stop)
        at_prompt = _start(repo, "UserPromptSubmit", max_wait=40)
        _wait_owned_by(repo, at_prompt)
        rc_stop, err_stop = _finish(at_stop, timeout=15)
        assert rc_stop == 0 and not err_stop.strip(), (rc_stop, err_stop)
        assert at_prompt.poll() is None, "the newest watcher stood down too"
        time.sleep(2)
        seed(repo, tmp_path, [{"body": "after the prompt"}])
    finally:
        if at_stop.poll() is None:
            _finish(at_stop, timeout=1)
        rc, err = _finish(at_prompt) if at_prompt else (None, "")
    assert rc == 2, err
    assert "after the prompt" in err, err


def test_control_the_same_waiting_mail_wakes_with_no_event(repo: Path, tmp_path: Path) -> None:
    seed(repo, tmp_path, [{"body": "already waiting"}])
    rc, err = _finish(_start(repo, None, max_wait=15))
    assert rc == 2, err
    assert "already waiting" in err


def test_an_arrival_after_a_prompt_arming_wakes_as_a_wake_and_consumes_nothing(
    repo: Path, tmp_path: Path
) -> None:
    proc = _start(repo, "UserPromptSubmit", max_wait=30)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [{"body": "arrived later"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "arrived later" in err
    assert err.lstrip().startswith("[mefor-mail] WAKE:"), err
    assert len(_inbox(repo)) == 1, "the wake consumed the mail it showed"


def test_a_delivered_wake_leaves_no_delivery_file_in_the_box(repo: Path, tmp_path: Path) -> None:
    """The -WakeOut file holds a rendered body; it lives in the session's box and is deleted after.

    The positive control is the wake itself: the drain wrote the file and the watcher read it, or the
    body could not be on the watcher's stderr.
    """
    proc = _start(repo, "UserPromptSubmit", max_wait=30)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [{"body": "delivered through the file"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "delivered through the file" in err, err
    boxes = list((mail_root(repo) / "box").glob("*"))
    assert len(boxes) == 1, boxes
    assert not list(boxes[0].glob("wake-out-*")), "the wake's delivery file was left in the box"


def test_a_stale_delivery_file_is_removed_at_arming(repo: Path, tmp_path: Path) -> None:
    """One a killed watcher left, over an hour old, goes at the next arming; a fresh one stays."""
    seed(repo, tmp_path, [{"body": "makes the box"}])
    boxes = list((mail_root(repo) / "box").glob("*"))
    assert len(boxes) == 1, boxes
    stale = boxes[0] / ("wake-out-" + "a" * 32 + ".tmp")
    fresh = boxes[0] / ("wake-out-" + "b" * 32 + ".tmp")
    for f in (stale, fresh):
        f.write_text("rendered body", encoding="utf-8")
    old = time.time() - 2 * 3600
    os.utime(stale, (old, old))
    rc, err = _finish(_start(repo, "UserPromptSubmit", max_wait=3))
    assert rc == 0, err
    assert not stale.exists(), "a stale delivery file survived the arming"
    assert fresh.exists(), "the arming removed a delivery file that could still be in use"


def test_mail_for_another_session_neither_ends_the_watch_nor_repeats_held_mail(
    repo: Path, tmp_path: Path
) -> None:
    """Held mail the prompt showed, then a foreign arrival: no wake. Then a real arrival: a wake."""
    seed(repo, tmp_path, [{"body": "held from the prompt"}])
    run_drain(repo, event="UserPromptSubmit")
    proc = _start(repo, "UserPromptSubmit", max_wait=40)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [{"body": "not for me", "toSessionId": OTHER_SESSION}])
        time.sleep(4)
        assert proc.poll() is None, "the watcher ended on mail the drain will not show this session"
        seed(repo, tmp_path, [{"body": "mine"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "mine" in err, err
    assert "not for me" not in err and "held from the prompt" not in err, err


def test_a_file_the_drain_could_not_read_yet_is_watched_again(repo: Path, tmp_path: Path) -> None:
    """A drain that shows nothing for a reason other than "not yours" must not end the watch on it.

    The file is first unreadable, as a write still in progress would be, then complete. The earlier
    watcher skipped every file a wake drain did not show, so the completed mail never woke anyone.
    """
    proc = _start(repo, "UserPromptSubmit", max_wait=40)
    try:
        _wait_armed(repo)
        (row,) = seed(repo, tmp_path, [{"raw": "{"}])["rows"]
        time.sleep(4)
        assert proc.poll() is None, "the watcher ended on a file nobody could read"
        seed(repo, tmp_path, [{"name": row["name"], "stem": row["stem"], "body": "now complete"}])
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "now complete" in err, err


# --------------------------------------------------------------------------------------------------
# The box: the watcher keys it exactly as the drain does, on the worktree the session STARTED in.
# --------------------------------------------------------------------------------------------------


@pytest.fixture
def two_worktrees(repo: Path, tmp_path: Path) -> tuple[Path, Path]:
    base = Path(os.path.realpath(tmp_path))
    mine, sibling = base / "mine-wt", base / "sibling-wt"
    for wt in (mine, sibling):
        subprocess.run(
            ["git", "-C", str(repo), "worktree", "add", "-q", "-b", wt.name, str(wt)],
            check=True,
            capture_output=True,
        )
    return mine, sibling


def test_after_a_cd_the_watcher_watches_the_starting_worktrees_box(
    repo: Path, tmp_path: Path, two_worktrees: tuple[Path, Path]
) -> None:
    """A payload cwd in a sibling (EnterWorktree, or a `cd`) must not move the watch there.

    Mail landing in the sibling's box must neither wake the session with that box's mail nor wake it
    on the drain's moved-box notice alone; mail landing in the starting box still wakes it.
    """
    mine, sibling = two_worktrees
    seed_pin(repo, mine, SELF_ID)
    proc = _start(repo, "UserPromptSubmit", max_wait=40, cwd=sibling)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [{"body": "mail for the sibling"}], box_cwd=sibling)
        time.sleep(4)
        assert proc.poll() is None, "the watcher woke on the box of the worktree it moved into"
        seed(repo, tmp_path, [{"body": "mail for mine"}], box_cwd=mine)
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "mail for mine" in err, err
    assert "mail for the sibling" not in err and "wait in the box of" not in err, err


def test_control_a_session_pinned_in_the_sibling_watches_the_siblings_box(
    repo: Path, tmp_path: Path, two_worktrees: tuple[Path, Path]
) -> None:
    _, sibling = two_worktrees
    seed_pin(repo, sibling, SELF_ID)
    proc = _start(repo, "UserPromptSubmit", max_wait=30, cwd=sibling)
    try:
        _wait_armed(repo)
        seed(repo, tmp_path, [{"body": "mail for the sibling"}], box_cwd=sibling)
    finally:
        rc, err = _finish(proc)
    assert rc == 2, err
    assert "mail for the sibling" in err, err
