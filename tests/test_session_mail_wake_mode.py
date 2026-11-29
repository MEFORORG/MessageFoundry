# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""mail-drain.ps1 -Wake: the mode scripts/hooks/mail-watch.ps1 runs it in (BACKLOG #1215, ADR 0161).

The watcher used to run the drain as the event it was armed on and patch a WAKE line onto the output.
The drain then marked the mail shown as soon as its JSON reached the watcher's pipe, so a wake that
never went out hid that mail from the next UserPromptSubmit drain; and a watcher armed at Stop would
have handed it a consuming event. Wake mode is pinned here:

- it shows only the files the watcher names, on stderr, under a WAKE frame, and exits 2;
- it consumes nothing, at Stop too, and marks only what it rendered;
- a wake that renders nothing marks nothing, says nothing on stderr, and names on stdout only the
  files it positively declined as not this session's.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from _session_mail_harness import (
    DRAIN,
    SELF_ID,
    TIMEOUT,
    box_files,
    injection,
    mail_root,
    repo,
    requires_pwsh_on_windows,
    run_drain,
    seed,
)

__all__ = ["repo"]  # re-exported so pytest resolves the fixture in this module

pytestmark = requires_pwsh_on_windows

OTHER_SESSION = "99999999-8888-7777-6666-555555555555"


def _wake(
    repo: Path,
    names: list[str],
    event: str = "UserPromptSubmit",
    *,
    wake_out: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    payload: dict[str, Any] = {"hook_event_name": event, "cwd": str(repo), "session_id": SELF_ID}
    extra = ["-WakeOut", str(wake_out)] if wake_out else []
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(DRAIN),
            "-Wake",
            "-WakeNames",
            "/".join(names),
            *extra,
        ],
        cwd=str(repo),
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )


def _markers(repo: Path, key: str) -> list[str]:
    return box_files(repo, key, "shown", "*")


def test_a_wake_shows_only_the_named_arrivals_under_a_wake_frame(
    repo: Path, tmp_path: Path
) -> None:
    s = seed(repo, tmp_path, [{"body": "named arrival"}, {"body": "waiting before the watch"}])
    named, unnamed = s["rows"]
    proc = _wake(repo, [named["name"]])
    assert proc.returncode == 2, proc.stderr
    assert not proc.stdout.strip(), proc.stdout
    assert proc.stderr.startswith("[mefor-mail] WAKE:"), proc.stderr
    assert "named arrival" in proc.stderr
    assert "waiting before the watch" not in proc.stderr
    assert "arrived before this turn's prompt" not in proc.stderr, "the prompt's frame on a wake"
    assert _markers(repo, s["key"]) == [f"{named['stem']}--{SELF_ID}.marker"], (
        "a wake marked mail it did not render"
    )
    assert len(box_files(repo, s["key"], "inbox")) == 2, "a wake consumed mail"
    receipt = json.loads(
        (mail_root(repo) / "receipts" / f"{named['stem']}.json").read_text(encoding="ascii")
    )
    assert receipt["disposition"] == "shown-held", receipt
    assert receipt["byHookEvent"] == "wake@UserPromptSubmit", "a wake's receipt reads as a drain's"
    # The unnamed message was never shown, so the next prompt's drain shows it.
    nxt = injection(run_drain(repo, event="UserPromptSubmit"))
    assert "waiting before the watch" in nxt and "named arrival" not in nxt, nxt
    assert unnamed["stem"] in nxt


def test_a_wake_armed_at_stop_consumes_nothing(repo: Path, tmp_path: Path) -> None:
    s = seed(repo, tmp_path, [{"body": "arrived while idle"}])
    proc = _wake(repo, [s["rows"][0]["name"]], event="Stop")
    assert proc.returncode == 2, proc.stderr
    assert "arrived while idle" in proc.stderr
    assert box_files(repo, s["key"], "inbox") == [s["rows"][0]["name"]]
    assert box_files(repo, s["key"], "seen") == []
    # Control: the same payload without -Wake is the consuming Stop drain.
    run_drain(repo, event="Stop")
    assert box_files(repo, s["key"], "inbox") == []


def test_a_wake_that_renders_nothing_marks_nothing_and_names_only_what_is_not_mine(
    repo: Path, tmp_path: Path
) -> None:
    s = seed(repo, tmp_path, [{"body": "for another session", "toSessionId": OTHER_SESSION}])
    (foreign,) = s["rows"]
    proc = _wake(repo, [foreign["name"], "20260101T000000001-aaaaaa--gone.json"])
    assert proc.returncode == 0, proc.stderr
    assert not proc.stderr.strip(), f"a wake with nothing to show wrote to stderr: {proc.stderr}"
    assert json.loads(proc.stdout) == {"notMine": [foreign["name"]]}, proc.stdout
    assert _markers(repo, s["key"]) == []


def test_a_wake_says_no_state_notice(repo: Path, tmp_path: Path) -> None:
    """The OFF notice goes to stderr at UserPromptSubmit; in a wake, stderr is the delivery."""
    s = seed(repo, tmp_path, [{"body": "suppressed"}])
    (mail_root(repo) / "OFF").write_text("", encoding="ascii")
    proc = _wake(repo, [s["rows"][0]["name"]])
    assert proc.returncode == 0, proc.stderr
    assert not proc.stderr.strip() and not proc.stdout.strip(), proc.stdout + proc.stderr
    # Control: the same wake without OFF delivers, so OFF is what made the run above silent.
    (mail_root(repo) / "OFF").unlink()
    ctl = _wake(repo, [s["rows"][0]["name"]])
    assert ctl.returncode == 2, ctl.stderr
    assert "suppressed" in ctl.stderr, ctl.stderr


def test_a_wake_to_a_file_prints_the_hash_of_what_it_wrote(repo: Path, tmp_path: Path) -> None:
    """The watcher forwards the -WakeOut file only if it still hashes to what stdout says."""
    s = seed(repo, tmp_path, [{"body": "through the file"}])
    out = tmp_path / "wake-out.tmp"
    proc = _wake(repo, [s["rows"][0]["name"]], wake_out=out)
    assert proc.returncode == 2, proc.stderr
    data = out.read_bytes()
    assert b"through the file" in data
    said = json.loads(proc.stdout)["wakeSha256"]
    assert said == hashlib.sha256(data).hexdigest().upper(), (said, proc.stdout)


def test_a_wake_does_not_write_through_a_file_already_at_its_path(
    repo: Path, tmp_path: Path
) -> None:
    s = seed(repo, tmp_path, [{"body": "must not land"}])
    out = tmp_path / "wake-out.tmp"
    out.write_text("planted", encoding="ascii")
    proc = _wake(repo, [s["rows"][0]["name"]], wake_out=out)
    assert proc.returncode == 0, proc.stderr
    assert out.read_text(encoding="ascii") == "planted"
    assert _markers(repo, s["key"]) == [], "a wake that delivered nothing marked mail"
