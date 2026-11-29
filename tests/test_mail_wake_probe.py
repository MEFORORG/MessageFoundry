# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""scripts/coord/mail-wake-probe.ps1 sends one tokened note, and says so only when the send worked.

The probe supplies the mail for the urgent tier's wake measurement (ADR 0161, BACKLOG #1215): a person
watches an idle session for the printed token. So the token it prints must be the one the queued note
carries, and a send that failed must not print a token a person would then wait for.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROBE = ROOT / "scripts" / "coord" / "mail-wake-probe.ps1"
TIMEOUT = 45

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None or os.name != "nt",
    reason="mail-wake-probe.ps1 needs pwsh on Windows",
)


def _run(
    mail_root: Path, env: dict[str, str] | None = None, *extra: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(PROBE),
            "-To",
            str(ROOT),
            "-DelaySeconds",
            "0",
            "-MailRoot",
            str(mail_root),
            *extra,
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
        env=env,
    )


def _queued(mail_root: Path) -> list[Path]:
    return sorted(mail_root.glob("box/*/inbox/*.json"))


def test_the_printed_token_is_the_one_the_queued_note_carries(tmp_path: Path) -> None:
    sid = "11111111-2222-3333-4444-555555555555"
    proc = _run(tmp_path, None, "-ToSessionId", sid)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    tokens = [ln.split("=", 1)[1] for ln in proc.stdout.splitlines() if ln.startswith("token=")]
    assert len(tokens) == 1, proc.stdout
    for key in ("sent=", "queued="):
        assert [ln for ln in proc.stdout.splitlines() if ln.startswith(key)], proc.stdout
    queued = _queued(tmp_path)
    assert len(queued) == 1, queued
    note = json.loads(queued[0].read_text(encoding="utf-8-sig"))
    assert f"token={tokens[0]}" in note["body"], note
    assert note["to"]["sessionId"] == sid, note


def test_a_to_that_is_not_a_directory_is_refused(tmp_path: Path) -> None:
    """`-To all` would broadcast the note, and with no live peer send nothing yet exit 0."""
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(PROBE),
         "-To", "all", "-DelaySeconds", "0", "-MailRoot", str(tmp_path)],
        cwd=str(tmp_path), capture_output=True, text=True, timeout=TIMEOUT, check=False,
    )  # fmt: skip
    assert proc.returncode != 0, proc.stdout
    assert "token=" not in proc.stdout, proc.stdout
    assert _queued(tmp_path) == []


def test_a_refused_send_prints_no_token_and_fails(tmp_path: Path) -> None:
    """mail.ps1 refuses in a cloud session; the probe must report that, not a token."""
    env = {**os.environ, "CLAUDE_CODE_REMOTE": "true"}
    proc = _run(tmp_path, env)
    assert proc.returncode != 0, proc.stdout
    assert "token=" not in proc.stdout, proc.stdout
    assert "no probe was sent" in proc.stderr + proc.stdout
    assert _queued(tmp_path) == []
