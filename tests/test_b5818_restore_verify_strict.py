# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5818: ``restore-verify`` refuses a plaintext archive on a keyed box, with no opt-out.

The command never passed ``[backup].allow_unencrypted`` to the verify, yet the refusal ended "Set
[backup].allow_unencrypted to accept it." -- so in the shipped code a keyed site that set it would
see the same refusal, naming the setting it had already set. The guard stays strict (Manager
decision d20261128T132820494-cde604) and the remedy now says the true thing, as ``restore`` did.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from pathlib import Path

import pytest

from messagefoundry.__main__ import main
from messagefoundry.pipeline import dr_backup
from messagefoundry.store.crypto import generate_key
from tests.test_restore_verify import _backup


async def _plaintext_archive(tmp_path: Path) -> str:
    store, archive, _ = await _backup(tmp_path, None, allow_unencrypted=True)
    await store.close()
    return archive


@pytest.mark.parametrize("allow", [True, False], ids=["set", "unset"])
def test_restore_verify_refuses_a_plaintext_archive_on_a_keyed_box_whatever_the_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    allow: bool,
) -> None:
    # An inherited key would seal the archive and the test would read a fingerprint miss.
    monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY", raising=False)
    archive = asyncio.run(_plaintext_archive(tmp_path))
    svc = tmp_path / "messagefoundry.toml"
    svc.write_text(f"[backup]\nallow_unencrypted = {str(allow).lower()}\n", encoding="utf-8")
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", generate_key())
    argv = [
        "restore-verify",
        archive,
        "--service-config",
        str(svc),
        "--db",
        str(tmp_path / "keyed.db"),
        "--json",
    ]
    code = main(argv)
    out = capsys.readouterr().out
    payload = json.loads(out)
    reason = str(payload.get("reason"))
    assert payload["status"] == "KEY_MISMATCH", out
    assert code == 1, out
    # Refused by the downgrade guard, not a key-fingerprint miss...
    assert "plaintext archive" in reason and "possible downgrade" in reason, out
    # ...and the remedy no longer names a setting that does not lift it.
    assert "allow_unencrypted" not in reason, out
    assert "no setting on a keyed box accepts it" in reason, out


def test_restore_verify_takes_no_downgrade_escape() -> None:
    assert "allow_unencrypted" not in inspect.signature(dr_backup.run_restore_verify).parameters
