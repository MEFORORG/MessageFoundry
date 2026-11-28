# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5617 on the store route (``--to``): a refused restore whose staging teardown is
itself refused, as a scanner holding a staged file open does on Windows.

Two limbs, fixed by two pull requests. Before engine PR 2771 (``65c49d9966c``) the restore staged in
a ``tempfile.TemporaryDirectory`` whose ``__exit__`` raised the teardown's ``OSError`` over the
restore's own refusal, so the operator read a traceback about a temp directory. Before engine PR
2982 (``56dda19b13``) the refusal survived, but the leftover staging directory still held the whole
decrypted archive at full size. Now the refusal is reported alone and every file left in the
staging is truncated to zero bytes; the blocks a truncation frees may still hold plaintext until
they are reused (docs/PHI.md).

The seams are ``shutil.rmtree`` refusing the ``mefor-restore-`` directory, which both the old
``TemporaryDirectory`` cleanup and the current staging reach (the test asserts it fired), and a
refusal raised from the staged manifest read. Both exist at each of those parents. Synthetic data
only; every leftover is removed in a ``finally``."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path
from typing import Any, NoReturn

import pytest

from messagefoundry.__main__ import main
from messagefoundry.pipeline import dr_backup
from messagefoundry.store import MessageStore
from messagefoundry.store.crypto import generate_key, make_cipher


async def _seed(db: Path, key_b64: str) -> None:
    store = await MessageStore.open(db, cipher=make_cipher(key_b64))
    try:
        await store.enqueue_message(
            channel_id="c1",
            raw="MSH|^~\\&|SYNTH|SYNTH|||20260101||ADT^A01|CID-SYNTH-5617|P|2.5.1",
            deliveries=[("d1", "OUT|SYNTH")],
            control_id="CID-SYNTH-5617",
            now=1.0,
        )
    finally:
        await store.close()


def _toml(tmp_path: Path, name: str, key_b64: str) -> str:
    path = tmp_path / name
    path.write_text(f'[store]\nencryption_key = "{key_b64}"\n', encoding="utf-8")
    return str(path)


def _archive(tmp_path: Path, key_b64: str, capsys: pytest.CaptureFixture[str]) -> tuple[str, str]:
    """Run a real backup; return ``(archive_path, service_toml_path)``."""
    db = tmp_path / "msg.db"
    asyncio.run(_seed(db, key_b64))
    config = tmp_path / "config"
    config.mkdir()
    (config / "feed.py").write_text("# synthetic\n", encoding="utf-8")
    toml = _toml(tmp_path, "svc.toml", key_b64)
    argv = [
        "backup",
        "--config",
        str(config),
        "--service-config",
        toml,
        "--db",
        str(db),
        "--destination",
        str(tmp_path / "backups"),
        "--json",
    ]
    assert main(argv) == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip().startswith("{")]
    return str(json.loads(lines[-1])["archive"]), toml


def _raise(exc: OSError) -> NoReturn:
    # A listing that fails is a failure, not an empty directory.
    raise exc


def test_a_refused_store_restore_keeps_its_refusal_when_its_staging_teardown_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    archive, toml = _archive(tmp_path, generate_key(), capsys)
    dest = tmp_path / "restored" / "msg.db"
    real_rmtree = shutil.rmtree
    real_read = dr_backup._read_manifest_from_tar
    refused: list[str] = []
    staged_reads: list[str] = []

    def refuse(path: Any, *args: Any, **kwargs: Any) -> None:
        if "mefor-restore-" in os.fspath(path):
            refused.append(os.fspath(path))
            raise PermissionError(13, "held open by another process", os.fspath(path))
        real_rmtree(path, *args, **kwargs)

    def refuse_the_staged_manifest(tar_path: Path) -> dict[str, object]:
        # A refusal raised inside the staging directory, once the decrypted archive is in it.
        if "mefor-restore-" in os.fspath(tar_path):
            staged_reads.append(os.fspath(tar_path))
            raise dr_backup.BackupError("restore", "synthetic refusal for BACKLOG 5617")
        return real_read(tar_path)

    try:
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(shutil, "rmtree", refuse)
            mp.setattr(dr_backup, "_read_manifest_from_tar", refuse_the_staged_manifest)
            mp.setattr(dr_backup, "_STAGING_REMOVE_DELAYS", ())
            rc = main(["restore", archive, "--to", str(dest), "--service-config", toml])
        captured = capsys.readouterr()
        err = captured.err
        assert captured.out == "", captured.out
        assert staged_reads, f"the restore never read its staged manifest: {err}"
        assert refused, f"the staging teardown never reached rmtree: {err}"
        assert rc == 1, err
        assert "Traceback" not in err and "uncaught exception" not in err, err
        assert "synthetic refusal for BACKLOG 5617" in err, err
        assert not dest.exists()
        # The refused teardown left one staging directory, its staged archive among the files,
        # and every file in it is truncated to zero bytes.
        (leftover,) = {Path(p) for p in refused if Path(p).exists()}
        assert (leftover / "archive.tar").stat().st_size == 0
        for root, _dirs, files in os.walk(leftover, onerror=_raise):
            for name in files:
                assert os.lstat(os.path.join(root, name)).st_size == 0, (root, name)
        # With every leftover file truncated, the refusal is reported alone.
        assert "Separately" not in err, err
    finally:
        for leftover in {Path(p) for p in refused}:
            if leftover.exists():
                real_rmtree(leftover)
