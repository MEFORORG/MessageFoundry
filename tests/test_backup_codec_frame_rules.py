# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #6266: the ``.mfbak`` reader holds every non-final frame to the chunk size the writer
fills it to, and the writer holds each run to the AES-GCM invocations its key has left.

The frames here are sealed under a random test key with ``cryptography``'s ``AESGCM`` and the
codec's own AAD, so each one authenticates: what is refused is refused for its length, not its
tag. The archive payloads are synthetic bytes."""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from messagefoundry.config.settings import BackupSettings
from messagefoundry.pipeline import dr_backup as dr
from messagefoundry.pipeline.dr_backup import BackupError, BackupRunner
from messagefoundry.store import backup_codec as bc
from messagefoundry.store.crypto import _GCM_MAX_INVOCATIONS, generate_key
from tests.test_store_subkey_adr0196 import _live_store, _store_settings

_U32 = bc._U32
_CHUNK = 16


def _sealed(key: bytes, frames: list[tuple[bytes, bool]], *, chunk_size: int = _CHUNK) -> bytes:
    """An archive whose frames are ``(plaintext, final)`` as given, each sealed at its index under
    the codec's AAD, so each authenticates whatever its length."""
    header = bc.ArchiveHeader(
        format_version=bc.FORMAT_VERSION,
        alg=bc.ALG_AES_256_GCM,
        key_id=bc.key_fingerprint(key),
        chunk_size=chunk_size,
    )
    header_bytes = header.to_json_bytes()
    digest = hashlib.sha256(header_bytes).digest()
    aes = AESGCM(key)
    out = bytearray(bc.MAGIC + bytes([bc.FORMAT_VERSION]) + _U32.pack(len(header_bytes)))
    out += header_bytes
    for index, (plaintext, final) in enumerate(frames):
        nonce = os.urandom(bc._NONCE_BYTES)
        ct = aes.encrypt(nonce, plaintext, bc._aad(digest, index, final=final))
        out += nonce + _U32.pack(len(ct)) + ct
    return bytes(out)


def _decrypt(blob: bytes, key: bytes, **kwargs: Any) -> bytes:
    out = io.BytesIO()
    bc.decrypt_stream(io.BytesIO(blob), out, key, **kwargs)
    return out.getvalue()


# --- the reader: a non-final frame holds exactly chunk_size -----------------------------------


def test_frames_sealed_as_the_writer_seals_them_still_read() -> None:
    # The control: the crafting helper's frames authenticate, so the refusals below are for length.
    key = os.urandom(32)
    blob = _sealed(key, [(b"a" * _CHUNK, False), (b"b" * _CHUNK, False), (b"c" * 5, True)])
    assert _decrypt(blob, key) == b"a" * _CHUNK + b"b" * _CHUNK + b"c" * 5


@pytest.mark.parametrize("length", [0, 1, _CHUNK - 1], ids=["empty", "one-byte", "one-short"])
def test_an_authenticated_non_final_frame_shorter_than_the_chunk_is_refused(length: int) -> None:
    key = os.urandom(32)
    blob = _sealed(key, [(b"a" * length, False), (b"b" * 5, True)])
    with pytest.raises(bc.BackupCodecError, match=f"non-final frame holds {length} bytes"):
        _decrypt(blob, key)


def test_a_run_of_empty_frames_is_refused_at_the_first_whatever_the_plaintext_ceiling() -> None:
    """An empty frame adds nothing to the cumulative plaintext count, so the ceiling alone never
    stopped a run of them. The first is refused, and nothing is written."""
    key = os.urandom(32)
    blob = _sealed(key, [(b"", False)] * 50 + [(b"x", True)])
    out = io.BytesIO()
    with pytest.raises(bc.BackupCodecError, match="frame 0 "):
        bc.decrypt_stream(io.BytesIO(blob), out, key, max_plaintext_bytes=1)
    assert out.getvalue() == b""


def test_an_empty_archive_still_reads_as_one_empty_final_frame() -> None:
    key = os.urandom(32)
    assert _decrypt(_sealed(key, [(b"", True)]), key) == b""


# --- the writer: a run is held to the invocations its key has left ----------------------------


def _three_frames() -> bytes:
    return os.urandom(_CHUNK * 3)  # exactly three full chunks: three frames, the last final


@pytest.mark.parametrize("limit", [3, 4])
def test_a_run_within_its_invocation_limit_writes_the_whole_archive(limit: int) -> None:
    key = os.urandom(32)
    payload = _three_frames()
    enc = io.BytesIO()
    spent: list[int] = []
    bc.encrypt_stream(
        io.BytesIO(payload),
        enc,
        key,
        chunk_size=_CHUNK,
        on_frames=spent.append,
        max_invocations=limit,
    )
    assert spent == [3]
    assert _decrypt(enc.getvalue(), key) == payload


def test_a_run_is_refused_before_the_invocation_past_its_limit() -> None:
    key = os.urandom(32)
    spent: list[int] = []
    with pytest.raises(bc.BackupCodecError, match="more than the 2 AES-GCM invocations left"):
        bc.encrypt_stream(
            io.BytesIO(_three_frames()),
            io.BytesIO(),
            key,
            chunk_size=_CHUNK,
            on_frames=spent.append,
            max_invocations=2,
        )
    # The two invocations performed are still reported, for the caller to charge.
    assert spent == [2]


@pytest.mark.parametrize("limit", [0, -1])
def test_a_key_with_nothing_left_is_refused_before_anything_is_written(limit: int) -> None:
    enc = io.BytesIO()
    spent: list[int] = []
    with pytest.raises(bc.BackupCodecError, match="no AES-GCM invocations left"):
        bc.encrypt_stream(
            io.BytesIO(b"x"), enc, os.urandom(32), on_frames=spent.append, max_invocations=limit
        )
    assert enc.getvalue() == b""
    assert spent == []


@pytest.mark.parametrize("bad", [True, 2.0, "3"])
def test_an_invocation_limit_that_is_not_an_int_is_refused(bad: Any) -> None:
    with pytest.raises(bc.BackupCodecError, match="max_invocations must be an int"):
        bc.encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), os.urandom(32), max_invocations=bad)


@pytest.mark.parametrize("given", [None, 10])
def test_the_single_key_ceiling_bounds_a_run_whatever_the_caller_passes(
    monkeypatch: pytest.MonkeyPatch, given: int | None
) -> None:
    monkeypatch.setattr(bc, "_GCM_MAX_INVOCATIONS", 2)
    with pytest.raises(bc.BackupCodecError, match="more than the 2 AES-GCM invocations left"):
        bc.encrypt_stream(
            io.BytesIO(_three_frames()),
            io.BytesIO(),
            os.urandom(32),
            chunk_size=_CHUNK,
            max_invocations=given,
        )


# --- the runner: it passes what the key's persisted total leaves ------------------------------


def _runner(store: Any, tmp_path: Path, key: str, db: Path) -> BackupRunner:
    return BackupRunner(
        store,
        BackupSettings(enabled=True, destination=str(tmp_path / "backups")),
        store_settings=_store_settings(db, key),
        config_dir=None,
        instance="dev",
    )


async def test_the_runner_passes_the_key_s_remaining_invocations_to_the_codec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = generate_key()
    db = tmp_path / "live.db"
    store, cipher = await _live_store(db, key)
    seen: list[int | None] = []
    real = bc.encrypt_stream

    def _spy(src: Any, dst: Any, k: bytes, **kwargs: Any) -> str:
        seen.append(kwargs.get("max_invocations"))
        return real(src, dst, k, **kwargs)

    monkeypatch.setattr(dr, "encrypt_stream", _spy)
    try:
        spent = await store.cipher_invocations(cipher.invocation_key_id)
        assert await _runner(store, tmp_path, key, db).run_once(now=1000.0) is not None
        assert seen == [_GCM_MAX_INVOCATIONS - spent]
    finally:
        await store.close()


async def test_a_key_that_has_spent_its_invocations_is_refused_before_the_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = generate_key()
    db = tmp_path / "live.db"
    store, cipher = await _live_store(db, key)
    snapshots: list[object] = []
    real_snapshot = store.snapshot_to

    async def _snapshot(*args: Any, **kwargs: Any) -> Any:
        snapshots.append(args)
        return await real_snapshot(*args, **kwargs)

    monkeypatch.setattr(store, "snapshot_to", _snapshot)
    try:
        spent = await store.cipher_invocations(cipher.invocation_key_id)
        monkeypatch.setattr(dr, "_GCM_MAX_INVOCATIONS", spent)
        with pytest.raises(BackupError, match="no AES-GCM invocations left") as caught:
            await _runner(store, tmp_path, key, db).run_once(now=1000.0)
        assert caught.value.kind == "encrypt"
        assert snapshots == []
    finally:
        await store.close()


async def test_a_run_the_codec_stops_at_the_key_s_limit_fails_and_charges_what_it_spent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = generate_key()
    db = tmp_path / "live.db"
    store, cipher = await _live_store(db, key)
    real = bc.encrypt_stream

    def _small_chunks(src: Any, dst: Any, k: bytes, **kwargs: Any) -> str:
        # Small chunks, so the staged tar needs many more frames than the one left.
        return real(src, dst, k, **{**kwargs, "chunk_size": 512})

    monkeypatch.setattr(dr, "encrypt_stream", _small_chunks)
    try:
        spent = await store.cipher_invocations(cipher.invocation_key_id)
        monkeypatch.setattr(dr, "_GCM_MAX_INVOCATIONS", spent + 1)
        with pytest.raises(BackupError, match="more than the 1 AES-GCM invocations left") as caught:
            await _runner(store, tmp_path, key, db).run_once(now=1000.0)
        assert caught.value.kind == "encrypt"
        assert await store.cipher_invocations(cipher.invocation_key_id) == spent + 1
        assert not any(p.suffix == ".mfbak" for p in (tmp_path / "backups").glob("*"))
    finally:
        await store.close()
