# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5738: ``reseal_user_records`` (the ``rotate-key`` user pass).

Three defects, each with its test:

* The AES-GCM invocation bound was charged once, after the whole loop, and outside the writer lock
  the charge's commit needs. It is now charged after each committed record, through
  ``checkpoint_cipher_invocations``, which takes the lock.
* The work filter used ``NOT LIKE``, which SQLite folds for ASCII case, so a record whose seal
  prefix differed from the active one only in case was skipped, neither moved nor counted refused.
* The charge ran only after a record was written, so a compare-and-set that lost, after the TOTP
  re-encrypt had already spent its invocation, went uncharged (engine PR 2989 open finding 5). Each
  backend now charges after every record it did not refuse; the server copies are driven here with
  their reads and writes stubbed, since their live suites need a server.
"""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.store.crypto import generate_key, make_cipher
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.row_seal import SEAL_PREFIX, RowSealer
from messagefoundry.store.sqlserver import SqlServerStore
from messagefoundry.store.store import MessageStore, UserAuthzRecord
from tests._session_seal_contract import _user


@pytest.fixture
async def keyed(tmp_path: Path) -> AsyncIterator[tuple[MessageStore, Path]]:
    path = tmp_path / "reseal.db"
    store = await MessageStore.open(path, cipher=make_cipher(generate_key(), write_v2=True))
    try:
        yield store, path
    finally:
        await store.close()


def _rotate_sealer(store: MessageStore) -> None:
    """Make the store's current seal key a retired one, so every record has re-seal work."""
    old = store._row_sealer
    assert isinstance(old, RowSealer)
    store._row_sealer = RowSealer(bytes(32), retired_keys=[old._key])


async def test_the_bound_is_charged_per_record_through_the_locked_checkpoint(
    keyed: tuple[MessageStore, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _ = keyed
    for uid in ("r-1", "r-2", "r-3"):
        await _user(store, uid)
    _rotate_sealer(store)
    charged: list[str] = []

    async def unlocked_charge() -> None:
        charged.append("unlocked")

    async def checkpoint(**_kwargs: Any) -> None:
        charged.append("checkpoint")

    monkeypatch.setattr(store, "_charge_bound_batch", unlocked_charge)
    monkeypatch.setattr(store, "checkpoint_cipher_invocations", checkpoint)
    assert await store.reseal_user_records() == (3, 0)
    assert charged == ["checkpoint"] * 3
    charged.clear()
    assert await store.reseal_user_records() == (0, 0)  # control: nothing left, nothing charged
    assert charged == []


async def test_a_seal_prefix_differing_only_in_case_is_not_skipped(
    keyed: tuple[MessageStore, Path],
) -> None:
    store, path = keyed
    await _user(store, "c-1")
    sealer = store._row_sealer
    assert isinstance(sealer, RowSealer)
    assert await store.reseal_user_records() == (0, 0)  # control: under the active key, no work
    # The fixed letters of the prefix are folded, so the case differs whatever the random key id.
    folded = f"{SEAL_PREFIX.upper()}{sealer.key_id}:bogus"
    with sqlite3.connect(path) as db:
        db.execute("UPDATE users SET authz_seal=? WHERE id=?", (folded, "c-1"))
    # Selected and refused (its seal names no key this store holds), never silently passed over.
    assert await store.reseal_user_records() == (0, 1)


async def test_a_lost_compare_and_set_is_still_charged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old, new = generate_key(), generate_key()
    path = tmp_path / "lost.db"
    first = await MessageStore.open(path, cipher=make_cipher(old, write_v2=True))
    try:
        for uid in ("l-1", "l-2"):
            await _user(first, uid)
            await first.set_totp_secret(uid, secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
    finally:
        await first.close()
    store = await MessageStore.open(path, cipher=make_cipher(new, [old], write_v2=True))
    events: list[str] = []

    async def lost_write(user_id: str, change: Any, **_kwargs: Any) -> None:
        # Apply the change, as the real writer does before its compare, then lose the compare.
        record = await store._read_user_record(user_id)
        assert record is not None
        changed = change(record)
        # The secret was under the old key, so the change spent a re-encrypt.
        assert changed is not None and changed.row.totp_secret != record.row.totp_secret
        events.append(f"spent {user_id}")

    async def checkpoint(**_kwargs: Any) -> None:
        events.append("checkpoint")

    try:
        monkeypatch.setattr(store, "_write_user", lost_write)
        monkeypatch.setattr(store, "checkpoint_cipher_invocations", checkpoint)
        assert await store.reseal_user_records() == (0, 0)
    finally:
        monkeypatch.undo()
        await store.close()
    assert events == ["spent l-1", "checkpoint", "spent l-2", "checkpoint"]


@pytest.mark.parametrize("cls", [PostgresStore, SqlServerStore])
async def test_a_server_store_charges_a_lost_compare_and_set(cls: type[Any]) -> None:
    store = object.__new__(cls)
    store._row_sealer = RowSealer(bytes(32))
    store._cipher = make_cipher(generate_key(), write_v2=True)
    calls: list[str] = []

    async def fetchall(*_args: Any) -> list[dict[str, str]]:
        return [{"id": "won"}, {"id": "lost"}]

    async def write_user_txn(user_id: str, _change: Any) -> UserAuthzRecord | None:
        calls.append(f"write {user_id}")
        return cast_record() if user_id == "won" else None

    async def charge() -> None:
        calls.append("charge")

    store._fetchall = fetchall
    store._write_user_txn = write_user_txn
    store._charge_bound_batch = charge
    assert await store.reseal_user_records() == (1, 0)
    assert calls == ["write won", "charge", "write lost", "charge"]


def cast_record() -> Any:
    """A stand-in for the written record; the pass only tests it against ``None``."""
    return object()
