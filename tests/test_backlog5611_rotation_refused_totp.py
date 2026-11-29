# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5611: what ``rotate-key``'s cell passes do after the user re-seal pass.

* The generic loop re-encrypted ``users.totp_secret`` on every row still under a prior key, which
  after the user pass means an account whose seal the pass refused. The seal covers the secret's
  bytes, and the pass leaves a refused record as it is, so the loop now rotates only the secrets of
  accounts with no seal. The controls are a sound account, whose secret the pass moves, and an
  unsealed one, whose secret the loop still moves.
* SQLite's ``attachment_chunk`` pass took the 500-row batch of the other passes, where one chunk is
  about 1.33 MiB sealed. It now takes at most 16 a batch, as the Postgres and SQL Server copies do.
* SQL Server had no ``shared_body`` pass, though its payload read opens a ``shared_body`` row
  whenever ``queue.body_ref`` names one.

The Postgres and SQL Server copies are driven here with every other pass and their reads and writes
stubbed, so these tests check the SQL each sends and what it writes, not what a server does with
it: their live suites need a server.
"""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.store.crypto import cell_aad, generate_key, make_cipher
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.sqlserver import SqlServerStore
from messagefoundry.store.store import MessageStore
from tests._session_seal_contract import _user

_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


def _stored_secrets(path: Path) -> dict[str, str]:
    with sqlite3.connect(path) as db:
        rows = db.execute("SELECT id, totp_secret FROM users ORDER BY id").fetchall()
    return {str(uid): str(secret) for uid, secret in rows}


async def test_a_refused_accounts_secret_is_left_as_it_is(tmp_path: Path) -> None:
    old, new = generate_key(), generate_key()
    path = tmp_path / "rotate.db"
    store = await MessageStore.open(path, cipher=make_cipher(old, write_v2=True))
    try:
        for uid in ("refused", "sound", "unsealed"):
            await _user(store, uid)
            await store.set_totp_secret(uid, secret=_SECRET)
    finally:
        await store.close()
    # A change made outside the store: the record no longer verifies under its seal.
    with sqlite3.connect(path) as db:
        db.execute("UPDATE users SET display_name='bent' WHERE id='refused'")
        db.execute("UPDATE users SET authz_seal='' WHERE id='unsealed'")
    before = _stored_secrets(path)

    rotated = await MessageStore.open(path, cipher=make_cipher(new, [old], write_v2=True))
    try:
        await rotated.reencrypt_to_active()
        assert rotated.reseal_outcome().refused == 1
    finally:
        await rotated.close()
    after = _stored_secrets(path)
    assert after["refused"] == before["refused"]
    assert after["sound"] != before["sound"]  # control: the pass moved the sound account's secret
    assert after["unsealed"] != before["unsealed"]  # control: the loop still moves an unsealed one


async def test_the_attachment_chunk_pass_batches_at_most_16(tmp_path: Path) -> None:
    store = await MessageStore.open(
        tmp_path / "chunks.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    limits: list[Any] = []
    real = store._db.execute

    async def spy(sql: str, params: Any = ()) -> Any:
        if sql.startswith("SELECT attachment_id, seq, ciphertext FROM attachment_chunk"):
            limits.append(params[1])
        return await real(sql, params)

    try:
        store._db.execute = spy  # type: ignore[method-assign,assignment]
        await store.reencrypt_to_active(batch=500)
    finally:
        store._db.execute = real  # type: ignore[method-assign]
        await store.close()
    assert limits == [16]


async def test_the_attachment_chunk_pass_pages_through_every_chunk(tmp_path: Path) -> None:
    old, new = generate_key(), generate_key()
    path = tmp_path / "paged.db"
    await (await MessageStore.open(path, cipher=make_cipher(old, write_v2=True))).close()
    sealer = make_cipher(old, write_v2=True)
    chunks = [(f"a{n % 3}", n) for n in range(40)]  # more than two batches, keys interleaved
    with sqlite3.connect(path) as db:
        db.executemany(
            "INSERT INTO attachment_chunk (attachment_id, seq, ciphertext) VALUES (?, ?, ?)",
            [
                (
                    aid,
                    seq,
                    sealer.encrypt(
                        f"chunk-{seq}", aad=cell_aad("attachment_chunk", "ciphertext", aid, seq)
                    ),
                )
                for aid, seq in chunks
            ],
        )
    store = await MessageStore.open(path, cipher=make_cipher(new, [old], write_v2=True))
    try:
        assert await store.reencrypt_to_active() >= len(chunks)
    finally:
        await store.close()
    only_new = make_cipher(new, write_v2=True)
    with sqlite3.connect(path) as db:
        rows = db.execute("SELECT attachment_id, seq, ciphertext FROM attachment_chunk").fetchall()
    assert len(rows) == len(chunks)
    for aid, seq, value in rows:
        aad = cell_aad("attachment_chunk", "ciphertext", aid, seq)
        assert only_new.decrypt(value, aad=aad) == f"chunk-{seq}"


def _stubbed(cls: type[Any], fetched: list[str], rows_for: dict[str, list[dict[str, str]]]) -> Any:
    """A server store whose every pass but the cell loops is stubbed. ``fetched`` collects each
    read's SQL, and the first read whose SQL names a table in ``rows_for`` returns its rows;
    ``store.written`` collects each write a SQL Server cursor makes, ``store.params`` each read's
    parameters and ``store.composite`` each Postgres composite pass's arguments."""
    store = object.__new__(cls)
    store._row_sealer = None
    store._cipher = make_cipher(generate_key(), write_v2=True)
    written: list[tuple[str, Any]] = []
    store.written = written
    params: list[Any] = []
    store.params = params
    composite: list[tuple[Any, ...]] = []
    store.composite = composite

    async def zero(*_args: Any, **_kwargs: Any) -> int:
        return 0

    async def composite_pass(*args: Any, **kwargs: Any) -> int:
        composite.append((*args[1:], kwargs.get("value_col")))
        return 0

    async def none(*_args: Any, **_kwargs: Any) -> None:
        return None

    async def nothing(*_args: Any, **_kwargs: Any) -> list[Any]:
        return []

    async def pair(*_args: Any, **_kwargs: Any) -> tuple[int, int]:
        return 0, 0

    async def fetchall(sql: str, *read_params: Any) -> list[dict[str, str]]:
        fetched.append(sql)
        params.append(read_params)
        for name in list(rows_for):
            if f"FROM {name} " in sql:
                return rows_for.pop(name)
        return []

    class _Cur:
        async def execute(self, sql: str, params: Any = ()) -> None:
            written.append((sql, params))

    class _Conn:
        async def rollback(self) -> None:
            return None

    @asynccontextmanager
    async def acquire(*_args: Any) -> AsyncIterator[_Conn]:
        yield _Conn()

    @asynccontextmanager
    async def cursor(*_args: Any) -> AsyncIterator[_Cur]:
        yield _Cur()

    store._unrotated_seals = nothing
    store.reseal_user_records = pair
    store.reseal_role_records = pair
    store.reseal_approval_records = pair
    store._reencrypt_tagged_to_active = zero
    store._reencrypt_composite = composite_pass
    store._reencrypt_identity_composite = zero
    store._reseal_rotation_fingerprints_to_active = zero
    store._charge_bound_batch = none
    store._execute = none
    store._execute_output = nothing
    store.recheck_reseal_outcome = none
    store._fetchall = fetchall
    store._acquire = acquire
    store._cursor = cursor
    store._commit = none
    store._reencrypt_value = lambda *args: f"resealed:{args[-2]}"
    return store


@pytest.mark.parametrize("cls", [PostgresStore, SqlServerStore])
async def test_a_server_stores_generic_loop_reads_only_unsealed_accounts(cls: type[Any]) -> None:
    fetched: list[str] = []
    await _stubbed(cls, fetched, {}).reencrypt_to_active()
    users = [sql for sql in fetched if "FROM users " in sql]
    assert len(users) == 1
    assert "(authz_seal IS NULL OR authz_seal = '')" in users[0]
    # control: no other table's read carries the account filter
    assert not any("authz_seal" in sql for sql in fetched if "FROM users " not in sql)


async def test_sql_server_rotates_shared_body() -> None:
    fetched: list[str] = []
    rows = {"shared_body": [{"hash": "h1", "body": "mfenc:v1:old:x"}]}
    store = _stubbed(SqlServerStore, fetched, rows)
    assert await store.reencrypt_to_active() == 1
    assert store.written == [
        ("UPDATE shared_body SET body=? WHERE hash=?", ("resealed:mfenc:v1:old:x", "h1"))
    ]
    reads = [p for sql, p in zip(fetched, store.params, strict=True) if "FROM shared_body " in sql]
    assert reads and all(p[0][0] == 16 for p in reads)  # the chunk batch, not the default 500


async def test_postgres_rotates_shared_body_at_the_chunk_batch() -> None:
    store = _stubbed(PostgresStore, [], {})
    await store.reencrypt_to_active(batch=500)
    shared = [c for c in store.composite if c[0] == "shared_body"]
    assert len(shared) == 1
    _table, key_cols, _like, batch, value_col = shared[0]
    assert (key_cols, batch, value_col) == (("hash",), 16, "body")
