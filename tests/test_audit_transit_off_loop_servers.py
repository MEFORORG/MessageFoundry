# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5737, #5741: a ``vault_transit`` store's audit MACs run off the event loop on the
server backends.

Under ``vault_transit`` each audit row MAC, and each check of one, is a Transit round trip. #5737
names SQL Server's ``_append_audit_row``, which makes the MAC after taking the audit applock; #5741
names SQL Server's ``verify_audit_chain`` walk. Both were moved off the loop by BACKLOG #3929, which
``tests/test_3929_transit_bulk_pool.py`` pins for the walks by reading their source only. These
drive each path through a real :class:`TransitCipher` over a fake Transit client, with the database
faked, and check by thread that every Transit call ran on a Transit pool thread, never on the loop's:
an append on the seal pool, a walk on the bulk pool, so a walk never holds a thread the row seal
checks need. Postgres has the same two paths and is pinned beside SQL Server.

No call is made to block: these check where each call ran, not how long the loop waited.
``tests/test_store_transit_off_loop.py`` covers the SQLite store.
"""

from __future__ import annotations

import threading
from typing import Any

import pytest

from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.sqlserver import SqlServerStore
from messagefoundry.store.store import (
    AUDIT_KEY_EPOCH_ACTION,
    audit_active_key_id,
    audit_genesis_detail,
)
from tests.test_store_transit_off_loop_servers import (
    _BULK_THREADS,
    _SEAL_THREADS,
    _RecordingTransit,
    _transit,
)

_BACKENDS = [PostgresStore, SqlServerStore]
#: Synthetic audit rows only: no PHI.
_ACTIONS = ("probe.one", "probe.two")


def _audit_store(cls: type[Any]) -> tuple[_RecordingTransit, Any, list[dict[str, Any]]]:
    """A store object with no connection, keyed by a Transit audit MAC as ``open_store`` hands it
    one, and the list its faked ``audit_log`` lands in."""
    transit, cipher = _transit()
    store = object.__new__(cls)
    store._cipher = cipher
    store._audit_mac_fn = cipher.audit_mac_fn()
    store._audit_mac_key = None
    store._audit_mac_keys = {}
    store._audit_chain_keyed = True
    store._audit_range_key_id = None
    log: list[dict[str, Any]] = []
    return transit, store, log


def _row(log: list[dict[str, Any]], params: tuple[Any, ...]) -> int:
    seq, ts, actor, action, channel_id, detail, client, row_hash = params
    log.append(
        {
            "id": len(log) + 1,
            "seq": seq,
            "ts": ts,
            "actor": actor,
            "action": action,
            "channel_id": channel_id,
            "detail": detail,
            "client": client,
            "row_hash": row_hash,
        }
    )
    return len(log)


def _head(log: list[dict[str, Any]]) -> tuple[int, str] | None:
    return (log[-1]["seq"], log[-1]["row_hash"]) if log else None


async def _chain(cls: type[Any], store: Any, log: list[dict[str, Any]]) -> None:
    """Append a genesis row naming the Transit audit key, as a keyed store's chain opens, then one
    row per :data:`_ACTIONS`, each through the backend's own append; then serve ``log`` as the
    store's audit rows, so a later change to ``log`` is what the walk reads."""
    genesis = audit_genesis_detail(audit_active_key_id(None, store._audit_mac_fn) or "")
    await _append(cls, store, log, AUDIT_KEY_EPOCH_ACTION, detail=genesis)
    for action in _ACTIONS:
        await _append(cls, store, log, action)

    async def audit_rows(*, limit: int | None = None) -> list[dict[str, Any]]:
        return list(log if limit is None else log[:limit])

    store._audit_rows = audit_rows


async def _append(
    cls: type[Any],
    store: Any,
    log: list[dict[str, Any]],
    action: str,
    *,
    detail: str = "synthetic",
) -> Any:
    """Run the backend's own ``_append_audit_row`` once over a faked connection."""
    if cls is SqlServerStore:

        class _Cursor:
            def __init__(self) -> None:
                self._next: Any = None

            async def execute(self, sql: str, params: Any = None) -> None:
                if sql.startswith("INSERT INTO audit_log"):
                    self._next = (_row(log, params),)
                else:
                    self._next = _head(log)

            async def fetchone(self) -> Any:
                return self._next

        async def applock(_cur: Any, _name: str) -> None:
            return None

        store._applock = applock
        fake: Any = _Cursor()
    else:

        class _Conn:
            async def fetchrow(self, _sql: str, *_: Any) -> Any:
                head = _head(log)
                return None if head is None else {"seq": head[0], "row_hash": head[1]}

            async def fetchval(self, _sql: str, *params: Any) -> int:
                return _row(log, params)

        async def advisory_lock(_conn: Any, _cls: Any, _key: Any) -> None:
            return None

        store._advisory_lock = advisory_lock
        fake = _Conn()
    return await store._append_audit_row(
        fake, action, actor="tester", channel_id=None, detail=detail, client=None, now=100.0
    )


def _reset(transit: _RecordingTransit) -> None:
    transit.threads.clear()
    transit.names.clear()


def _assert_on_pool(transit: _RecordingTransit, loop_thread: int, prefix: str) -> None:
    # Control: the path made a Transit call, so the checks below measured something.
    assert transit.threads, "the path made no Transit call, so nothing was measured"
    assert loop_thread not in transit.threads, "a Transit call ran on the event loop's thread"
    elsewhere = [n for n in transit.names if not n.startswith(prefix)]
    assert not elsewhere, f"a Transit call ran off the {prefix!r} pool: {elsewhere}"


async def test_the_pool_check_fires_on_a_mac_made_inline() -> None:
    """CONTROL for :func:`_assert_on_pool`: a MAC made on the loop's own thread fails it."""
    transit, store, _log = _audit_store(SqlServerStore)
    store._audit_mac_fn(b"synthetic")
    with pytest.raises(AssertionError, match="event loop's thread"):
        _assert_on_pool(transit, threading.get_ident(), _SEAL_THREADS)


@pytest.mark.parametrize("cls", _BACKENDS)
async def test_an_audit_append_makes_its_transit_mac_on_the_seal_pool(cls: type[Any]) -> None:
    transit, store, log = _audit_store(cls)
    loop_thread = threading.get_ident()
    for action in _ACTIONS:
        _reset(transit)
        appended = await _append(cls, store, log, action)
        _assert_on_pool(transit, loop_thread, _SEAL_THREADS)
        assert len(transit.threads) == 1, "each append makes one Transit MAC"
        assert appended.seq == len(log) and appended.row_hash == log[-1]["row_hash"]
    assert [r["seq"] for r in log] == [1, 2]
    assert log[1]["row_hash"] != log[0]["row_hash"]


@pytest.mark.parametrize("cls", _BACKENDS)
async def test_the_audit_chain_walk_checks_its_transit_macs_on_the_bulk_pool(
    cls: type[Any],
) -> None:
    transit, store, log = _audit_store(cls)
    await _chain(cls, store, log)
    _reset(transit)
    ok, msg = await store.verify_audit_chain()
    assert ok, msg
    _assert_on_pool(transit, threading.get_ident(), _BULK_THREADS)


@pytest.mark.parametrize("cls", _BACKENDS)
async def test_the_walk_still_reads_a_changed_row_as_a_break(cls: type[Any]) -> None:
    """CONTROL for the walk above: its verdict comes from the Transit check it made off the loop,
    so a row whose detail changed after its MAC reads as a break."""
    transit, store, log = _audit_store(cls)
    await _chain(cls, store, log)
    log[2] = {**log[2], "detail": "changed"}
    _reset(transit)
    ok, _msg = await store.verify_audit_chain()
    assert not ok
    _assert_on_pool(transit, threading.get_ident(), _BULK_THREADS)
