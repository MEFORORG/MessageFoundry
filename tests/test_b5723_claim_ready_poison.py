# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A poison row in an unordered claim neither blocks the healthy rows claimed with it nor
livelocks the lane, and ends DEAD with its message in ERROR (BACKLOG #5723).

SQLite runs the shared scenario (:mod:`tests._claim_ready_poison_contract`) for real; the
PostgreSQL and SQL Server suites run it on a live server where their leg sets one up. The server
``claim_ready`` loops also run here on a stub, so every leg covers them. Synthetic data only.
"""

from __future__ import annotations

import logging
import pathlib
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.config.models import RetryPolicy
from messagefoundry.store import MessageStore
from messagefoundry.store.crypto import CipherError, generate_key, make_cipher
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.queue_tag import settle_unsettled_claim
from messagefoundry.store.sqlserver import SqlServerStore
from tests._claim_ready_poison_contract import run_poison_scenario


async def test_sqlite_poison_rows_do_not_block_or_livelock_the_lane(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await MessageStore.open(
        tmp_path / "poison.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    try:
        opener = store._outbox_item_from_row

        def patch_open(poison: set[str]) -> None:
            async def _open(row: Any) -> Any:
                if row["message_id"] in poison:
                    raise CipherError("bad cell")
                return await opener(row)

            monkeypatch.setattr(store, "_outbox_item_from_row", _open)

        await run_poison_scenario(store, monkeypatch, patch_open)
    finally:
        await store.close()


# --- the settle helper ----------------------------------------------------------------------


class _Marker:
    def __init__(self, fail_with: Exception | None = None) -> None:
        self.calls: list[tuple[str, RetryPolicy]] = []
        self.fail_with = fail_with

    async def mark_failed(
        self, outbox_id: str, error: str, retry: RetryPolicy, now: float | None = None
    ) -> None:
        self.calls.append((outbox_id, retry))
        if self.fail_with is not None:
            raise self.fail_with


async def test_an_engine_error_dead_letters_the_row_with_no_retry(
    caplog: pytest.LogCaptureFixture,
) -> None:
    marker = _Marker()
    caplog.set_level(logging.ERROR)
    await settle_unsettled_claim(marker, "row-1", TypeError("secret text"))
    assert [(i, p.max_attempts) for i, p in marker.calls] == [("row-1", 0)]
    assert any("row-1" in r.getMessage() for r in caplog.records)
    assert not any("secret text" in r.getMessage() for r in caplog.records)


async def test_a_store_fault_is_not_dead_lettered(caplog: pytest.LogCaptureFixture) -> None:
    """BACKLOG #5735: a fault in a write says nothing about the row, so it is left as it stands."""
    marker = _Marker()
    caplog.set_level(logging.ERROR)
    await settle_unsettled_claim(marker, "row-1", OSError("connection reset"))
    assert marker.calls == []
    assert any("row-1" in r.getMessage() and r.levelno == logging.ERROR for r in caplog.records)


async def test_a_failing_fallback_dead_letter_is_logged_not_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    marker = _Marker(fail_with=AttributeError("also broken"))
    caplog.set_level(logging.ERROR)
    await settle_unsettled_claim(marker, "row-1", TypeError("bug"))
    assert len(marker.calls) == 1
    assert any("could not dead-letter" in r.getMessage() for r in caplog.records)


# --- the server claim loops, on a stub ------------------------------------------------------


def _server_stub(backend: str, rows: list[dict[str, Any]], poison: set[str]) -> SimpleNamespace:
    marked: list[str] = []

    def _open(row: dict[str, Any], *_a: Any) -> Any:
        if row["id"] in poison:
            raise CipherError("bad cell")
        return SimpleNamespace(id=row["id"]) if backend == "postgres" else "body"

    async def _dead_letter_unopenable(*_a: Any) -> None:
        raise TypeError("dead_letter_now() got an unexpected keyword argument")

    async def mark_failed(
        outbox_id: str, _error: str, retry: RetryPolicy, _now: float | None = None
    ) -> None:
        assert retry.max_attempts == 0
        marked.append(outbox_id)

    stub = SimpleNamespace(
        _settings=SimpleNamespace(lease_ttl_seconds=30.0),
        _owner="node-a",
        _leader_epoch=None,
        _lease_key=None,
        _cipher=None,
        _dead_letter_unopenable=_dead_letter_unopenable,
        mark_failed=mark_failed,
        marked=marked,
    )
    if backend == "postgres":

        async def _fetchall(_sql: str, *_args: Any) -> list[dict[str, Any]]:
            return rows

        stub._fetchall = _fetchall
        stub._outbox_item = _open
    else:
        columns = ["id", "message_id", "channel_id", "destination_name", "handler_name"]
        columns += ["payload", "attempts"]

        class _Cur:
            description = [(c,) for c in columns]

            async def execute(self, *_a: Any) -> None:
                return None

            async def fetchall(self) -> list[tuple[Any, ...]]:
                return [tuple(r.get(c) for c in columns) for r in rows]

        class _Ctx:
            def __init__(self, value: Any) -> None:
                self.value = value

            async def __aenter__(self) -> Any:
                return self.value

            async def __aexit__(self, *_a: Any) -> None:
                return None

        async def _commit(_conn: Any) -> None:
            return None

        stub._acquire = lambda: _Ctx(object())
        stub._cursor = lambda _conn: _Ctx(_Cur())
        stub._commit = _commit
        stub._open_claimed = _open
    return stub


async def _server_claim(backend: str, stub: SimpleNamespace) -> list[Any]:
    if backend == "postgres":
        return await PostgresStore.claim_ready(stub, 20, now=10.0)  # type: ignore[arg-type]
    return await SqlServerStore.claim_ready(stub, 20, now=10.0)  # type: ignore[arg-type]


def _rows(ids: list[str]) -> list[dict[str, Any]]:
    return [
        {"id": i, "message_id": f"m-{i}", "channel_id": "IB", "attempts": 1, "payload": "x"}
        for i in ids
    ]


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_the_server_claim_returns_the_healthy_rows_past_a_poison_row(backend: str) -> None:
    """19 healthy rows then a poison row whose dead-letter raises an engine error: the 19 come
    back, and the poison row is dead-lettered through ``mark_failed``."""
    healthy = [f"h{i}" for i in range(19)]
    stub = _server_stub(backend, _rows([*healthy, "p0"]), {"p0"})
    items = await _server_claim(backend, stub)
    assert [i.id for i in items] == healthy
    assert stub.marked == ["p0"]


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_the_server_claim_of_only_poison_rows_settles_each_and_raises(backend: str) -> None:
    poison = [f"p{i}" for i in range(20)]
    stub = _server_stub(backend, _rows(poison), set(poison))
    with pytest.raises(TypeError):
        await _server_claim(backend, stub)
    assert stub.marked == poison
