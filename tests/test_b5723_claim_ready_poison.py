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

import messagefoundry.store.queue_tag as queue_tag
from messagefoundry.config.models import RetryPolicy
from messagefoundry.store import MessageStore, OutboxStatus
from messagefoundry.store.crypto import (
    CipherError,
    CipherUnavailableError,
    generate_key,
    make_cipher,
)
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.queue_tag import (
    QUEUE_TAG_FAILED_ACTION,
    QueueTagError,
    no_retry,
    settle_unsettled_claim,
)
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


class _Sink:
    """The store side the helper needs: an audit sink and the fallback dead-letter."""

    def __init__(self, fail_with: Exception | None = None, *, dead: int = 1) -> None:
        self.dead_lettered: list[str] = []
        self.audited: list[str] = []
        self.fail_with = fail_with
        self.dead = dead

    async def record_audit(self, action: str, **_kw: Any) -> None:
        self.audited.append(action)

    async def dead_letter(self, row_id: str, _error: str) -> Any:
        self.dead_lettered.append(row_id)
        if self.fail_with is not None:
            raise self.fail_with
        return SimpleNamespace(dead=self.dead)


_ROW = {"id": "row-1", "message_id": "m", "stage": "outbound", "channel_id": "IB"}


async def _settle(sink: _Sink, error: Exception, open_error: BaseException | None) -> None:
    await settle_unsettled_claim(
        sink,
        make_cipher(generate_key(), write_v2=True),
        _ROW,
        error,
        open_error=open_error,
        dead_letter=sink.dead_letter,
    )


async def test_a_refused_row_whose_dead_letter_hits_an_engine_error_is_dead_lettered(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Sink()
    caplog.set_level(logging.ERROR)
    await _settle(sink, TypeError("secret text"), CipherError("bad cell"))
    assert sink.dead_lettered == ["row-1"]
    assert sink.audited == []  # not a tag failure
    messages = [r.getMessage() for r in caplog.records]
    assert any("row-1" in m and "TypeError at " in m for m in messages), messages
    assert not any("secret text" in m for m in messages)


async def test_a_tag_failed_row_settled_here_is_still_reported() -> None:
    """The review's finding: the dead-letter path that hit the engine error never reached the
    tag-failure report, so the fallback runs it."""
    sink = _Sink()
    await _settle(sink, TypeError("bug"), QueueTagError("t"))
    assert sink.dead_lettered == ["row-1"]
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]


async def test_a_tag_failed_row_whose_fallback_fails_is_still_reported() -> None:
    """Round-2 review finding: the integrity signal must not depend on the fallback write."""
    sink = _Sink(fail_with=TypeError("shared code is broken too"))
    await _settle(sink, TypeError("bug"), QueueTagError("t"))
    assert sink.dead_lettered == ["row-1"]
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]


async def test_a_row_already_dead_is_not_reported_again() -> None:
    sink = _Sink(dead=0)  # mark_failed declined a resolved row
    await _settle(sink, TypeError("bug"), QueueTagError("t"))
    assert sink.audited == []


async def test_a_failing_fallback_report_is_an_error_line(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the fallback's report raises too, an ERROR line names the row and the error's type."""

    async def _broken_report(*_a: Any, **_kw: Any) -> None:
        raise KeyError("stage")

    monkeypatch.setattr(queue_tag, "report_queue_tag_failure", _broken_report)
    caplog.set_level(logging.ERROR)
    await _settle(_Sink(), TypeError("bug"), QueueTagError("t"))
    assert any(
        "could not report the tag failure" in r.getMessage()
        and "row-1" in r.getMessage()
        and "KeyError" in r.getMessage()
        and r.levelno == logging.ERROR
        for r in caplog.records
    )


async def test_sqlite_a_tag_failure_whose_alert_raises_writes_one_audit_row(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """On real SQLite, the claim's dead-letter commits and its tag-failure report's alert step
    raises an expected delivery failure, after the audit row. The report swallows it, as its
    docstring says: exactly one audit row, exactly one ERROR line naming the row id and the alert
    error's type and none of its text, the row DEAD, and the claim returns the healthy row."""
    store = await MessageStore.open(
        tmp_path / "report.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    try:
        dest = "OB_REPORT_5723"
        healthy = await store.enqueue_message(
            channel_id="IB", raw="MSH|h", deliveries=[(dest, "H")], now=1.0
        )
        bad = await store.enqueue_message(
            channel_id="IB", raw="MSH|b", deliveries=[(dest, "B")], now=2.0
        )
        opener = store._outbox_item_from_row

        async def _open(row: Any) -> Any:
            if row["message_id"] == bad:
                raise QueueTagError("t")
            return await opener(row)

        def _broken_alert(*_a: Any, **_kw: Any) -> None:
            raise OSError("SYNTH-ALERT-TEXT")

        audited: list[str] = []
        record_audit = store.record_audit

        async def _record_audit(action: str, **kw: Any) -> Any:
            audited.append(action)
            return await record_audit(action, **kw)

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _broken_alert)
        monkeypatch.setattr(store, "record_audit", _record_audit)
        caplog.set_level(logging.ERROR)

        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        rows = list(await store.outbox_for(bad))
        assert [str(r["status"]) for r in rows] == [OutboxStatus.DEAD.value]
        assert audited == [QUEUE_TAG_FAILED_ACTION]
        errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
        assert len(errors) == 1, [r.getMessage() for r in errors]
        message = errors[0].getMessage()
        assert str(rows[0]["id"]) in message and "OSError" in message
        assert "SYNTH" not in message and errors[0].exc_info is None
    finally:
        await store.close()


@pytest.mark.parametrize(
    "error",
    [KeyError("k"), *(kind("SYNTH") for kind in queue_tag.PROGRAMMING_ERRORS)],
    ids=lambda e: type(e).__name__,
)
async def test_an_engine_error_in_the_alert_step_propagates(
    error: Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Owner ruling 2026-11-29: the report catches only expected alert-delivery failures. An
    error in the engine's own code in the alert step propagates, after its audit row."""

    def _broken_alert(*_a: Any, **_kw: Any) -> None:
        raise error

    monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _broken_alert)
    sink = _Sink()
    with pytest.raises(type(error)):
        await queue_tag.report_queue_tag_failure(
            sink, make_cipher(generate_key(), write_v2=True), _ROW, error=QueueTagError("t")
        )
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]


@pytest.mark.parametrize(
    ("error", "open_error"),
    [
        (OSError("connection reset"), CipherError("bad cell")),  # a store fault
        (TypeError("bug"), None),  # an engine error in the open itself, on every row
        (TypeError("bug"), CipherUnavailableError("down")),  # after a no-verdict fault
        (ValueError("not a bug"), CipherError("bad cell")),
    ],
    ids=["store-fault", "open-engine-error", "no-verdict", "other"],
)
async def test_a_row_that_is_not_poison_is_left_as_it_stands(
    error: Exception, open_error: BaseException | None, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5735: none of these says the row's own cell is bad, so none dead-letters it."""
    sink = _Sink()
    caplog.set_level(logging.ERROR)
    await _settle(sink, error, open_error)
    assert sink.dead_lettered == []
    assert any("row-1" in r.getMessage() and r.levelno == logging.ERROR for r in caplog.records)


async def test_a_failing_fallback_dead_letter_is_logged_not_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Sink(fail_with=AttributeError("also broken"))
    caplog.set_level(logging.ERROR)
    await _settle(sink, TypeError("bug"), CipherError("bad cell"))
    assert sink.dead_lettered == ["row-1"]
    assert any("could not dead-letter" in r.getMessage() for r in caplog.records)


def test_each_fallback_gets_its_own_policy() -> None:
    first = no_retry()
    first.max_attempts = 100
    assert no_retry().max_attempts == 0


# --- the server claim loops, on a stub ------------------------------------------------------


def _server_stub(
    backend: str,
    rows: list[dict[str, Any]],
    poison: set[str],
    open_error: Exception | None = None,
) -> SimpleNamespace:
    marked: list[str] = []

    def _open(row: dict[str, Any], *_a: Any) -> Any:
        if row["id"] in poison:
            raise open_error if open_error is not None else CipherError("bad cell")
        return SimpleNamespace(id=row["id"]) if backend == "postgres" else "body"

    async def _dead_letter_unopenable(*_a: Any) -> None:
        raise TypeError("dead_letter_now() got an unexpected keyword argument")

    async def mark_failed(
        outbox_id: str, _error: str, retry: RetryPolicy, _now: float | None = None
    ) -> Any:
        assert retry.max_attempts == 0
        marked.append(outbox_id)
        return SimpleNamespace(dead=1)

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


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_an_engine_error_in_the_server_open_dead_letters_nothing(backend: str) -> None:
    """The review's finding: a bug that fails every row's open must not drain the lane into DEAD.
    The rows are left as they stand, and the claim raises, since nothing opened."""
    rows = [f"p{i}" for i in range(3)]
    stub = _server_stub(backend, _rows(rows), set(rows), open_error=KeyError("payload"))
    with pytest.raises(KeyError):
        await _server_claim(backend, stub)
    assert stub.marked == []
