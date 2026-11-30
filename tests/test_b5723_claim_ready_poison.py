# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A poison row in an unordered claim neither blocks the healthy rows claimed with it nor
livelocks the lane, and ends DEAD with its message in ERROR (BACKLOG #5723).

SQLite runs the shared scenario (:mod:`tests._claim_ready_poison_contract`) for real; the
PostgreSQL and SQL Server suites run it on a live server where their leg sets one up. The server
``claim_ready`` loops also run here on a stub, so every leg covers them. Synthetic data only.
"""

from __future__ import annotations

import asyncio
import json
import logging
import pathlib
import sqlite3
import traceback
from collections.abc import Awaitable, Callable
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
    QUEUE_UNOPENABLE_ACTION,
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
        self.reasons: list[str] = []
        self.audited: list[str] = []
        self.fail_with = fail_with
        self.dead = dead

    async def record_audit(self, action: str, **_kw: Any) -> None:
        self.audited.append(action)

    async def dead_letter(self, row_id: str, error: str) -> Any:
        self.dead_lettered.append(row_id)
        self.reasons.append(error)
        if self.fail_with is not None:
            raise self.fail_with
        return SimpleNamespace(dead=self.dead)


_ROW = {"id": "row-1", "message_id": "m", "stage": "outbound", "channel_id": "IB"}


async def _settle(
    sink: _Sink, error: Exception, open_error: BaseException | None, *, write_bug: bool = True
) -> None:
    await settle_unsettled_claim(
        sink,
        make_cipher(generate_key(), write_v2=True),
        _ROW,
        error,
        open_error=open_error,
        write_bug=write_bug,
        dead_letter=sink.dead_letter,
    )


async def test_a_refused_row_whose_dead_letter_hits_an_engine_error_is_dead_lettered(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Sink()
    caplog.set_level(logging.ERROR)
    await _settle(sink, TypeError("secret text"), CipherError("bad cell"))
    assert sink.dead_lettered == ["row-1"]
    assert sink.audited == [QUEUE_UNOPENABLE_ACTION]  # not a tag failure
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
    """Round-2 review finding: the integrity signal does not depend on the fallback write, since
    the report comes first."""
    sink = _Sink(fail_with=TypeError("shared code is broken too"))
    await _settle(sink, TypeError("bug"), QueueTagError("t"))
    assert sink.dead_lettered == ["row-1"]
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]


async def test_an_error_after_the_dead_letter_write_is_not_reported_or_written(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An error from any step but the dead-letter write itself: this step neither reports nor
    writes, so what the claim had already reported is never repeated."""
    sink = _Sink()
    caplog.set_level(logging.ERROR)
    await _settle(sink, KeyError("SYNTH"), QueueTagError("t"), write_bug=False)
    assert (sink.audited, sink.dead_lettered) == ([], [])
    [message] = [r.getMessage() for r in caplog.records]
    assert "row-1" in message and "KeyError" in message and "writes nothing" in message
    assert "SYNTH" not in message


async def test_a_declined_row_the_claims_report_never_reached_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR 3462 hold item 1: a dead-letter that commits and then raises before the claim's
    report runs. mark_failed declines the resolved row, so this report is its only audit row and
    alert, and its outcome says that whether the row was written is unknown."""
    outcomes: list[str] = []

    def _alert(*_a: Any, outcome: str, **_kw: Any) -> None:
        outcomes.append(outcome)

    monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _alert)
    sink = _Sink(dead=0)
    await _settle(sink, TypeError("bug"), QueueTagError("t"))
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]
    assert outcomes == [queue_tag.UNOPENABLE_WRITE_FAILED_OUTCOME]


async def test_a_failing_fallback_report_is_an_error_line(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the fallback's report raises too, an ERROR line names the row and the error's type, and
    no fallback write follows."""

    async def _broken_report(*_a: Any, **_kw: Any) -> None:
        raise KeyError("stage")

    monkeypatch.setattr(queue_tag, "report_queue_tag_failure", _broken_report)
    caplog.set_level(logging.ERROR)
    sink = _Sink()
    await _settle(sink, TypeError("bug"), QueueTagError("t"))
    assert sink.dead_lettered == []
    assert any(
        "could not report the refusal" in r.getMessage()
        and "row-1" in r.getMessage()
        and "KeyError" in r.getMessage()
        and r.levelno == logging.ERROR
        for r in caplog.records
    )


async def test_sqlite_a_tag_failure_whose_alert_raises_writes_one_audit_row(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """On real SQLite, the claim's dead-letter commits and its tag-failure report's alert step
    raises an engine error, after the audit row. That report lets it propagate, as on
    origin/main, and claim_ready settles the row alone: exactly one audit row, exactly one ERROR
    line naming the row id and the alert error's type and none of its text, the row DEAD, and the
    claim returns the healthy row. An error of another type in a row's settling propagates
    instead (``test_sqlite_claim_ready_lets_an_unexpected_error_propagate``)."""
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
            raise KeyError("SYNTH-ALERT-TEXT")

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
        assert str(rows[0]["id"]) in message and "KeyError" in message
        assert "SYNTH" not in message and errors[0].exc_info is None
    finally:
        await store.close()


# Types, not instances: each test raises a fresh instance, so no traceback or __context__ one
# test leaves on an error reaches another.
_ALERT_ERROR_TYPES: list[type[Exception]] = [
    OSError,
    RuntimeError,
    KeyError,
    *queue_tag.PROGRAMMING_ERRORS,
]


@pytest.mark.parametrize("kind", _ALERT_ERROR_TYPES, ids=lambda k: k.__name__)
async def test_the_report_lets_every_alert_error_propagate_by_default(
    kind: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The owner ruled on 2026-11-29 for claim_ready; the Manager reads that as limiting containment
    to the claim_ready settle path, which alone passes ``contain_alert``. Without it, the report
    has no try around the alert step, as on origin/main, so any error there leaves the report,
    after the audit row was attempted. ``report_after_log_error`` makes that report too, and logs
    its error so the log step's error is the one its caller raises."""

    error = kind("SYNTH")

    def _broken_alert(*_a: Any, **_kw: Any) -> None:
        raise error

    monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _broken_alert)
    sink = _Sink()
    with pytest.raises(type(error)) as raised:
        await queue_tag.report_queue_tag_failure(
            sink, make_cipher(generate_key(), write_v2=True), _ROW, error=QueueTagError("t")
        )
    assert raised.value is error
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]


def test_only_the_settle_path_contains_the_alert() -> None:
    """Every call of the report in the engine passes no ``contain_alert``, except the one in
    ``settle_unsettled_claim``, so an alert-step error leaves every other report, as on
    origin/main. It does not see a handler around a call: ``report_after_log_error`` has one, on a
    path where origin/main made no report. A ``**kwargs`` call
    counts as containing, and so does any other mention of the name that is not a plain call (a
    ``functools.partial`` or an attribute access). It does not see a call through a
    ``from ... import report_queue_tag_failure as other`` alias, nor a ``getattr`` by string."""
    import ast

    import messagefoundry

    root = pathlib.Path(messagefoundry.__file__).parent
    containing: list[str] = []
    calls = 0
    for path in sorted(root.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if "report_queue_tag_failure" not in source:
            continue
        tree = ast.parse(source)
        called: set[int] = set()
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(func):
                if not isinstance(node, ast.Call):
                    continue
                target = node.func
                name = target.id if isinstance(target, ast.Name) else getattr(target, "attr", "")
                if name != "report_queue_tag_failure":
                    continue
                called.add(id(target))
                calls += 1
                for kw in node.keywords:
                    off = isinstance(kw.value, ast.Constant) and kw.value.value is False
                    if kw.arg is None or (kw.arg == "contain_alert" and not off):
                        containing.append(f"{path.name}::{func.name}")
        for node in ast.walk(tree):
            if id(node) in called:
                continue
            if (isinstance(node, ast.Name) and node.id == "report_queue_tag_failure") or (
                isinstance(node, ast.Attribute) and node.attr == "report_queue_tag_failure"
            ):
                containing.append(f"{path.name}:{node.lineno} not a plain call")
    assert calls >= 9, calls  # positive control: the claim, handoff and reply-read callers
    assert containing == ["queue_tag.py::settle_unsettled_claim"], containing


def test_every_builtin_programming_error_takes_no_arguments() -> None:
    """``_textless`` builds the nearest built-in type with no arguments; each must allow it."""
    import builtins

    kinds = [
        k
        for k in vars(builtins).values()
        if isinstance(k, type) and issubclass(k, queue_tag.PROGRAMMING_ERRORS)
    ]
    assert len(kinds) >= len(queue_tag.PROGRAMMING_ERRORS)
    for kind in kinds:
        assert kind().args == (), kind


async def _tag_failed_store(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> tuple[MessageStore, str]:
    """A SQLite store whose one outbound row fails its tag on open, and whose alert step raises
    ``error``. Returns the store and the row's destination."""
    store = await MessageStore.open(
        tmp_path / "caller.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    dest = "OB_CALLER_5723"
    await store.enqueue_message(channel_id="IB", raw="MSH|b", deliveries=[(dest, "B")], now=1.0)

    async def _open(_row: Any) -> Any:
        raise QueueTagError("t")

    def _broken_alert(*_a: Any, **_kw: Any) -> None:
        raise error

    monkeypatch.setattr(store, "_outbox_item_from_row", _open)
    monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _broken_alert)
    return store, dest


@pytest.mark.parametrize("kind", _ALERT_ERROR_TYPES, ids=lambda k: k.__name__)
async def test_sqlite_dead_letter_unopenable_lets_an_alert_error_propagate(
    kind: type[Exception], tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    error = kind("SYNTH")
    store, dest = await _tag_failed_store(tmp_path, monkeypatch, error)
    try:
        async with store._read() as db:
            cur = await db.execute("SELECT * FROM queue WHERE destination_name=?", (dest,))
            row = await cur.fetchone()
        assert row is not None
        with pytest.raises(type(error)) as raised:
            await store._dead_letter_unopenable(row, QueueTagError("t"))
        assert raised.value is error
    finally:
        await store.close()


@pytest.mark.parametrize("kind", _ALERT_ERROR_TYPES, ids=lambda k: k.__name__)
async def test_sqlite_claim_next_fifo_batch_lets_an_alert_error_propagate(
    kind: type[Exception], tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    error = kind("SYNTH")
    store, dest = await _tag_failed_store(tmp_path, monkeypatch, error)
    try:
        with pytest.raises(type(error)) as raised:
            await store.claim_next_fifo_batch(dest, stage="outbound", limit=10)
        assert raised.value is error
    finally:
        await store.close()


async def test_sqlite_another_claim_reports_and_raises_when_its_log_step_raises(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``claim_next_fifo_batch`` shares the handling: its log step's error still propagates, as on
    origin/main, but no longer skips the report of the row it made DEAD."""
    store, dest = await _tag_failed_store(tmp_path, monkeypatch, RuntimeError("SYNTH-ALERT"))
    error = KeyError("SYNTH-LOG")

    def _broken_log(_exc: BaseException) -> str:
        raise error

    try:
        monkeypatch.setattr(queue_tag, "unopenable_log_text", _broken_log)
        with pytest.raises(KeyError) as raised:
            await store.claim_next_fifo_batch(dest, stage="outbound", limit=10)
        assert raised.value is error
        assert len(await _audited_rows(store)) == 1
    finally:
        await store.close()


@pytest.mark.parametrize("kind", _ALERT_ERROR_TYPES, ids=lambda k: k.__name__)
async def test_sqlite_response_body_read_lets_an_alert_error_propagate(
    kind: type[Exception], tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    error = kind("SYNTH")
    import messagefoundry.store.store as store_module
    from messagefoundry.store import Stage

    store, dest = await _tag_failed_store(tmp_path, monkeypatch, error)
    try:
        async with store._read() as db:
            cur = await db.execute("SELECT id FROM queue WHERE destination_name=?", (dest,))
            found = await cur.fetchone()
        assert found is not None
        row_id = found["id"]
        await store._db.execute(
            "UPDATE queue SET stage=? WHERE id=?", (Stage.RESPONSE.value, row_id)
        )
        await store._db.commit()

        def _refuse(*_a: Any, **_kw: Any) -> Any:
            raise QueueTagError("t")

        monkeypatch.setattr(store_module, "open_queue_cell", _refuse)
        with pytest.raises(type(error)) as raised:
            await store.response_body_for_work_row(row_id)
        assert raised.value is error
    finally:
        await store.close()


@pytest.mark.parametrize("kind", [OSError, RuntimeError], ids=lambda k: k.__name__)
async def test_the_contained_report_logs_and_swallows_another_alert_error(
    kind: type[Exception], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    error = kind("SYNTH")

    def _broken_alert(*_a: Any, **_kw: Any) -> None:
        raise error

    monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _broken_alert)
    caplog.set_level(logging.ERROR)
    sink = _Sink()
    await queue_tag.report_queue_tag_failure(
        sink,
        make_cipher(generate_key(), write_v2=True),
        _ROW,
        error=QueueTagError("t"),
        contain_alert=True,
    )
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1 and type(error).__name__ in errors[0].getMessage()
    assert "SYNTH" not in errors[0].getMessage() and errors[0].exc_info is None


class _NeedsArgs(KeyError):
    """A subclass whose own constructor fails with no arguments: never run on a re-raise."""

    def __init__(self, required: str) -> None:
        super().__init__(required)


@pytest.mark.parametrize(
    "kind", [KeyError, _NeedsArgs, *queue_tag.PROGRAMMING_ERRORS], ids=lambda k: k.__name__
)
async def test_the_contained_report_raises_a_programming_error_with_no_text_or_chain(
    kind: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An error of a PROGRAMMING_ERRORS type in the alert step is raised
    again on the settle path, as a new instance of its nearest built-in type, with no text and
    nothing on its chain."""
    error = kind("SYNTH")

    def _broken_alert(*_a: Any, **_kw: Any) -> None:
        raise error

    monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _broken_alert)
    sink = _Sink()
    with pytest.raises(queue_tag.PROGRAMMING_ERRORS) as raised:
        await queue_tag.report_queue_tag_failure(
            sink,
            make_cipher(generate_key(), write_v2=True),
            _ROW,
            error=QueueTagError("t"),
            contain_alert=True,
        )
    assert raised.value is not error and raised.value.args == ()
    nearest = next(k for k in kind.__mro__ if k.__module__ == "builtins")
    assert type(raised.value) is nearest
    assert raised.value.__context__ is None and raised.value.__cause__ is None
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]


async def test_sqlite_claim_ready_settles_outside_its_handler_and_contains_the_alert(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """claim_ready contains the alert error: a poison row whose fallback report's alert step
    raises a KeyError is named on an ERROR line, is left for recovery rather than written DEAD, and
    the claim returns the healthy row. The settle runs with no exception being handled, so nothing
    it raises carries the claim's error."""
    import sys

    import messagefoundry.store.store as store_module

    store = await MessageStore.open(
        tmp_path / "settle.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    try:
        dest = "OB_SETTLE_5723"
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

        async def _broken_dead_letter(*_a: Any, **_kw: Any) -> bool:
            raise TypeError("SYNTH-DRIVER-TEXT")

        def _broken_alert(*_a: Any, **_kw: Any) -> None:
            raise KeyError("SYNTH-ALERT-TEXT")

        handling: list[BaseException | None] = []
        settle = queue_tag.settle_unsettled_claim

        async def _spy(*a: Any, **kw: Any) -> None:
            handling.append(sys.exception())
            await settle(*a, **kw)

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "dead_letter_now", _broken_dead_letter)
        monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _broken_alert)
        monkeypatch.setattr(store_module, "settle_unsettled_claim", _spy)
        caplog.set_level(logging.ERROR)

        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        assert handling == [None]
        rows = list(await store.outbox_for(bad))
        assert [str(r["status"]) for r in rows] == [OutboxStatus.INFLIGHT.value]
        messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
        assert any("could not report the refusal" in m and "KeyError" in m for m in messages)
        assert not any("SYNTH" in m for m in messages), messages
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("error", "open_error", "write_bug"),
    [
        (CipherError("bad cell"), QueueTagError("t"), False),  # raised after the write
        (TypeError("bug"), None, False),  # an engine error in the open itself, on every row
        (TypeError("bug"), CipherUnavailableError("down"), False),  # after a no-verdict fault
        (TypeError("bug"), ValueError("not a cipher error"), True),  # SQLite's broader open catch
    ],
    ids=["after-the-write", "open-engine-error", "no-verdict", "not-a-cipher-error"],
)
async def test_a_row_that_is_not_poison_is_left_as_it_stands(
    error: Exception,
    open_error: BaseException | None,
    write_bug: bool,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """None of these is a dead-letter write that hit an engine error for a poison row, so
    none is dead-lettered here (BACKLOG #5735)."""
    sink = _Sink()
    caplog.set_level(logging.ERROR)
    await _settle(sink, error, open_error, write_bug=write_bug)
    assert sink.dead_lettered == []
    assert any("row-1" in r.getMessage() and r.levelno == logging.ERROR for r in caplog.records)
    assert not any("goes on" in r.getMessage() for r in caplog.records)


async def test_a_failing_fallback_dead_letter_is_logged_not_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sink = _Sink(fail_with=AttributeError("also broken"))
    caplog.set_level(logging.ERROR)
    await _settle(sink, TypeError("bug"), CipherError("bad cell"))
    assert sink.dead_lettered == ["row-1"]
    assert any(
        "row-1 raised (AttributeError), so whether it was written is unknown" in r.getMessage()
        for r in caplog.records
    )


async def test_a_fallback_dead_letter_error_outside_the_settled_set_propagates(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Round fde66e9c18 item 2: the catch around the fallback write is the claim's own rule, so a
    store fault there propagates out of the claim rather than being logged."""
    sink = _Sink(fail_with=OSError("SYNTH"))
    caplog.set_level(logging.ERROR)
    with pytest.raises(OSError):
        await _settle(sink, TypeError("bug"), QueueTagError("t"))
    assert sink.dead_lettered == ["row-1"]
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]
    assert not any("goes on" in r.getMessage() for r in caplog.records)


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

    async def dead_letter_now(*_a: Any) -> bool:
        raise TypeError("dead_letter_now() got an unexpected keyword argument")

    async def _dead_letter_unopenable(*a: Any) -> Any:
        if backend == "postgres":
            return await PostgresStore._dead_letter_unopenable(stub, *a)  # type: ignore[arg-type]
        return await SqlServerStore._dead_letter_unopenable(stub, *a)  # type: ignore[arg-type]

    marked_at: list[float | None] = []

    async def mark_failed(
        outbox_id: str, _error: str, retry: RetryPolicy, now: float | None = None
    ) -> Any:
        assert retry.max_attempts == 0
        marked.append(outbox_id)
        marked_at.append(now)
        return SimpleNamespace(dead=1)

    audited: list[str] = []

    async def record_audit(action: str, **_kw: Any) -> None:
        audited.append(action)

    stub = SimpleNamespace(
        record_audit=record_audit,
        audited=audited,
        _settings=SimpleNamespace(lease_ttl_seconds=30.0),
        _owner="node-a",
        _leader_epoch=None,
        _lease_key=None,
        _cipher=None,
        _dead_letter_unopenable=_dead_letter_unopenable,
        dead_letter_now=dead_letter_now,
        mark_failed=mark_failed,
        marked=marked,
        marked_at=marked_at,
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
        {
            "id": i,
            "message_id": f"m-{i}",
            "channel_id": "IB",
            "stage": "outbound",  # PostgreSQL returns it; SQL Server's claim adds it
            "attempts": 1,
            "payload": "x",
        }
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
    assert stub.audited == [QUEUE_UNOPENABLE_ACTION]


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_the_server_fallback_dead_letter_takes_the_claims_time(backend: str) -> None:
    """Round fde66e9c18 item 9: the fallback ``mark_failed`` gets the claim's ``now``, so its
    events carry the claim's time rather than the wall clock."""
    stub = _server_stub(backend, _rows(["h0", "p0"]), {"p0"})
    await _server_claim(backend, stub)
    assert stub.marked == ["p0"]
    assert stub.marked_at == [10.0]


async def test_sqlite_fallback_dead_event_takes_the_claims_time(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round fde66e9c18 item 9, on a real store: the fallback's dead event is stamped with the
    claim's ``now``."""
    store, dest, healthy, bad = await _two_row_store(tmp_path, "fallback-now")
    try:
        opener = store._outbox_item_from_row

        async def _open(row: Any) -> Any:
            if row["message_id"] == bad:
                raise CipherError("bad cell")
            return await opener(row)

        async def _broken_dead_letter(*_a: Any, **_kw: Any) -> bool:
            raise TypeError("SYNTH")

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "dead_letter_now", _broken_dead_letter)
        items = await store.claim_ready(10, now=12345.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        dead = [e for e in await store.events_for(bad) if e["event"] == "dead"]
        assert [float(e["ts"]) for e in dead] == [12345.0]
    finally:
        await store.close()


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_the_server_claim_settles_outside_its_handler(
    backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As on SQLite: the settle runs with no exception being handled, so nothing it raises
    carries the claim's error, and its driver text, on ``__context__``."""
    import sys

    import messagefoundry.store.postgres as postgres_module
    import messagefoundry.store.sqlserver as sqlserver_module

    module = postgres_module if backend == "postgres" else sqlserver_module
    handling: list[BaseException | None] = []
    settle = queue_tag.settle_unsettled_claim

    async def _spy(*a: Any, **kw: Any) -> None:
        handling.append(sys.exception())
        await settle(*a, **kw)

    monkeypatch.setattr(module, "settle_unsettled_claim", _spy)
    stub = _server_stub(backend, _rows(["h0", "p0"]), {"p0"})
    items = await _server_claim(backend, stub)
    assert [i.id for i in items] == ["h0"]
    assert handling == [None]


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


def test_textless_ignores_a_class_that_claims_the_builtins_module() -> None:
    """A subclass that sets ``__module__`` to "builtins" is not a built-in: ``_textless`` must
    skip it, never run its constructor, and return the real built-in it derives from."""
    ran: list[str] = []

    class Spoof(KeyError):
        __module__ = "builtins"

        def __init__(self, *a: object) -> None:
            ran.append("ctor")
            super().__init__(*a)

    spoof = Spoof("SYNTH text")
    ran.clear()  # building the spoof ran its own constructor; only _textless's run counts
    out = queue_tag._textless(spoof)
    assert type(out) is KeyError and out.args == ()
    assert ran == []


# --- the narrow catch and the cancel unwind (Lander hold on engine PR 3462) -----------------


async def _two_row_store(tmp_path: pathlib.Path, name: str) -> tuple[MessageStore, str, str, str]:
    store = await MessageStore.open(
        tmp_path / f"{name}.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    dest = f"OB_{name.upper()}_5723"
    healthy = await store.enqueue_message(
        channel_id="IB", raw="MSH|h", deliveries=[(dest, "H")], now=1.0
    )
    bad = await store.enqueue_message(
        channel_id="IB", raw="MSH|b", deliveries=[(dest, "B")], now=2.0
    )
    return store, dest, healthy, bad


@pytest.mark.parametrize("kind", [OSError, RuntimeError, ValueError], ids=lambda k: k.__name__)
async def test_sqlite_claim_ready_lets_an_unexpected_error_propagate(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, kind: type[Exception]
) -> None:
    """The owner's ruling of 2026-11-29 ("Accept, narrow catch") lets claim_ready log, rather than
    raise, an engine error when healthy rows come back; logging a cipher fault too is the
    Manager's reading. An error of any other type in a row's settling propagates out of the claim
    even then, and leaves the batch ``inflight``, as on origin/main."""
    store, dest, healthy, bad = await _two_row_store(tmp_path, f"unexpected-{kind.__name__}")
    try:
        opener = store._outbox_item_from_row

        async def _open(row: Any) -> Any:
            if row["message_id"] == bad:
                raise CipherError("bad cell")
            return await opener(row)

        async def _dead_letter_unopenable(*_a: Any) -> None:
            raise kind("SYNTH")

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "_dead_letter_unopenable", _dead_letter_unopenable)
        with pytest.raises(kind):
            await store.claim_ready(10, now=10.0, destination_name=dest)
        for mid in (healthy, bad):
            rows = list(await store.outbox_for(mid))
            assert [str(r["status"]) for r in rows] == [OutboxStatus.INFLIGHT.value]
    finally:
        await store.close()


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
@pytest.mark.parametrize("where", ["open", "settle"])
async def test_the_server_claim_lets_an_unexpected_error_propagate(
    backend: str, where: str
) -> None:
    """As on SQLite: with a healthy row ahead of it, a row whose open or settling raises an error
    that is neither an engine error nor a ``CipherError`` still fails the claim, and nothing is
    dead-lettered."""
    stub = _server_stub(
        backend,
        _rows(["h0", "p0"]),
        {"p0"},
        open_error=ConnectionError("SYNTH") if where == "open" else None,
    )
    if where == "settle":

        async def _dead_letter_unopenable(*_a: Any) -> None:
            raise ConnectionError("SYNTH")

        stub._dead_letter_unopenable = _dead_letter_unopenable
    with pytest.raises(ConnectionError):
        await _server_claim(backend, stub)
    assert stub.marked == []


def _claim_frame_locals(error: BaseException) -> dict[str, Any]:
    """The final locals of the ``claim_ready`` frame ``error`` propagated through."""
    for frame, _lineno in traceback.walk_tb(error.__traceback__):
        if frame.f_code.co_name == "claim_ready":
            return dict(frame.f_locals)
    raise AssertionError("no claim_ready frame on the traceback")


def _assert_cleared(found: dict[str, Any]) -> None:
    assert found["items"] == []
    assert found["unsettled"] is None
    assert found["open_error"] is None
    assert found["failed"] is None
    # Round fde66e9c18 item 8: the claimed rows hold plaintext on a keyless store.
    assert list(found["rows"]) == []
    assert found["row"] is None


async def test_sqlite_claim_ready_clears_its_locals_on_a_cancel_mid_loop(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancellation after a row opened and a poison row was settled still clears the frame's
    references to the opened bodies and the held error (#6706): the traceback a cancellation
    carries reaches the claim's frame, so a skipped clear keeps them alive."""
    store, dest, _healthy, _bad = await _two_row_store(tmp_path, "cancel")
    try:
        await store.enqueue_message(channel_id="IB", raw="MSH|c", deliveries=[(dest, "C")], now=3.0)
        opener = store._outbox_item_from_row
        seen: list[str] = []

        async def _open(row: Any) -> Any:
            # By call order, not by row, since the unordered claim fixes no order: the first row
            # opens, the second is poison, and the cancel lands on the third.
            seen.append(row["message_id"])
            if len(seen) == 2:
                raise CipherError("bad cell")
            if len(seen) == 3:
                raise asyncio.CancelledError
            return await opener(row)

        async def _broken_dead_letter(*_a: Any, **_kw: Any) -> bool:
            raise TypeError("SYNTH")

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "dead_letter_now", _broken_dead_letter)
        with pytest.raises(asyncio.CancelledError) as raised:
            await store.claim_ready(10, now=10.0, destination_name=dest)
        _assert_cleared(_claim_frame_locals(raised.value))
        assert len(seen) == 3
        rows = list(await store.outbox_for(seen[1]))
        assert [str(r["status"]) for r in rows] == [OutboxStatus.DEAD.value]
    finally:
        await store.close()


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_the_server_claim_clears_its_locals_on_a_cancel_mid_loop(backend: str) -> None:
    stub = _server_stub(backend, _rows(["h0", "p0", "c0"]), {"p0"})
    open_row = stub._outbox_item if backend == "postgres" else stub._open_claimed

    def _open(row: dict[str, Any], *a: Any) -> Any:
        if row["id"] == "c0":
            raise asyncio.CancelledError
        return open_row(row, *a)

    if backend == "postgres":
        stub._outbox_item = _open
    else:
        stub._open_claimed = _open
    with pytest.raises(asyncio.CancelledError) as raised:
        await _server_claim(backend, stub)
    assert stub.marked == ["p0"]  # the poison row was settled before the cancel landed
    found = _claim_frame_locals(raised.value)
    _assert_cleared(found)
    if backend == "sqlserver":
        assert found["payload"] == ""
        assert found["d"] == {}


# --- PR 3462 hold 2 ---------------------------------------------------------------------------


async def test_sqlite_a_dead_letter_that_commits_then_raises_is_still_audited_and_alerted(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold item 1: an engine error injected right after the claim's DEAD commit, before its
    tag-failure report runs. The row is DEAD, so it must carry its audit row and alert."""
    store, dest, healthy, bad = await _two_row_store(tmp_path, "commit-then-raise")
    try:
        opener = store._outbox_item_from_row
        dead_letter_now = store.dead_letter_now

        async def _open(row: Any) -> Any:
            if row["message_id"] == bad:
                raise QueueTagError("t")
            return await opener(row)

        async def _commit_then_raise(*a: Any, **kw: Any) -> Any:
            await dead_letter_now(*a, **kw)
            raise TypeError("SYNTH")

        audited: list[str] = []
        record_audit = store.record_audit

        async def _record_audit(action: str, **kw: Any) -> Any:
            audited.append(action)
            return await record_audit(action, **kw)

        alerted: list[str] = []

        def _alert(*_a: Any, outcome: str, **_kw: Any) -> None:
            alerted.append(outcome)

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "dead_letter_now", _commit_then_raise)
        monkeypatch.setattr(store, "record_audit", _record_audit)
        monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _alert)

        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        rows = list(await store.outbox_for(bad))
        assert [str(r["status"]) for r in rows] == [OutboxStatus.DEAD.value]
        assert audited == [QUEUE_TAG_FAILED_ACTION]
        assert alerted == [queue_tag.UNOPENABLE_WRITE_FAILED_OUTCOME]
    finally:
        await store.close()


@pytest.mark.parametrize("kind", [OSError, RuntimeError, ValueError], ids=lambda k: k.__name__)
async def test_a_fallback_report_error_outside_the_settled_set_propagates(
    kind: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold item 2: the catch around the fallback's report is no wider than the owner's
    2026-11-29 ruling ("Accept, narrow catch"); only CLAIM_ROW_SETTLED_ERRORS is logged."""

    async def _broken_report(*_a: Any, **_kw: Any) -> None:
        raise kind("SYNTH")

    monkeypatch.setattr(queue_tag, "report_queue_tag_failure", _broken_report)
    with pytest.raises(kind):
        await _settle(_Sink(), TypeError("bug"), QueueTagError("t"))


async def test_a_fallback_report_cipher_error_is_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The other half of the settled set: a CipherError from the report is an ERROR line."""

    async def _broken_report(*_a: Any, **_kw: Any) -> None:
        raise CipherError("SYNTH")

    monkeypatch.setattr(queue_tag, "report_queue_tag_failure", _broken_report)
    caplog.set_level(logging.ERROR)
    await _settle(_Sink(), TypeError("bug"), QueueTagError("t"))
    assert any(
        "could not report the refusal" in r.getMessage() and "CipherError" in r.getMessage()
        for r in caplog.records
    )


_REASON = "payload could not be opened ({open}); its handling raised {name}"


async def test_the_fallback_reason_names_only_the_two_error_types() -> None:
    """Hold item 3: the reason names the open's error type and the handling error's type, and
    claims nothing about which step of the handling raised."""
    sink = _Sink()
    await _settle(sink, AttributeError("SYNTH"), QueueTagError("t"))
    assert sink.reasons == [_REASON.format(open="QueueTagError", name="AttributeError")]


async def test_sqlite_the_fallback_dead_event_reason_is_true(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold item 3, on a real store: the one dead event names the two error types, and does not
    say that the first write failed, which is unknown."""
    store, dest, healthy, bad = await _two_row_store(tmp_path, "reason")
    try:
        opener = store._outbox_item_from_row

        async def _open(row: Any) -> Any:
            if row["message_id"] == bad:
                raise QueueTagError("t")
            return await opener(row)

        async def _type_error(*_a: Any, **_kw: Any) -> None:
            raise TypeError("SYNTH")

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "dead_letter_now", _type_error)
        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        reasons = [str(e["detail"]) for e in await store.events_for(bad) if e["event"] == "dead"]
        assert len(reasons) == 1, reasons
        assert reasons[0].endswith(_REASON.format(open="QueueTagError", name="TypeError"))
        assert "dead-letter write failed" not in reasons[0]
    finally:
        await store.close()


# --- PR 3462: the fallback reports first, and stands in for the dead-letter write alone ---------


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
@pytest.mark.parametrize("step", ["set-aside", "log", "log-after-a-landed-write"])
async def test_the_server_claim_leaves_a_row_whose_later_step_raised(
    backend: str, step: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dead-letter write faults, then its set-aside or its log step raises an engine error, or
    the write lands and its log step raises one: the healthy row is returned, and the claim's one report is neither lost nor repeated."""
    rows = [{**r, "stage": "outbound"} for r in _rows(["h0", "p0"])]
    stub = _server_stub(backend, rows, {"p0"}, open_error=QueueTagError("t"))
    audited: list[str] = []

    async def _write(*_a: Any) -> bool:
        if step == "log-after-a-landed-write":
            return True
        raise OSError("SYNTH")

    async def _set_aside(*_a: Any) -> None:
        raise TypeError("SYNTH")

    def _log_text(_exc: BaseException) -> str:
        raise TypeError("SYNTH")

    async def _record_audit(action: str, **_kw: Any) -> None:
        audited.append(action)

    stub.dead_letter_now = _write
    stub._set_aside_claimed = _set_aside
    stub.record_audit = _record_audit
    if step != "set-aside":
        monkeypatch.setattr(queue_tag, "unopenable_log_text", _log_text)
    assert [i.id for i in await _server_claim(backend, stub)] == ["h0"]
    assert stub.marked == []
    assert audited == [QUEUE_TAG_FAILED_ACTION]


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_the_server_claim_decides_each_row_on_its_own(backend: str) -> None:
    """What one row's write did says nothing about the next: p0's write hits an engine error, so
    it is reported and written here. p1's write faults and its set-aside raises, so it is not."""
    rows = [{**r, "stage": "outbound"} for r in _rows(["p0", "p1", "h0"])]
    stub = _server_stub(backend, rows, {"p0", "p1"}, open_error=QueueTagError("t"))
    steps: list[str] = []
    mark_failed = stub.mark_failed

    async def _bug_then_fault(row_id: str, *_a: Any) -> bool:
        raise TypeError("SYNTH") if row_id == "p0" else OSError("SYNTH")

    async def _set_aside(*_a: Any) -> None:
        raise TypeError("SYNTH")

    async def _record_audit(_action: str, *, detail: str, **_kw: Any) -> None:
        steps.append(f"audit {json.loads(detail)['queue_row']}")

    async def _mark_failed(row_id: str, *a: Any) -> Any:
        steps.append(f"write {row_id}")
        return await mark_failed(row_id, *a)

    stub.dead_letter_now = _bug_then_fault
    stub._set_aside_claimed = _set_aside
    stub.record_audit = _record_audit
    stub.mark_failed = _mark_failed
    assert [i.id for i in await _server_claim(backend, stub)] == ["h0"]
    assert steps == ["audit p0", "write p0", "audit p1"]


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
@pytest.mark.parametrize(
    "fault", [OSError, TypeError, asyncio.CancelledError], ids=lambda k: k.__name__
)
async def test_the_server_fallback_writes_nothing_until_its_audit_row_is_written(
    backend: str, fault: type[BaseException]
) -> None:
    rows = [{**r, "stage": "outbound"} for r in _rows(["h0", "p0"])]
    stub = _server_stub(backend, rows, {"p0"}, open_error=QueueTagError("t"))

    async def _record_audit(*_a: Any, **_kw: Any) -> None:
        raise fault("SYNTH")

    stub.record_audit = _record_audit
    if fault is asyncio.CancelledError:
        with pytest.raises(asyncio.CancelledError):
            await _server_claim(backend, stub)
    else:
        assert [i.id for i in await _server_claim(backend, stub)] == ["h0"]
    assert stub.marked == []


async def _audited_rows(store: MessageStore) -> list[str]:
    """The queue row each real tag-failure audit row names, in no particular order."""
    async with store._read() as db:
        cur = await db.execute(
            "SELECT detail FROM audit_log WHERE action=?", (QUEUE_TAG_FAILED_ACTION,)
        )
        details = [str(r["detail"]) for r in await cur.fetchall()]
    assert not any("SYNTH" in d or "MSH" in d for d in details), details
    return [str(json.loads(d)["queue_row"]) for d in details]


async def test_sqlite_a_fallback_that_commits_then_hits_a_store_fault_is_audited_and_alerted(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The claim's dead-letter raises an engine error, then the fallback ``mark_failed`` commits
    and raises a store fault, which stands in for a lost commit acknowledgement. The row is DEAD,
    so it must carry its audit row and alert, and the store fault still propagates."""
    store, dest, _healthy, bad = await _two_row_store(tmp_path, "fallback-commit")
    try:
        opener = store._outbox_item_from_row
        mark_failed = store.mark_failed

        async def _open(row: Any) -> Any:
            if row["message_id"] == bad:
                raise QueueTagError("t")
            return await opener(row)

        async def _type_error(*_a: Any, **_kw: Any) -> Any:
            raise TypeError("SYNTH")

        async def _commit_then_raise(*a: Any, **kw: Any) -> Any:
            await mark_failed(*a, **kw)
            raise OSError("SYNTH")

        audited: list[str] = []
        record_audit = store.record_audit

        async def _record_audit(action: str, **kw: Any) -> Any:
            audited.append(action)
            return await record_audit(action, **kw)

        alerted: list[str] = []

        def _alert(*_a: Any, outcome: str, **_kw: Any) -> None:
            alerted.append(outcome)

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "dead_letter_now", _type_error)
        monkeypatch.setattr(store, "mark_failed", _commit_then_raise)
        monkeypatch.setattr(store, "record_audit", _record_audit)
        monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _alert)

        with pytest.raises(OSError):
            await store.claim_ready(10, now=10.0, destination_name=dest)
        rows = list(await store.outbox_for(bad))
        assert [str(r["status"]) for r in rows] == [OutboxStatus.DEAD.value]
        assert audited == [QUEUE_TAG_FAILED_ACTION]
        assert alerted == [queue_tag.UNOPENABLE_WRITE_FAILED_OUTCOME]
    finally:
        await store.close()


#: The error each step of one claim's handling raises in a case, before or after its real call.
type _Faults = dict[str, tuple[str, type[BaseException]]]
_BUG: Any = ("before", TypeError)
_BUG_AFTER: Any = ("after", TypeError)
_STORE: Any = ("before", OSError)
_STORE_AFTER: Any = ("after", OSError)
_CANCEL: Any = ("before", asyncio.CancelledError)
_CANCEL_AFTER: Any = ("after", asyncio.CancelledError)


#: Each case: the faults, what the claim raises, the bad row's status after it, and then its
#: (audit rows, delivered alerts) after it and after the recovery.
_STEP_CASES: list[
    tuple[_Faults, type[BaseException] | None, str, tuple[int, int], tuple[int, int]]
] = [
    # The write hits a bug: report first, then the fallback write.
    ({"write": _BUG}, None, "dead", (1, 1), (1, 1)),
    ({"write": _BUG_AFTER}, None, "dead", (1, 1), (1, 1)),
    ({"write": _BUG, "log": _BUG}, None, "dead", (1, 1), (1, 1)),
    # No complete report, no fallback write: the row is recovered, as on origin/main, and then
    # reported again. origin/main reports these rows only after the recovery. An audit write that
    # commits and then raises may leave a second audit row.
    ({"write": _BUG, "audit": _STORE}, None, "inflight", (0, 1), (1, 2)),
    ({"write": _BUG, "audit": _STORE_AFTER}, None, "inflight", (1, 1), (2, 2)),
    ({"write": _BUG, "alert": _BUG}, None, "inflight", (1, 0), (2, 1)),
    ({"write": _BUG, "alert": _STORE}, None, "inflight", (1, 0), (2, 1)),
    # A cancel never makes the fallback's own write leave a DEAD row without its report.
    ({"write": _BUG, "audit": _CANCEL}, asyncio.CancelledError, "inflight", (0, 0), (1, 1)),
    ({"write": _BUG, "fallback": _CANCEL}, asyncio.CancelledError, "inflight", (1, 1), (2, 2)),
    (
        {"write": _BUG, "fallback": _CANCEL_AFTER},
        asyncio.CancelledError,
        "dead",
        (1, 1),
        (1, 1),
    ),
    ({"write": _BUG, "fallback": _STORE_AFTER}, OSError, "dead", (1, 1), (1, 1)),
    # The claim's first write landed before it raised, as it can on origin/main, so nothing claims
    # the row again: a report that then fails or is cancelled is not made again.
    ({"write": _BUG_AFTER, "audit": _STORE}, None, "dead", (0, 1), (0, 1)),
    ({"write": _BUG_AFTER, "audit": _CANCEL}, asyncio.CancelledError, "dead", (0, 0), (0, 0)),
    # Every later step: left as the claim left it, and nothing is repeated. A
    # fallback write here would leave each of the first three DEAD with no audit row.
    (
        {"write": _STORE, "audit": _STORE, "set-aside": _BUG},
        None,
        "inflight",
        (0, 1),
        (1, 2),
    ),
    ({"write": _STORE, "audit": _STORE, "alert": _BUG}, None, "inflight", (0, 0), (1, 1)),
    ({"write": _STORE, "log": _BUG}, None, "inflight", (1, 1), (2, 2)),
    ({"write": _STORE_AFTER, "log": _BUG}, None, "dead", (1, 1), (1, 1)),
    ({"write": _STORE, "set-aside": _BUG}, None, "inflight", (1, 1), (2, 2)),
    ({"write": _STORE_AFTER, "set-aside": _BUG}, None, "dead", (1, 1), (1, 1)),
    ({"write": _STORE, "alert": _BUG}, None, "inflight", (1, 0), (2, 1)),
    ({"alert": _BUG}, None, "dead", (1, 0), (1, 0)),
    ({"alert": _BUG, "fallback": _BUG}, None, "dead", (1, 0), (1, 0)),
    ({"classify": _BUG}, None, "inflight", (0, 0), (1, 1)),
    # The write landed and the log step raised: the report is still made, and an error in that
    # report does not replace the log step's, so it decides whether the claim raises.
    ({"log": _BUG}, None, "dead", (1, 1), (1, 1)),
    ({"log": _BUG, "alert": _STORE}, None, "dead", (1, 0), (1, 0)),
    ({"log": _STORE, "alert": _BUG}, OSError, "dead", (1, 0), (1, 0)),
]


@pytest.mark.parametrize(
    ("faults", "raises", "status", "reports", "recovered"),
    _STEP_CASES,
    ids=[
        "+".join(f"{step}-{when}-{kind.__name__}" for step, (when, kind) in case[0].items())
        for case in _STEP_CASES
    ],
)
async def test_sqlite_each_step_fault_leaves_the_expected_row_and_reports(
    faults: _Faults,
    raises: type[BaseException] | None,
    status: str,
    reports: tuple[int, int],
    recovered: tuple[int, int],
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Real audit rows and delivered alerts on a real store, with a fault at one or more steps of
    one claim. ``reports`` is the bad row's (audit rows, delivered alerts) after that claim, and
    ``recovered`` is the same after ``reset_stale_inflight`` and a second claim with no fault, which
    leaves the row DEAD in every case. The healthy row is returned unless an error outside the
    settled set propagates. Every case that does not raise has an ERROR line naming the row, and no
    text of an injected error, and no body, reaches a log line, an audit row or an alert."""
    import messagefoundry.store.store as store_module

    store, dest, healthy, bad = await _two_row_store(tmp_path, "steps")
    try:
        opener = store._outbox_item_from_row
        armed = True

        async def _open(row: Any) -> Any:
            if row["message_id"] == bad:
                raise QueueTagError("t")
            return await opener(row)

        def _fault(step: str, when: str) -> None:
            due = faults.get(step)
            if armed and due is not None and due[0] == when:
                raise due[1]("SYNTH")

        def _sync(step: str, real: Any) -> Any:
            def _wrapped(*a: Any, **kw: Any) -> Any:
                _fault(step, "before")
                return real(*a, **kw)

            return _wrapped

        def _async(step: str, real: Any) -> Any:
            async def _wrapped(*a: Any, **kw: Any) -> Any:
                _fault(step, "before")
                result = await real(*a, **kw)
                _fault(step, "after")
                return result

            return _wrapped

        delivered: list[str] = []
        store._cipher.set_tag_failure_hook(  # type: ignore[attr-defined]
            lambda _table, reason: delivered.append(reason)
        )
        classify = _sync("classify", queue_tag.is_transient_open_failure)
        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(queue_tag, "is_transient_open_failure", classify)
        monkeypatch.setattr(store_module, "is_transient_open_failure", classify)
        for name, step in (("unopenable_log_text", "log"), ("alert_queue_tag_failure", "alert")):
            monkeypatch.setattr(queue_tag, name, _sync(step, getattr(queue_tag, name)))
        for name, step in (
            ("dead_letter_now", "write"),
            ("record_audit", "audit"),
            ("reschedule_claimed", "set-aside"),
            ("mark_failed", "fallback"),
        ):
            monkeypatch.setattr(store, name, _async(step, getattr(store, name)))
        caplog.set_level(logging.DEBUG, logger="messagefoundry")

        if raises is None:
            items = await store.claim_ready(10, now=10.0, destination_name=dest)
            assert [i.message_id for i in items] == [healthy]
        else:
            with pytest.raises(raises):
                await store.claim_ready(10, now=10.0, destination_name=dest)
        [row] = list(await store.outbox_for(bad))
        row_id, ref = str(row["id"]), str(row["id"])[:12]
        assert str(row["status"]) == status
        assert (len(await _audited_rows(store)), len(delivered)) == reports
        if raises is None:
            errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
            assert any(row_id in m for m in errors), errors
        outcome = (
            queue_tag.UNOPENABLE_WRITE_FAILED_OUTCOME if "write" in faults else "was dead-lettered"
        )
        for reason in delivered:
            assert outcome in reason and ref in reason

        armed = False
        await store.reset_stale_inflight()
        await store.claim_ready(10, now=4e9, destination_name=dest)
        [row] = list(await store.outbox_for(bad))
        assert str(row["status"]) == OutboxStatus.DEAD.value
        audited = await _audited_rows(store)
        assert (len(audited), len(delivered)) == recovered
        assert set(audited) <= {ref}
        logged = [r.getMessage() for r in caplog.records]
        assert not any("SYNTH" in m or "MSH" in m for m in [*logged, *delivered]), logged
    finally:
        await store.close()


async def _two_bad_rows(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[MessageStore, str, str, list[str], list[str]]:
    """A SQLite store with one healthy row and two that fail their tags. Returns the store, the
    destination, the healthy message, the refused rows' ids in the order the claim opens them, and
    the alerts the cipher's hook delivers. The unordered claim fixes no order, so a test targets
    the refused rows by that order."""
    store, dest, healthy, bad = await _two_row_store(tmp_path, "two-bad")
    also_bad = await store.enqueue_message(
        channel_id="IB", raw="MSH|c", deliveries=[(dest, "C")], now=3.0
    )
    opener = store._outbox_item_from_row
    opened: list[str] = []
    delivered: list[str] = []

    async def _open(row: Any) -> Any:
        if row["message_id"] not in (bad, also_bad):
            return await opener(row)
        if row["id"] not in opened:
            opened.append(row["id"])
        raise QueueTagError("t")

    store._cipher.set_tag_failure_hook(  # type: ignore[attr-defined]
        lambda _table, reason: delivered.append(reason)
    )
    monkeypatch.setattr(store, "_outbox_item_from_row", _open)
    return store, dest, healthy, opened, delivered


async def _statuses(store: MessageStore) -> dict[str, str]:
    async with store._read() as db:
        cur = await db.execute("SELECT id, status FROM queue")
        return {str(r["id"]): str(r["status"]) for r in await cur.fetchall()}


async def test_sqlite_the_claim_decides_each_row_on_its_own(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As on the servers, on a real store: the first refused row's write hits an engine error, so
    the fallback writes it. The second one's write faults and its set-aside raises, so it is
    reported once and left ``inflight``."""
    store, dest, healthy, opened, delivered = await _two_bad_rows(tmp_path, monkeypatch)
    try:

        async def _bug_then_fault(row_id: str, *_a: Any, **_kw: Any) -> bool:
            raise TypeError("SYNTH") if row_id == opened[0] else OSError("SYNTH")

        async def _set_aside(*_a: Any) -> None:
            raise TypeError("SYNTH")

        monkeypatch.setattr(store, "dead_letter_now", _bug_then_fault)
        monkeypatch.setattr(store, "_set_aside_claimed", _set_aside)
        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        statuses = await _statuses(store)
        assert [statuses[r] for r in opened] == ["dead", "inflight"]
        assert sorted(await _audited_rows(store)) == sorted(r[:12] for r in opened)
        assert [opened[0][:12] in delivered[0], opened[1][:12] in delivered[1]] == [True, True]
        assert len(delivered) == 2, delivered
    finally:
        await store.close()


@pytest.mark.parametrize("first", ["write", "classify"])
@pytest.mark.parametrize(
    ("step", "fault", "raises"),
    [
        (None, None, False),
        ("audit", OSError, False),
        ("audit", TypeError, False),
        ("audit", asyncio.CancelledError, True),
        ("alert", TypeError, False),
        ("alert", OSError, True),
        ("write", TypeError, False),
        ("log", TypeError, False),
        ("log", OSError, True),
    ],
)
async def test_sqlite_a_row_after_a_contained_error_is_reported_before_its_write(
    first: str,
    step: str | None,
    fault: type[BaseException] | None,
    raises: bool,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """origin/main raises at the first refused row's engine error, and leaves the second one
    ``inflight`` and recoverable. This claim goes on, so it reports the second row before it writes
    it. A fault in that report leaves the row ``inflight``, and after recovery both rows are DEAD
    and audited."""
    import messagefoundry.store.store as store_module

    store, dest, healthy, opened, delivered = await _two_bad_rows(tmp_path, monkeypatch)
    try:
        armed = True
        steps: list[str] = []

        def _fault(name: str) -> None:
            """Raise the case's fault, at its step of the second refused row."""
            if armed and len(opened) == 2 and step == name:
                assert fault is not None
                raise fault("SYNTH")

        def _sync(name: str, real: Any) -> Any:
            def _wrapped(*a: Any, **kw: Any) -> Any:
                if armed and len(opened) == 2:
                    steps.append(name)
                _fault(name)
                if armed and name == first and len(opened) == 1:
                    raise TypeError("SYNTH")
                return real(*a, **kw)

            return _wrapped

        def _async(name: str, real: Any) -> Any:
            async def _wrapped(*a: Any, **kw: Any) -> Any:
                if armed and len(opened) == 2:
                    steps.append(name)
                _fault(name)
                if armed and name == first and len(opened) == 1:
                    raise TypeError("SYNTH")
                return await real(*a, **kw)

            return _wrapped

        classify = _sync("classify", queue_tag.is_transient_open_failure)
        monkeypatch.setattr(store_module, "is_transient_open_failure", classify)
        for name, label in (("unopenable_log_text", "log"), ("alert_queue_tag_failure", "alert")):
            monkeypatch.setattr(queue_tag, name, _sync(label, getattr(queue_tag, name)))
        for name, label in (("dead_letter_now", "write"), ("record_audit", "audit")):
            monkeypatch.setattr(store, name, _async(label, getattr(store, name)))
        caplog.set_level(logging.WARNING)

        if raises:
            assert fault is not None
            with pytest.raises(fault):
                await store.claim_ready(10, now=10.0, destination_name=dest)
        else:
            items = await store.claim_ready(10, now=10.0, destination_name=dest)
            assert [i.message_id for i in items] == [healthy]
        later, ref = opened[1], opened[1][:12]
        in_report = step in ("audit", "alert")
        status = (await _statuses(store))[later]
        assert status == ("inflight" if in_report else "dead")
        assert ("write" in steps) is not in_report
        audits = (await _audited_rows(store)).count(ref)
        alerts = [d for d in delivered if ref in d]
        assert audits == (0 if step == "audit" else 1)
        cancelled = fault is asyncio.CancelledError
        assert len(alerts) == (0 if step == "alert" or cancelled else 1)
        assert all(queue_tag.UNOPENABLE_REPORTED_FIRST_OUTCOME in d for d in alerts)
        if not in_report:
            assert steps.index("audit") < steps.index("alert") < steps.index("write")
        if step == "audit" and not cancelled:
            assert any(
                later in m and "no dead-letter write is tried" in m
                for m in (r.getMessage() for r in caplog.records)
            )

        armed = False
        await store.reset_stale_inflight()
        await store.claim_ready(10, now=4e9, destination_name=dest)
        statuses = await _statuses(store)
        assert [statuses[r] for r in opened] == ["dead", "dead"]
        assert set(await _audited_rows(store)) == {r[:12] for r in opened}
        assert all(any(r[:12] in d for d in delivered) for r in opened)
        assert not any("SYNTH" in r.getMessage() for r in caplog.records)
    finally:
        await store.close()


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
@pytest.mark.parametrize(
    ("fault", "raises"),
    [(None, False), (OSError, False), (asyncio.CancelledError, True)],
)
async def test_the_server_claim_reports_a_row_after_a_contained_error_before_its_write(
    backend: str, fault: type[BaseException] | None, raises: bool
) -> None:
    """As on SQLite: p0's write hits an engine error, so p1 is reported before its first write, and
    is neither written nor set aside when that report's audit write raises or is cancelled."""
    rows = [{**r, "stage": "outbound"} for r in _rows(["p0", "p1", "h0"])]
    stub = _server_stub(backend, rows, {"p0", "p1"}, open_error=QueueTagError("t"))
    steps: list[str] = []

    async def _write(row_id: str, *_a: Any) -> bool:
        steps.append(f"write {row_id}")
        if row_id == "p0":
            raise TypeError("SYNTH")
        return True

    async def _record_audit(_action: str, *, detail: str, **_kw: Any) -> None:
        ref = json.loads(detail)["queue_row"]
        steps.append(f"audit {ref}")
        if ref == "p1" and fault is not None:
            raise fault("SYNTH")

    async def _set_aside(*_a: Any) -> None:
        steps.append("set aside")

    stub.dead_letter_now = _write
    stub.record_audit = _record_audit
    stub._set_aside_claimed = _set_aside
    if raises:
        with pytest.raises(asyncio.CancelledError):
            await _server_claim(backend, stub)
    else:
        assert [i.id for i in await _server_claim(backend, stub)] == ["h0"]
    assert stub.marked == ["p0"]
    expected = ["write p0", "audit p0", "audit p1"]
    assert steps == (expected if fault is not None else [*expected, "write p1"])


@pytest.mark.parametrize("backend", ["sqlite", "postgres", "sqlserver"])
@pytest.mark.parametrize(
    ("write", "log_raises", "fallback"),
    [
        (TypeError, False, True),  # the fallback writes it, and does not report it again
        (OSError, False, False),  # the claim's fault report is not owed
        (OSError, True, False),  # nor is the one after the failed log line
        (None, True, False),  # nor the one after a landed write's failed log line
    ],
    ids=["write-bug", "write-fault", "write-fault+log", "log"],
)
async def test_a_row_reported_before_its_write_is_not_reported_again(
    backend: str,
    write: type[Exception] | None,
    log_raises: bool,
    fallback: bool,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The first refused row's write hits an engine error, so the second is reported before its
    write. Whatever its write or its log line then raises, it has one report in this claim."""
    audited: list[str] = []
    alerted: list[str] = []
    marked: list[str] = []
    later = False

    async def _write(row_id: str, *_a: Any, **_kw: Any) -> bool:
        nonlocal later
        if not written:
            written.append(row_id)
            raise TypeError("SYNTH")
        later = True
        if write is not None:
            raise write("SYNTH")
        return True

    written: list[str] = []
    log_text = queue_tag.unopenable_log_text
    alert = queue_tag.alert_queue_tag_failure

    def _log_text(exc: BaseException) -> str:
        if later and log_raises:
            raise TypeError("SYNTH")
        return log_text(exc)

    def _alert(cipher: object, row: Any, **kw: Any) -> None:
        alerted.append(str(row["id"]))
        alert(cipher, row, **kw)

    async def _record_audit(_action: str, *, detail: str, **_kw: Any) -> None:
        audited.append(json.loads(detail)["queue_row"])

    async def _set_aside(*_a: Any) -> None:
        return None

    monkeypatch.setattr(queue_tag, "unopenable_log_text", _log_text)
    monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _alert)
    if backend == "sqlite":
        store, dest, healthy, opened, _ = await _two_bad_rows(tmp_path, monkeypatch)
        mark_failed = store.mark_failed

        async def _mark_failed(row_id: str, *a: Any, **kw: Any) -> Any:
            marked.append(row_id)
            return await mark_failed(row_id, *a, **kw)

        try:
            monkeypatch.setattr(store, "dead_letter_now", _write)
            monkeypatch.setattr(store, "record_audit", _record_audit)
            monkeypatch.setattr(store, "_set_aside_claimed", _set_aside)
            monkeypatch.setattr(store, "mark_failed", _mark_failed)
            items = await store.claim_ready(10, now=10.0, destination_name=dest)
            assert [i.message_id for i in items] == [healthy]
        finally:
            await store.close()
        bad = opened
    else:
        rows = [{**r, "stage": "outbound"} for r in _rows(["p0", "p1", "h0"])]
        stub = _server_stub(backend, rows, {"p0", "p1"}, open_error=QueueTagError("t"))
        stub.dead_letter_now = _write
        stub.record_audit = _record_audit
        stub._set_aside_claimed = _set_aside
        assert [i.id for i in await _server_claim(backend, stub)] == ["h0"]
        bad, marked = ["p0", "p1"], stub.marked
    assert audited == [row_id[:12] for row_id in bad]
    assert alerted == bad
    assert marked == (bad if fallback else bad[:1])


@pytest.mark.parametrize(
    ("contained", "kind", "status"),
    [
        (True, TypeError, "inflight"),
        (True, ValueError, "inflight"),
        (True, OSError, "pending"),  # a failed read, still set aside
        (True, sqlite3.OperationalError, "pending"),  # as above
        (True, sqlite3.DatabaseError, "inflight"),  # its base type is not one
        (True, CipherError, "dead"),  # the cipher's verdict, still dead-lettered
        (False, ValueError, "dead"),  # no earlier error, so dead-lettered as before
    ],
    ids=[
        "TypeError",
        "ValueError",
        "OSError-set-aside",
        "OperationalError-set-aside",
        "DatabaseError",
        "CipherError-dead",
        "ValueError-no-earlier-error",
    ],
)
async def test_sqlite_an_open_error_after_a_contained_error_leaves_the_row_inflight(
    contained: bool,
    kind: type[Exception],
    status: str,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """SQLite dead-letters a row whose open raises any error it does not set aside. Before BACKLOG
    #5723, a claim raised at an earlier row's engine error, so a later row stayed ``inflight``, and
    one whose error was a one-off was delivered after recovery. It still is, unless its error is a
    cipher verdict (``CipherError``): that row is dead-lettered, as in a claim with no earlier
    error."""
    store, dest, healthy, _ = await _two_row_store(tmp_path, "open-error")
    try:
        await store.enqueue_message(channel_id="IB", raw="MSH|c", deliveries=[(dest, "C")], now=3.0)
        opener = store._outbox_item_from_row
        write = store.dead_letter_now
        opened: list[str] = []

        async def _open(row: Any) -> Any:
            row_id = str(row["id"])
            if row["message_id"] == healthy or opened.count(row_id):
                return await opener(row)
            opened.append(row_id)
            raise QueueTagError("t") if len(opened) == 1 else kind("SYNTH")

        async def _write(row_id: str, *a: Any, **kw: Any) -> bool:
            if contained and row_id == opened[0]:
                raise TypeError("SYNTH")
            return await write(row_id, *a, **kw)

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "dead_letter_now", _write)
        caplog.set_level(logging.ERROR)
        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        first, later = opened
        statuses = await _statuses(store)
        assert [statuses[first], statuses[later]] == ["dead", status]
        logged = [r.getMessage() for r in caplog.records]
        named = [m for m in logged if later in m and kind.__name__ in m and "_open" in m]
        assert len(named) == (status == "inflight"), logged
        assert not any("SYNTH" in m for m in logged), logged

        await store.reset_stale_inflight()
        again = [i.id for i in await store.claim_ready(10, now=4e9, destination_name=dest)]
        assert (later in again) is (status != "dead")
    finally:
        await store.close()


async def _plain_refusals(
    backend: str, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Any, Callable[[], Awaitable[list[Any]]], list[str]]:
    """A claim of two rows whose opens raise a plain ``CipherError``, then a healthy row. Returns
    the store or stub, the claim, and the refused rows' ids as the claim opens them."""
    refused: list[str] = []
    if backend != "sqlite":
        rows = _rows(["p0", "p1", "h0"])
        refused += ["p0", "p1"]
        stub = _server_stub(backend, rows, {"p0", "p1"}, open_error=CipherError("SYNTH"))
        return stub, lambda: _server_claim(backend, stub), refused
    store, dest, healthy, _ = await _two_row_store(tmp_path, "plain")
    await store.enqueue_message(channel_id="IB", raw="MSH|c", deliveries=[(dest, "C")], now=3.0)
    opener = store._outbox_item_from_row

    async def _open(row: Any) -> Any:
        if row["message_id"] == healthy:
            return await opener(row)
        refused.append(str(row["id"]))
        raise CipherError("SYNTH")

    monkeypatch.setattr(store, "_outbox_item_from_row", _open)
    return store, lambda: store.claim_ready(10, now=10.0, destination_name=dest), refused


@pytest.mark.parametrize("backend", ["sqlite", "postgres", "sqlserver"])
@pytest.mark.parametrize("faulted", [None, 0, 1])
@pytest.mark.parametrize("fault", [OSError, TypeError, asyncio.CancelledError])
async def test_a_plain_refusal_is_audited_before_this_claim_newly_dead_letters_it(
    backend: str,
    faulted: int | None,
    fault: type[BaseException],
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The owner was told that each poison row is dead-lettered with an audit row. The first
    refused row reaches the fallback write, and the second follows a contained error. Each is
    audited before that write and is not written when its audit write raises. The audit row holds
    only ids and the stage, and no alert is raised."""
    store, claim, refused = await _plain_refusals(backend, tmp_path, monkeypatch)
    steps: list[tuple[str, int]] = []
    audits: list[dict[str, Any]] = []

    def step(name: str, row_id: str) -> int:
        n = [r[:12] for r in refused].index(row_id[:12])
        steps.append((name, n))
        return n

    async def _write(row_id: str, *_a: Any, **_kw: Any) -> bool:
        if step("write", row_id) == 0:
            raise TypeError("SYNTH")
        return True

    async def _mark_failed(row_id: str, *_a: Any, **_kw: Any) -> Any:
        step("fallback", row_id)
        return SimpleNamespace(dead=1)

    async def _record_audit(action: str, **kw: Any) -> None:
        audits.append({"action": action, **kw})
        if step("audit", json.loads(kw["detail"])["queue_row"]) == faulted:
            raise fault("SYNTH")

    async def _set_aside(*_a: Any) -> None:
        steps.append(("set aside", -1))

    def _alert(*_a: Any, **_kw: Any) -> None:
        steps.append(("alert", -1))

    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _alert)
    try:
        with monkeypatch.context() as patch:
            for name, fake in (
                ("dead_letter_now", _write),
                ("mark_failed", _mark_failed),
                ("record_audit", _record_audit),
                ("_set_aside_claimed", _set_aside),
            ):
                patch.setattr(store, name, fake, raising=False)
            if faulted is not None and fault is asyncio.CancelledError:
                with pytest.raises(asyncio.CancelledError):
                    await claim()
            else:
                assert len(await claim()) == 1
    finally:
        if backend == "sqlite":
            await store.close()
    first = [("write", 0), ("audit", 0)]
    second = [("audit", 1)]
    if faulted != 0:
        first.append(("fallback", 0))
    if faulted != 1:
        second.append(("write", 1))
    cancelled = faulted == 0 and fault is asyncio.CancelledError
    assert steps == (first if cancelled else first + second)
    assert audits == [
        {
            "action": QUEUE_UNOPENABLE_ACTION,
            "actor": "system",
            "channel_id": "IB",
            "detail": json.dumps({"queue_row": row_id[:12], "stage": "outbound"}),
        }
        for row_id in refused[: 1 if cancelled else 2]
    ]
    assert not any("SYNTH" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("backend", ["sqlite", "postgres", "sqlserver"])
async def test_a_plain_refusal_main_already_dead_letters_gets_no_new_audit_row(
    backend: str, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The normal path is unchanged: with no contained error, a plain refusal is dead-lettered
    with no audit row."""
    store, claim, refused = await _plain_refusals(backend, tmp_path, monkeypatch)
    written: list[str] = []
    audited: list[str] = []

    async def _write(row_id: str, *_a: Any, **_kw: Any) -> bool:
        written.append(row_id)
        return True

    async def _record_audit(action: str, **_kw: Any) -> None:
        audited.append(action)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(store, "dead_letter_now", _write)
            patch.setattr(store, "record_audit", _record_audit)
            assert len(await claim()) == 1
    finally:
        if backend == "sqlite":
            await store.close()
    assert written == refused and len(written) == 2
    assert audited == []
