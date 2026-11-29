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
import traceback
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


async def test_a_declined_row_whose_error_the_claims_report_raised_is_not_reported_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The claim's own report ran (its audit row is written) and its alert step raised; the
    fallback's mark_failed declines the row it already dead-lettered, so no second report."""
    sink = _Sink(dead=0)
    cipher = make_cipher(generate_key(), write_v2=True)

    def _broken_alert(*_a: Any, **_kw: Any) -> None:
        raise KeyError("SYNTH")

    with monkeypatch.context() as patched:
        patched.setattr(queue_tag, "alert_queue_tag_failure", _broken_alert)
        with pytest.raises(KeyError) as raised:
            await queue_tag.report_queue_tag_failure(sink, cipher, _ROW, error=QueueTagError("t"))
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]
    await settle_unsettled_claim(
        sink,
        cipher,
        _ROW,
        raised.value,
        open_error=QueueTagError("t"),
        dead_letter=sink.dead_letter,
    )
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]


async def test_a_declined_row_the_claims_report_never_reached_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR 3462 hold item 1: a dead-letter that commits and then raises before the claim's
    report runs. mark_failed declines the resolved row, so this report is its only audit row and
    alert, and its outcome claims no write the fallback did not make."""
    outcomes: list[str] = []

    def _alert(*_a: Any, outcome: str, **_kw: Any) -> None:
        outcomes.append(outcome)

    monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _alert)
    sink = _Sink(dead=0)
    await _settle(sink, TypeError("bug"), QueueTagError("t"))
    assert sink.audited == [QUEUE_TAG_FAILED_ACTION]
    assert outcomes == [queue_tag.UNOPENABLE_NOT_WRITTEN_OUTCOME]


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
    to the claim_ready settle path. Only that path contains an alert error. Every other caller gets origin/main's report, which has no try around the alert step,
    so any error there propagates, after the audit row was attempted."""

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
    ``settle_unsettled_claim``, so those callers behave as on origin/main. A ``**kwargs`` call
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
    raises a KeyError is named on an ERROR line and the claim returns the healthy row. The settle
    runs with no exception being handled, so nothing it raises carries the claim's error."""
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

        async def _dead_letter_unopenable(*_a: Any) -> None:
            raise TypeError("SYNTH-DRIVER-TEXT")

        def _broken_alert(*_a: Any, **_kw: Any) -> None:
            raise KeyError("SYNTH-ALERT-TEXT")

        handling: list[BaseException | None] = []
        settle = queue_tag.settle_unsettled_claim

        async def _spy(*a: Any, **kw: Any) -> None:
            handling.append(sys.exception())
            await settle(*a, **kw)

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "_dead_letter_unopenable", _dead_letter_unopenable)
        monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _broken_alert)
        monkeypatch.setattr(store_module, "settle_unsettled_claim", _spy)
        caplog.set_level(logging.ERROR)

        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        assert handling == [None]
        rows = list(await store.outbox_for(bad))
        assert [str(r["status"]) for r in rows] == [OutboxStatus.DEAD.value]
        messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
        assert any("could not report the tag failure" in m and "KeyError" in m for m in messages)
        assert not any("SYNTH" in m for m in messages), messages
    finally:
        await store.close()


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

    async def _dead_letter_unopenable(*_a: Any) -> None:
        raise TypeError("dead_letter_now() got an unexpected keyword argument")

    marked_at: list[float | None] = []

    async def mark_failed(
        outbox_id: str, _error: str, retry: RetryPolicy, now: float | None = None
    ) -> Any:
        assert retry.max_attempts == 0
        marked.append(outbox_id)
        marked_at.append(now)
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

        async def _dead_letter_unopenable(*_a: Any) -> None:
            raise TypeError("SYNTH")

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "_dead_letter_unopenable", _dead_letter_unopenable)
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

        async def _dead_letter_unopenable(*_a: Any) -> None:
            raise TypeError("SYNTH")

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "_dead_letter_unopenable", _dead_letter_unopenable)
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
        assert alerted == [queue_tag.UNOPENABLE_NOT_WRITTEN_OUTCOME]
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
        "could not report the tag failure" in r.getMessage() and "CipherError" in r.getMessage()
        for r in caplog.records
    )


_REASON = "payload could not be opened ({open}); its handling raised {name}"


async def test_the_fallback_reason_names_only_the_two_error_types() -> None:
    """Hold item 3: the reason names the open's error type and the handling error's type, and
    claims nothing about which step of the handling raised."""
    sink = _Sink()
    await _settle(sink, AttributeError("SYNTH"), QueueTagError("t"))
    assert sink.reasons == [_REASON.format(open="QueueTagError", name="AttributeError")]


@pytest.mark.parametrize(
    "where", ["dead-letter-write", "before-the-write", "set-aside", "fault-report"]
)
async def test_sqlite_the_fallback_dead_event_reason_is_true_in_each_case(
    where: str, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hold item 3, one case per step of the claim's handling that can raise an engine error and
    leave the row for the fallback to write DEAD: the dead-letter write itself, the step before
    it, the set-aside after a failed write, and the tag-failure report after a failed write. Each
    dead event's reason is the same true text, and none says the write failed."""
    import messagefoundry.store.store as store_module

    store, dest, healthy, bad = await _two_row_store(tmp_path, f"reason-{where}")
    try:
        opener = store._outbox_item_from_row

        async def _open(row: Any) -> Any:
            if row["message_id"] == bad:
                raise QueueTagError("t")
            return await opener(row)

        async def _async_type_error(*_a: Any, **_kw: Any) -> None:
            raise TypeError("SYNTH")

        async def _store_fault(*_a: Any, **_kw: Any) -> None:
            raise OSError("SYNTH")

        def _sync_type_error(*_a: Any, **_kw: Any) -> Any:
            raise TypeError("SYNTH")

        writes: list[str] = []
        dead_letter_now = store.dead_letter_now

        async def _record_write(row_id: str, *a: Any, **kw: Any) -> bool:
            writes.append(row_id)
            return await dead_letter_now(row_id, *a, **kw)

        audited: list[str] = []
        record_audit = store.record_audit

        async def _record_audit(action: str, **kw: Any) -> Any:
            audited.append(action)
            return await record_audit(action, **kw)

        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "record_audit", _record_audit)
        if where == "dead-letter-write":
            monkeypatch.setattr(store, "dead_letter_now", _async_type_error)
        elif where == "before-the-write":
            monkeypatch.setattr(store_module, "is_transient_open_failure", _sync_type_error)
            monkeypatch.setattr(store, "dead_letter_now", _record_write)
        elif where == "set-aside":
            monkeypatch.setattr(store, "dead_letter_now", _store_fault)
            monkeypatch.setattr(store, "_set_aside_claimed", _async_type_error)
        else:
            monkeypatch.setattr(store, "dead_letter_now", _store_fault)
            monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _sync_type_error)

        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        rows = list(await store.outbox_for(bad))
        assert [str(r["status"]) for r in rows] == [OutboxStatus.DEAD.value]
        reasons = [str(e["detail"]) for e in await store.events_for(bad) if e["event"] == "dead"]
        assert len(reasons) == 1, reasons
        assert reasons[0].endswith(_REASON.format(open="QueueTagError", name="TypeError"))
        assert "dead-letter write failed" not in reasons[0]
        assert writes == []
        assert audited == [QUEUE_TAG_FAILED_ACTION]
    finally:
        await store.close()


# --- PR 3462 hold 3: one refusal, one report ----------------------------------------------------


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_the_server_claim_reports_a_set_aside_row_once(backend: str) -> None:
    rows = [{**r, "stage": "outbound"} for r in _rows(["h0", "p0"])]
    stub = _server_stub(backend, rows, {"p0"}, open_error=QueueTagError("t"))
    audited: list[str] = []

    async def _fault(*_a: Any) -> Any:
        audited.append("claim")
        return queue_tag.QueueOpenFault("SYNTH")

    async def _set_aside(*_a: Any) -> None:
        raise TypeError("SYNTH")

    async def _record_audit(action: str, **_kw: Any) -> None:
        audited.append(action)

    stub._dead_letter_unopenable = _fault
    stub._set_aside_claimed = _set_aside
    stub.record_audit = _record_audit
    assert [i.id for i in await _server_claim(backend, stub)] == ["h0"]
    assert stub.marked == ["p0"]
    assert audited == ["claim"]


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_the_server_claim_reports_the_row_after_a_set_aside_row(backend: str) -> None:
    """What the claim reported for one row says nothing about the next: p0's report ran before its
    set-aside raised, and p1's never ran, so the fallback reports p1 and only p1."""
    rows = [{**r, "stage": "outbound"} for r in _rows(["p0", "p1", "h0"])]
    stub = _server_stub(backend, rows, {"p0", "p1"}, open_error=QueueTagError("t"))
    audited: list[str] = []

    async def _fault_then_raise(row: Any, *_a: Any) -> Any:
        if row["id"] == "p1":
            raise TypeError("SYNTH")
        audited.append("claim p0")
        return queue_tag.QueueOpenFault("SYNTH")

    async def _set_aside(*_a: Any) -> None:
        raise TypeError("SYNTH")

    async def _record_audit(action: str, *, detail: str, **_kw: Any) -> None:
        audited.append(f"{action} {json.loads(detail)['queue_row']}")

    stub._dead_letter_unopenable = _fault_then_raise
    stub._set_aside_claimed = _set_aside
    stub.record_audit = _record_audit
    assert [i.id for i in await _server_claim(backend, stub)] == ["h0"]
    assert stub.marked == ["p0", "p1"]
    assert audited == ["claim p0", f"{QUEUE_TAG_FAILED_ACTION} p1"]


async def _audited_rows(store: MessageStore) -> list[str]:
    """The queue row each real tag-failure audit row names, in no particular order."""
    async with store._read() as db:
        cur = await db.execute(
            "SELECT detail FROM audit_log WHERE action=?", (QUEUE_TAG_FAILED_ACTION,)
        )
        details = [str(r["detail"]) for r in await cur.fetchall()]
    assert not any("SYNTH" in d or "MSH" in d for d in details), details
    return [str(json.loads(d)["queue_row"]) for d in details]


async def test_sqlite_the_row_after_a_set_aside_row_is_still_reported(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As on the servers, on a real store. The unordered claim fixes no order, so the two bad rows
    differ by call order: the first one's write faults, its report runs and its set-aside raises;
    the second one's write raises an engine error before any report. Each has one audit row and
    one alert."""
    store, dest, healthy, bad = await _two_row_store(tmp_path, "two-bad")
    try:
        also_bad = await store.enqueue_message(
            channel_id="IB", raw="MSH|c", deliveries=[(dest, "C")], now=3.0
        )
        opener = store._outbox_item_from_row
        calls: list[str] = []

        async def _open(row: Any) -> Any:
            if row["message_id"] in (bad, also_bad):
                raise QueueTagError("t")
            return await opener(row)

        async def _fault_then_raise(row_id: str, *_a: Any, **_kw: Any) -> bool:
            calls.append(row_id)
            if len(calls) == 1:
                raise OSError("SYNTH")
            raise TypeError("SYNTH")

        async def _set_aside(*_a: Any) -> None:
            raise TypeError("SYNTH")

        delivered: list[str] = []
        store._cipher.set_tag_failure_hook(  # type: ignore[attr-defined]
            lambda _table, reason: delivered.append(reason)
        )
        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(store, "dead_letter_now", _fault_then_raise)
        monkeypatch.setattr(store, "_set_aside_claimed", _set_aside)

        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        assert len(calls) == 2
        refs = [row_id[:12] for row_id in calls]
        assert sorted(await _audited_rows(store)) == sorted(refs)
        assert len(delivered) == 2, delivered
        assert refs[0] in delivered[0] and refs[1] in delivered[1]
    finally:
        await store.close()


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


@pytest.mark.parametrize(
    ("case", "broken_alerts", "outcomes"),
    [
        # B: the write faults, the full report runs, and then the set-aside raises.
        ("write-faults", 0, [queue_tag.UNOPENABLE_WRITE_FAILED_OUTCOME]),
        ("write-commits-then-faults", 0, [queue_tag.UNOPENABLE_WRITE_FAILED_OUTCOME]),
        # C: the write faults, and the report's alert raises after its audit row. Only the alert
        # is tried again, so the DEAD row gets one if that second try works.
        ("write-faults", 1, ["was dead-lettered"]),
        ("write-faults", 2, []),
        # H: the write lands, the report's alert raises, and then the fallback raises.
        ("fallback-raises", 1, [queue_tag.UNOPENABLE_WRITE_FAILED_OUTCOME]),
        ("fallback-raises", 2, []),
    ],
    ids=["B", "B-committed", "C-alert-recovers", "C", "H-alert-recovers", "H"],
)
async def test_sqlite_one_refusal_is_audited_once_and_alerted_at_most_once(
    case: str,
    broken_alerts: int,
    outcomes: list[str],
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Real audit rows and delivered alerts on a real store, where the claim's own report ran
    before the fallback did. ``broken_alerts`` is how many alert steps raise an engine error. The
    row is DEAD and the healthy row is returned in every case, and no text of an injected error,
    and no body, reaches a log line, an audit row or an alert."""
    store, dest, healthy, bad = await _two_row_store(tmp_path, "once")
    try:
        opener = store._outbox_item_from_row
        dead_letter_now = store.dead_letter_now

        async def _open(row: Any) -> Any:
            if row["message_id"] == bad:
                raise QueueTagError("t")
            return await opener(row)

        async def _store_fault(*_a: Any, **_kw: Any) -> Any:
            raise OSError("SYNTH")

        async def _commit_then_fault(*a: Any, **kw: Any) -> Any:
            await dead_letter_now(*a, **kw)
            raise OSError("SYNTH")

        async def _type_error(*_a: Any, **_kw: Any) -> Any:
            raise TypeError("SYNTH")

        alert = queue_tag.alert_queue_tag_failure
        tried: list[str] = []

        def _alert(*a: Any, outcome: str, **kw: Any) -> None:
            tried.append(outcome)
            if len(tried) <= broken_alerts:
                raise TypeError("SYNTH")
            alert(*a, outcome=outcome, **kw)

        delivered: list[str] = []
        store._cipher.set_tag_failure_hook(  # type: ignore[attr-defined]
            lambda _table, reason: delivered.append(reason)
        )
        monkeypatch.setattr(store, "_outbox_item_from_row", _open)
        monkeypatch.setattr(queue_tag, "alert_queue_tag_failure", _alert)
        if case == "fallback-raises":
            monkeypatch.setattr(store, "mark_failed", _type_error)
        else:
            write = _store_fault if case == "write-faults" else _commit_then_fault
            monkeypatch.setattr(store, "dead_letter_now", write)
            if not broken_alerts:
                monkeypatch.setattr(store, "_set_aside_claimed", _type_error)
        caplog.set_level(logging.DEBUG, logger="messagefoundry")

        items = await store.claim_ready(10, now=10.0, destination_name=dest)
        assert [i.message_id for i in items] == [healthy]
        rows = list(await store.outbox_for(bad))
        assert [str(r["status"]) for r in rows] == [OutboxStatus.DEAD.value]
        ref = str(rows[0]["id"])[:12]
        assert await _audited_rows(store) == [ref]
        assert len(delivered) == len(outcomes), delivered
        for reason, outcome in zip(delivered, outcomes, strict=True):
            assert outcome in reason and ref in reason
        logged = [r.getMessage() for r in caplog.records]
        assert not any("SYNTH" in m or "MSH" in m for m in [*logged, *delivered]), logged
    finally:
        await store.close()
