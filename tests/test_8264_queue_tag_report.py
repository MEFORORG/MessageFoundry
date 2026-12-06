# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Queue-tag reports after engine PR 3103 (BACKLOG #8264).

Each refusal cause alerts under its own ``integrity_drift`` subject, so a wave of one cause cannot
start the notifier's per-subject cooldown for another, and only a failed tag pages under
``queue-tag``. The report also keeps its alert through a cancelled audit write, names an
unrecognised stage by a fixed word rather than the stored text, and never raises for a cause
outside :data:`QUEUE_TAG_CAUSES`. Synthetic data only.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, get_args

import pytest

from messagefoundry.pipeline.alert_sinks import NotifierAlertSink
from messagefoundry.pipeline.alerts import (
    QUEUE_CORRUPT_SUBJECT,
    QUEUE_TAG_SUBJECT,
    alert_cell_tag_failure,
)
from messagefoundry.store import queue_tag
from messagefoundry.store.cipher_cells import _queue_payload_check
from messagefoundry.store.queue_tag import (
    QUEUE_CORRUPT_ALERT_TABLE,
    QUEUE_TAG_CAUSES,
    QUEUE_TAG_COLUMNS,
    CorruptQueueCellError,
    QueueTagCause,
    QueueTagError,
    alert_queue_tag_failure,
    queue_alert_table,
    report_queue_tag_failure,
    unopenable_log_text,
)
from messagefoundry.store.store import Stage


def _row(**changes: Any) -> dict[str, Any]:
    return {
        "id": "row-8264-abcdef",
        "message_id": "msg-8264",
        "stage": "outbound",
        "channel_id": "IB_A",
        "destination_name": "OB_A",
        "handler_name": None,
        "body_ref": None,
        **changes,
    }


def _error(cause: QueueTagCause) -> QueueTagError:
    return CorruptQueueCellError("c") if cause == "corrupt" else QueueTagError("t", cause=cause)


class _Cipher:
    """A stand-in carrying only the tag-failure hook ``alert_queue_tag_failure`` reads."""

    def __init__(self) -> None:
        self.alerts: list[tuple[str, str]] = []

    def report_tag_failure(self, table: str, reason: str) -> None:
        self.alerts.append((table, reason))


class _Subjects:
    def __init__(self) -> None:
        self.names: list[str] = []

    def integrity_drift(self, name: str, *, reason: str, drift_count: int) -> None:
        self.names.append(name)


def test_every_cause_alerts_under_its_own_subject() -> None:
    causes: tuple[QueueTagCause, ...] = get_args(QueueTagCause.__value__)
    assert set(causes) == set(QUEUE_TAG_CAUSES)
    sink = _Subjects()
    for cause in causes:
        cipher = _Cipher()
        alert_queue_tag_failure(cipher, _row(), error=_error(cause), outcome="was dead-lettered")
        assert [table for table, _reason in cipher.alerts] == [queue_alert_table(cause)]
        alert_cell_tag_failure(sink, cipher.alerts[0][0], cipher.alerts[0][1])  # type: ignore[arg-type]
    subjects = dict(zip(causes, sink.names, strict=True))
    # One subject per cause, so no cause's cooldown is another's.
    assert len(set(subjects.values())) == len(causes), subjects
    # Only a failed tag pages as tag drift; the corrupt subject is the one #5884 named.
    assert subjects["tag"] == QUEUE_TAG_SUBJECT
    assert subjects["corrupt"] == QUEUE_CORRUPT_SUBJECT == QUEUE_CORRUPT_ALERT_TABLE
    assert all(name.startswith("queue-") for name in subjects.values())


async def test_a_wave_of_another_cause_does_not_mute_a_tag_drift_page() -> None:
    """R4-2: a Transit ``unknown`` wave, or ``ref-not-delivered``, held back a real drift page,
    because every cause but ``corrupt`` alerted under ``queue-tag``."""

    class _Transport:
        name = "webhook"

        def __init__(self) -> None:
            self.events: list[dict[str, Any]] = []

        async def send(self, event: dict[str, Any], **_kw: Any) -> None:
            self.events.append(event)

    async def _pages(errors: list[QueueTagError]) -> list[str]:
        transport = _Transport()
        sink = NotifierAlertSink([transport], realert_seconds=3600.0)

        class _Hooked:
            def report_tag_failure(self, table: str, reason: str) -> None:
                alert_cell_tag_failure(sink, table, reason)

        for error in errors:
            alert_queue_tag_failure(_Hooked(), _row(), error=error, outcome="was dead-lettered")
        sink.start()
        await asyncio.sleep(0)
        await sink.aclose()
        return [str(event["connection"]) for event in transport.events]

    drift = QueueTagError("t", cause="tag")
    waves: tuple[QueueTagCause, ...] = ("unknown", "ref-not-delivered", "blank")
    for cause in waves:
        pages = await _pages([QueueTagError("w", cause=cause), drift])
        assert pages[-1] == QUEUE_TAG_SUBJECT and len(pages) == 2, (cause, pages)
    # Control: the cooldown is real, so a second drift page inside it is held back.
    assert await _pages([drift, drift]) == [QUEUE_TAG_SUBJECT]


def test_a_cause_outside_the_mapping_is_refused_and_never_breaks_the_alert() -> None:
    """R4-3: a cause outside :data:`QUEUE_TAG_CAUSES` raised ``KeyError`` from an alert whose
    contract is never to raise. It is refused where the error is built, and an error that still
    carries one alerts as ``unknown``."""
    with pytest.raises(ValueError, match="cause"):
        QueueTagError("t", cause="bogus")  # type: ignore[arg-type]
    error = QueueTagError("t")
    error.cause = "bogus"  # type: ignore[assignment]
    cipher = _Cipher()
    alert_queue_tag_failure(cipher, _row(), error=error, outcome="was dead-lettered")
    assert len(cipher.alerts) == 1
    table, reason = cipher.alerts[0]
    assert table == queue_alert_table("unknown") and QUEUE_TAG_CAUSES["unknown"] in reason
    assert unopenable_log_text(error) == "QueueTagError (cause unknown)"  # the WARNINGs agree
    unhashable = QueueTagError("t")
    unhashable.cause = ["x"]  # type: ignore[assignment]
    alert_queue_tag_failure(cipher, _row(), error=unhashable, outcome="was dead-lettered")
    assert cipher.alerts[-1][0] == queue_alert_table("unknown")

    # The audit row names the same cause the alert does (review round 1).
    class _Sink:
        def __init__(self) -> None:
            self.details: list[str] = []

        async def record_audit(self, action: str, *, detail: str | None = None, **_kw: Any) -> None:
            self.details.append(detail or "")

    sink = _Sink()
    asyncio.run(report_queue_tag_failure(sink, _Cipher(), _row(), error=error))
    assert json.loads(sink.details[0])["cause"] == "unknown"


def test_an_unrecognised_stage_is_named_by_a_fixed_word() -> None:
    """Round 1: ``row['stage']`` went into the alert text unvalidated; a database writer chooses
    it. A known stage is named; anything else is named ``unrecognised-stage``. The audit detail
    keeps the value itself, JSON-encoded, as evidence."""
    cipher = _Cipher()
    error = QueueTagError("t", cause="tag")
    for stage in Stage:  # every stage the store writes is named, as a value or a member
        alert_queue_tag_failure(cipher, _row(stage=stage), error=error, outcome="x")
        assert cipher.alerts.pop()[1].startswith(f"a {stage.value} queue row "), stage
    alert_queue_tag_failure(cipher, _row(), error=error, outcome="was dead-lettered")
    alert_queue_tag_failure(
        cipher, _row(stage="SYNTH-INJECTED\r\nline"), error=error, outcome="was dead-lettered"
    )
    assert cipher.alerts[0][1].startswith("a outbound queue row ")
    assert cipher.alerts[1][1].startswith("a unrecognised-stage queue row ")
    assert "SYNTH" not in cipher.alerts[1][1]

    class _Sink:
        def __init__(self) -> None:
            self.details: list[str] = []

        async def record_audit(self, action: str, *, detail: str | None = None, **_kw: Any) -> None:
            self.details.append(detail or "")

    sink = _Sink()
    planted = _row(stage="SYNTH-INJECTED\r\nline")
    asyncio.run(report_queue_tag_failure(sink, _Cipher(), planted, error=error))
    assert json.loads(sink.details[0])["stage"] == "SYNTH-INJECTED\r\nline"
    assert "\r" not in sink.details[0] and "\n" not in sink.details[0]


def test_a_cancelled_audit_write_still_raises_the_alert() -> None:
    """Round 1: a cancellation in the audit write skipped the alert for a row already
    dead-lettered. The alert is now raised before the audit write, so nothing that ends that
    write can cost it."""

    class _Cancelled:
        async def record_audit(self, action: str, **_kw: Any) -> None:
            raise asyncio.CancelledError

    cipher = _Cipher()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(
            report_queue_tag_failure(
                _Cancelled(), cipher, _row(), error=QueueTagError("t", cause="tag")
            )
        )
    assert [table for table, _reason in cipher.alerts] == [queue_alert_table("tag")]


def test_a_missing_channel_is_not_logged_as_the_audit_writes_failure(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """R4-1: a reader that forgot ``channel_id`` was logged as a failed audit write by class
    alone, so the engine bug behind it could not be found. It is now logged with the frames of
    the bug, reporting still never raises for an already dead-lettered row, and its alert, raised
    before the audit write, still fires (review rounds 1 and 2)."""
    caplog.set_level(logging.DEBUG, logger="messagefoundry.store.queue_tag")

    class _Sink:
        async def record_audit(self, action: str, **_kw: Any) -> None:
            raise AssertionError("not reached")

    row = _row()
    del row["channel_id"]
    cipher = _Cipher()
    asyncio.run(
        report_queue_tag_failure(_Sink(), cipher, row, error=QueueTagError("t", cause="tag"))
    )
    (record,) = [r for r in caplog.records if "could not be written" in r.getMessage()]
    assert "(KeyError, code None)" in record.getMessage()
    assert "Traceback (frames only):" in record.getMessage()
    assert "report_queue_tag_failure" in record.getMessage()
    assert [table for table, _reason in cipher.alerts] == [queue_alert_table("tag")]


def test_an_audit_write_failing_on_an_engine_bug_logs_its_frames(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """R4-1: a programming error in the audit write logged its class only, so its site was lost.
    Its frames are logged, as the tagged-cell path logs them; never its message or its chain."""
    caplog.set_level(logging.DEBUG, logger="messagefoundry.store.queue_tag")

    class _Buggy:
        async def record_audit(self, action: str, **_kw: Any) -> None:
            raise TypeError("SYNTH-BUG-TEXT")

    class _Driver:
        async def record_audit(self, action: str, **_kw: Any) -> None:
            raise OSError("SYNTH-DRIVER-TEXT")

    for sink, frames in ((_Buggy(), True), (_Driver(), False)):
        caplog.clear()
        cipher = _Cipher()
        asyncio.run(report_queue_tag_failure(sink, cipher, _row(), error=QueueTagError("t")))
        assert len(cipher.alerts) == 1
        (record,) = [r for r in caplog.records if "could not be written" in r.getMessage()]
        message = record.getMessage()
        assert ("Traceback (frames only):" in message) is frames, message
        if frames:
            assert "record_audit" in message
        assert "SYNTH" not in message and record.exc_info is None


def test_a_corrupt_cell_says_integrity_like_every_other_refusal() -> None:
    """R4-9: the corrupt cell's message had no ``integrity:`` prefix, which every other
    :class:`QueueTagError` raised by :func:`open_queue_cell` carries."""
    from messagefoundry.store.crypto import AesGcmCipher, generate_key, make_cipher

    cipher = make_cipher(generate_key(), write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    sealed = cipher.encrypt("SYNTH-BODY", aad=queue_tag.queue_row_aad(_row()))
    marker = sealed.rsplit(":", 1)[0]
    # The marker names a held key; five characters of body cannot decode.
    with pytest.raises(CorruptQueueCellError) as corrupt:
        queue_tag.open_queue_cell(cipher, {**_row(), "payload": f"{marker}:AAAAA"})
    assert str(corrupt.value).startswith("integrity: ")


def test_the_rotation_check_names_the_ref_cause() -> None:
    """R4-5: the rotation's duplicate of the reference check raised with no cause, which reads
    ``unknown``; it is the ``ref`` case, on a keyed store."""
    values = [_row(body_ref="a" * 64)[column] for column in QUEUE_TAG_COLUMNS]
    _queue_payload_check("a" * 64, *values)  # control: the reference matches
    with pytest.raises(QueueTagError) as refused:
        _queue_payload_check("b" * 64, *values)
    assert refused.value.cause == "ref"


def test_the_audit_detail_still_names_the_cause() -> None:
    class _Sink:
        def __init__(self) -> None:
            self.details: list[str] = []

        async def record_audit(self, action: str, *, detail: str | None = None, **_kw: Any) -> None:
            self.details.append(detail or "")

    sink = _Sink()
    asyncio.run(
        report_queue_tag_failure(sink, _Cipher(), _row(), error=QueueTagError("t", cause="blank"))
    )
    assert json.loads(sink.details[0]) == {
        "cause": "blank",
        "queue_row": "row-8264-abc",
        "stage": "outbound",
    }
