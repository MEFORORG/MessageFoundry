# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A failing queue-tag alert cannot skip the audit row (BACKLOG #8264, engine PR 3656 hold).

:func:`report_queue_tag_failure` raises the alert before it writes the
``integrity.queue_tag_failed`` audit row. An alert side that raises, a tag-failure hook or a
logging filter, must neither skip that row nor raise out of the report. Synthetic data only.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import pytest

from messagefoundry.store.queue_tag import (
    QUEUE_TAG_FAILED_ACTION,
    QueueTagError,
    report_queue_tag_failure,
)

_LOGGER = "messagefoundry.store.queue_tag"


def _row() -> dict[str, Any]:
    return {
        "id": "row-qtaf-abcdef",
        "message_id": "msg-qtaf",
        "stage": "outbound",
        "channel_id": "IB_A",
        "destination_name": "OB_A",
        "handler_name": None,
        "body_ref": None,
    }


class _RaisingCipher:
    """A tag-failure hook that raises, as a broken notifier could."""

    def report_tag_failure(self, table: str, reason: str) -> None:
        raise RuntimeError("SYNTH-ALERT-TEXT")


class _RecordingCipher:
    def __init__(self) -> None:
        self.alerts: list[tuple[str, str]] = []

    def report_tag_failure(self, table: str, reason: str) -> None:
        self.alerts.append((table, reason))


class _Sink:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str | None, str | None]] = []

    async def record_audit(
        self,
        action: str,
        *,
        channel_id: str | None = None,
        detail: str | None = None,
        **_kw: Any,
    ) -> None:
        self.rows.append((action, channel_id, detail))


def _alert_failures(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if "the alert for queue row" in r.getMessage()]


def test_a_raising_alert_hook_still_writes_the_audit_row(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger=_LOGGER)
    sink = _Sink()
    asyncio.run(
        report_queue_tag_failure(
            sink, _RaisingCipher(), _row(), error=QueueTagError("t", cause="tag")
        )
    )
    assert len(sink.rows) == 1
    action, channel_id, detail = sink.rows[0]
    assert action == QUEUE_TAG_FAILED_ACTION
    assert channel_id == "IB_A"
    assert json.loads(detail or "") == {
        "cause": "tag",
        "queue_row": "row-qtaf-abc",
        "stage": "outbound",
    }
    # The alert's failure is logged, by class, without the error's text or traceback.
    (failure,) = _alert_failures(caplog)
    message = failure.getMessage()
    assert "(RuntimeError, code None)" in message
    assert "SYNTH" not in message and failure.exc_info is None


class _RaiseOnWarning(logging.Filter):
    """A logging filter that breaks the alert's own WARNING, the other alert side that can raise."""

    def __init__(self) -> None:
        super().__init__()
        self.fired = 0

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno == logging.WARNING:
            self.fired += 1
            raise RuntimeError("SYNTH-FILTER-TEXT")
        return True


def test_a_raising_logging_filter_still_writes_the_audit_row(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger=_LOGGER)
    logger = logging.getLogger(_LOGGER)
    broken = _RaiseOnWarning()
    cipher = _RecordingCipher()
    sink = _Sink()
    logger.addFilter(broken)
    try:
        asyncio.run(
            report_queue_tag_failure(sink, cipher, _row(), error=QueueTagError("t", cause="tag"))
        )
    finally:
        logger.removeFilter(broken)
    # The filter, not the hook, is what failed: it fired, and the hook was never reached.
    assert broken.fired == 1 and cipher.alerts == []
    assert [action for action, _channel, _detail in sink.rows] == [QUEUE_TAG_FAILED_ACTION]
    (failure,) = _alert_failures(caplog)
    assert "(RuntimeError, code None)" in failure.getMessage()


class _SynthAbort(BaseException):
    """A BaseException that is not an Exception, as KeyboardInterrupt or SystemExit would be."""


class _AbortingCipher:
    """A tag-failure hook that raises a BaseException, which the report must not swallow."""

    def report_tag_failure(self, table: str, reason: str) -> None:
        raise _SynthAbort


def test_a_base_exception_from_the_alert_still_writes_the_audit_row_and_propagates() -> None:
    sink = _Sink()
    with pytest.raises(_SynthAbort):
        asyncio.run(
            report_queue_tag_failure(
                sink, _AbortingCipher(), _row(), error=QueueTagError("t", cause="tag")
            )
        )
    # The audit row is written before the BaseException leaves the report (engine PR 3656
    # second hold), as origin/main wrote it.
    assert [action for action, _channel, _detail in sink.rows] == [QUEUE_TAG_FAILED_ACTION]
