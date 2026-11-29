# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5907 step 1: each alert transport drains its own bounded queue.

Events were handled one at a time, each waiting for every transport it went to, so a hung
transport held every later alert from a healthy one (head-of-line). Each transport now has its own
queue and task; a full one refuses the alert for that transport only, counted and logged."""

from __future__ import annotations

import asyncio
import gc
from typing import Any

import pytest

from messagefoundry.pipeline.alert_sinks import NotifierAlertSink, _textless


class _Recording:
    def __init__(self, name: str) -> None:
        self.name = name
        self.events: list[dict[str, Any]] = []
        self.arrived = asyncio.Event()

    async def send(self, event: dict[str, Any], **_kw: Any) -> None:
        self.events.append(event)
        self.arrived.set()


class _Hung:
    def __init__(self, name: str) -> None:
        self.name = name
        self.entered = asyncio.Event()
        self.cancelled = 0

    async def send(self, event: dict[str, Any], **_kw: Any) -> None:
        self.entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self.cancelled += 1
            raise


async def _wait_for(predicate: Any, timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.01)


async def test_a_hung_transport_does_not_hold_later_alerts_from_a_healthy_one() -> None:
    """The red on main: the second alert never reached the healthy transport while the hung one
    held the first."""
    hung, good = _Hung("webhook"), _Recording("email")
    sink = NotifierAlertSink([hung, good])
    sink.start()
    try:
        sink.connection_stopped("OB_ONE", detail="probe")
        sink.connection_stopped("OB_TWO", detail="probe")
        sink.connection_stopped("OB_THREE", detail="probe")
        await asyncio.wait_for(hung.entered.wait(), 5.0)
        await _wait_for(lambda: len(good.events) == 3)
        assert [e["connection"] for e in good.events] == ["OB_ONE", "OB_TWO", "OB_THREE"]
        assert hung.cancelled == 0  # the control: the hung send is still waiting
        assert sink.undelivered == 0  # each reached a transport that took it
    finally:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(sink.aclose(), 0.2)
    assert hung.cancelled == 1
    assert sink.sends_cut == 1


async def test_a_full_transport_queue_drops_visibly_and_only_for_that_transport(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A transport whose queue is full refuses the alert for itself alone: counted in
    transport_dropped, logged as a WARNING naming the transport, never the alert's free text,
    and the healthy transport still gets every alert."""
    hung, good = _Hung("webhook"), _Recording("email")
    sink = NotifierAlertSink([hung, good], lane_max_queue=2)
    sink.start()
    try:
        sink.connection_stopped("OB_FIRST", detail="probe")
        await asyncio.wait_for(hung.entered.wait(), 5.0)  # the hung lane holds the first
        for n in range(5):  # two fill the hung lane's queue, three overflow it
            sink.connection_stopped(f"OB_N{n}", detail="SECRET-DETAIL")
            # One at a time, so the healthy transport's queue of two never fills.
            await _wait_for(lambda n=n: len(good.events) == n + 2)
        assert sink.transport_dropped == {"webhook": 3, "email": 0}
        drops = [
            r for r in caplog.records if "alert transport webhook queue full" in r.getMessage()
        ]
        assert len(drops) == 3, caplog.text
        assert all(r.levelname == "WARNING" for r in drops)
        assert all("SECRET-DETAIL" not in r.getMessage() for r in drops)
        assert "(3 dropped on it)" in drops[-1].getMessage()
        assert sink.undelivered == 0  # the healthy transport took each one
    finally:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(sink.aclose(), 0.2)
    # The two still queued for the hung transport at the cut are named as a count.
    left = [
        r for r in caplog.records if "still queued for alert transport webhook" in r.getMessage()
    ]
    assert len(left) == 1 and left[0].getMessage().startswith("2 alert(s)"), caplog.text


async def test_alerts_only_one_hung_transport_held_stay_counted_undelivered(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An alert sent only to the hung transport, by a rule naming it, is neither delivered nor
    dropped silently: the cut close counts what was queued, and undelivered keeps every one."""
    hung, good = _Hung("webhook"), _Recording("email")
    sink = NotifierAlertSink([hung, good])
    sink.start()
    for n in range(3):
        sink._emit(
            {"type": "connection_stopped", "connection": f"OB_H{n}", "_transports": ["webhook"]}
        )
    await asyncio.wait_for(hung.entered.wait(), 5.0)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(sink.aclose(), 0.2)
    assert not good.events
    assert sink.undelivered == 3
    assert "2 alert(s) still queued for alert transport webhook" in caplog.text


async def test_a_clean_close_drains_every_transport_queue() -> None:
    """The ordinary close still delivers everything queued, on every transport, in order."""
    a, b = _Recording("webhook"), _Recording("email")
    sink = NotifierAlertSink([a, b])
    sink.start()
    for n in range(4):
        sink.connection_stopped(f"OB_C{n}", detail="probe")
    await asyncio.wait_for(sink.aclose(), 5.0)
    expected = [f"OB_C{n}" for n in range(4)]
    assert [e["connection"] for e in a.events] == expected
    assert [e["connection"] for e in b.events] == expected
    assert sink.undelivered == 0
    assert all(lane.task is None for lane in sink._lanes)


def test_a_lane_bound_below_one_is_refused() -> None:
    """asyncio.Queue reads a bound of 0 or less as none, which would undo the transport bound."""
    with pytest.raises(ValueError, match="lane_max_queue"):
        NotifierAlertSink([_Recording("email")], lane_max_queue=0)


class _Escape(BaseException):
    """A BaseException that is not an Exception, so deliver's own handlers let it out."""


async def test_a_send_that_lets_a_base_exception_out_does_not_end_its_lane(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """One alert whose send let a non-Exception BaseException out used to end that transport's
    task for good, and the close then failed and cut the healthy transport mid-queue. The escape
    is logged by type, the lane goes on, and the close delivers everything to both."""

    class _EscapesOnce(_Recording):
        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            if event["connection"] == "OB_E0":
                raise _Escape("SECRET-TEXT")
            await super().send(event, **kw)

    odd, good = _EscapesOnce("webhook"), _Recording("email")
    sink = NotifierAlertSink([odd, good])
    sink.start()
    for n in range(4):
        sink.connection_stopped(f"OB_E{n}", detail="probe")
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert [e["connection"] for e in odd.events] == ["OB_E1", "OB_E2", "OB_E3"]
    assert [e["connection"] for e in good.events] == [f"OB_E{n}" for n in range(4)]
    assert "ended with _Escape; its queue goes on" in caplog.text
    assert "SECRET-TEXT" not in caplog.text
    assert "still queued" not in caplog.text


async def test_a_lane_cancelled_elsewhere_does_not_fail_the_close_or_cut_its_siblings(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A transport's task cancelled from elsewhere is logged and its queued alerts are counted.
    The close drains the healthy transport in full before it raises the cancel, as a close does
    for a cancelled shared drain."""
    hung, good = _Hung("webhook"), _Recording("email")
    sink = NotifierAlertSink([hung, good])
    sink.start()
    sink.connection_stopped("OB_X0", detail="probe")
    sink.connection_stopped("OB_X1", detail="probe")
    await asyncio.wait_for(hung.entered.wait(), 5.0)
    lane = sink._lanes[0].task
    assert lane is not None
    lane.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(sink.aclose(), 5.0)  # raises the cancel, and does not hang
    assert [e["connection"] for e in good.events] == ["OB_X0", "OB_X1"]
    assert "alert transport webhook's queue task ended cancelled" in caplog.text
    assert "1 alert(s) still queued for alert transport webhook were not sent" in caplog.text
    assert sink.undelivered == 0


async def test_an_alert_emitted_after_the_shared_drain_ended_is_counted(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An emit landing while the close waits on a transport, after the shared drain took its
    sentinel, is never sent; it is counted in a WARNING rather than left on the queue unseen."""
    release = asyncio.Event()

    class _Slow(_Recording):
        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            await release.wait()
            await super().send(event, **kw)

    slow = _Slow("email")
    sink = NotifierAlertSink([slow])
    sink.start()
    drain = sink._task
    assert drain is not None
    sink.connection_stopped("OB_L0", detail="probe")
    close = asyncio.create_task(sink.aclose())
    try:
        await _wait_for(drain.done)
        sink.connection_stopped("OB_L1", detail="probe")  # after the shared drain ended
    finally:
        release.set()  # whatever failed, so the close is not left waiting on the send
    await asyncio.wait_for(close, 5.0)
    assert [e["connection"] for e in slow.events] == ["OB_L0"]
    assert "1 alert(s) still on the alert notifier's queue were not sent" in caplog.text
    assert sink.undelivered == 1


async def test_a_cancel_of_the_shared_drain_reaches_each_transport_and_counts_what_is_left(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The shared drain cancelled from elsewhere cuts each transport's running send and counts
    what was still queued, as a cancel of the drain did when it ran the sends itself."""
    hung, good = _Hung("webhook"), _Recording("email")
    sink = NotifierAlertSink([hung, good])
    sink.start()
    drain = sink._task
    assert drain is not None
    try:
        sink.connection_stopped("OB_D0", detail="probe")
        sink.connection_stopped("OB_D1", detail="probe")
        await asyncio.wait_for(hung.entered.wait(), 5.0)
        await _wait_for(lambda: len(good.events) == 2)
        drain.cancel()
        await asyncio.wait_for(asyncio.gather(drain, return_exceptions=True), 5.0)
        assert drain.cancelled()
        assert hung.cancelled == 1
        assert sink.sends_cut == 1
        assert all(lane.task is None for lane in sink._lanes)
        assert "1 alert(s) still queued for alert transport webhook were not sent" in caplog.text
    finally:
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(sink.aclose(), 5.0)  # the cancelled drain's own cancel


async def test_an_alert_for_a_transport_whose_task_ended_is_dropped_visibly(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A transport whose queue task was cancelled from elsewhere drains nothing, so an alert for it
    is dropped and logged at once rather than queued where nothing would send it."""
    a, good = _Recording("webhook"), _Recording("email")
    sink = NotifierAlertSink([a, good])
    sink.start()
    lane = sink._lanes[0].task
    assert lane is not None
    lane.cancel()
    await asyncio.gather(lane, return_exceptions=True)
    sink.connection_stopped("OB_G0", detail="probe")
    await _wait_for(lambda: len(good.events) == 1)
    assert sink.transport_dropped == {"webhook": 1, "email": 0}
    assert "alert transport webhook queue task has ended; dropping" in caplog.text
    assert sink._lanes[0].queue.empty()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(sink.aclose(), 5.0)


async def test_a_close_of_a_sink_never_started_keeps_its_queue_for_a_later_start() -> None:
    """A close before start() leaves what was emitted queued, so a later start() still sends it."""
    good = _Recording("email")
    sink = NotifierAlertSink([good])
    sink.connection_stopped("OB_N0", detail="probe")
    await sink.aclose()
    sink.start()
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert [e["connection"] for e in good.events] == ["OB_N0"]
    assert sink.undelivered == 0


async def test_a_start_after_the_shared_drain_was_cancelled_elsewhere_restarts_it() -> None:
    """The red at 18b6d0b4c21: start() restarted only the transport tasks, so an alert emitted
    after the shared drain was cancelled from elsewhere sat on the shared queue unsent."""
    good = _Recording("email")
    sink = NotifierAlertSink([good])
    sink.start()
    drain = sink._task
    assert drain is not None
    drain.cancel()
    await asyncio.gather(drain, return_exceptions=True)
    sink.start()
    assert sink._task is not None and sink._task is not drain
    sink.connection_stopped("OB_R0", detail="probe")
    await _wait_for(lambda: len(good.events) == 1)
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert [e["connection"] for e in good.events] == ["OB_R0"]
    assert sink.undelivered == 0


async def test_a_start_after_a_transport_task_was_cancelled_elsewhere_restarts_it() -> None:
    """start() restarts a transport task that ended, not only one never started, so that
    transport's alerts are sent again rather than dropped."""
    a, good = _Recording("webhook"), _Recording("email")
    sink = NotifierAlertSink([a, good])
    sink.start()
    lane = sink._lanes[0].task
    assert lane is not None
    lane.cancel()
    await asyncio.gather(lane, return_exceptions=True)
    sink.start()
    sink.connection_stopped("OB_T0", detail="probe")
    await _wait_for(lambda: len(a.events) == 1 and len(good.events) == 1)
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert sink.transport_dropped == {"webhook": 0, "email": 0}


async def test_a_start_during_a_close_fails_loudly() -> None:
    """The red at 18b6d0b4c21: a start() while the close waited on a transport started a fresh
    shared drain, and the alerts it routed were taken by the close or left on a transport queue
    no task drained. The start now raises, and the close still delivers what it held."""
    release = asyncio.Event()

    class _Slow(_Recording):
        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            await release.wait()
            await super().send(event, **kw)

    slow = _Slow("email")
    sink = NotifierAlertSink([slow])
    sink.start()
    drain = sink._task
    assert drain is not None
    sink.connection_stopped("OB_S0", detail="probe")
    close = asyncio.create_task(sink.aclose())
    try:
        await _wait_for(drain.done)  # the close is waiting on the transport now
        with pytest.raises(RuntimeError, match="aclose"):
            sink.start()
        assert sink._task is None
    finally:
        release.set()  # whatever failed, so the close ends and is awaited here
        await asyncio.wait_for(close, 5.0)
    assert [e["connection"] for e in slow.events] == ["OB_S0"]
    sink.start()  # once the close has ended, a start works again
    sink.connection_stopped("OB_S1", detail="probe")
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert [e["connection"] for e in slow.events] == ["OB_S0", "OB_S1"]


async def test_a_close_raises_a_transport_task_exception_without_its_text(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The red at 18b6d0b4c21: the close re-raised the exception a transport task ended with,
    text and all, and that text can carry alert content (CLAUDE.md section 9). It is logged by
    type and raised as a fresh exception with no text and no chain."""
    good = _Recording("email")
    sink = NotifierAlertSink([good])

    async def _boom(transport: Any, item: Any) -> None:
        raise ValueError("SECRET-PATIENT-TEXT")

    sink._send = _boom  # type: ignore[method-assign]
    sink.start()
    sink.connection_stopped("OB_B0", detail="probe")
    with pytest.raises(RuntimeError) as raised:
        await asyncio.wait_for(sink.aclose(), 5.0)
    exc = raised.value
    assert "SECRET-PATIENT-TEXT" not in str(exc)
    assert "ValueError" in str(exc)
    assert exc.__cause__ is None and exc.__context__ is None
    assert "alert transport email's queue task ended with ValueError" in caplog.text
    assert "SECRET-PATIENT-TEXT" not in caplog.text


async def test_a_start_over_a_task_that_ended_with_an_exception_logs_its_type_only(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """start() reads the ended task's exception before replacing it, so asyncio never logs it as
    unretrieved with its text and traceback; the sink logs its type only."""
    good = _Recording("email")
    sink = NotifierAlertSink([good])
    real_send = sink._send

    async def _boom(transport: Any, item: Any) -> None:
        raise ValueError("SECRET-PATIENT-TEXT")

    sink._send = _boom  # type: ignore[method-assign]
    sink.start()
    sink.connection_stopped("OB_X0", detail="probe")
    old = sink._lanes[0].task
    assert old is not None
    await asyncio.wait([old])
    sink._send = real_send  # type: ignore[method-assign]
    sink.start()
    del old
    gc.collect()
    sink.connection_stopped("OB_X1", detail="probe")
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert [e["connection"] for e in good.events] == ["OB_X1"]
    assert "alert transport email's queue task had ended with ValueError" in caplog.text
    assert "never retrieved" not in caplog.text
    assert "SECRET-PATIENT-TEXT" not in caplog.text


async def test_a_start_while_a_cancelled_drain_cuts_its_transports_fails_loudly() -> None:
    """A start() in the cancelled drain's cut window would make transport tasks the dying drain
    never cuts; it raises instead, and a start once the drain has ended works."""
    release = asyncio.Event()

    class _Stubborn(_Hung):
        async def send(self, event: dict[str, Any], **_kw: Any) -> None:
            self.entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await release.wait()  # holds the drain's cut open until released

    stubborn = _Stubborn("webhook")
    sink = NotifierAlertSink([stubborn])
    sink.start()
    drain = sink._task
    assert drain is not None
    sink.connection_stopped("OB_C0", detail="probe")
    await asyncio.wait_for(stubborn.entered.wait(), 5.0)
    drain.cancel()
    try:
        await _wait_for(lambda: sink._drain_cutting)
        with pytest.raises(RuntimeError, match="cancelled drain"):
            sink.start()
    finally:
        release.set()
    await asyncio.wait_for(asyncio.gather(drain, return_exceptions=True), 5.0)
    sink.start()
    assert sink._task is not None and sink._task is not drain
    await asyncio.wait_for(sink.aclose(), 5.0)


def test_textless_keeps_a_clean_system_exit_clean() -> None:
    """sys.exit() means status 0; the textless copy must not turn it into a failure."""
    assert _textless(SystemExit()).code is None  # type: ignore[attr-defined]
    assert _textless(SystemExit(3)).code == 3  # type: ignore[attr-defined]
    assert _textless(SystemExit("SECRET-TEXT")).code == 1  # type: ignore[attr-defined]
    assert isinstance(_textless(KeyboardInterrupt("x")), KeyboardInterrupt)
    assert "SECRET" not in str(_textless(ValueError("SECRET")))
