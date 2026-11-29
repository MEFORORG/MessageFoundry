# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5907 step 1: each alert transport drains its own bounded queue.

Events were handled one at a time, each waiting for every transport it went to, so a hung
transport held every later alert from a healthy one (head-of-line). Each transport now has its own
queue and task, with no shared drain in front of them.

The lifecycle tests use only the sink's public surface (plus ``_dispatch_control``), so each runs
unchanged against origin/main: what main delivers, keeps queued or cancels at start, close and a
cancelled close, the head must too. Only the head-of-line tests are red there."""

from __future__ import annotations

import asyncio
import gc
import logging
from typing import Any

import pytest

import messagefoundry.api.app as appmod
from messagefoundry.pipeline.alert_sinks import NotifierAlertSink


class _Recording:
    def __init__(self, name: str) -> None:
        self.name = name
        self.events: list[dict[str, Any]] = []

    async def send(self, event: dict[str, Any], **_kw: Any) -> None:
        self.events.append(event)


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


class _Gated(_Recording):
    """Sends only once released, so a close can be caught while it waits."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.release = asyncio.Event()
        self.entered = asyncio.Event()

    async def send(self, event: dict[str, Any], **kw: Any) -> None:
        self.entered.set()
        await self.release.wait()
        await super().send(event, **kw)


async def _wait_for(predicate: Any, timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.01)


def _names(t: _Recording) -> list[str]:
    return [e["connection"] for e in t.events]


# --- head-of-line: red on origin/main ------------------------------------------------------------


async def test_a_hung_transport_does_not_hold_later_alerts_from_a_healthy_one() -> None:
    """RED on origin/main: the second alert never reached the healthy transport while the hung one
    held the first."""
    hung, good = _Hung("webhook"), _Recording("email")
    sink = NotifierAlertSink([hung, good])
    sink.start()
    try:
        for n in ("OB_ONE", "OB_TWO", "OB_THREE"):
            sink.connection_stopped(n, detail="probe")
        await asyncio.wait_for(hung.entered.wait(), 5.0)
        await _wait_for(lambda: len(good.events) == 3)
        assert _names(good) == ["OB_ONE", "OB_TWO", "OB_THREE"]
        assert hung.cancelled == 0  # the control: the hung send is still waiting
        assert sink.undelivered == 0  # each reached a transport that took it
    finally:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(sink.aclose(), 0.2)
    assert hung.cancelled == 1
    assert sink.sends_cut == 1


async def test_a_full_transport_queue_drops_only_for_that_transport(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A transport whose queue is full refuses the alert for itself alone: counted in
    transport_dropped, logged as a WARNING naming the transport and the event type and connection, never the
    alert's free text, and the healthy transport still gets every alert."""
    hung, good = _Hung("webhook"), _Recording("email")
    sink = NotifierAlertSink([hung, good], max_queue=2)
    sink.start()
    try:
        sink.connection_stopped("OB_FIRST", detail="probe")
        await asyncio.wait_for(hung.entered.wait(), 5.0)  # the hung transport holds the first
        for n in range(5):  # two fill the hung transport's queue, three overflow it
            sink.connection_stopped(f"OB_N{n}", detail="SECRET-DETAIL")
            await _wait_for(lambda n=n: len(good.events) == n + 2)
        assert sink.transport_dropped == {"webhook": 3, "email": 0}
        drops = [
            r for r in caplog.records if "alert transport webhook queue full" in r.getMessage()
        ]
        assert len(drops) == 3, caplog.text
        assert all(r.levelname == "WARNING" for r in drops)
        assert all("SECRET" not in r.getMessage() for r in drops)
        assert "connection_stopped" in drops[-1].getMessage()
        assert "(3 dropped on it)" in drops[-1].getMessage()
        assert sink.undelivered == 0  # the healthy transport took each one
    finally:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(sink.aclose(), 0.2)


async def test_an_alert_every_queue_refused_is_not_counted_undelivered() -> None:
    """An alert no transport's queue took is dropped, as main dropped one its full queue refused:
    it is not counted in undelivered."""
    hung = _Hung("webhook")
    sink = NotifierAlertSink([hung], max_queue=1)
    sink.start()
    try:
        sink.connection_stopped("OB_A", detail="probe")
        await asyncio.wait_for(hung.entered.wait(), 5.0)
        sink.connection_stopped("OB_B", detail="probe")  # fills the queue
        sink.connection_stopped("OB_C", detail="probe")  # refused
        assert sink.transport_dropped == {"webhook": 1}
        assert sink.undelivered == 2
    finally:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(sink.aclose(), 0.2)


async def test_alerts_only_the_hung_transport_held_stay_counted_undelivered() -> None:
    """An alert sent only to the hung transport, by a rule naming it, is neither delivered nor
    dropped silently: undelivered keeps every one after the cut close."""
    hung, good = _Hung("webhook"), _Recording("email")
    sink = NotifierAlertSink([hung, good])
    sink.start()
    for n in range(3):
        sink._fan_out(
            {"type": "connection_stopped", "connection": f"OB_H{n}"},
            targets=["webhook"],
            recipients=None,
            context={},
        )
    await asyncio.wait_for(hung.entered.wait(), 5.0)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(sink.aclose(), 0.2)
    assert not good.events
    assert sink.undelivered == 3


def test_a_queue_bound_below_one_is_refused() -> None:
    """asyncio.Queue reads a bound of 0 or less as none, which would undo the transport bound."""
    with pytest.raises(ValueError, match="max_queue"):
        NotifierAlertSink([_Recording("email")], max_queue=0)


# --- lifecycle differential: each holds on origin/main too ---------------------------------------


async def test_a_clean_close_drains_every_transport_in_order() -> None:
    a, b = _Recording("webhook"), _Recording("email")
    sink = NotifierAlertSink([a, b])
    sink.start()
    for n in range(4):
        sink.connection_stopped(f"OB_C{n}", detail="probe")
    await asyncio.wait_for(sink.aclose(), 5.0)
    expected = [f"OB_C{n}" for n in range(4)]
    assert _names(a) == expected and _names(b) == expected
    assert sink.undelivered == 0


async def test_an_alert_emitted_before_start_is_kept_by_a_close_and_sent_after_a_start() -> None:
    """A close before start() leaves what was emitted queued; a later start sends it."""
    good = _Recording("email")
    sink = NotifierAlertSink([good])
    sink.connection_stopped("OB_N0", detail="probe")
    await sink.aclose()
    assert not good.events and sink.undelivered == 1
    sink.start()
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert _names(good) == ["OB_N0"]
    assert sink.undelivered == 0


async def test_an_alert_emitted_during_a_close_is_kept_for_a_later_start() -> None:
    """The close's sentinel goes in before its first await, so an alert emitted while the close
    waits on a send is not sent by that close, nor lost: it stays queued and counted, and the next
    start sends it. A start() during the close is a no-op and does not raise."""
    gated = _Gated("email")
    sink = NotifierAlertSink([gated])
    sink.start()
    sink.connection_stopped("OB_D0", detail="probe")
    await asyncio.wait_for(gated.entered.wait(), 5.0)
    close = asyncio.create_task(sink.aclose())
    try:
        await asyncio.sleep(0)
        sink.connection_stopped("OB_D1", detail="probe")  # during the close
        sink.start()  # a no-op while the close runs
    finally:
        gated.release.set()
    await asyncio.wait_for(close, 5.0)
    assert _names(gated) == ["OB_D0"]
    assert sink.undelivered == 1
    sink.start()
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert _names(gated) == ["OB_D0", "OB_D1"]
    assert sink.undelivered == 0


async def test_an_alert_emitted_after_a_close_is_sent_after_the_next_start() -> None:
    good = _Recording("email")
    sink = NotifierAlertSink([good])
    sink.start()
    await asyncio.wait_for(sink.aclose(), 5.0)
    sink.connection_stopped("OB_A0", detail="probe")
    assert sink.undelivered == 1
    sink.start()
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert _names(good) == ["OB_A0"]


async def test_a_cancelled_close_cuts_the_hung_send_and_keeps_the_rest_counted() -> None:
    hung = _Hung("webhook")
    sink = NotifierAlertSink([hung])
    sink.start()
    sink.connection_stopped("OB_K0", detail="probe")
    sink.connection_stopped("OB_K1", detail="probe")
    await asyncio.wait_for(hung.entered.wait(), 5.0)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(sink.aclose(), 0.2)
    assert hung.cancelled == 1
    assert sink.sends_cut == 1
    assert sink.undelivered == 2


async def test_a_close_cancels_a_running_control_action() -> None:
    restarting = asyncio.Event()

    async def _hung_restart(action: str, target: str, *, default_target: bool) -> None:
        restarting.set()
        await asyncio.Event().wait()

    sink = NotifierAlertSink([_Recording("email")])
    sink.set_control_callback(_hung_restart)
    sink.start()
    sink._dispatch_control("restart", "IB_TEST_ADT", default_target=False)
    [control] = list(sink._control_tasks)
    await asyncio.wait_for(restarting.wait(), 5.0)
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert control.cancelled()


async def test_the_startup_unwind_cancels_a_running_control_action(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """api.app._close_notifier starts the sink and closes it: an alert emitted before it is sent,
    and a control_action task still running is cancelled, as on main."""
    restarting = asyncio.Event()

    async def _hung_restart(action: str, target: str, *, default_target: bool) -> None:
        restarting.set()
        await asyncio.Event().wait()

    good = _Recording("email")
    sink = NotifierAlertSink([good])
    sink.set_control_callback(_hung_restart)
    sink.connection_stopped("IB_TEST_ADT", detail="probe")  # before any start
    sink.start()
    sink._dispatch_control("restart", "IB_TEST_ADT", default_target=False)
    [control] = list(sink._control_tasks)
    await asyncio.wait_for(restarting.wait(), 5.0)
    caplog.set_level(logging.WARNING)
    await asyncio.wait_for(appmod._unwind_failed_start(None, sink), 30.0)
    assert control.cancelled()
    assert _names(good) == ["IB_TEST_ADT"]
    assert sink.undelivered == 0
    assert "control_action task(s) still running at shutdown were cancelled" in caplog.text


async def test_a_start_during_the_control_task_wait_sends_an_alert_emitted_then() -> None:
    """RED at aa8a0a09172: start() stayed a no-op until the whole close ended, so the alert stayed
    queued. On main the drain was already let go by then, and start() began a new one."""
    in_wait, release = asyncio.Event(), asyncio.Event()

    async def _slow_to_stop(action: str, target: str, *, default_target: bool) -> None:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            in_wait.set()
            await release.wait()
            raise

    good = _Recording("email")
    sink = NotifierAlertSink([good])
    sink.set_control_callback(_slow_to_stop)
    sink.start()
    sink._dispatch_control("restart", "IB_TEST_ADT", default_target=False)
    await asyncio.sleep(0)
    close = asyncio.create_task(sink.aclose())
    try:
        await asyncio.wait_for(in_wait.wait(), 5.0)  # the close waits on the control task
        sink.connection_stopped("OB_W0", detail="probe")
        sink.start()
    finally:
        release.set()
    await asyncio.wait_for(close, 5.0)
    await _wait_for(lambda: _names(good) == ["OB_W0"])
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert sink.undelivered == 0


async def test_an_alert_one_full_queue_refused_mid_close_is_reported_for_every_transport(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An alert emitted while the close waits on a full queue is never left queued unsaid for any
    transport: each that did not get it in this close logs it. RED at aa8a0a09172: the full
    transport logged its drop, and the other kept the alert queued with no line. On main the one
    full queue dropped it with a WARNING that stands for every transport."""
    gated, good = _Gated("webhook"), _Recording("email")
    try:
        sink = NotifierAlertSink([gated, good], max_queue=1)
    except TypeError:  # origin/main: one queue, with no bound argument
        sink = NotifierAlertSink([gated, good])
        sink._queue = asyncio.Queue(maxsize=1)  # type: ignore[attr-defined]
    sink.start()
    sink.connection_stopped("OB_F0", detail="probe")
    await asyncio.wait_for(gated.entered.wait(), 5.0)
    sink.connection_stopped("OB_F1", detail="probe")  # fills the gated transport's queue
    await asyncio.sleep(0.05)
    caplog.set_level(logging.WARNING)
    close = asyncio.create_task(sink.aclose())
    try:
        await asyncio.sleep(0.05)
        sink.connection_stopped("OB_FX", detail="probe")  # during the close
    finally:
        gated.release.set()
    await asyncio.wait_for(close, 5.0)
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    for t in (gated, good):
        if "OB_FX" in _names(t):
            continue
        assert any(t.name in m or m.startswith("NotifierAlertSink queue full") for m in warnings), (
            t.name,
            warnings,
        )


async def test_a_cut_close_raises_the_end_of_a_lane_dead_before_it() -> None:
    """A send lets a BaseException out on one alert, and a later alert hangs on the other
    transport. Main's one drain died on the first alert and its close raised that end at once.
    RED at aa8a0a09172: the close waited on the hung transport, was cut, and only logged it."""

    class _EscapesOnce(_Recording):
        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            if event["connection"] == "OB_G0":
                raise _Escape("SECRET-TEXT")
            await super().send(event, **kw)

    class _HangsOnLater(_Recording):
        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            if event["connection"] != "OB_G0":
                await asyncio.Event().wait()
            await super().send(event, **kw)

    odd, slow = _EscapesOnce("webhook"), _HangsOnLater("email")
    sink = NotifierAlertSink([odd, slow])
    sink.start()
    sink.connection_stopped("OB_G0", detail="probe")
    await _wait_for(lambda: _names(slow) == ["OB_G0"])
    await asyncio.sleep(0.05)
    sink.connection_stopped("OB_G1", detail="probe")
    await asyncio.sleep(0.05)
    with pytest.raises(_Escape):
        await asyncio.wait_for(sink.aclose(), 0.2)


async def test_a_clean_close_after_a_cut_one_does_not_raise_a_replaced_end() -> None:
    """A task cancelled elsewhere, replaced by a start(), then a close that is cut: the end is
    spent, so a later clean close raises nothing. RED at aa8a0a09172: the cut close left the
    replaced end held, and the clean close raised a CancelledError. Main's first close raised
    the cancel at once, and its next start and close were clean."""

    class _HangsWhileSet(_Recording):
        hang = True

        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            if self.hang:
                await asyncio.Event().wait()
            await super().send(event, **kw)

    t = _HangsWhileSet("email")
    sink = NotifierAlertSink([t])
    sink.start()
    task = next(iter(getattr(sink, "_lanes", [sink])))._task
    assert task is not None
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    sink.start()
    sink.connection_stopped("OB_P0", detail="probe")
    await asyncio.sleep(0.05)
    with pytest.raises((asyncio.CancelledError, TimeoutError)):
        await asyncio.wait_for(sink.aclose(), 0.2)
    t.hang = False
    sink.start()
    sink.connection_stopped("OB_P1", detail="probe")
    await asyncio.wait_for(sink.aclose(), 5.0)  # raises nothing
    # Main sent OB_P0 here, which its first close never reached, then ended on that close's
    # leftover sentinel; the head's cut reached OB_P0's send and sends OB_P1.
    assert _names(t)


# --- lane ends ------------------------------------------------------------------------------------


class _Escape(BaseException):
    """A BaseException that is not an Exception, so the send's own handlers let it out."""


async def test_a_lane_ended_by_a_base_exception_does_not_cut_its_sibling(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A send that lets a non-Exception BaseException out ends that transport's task, as it ended
    the one drain on main. The close still drains the healthy transport in full, logs the end by
    type only, and then raises it."""

    class _Escapes(_Recording):
        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            raise _Escape("SECRET-TEXT")

    odd, good = _Escapes("webhook"), _Recording("email")
    sink = NotifierAlertSink([odd, good])
    sink.start()
    for n in range(3):
        sink.connection_stopped(f"OB_E{n}", detail="probe")
    with pytest.raises(_Escape):
        await asyncio.wait_for(sink.aclose(), 5.0)
    assert _names(good) == ["OB_E0", "OB_E1", "OB_E2"]
    assert "alert transport webhook queue task ended with _Escape" in caplog.text
    assert "SECRET-TEXT" not in caplog.text


async def test_a_lane_cancelled_elsewhere_does_not_hang_or_cut_its_sibling(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A transport's task cancelled from elsewhere with its queue full does not hang the close,
    which drains the healthy transport and then raises the cancel. Head-only: on origin/main this
    close hangs, its sentinel waiting forever on a full queue nothing drains; with room on the
    queue, main's close raised the cancel the same way."""
    hung, good = _Hung("webhook"), _Recording("email")
    sink = NotifierAlertSink([hung, good], max_queue=1)
    sink.start()
    sink.connection_stopped("OB_X0", detail="probe")
    await asyncio.wait_for(hung.entered.wait(), 5.0)
    sink.connection_stopped("OB_X1", detail="probe")  # fills the hung transport's queue
    lane = sink._lanes[0]._task
    assert lane is not None
    lane.cancel()
    await asyncio.gather(lane, return_exceptions=True)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(sink.aclose(), 5.0)
    assert _names(good) == ["OB_X0", "OB_X1"]
    assert "alert transport webhook queue task ended cancelled" in caplog.text


@pytest.mark.parametrize("passes", [0, 1, 2])
async def test_a_cancelled_close_does_not_start_the_next_queued_send(passes: int) -> None:
    """A cancel of the close reaches the transport's task at once, as it reached main's drain
    through the close's own await, so the task does not start the send of the next queued alert
    before the cut: main kept that alert queued, and a send started then would run on in a worker
    thread past the store's close. Holds on origin/main too."""
    entered: list[str] = []
    gate = asyncio.Event()

    class _FirstWaits(_Recording):
        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            entered.append(event["connection"])
            if event["connection"] == "OB_1":
                await gate.wait()
            else:
                await asyncio.Event().wait()  # a later send hangs until cut
            await super().send(event, **kw)

    t = _FirstWaits("email")
    sink = NotifierAlertSink([t])
    sink.start()
    sink.connection_stopped("OB_1", detail="probe")
    sink.connection_stopped("OB_2", detail="probe")
    await _wait_for(lambda: entered == ["OB_1"])
    close = asyncio.create_task(sink.aclose())
    await asyncio.sleep(0)  # the close is waiting on the task
    gate.set()
    for _ in range(passes):
        await asyncio.sleep(0)
    close.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(close, 5.0)
    assert entered == ["OB_1"]
    assert sink.sends_cut == 0
    assert sink.undelivered == 1  # OB_2, still queued


async def test_a_start_after_a_cut_close_drains_what_was_queued_after_it() -> None:
    """A cut close used to leave its sentinel queued, so a later start() ended on it at once and an
    alert emitted after the cut was never sent. Head-only: origin/main left the sentinel too."""
    hung = _Gated("email")
    sink = NotifierAlertSink([hung])
    sink.start()
    for n in range(3):
        sink.connection_stopped(f"OB_{n}", detail="probe")
    await asyncio.wait_for(hung.entered.wait(), 5.0)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(sink.aclose(), 0.1)
    sink.connection_stopped("OB_AFTER", detail="probe")
    hung.release.set()
    sink.start()
    await asyncio.wait_for(sink.aclose(), 5.0)
    assert _names(hung) == ["OB_1", "OB_2", "OB_AFTER"]
    assert sink.undelivered == 1  # OB_0, whose send the cut reached


async def test_a_start_restarts_a_lane_that_ended() -> None:
    """start() restarts a transport task that ended, so its queued alerts are sent rather than
    left on a queue nothing drains (main never restarted its drain)."""
    a, good = _Recording("webhook"), _Recording("email")
    sink = NotifierAlertSink([a, good])
    sink.start()
    lane = sink._lanes[0]._task
    assert lane is not None
    lane.cancel()
    await asyncio.gather(lane, return_exceptions=True)
    sink.connection_stopped("OB_T0", detail="probe")
    sink.start()
    with pytest.raises(asyncio.CancelledError):  # the replaced end, raised as main raised it
        await asyncio.wait_for(sink.aclose(), 5.0)
    assert _names(a) == ["OB_T0"] and _names(good) == ["OB_T0"]
    assert sink.transport_dropped == {"webhook": 0, "email": 0}


async def test_the_unwind_still_raises_the_end_of_a_lane_its_start_replaced(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """api.app._close_notifier starts the sink before closing it. On origin/main that start was a
    no-op over a dead drain, and the close raised the drain's end out of the unwind. The head's
    start restarts the dead lane, and the close still raises that end, logged by type only."""

    class _Escapes(_Recording):
        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            raise _Escape("SECRET-TEXT")

    odd, good = _Escapes("webhook"), _Recording("email")
    sink = NotifierAlertSink([odd, good])
    sink.start()
    sink.connection_stopped("OB_U0", detail="probe")
    await _wait_for(lambda: bool(good.events))
    dead = sink._lanes[0]._task
    assert dead is not None
    await asyncio.wait({dead})
    with pytest.raises(_Escape):
        await asyncio.wait_for(appmod._unwind_failed_start(None, sink), 30.0)
    # The sink's own line names the type only; the teardown's line for a raising step logs it
    # with its traceback, on origin/main too.
    assert "queue task had ended with _Escape; starting it again" in caplog.text


async def test_a_cut_close_reads_the_end_of_a_dead_lane(caplog: pytest.LogCaptureFixture) -> None:
    """A lane dead with an exception is skipped by the close; when the close is cut, its end is
    still read and logged by type, so asyncio never logs it unretrieved with its text, and raised
    in place of the cut's cancel. Head-only: on origin/main the one drain still waited on the
    hung sibling send of the same alert, so the cut raised its cancel and lost the end."""

    class _Escapes(_Recording):
        async def send(self, event: dict[str, Any], **kw: Any) -> None:
            raise _Escape("SECRET-TEXT")

    odd, hung = _Escapes("webhook"), _Hung("email")
    sink = NotifierAlertSink([odd, hung])
    sink.start()
    sink.connection_stopped("OB_V0", detail="probe")
    dead = sink._lanes[0]._task
    assert dead is not None
    await asyncio.wait({dead})
    await asyncio.wait_for(hung.entered.wait(), 5.0)
    with pytest.raises(_Escape):
        await asyncio.wait_for(sink.aclose(), 0.2)
    del dead
    gc.collect()
    await asyncio.sleep(0)
    assert "alert transport webhook queue task ended with _Escape" in caplog.text
    assert "never retrieved" not in caplog.text
    assert "SECRET-TEXT" not in caplog.text
