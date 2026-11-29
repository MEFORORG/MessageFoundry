# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5907 step 1: each alert transport drains its own bounded queue.

Events were handled one at a time, each waiting for every transport it went to, so a hung
transport held every later alert from a healthy one (head-of-line). Each transport now has its own
queue and task; a full one refuses the alert for that transport only, counted and logged."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from messagefoundry.pipeline.alert_sinks import NotifierAlertSink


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
    lane_dropped, logged as a WARNING naming the transport, never the alert's free text, and the
    healthy transport still gets every alert."""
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
        assert sink.lane_dropped == {"webhook": 3, "email": 0}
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
