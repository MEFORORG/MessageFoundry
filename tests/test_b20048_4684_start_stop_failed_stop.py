# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #4684, engine PR 2560's findings N1, N2 and N4, on the failed-stop path.

N1: an inbound whose stop() keeps failing no longer keeps start() from building the graph. The
start keeps it in _sources, binds nothing over it, records it failed and alerts (ADR 0031). Every
other path treats it as any registered listener.
N2: stop() settles a prior demotion's abandoned stops even when its teardown raised, and start()
settles them before it binds.
N4: when the failed-start unwind's teardown also fails, the start error is the one raised.

Deliberately ASCII-only: pytest echoes a failing body to a cp1252 console on Windows.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import pytest

from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import ConnectionSpec, InboundConnection, Registry
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.wiring_runner import RegistryRunner, TeardownReason
from messagefoundry.store import MessageStore


class _StubbornSource:
    """A source whose stop() fails while ``failing`` is set."""

    def __init__(self) -> None:
        self.failing = True
        self.stop_calls = 0

    async def stop(self) -> None:
        self.stop_calls += 1
        if self.failing:
            raise OSError("synthetic stop failure")


class _RecordingAlertSink(LoggingAlertSink):
    def __init__(self) -> None:
        self.stopped: list[tuple[str, str]] = []
        self.started: list[str] = []

    def connection_stopped(self, name: str, *, detail: str) -> None:
        self.stopped.append((name, detail))

    def connection_started(self, name: str) -> None:
        self.started.append(name)


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "engine.db")
    yield s
    await s.close()


def _runner(
    store: MessageStore, inbox: Path, alert_sink: LoggingAlertSink | None = None
) -> RegistryRunner:
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "IB_FILE",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 0.05},
            ),
            router="r",
        )
    )
    reg.add_router("r", lambda m: [])
    return RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
        alert_sink=alert_sink,
    )


async def _start_over_a_stuck_listener(
    store: MessageStore, tmp_path: Path, name: str = "IB_FILE"
) -> tuple[RegistryRunner, _StubbornSource, _RecordingAlertSink]:
    """start() on residual state whose one inbound stop() keeps failing (a teardown's residue)."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    sink = _RecordingAlertSink()
    runner = _runner(store, inbox, sink)
    stubborn = _StubbornSource()
    runner._sources[name] = stubborn  # type: ignore[assignment]
    await runner.start()  # red on main: re-raises the residual teardown's stop failure
    return runner, stubborn, sink


async def test_n1_start_builds_the_graph_over_a_stop_that_keeps_failing(
    store: MessageStore, tmp_path: Path
) -> None:
    runner, stubborn, sink = await _start_over_a_stuck_listener(store, tmp_path)
    try:
        assert runner.running
        assert runner._dispatchers  # the drain side was rebuilt
        assert stubborn.stop_calls == 1  # the residual teardown's stop, and no other
        kept: object = runner._sources["IB_FILE"]
        assert kept is stubborn  # nothing was bound over the possibly live listener
        failed = runner.inbound_failed("IB_FILE")
        assert failed is not None and "did not stop" in failed and "may still be live" in failed
        assert "synthetic stop failure" in failed  # the stop's own failure is named
        assert [name for name, _ in sink.stopped] == ["IB_FILE"]
        assert "did not stop" in sink.stopped[0][1]
    finally:
        stubborn.failing = False
        await runner.stop()
    assert stubborn.stop_calls == 2  # the next stop() stopped it again
    assert not runner.has_residual_state


async def test_n1_a_stuck_listener_no_longer_in_the_graph_is_alerted_with_no_record(
    store: MessageStore, tmp_path: Path
) -> None:
    runner, stubborn, sink = await _start_over_a_stuck_listener(store, tmp_path, "IB_GONE")
    try:
        assert runner.running
        assert runner.inbound_running("IB_FILE")  # the graph's own inbound bound as usual
        kept: object = runner._sources["IB_GONE"]
        assert kept is stubborn
        assert ("inbound", "IB_GONE") not in runner._failed
        assert [name for name, _ in sink.stopped] == ["IB_GONE"]
    finally:
        stubborn.failing = False
        await runner.stop()


async def test_n1_an_operator_start_binds_nothing_and_resolves_nothing(
    store: MessageStore, tmp_path: Path
) -> None:
    runner, stubborn, sink = await _start_over_a_stuck_listener(store, tmp_path)
    try:
        await runner.start_inbound("IB_FILE", operator=True)
        kept: object = runner._sources["IB_FILE"]
        assert kept is stubborn  # still nothing bound over it
        assert stubborn.stop_calls == 1
        assert runner.inbound_failed("IB_FILE") is not None
        assert sink.started == []  # the open alert is not resolved
    finally:
        stubborn.failing = False
        await runner.stop()


async def test_n1_an_unwound_start_alerts_nothing_for_the_stuck_listener(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inbox = tmp_path / "in"
    inbox.mkdir()
    sink = _RecordingAlertSink()
    runner = _runner(store, inbox, sink)
    stubborn = _StubbornSource()
    runner._sources["IB_FILE"] = stubborn  # type: ignore[assignment]

    async def boom() -> None:
        raise RuntimeError("synthetic start failure")

    monkeypatch.setattr(runner, "_start_pooled_dispatchers", boom)
    try:
        with pytest.raises(RuntimeError, match="synthetic start failure"):  # red on main: OSError
            await runner.start()

        assert not runner.running
        assert sink.stopped == []  # no "engine continues" page for a start that did not continue
        assert runner.inbound_failed("IB_FILE") is None
    finally:
        stubborn.failing = False
        await runner.stop()


async def test_n1_a_demotion_stops_the_stuck_listener_like_any_other(
    store: MessageStore, tmp_path: Path
) -> None:
    runner, stubborn, _sink = await _start_over_a_stuck_listener(store, tmp_path)

    await runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=1.0)  # never raises

    assert stubborn.stop_calls == 2
    assert not runner.running and not runner.has_residual_state


async def test_n1_a_shutdown_stop_that_still_fails_raises_as_for_any_listener(
    store: MessageStore, tmp_path: Path
) -> None:
    runner, stubborn, _sink = await _start_over_a_stuck_listener(store, tmp_path)

    with pytest.raises(OSError, match="synthetic stop failure"):
        await runner.stop()

    assert stubborn.stop_calls == 2
    kept: object = runner._sources.get("IB_FILE")
    assert kept is stubborn  # still registered, as any listener whose stop failed is kept
    stubborn.failing = False
    await runner.stop()
    assert not runner.has_residual_state


async def test_n2_stop_settles_abandoned_stops_when_its_teardown_raised(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wiring_runner, "_PENDING_STOP_SETTLE_SECONDS", 0.05)
    inbox = tmp_path / "in"
    inbox.mkdir()
    runner = _runner(store, inbox)
    stubborn = _StubbornSource()
    runner._sources["IB_FILE"] = stubborn  # type: ignore[assignment]
    abandoned = asyncio.create_task(asyncio.sleep(3600), name="demote-stop:IB_OLD")
    runner._pending_source_stops = [abandoned]

    with pytest.raises(OSError, match="synthetic stop failure"):
        await runner.stop()

    assert abandoned.done()  # red on main: the raise skipped the settle
    assert runner._pending_source_stops == []
    stubborn.failing = False
    await runner.stop()


async def test_n2_start_settles_abandoned_stops_before_it_binds(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wiring_runner, "_PENDING_STOP_SETTLE_SECONDS", 0.05)
    inbox = tmp_path / "in"
    inbox.mkdir()
    runner = _runner(store, inbox)
    abandoned = asyncio.create_task(asyncio.sleep(3600), name="demote-stop:IB_OLD")
    runner._pending_source_stops = [abandoned]
    settled_at_bind: list[bool] = []
    real_bind = runner._start_inbound_unsafe

    async def bind(name: str) -> None:
        settled_at_bind.append(abandoned.done())
        await real_bind(name)

    monkeypatch.setattr(runner, "_start_inbound_unsafe", bind)

    await runner.start()
    try:
        assert settled_at_bind == [True]  # red on main: start() never settled it
        assert runner._pending_source_stops == []
    finally:
        await runner.stop()


async def test_n4_a_failed_unwind_does_not_replace_the_start_error(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    inbox = tmp_path / "in"
    inbox.mkdir()
    runner = _runner(store, inbox)
    stubborn = _StubbornSource()

    async def bind(name: str) -> None:
        runner._sources[name] = stubborn  # type: ignore[assignment]

    async def boom() -> None:
        raise RuntimeError("synthetic start failure")

    monkeypatch.setattr(runner, "_start_inbound_unsafe", bind)
    monkeypatch.setattr(runner, "_start_pooled_dispatchers", boom)

    with (
        caplog.at_level(logging.ERROR, logger=wiring_runner.log.name),
        pytest.raises(RuntimeError, match="synthetic start failure"),  # red on main: the OSError
    ):
        await runner.start()

    assert stubborn.stop_calls == 1
    assert "the unwind's teardown also failed" in caplog.text
    unwind = [r for r in caplog.records if "the unwind's teardown also failed" in r.getMessage()]
    assert unwind[0].exc_info is not None  # the traceback is kept
    assert not runner.running
    stubborn.failing = False
    await runner.stop()
