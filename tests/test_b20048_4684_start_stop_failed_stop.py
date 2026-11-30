# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #4684, engine PR 2560's findings N1, N2 and N4, on the failed-stop path.

N1: an inbound whose stop() keeps failing no longer keeps start() from building the graph. The
start records it failed (ADR 0031), binds nothing in its place, and keeps it registered.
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


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "engine.db")
    yield s
    await s.close()


def _runner(store: MessageStore, inbox: Path) -> RegistryRunner:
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
        reg, store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )


async def test_n1_a_stop_that_keeps_failing_does_not_block_start(
    store: MessageStore, tmp_path: Path
) -> None:
    inbox = tmp_path / "in"
    inbox.mkdir()
    runner = _runner(store, inbox)
    stubborn = _StubbornSource()
    runner._sources["IB_FILE"] = stubborn  # type: ignore[assignment]  # a teardown's residue

    await runner.start()  # red on main: re-raises the residual teardown's stop failure
    try:
        assert runner.running
        assert stubborn.stop_calls == 2  # the residual teardown, then the bind's retry
        kept: object = runner._unstopped_sources["IB_FILE"]
        assert kept is stubborn  # set aside, nothing bound over it
        assert not runner.inbound_running("IB_FILE")
        failed = runner._failed[("inbound", "IB_FILE")]
        assert "was not bound again" in failed.reason
    finally:
        stubborn.failing = False
        await runner.stop()
    assert stubborn.stop_calls == 3  # the next stop() stopped it again
    assert runner._sources == {} and runner._unstopped_sources == {}


async def test_n1_an_operator_start_stops_the_set_aside_listener_first(
    store: MessageStore, tmp_path: Path
) -> None:
    inbox = tmp_path / "in"
    inbox.mkdir()
    runner = _runner(store, inbox)
    stubborn = _StubbornSource()
    runner._sources["IB_FILE"] = stubborn  # type: ignore[assignment]
    await runner.start()
    try:
        with pytest.raises(RuntimeError, match="failed again"):
            await runner.start_inbound("IB_FILE", operator=True)
        assert not runner.inbound_running("IB_FILE")
        stubborn.failing = False
        await runner.start_inbound("IB_FILE", operator=True)
        assert runner.inbound_running("IB_FILE")  # the real listener, bound once the old stopped
        assert runner._unstopped_sources == {}
        assert ("inbound", "IB_FILE") not in runner._failed
    finally:
        stubborn.failing = False
        await runner.stop()


async def test_n1_a_failed_per_connection_stop_sets_the_source_aside(
    store: MessageStore, tmp_path: Path
) -> None:
    """A failed stop_inbound() used to forget the source; a later bind then landed over a listener
    that may still be live. Now the bind stops it again first."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    runner = _runner(store, inbox)
    stubborn = _StubbornSource()
    await runner.start()
    try:
        await runner.stop_inbound("IB_FILE")  # the real listener, stopped cleanly
        runner._sources["IB_FILE"] = stubborn  # type: ignore[assignment]
        with pytest.raises(OSError, match="synthetic stop failure"):
            await runner.stop_inbound("IB_FILE")
        kept: object = runner._unstopped_sources.get("IB_FILE")
        assert kept is stubborn  # red on main: popped and forgotten
        with pytest.raises(RuntimeError, match="failed again"):
            await runner.start_inbound("IB_FILE")
        assert not runner.inbound_running("IB_FILE")
    finally:
        stubborn.failing = False
        await runner.stop()
    assert runner._unstopped_sources == {}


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
    assert not runner.running
    stubborn.failing = False
    await runner.stop()


async def test_n1_a_demotion_stops_a_set_aside_listener(
    store: MessageStore, tmp_path: Path
) -> None:
    inbox = tmp_path / "in"
    inbox.mkdir()
    runner = _runner(store, inbox)
    await runner.start()
    stubborn = _StubbornSource()
    stubborn.failing = False
    runner._unstopped_sources["IB_OLD"] = stubborn  # type: ignore[assignment]
    assert runner.has_residual_state

    await runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=1.0)

    assert stubborn.stop_calls == 1
    assert runner._unstopped_sources == {} and not runner.has_residual_state
