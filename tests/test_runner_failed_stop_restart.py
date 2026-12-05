# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The failed-stop path of ``RegistryRunner.start()`` and ``stop()``.

Three behaviours, each on the path where an inbound's ``stop()`` raises:

* A stop that keeps failing does not keep ``start()`` from building the graph. The inbound whose
  stop failed stays registered, since its listener may still be live, is not rebound over it, and
  is recorded failed (ADR 0031), which is the operator's signal.
* ``stop()`` settles a prior demotion's abandoned stops even when its teardown raises, and
  ``start()`` settles them before it binds anything.
* A start failure stays the raised error when the failed-start unwind's stop also fails; the stop
  failure is logged.

Deliberately ASCII-only: pytest echoes a failing body to a cp1252 console on Windows.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.wiring_runner import InboundHeldOutError, RegistryRunner
from messagefoundry.store import MessageStore


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "failed-stop.db")
    yield s
    await s.close()


class _FailingSource:
    """A stand-in source whose ``stop()`` raises while ``fail`` is set."""

    def __init__(self) -> None:
        self.fail = True
        self.calls = 0

    async def stop(self) -> None:
        self.calls += 1
        if self.fail:
            raise OSError("port release failed")


async def _park() -> None:
    await asyncio.Event().wait()


def _registry(tmp_path: Path) -> Registry:
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir(exist_ok=True)
    outdir.mkdir(exist_ok=True)
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "IB",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 0.05},
            ),
            router="r",
        )
    )
    reg.add_outbound(
        OutboundConnection(
            "OB1",
            ConnectionSpec(
                ConnectorType.FILE, {"directory": str(outdir), "filename": "{MSH-10}.hl7"}
            ),
        )
    )
    reg.add_router("r", lambda m: ["h"])
    reg.add_handler("h", lambda m: Send("OB1", "OUTBODY"))
    return reg


def _runner(store: Any, tmp_path: Path | None = None) -> RegistryRunner:
    reg = Registry() if tmp_path is None else _registry(tmp_path)
    return RegistryRunner(reg, store, egress=EgressSettings(deny_by_default=False))


async def test_a_stop_that_keeps_failing_does_not_keep_start_from_building(
    store: MessageStore, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    runner = _runner(store, tmp_path)
    stuck = _FailingSource()
    runner._sources["IB"] = stuck  # type: ignore[assignment]  # a prior stop() failed on it
    try:
        with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
            await runner.start()
        assert runner.running
        assert "OB1" in runner._destinations  # the graph was built
        # Not rebound over a listener that may still be live, not read as running, and recorded
        # failed so it shows.
        assert runner._held_out_sources == {"IB": stuck}  # type: ignore[comparison-overlap]
        assert "IB" not in runner._sources and not runner.inbound_running("IB")
        reason = runner.inbound_failed("IB")
        assert reason is not None and "not rebound" in reason
        # The stop's own error is logged by name, never carried into the status line or alert.
        assert "port release failed" not in reason
        assert "'IB': stop() failed" in caplog.text
        assert stuck.calls >= 1
    finally:
        stuck.fail = False
        await runner.stop()
    assert runner._sources == {} and runner._held_out_sources == {}


async def test_a_held_out_inbound_is_retried_by_its_own_stop_and_never_bound_over(
    store: MessageStore, tmp_path: Path
) -> None:
    runner = _runner(store, tmp_path)
    stuck = _FailingSource()
    runner._sources["IB"] = stuck  # type: ignore[assignment]
    await runner.start()
    try:
        with pytest.raises(InboundHeldOutError, match="earlier stop"):
            await runner.start_inbound("IB")
        with pytest.raises(OSError, match="port release failed"):
            await runner.stop_inbound("IB")
        assert runner._held_out_sources == {"IB": stuck}  # type: ignore[comparison-overlap]
        stuck.fail = False
        await runner.stop_inbound("IB")
        assert runner._held_out_sources == {}
        await runner.start_inbound("IB")  # the stop went through, so a fresh bind is allowed
        assert runner.inbound_running("IB") and runner._sources["IB"] is not stuck  # type: ignore[comparison-overlap]
    finally:
        stuck.fail = False
        await runner.stop()


class _FailingDestination:
    async def aclose(self) -> None:
        raise RuntimeError("close failed")


class _CleanSource:
    def __init__(self) -> None:
        self.calls = 0

    async def stop(self) -> None:
        self.calls += 1


async def test_a_later_teardown_failure_is_not_read_as_a_failed_stop(
    store: MessageStore, tmp_path: Path
) -> None:
    """Every stop succeeds and a later phase fails: start() raises that failure rather than hold
    out inbounds whose stops never failed."""
    runner = _runner(store, tmp_path)
    clean = _CleanSource()
    runner._sources["IB"] = clean  # type: ignore[assignment]
    runner._destinations["OB_OLD"] = _FailingDestination()  # type: ignore[assignment]
    with pytest.raises(RuntimeError, match="close failed"):
        await runner.start()
    assert clean.calls == 1
    assert runner.inbound_failed("IB") is None
    assert not runner.running
    runner._destinations.clear()
    await runner.stop()


async def test_stop_settles_abandoned_stops_even_when_its_teardown_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wiring_runner, "_PENDING_STOP_SETTLE_SECONDS", 0.05)
    runner = _runner(None)
    runner._sources["IB"] = _FailingSource()  # type: ignore[assignment]
    abandoned = asyncio.create_task(_park())
    runner._pending_source_stops = [abandoned]
    try:
        with pytest.raises(OSError, match="port release failed"):
            await runner.stop()
        await asyncio.sleep(0)
        assert abandoned.done()
        assert runner._pending_source_stops == []
    finally:
        abandoned.cancel()
        await asyncio.gather(abandoned, return_exceptions=True)


async def test_start_settles_a_prior_demotions_abandoned_stops(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wiring_runner, "_PENDING_STOP_SETTLE_SECONDS", 0.05)
    runner = _runner(store, tmp_path)
    abandoned = asyncio.create_task(_park())
    runner._pending_source_stops = [abandoned]
    try:
        await runner.start()
        assert abandoned.done()
        assert runner._pending_source_stops == []
    finally:
        await runner.stop()
        abandoned.cancel()
        await asyncio.gather(abandoned, return_exceptions=True)


async def test_a_start_failure_survives_a_failing_unwind_stop(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    runner = _runner(store, tmp_path)
    stuck = _FailingSource()

    async def _bind(name: str) -> None:
        runner._sources[name] = stuck  # type: ignore[assignment]

    def _boom() -> None:
        raise RuntimeError("start boom")

    monkeypatch.setattr(runner, "_start_inbound_unsafe", _bind)
    monkeypatch.setattr(runner, "_activate_statement_batching", _boom)
    try:
        with (
            caplog.at_level(logging.WARNING, logger=wiring_runner.log.name),
            pytest.raises(RuntimeError, match="start boom"),
        ):
            await runner.start()
        assert stuck.calls == 1  # the unwind's stop ran, and failed
        assert "port release failed" in caplog.text  # the stop failure is logged, not lost
        assert not runner.running
        # The rest of what the start built is still released; only the stuck inbound stays.
        assert runner._destinations == {}
        assert runner._sources == {}
        assert runner._held_out_sources == {"IB": stuck}  # type: ignore[comparison-overlap]
        assert runner.has_residual_state  # so the next start() takes it back into its teardown
    finally:
        stuck.fail = False
        await runner.stop()
