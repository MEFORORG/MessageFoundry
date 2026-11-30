# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A failed inbound stop on the runner's start and stop paths (vault BACKLOG #4684, engine PR
2560's findings N1, N2 and N4, kept open in ADR 0157 Amendment B's *Not changed here*).

* N1: ``start()`` on residual state re-ran the teardown and raised again whenever a source's stop
  kept failing, so the graph never started. Now the drain side comes down past the failed stop,
  the source stays registered and is not bound again, and it is recorded failed and alerted.
* N2: ``stop()`` settled a prior demotion's abandoned stops only after a teardown that did not
  raise, and ``start()`` never settled them.
* N4: a stop failure in ``start()``'s failed-start unwind replaced the start error.

Each test is red on the code before the fix. Deliberately ASCII-only: pytest echoes a failing
body to a cp1252 console on Windows.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import ConnectionSpec, InboundConnection, Registry
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.wiring_runner import RegistryRunner, TeardownReason
from messagefoundry.store import MessageStore


class _StuckSource:
    """A source whose stop() always fails, as a listener whose port release keeps raising."""

    def __init__(self) -> None:
        self.stop_calls = 0

    async def stop(self) -> None:
        self.stop_calls += 1
        raise OSError("port release failed")


class _Destination:
    def __init__(self) -> None:
        self.closed = False

    async def aclose(self) -> None:
        self.closed = True


class _Alerts:
    """Records connection_stopped alerts and ignores every other alert."""

    def __init__(self) -> None:
        self.stopped: list[tuple[str, str]] = []

    def connection_stopped(self, name: str, *, detail: str = "") -> None:
        self.stopped.append((name, detail))

    def __getattr__(self, _name: str) -> Any:
        return lambda *a, **k: None


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "failed_stop.db")
    yield s
    await s.close()


def _graph(tmp_path: Path, *names: str) -> Registry:
    reg = Registry()
    for name in names:
        inbox = tmp_path / name
        inbox.mkdir()
        reg.add_inbound(
            InboundConnection(
                name,
                ConnectionSpec(
                    ConnectorType.FILE,
                    {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 0.05},
                ),
                router="r",
            )
        )
    reg.add_router("r", lambda m: [])
    return reg


def _runner(reg: Registry, store: MessageStore, alerts: _Alerts | None = None) -> RegistryRunner:
    return RegistryRunner(
        reg,
        store,
        poll_interval=0.05,
        egress=EgressSettings(deny_by_default=False),
        alert_sink=alerts,
    )


def _residual(runner: RegistryRunner) -> tuple[Any, _Destination]:
    """What a SHUTDOWN teardown that raised on IB_STUCK's stop leaves: the source still
    registered, and the drain side (here one destination) still built."""
    stuck: Any = _StuckSource()
    old = _Destination()
    runner._sources["IB_STUCK"] = stuck
    runner._destinations["OB_OLD"] = old  # type: ignore[assignment]
    return stuck, old


async def test_n1_start_builds_the_graph_past_a_stop_that_keeps_failing(
    store: MessageStore, tmp_path: Path
) -> None:
    alerts = _Alerts()
    runner = _runner(_graph(tmp_path, "IB_STUCK", "IB_OK"), store, alerts)
    stuck, old = _residual(runner)

    await runner.start()
    try:
        assert runner.running  # the graph started
        assert old.closed and "OB_OLD" not in runner._destinations  # the old drain side came down
        assert stuck.stop_calls == 1  # the residual teardown tried its stop again
        assert runner._sources["IB_STUCK"] is stuck  # kept, and not bound over
        assert "IB_OK" in runner._sources and runner._sources["IB_OK"] is not stuck
        line = runner._failed[("inbound", "IB_STUCK")]
        assert "did not stop" in line.reason and "port release failed" in line.reason
        assert [n for n, _ in alerts.stopped] == ["IB_STUCK"]
        # A fresh drain side was built, so its backlog still drains: per-lane workers, or the
        # pooled stage dispatchers, whichever claim mode this runner defaults to.
        assert runner._dispatchers or "IB_STUCK" in runner._router_workers
    finally:
        runner._sources.pop("IB_STUCK", None)  # so the fixture's stop can finish
        await runner.stop()


async def test_n1_a_demotion_abandons_the_kept_source_like_any_listener(
    store: MessageStore, tmp_path: Path
) -> None:
    runner = _runner(_graph(tmp_path, "IB_STUCK"), store, _Alerts())
    stuck, _old = _residual(runner)
    await runner.start()

    await runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=0.5)  # never raises

    assert stuck.stop_calls == 2
    assert runner._sources == {} and not runner.running


async def test_n1_a_shutdown_still_raises_the_kept_sources_failed_stop(
    store: MessageStore, tmp_path: Path
) -> None:
    runner = _runner(_graph(tmp_path, "IB_STUCK"), store, _Alerts())
    stuck, _old = _residual(runner)
    await runner.start()

    with pytest.raises(OSError, match="port release failed"):
        await runner.stop()

    assert runner._sources == {"IB_STUCK": stuck}  # as for any failing stop
    runner._sources.clear()
    await runner.stop()


async def _hung() -> None:
    await asyncio.Event().wait()


async def test_n2_a_stop_that_raises_still_settles_abandoned_stops(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wiring_runner, "_PENDING_STOP_SETTLE_SECONDS", 0.05)
    runner = _runner(Registry(), store)
    abandoned = asyncio.create_task(_hung())
    runner._pending_source_stops = [abandoned]
    runner._sources["IB_STUCK"] = _StuckSource()  # type: ignore[assignment]

    with pytest.raises(OSError, match="port release failed"):
        await runner.stop()

    assert abandoned.cancelled() and runner._pending_source_stops == []
    runner._sources.clear()
    await runner.stop()


async def test_n2_start_settles_abandoned_stops_before_it_binds(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wiring_runner, "_PENDING_STOP_SETTLE_SECONDS", 0.05)
    runner = _runner(Registry(), store)
    abandoned = asyncio.create_task(_hung())
    runner._pending_source_stops = [abandoned]

    await runner.start()
    try:
        assert abandoned.cancelled() and runner._pending_source_stops == []
    finally:
        await runner.stop()


async def test_n4_a_failed_unwind_keeps_the_start_error(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    runner = _runner(_graph(tmp_path, "IB_STUCK"), store, _Alerts())
    stuck: Any = _StuckSource()

    async def _bind(name: str) -> None:
        runner._sources[name] = stuck

    def _fatal() -> bool:
        raise ValueError("fatal start error")

    monkeypatch.setattr(runner, "_start_inbound_unsafe", _bind)
    monkeypatch.setattr(runner, "_activate_statement_batching", _fatal)

    with (
        caplog.at_level(logging.ERROR, logger=wiring_runner.log.name),
        pytest.raises(ValueError, match="fatal start error"),
    ):
        await runner.start()

    unwind = [r for r in caplog.records if "unwind failed" in r.getMessage()]
    assert len(unwind) == 1
    assert "port release failed" in unwind[0].getMessage()
    assert unwind[0].exc_info is not None  # the stop failure keeps its traceback
    assert not runner.running and runner._sources == {"IB_STUCK": stuck}
    runner._sources.clear()
    await runner.stop()
