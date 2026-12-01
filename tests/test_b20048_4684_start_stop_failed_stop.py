# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A failed inbound stop on the runner's start and stop paths (vault BACKLOG #4684, engine PR
2560's findings N1, N2 and N4, kept open in ADR 0157 Amendment B's *Not changed here*).

* N1, kept as built (decided): ``start()`` on residual state re-runs the teardown and refuses
  while a source's stop keeps failing, with the drain side left as it was. The N1 test pins that.
* N2: ``stop()`` settled a prior demotion's abandoned stops only after a teardown that did not
  raise, and ``start()`` never settled them.
* N4: a stop failure in ``start()``'s failed-start unwind replaced the start error.

The N2 and N4 tests are red on the code before the fix; the N1 test is a pin, green there too.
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
from messagefoundry.config.wiring import ConnectionSpec, InboundConnection, Registry
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.wiring_runner import RegistryRunner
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


async def test_n1_start_refuses_while_a_stop_keeps_failing(
    store: MessageStore, tmp_path: Path
) -> None:
    """A pin of the decided N1 behaviour: the failed stop leaves the drain side built on purpose,
    so start() refuses rather than build a second graph over it."""
    runner = _runner(_graph(tmp_path, "IB_STUCK"), store, _Alerts())
    stuck, old = _residual(runner)
    try:
        with pytest.raises(OSError, match="port release failed"):
            await runner.start()

        assert not runner.running
        assert stuck.stop_calls == 1
        # The drain side was not rebuilt, nor torn down under the possibly live listener.
        assert not old.closed and list(runner._destinations) == ["OB_OLD"]
        assert runner._sources == {"IB_STUCK": stuck} and not runner._dispatchers
    finally:
        runner._sources.clear()
        runner._destinations.clear()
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
    try:
        with pytest.raises(OSError, match="port release failed"):
            await runner.stop()

        assert abandoned.cancelled() and runner._pending_source_stops == []
    finally:
        runner._sources.clear()
        await runner.stop()


async def test_n2_start_settles_abandoned_stops_before_it_binds(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wiring_runner, "_PENDING_STOP_SETTLE_SECONDS", 0.05)
    runner = _runner(_graph(tmp_path, "IB_A"), store)
    abandoned = asyncio.create_task(_hung())
    runner._pending_source_stops = [abandoned]
    settled_at_bind: list[bool] = []

    async def _bind(name: str) -> None:
        settled_at_bind.append(abandoned.done())  # the bind sees the settle already done

    monkeypatch.setattr(runner, "_start_inbound_unsafe", _bind)

    await runner.start()
    try:
        assert settled_at_bind == [True]
        assert abandoned.cancelled() and runner._pending_source_stops == []
    finally:
        await runner.stop()


async def test_n2_a_cancelled_settle_hands_its_stops_back(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A start() cut during its settle must not lose the abandoned stops: the next stop() settles
    them."""
    monkeypatch.setattr(wiring_runner, "_PENDING_STOP_SETTLE_SECONDS", 30.0)
    runner = _runner(Registry(), store)
    abandoned = asyncio.create_task(_hung())
    runner._pending_source_stops = [abandoned]

    starting = asyncio.create_task(runner.start())
    await asyncio.sleep(0.05)  # into the settle's wait
    starting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await starting

    assert runner._pending_source_stops == [abandoned] and not abandoned.done()
    monkeypatch.setattr(wiring_runner, "_PENDING_STOP_SETTLE_SECONDS", 0.05)
    await runner.stop()
    assert abandoned.cancelled() and runner._pending_source_stops == []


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

    try:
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
    finally:
        runner._sources.clear()
        await runner.stop()
