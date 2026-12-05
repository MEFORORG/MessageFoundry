# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Five RegistryRunner defects in ``messagefoundry/pipeline/wiring_runner.py``: the refusal log's
pair table, the residual-state read, the lookup bridges, the stale per-lane records and the
connection test of a dual-role name."""

from __future__ import annotations

import asyncio
import logging
import re
from concurrent.futures import CancelledError as FutureCancelledError
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from messagefoundry.api import create_app
from messagefoundry.config.db_lookup import DbLookupError
from messagefoundry.config.fhir_lookup import FhirLookupError
from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
)
from messagefoundry.pipeline import Engine, wiring_runner
from messagefoundry.pipeline.wiring_runner import FailedLine, RegistryRunner, _RefusalLog
from messagefoundry.transports.base import NegativeAckError

# --- the refusal log's pair table stays bounded ----------------------------------------------


def _refusal(code: str) -> NegativeAckError:
    return NegativeAckError("refused", code=code, permanent=True)


def test_refusal_log_bounds_pairs_held_by_the_line_cap(caplog: pytest.LogCaptureFixture) -> None:
    """A peer cycling its code past the per-window line cap adds one held pair per code. The table
    must stay bounded, and the rows it could not hold per pair are still reported on a later line."""
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0], max_lines=1, max_pairs=8)
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        refusals.warning("OB", _refusal("first"), 1, "refused")  # spends the window's one line
        for i in range(1000):
            refusals.warning("OB", _refusal(f"c{i}"), 1, "refused")
    assert len(refusals._state) <= 16
    assert refusals._prune_at <= 16
    held_in_table = sum(held for _last, held in refusals._state.values())
    caplog.clear()
    now[0] = 61.0  # a new window: the next line reports what was held over the cap
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        refusals.warning("OB", _refusal("later"), 1, "refused")
    overflow = 1000 - held_in_table
    assert overflow > 0
    assert f"{overflow} more row(s)" in caplog.text


def test_refusal_log_stays_bounded_when_written_pairs_are_held_across_windows(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Each window a peer sends new codes, each twice: the first row writes a line, the second is
    held under that pair's own window. A held pair is never written again, so the table must not
    keep it for ever, and no held row may go unaccounted (review round-8e497be6, F1 and F6)."""
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0], max_lines=2, max_pairs=8)
    windows = 200
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        for w in range(windows):
            now[0] = w * 60.0
            for j in range(2):
                refusals.warning("OB", _refusal(f"w{w}c{j}"), 1, "refused")
                refusals.warning("OB", _refusal(f"w{w}c{j}"), 1, "refused")
            assert len(refusals._state) <= 16
            assert refusals._prune_at <= 16
    reported = sum(
        int(m)
        for m in re.findall(
            r"\((\d+) more row\(s\) refused or dead-lettered on any connection", caplog.text
        )
    )
    in_table = sum(held for _last, held in refusals._state.values())
    assert reported + in_table + refusals._overflow == windows * 2


_REPORTED = re.compile(r"\((\d+) more row\(s\) ")


def test_refusal_log_counts_a_writing_pair_once_when_its_prune_folds(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A full table of held pairs whose windows closed is folded by the prune a write runs. The
    writing pair's own held rows must be reported once, not once as its own and again in the
    shared count (review round-405ed83b, finding 1)."""
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0], max_pairs=3)
    for name in ("a", "b", "c"):
        refusals.warning(name, _refusal("AR"), 1, "refused")
        refusals.warning(name, _refusal("AR"), 1, "refused")  # held: 1 row
    caplog.clear()
    now[0] = 60.0
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        refusals.warning("a", _refusal("AR"), 1, "refused")
    reported = sum(int(m) for m in _REPORTED.findall(caplog.text))
    in_table = sum(held for _last, held in refusals._state.values())
    assert reported + in_table + refusals._overflow == 3
    assert "(1 more row(s) refused with this code on this connection" in caplog.text


def test_refusal_log_keeps_per_pair_counts_below_the_pair_cap() -> None:
    """Under the cap nothing changes: each held pair keeps its own count."""
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0], max_lines=1, max_pairs=8)
    refusals.warning("OB", _refusal("first"), 1, "refused")
    refusals.warning("OB", _refusal("second"), 3, "refused")
    assert refusals.held("OB", "second") == 3


# --- residual state names everything a cut teardown can leave ---------------------------------


def _bare_runner(**attrs: object) -> RegistryRunner:
    runner = RegistryRunner(
        Registry(),
        None,  # type: ignore[arg-type]
        egress=EgressSettings(deny_by_default=False),
    )
    for key, value in attrs.items():
        setattr(runner, key, value)
    return runner


def test_a_never_started_runner_has_no_residual_state() -> None:
    assert _bare_runner().has_residual_state is False


@pytest.mark.parametrize(
    "attrs",
    [
        {"_fuse_route_executor": object()},
        {"_fuse_transform_executor": object()},
        {"_lookup_executor": object()},
        {"_sandbox_sessions": {"IB": object()}},
        {"_conn_event_drainer": object()},
        {"_shard_watchdog": object()},
        {"_inflight_watch": object()},
    ],
)
def test_residual_state_covers_what_teardown_clears_after_the_dispatchers(
    attrs: dict[str, object],
) -> None:
    """With no source, worker, destination or dispatcher left, a teardown cut after the
    dispatchers cleared can still leave a pool, a sandbox worker or a background task."""
    assert _bare_runner(**attrs).has_residual_state is True


async def test_residual_state_counts_a_pending_detached_close() -> None:
    gate = asyncio.Event()
    task: asyncio.Task[object] = asyncio.create_task(gate.wait())
    runner = _bare_runner()
    runner._lookup_close_tasks.add(task)
    try:
        assert runner.has_residual_state is True
    finally:
        gate.set()
        await task


# --- the lookup bridges map every escape to the Handler's own error ---------------------------


class _ParkedFhir:
    def __init__(self) -> None:
        self.task: asyncio.Task[Any] | None = None
        self.started = asyncio.Event()

    async def read(self, connection: str, query: str, params: object) -> dict[str, Any]:
        self.task = asyncio.current_task()
        self.started.set()
        await asyncio.Event().wait()
        return {}

    def abandon(self, connection: str, future: object) -> None:
        pass


async def test_a_fhir_lookup_the_loop_cancels_raises_fhir_lookup_error() -> None:
    executor = _ParkedFhir()
    runner = _bare_runner(_fhir_lookup_executor=executor, _loop=asyncio.get_running_loop())
    call = asyncio.create_task(asyncio.to_thread(runner._run_fhir_lookup, "FL", "Patient/1"))
    await executor.started.wait()
    assert executor.task is not None
    executor.task.cancel()
    with pytest.raises(FhirLookupError, match="cancelled"):
        await call


class _CancelledAfterTheCheck:
    """A lookup future the loop cancels after the wait ran out and after the bridge read
    ``cancelled()``: it is done, and reading its exception raises the cancel."""

    def result(self, timeout: float | None = None) -> object:
        raise TimeoutError

    def cancelled(self) -> bool:
        return False

    def done(self) -> bool:
        return True

    def exception(self, timeout: float | None = None) -> BaseException | None:
        raise FutureCancelledError


def test_a_fhir_lookup_cancelled_after_the_wait_ran_out_raises_fhir_lookup_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _submit(coro: Any, loop: object, error: object, what: str) -> _CancelledAfterTheCheck:
        coro.close()
        return _CancelledAfterTheCheck()

    monkeypatch.setattr(wiring_runner, "_submit_to_loop", _submit)
    runner = _bare_runner(_fhir_lookup_executor=_Query(), _loop=object())
    with pytest.raises(FhirLookupError, match="cancelled"):
        runner._run_fhir_lookup("FL", "Patient/1")


class _Query:
    async def query(self, connection: str, statement: str, params: object) -> list[Any]:
        return []

    async def read(self, connection: str, query: str, params: object) -> dict[str, Any]:
        return {}


def _closed_loop() -> asyncio.AbstractEventLoop:
    loop = asyncio.new_event_loop()
    loop.close()
    return loop


def test_a_db_lookup_on_a_closed_loop_raises_db_lookup_error() -> None:
    runner = _bare_runner(_lookup_executor=_Query(), _loop=_closed_loop())
    with pytest.raises(DbLookupError, match="loop"):
        runner._run_lookup("DB", "select 1", None)


def test_a_fhir_lookup_on_a_closed_loop_raises_fhir_lookup_error() -> None:
    runner = _bare_runner(_fhir_lookup_executor=_Query(), _loop=_closed_loop())
    with pytest.raises(FhirLookupError, match="loop"):
        runner._run_fhir_lookup("FL", "Patient/1")


# --- a stopped runner reports no failed or filtered lane ----------------------------------------


def _with_records(runner: RegistryRunner) -> RegistryRunner:
    runner._failed[("inbound", "IB")] = FailedLine("inbound failed", False)
    runner._failed[("outbound", "OB")] = FailedLine("outbound failed", False)
    runner._filtered[("inbound", "IB2")] = "parked"
    runner._filtered[("outbound", "OB2")] = "parked"
    return runner


def test_a_stopped_runner_reports_no_stale_lane_records() -> None:
    runner = _with_records(_bare_runner())
    assert not runner.running and not runner.has_residual_state
    assert runner.inbound_failed("IB") is None
    assert runner.outbound_failed("OB") is None
    assert runner.degraded_inbound() == {}
    assert runner.degraded_outbound() == {}
    assert runner.inbound_filtered("IB2") is None
    assert runner.outbound_filtered("OB2") is None
    assert runner.filtered_inbound() == {}
    assert runner.filtered_outbound() == {}


def test_a_runner_with_residual_state_still_reports_its_lane_records() -> None:
    """A teardown that did not finish can leave a listener live, so its records still show."""
    runner = _with_records(_bare_runner(_sources={"IB": object()}))
    assert runner.inbound_failed("IB") == "inbound failed"
    assert runner.degraded_outbound() == {"OB": "outbound failed"}
    assert runner.filtered_inbound() == {"IB2": "parked"}


async def test_an_alert_rule_does_not_restart_a_parked_inbound_on_a_stopped_runner() -> None:
    """The DR park is a control, not a display: a rule firing while the runner is stopped (a
    restart, a promotion) must still find the marker and leave the parked inbound alone
    (review round-8e497be6, F3)."""
    from messagefoundry.api.app import _alert_control_action  # noqa: PLC0415

    runner = _with_records(_bare_runner())
    assert not runner.running and not runner.has_residual_state
    restarted: list[str] = []

    async def _restart(name: str) -> None:
        restarted.append(name)

    runner.restart_inbound = _restart  # type: ignore[method-assign,assignment]
    engine_stub = SimpleNamespace(registry_runner=runner)
    await _alert_control_action(
        engine_stub,  # type: ignore[arg-type]
        "restart_inbound",
        "IB2",
        default_target=False,
    )
    assert restarted == []


# --- a dual-role name's outbound half can be tested ---------------------------------------------


def _dual_registry() -> Registry:
    reg = Registry()
    reg.add_inbound(
        InboundConnection("DUAL", ConnectionSpec(ConnectorType.MLLP, {"port": 2575}), router="r")
    )
    reg.add_outbound(
        OutboundConnection(
            "DUAL",
            ConnectionSpec(
                ConnectorType.MLLP, {"host": "127.0.0.1", "port": 9, "connect_timeout": 1.0}
            ),
        )
    )
    return reg


def test_build_test_connector_builds_the_outbound_half_when_asked() -> None:
    runner = RegistryRunner(
        _dual_registry(),
        None,  # type: ignore[arg-type]
        egress=EgressSettings(deny_by_default=False),
    )
    assert runner.build_test_connector("DUAL")[0] == "in"  # unchanged without a direction
    assert runner.build_test_connector("DUAL", direction="out")[0] == "out"


@pytest.fixture
async def engine(tmp_path: Path):
    eng = await Engine.create(
        tmp_path / "api.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


@pytest.fixture
async def client(engine: Engine):
    transport = httpx.ASGITransport(app=create_app(engine, allow_no_auth=True))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        yield c


async def test_connection_test_route_reaches_the_outbound_half_of_a_dual_role_name(
    engine: Engine, client: httpx.AsyncClient
) -> None:
    engine.add_registry(_dual_registry())
    inbound = await client.post("/connections/DUAL/test")
    assert inbound.status_code == 200, inbound.text
    assert inbound.json()["direction"] == "in"
    outbound = await client.post("/connections/DUAL/test", params={"role": "destination"})
    assert outbound.status_code == 200, outbound.text
    assert outbound.json()["direction"] == "out"
    assert outbound.json()["supported"] is True
