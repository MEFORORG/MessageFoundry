# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Five RegistryRunner defects in ``messagefoundry/pipeline/wiring_runner.py``: the refusal log's
pair table, the residual-state read, the lookup bridges, the stale per-lane records and the
connection test of a dual-role name."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import AsyncIterator
from pathlib import Path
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
    build_outbound_connection,
)
from messagefoundry.pipeline import Engine, wiring_runner
from messagefoundry.pipeline.wiring_runner import (
    FailedLine,
    RegistryRunner,
    RunnerNotRunningError,
    _RefusalLog,
)
from messagefoundry.store import MessageStore
from messagefoundry.transports import wincred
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


def test_refusal_log_bounds_pairs_that_wrote_a_line_then_held_a_row(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A peer that sends each code twice writes one line per code and then holds one row on it.
    Under the line cap, so every pair is added by a written line, not by the cap. The table must
    stay bounded across windows, and every held row is still counted: reported on a line, held by
    its pair, or held in the shared count."""
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0], max_lines=100, max_pairs=8)
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        for i in range(1000):
            now[0] = float(i)
            refusals.warning("OB", _refusal(f"c{i}"), 1, "refused")
            refusals.warning("OB", _refusal(f"c{i}"), 1, "refused")
    assert len(refusals._state) <= 200
    reported = sum(int(n) for n in re.findall(r"\((\d+) more row\(s\)", caplog.text))
    held_in_table = sum(held for _last, held in refusals._state.values())
    assert reported + held_in_table + refusals._overflow == 1000


def test_a_pair_writing_its_next_line_through_a_full_prune_reports_its_rows_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A pair whose own line triggers the prune of a full table reports its held rows as its
    own, never again inside the shared count."""
    now = [0.0]
    refusals = _RefusalLog(window=60.0, clock=lambda: now[0], max_lines=100, max_pairs=2)
    for code in ("A", "B"):
        refusals.warning("OB", _refusal(code), 1, "refused")
        refusals.warning("OB", _refusal(code), 1, "refused")  # held: 1 row each
    now[0] = 61.0
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        refusals.warning("OB", _refusal("A"), 1, "refused")
    reported = sum(int(n) for n in re.findall(r"\((\d+) more row\(s\)", caplog.text))
    held_in_table = sum(held for _last, held in refusals._state.values())
    assert reported + held_in_table + refusals._overflow == 2


def test_a_stopped_runner_left_only_a_task_reports_no_stale_lane_records() -> None:
    """A task or pool a cut teardown left is no live listener, so the records stay unreported."""
    runner = _with_records(_bare_runner(_inflight_watch=object()))
    assert runner.has_residual_state
    assert runner.inbound_failed("IB") is None
    assert runner.degraded_outbound() == {}
    assert runner.filtered_inbound() == {}


def test_a_stop_door_refuses_a_stopped_runner_left_only_a_pool() -> None:
    """Only a lane left behind lets a stop through on a stopped runner: a pool or a task a cut
    teardown left has no lane for the stop to take down."""
    runner = _bare_runner(_lookup_executor=object())
    assert runner.has_residual_state
    with pytest.raises(RunnerNotRunningError):
        runner._require_running("OB", stop=True)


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


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "start-in-progress.db")
    yield s
    await s.close()


def _slow_start_step(
    runner: RegistryRunner, monkeypatch: pytest.MonkeyPatch, *, fail: bool = False
) -> tuple[asyncio.Event, asyncio.Event]:
    """Hold ``start()`` part-way, after its lanes are recorded and before ``_running`` turns
    true: the FhirLookup CA check runs between the outbound builds and the inbound binds."""
    reached, release = asyncio.Event(), asyncio.Event()

    async def held_check(*a: object, **k: object) -> dict[str, Exception]:
        _with_records(runner)
        reached.set()
        await release.wait()
        if fail:
            raise RuntimeError("fatal start error")
        return {}

    monkeypatch.setattr(runner, "check_fhir_lookup_anchors", held_check)
    return reached, release


async def test_a_start_in_progress_reports_its_failed_and_filtered_lanes(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """BACKLOG #6778: during a slow start, a lane that already failed reads failed, not stopped.
    ``out`` is one this start records itself: its directory does not exist, so its build fails
    before the held step. The rest are records written at the held step."""
    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            "out",
            ConnectionSpec(
                ConnectorType.FILE,
                {
                    "directory": str(tmp_path / "not-there"),
                    "filename": "{MSH-10}.hl7",
                    "validate_directory": True,
                },
            ),
        )
    )
    runner = RegistryRunner(
        reg, store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )
    reached, release = _slow_start_step(runner, monkeypatch)
    start = asyncio.create_task(runner.start())
    try:
        await asyncio.wait_for(reached.wait(), 5.0)
        assert not runner.running
        assert runner.outbound_failed("out") is not None
        assert "out" in runner.degraded_outbound()
        assert runner.inbound_failed("IB") == "inbound failed"
        assert runner.outbound_failed("OB") == "outbound failed"
        assert runner.degraded_inbound() == {"IB": "inbound failed"}
        assert runner.degraded_outbound()["OB"] == "outbound failed"
        assert runner.inbound_filtered("IB2") == "parked"
        assert runner.outbound_filtered("OB2") == "parked"
        assert runner.filtered_inbound() == {"IB2": "parked"}
        assert runner.filtered_outbound() == {"OB2": "parked"}
    finally:
        release.set()
        await start
        await runner.stop()


async def test_an_unwound_start_stops_reporting_its_lane_records(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: a start that unwinds reports none of them once it has unwound."""
    runner = RegistryRunner(
        Registry(), store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )
    reached, release = _slow_start_step(runner, monkeypatch, fail=True)
    start = asyncio.create_task(runner.start())
    try:
        await asyncio.wait_for(reached.wait(), 5.0)
    finally:
        release.set()
    with pytest.raises(RuntimeError, match="fatal start error"):
        await start
    assert not runner.running
    assert runner.inbound_failed("IB") is None
    assert runner.degraded_outbound() == {}
    assert runner.filtered_inbound() == {}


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


async def test_credential_test_route_reaches_the_outbound_half_of_a_dual_role_name(
    engine: Engine,
    client: httpx.AsyncClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The credential probe takes the same ``role`` as the plain one: a File outbound carrying the
    credential behind an MLLP inbound of the same name is reachable."""
    monkeypatch.setattr(wincred, "is_supported", lambda: False)  # a fixed build refusal, any host
    reg = Registry()
    reg.add_inbound(
        InboundConnection("DUAL", ConnectionSpec(ConnectorType.MLLP, {"port": 2575}), router="r")
    )
    reg.add_outbound(
        OutboundConnection(
            "DUAL",
            ConnectionSpec(
                ConnectorType.FILE,
                {
                    "directory": str(tmp_path / "share"),
                    "credential_username": "svc",
                    "credential_password": "pw",
                },
            ),
        )
    )
    engine.add_registry(reg)
    inbound = await client.post("/connections/DUAL/test-credential")
    assert inbound.status_code == 400, inbound.text  # the MLLP inbound has no credential
    outbound = await client.post(
        "/connections/DUAL/test-credential", params={"role": "destination"}
    )
    assert outbound.status_code == 200, outbound.text
    assert outbound.json()["direction"] == "out"
