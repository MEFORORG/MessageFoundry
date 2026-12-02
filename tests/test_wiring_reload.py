# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Atomic config reload (quiesce-and-swap) on a running RegistryRunner / Engine.

Covers the CD linchpin: applying a new code-first graph to a *running* engine without losing
in-flight outbox deliveries, and rejecting a bad/empty config without disturbing the live graph.
"""

from __future__ import annotations

import asyncio
import contextlib
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, cast

import pytest

from messagefoundry.config.environments import load_environment_values
from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.tls_policy import HopPosture
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
    WiringError,
    load_config,
)
from messagefoundry.pipeline import Engine
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStatus, MessageStore, OutboxStatus, Stage
from messagefoundry.store.base import Store
from messagefoundry.transports.base import DestinationConnector

ADT = (
    "MSH|^~\\&|SENDINGAPP|SENDINGFAC|RECV|RFAC|20260604||ADT^A01|MSG1|P|2.5.1\r"
    "EVN|A01|20260604\r"
    "PID|1||100^^^H^MR||DOE^JANE\r"
)
ADT2 = ADT.replace("MSG1", "MSG2")


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "reload.db")
    yield s
    await s.close()


# --- helpers -----------------------------------------------------------------


def _registry(inbox: Path, outdir: Path, route, handlers: dict) -> Registry:
    reg = Registry()
    reg.add_outbound(
        OutboundConnection(
            "file_out",
            ConnectionSpec(
                ConnectorType.FILE, {"directory": str(outdir), "filename": "{MSH-10}.hl7"}
            ),
        )
    )
    reg.add_inbound(
        InboundConnection(
            "file_in",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 0.02},
            ),
            router="r",
        )
    )
    reg.add_router("r", route)
    for name, fn in handlers.items():
        reg.add_handler(name, fn)
    return reg


def _deliver_registry(inbox: Path, outdir: Path) -> Registry:
    """A registry that routes every message to file_out (→ outdir)."""
    return _registry(inbox, outdir, lambda m: ["h"], {"h": lambda m: Send("file_out", m)})


async def _until_stat(store: Store, status: str, expected: int, timeout: float = 3.0) -> None:
    elapsed = 0.0
    while (await store.stats()).get(status, 0) != expected:
        await asyncio.sleep(0.02)
        elapsed += 0.02
        if elapsed > timeout:
            raise AssertionError(f"{status} != {expected} within timeout")


async def _until_message(
    store: MessageStore, status: str, *, channel_id: str = "file_in", timeout: float = 3.0
) -> None:
    elapsed = 0.0
    while not await store.list_messages(
        channel_id=channel_id, status=status, allowed_channels=None
    ):
        await asyncio.sleep(0.02)
        elapsed += 0.02
        if elapsed > timeout:
            raise AssertionError(f"no {status} message within timeout")


class _Recorder(DestinationConnector):
    """Destination connector that records payloads and returns immediately."""

    def __init__(self) -> None:
        self.delivered: list[str] = []

    async def send(self, payload: str, *, metadata: Mapping[str, str] | None = None) -> None:
        self.delivered.append(payload)

    async def aclose(self) -> None:
        return None


class _Gate(DestinationConnector):
    """Destination connector that blocks every send until ``event`` is set."""

    def __init__(self) -> None:
        self.event = asyncio.Event()
        self.delivered: list[str] = []

    async def send(self, payload: str, *, metadata: Mapping[str, str] | None = None) -> None:
        await self.event.wait()
        self.delivered.append(payload)

    async def aclose(self) -> None:
        return None


# --- runner-level reload -----------------------------------------------------


async def test_reload_swaps_router_and_handler(store: MessageStore, tmp_path: Path) -> None:
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir()

    # v1: the router forwards nowhere → the first message is logged UNROUTED, never delivered.
    runner = RegistryRunner(
        _registry(inbox, outdir, lambda m: [], {}),
        store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        (inbox / "a.hl7").write_bytes(ADT.encode("utf-8"))
        await _until_message(store, MessageStatus.UNROUTED.value)

        # v2: now route → handler → file_out. Reload applies the new logic live.
        await runner.reload(_deliver_registry(inbox, outdir))
        (inbox / "b.hl7").write_bytes(ADT2.encode("utf-8"))
        await _until_stat(store, OutboxStatus.DONE.value, 1)
    finally:
        await runner.stop()

    assert (outdir / "MSG2.hl7").exists()  # delivered under the new graph
    assert not (outdir / "MSG1.hl7").exists()  # the pre-reload message stayed unrouted


async def test_reload_changes_outbound_directory(store: MessageStore, tmp_path: Path) -> None:
    inbox, out_a, out_b = tmp_path / "in", tmp_path / "outA", tmp_path / "outB"
    inbox.mkdir()

    runner = RegistryRunner(
        _deliver_registry(inbox, out_a),
        store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        (inbox / "a.hl7").write_bytes(ADT.encode("utf-8"))
        await _until_stat(store, OutboxStatus.DONE.value, 1)
        assert (out_a / "MSG1.hl7").exists()

        # Reload changes file_out's directory (connector settings change → connector is rebuilt).
        await runner.reload(_deliver_registry(inbox, out_b))
        (inbox / "b.hl7").write_bytes(ADT2.encode("utf-8"))
        await _until_stat(store, OutboxStatus.DONE.value, 2)
    finally:
        await runner.stop()

    assert (out_b / "MSG2.hl7").exists()  # new traffic went to the new directory


async def test_reload_rebuilds_an_outbound_whose_hop_attestation_alone_changed(
    store: MessageStore, tmp_path: Path
) -> None:
    """The hop attestation and cleartext acceptance live outside `spec`, but the connector's hop gate
    is built from them. An edit to one of them alone must rebuild the connector, or a withdrawn
    attestation keeps ALLOWing the hop until a restart while every report says it is gone. The
    unchanged reload is the control: it must keep the connector warm."""
    import dataclasses

    inbox, out = tmp_path / "in", tmp_path / "out"
    inbox.mkdir()
    runner = RegistryRunner(
        _deliver_registry(inbox, out),
        store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        first = runner._destinations["file_out"]
        await runner.reload(_deliver_registry(inbox, out))
        assert runner._destinations["file_out"] is first  # nothing changed: kept warm

        attested = _deliver_registry(inbox, out)
        attested.outbound["file_out"] = dataclasses.replace(
            attested.outbound["file_out"],
            tls_hop_attested=True,
            tls_hop_attested_reason="TLS terminates at the site's stunnel sidecar",
        )
        await runner.reload(attested)
        assert runner._destinations["file_out"] is not first
    finally:
        await runner.stop()


async def test_reload_rebuilds_an_outbound_whose_revocation_attestation_alone_changed(
    store: MessageStore, tmp_path: Path
) -> None:
    """The same rule for ADR 0173's ``tls_revocation_attested``, which also lives outside `spec` and
    feeds the connector's revocation guard at construction. Withdrawing it alone must rebuild the
    connector, or the old guard keeps crossing the hop until a restart."""
    import dataclasses

    inbox, out = tmp_path / "in", tmp_path / "out"
    inbox.mkdir()
    attested = _deliver_registry(inbox, out)
    attested.outbound["file_out"] = dataclasses.replace(
        attested.outbound["file_out"],
        tls_revocation_attested=True,
        tls_revocation_attested_reason="partner PKI runs OCSP at the site edge",
    )
    runner = RegistryRunner(
        attested, store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )
    await runner.start()
    try:
        first = runner._destinations["file_out"]
        await runner.reload(_deliver_registry(inbox, out))
        assert runner._destinations["file_out"] is not first
    finally:
        await runner.stop()


async def test_reload_preserves_inflight_outbox(store: MessageStore, tmp_path: Path) -> None:
    """Rows already claimed/sending when a reload happens must still be delivered (no loss)."""
    reg = Registry()
    reg.add_outbound(
        OutboundConnection("out", ConnectionSpec(ConnectorType.FILE, {"directory": str(tmp_path)}))
    )
    runner = RegistryRunner(
        reg, store, poll_interval=0.02, claim_limit=20, egress=EgressSettings(deny_by_default=False)
    )
    await runner.start()
    gate = _Gate()
    runner._destinations["out"] = gate  # block delivery so rows are in-flight across the reload

    for i in range(5):
        await store.enqueue_message(
            channel_id="c", raw=ADT, deliveries=[("out", f"p{i}")], source_type="file"
        )
    runner.notify_work()
    await asyncio.sleep(0.1)  # let the worker claim the batch and block in send()

    # Reload with the SAME outbound spec: the worker is not bounced and keeps the in-flight batch.
    same = Registry()
    same.add_outbound(
        OutboundConnection("out", ConnectionSpec(ConnectorType.FILE, {"directory": str(tmp_path)}))
    )
    await runner.reload(same)

    gate.event.set()  # release delivery
    try:
        await _until_stat(store, OutboxStatus.DONE.value, 5)
    finally:
        await runner.stop()
    assert len(gate.delivered) == 5  # nothing dropped by the reload


async def test_reload_build_check_rejects_bad_connector(
    store: MessageStore, tmp_path: Path
) -> None:
    """A new config whose connector can't be built is rejected BEFORE quiesce — old graph intact."""
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir()
    runner = RegistryRunner(
        _deliver_registry(inbox, outdir),
        store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()

    bad = _registry(inbox, outdir, lambda m: ["h"], {"h": lambda m: Send("file_out", m)})
    # Replace file_out with a FILE connector missing its required 'directory' setting.
    bad.outbound["file_out"] = OutboundConnection(
        "file_out", ConnectionSpec(ConnectorType.FILE, {})
    )
    try:
        with pytest.raises(WiringError):
            await runner.reload(bad)
        # The original graph is untouched and still delivering.
        (inbox / "a.hl7").write_bytes(ADT.encode("utf-8"))
        await _until_stat(store, OutboxStatus.DONE.value, 1)
    finally:
        await runner.stop()
    assert (outdir / "MSG1.hl7").exists()


async def test_route_to_unknown_outbound_is_error(store: MessageStore, tmp_path: Path) -> None:
    """A handler that Sends to an unregistered outbound is recorded ERROR, never accept-and-strand."""
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir()
    reg = _registry(inbox, outdir, lambda m: ["h"], {"h": lambda m: Send("nope", m)})
    runner = RegistryRunner(
        reg, store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )
    await runner.start()
    try:
        (inbox / "a.hl7").write_bytes(ADT.encode("utf-8"))
        await _until_message(store, MessageStatus.ERROR.value)
    finally:
        await runner.stop()
    assert (await store.stats()) == {}  # no outbox row was enqueued (not stranded)
    assert not (outdir / "MSG1.hl7").exists()


async def test_reload_removed_outbound_keeps_draining(store: MessageStore, tmp_path: Path) -> None:
    """An outbound dropped by the new config still drains rows already queued to it."""
    reg = Registry()
    reg.add_outbound(
        OutboundConnection("out", ConnectionSpec(ConnectorType.FILE, {"directory": str(tmp_path)}))
    )
    runner = RegistryRunner(
        reg, store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )
    await runner.start()
    rec = _Recorder()
    runner._destinations["out"] = rec

    for i in range(3):
        await store.enqueue_message(
            channel_id="c", raw=ADT, deliveries=[("out", f"p{i}")], source_type="file"
        )

    # Reload to a graph WITHOUT "out" — its lingering worker must finish draining the 3 rows.
    other = Registry()
    other.add_outbound(
        OutboundConnection(
            "other", ConnectionSpec(ConnectorType.FILE, {"directory": str(tmp_path / "z")})
        )
    )
    await runner.reload(other)
    try:
        await _until_stat(store, OutboxStatus.DONE.value, 3)
    finally:
        await runner.stop()
    assert len(rec.delivered) == 3
    assert "out" not in runner.registry.outbound  # gone from the live graph, but rows still drained


# --- engine-level reload (load_config from a directory) ----------------------


def _write_valid_config(cfg: Path, inbox: Path, outdir: Path) -> None:
    cfg.mkdir(parents=True, exist_ok=True)
    inbox.mkdir(parents=True, exist_ok=True)
    body = (
        "from messagefoundry import inbound, outbound, router, handler, Send, File\n"
        f"inbound('IB_T_ADT', File(directory={str(inbox)!r}, pattern='*.hl7', "
        "poll_seconds=0.02), router='r')\n"
        f"outbound('FILE-OUT_T_ADT', File(directory={str(outdir)!r}, filename='{{MSH-10}}.hl7'))\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return Send('FILE-OUT_T_ADT', msg)\n"
    )
    (cfg / "cfg.py").write_text(body, encoding="utf-8")


async def test_engine_reload_invalid_config_leaves_graph_untouched(tmp_path: Path) -> None:
    inbox, outdir, good = tmp_path / "in", tmp_path / "out", tmp_path / "good"
    _write_valid_config(good, inbox, outdir)
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    eng.add_registry(load_config(good))
    await eng.start()
    try:
        bad = tmp_path / "bad"
        bad.mkdir()
        (bad / "bad.py").write_text(
            "from messagefoundry import inbound, File\n"
            "inbound('IB_T_ADT', File(directory='.', pattern='*.hl7'), router='missing')\n",
            encoding="utf-8",
        )
        with pytest.raises(WiringError):
            await eng.reload(bad)

        # The good graph is still live and still delivering.
        assert eng.registry_runner is not None
        assert "IB_T_ADT" in eng.registry_runner.registry.inbound
        (inbox / "a.hl7").write_bytes(ADT.encode("utf-8"))
        await _until_stat(eng.store, OutboxStatus.DONE.value, 1)
    finally:
        await eng.stop()
    assert (outdir / "MSG1.hl7").exists()


async def test_engine_reload_missing_dir_raises(tmp_path: Path) -> None:
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    await eng.start()
    try:
        with pytest.raises(FileNotFoundError):
            await eng.reload(tmp_path / "does_not_exist")
    finally:
        await eng.stop()


async def test_engine_reload_empty_dir_refused(tmp_path: Path) -> None:
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    await eng.start()
    empty = tmp_path / "empty"
    empty.mkdir()
    try:
        with pytest.raises(WiringError):
            await eng.reload(empty)
    finally:
        await eng.stop()


def _write_bad_connector_config(cfg: Path, inbox: Path) -> None:
    """Valid wiring (router resolves) but an outbound connector that fails to build (no directory)."""
    cfg.mkdir(parents=True, exist_ok=True)
    inbox.mkdir(parents=True, exist_ok=True)
    body = (
        "from messagefoundry import inbound, outbound, router, handler, Send, File\n"
        "from messagefoundry.config.wiring import ConnectionSpec\n"
        "from messagefoundry.config.models import ConnectorType\n"
        f"inbound('IB_T_ADT', File(directory={str(inbox)!r}, pattern='*.hl7', "
        "poll_seconds=0.02), router='r')\n"
        "outbound('OUT_BAD', ConnectionSpec(ConnectorType.FILE, {}))\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return Send('OUT_BAD', msg)\n"
    )
    (cfg / "cfg.py").write_text(body, encoding="utf-8")


async def test_engine_reload_no_runner_start_failure_resets(tmp_path: Path) -> None:
    """If the first (no-runner) reload fails to start, the runner ref is cleared so a retry works."""
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    await eng.start()
    assert eng.registry_runner is None
    try:
        bad = tmp_path / "badconn"
        _write_bad_connector_config(bad, tmp_path / "in")
        with pytest.raises(ValueError):
            await eng.reload(bad)
        assert eng.registry_runner is None  # not wedged with a half-started runner

        good = tmp_path / "good"
        _write_valid_config(good, tmp_path / "in2", tmp_path / "out2")
        await eng.reload(good)
        assert eng.registry_runner is not None and eng.registry_runner.running
    finally:
        await eng.stop()


async def test_engine_reload_starts_graph_when_none_loaded(tmp_path: Path) -> None:
    inbox, outdir, good = tmp_path / "in", tmp_path / "out", tmp_path / "good"
    _write_valid_config(good, inbox, outdir)
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    await eng.start()  # no registry added
    assert eng.registry_runner is None
    try:
        await eng.reload(good)
        assert eng.registry_runner is not None and eng.registry_runner.running
        (inbox / "a.hl7").write_bytes(ADT.encode("utf-8"))
        await _until_stat(eng.store, OutboxStatus.DONE.value, 1)
    finally:
        await eng.stop()
    assert (outdir / "MSG1.hl7").exists()


async def test_engine_two_overlapping_first_loads_start_one_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two reloads on an engine with no graph overlap in the first load's build check, which awaits
    a worker thread. Exactly one runner starts and the engine holds it; the second reload applies to
    that runner. Red (engine PR 2815): both passed the check and both called add_registry, so the
    first runner started and was orphaned, out of engine.stop()'s reach."""
    good = tmp_path / "good"
    _write_valid_config(good, tmp_path / "in", tmp_path / "out")
    started: list[RegistryRunner] = []
    real_start = RegistryRunner.start
    real_check = RegistryRunner.build_check_off_loop

    async def recording_start(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        started.append(self)
        await real_start(self, *args, **kwargs)

    entered: list[RegistryRunner] = []
    both_in = asyncio.Event()

    async def slow_check(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        # Holds each check open until the other reload has reached its own, so on the unfixed
        # engine the two overlap every time. Bounded, because the fix keeps the second out.
        entered.append(self)
        if len(entered) >= 2:
            both_in.set()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(both_in.wait(), timeout=1.0)
        await real_check(self, *args, **kwargs)

    monkeypatch.setattr(RegistryRunner, "start", recording_start)
    monkeypatch.setattr(RegistryRunner, "build_check_off_loop", slow_check)
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    await eng.start()
    assert eng.registry_runner is None
    try:
        results = await asyncio.gather(eng.reload(good), eng.reload(good), return_exceptions=True)
        assert not [r for r in results if isinstance(r, BaseException)], results
        assert len(started) == 1, started
        assert eng.registry_runner is started[0] and started[0].running
    finally:
        await eng.stop()
        for orphan in started:
            if orphan is not eng.registry_runner:
                await orphan.stop()


async def test_engine_first_load_does_not_start_a_runner_after_a_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stop that lands while a first load awaits its threaded build check finds no runner to
    stop. The load then installs nothing and starts nothing. Red (engine PR 2815, Lander hold
    6698688363 item 4): the load went on to add_registry and started a runner after the stop."""
    good = tmp_path / "good"
    _write_valid_config(good, tmp_path / "in", tmp_path / "out")
    started: list[RegistryRunner] = []
    real_start = RegistryRunner.start
    real_check = RegistryRunner.build_check_off_loop
    in_check = asyncio.Event()
    release = asyncio.Event()

    async def recording_start(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        started.append(self)
        await real_start(self, *args, **kwargs)

    async def held_check(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        in_check.set()
        await release.wait()
        await real_check(self, *args, **kwargs)

    monkeypatch.setattr(RegistryRunner, "start", recording_start)
    monkeypatch.setattr(RegistryRunner, "build_check_off_loop", held_check)
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    await eng.start()
    load = asyncio.create_task(eng.reload(good))
    stopped = False
    try:
        await asyncio.wait_for(in_check.wait(), timeout=5)
        stopped = True
        await eng.stop()
        release.set()
        with pytest.raises(RuntimeError, match="stopping"):
            await asyncio.wait_for(load, timeout=5)
        assert started == []
        assert eng.registry_runner is None
    finally:
        release.set()
        if not load.done():
            load.cancel()
        await asyncio.gather(load, return_exceptions=True)
        for orphan in started:
            await orphan.stop()
        if not stopped:
            await eng.stop()


async def test_a_reload_a_stop_overtakes_does_not_restart_reference_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stop that lands while a reload's runner swap is finishing stops the reference sync loop.
    The reload then goes on, and must not start that loop again on a stopped engine. Red (Lander
    hold 6702318430, item C): _reconcile_reference_sync started ReferenceSyncRunner after the
    stop had stopped it, against the closed store."""
    from messagefoundry.pipeline.reference_sync import ReferenceSyncRunner

    good = tmp_path / "good"
    _write_valid_config(good, tmp_path / "in", tmp_path / "out")
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    await eng.start()
    await eng.reload(good)  # the first load: the runner is installed and started
    starts_after_stop: list[ReferenceSyncRunner] = []
    stopping = False
    real_start = ReferenceSyncRunner.start

    def recording_start(self: ReferenceSyncRunner) -> None:
        if stopping:
            starts_after_stop.append(self)
        real_start(self)

    runner = eng.registry_runner
    assert runner is not None
    real_reload = runner.reload
    swapped = asyncio.Event()
    release = asyncio.Event()

    async def held_reload(*args: Any, **kwargs: Any) -> tuple[tuple[str, str], ...]:
        result = await real_reload(*args, **kwargs)
        swapped.set()
        await release.wait()
        return result

    reconciled_after_stop: list[bool] = []
    real_reconcile = Engine._reconcile_reference_sync

    async def recording_reconcile(self: Engine, *, startup: bool) -> None:
        if stopping:
            reconciled_after_stop.append(startup)
        await real_reconcile(self, startup=startup)

    monkeypatch.setattr(ReferenceSyncRunner, "start", recording_start)
    monkeypatch.setattr(Engine, "_reconcile_reference_sync", recording_reconcile)
    monkeypatch.setattr(runner, "reload", held_reload)
    load = asyncio.create_task(eng.reload(good))
    stopped = False
    try:
        await asyncio.wait_for(swapped.wait(), timeout=5)
        stopping = stopped = True
        await eng.stop()
        release.set()
        await asyncio.gather(load, return_exceptions=True)
        assert reconciled_after_stop == [False]  # the control: the reload reached the reconcile
        assert starts_after_stop == []
    finally:
        release.set()
        await asyncio.gather(load, return_exceptions=True)
        for ref in starts_after_stop:
            await ref.stop()
        if not stopped:
            await eng.stop()


def _write_env_config(cfg: Path, inbox: Path) -> None:
    """A valid graph whose outbound peer is env()-driven (resolved per environment)."""
    cfg.mkdir(parents=True, exist_ok=True)
    inbox.mkdir(parents=True, exist_ok=True)
    (cfg / "c.py").write_text(
        "from messagefoundry import inbound, outbound, router, handler, Send, File, MLLP, env\n"
        f"inbound('IB_E', File(directory={str(inbox)!r}, pattern='*.hl7', poll_seconds=0.02), router='r')\n"
        "outbound('OUT_PEER', MLLP(host=env('peer_host'), port=env('peer_port', cast=int)))\n"
        "@router('r')\n"
        "def route(msg):\n"
        "    return ['h']\n"
        "@handler('h')\n"
        "def handle(msg):\n"
        "    return Send('OUT_PEER', msg)\n",
        encoding="utf-8",
    )


async def test_engine_reload_dry_run_validates_without_swapping(tmp_path: Path) -> None:
    """dry_run validates the candidate graph but never swaps the live one (the promote pre-flight)."""
    inbox, outdir, live = tmp_path / "in", tmp_path / "out", tmp_path / "live"
    _write_valid_config(live, inbox, outdir)
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    eng.add_registry(load_config(live))
    await eng.start()
    try:
        other = tmp_path / "other"
        other.mkdir()
        (other / "c.py").write_text(
            "from messagefoundry import inbound, outbound, router, handler, Send, File\n"
            f"inbound('IB_OTHER', File(directory={str(inbox)!r}, pattern='*.hl7', poll_seconds=0.02), router='r')\n"
            f"outbound('OUT2', File(directory={str(outdir)!r}, filename='{{MSH-10}}.hl7'))\n"
            "@router('r')\n"
            "def route(msg):\n"
            "    return ['h']\n"
            "@handler('h')\n"
            "def handle(msg):\n"
            "    return Send('OUT2', msg)\n",
            encoding="utf-8",
        )
        reg = await eng.reload(other, dry_run=True)
        assert "IB_OTHER" in reg.inbound  # the would-be graph was loaded + validated
        # ...but the LIVE graph is untouched and still running.
        assert eng.registry_runner is not None
        assert set(eng.registry_runner.registry.inbound) == {"IB_T_ADT"}
        assert eng.registry_runner.running
    finally:
        await eng.stop()


async def test_engine_reload_dry_run_rejects_missing_env_value(tmp_path: Path) -> None:
    """dry_run resolves env() against THIS instance's values, so a key the target lacks fails loud."""
    inbox, outdir, live = tmp_path / "in", tmp_path / "out", tmp_path / "live"
    _write_valid_config(live, inbox, outdir)
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )  # no env_values defined
    eng.add_registry(load_config(live))
    await eng.start()
    try:
        envcfg = tmp_path / "envcfg"
        _write_env_config(envcfg, inbox)
        with pytest.raises(WiringError, match="peer_host"):
            await eng.reload(envcfg, dry_run=True)
        # The live graph is untouched — a failed pre-flight never disturbs running traffic.
        assert eng.registry_runner is not None
        assert set(eng.registry_runner.registry.inbound) == {"IB_T_ADT"}
    finally:
        await eng.stop()


async def test_reload_regathers_env_values_no_restart(tmp_path: Path) -> None:
    """A reload/promote re-reads the environment values, so an operator editing a values file (adding
    a missing key) takes effect without a service restart — the WiringError's own remedy works (M-23)."""
    values = {"peer_host": "10.0.0.1", "peer_port": "6661"}
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        env_values_provider=lambda: dict(values),
        egress_settings=EgressSettings(deny_by_default=False),
        hop_posture=HopPosture(
            enforcing=False
        ),  # unstamped, an off-box cleartext hop is refused at construction (BACKLOG #4527)
    )
    await eng.start()
    try:
        envcfg = tmp_path / "envcfg"
        _write_env_config(envcfg, tmp_path / "in")  # outbound MLLP(host=env, port=env)
        await eng.reload(envcfg, dry_run=True)  # passes with the current values

        del values["peer_host"]  # operator's environment now lacks the key
        with pytest.raises(WiringError, match="peer_host"):
            await eng.reload(envcfg, dry_run=True)  # re-gathered → fails loud (not stale)

        values["peer_host"] = "10.0.0.9"  # operator fixes the values file
        await eng.reload(envcfg, dry_run=True)  # passes again WITHOUT a restart
    finally:
        await eng.stop()


async def test_engine_reload_dry_run_resolves_present_env_value(tmp_path: Path) -> None:
    """With the values defined for this instance, the same env()-driven graph dry-runs clean."""
    inbox = tmp_path / "in"
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        env_values={"peer_host": "10.0.0.9", "peer_port": "6661"},
        egress_settings=EgressSettings(deny_by_default=False),
        hop_posture=HopPosture(
            enforcing=False
        ),  # unstamped, an off-box cleartext hop is refused at construction (BACKLOG #4527)
    )
    await eng.start()  # no graph yet
    try:
        envcfg = tmp_path / "envcfg"
        _write_env_config(envcfg, inbox)
        reg = await eng.reload(envcfg, dry_run=True)
        assert set(reg.outbound) == {"OUT_PEER"}
        assert eng.registry_runner is None  # dry-run on a no-graph engine starts nothing
    finally:
        await eng.stop()


# --- connection controls: a reload / DR broadcast must NOT resume a paused outbound (PR3) ----------


async def _outbound_status_counts(store: MessageStore, dest: str) -> dict[str, int]:
    cur = await store._db.execute(
        "SELECT status, COUNT(*) AS n FROM queue WHERE stage=? AND destination_name=? GROUP BY status",
        (Stage.OUTBOUND.value, dest),
    )
    return {r["status"]: r["n"] for r in await cur.fetchall()}


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_reload_and_dr_notify_do_not_resume_paused_outbound(
    store: MessageStore, tmp_path: Path, claim_mode: str
) -> None:
    """A /config/reload (which broadcasts notify_work to every dispatcher) AND a DR/replay notify_work
    must NOT resurrect a deliberately operator-PAUSED outbound (the reload-surviving _outbound_paused is
    the source of truth). The paused lane retains its queued rows PENDING, delivers ZERO while paused,
    and keeps busy_violations==0; start_outbound then resumes a clean FIFO drain."""
    reg = Registry()
    reg.add_outbound(
        OutboundConnection("out", ConnectionSpec(ConnectorType.FILE, {"directory": str(tmp_path)}))
    )
    runner = RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    rec = _Recorder()
    runner._destinations["out"] = rec
    try:
        await runner.stop_outbound("out")
        elapsed = 0.0
        while runner.outbound_status("out") != "stopped":
            await asyncio.sleep(0.01)
            elapsed += 0.01
            assert elapsed < 3.0, "outbound did not quiesce to 'stopped'"

        # Queue rows behind the pause.
        for i in range(4):
            await store.enqueue_message(
                channel_id="c", raw=ADT, deliveries=[("out", f"p{i}")], source_type="file"
            )

        # A whole-config reload (same outbound) broadcasts notify_work to every dispatcher — it must NOT
        # resume the paused lane (the connector is kept warm across the reload too).
        same = Registry()
        same.add_outbound(
            OutboundConnection(
                "out", ConnectionSpec(ConnectorType.FILE, {"directory": str(tmp_path)})
            )
        )
        await runner.reload(same)
        assert runner._destinations["out"] is rec  # unchanged spec -> connector kept warm
        # A DR/replay notify_work must NOT resume it either.
        runner.notify_work()
        await asyncio.sleep(0.2)

        assert runner.outbound_running("out") is False  # still paused across reload + notify_work
        assert len(rec.delivered) == 0  # ZERO rows delivered while paused
        counts = await _outbound_status_counts(store, "out")
        assert counts.get(OutboxStatus.PENDING.value, 0) == 4  # retained PENDING
        assert counts.get(OutboxStatus.INFLIGHT.value, 0) == 0  # nothing stranded/claimed
        if claim_mode == "pooled":
            assert runner._dispatchers[Stage.OUTBOUND].busy_violations == 0

        # start_outbound resumes a clean FIFO drain — nothing dropped/reordered.
        await runner.start_outbound("out")
        await _until_stat(store, OutboxStatus.DONE.value, 4)
        assert rec.delivered == [f"p{i}" for i in range(4)]
    finally:
        await runner.stop()


# --- BACKLOG #1652: an unreadable environments/<env>.toml at reload is a WiringError ---------------


def _raw_values_provider(root: Path) -> Callable[[], dict[str, Any]]:
    """An ``env_values_provider`` shaped exactly like the CLI's: a RAW ``tomllib`` read.

    Deliberately NOT pre-wrapped. The CLI closure wraps its own read (it is the site that knows the
    file's path), so a provider that already raised ``WiringError`` would exercise the pass-through
    arm instead of the guard, and would pass even with the engine-side guard deleted. This is the
    shape that produced the raw ``TOMLDecodeError``.
    """

    def _provider() -> dict[str, Any]:
        return load_environment_values(
            base_dir=root, dir_name="environments", environment="dev", environ={}
        )

    return _provider


async def test_reload_wraps_an_unreadable_env_value_file_as_a_wiring_error(tmp_path: Path) -> None:
    """BACKLOG #1652. ``reload`` re-reads the value file through the provider, and that call was
    unguarded: a malformed ``environments/<env>.toml`` raised ``TOMLDecodeError`` -- a ``ValueError``,
    NOT a ``WiringError`` -- straight out of the reload, which the API answers as a 500 with no audit
    row. It must arrive as ``WiringError``, carrying no file CONTENT, with the live graph untouched.

    RED when: the guard in ``reload_detail`` is removed (``pytest.raises(WiringError)`` sees a bare
    ``TOMLDecodeError``). The first reload is the negative control -- a guard that raised
    unconditionally would satisfy the second assertion and fail that one.
    """
    inbox, outdir, live = tmp_path / "in", tmp_path / "out", tmp_path / "live"
    _write_valid_config(live, inbox, outdir)
    envdir = tmp_path / "environments"
    envdir.mkdir()
    env_file = envdir / "dev.toml"
    env_file.write_text('peer_host = "10.0.0.1"\n', encoding="utf-8")

    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        env_values_provider=_raw_values_provider(tmp_path),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(live))
    await eng.start()
    try:
        await eng.reload(live)  # control: clean while the value file parses
        # The DUPLICATE-INLINE-KEY shape, for the reason recorded once at the guard itself
        # (messagefoundry/__main__.py, the env_values() provider): it is the one malformed shape whose
        # tomllib message quotes text FROM the file. This is the boundary where the guard's message is
        # actually observable, so this is where its redaction is pinned.
        env_file.write_text(
            'a = {peer_host = "never-print-this-value", peer_host = 2}\n', encoding="utf-8"
        )
        with pytest.raises(WiringError) as excinfo:
            await eng.reload(live)
        message = str(excinfo.value)
        # The contract: no configured VALUE travels. The token is deliberately not credential-shaped
        # (a real-looking one would trip the gitleaks gate).
        assert "never-print-this-value" not in message
        # The positive control: the offending KEY is echoed, so the assertion above is evidence
        # rather than a shape that had nothing to leak. A key name reaching the message is accepted
        # -- it is the diagnosis the operator acts on, and test_api_reload.py pins that nothing from
        # this sentence reaches the HTTP body or the audit detail.
        assert "peer_host" in message
        # Raised BEFORE the swap, so the running graph is exactly the one that was already live.
        assert eng.registry_runner is not None
        assert set(eng.registry_runner.registry.inbound) == {"IB_T_ADT"}
    finally:
        await eng.stop()


async def test_reload_passes_a_providers_own_wiring_error_through_unwrapped(tmp_path: Path) -> None:
    """The CLI provider wraps its OWN read and names the value file, so ``reload`` must re-raise that
    unchanged. Nesting a second sentence around it would make the operator read the same diagnosis
    twice, and the path is the part they act on."""
    inbox, outdir, live = tmp_path / "in", tmp_path / "out", tmp_path / "live"
    _write_valid_config(live, inbox, outdir)
    message = (
        "could not read environment values from /cfg/environments/dev.toml: TOMLDecodeError: x"
    )
    armed = False

    def provider() -> dict[str, Any]:
        # Engine.create() calls the provider once to seed the initial values, so it must succeed
        # there; only the reload's re-read fails.
        if armed:
            raise WiringError(message)
        return {"peer_host": "10.0.0.1"}

    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        env_values_provider=provider,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(live))
    await eng.start()
    try:
        armed = True
        with pytest.raises(WiringError) as excinfo:
            await eng.reload(live)
        assert str(excinfo.value) == message
    finally:
        await eng.stop()


async def test_reload_wraps_a_deeply_nested_env_value_file(tmp_path: Path) -> None:
    """A value file nested past the recursion limit makes ``tomllib`` raise ``RecursionError``, which
    derives from ``RuntimeError`` -- so it is neither ``ValueError`` nor ``OSError`` and escaped the
    first cut of this guard. It is an unreadable value file like any other: the route must answer the
    audited 422 rather than the unaudited 500 BACKLOG #1652 is about.

    RED when: ``RecursionError`` is dropped from the guard's except tuple.
    """
    inbox, outdir, live = tmp_path / "in", tmp_path / "out", tmp_path / "live"
    _write_valid_config(live, inbox, outdir)
    envdir = tmp_path / "environments"
    envdir.mkdir()
    env_file = envdir / "dev.toml"
    env_file.write_text('peer_host = "10.0.0.1"\n', encoding="utf-8")

    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        env_values_provider=_raw_values_provider(tmp_path),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(live))
    await eng.start()
    try:
        await eng.reload(live)  # control: clean while the value file parses
        # Derived from the live limit rather than hardcoded: tomllib burns several frames per nesting
        # level, so the limit itself is comfortably past it on any interpreter running this suite.
        depth = sys.getrecursionlimit()
        env_file.write_text(f"a = {'[' * depth}{']' * depth}\n", encoding="utf-8")
        with pytest.raises(WiringError) as excinfo:
            await eng.reload(live)
        assert "RecursionError" in str(excinfo.value)
        assert eng.registry_runner is not None
        assert set(eng.registry_runner.registry.inbound) == {"IB_T_ADT"}
    finally:
        await eng.stop()


@pytest.mark.parametrize(
    ("bad", "cause"), [(None, "TypeError"), (5, "TypeError"), (["a"], "ValueError")]
)
async def test_reload_wraps_a_provider_that_returns_a_non_mapping(
    tmp_path: Path, bad: Any, cause: str
) -> None:
    """An embedder's provider is arbitrary caller code, and the guard exists because an unaudited 500
    is the defect. ``dict()`` is inside the guarded block for that reason -- and the three cases here
    are the whole of the argument for the except tuple's shape: ``dict(None)`` and ``dict(5)`` raise
    ``TypeError`` while ``dict(["a"])`` raises ``ValueError``, so catching only one of the two gave
    adjacent provider bugs opposite handling -- one an audited 422, the other the very unaudited 500
    BACKLOG #1652 is about. Both halves are pinned, so narrowing the tuple either way goes red.

    RED when: ``TypeError`` is dropped from the guard's except tuple (the first two cases escape
    raw), or ``ValueError`` is (the third does).
    """
    inbox, outdir, live = tmp_path / "in", tmp_path / "out", tmp_path / "live"
    _write_valid_config(live, inbox, outdir)
    armed = False

    def provider() -> dict[str, Any]:
        # Engine.create() seeds from the provider once, so it must succeed there; only the re-read
        # returns the non-mapping. The cast keeps the declared return type honest at the seam.
        return cast(dict[str, Any], bad) if armed else {"peer_host": "10.0.0.1"}

    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        env_values_provider=provider,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(live))
    await eng.start()
    try:
        armed = True
        with pytest.raises(WiringError) as excinfo:
            await eng.reload(live)
        # The cause's TYPE survives into the message (safe_exc keeps it), so an operator reading the
        # WARNING log is pointed at the provider rather than at their config dir.
        assert cause in str(excinfo.value)
        # Raised BEFORE the swap, so the running graph is the one that was already live.
        assert eng.registry_runner is not None
        assert set(eng.registry_runner.registry.inbound) == {"IB_T_ADT"}
    finally:
        await eng.stop()
