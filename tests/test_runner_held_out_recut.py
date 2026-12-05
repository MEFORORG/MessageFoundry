# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""An inbound whose stop() failed is never forgotten and never bound over (BACKLOG #4684).

Its listener or poller may still be live, so a second one over it would take the same port or
resource twice. These pin each path that could lose or bind over one:

* a per-connection stop that fails holds the source out rather than forgetting it;
* the #122 log-write halt, and the unbind at a start into a dead log, retry a held-out stop;
* a DR release (``park_intake``) does not abort on a held-out stop that keeps failing, and
  still unbinds the rest;
* a start over a held-out inbound is a typed refusal (a ``WiringError``, which the control
  route answers with an audited 409), never a bare error;
* a single-node first load that fails keeps the held-out source in reach of ``Engine.stop()``,
  and a later load does not bind over it.

Deliberately ASCII-only: pytest echoes a failing body to a cp1252 console on Windows.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.api.app import _alert_control_action
from messagefoundry.config.models import ConnectorType, Priority
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
    WiringError,
)
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "held-out.db")
    yield s
    await s.close()


class _FailingSource:
    """A stand-in source whose ``stop()`` raises while ``fail`` is set."""

    def __init__(self) -> None:
        self.fail = True
        self.cancel = False
        self.calls = 0

    async def stop(self) -> None:
        self.calls += 1
        if self.cancel:
            raise asyncio.CancelledError
        if self.fail:
            raise OSError("port release failed")


def _registry(tmp_path: Path, *names: str) -> Registry:
    outdir = tmp_path / "out"
    outdir.mkdir(exist_ok=True)
    reg = Registry()
    for name in names:
        inbox = tmp_path / f"in_{name}"
        inbox.mkdir(exist_ok=True)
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


def _runner(store: MessageStore, tmp_path: Path, *names: str) -> RegistryRunner:
    return RegistryRunner(
        _registry(tmp_path, *names), store, egress=EgressSettings(deny_by_default=False)
    )


async def _start_with_held_out(runner: RegistryRunner, name: str) -> _FailingSource:
    """Start ``runner`` over a residual inbound ``name`` whose stop keeps failing."""
    stuck = _FailingSource()
    runner._sources[name] = stuck  # type: ignore[assignment]
    await runner.start()
    assert not runner.inbound_running(name)
    return stuck


async def test_a_failed_per_connection_stop_holds_the_source_out(
    store: MessageStore, tmp_path: Path
) -> None:
    """Finding 1: the stop popped the source before awaiting it, so a failure forgot a listener
    that may still be live, and the next start bound a second one over it."""
    runner = _runner(store, tmp_path, "IB")
    await runner.start()
    real = runner._sources["IB"]
    stuck = _FailingSource()
    runner._sources["IB"] = stuck  # type: ignore[assignment]
    try:
        with pytest.raises(OSError, match="port release failed"):
            await runner.stop_inbound("IB")
        assert not runner.inbound_running("IB")
        with pytest.raises(WiringError):
            await runner.start_inbound("IB")  # never bound over the held-out source
        assert not runner.inbound_running("IB")
        stuck.fail = False
        await runner.stop_inbound("IB")  # the retried stop releases it
        await runner.start_inbound("IB")
        assert runner.inbound_running("IB")
    finally:
        stuck.fail = False
        await runner.stop()
        await real.stop()


async def test_the_log_write_halt_retries_a_held_out_stop(
    store: MessageStore, tmp_path: Path
) -> None:
    """Finding 2, the mid-run halt: it picked its listeners from the running sources only."""
    runner = _runner(store, tmp_path, "IB")
    stuck = await _start_with_held_out(runner, "IB")
    calls = stuck.calls
    try:
        stuck.fail = False
        await runner._stop_all_for_log_failure(sink="test", reason="unwritable")
        assert stuck.calls == calls + 1  # the held-out stop was retried, and went through
        assert runner._held_out_sources == {}
    finally:
        stuck.fail = False
        await runner.stop()


async def test_the_unbind_at_a_start_into_a_dead_log_retries_a_held_out_stop(
    store: MessageStore, tmp_path: Path
) -> None:
    """Finding 2, the start-time unbind: it picked its listeners from the running sources only."""
    runner = _runner(store, tmp_path, "IB")
    stuck = await _start_with_held_out(runner, "IB")
    calls = stuck.calls
    try:
        stuck.fail = False
        async with runner._reload_lock:
            await runner._unbind_for_log_failure()
        assert stuck.calls == calls + 1
    finally:
        stuck.fail = False
        await runner.stop()


async def test_a_dr_release_retries_a_held_out_stop_and_stops_at_its_failure(
    store: MessageStore, tmp_path: Path
) -> None:
    """Finding 3, as the Lander's hold narrowed it: the release retries a held-out stop, and a
    stop that fails ends it there, as on main, so a box that stays active keeps the later
    inbounds bound rather than refuse all intake."""
    runner = _runner(store, tmp_path, "IA", "IB")
    stuck = await _start_with_held_out(runner, "IA")
    assert runner.inbound_running("IB")
    try:
        with pytest.raises(OSError, match="port release failed"):
            await runner.park_intake(Priority.CRITICAL)
        assert stuck.calls >= 2  # the held-out stop was retried
        assert runner.inbound_running("IB")  # and the release stopped at its failure
    finally:
        stuck.fail = False
        await runner.stop()


async def test_a_failed_per_connection_stop_is_recorded_failed_through_a_reload(
    store: MessageStore, tmp_path: Path
) -> None:
    """Lander hold item 1: a held-out inbound read as stopped with no record or alert, and a
    reload skipped it silently."""
    runner = _runner(store, tmp_path, "IB")
    await runner.start()
    real = runner._sources["IB"]
    stuck = _FailingSource()
    runner._sources["IB"] = stuck  # type: ignore[assignment]
    try:
        with pytest.raises(OSError, match="port release failed"):
            await runner.stop_inbound("IB")
        assert runner.inbound_failed("IB") is not None
        await runner.reload()
        assert not runner.inbound_running("IB")
        assert runner.inbound_failed("IB") is not None  # it still shows, after the reload
    finally:
        stuck.fail = False
        await runner.stop()
        await real.stop()


async def test_a_passive_park_unbinds_the_rest_past_a_held_out_stop_that_keeps_failing(
    store: MessageStore, tmp_path: Path
) -> None:
    """Hold 2485ee2 item 1: a failed activation's park runs on a box that is passive again, so a
    stop that fails there must not leave the later inbounds bound."""
    runner = _runner(store, tmp_path, "IA", "IB")
    stuck = await _start_with_held_out(runner, "IA")
    assert runner.inbound_running("IB")
    try:
        with pytest.raises(OSError, match="port release failed"):
            await runner.park_intake(Priority.CRITICAL, unbind_past_failure=True)
        assert stuck.calls >= 2
        assert not runner.inbound_running("IB")
    finally:
        stuck.fail = False
        await runner.stop()


async def _held_out_by_a_failed_stop(
    runner: RegistryRunner,
) -> tuple[_FailingSource, Any]:
    await runner.start()
    real = runner._sources["IB"]
    stuck = _FailingSource()
    runner._sources["IB"] = stuck  # type: ignore[assignment]
    return stuck, real


async def test_the_held_out_record_names_a_remedy_that_works(
    store: MessageStore, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Hold 2485ee2 item 2: the record's line said 'reload or restart it', and a reload does
    nothing for a held-out inbound."""
    runner = _runner(store, tmp_path, "IB")
    stuck, real = await _held_out_by_a_failed_stop(runner)
    try:
        with (
            caplog.at_level(logging.ERROR, logger="messagefoundry.pipeline.wiring_runner"),
            pytest.raises(OSError, match="port release failed"),
        ):
            await runner.stop_inbound("IB")
        lines = [r.getMessage() for r in caplog.records if "'IB'" in r.getMessage()]
        assert lines and not any("reload" in line for line in lines)
        assert any("restart it" in line for line in lines)
    finally:
        stuck.fail = False
        await runner.stop()
        await real.stop()


async def test_a_stop_cut_by_a_cancel_is_recorded_failed(
    store: MessageStore, tmp_path: Path
) -> None:
    """Hold 2485ee2 item 3: a cut stop was held out with no record, and the not-started and
    not-deployed reload skips never recorded it."""
    runner = _runner(store, tmp_path, "IB")
    stuck, real = await _held_out_by_a_failed_stop(runner)
    stuck.cancel = True
    try:
        with pytest.raises(asyncio.CancelledError):
            await runner.stop_inbound("IB")
        assert not runner.inbound_running("IB")
        assert runner.inbound_failed("IB") is not None
    finally:
        stuck.cancel = False
        stuck.fail = False
        await runner.stop()
        await real.stop()


class _RecordingSink(LoggingAlertSink):
    def __init__(self) -> None:
        self.stopped: list[tuple[str, str]] = []

    def connection_stopped(self, name: str, *, detail: str) -> None:
        self.stopped.append((name, detail))


async def test_a_cut_stop_raises_no_start_alert_and_no_alert_rule_restarts_it(
    store: MessageStore, tmp_path: Path
) -> None:
    """Hold e90e52d item 4: a cut stop raised the 'failed to start' alert, and an alert rule's
    restart_inbound then retried the stop and bound the inbound again, undoing the operator's
    stop. The cut stop stays visible, under a reason that says the stop was cut."""
    sink = _RecordingSink()
    runner = RegistryRunner(
        _registry(tmp_path, "IB"),
        store,
        egress=EgressSettings(deny_by_default=False),
        alert_sink=sink,
    )
    stuck, real = await _held_out_by_a_failed_stop(runner)
    stuck.cancel = True
    try:
        with pytest.raises(asyncio.CancelledError):
            await runner.stop_inbound("IB")
        assert not any("failed to start" in detail for _name, detail in sink.stopped)
        reason = runner.inbound_failed("IB")
        assert reason is not None and "cut" in reason
        stuck.cancel = False
        stuck.fail = False
        calls = stuck.calls
        engine = SimpleNamespace(registry_runner=runner)
        await _alert_control_action(
            engine,  # type: ignore[arg-type]
            "restart_inbound",
            "IB",
            default_target=False,
        )
        assert not runner.inbound_running("IB")  # the operator's stop is not undone
        assert stuck.calls == calls
    finally:
        stuck.cancel = False
        stuck.fail = False
        await runner.stop()
        await real.stop()


def _alerting_runner(store: MessageStore, tmp_path: Path) -> tuple[RegistryRunner, _RecordingSink]:
    sink = _RecordingSink()
    runner = RegistryRunner(
        _registry(tmp_path, "IB"),
        store,
        egress=EgressSettings(deny_by_default=False),
        alert_sink=sink,
    )
    return runner, sink


async def test_a_cut_reload_stop_still_alerts(store: MessageStore, tmp_path: Path) -> None:
    """Hold 2d02bd8 item 1: a reload's stop cut by a cancel left the inbound down with no
    connection_stopped alert and marked so no alert rule recovered it. A reload does not want
    the inbound down, so its cut stop alerts as it did at e90e52d."""
    runner, sink = _alerting_runner(store, tmp_path)
    stuck, real = await _held_out_by_a_failed_stop(runner)
    stuck.cancel = True
    try:
        with pytest.raises(asyncio.CancelledError):
            await runner.reload()
        assert not runner.inbound_running("IB")
        assert any(name == "IB" for name, _detail in sink.stopped)
        assert not runner.inbound_stop_cut("IB")
    finally:
        stuck.cancel = False
        stuck.fail = False
        await runner.stop()
        await real.stop()


async def test_a_cut_restart_stop_still_alerts(store: MessageStore, tmp_path: Path) -> None:
    """Hold 2d02bd8 item 1, the restart half: a restart wants the inbound back up, so its cut
    stop alerts and leaves an alert rule free to restart it."""
    runner, sink = _alerting_runner(store, tmp_path)
    stuck, real = await _held_out_by_a_failed_stop(runner)
    stuck.cancel = True
    try:
        with pytest.raises(asyncio.CancelledError):
            await runner.restart_inbound("IB", operator=True)
        assert any(name == "IB" for name, _detail in sink.stopped)
        assert not runner.inbound_stop_cut("IB")
    finally:
        stuck.cancel = False
        stuck.fail = False
        await runner.stop()
        await real.stop()


@pytest.mark.parametrize("restart_cut", [False, True], ids=["restart-fails", "restart-cut"])
async def test_a_cut_operator_stop_then_a_failed_restart_alerts_once(
    store: MessageStore, tmp_path: Path, restart_cut: bool
) -> None:
    """Hold 0b7dae0 item 1: an operator stop cut by a cancel is recorded at WARNING with no alert.
    A restart then wants the inbound up, and its stop half failed or was cut, but the WARNING
    record stood, so the held-out inbound was never alerted."""
    runner, sink = _alerting_runner(store, tmp_path)
    stuck, real = await _held_out_by_a_failed_stop(runner)
    stuck.cancel = True
    try:
        with pytest.raises(asyncio.CancelledError):
            await runner.stop_inbound("IB")
        assert [name for name, _detail in sink.stopped].count("IB") == 0
        stuck.cancel = restart_cut
        with pytest.raises(asyncio.CancelledError if restart_cut else OSError):
            await runner.restart_inbound("IB", operator=True)
        assert not runner.inbound_running("IB")
        assert [name for name, _detail in sink.stopped].count("IB") == 1
    finally:
        stuck.cancel = False
        stuck.fail = False
        await runner.stop()
        await real.stop()


async def test_a_failed_operator_stop_is_not_undone_by_an_alert_rule_restart(
    store: MessageStore, tmp_path: Path
) -> None:
    """Hold 2d02bd8 item 2: an operator stop that failed raised its alert, and an alert rule's
    restart_inbound then retried the stop and bound the inbound again, undoing the stop."""
    runner, sink = _alerting_runner(store, tmp_path)
    stuck, real = await _held_out_by_a_failed_stop(runner)
    try:
        with pytest.raises(OSError, match="port release failed"):
            await runner.stop_inbound("IB")
        assert any(name == "IB" for name, _detail in sink.stopped)  # the failure still alerts
        stuck.fail = False
        calls = stuck.calls
        engine = SimpleNamespace(registry_runner=runner)
        await _alert_control_action(
            engine,  # type: ignore[arg-type]
            "restart_inbound",
            "IB",
            default_target=False,
        )
        assert not runner.inbound_running("IB")  # the operator's stop is not undone
        assert stuck.calls == calls
    finally:
        stuck.fail = False
        await runner.stop()
        await real.stop()


async def test_a_failed_dr_release_clears_the_marks_its_park_set(tmp_path: Path) -> None:
    """Hold c3099d4 item 1: a release whose park stop failed left the inbound marked once the
    box was active again, so an alert rule's restart was refused for it."""
    cfg = tmp_path / "cfg"
    _write_config(cfg, tmp_path / "in", tmp_path / "out")
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    await eng.start()
    stuck = _FailingSource()
    real: Any = None
    try:
        await eng.reload(cfg)
        runner = eng.registry_runner
        assert runner is not None and runner.inbound_running("IB_T_ADT")
        real = runner._sources["IB_T_ADT"]
        runner._sources["IB_T_ADT"] = stuck  # type: ignore[assignment]
        with pytest.raises(OSError, match="port release failed"):
            await eng._dr_release_drain()
        assert not runner.inbound_stop_cut("IB_T_ADT")
        stuck.fail = False
        calls = stuck.calls
        await _alert_control_action(eng, "restart_inbound", "IB_T_ADT", default_target=False)
        assert stuck.calls == calls + 1  # the rule's restart retried the held-out stop
    finally:
        stuck.fail = False
        await eng.stop()
        if real is not None:
            await real.stop()


async def test_a_cut_dr_release_stop_alerts_once_its_mark_is_cleared(tmp_path: Path) -> None:
    """Hold 2759420 item 1: a release park stop cut by a cancel is recorded at WARNING with no
    alert. Once the failed release clears its mark, the box is active and the inbound is held
    out and unmarked, so it must raise the connection_stopped alert, or nothing restarts it."""
    cfg = tmp_path / "cfg"
    _write_config(cfg, tmp_path / "in", tmp_path / "out")
    sink = _RecordingSink()
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
        alert_sink=sink,
    )
    await eng.start()
    stuck = _FailingSource()
    stuck.cancel = True
    real: Any = None
    try:
        await eng.reload(cfg)
        runner = eng.registry_runner
        assert runner is not None and runner.inbound_running("IB_T_ADT")
        real = runner._sources["IB_T_ADT"]
        runner._sources["IB_T_ADT"] = stuck  # type: ignore[assignment]
        with pytest.raises(asyncio.CancelledError):
            await eng._dr_release_drain()
        assert not runner.inbound_running("IB_T_ADT")
        assert not runner.inbound_stop_cut("IB_T_ADT")
        assert [name for name, _detail in sink.stopped].count("IB_T_ADT") == 1
    finally:
        stuck.cancel = False
        stuck.fail = False
        await eng.stop()
        if real is not None:
            await real.stop()


async def test_a_failed_dr_release_stop_alerts_once_when_its_mark_is_cleared(
    tmp_path: Path,
) -> None:
    """Hold 01505a3 item 1: a release park stop that failed with an ordinary error alerted
    through its failure, and alerted a second time when the failed release cleared its mark."""
    cfg = tmp_path / "cfg"
    _write_config(cfg, tmp_path / "in", tmp_path / "out")
    sink = _RecordingSink()
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
        alert_sink=sink,
    )
    await eng.start()
    stuck = _FailingSource()
    real: Any = None
    try:
        await eng.reload(cfg)
        runner = eng.registry_runner
        assert runner is not None and runner.inbound_running("IB_T_ADT")
        real = runner._sources["IB_T_ADT"]
        runner._sources["IB_T_ADT"] = stuck  # type: ignore[assignment]
        with pytest.raises(OSError, match="port release failed"):
            await eng._dr_release_drain()
        assert not runner.inbound_running("IB_T_ADT")
        assert [name for name, _detail in sink.stopped].count("IB_T_ADT") == 1
    finally:
        stuck.fail = False
        await eng.stop()
        if real is not None:
            await real.stop()


async def test_a_retried_stop_that_succeeds_clears_the_held_out_record(
    store: MessageStore, tmp_path: Path
) -> None:
    """Hold 2485ee2 item 4: the status kept reading failed after the retried stop went through."""
    runner = _runner(store, tmp_path, "IB")
    stuck, real = await _held_out_by_a_failed_stop(runner)
    try:
        with pytest.raises(OSError, match="port release failed"):
            await runner.stop_inbound("IB")
        assert runner.inbound_failed("IB") is not None
        stuck.fail = False
        await runner.stop_inbound("IB")
        assert runner.inbound_failed("IB") is None
    finally:
        stuck.fail = False
        await runner.stop()
        await real.stop()


async def test_a_start_over_a_held_out_inbound_is_a_wiring_error(
    store: MessageStore, tmp_path: Path
) -> None:
    """Finding 4: a bare RuntimeError reached the control route as an unaudited 500."""
    runner = _runner(store, tmp_path, "IB")
    stuck = await _start_with_held_out(runner, "IB")
    try:
        with pytest.raises(WiringError, match="IB"):
            await runner.start_inbound("IB", operator=True)
        with pytest.raises(OSError, match="port release failed"):
            await runner.stop_inbound("IB")  # the retried stop fails again, with its own error
        with pytest.raises(WiringError, match="IB"):
            await runner.start_inbound("IB", operator=True)  # still held out
    finally:
        stuck.fail = False
        await runner.stop()


def _write_config(cfg: Path, inbox: Path, outdir: Path) -> None:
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


async def _failed_first_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Engine, _FailingSource, Path]:
    """An engine whose first load binds IB_T_ADT to a source whose stop keeps failing, then fails
    the start, so the unwind holds that source out."""
    good = tmp_path / "good"
    _write_config(good, tmp_path / "in", tmp_path / "out")
    eng = await Engine.create(
        tmp_path / "e.db", poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    await eng.start()
    stuck = _FailingSource()

    async def _bind(self: RegistryRunner, name: str) -> None:
        self._sources[name] = stuck  # type: ignore[assignment]

    def _boom(self: RegistryRunner) -> None:
        raise RuntimeError("start boom")

    monkeypatch.setattr(RegistryRunner, "_start_inbound_unsafe", _bind)
    monkeypatch.setattr(RegistryRunner, "_activate_statement_batching", _boom)
    with pytest.raises(RuntimeError, match="start boom"):
        await eng.reload(good)
    monkeypatch.undo()
    assert stuck.calls == 1  # the unwind's stop ran, and failed
    return eng, stuck, good


async def test_engine_stop_reaches_a_source_a_failed_first_load_held_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finding 5: the single-node first load dropped the runner, and with it the held-out
    source, out of Engine.stop()'s reach."""
    eng, stuck, _good = await _failed_first_load(tmp_path, monkeypatch)
    stuck.fail = False
    await eng.stop()
    assert stuck.calls == 2  # Engine.stop() retried the held-out stop


async def test_a_later_first_load_does_not_bind_over_a_held_out_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finding 5: the retry built a new runner that bound a second poller over the held-out one."""
    eng, stuck, good = await _failed_first_load(tmp_path, monkeypatch)
    try:
        await eng.reload(good)
        runner = eng.registry_runner
        assert runner is not None and runner.running
        assert not runner.inbound_running("IB_T_ADT")
        assert runner.inbound_failed("IB_T_ADT") is not None
        assert stuck.calls == 2  # the new start retried the held-out stop, which failed again
    finally:
        stuck.fail = False
        await eng.stop()
