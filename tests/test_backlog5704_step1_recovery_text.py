# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Pins for the recovery text of ADR 0162 section 7 and the ``_resume_inbound_processing``
docstring that no other test pinned (vault BACKLOG #5704, added step 1).

Engine PR 3435 rewrote both texts. Each test here is one sentence of them, run against the code:

* section 7: a pooled lane the lift keeps STOPPED is announced with a WARNING, and a later
  ``notify_work`` broadcast re-arms it, at least through a reload, a replay, an inject, and a
  resend or a dead-letter replay that queues work (one that queues nothing sends no broadcast);
* section 7: under per_lane, a worker ended by a content STOP (here, before the latch) is
  respawned by the reload or restart that lifts its inbound's gate, and it retries the row;
* section 7: a reload on a still-broken disk re-arms no inbound, and the rows stay where they are;
* the docstring: no :meth:`RegistryRunner.start` passes the rebind gate, which a start into a dead
  log replaces with :meth:`RegistryRunner._unbind_for_log_failure`;
* the docstring: the gate is per-inbound, and an inbound it refused stays halted after another
  inbound's restart clears the latch.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest import mock

import pytest

from messagefoundry.config.models import ConnectorType, InternalErrorPolicy, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import ConnectionSpec, InboundConnection, Registry, Send
from messagefoundry.logging_guard import active_guard
from messagefoundry.logging_setup import LogFile, configure_logging
from messagefoundry.pipeline import stage_dispatcher, wiring_runner
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore
from messagefoundry.store.store import MessageStatus, Stage
from tests.test_log_write_guard import (  # noqa: F401
    CLAIM_MODES,
    INBOUND,
    OUTBOUND,
    RAW,
    _DeadGuard,
    _e2e_registry,
    _e2e_runner,
    _file_outbound,
    _graph,
    _kill_every_sink,
    _RecordingSink,
    _revive_every_sink,
    _until,
    _until_outbound_row,
    _until_processed,
    store,
)

_OTHER = "IB_TEST_OTHER"


def _kept_stopped_lane(
    runner: RegistryRunner, *, unlanded: bool = True
) -> stage_dispatcher.StageDispatcher:
    """Put INBOUND's pooled ROUTED lane where the lift keeps it: STOPPED, holding claimed rows whose
    re-pend never landed, with the stage's own hold recorded and the inbound marked by the halt.
    ``unlanded=False`` is the negative control, a STOPPED lane the lift re-arms."""
    dispatcher = runner._dispatchers.get(Stage.ROUTED)
    if dispatcher is None:
        dispatcher = runner._make_dispatcher(Stage.ROUTED)
        runner._dispatchers[Stage.ROUTED] = dispatcher
    if INBOUND not in dispatcher._states:
        dispatcher.mark_ready(INBOUND)
    st = dispatcher._states[INBOUND]
    st.phase = stage_dispatcher._LanePhase.STOPPED
    st.unlanded = unlanded
    runner._hold_for_operator(INBOUND, "inbound", Stage.ROUTED)
    runner._log_halted.add(INBOUND)
    return dispatcher


async def test_a_lane_the_lift_keeps_stopped_is_announced_and_a_later_broadcast_re_arms_it(
    store: MessageStore,  # noqa: F811
) -> None:
    # Section 7: "not re-armed by the lift of the halt, which logs a WARNING. Any later
    # `notify_work` broadcast re-arms such a lane ... until one arrives it stays STOPPED." The
    # broadcast also lifts the inbound hold it re-arms. Its "it can then claim past the unlanded
    # rows" is a may, not run here: stage_dispatcher's T16 branch says a SUPERSEDED end can, and an
    # EXHAUSTED one re-pends them first. _graph builds a pooled runner.
    runner, _source = _graph(store, _RecordingSink())
    dispatcher = _kept_stopped_lane(runner)

    with mock.patch.object(wiring_runner.log, "warning") as warning:
        runner._lift_log_halt(INBOUND)

    assert INBOUND not in runner._log_halted
    assert dispatcher.stopped(INBOUND), "the lift re-armed a lane holding unlanded rows"
    assert [c.args[1:] for c in warning.call_args_list if "kept STOPPED" in str(c.args[0])] == [
        (Stage.ROUTED.value, INBOUND)
    ], "the lift kept the lane STOPPED without the WARNING section 7 promises"
    assert ("inbound", INBOUND) in runner._stop_held

    runner.notify_work()

    assert not dispatcher.stopped(INBOUND), "a later notify_work broadcast left the lane STOPPED"
    assert ("inbound", INBOUND) not in runner._stop_held, "the broadcast kept the re-armed hold"


async def test_a_lane_the_lift_re_arms_gets_no_kept_stopped_warning(
    store: MessageStore,  # noqa: F811
) -> None:
    # The negative control for the WARNING above: a STOPPED lane with no unlanded rows is re-armed
    # by the lift, and nothing says it was kept.
    runner, _source = _graph(store, _RecordingSink())
    dispatcher = _kept_stopped_lane(runner, unlanded=False)

    with mock.patch.object(wiring_runner.log, "warning") as warning:
        runner._lift_log_halt(INBOUND)

    assert not dispatcher.stopped(INBOUND)
    assert not any("kept STOPPED" in str(c.args[0]) for c in warning.call_args_list)


async def test_a_reload_after_the_lift_re_arms_a_lane_the_lift_kept_stopped(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
) -> None:
    # Section 7 names a reload first among the broadcasts that re-arm a kept lane. Measured through
    # the real reload, pooled, so the broadcast is the one the reload sends.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "pooled")
    await runner.start()
    try:
        dispatcher = runner._dispatchers[Stage.ROUTED]
        # Quiescent first: a claim in flight would end at IDLE over the forced STOPPED, and the
        # assertion after the reload would then pass with no broadcast.
        assert await _until(
            lambda: dispatcher._states[INBOUND].phase is stage_dispatcher._LanePhase.IDLE
        ), "the lane never went idle"
        _kept_stopped_lane(runner)
        runner._lift_log_halt(INBOUND)
        assert dispatcher.stopped(INBOUND), "the control failed: the lift did not keep the lane"
        assert ("inbound", INBOUND) in runner._stop_held, (
            "the control failed: the lift lost the hold"
        )
        # "until one arrives it stays STOPPED": the dispatcher's own sweeps do not re-arm it.
        dispatcher._sweep_now.set()
        await asyncio.sleep(0.3)
        assert dispatcher.stopped(INBOUND), "the lane re-armed itself with no broadcast"

        await runner.reload(_e2e_registry(outdir))

        assert not dispatcher.stopped(INBOUND), "the reload left a lane the lift kept STOPPED"
        assert ("inbound", INBOUND) not in runner._stop_held, "the reload kept the re-armed hold"
    finally:
        await runner.stop()


class _BroadcastCounter:
    """The runner side of an :class:`Engine` operator door: running, counting its broadcasts."""

    running = True

    def __init__(self) -> None:
        self.broadcasts = 0

    def notify_work(self) -> None:
        self.broadcasts += 1

    async def ingress_fields_for(self, channel_id: str, raw: str) -> tuple[None, None, None]:
        return None, None, None


class _DoorStore:
    """Just enough store for each door to report that it queued work, or with ``queued=False``
    that a resend or dead-letter replay queued nothing."""

    def __init__(self, *, queued: bool) -> None:
        self.queued = queued

    async def replay(self, message_id: str, *, audit: object) -> int:
        return 1

    async def resend_to(self, **_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(status="resent" if self.queued else "unknown_message")

    async def enqueue_ingress(self, **_kwargs: object) -> str:
        return "m-injected"

    async def replay_dead(self, **_kwargs: object) -> int:
        return 1 if self.queued else 0


@pytest.mark.parametrize(
    ("door", "queued", "broadcasts"),
    [
        ("replay", True, 1),
        ("resend", True, 1),
        ("inject", True, 1),
        ("replay_dead", True, 1),
        ("resend", False, 0),
        ("replay_dead", False, 0),
    ],
)
async def test_each_operator_door_section_7_names_sends_the_notify_work_broadcast(
    door: str, queued: bool, broadcasts: int
) -> None:
    # Section 7's list of the broadcasts that re-arm a kept lane, past the reload above: "a replay,
    # a resend, an inject or a dead-letter replay". Each Engine door sends RegistryRunner's
    # notify_work, which the test above shows re-arms the lane; a resend or dead-letter replay that
    # queued nothing sends none, so it re-arms nothing (the fail-closed side of the list).
    runner = _BroadcastCounter()
    engine = cast(Engine, SimpleNamespace(store=_DoorStore(queued=queued), _registry_runner=runner))
    audit = cast(Any, None)
    if door == "replay":
        await Engine.replay(engine, "m1", audit=audit)
    elif door == "resend":
        await Engine.resend(engine, "m1", to=OUTBOUND, idempotency_key="k1", audit=audit)
    elif door == "inject":
        await Engine.inject_message(engine, channel_id=INBOUND, raw=RAW, audit=audit, actor="op")
    else:
        await Engine.replay_dead(engine, audit=audit)
    assert runner.broadcasts == broadcasts, f"the {door} door (queued={queued}) broadcast wrongly"


async def _ingress_row(store: MessageStore, message_id: str) -> tuple[str, int]:  # noqa: F811
    """``(status, attempts)`` of ``message_id``'s one ingress queue row."""
    async with store._read() as db:
        cur = await db.execute(
            "SELECT status, attempts FROM queue WHERE message_id=? AND stage=?",
            (message_id, Stage.INGRESS.value),
        )
        rows = list(await cur.fetchall())
    assert len(rows) == 1, f"expected one ingress row, found {len(rows)}"
    return str(rows[0]["status"]), int(rows[0]["attempts"])


def _router_faulting_once_registry(outdir: Path, calls: list[str]) -> Registry:
    """:func:`_e2e_registry`'s graph with a router that raises on its first message only."""

    def router(message: object) -> list[str]:
        calls.append("r")
        if len(calls) == 1:
            raise ValueError("synthetic router fault")
        return ["h"]

    reg = Registry()
    reg.add_outbound(_file_outbound(OUTBOUND, outdir, auto_start=True))
    reg.add_inbound(
        InboundConnection(
            INBOUND,
            ConnectionSpec(ConnectorType.MLLP, {"host": "127.0.0.1", "port": 0}),
            router="r",
        )
    )
    reg.add_router("r", router)
    reg.add_handler("h", lambda m: Send(OUTBOUND, m))
    return reg


@pytest.mark.parametrize("door", ["restart", "reload"])
async def test_a_per_lane_worker_a_content_stop_ended_is_respawned_by_the_lifting_door(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    door: str,
) -> None:
    # Section 7: "Under per_lane, a worker that a content STOP ended during the halt is respawned by
    # the reload or restart that lifts its inbound's gate, and it retries that STOP's row." A real
    # router STOP (internal_error=STOP) ends the worker, records its hold and leaves its row PENDING
    # with one attempt spent. The STOP lands before the latch, not during the halt: the respawn is
    # decided at the door by _ensure_inbound_workers, from the hold and the gate, whenever the STOP
    # landed, and a mid-halt STOP needs a batch claimed as the latch is set.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    configure_logging("INFO", log_file=LogFile(path=str(logdir / "engine.log")))
    calls: list[str] = []
    runner = RegistryRunner(
        _router_faulting_once_registry(outdir, calls),
        store,
        poll_interval=0.02,
        claim_mode="per_lane",
        internal_error_default=InternalErrorPolicy.STOP,
        delivery_defaults=RetryPolicy(max_attempts=5, backoff_seconds=0.02),
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        router = runner._router_workers[INBOUND]
        assert await _until(router.done), "the router STOP never ended its worker"
        assert ("inbound", INBOUND) in runner._stop_held, "the STOP recorded no hold"
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert await _until(lambda: not runner._log_guard_tasks), "the halt never finished"
        await asyncio.sleep(0.2)
        # Preconditions for the door: the worker still ended, its hold still recorded, the router
        # not run again, and the STOP's row PENDING at ingress with its one attempt spent.
        assert runner._router_workers[INBOUND] is router, "precondition: the worker is not ended"
        assert ("inbound", INBOUND) in runner._stop_held, "precondition: the hold is gone"
        assert calls == ["r"], "precondition: the router ran again before the door"
        assert await _ingress_row(store, message_id) == ("pending", 1)

        _revive_every_sink(logdir, monkeypatch)
        if door == "restart":
            await runner.restart_inbound(INBOUND)
        else:
            await runner.reload(_router_faulting_once_registry(outdir, calls))

        assert INBOUND not in runner._log_halted
        assert runner._router_workers[INBOUND] is not router, "the lifting door left it ended"
        assert ("inbound", INBOUND) not in runner._stop_held, "the lifting door kept the hold"
        assert await _until_outbound_row(store, message_id), "the respawned worker never retried"
        assert calls == ["r", "r"], "the STOP's row was not the one retried"
        await runner.start_outbound(OUTBOUND)
        assert await _until_processed(store, message_id), "retried but never finalized"
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_reload_on_a_still_broken_disk_re_arms_no_inbound(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    claim_mode: str,
) -> None:
    # Section 7: "a reload or restart re-arms an inbound only once the log accepts a record again
    # (section 4), so on a still-broken disk the rows simply stay where the halt left them." The
    # restart half is test_a_restart_is_refused_while_the_log_is_still_unwritable; this is the reload.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    sink = _RecordingSink()
    runner = _e2e_runner(store, outdir, logdir, claim_mode, alert_sink=sink)
    await runner.start()
    try:
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert await _until(lambda: not runner._log_guard_tasks), "the halt never finished"
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        refusals_before = [f for f in sink.log_failures if f[3] == 0 and INBOUND in f[2]]

        await runner.reload(_e2e_registry(outdir))  # deliberately no _revive_every_sink

        assert runner._log_write_stopped
        assert INBOUND in runner._log_halted, "the reload re-armed an inbound into a dead log"
        assert INBOUND not in runner._sources, "the reload left intake bound over halted stages"
        # The reload reached the rebind gate and was refused there, which pages with stopped=0.
        refusals = [f for f in sink.log_failures if f[3] == 0 and INBOUND in f[2]]
        assert len(refusals) > len(refusals_before), "the reload never reached the rebind gate"
        await asyncio.sleep(0.3)
        assert await store.outbox_for(message_id) == [], "the row moved on a still-broken disk"
        fetched = await store.get_message(message_id)
        assert fetched is not None and fetched["status"] == MessageStatus.RECEIVED.value

        # The refusal is conditioned on the log: the same reload re-arms once the disk is fixed.
        _revive_every_sink(logdir, monkeypatch)
        await runner.reload(_e2e_registry(outdir))
        assert INBOUND not in runner._log_halted and INBOUND in runner._sources
        assert await _until_outbound_row(store, message_id), "the repaired reload re-armed nothing"
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
@pytest.mark.parametrize("log_dead", [False, True])
async def test_no_start_passes_the_rebind_gate(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    claim_mode: str,
    log_dead: bool,
) -> None:
    # The docstring: "No start() comes here: it re-checks the log through the guard's revalidation
    # and takes intake down through _unbind_for_log_failure instead." Spied on a healthy log and on
    # one dead before the start, with a restart as the positive control that the spy sees calls.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    configure_logging("INFO", log_file=LogFile(path=str(logdir / "engine.log")))
    if log_dead:
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this process cannot write anywhere")
        dead_guard = active_guard()
        assert dead_guard is not None and not dead_guard.can_log(), "the rig never broke the log"
    runner = RegistryRunner(
        _e2e_registry(outdir),
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        egress=EgressSettings(deny_by_default=False),
    )
    gate_calls: list[str] = []
    unbinds: list[None] = []
    real_gate = runner._resume_inbound_processing
    real_unbind = runner._unbind_for_log_failure

    def gate(name: str) -> bool:
        gate_calls.append(name)
        return real_gate(name)

    async def unbind() -> None:
        unbinds.append(None)
        await real_unbind()

    guard = active_guard()
    assert guard is not None
    revalidations: list[bool] = []
    real_revalidate = guard.revalidate

    def revalidate() -> bool:
        answer = real_revalidate()
        revalidations.append(answer)
        return answer

    monkeypatch.setattr(runner, "_resume_inbound_processing", gate)
    monkeypatch.setattr(runner, "_unbind_for_log_failure", unbind)
    monkeypatch.setattr(guard, "revalidate", revalidate)
    await runner.start()
    try:
        assert gate_calls == [], "start passed the rebind gate"
        assert revalidations == [not log_dead], "start did not re-check the log by revalidation"
        assert len(unbinds) == (1 if log_dead else 0)
        assert (INBOUND in runner._sources) is not log_dead

        if log_dead:
            _revive_every_sink(logdir, monkeypatch)
        await runner.restart_inbound(INBOUND)
        assert gate_calls == [INBOUND], "the control failed: a restart did not reach the gate"
    finally:
        await runner.stop()


def test_the_rebind_gate_is_per_inbound(store: MessageStore) -> None:  # noqa: F811
    # The docstring: "Per-inbound, so restarting A leaves B halted until B is restarted too."
    runner, _source = _graph(store, _RecordingSink())
    runner.registry.add_inbound(
        InboundConnection(
            _OTHER,
            ConnectionSpec(ConnectorType.MLLP, {"host": "127.0.0.1", "port": 0}),
            router="r",
        )
    )
    runner._log_halted.update((INBOUND, _OTHER))

    assert runner._resume_inbound_processing(INBOUND) is True

    assert not runner._inbound_log_halted(INBOUND)
    assert runner._inbound_log_halted(_OTHER), "restarting one inbound lifted another's halt"
    assert runner._resume_inbound_processing(_OTHER) is True
    assert not runner._inbound_log_halted(_OTHER)


def test_a_refused_inbound_stays_halted_after_another_restart_clears_the_latch(
    store: MessageStore,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The docstring: "A refused inbound is marked, so it stays halted after another inbound's
    # restart clears the latch." The existing gate test stops at the mark; this runs the sentence.
    runner, _source = _graph(store, _RecordingSink())
    runner.registry.add_inbound(
        InboundConnection(
            _OTHER,
            ConnectionSpec(ConnectorType.MLLP, {"host": "127.0.0.1", "port": 0}),
            router="r",
        )
    )
    runner._log_write_stopped = True
    monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: _DeadGuard())
    assert runner._resume_inbound_processing(_OTHER) is False  # refused while the log is dead

    monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: None)  # the disk is fixed
    assert runner._resume_inbound_processing(INBOUND) is True

    assert not runner._log_write_stopped, "the control failed: the restart did not clear the latch"
    assert runner._inbound_log_halted(_OTHER), "the refused inbound came back with the latch"
