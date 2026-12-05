# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""An operator start or restart re-arms an inbound a content STOP halted (vault BACKLOG #8214
item 9, the inbound side of #5700).

A router STOP under the ``internal_error = "stop"`` policy leaves the inbound's listener bound and
its INGRESS lane down: a STOPPED pooled lane, or an ended per_lane router worker. Before the fix an
operator start of the still-listening inbound returned at once and re-armed nothing, and a pooled
restart rebound the listener over a lane nothing re-armed, so both reported success while the
STOP's row sat at ingress. The per_lane restart already respawned the worker; it is the control.
"""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

import pytest

from messagefoundry.config.models import InternalErrorPolicy, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore
from messagefoundry.store.store import Stage
from tests.test_backlog5704_step1_recovery_text import _router_faulting_once_registry
from tests.test_log_write_guard import (  # noqa: F401
    CLAIM_MODES,
    INBOUND,
    RAW,
    _e2e_runner,
    _until,
    _until_outbound_row,
    store,
)


def _lane_down(runner: RegistryRunner, claim_mode: str) -> bool:
    """Whether INBOUND's INGRESS lane is down the way the STOP leaves it."""
    if claim_mode == "pooled":
        return runner._dispatchers[Stage.INGRESS].stopped(INBOUND)
    return runner._router_workers[INBOUND].done()


def _stop_policy_runner(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    calls: list[str],
    claim_mode: str,
) -> RegistryRunner:
    """A runner whose router faults once under the ``internal_error = "stop"`` policy."""
    outdir = tmp_path / "out"
    outdir.mkdir()
    return RegistryRunner(
        _router_faulting_once_registry(outdir, calls),
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        internal_error_default=InternalErrorPolicy.STOP,
        delivery_defaults=RetryPolicy(max_attempts=5, backoff_seconds=0.02),
        egress=EgressSettings(deny_by_default=False),
    )


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
@pytest.mark.parametrize("door", ["start", "restart"])
async def test_an_operator_door_re_arms_an_inbound_a_router_stop_halted(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    claim_mode: str,
    door: str,
) -> None:
    calls: list[str] = []
    runner = _stop_policy_runner(store, tmp_path, calls, claim_mode)
    await runner.start()
    try:
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until(lambda: ("inbound", INBOUND) in runner._stop_held), "no STOP hold"
        assert await _until(lambda: _lane_down(runner, claim_mode)), "the STOP never took it down"
        await asyncio.sleep(0.2)
        # Preconditions: the listener is still up, and nothing retried the STOP's row on its own.
        assert INBOUND in runner._sources
        assert calls == ["r"]
        assert _lane_down(runner, claim_mode)

        if door == "start":
            await runner.start_inbound(INBOUND, operator=True)
        else:
            await runner.restart_inbound(INBOUND, operator=True)

        assert await _until_outbound_row(store, message_id), f"the {door} re-armed nothing"
        assert calls == ["r", "r"], "the STOP's row was not the one retried"
        assert ("inbound", INBOUND) not in runner._stop_held, "the calendar never got it back"
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
@pytest.mark.parametrize(
    "door", ["scheduler_start_listening", "scheduler_start_bind", "alert_restart"]
)
async def test_an_engine_door_re_arms_only_what_its_bind_does(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    claim_mode: str,
    door: str,
) -> None:
    """Only an operator start or restart re-arms a STOP-held inbound. The engine doors call the
    same runner methods without ``operator``: the scheduler's ``start_inbound(name)``, which can
    find the inbound still listening when it ran queued behind a reload that bound it, and an alert
    rule's ``restart_inbound(name)`` (``api/app.py`` ``_alert_restart``), which unbinds and binds.

    None of them re-arms the STOP beyond what its bind does: a fresh per_lane bind respawns the
    worker the STOP ended (:meth:`RegistryRunner._ensure_inbound_workers`) and so releases the
    hold, as it did before vault BACKLOG #8214 item 9; a pooled bind and any start of an inbound
    still listening re-arm nothing."""
    calls: list[str] = []
    runner = _stop_policy_runner(store, tmp_path, calls, claim_mode)
    await runner.start()
    try:
        await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until(lambda: ("inbound", INBOUND) in runner._stop_held), "no STOP hold"
        assert await _until(lambda: _lane_down(runner, claim_mode)), "the STOP never took it down"

        if door == "scheduler_start_listening":
            assert INBOUND in runner._sources  # the control: the start finds it listening
            await runner.start_inbound(INBOUND)
        elif door == "scheduler_start_bind":
            await runner.stop_inbound(INBOUND)
            assert INBOUND not in runner._sources  # the control: the start binds it
            await runner.start_inbound(INBOUND)
        else:
            await runner.restart_inbound(INBOUND)
        bind_rearms = claim_mode == "per_lane" and door != "scheduler_start_listening"
        if bind_rearms:
            assert await _until(lambda: calls == ["r", "r"]), "the bind re-armed nothing"
        else:
            await asyncio.sleep(0.3)
            assert calls == ["r"]

        assert INBOUND in runner._sources
        assert (("inbound", INBOUND) in runner._stop_held) is not bind_rearms
        assert _lane_down(runner, claim_mode) is not bind_rearms
    finally:
        await runner.stop()


@pytest.mark.parametrize("sibling_mid_episode", [True, False])
async def test_a_per_lane_start_keeps_the_hold_a_mid_episode_sibling_stop_recorded(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    sibling_mid_episode: bool,
) -> None:
    """The per_lane twin of the pooled test below. A router STOP ended its worker; the transform's
    STOP has recorded its hold (stage ROUTED) but its worker has not returned yet. The operator
    start respawns the router worker only, so the shared hold stays. The control is the same start
    with no sibling record, which releases it."""
    calls: list[str] = []
    runner = _stop_policy_runner(store, tmp_path, calls, "per_lane")
    await runner.start()
    try:
        await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until(lambda: ("inbound", INBOUND) in runner._stop_held), "no STOP hold"
        assert await _until(lambda: _lane_down(runner, "per_lane")), "the STOP never took it down"
        transform = runner._transform_workers[INBOUND]
        assert not transform.done()  # the sibling worker is still running its episode
        if sibling_mid_episode:
            runner._hold_for_operator(INBOUND, "inbound", Stage.ROUTED)

        await runner.start_inbound(INBOUND, operator=True)

        assert not runner._router_workers[INBOUND].done()  # the router worker was respawned
        assert runner._transform_workers[INBOUND] is transform
        assert (("inbound", INBOUND) in runner._stop_held) is sibling_mid_episode

        if sibling_mid_episode:
            # The sibling's episode ends with its worker down; the next start respawns it, and
            # with the router's stage already re-armed nothing holds the inbound any more.
            transform.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await transform
            await runner.start_inbound(INBOUND, operator=True)
            assert runner._transform_workers[INBOUND] is not transform
            assert ("inbound", INBOUND) not in runner._stop_held
            assert INBOUND not in runner._stop_held_stages
    finally:
        await runner.stop()


@pytest.mark.parametrize("door", ["start", "restart"])
async def test_a_pooled_door_keeps_a_lane_holding_unlanded_rows_and_its_hold(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    door: str,
) -> None:
    """A STOPPED lane whose claimed rows never went back to the queue is kept STOPPED, as the log
    halt's lift keeps it: a re-arm would claim past them. The hold stays with it. The control is
    the unlanded=False lane, which the same door re-arms."""
    for unlanded in (True, False):
        sub = tmp_path / f"unlanded-{unlanded}"
        outdir, logdir = sub / "out", sub / "logs"
        outdir.mkdir(parents=True)
        logdir.mkdir()
        runner = _e2e_runner(store, outdir, logdir, "pooled")
        await runner.start()
        try:
            dispatcher = runner._dispatchers[Stage.ROUTED]
            st = dispatcher._states[INBOUND]
            dispatcher._to_stopped(INBOUND, st, "poison")
            st.unlanded = unlanded
            runner._hold_for_operator(INBOUND, "inbound", Stage.ROUTED)
            assert dispatcher.stopped(INBOUND)  # the control: the lane really was STOPPED

            if door == "start":
                await runner.start_inbound(INBOUND, operator=True)
            else:
                await runner.restart_inbound(INBOUND, operator=True)

            assert dispatcher.stopped(INBOUND) is unlanded
            assert (("inbound", INBOUND) in runner._stop_held) is unlanded
        finally:
            await runner.stop()


async def test_a_pooled_start_keeps_the_hold_a_mid_episode_sibling_stop_recorded(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
) -> None:
    """The ROUTED lane is STOPPED and is re-armed; the INGRESS STOP has recorded its hold but its
    lane has not reached STOPPED yet. The shared hold stays, so that STOP still outranks the
    calendar once its lane gets there."""
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "pooled")
    await runner.start()
    try:
        routed = runner._dispatchers[Stage.ROUTED]
        routed._to_stopped(INBOUND, routed._states[INBOUND], "poison")
        runner._hold_for_operator(INBOUND, "inbound", Stage.ROUTED)
        runner._hold_for_operator(INBOUND, "inbound", Stage.INGRESS)  # its lane is still live
        assert not runner._dispatchers[Stage.INGRESS].stopped(INBOUND)

        await runner.start_inbound(INBOUND, operator=True)

        assert not routed.stopped(INBOUND)  # the STOPPED sibling was re-armed
        assert ("inbound", INBOUND) in runner._stop_held
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_start_of_a_listening_inbound_with_no_stop_changes_nothing(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    claim_mode: str,
) -> None:
    """The negative control: a start of a healthy listening inbound keeps its listener and its
    workers, and the inbound still processes."""
    outdir = tmp_path / "out"
    outdir.mkdir()
    calls: list[str] = []
    runner = RegistryRunner(
        _router_faulting_once_registry(outdir, calls),
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        egress=EgressSettings(deny_by_default=False),
    )
    calls.append("skip the fault")  # the router faults only on its first call
    await runner.start()
    try:
        source = runner._sources[INBOUND]
        workers = dict(runner._router_workers)
        transforms = dict(runner._transform_workers)
        phases = {
            stage: d._states[INBOUND].phase
            for stage, d in runner._dispatchers.items()
            if INBOUND in d._states
        }
        await runner.start_inbound(INBOUND, operator=True)
        assert runner._sources[INBOUND] is source
        assert dict(runner._router_workers) == workers
        assert dict(runner._transform_workers) == transforms
        if claim_mode == "pooled":
            assert phases  # the control: the pooled half has lanes to compare
            assert not any(runner._dispatchers[s].stopped(INBOUND) for s in phases)
        else:
            assert workers  # the control: the per_lane half has workers to compare
        assert ("inbound", INBOUND) not in runner._stop_held
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until_outbound_row(store, message_id)
    finally:
        await runner.stop()
