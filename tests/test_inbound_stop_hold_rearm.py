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
    _until,
    _until_outbound_row,
    store,
)


def _lane_down(runner: RegistryRunner, claim_mode: str) -> bool:
    """Whether INBOUND's INGRESS lane is down the way the STOP leaves it."""
    if claim_mode == "pooled":
        return runner._dispatchers[Stage.INGRESS].stopped(INBOUND)
    return runner._router_workers[INBOUND].done()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
@pytest.mark.parametrize("door", ["start", "restart"])
async def test_an_operator_door_re_arms_an_inbound_a_router_stop_halted(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    claim_mode: str,
    door: str,
) -> None:
    outdir = tmp_path / "out"
    outdir.mkdir()
    calls: list[str] = []
    runner = RegistryRunner(
        _router_faulting_once_registry(outdir, calls),
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        internal_error_default=InternalErrorPolicy.STOP,
        delivery_defaults=RetryPolicy(max_attempts=5, backoff_seconds=0.02),
        egress=EgressSettings(deny_by_default=False),
    )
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
        await runner.start_inbound(INBOUND, operator=True)
        assert runner._sources[INBOUND] is source
        assert dict(runner._router_workers) == workers
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until_outbound_row(store, message_id)
    finally:
        await runner.stop()
