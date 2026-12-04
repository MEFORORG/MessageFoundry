# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``reply_from`` against a pooled lane whose consumer was decided while it was FIFO (BACKLOG #6786).

Under ``claim_mode = pooled`` the consumer of an outbound lane is decided once, from the ordering it
had then, and a reload cannot move it (``RegistryRunner._resolve_lane_consumer``). A lane reloaded
from FIFO to UNORDERED keeps the dispatcher, and so keeps head-of-line blocking, until the engine
restarts. ``check_http_sync_reply`` reads the ordering the graph declares, so a ``reply_from`` naming
that lane passed it, and one stuck message would time out every synchronous HTTP caller behind it:
the outage the FIFO refusal exists to prevent. The runner's own re-check at the inbound's start now
reads the lane's sticky consumer too.

The other half of the row, a ``capture_response=env(...)`` that resolves to false, was already
closed by BACKLOG #3724: ``tests/test_env_uncast_bool_setting.py`` pins it.
"""

from __future__ import annotations

from typing import Any

import pytest

from messagefoundry.config.models import ContentType, OrderingMode, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    Http,
    InboundConnection,
    Registry,
    Rest,
    WiringError,
    apply_sync_reply_capture_implication,
    build_inbound_connection,
    build_outbound_connection,
)
from messagefoundry.pipeline.wiring_runner import RegistryRunner

_TARGET = "OB_PARTNER"


def _runner(claim_mode: str) -> tuple[RegistryRunner, InboundConnection]:
    reg, ic = _graph()
    store: Any = object()
    runner = RegistryRunner(
        reg, store, claim_mode=claim_mode, egress=EgressSettings(deny_by_default=False)
    )
    return runner, ic


def _graph() -> tuple[Registry, InboundConnection]:
    reg = Registry()
    ic = build_inbound_connection(
        "IB_HTTP",
        Http(port=0, reply_from=_TARGET, reply_content_type="passthrough"),
        router="r",
        content_type=ContentType.JSON,
    )
    reg.add_inbound(ic)
    reg.add_outbound(
        build_outbound_connection(
            _TARGET,
            Rest(url="https://partner.example/ingest", capture_response=True),
            ordering=OrderingMode.UNORDERED,
            retry=RetryPolicy(max_attempts=3),
        )
    )
    apply_sync_reply_capture_implication(reg)
    return reg, ic


def test_a_lane_the_dispatcher_still_drains_is_refused() -> None:
    runner, ic = _runner("pooled")
    runner._worker_owned[_TARGET] = False  # decided while it was FIFO, before a reload flipped it
    with pytest.raises(WiringError) as exc:
        runner._make_sync_reply_resolver(ic, runner._reply_rendezvous.scope())
    assert "Restart the engine" in str(exc.value)
    assert _TARGET in str(exc.value)


@pytest.mark.parametrize("owned", [True, None])
def test_a_worker_drained_or_undecided_lane_passes(owned: bool | None) -> None:
    runner, ic = _runner("pooled")
    if owned is not None:
        runner._worker_owned[_TARGET] = owned
    assert runner._make_sync_reply_resolver(ic, runner._reply_rendezvous.scope()) is not None


async def test_a_reload_is_refused_before_anything_changes() -> None:
    """The build check cannot see the sticky consumer, so the reload reads it before its quiesce,
    rather than at the listener's bind, where the raise would roll the whole reload back. This
    runner is not running, so it pins that the refusal comes before the swap; the quiesce of a
    running graph is not exercised here."""
    runner, _ic = _runner("pooled")
    runner._worker_owned[_TARGET] = False
    before = runner.registry
    new_registry, _ = _graph()
    with pytest.raises(WiringError, match="Restart the engine"):
        await runner.reload(new_registry)
    assert runner.registry is before  # a distinct graph, so a swap would show here
    runner._worker_owned[_TARGET] = True  # the control: the same reload, the lane worker-drained
    await runner.reload(new_registry)
    assert runner.registry is new_registry


def test_per_lane_mode_reads_ordering_live_and_passes() -> None:
    runner, ic = _runner("per_lane")
    assert runner._make_sync_reply_resolver(ic, runner._reply_rendezvous.scope()) is not None
