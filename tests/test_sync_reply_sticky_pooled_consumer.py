# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``reply_from`` is checked against the consumer that really drains its target (BACKLOG #6786).

Under ``claim_mode = pooled`` the consumer of an outbound lane is decided once and is sticky for the
engine's life (ADR 0066 D4, ``RegistryRunner._resolve_lane_consumer``): a lane that started FIFO
stays on the OUTBOUND dispatcher after a reload flips it to UNORDERED, and keeps head-of-line
blocking until the next engine start. ``check_http_sync_reply`` reads the declared ordering, so that
flip passed it while the lane still blocked every caller behind a stuck head, the outage its FIFO
refusal exists to stop. The runner's backstop now reads the sticky decision too.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from messagefoundry.config.models import ConnectorType, ContentType, OrderingMode, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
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
from messagefoundry.store import MessageStore

_TARGET = "OB_PARTNER"


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "engine.db")
    yield s
    await s.close()


def _graph() -> tuple[Registry, InboundConnection]:
    """A serviceable reply_from graph: the target declares UNORDERED and a finite retry."""
    reg = Registry()
    ic = build_inbound_connection(
        "IB_HTTP",
        Http(port=0, reply_from=_TARGET),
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


def _runner(reg: Registry, store: MessageStore, claim_mode: str) -> RegistryRunner:
    return RegistryRunner(
        reg,
        store,
        claim_mode=claim_mode,
        egress=EgressSettings(deny_by_default=False),
    )


async def test_a_target_the_pooled_dispatcher_still_drains_is_refused(store: MessageStore) -> None:
    reg, ic = _graph()
    runner = _runner(reg, store, "pooled")
    # The sticky decision a start under FIFO left behind: the dispatcher drains the lane, so it
    # keeps head-of-line blocking although the reloaded graph declares UNORDERED.
    runner._worker_owned[_TARGET] = False
    with pytest.raises(WiringError, match="still drained by the pooled OUTBOUND dispatcher"):
        runner._make_sync_reply_resolver(ic, runner._reply_rendezvous.scope())


async def test_a_worker_drained_target_still_passes(store: MessageStore) -> None:
    # The control: the same graph, with the lane on its own worker as UNORDERED decides at start.
    reg, ic = _graph()
    runner = _runner(reg, store, "pooled")
    runner._worker_owned[_TARGET] = True
    assert runner._make_sync_reply_resolver(ic, runner._reply_rendezvous.scope()) is not None


async def test_an_undecided_target_still_passes(store: MessageStore) -> None:
    # A lane nothing has resolved yet is decided from its live ordering, UNORDERED here, so it will
    # get its own worker.
    reg, ic = _graph()
    runner = _runner(reg, store, "pooled")
    assert _TARGET not in runner._worker_owned
    assert runner._make_sync_reply_resolver(ic, runner._reply_rendezvous.scope()) is not None


def _reload_graphs(
    inbox: Path,
    *,
    after_ordering: OrderingMode = OrderingMode.UNORDERED,
    http_auto_start: bool = True,
) -> tuple[Registry, Registry]:
    """The real sequence: a pooled engine starts with the target FIFO and no reply_from inbound;
    a reload then declares the target ``after_ordering`` and adds an HTTP inbound naming it."""

    def graph(ordering: OrderingMode, with_http: bool) -> Registry:
        reg = Registry()
        reg.add_inbound(
            InboundConnection(
                "IB_FILE",
                ConnectionSpec(
                    ConnectorType.FILE,
                    {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 5.0},
                ),
                router="r",
            )
        )
        if with_http:
            reg.add_inbound(
                build_inbound_connection(
                    "IB_HTTP",
                    Http(port=0, reply_from=_TARGET),
                    router="r",
                    content_type=ContentType.JSON,
                    auto_start=http_auto_start,
                )
            )
        reg.add_outbound(
            build_outbound_connection(
                _TARGET,
                Rest(url="https://partner.example/ingest", capture_response=True),
                ordering=ordering,
                retry=RetryPolicy(max_attempts=3),
            )
        )
        reg.add_router("r", lambda m: [])
        apply_sync_reply_capture_implication(reg)
        return reg

    return graph(OrderingMode.FIFO, False), graph(after_ordering, True)


async def test_a_reload_refuses_before_it_stops_any_listener(
    store: MessageStore, tmp_path: Path
) -> None:
    inbox = tmp_path / "in"
    inbox.mkdir()
    before, after = _reload_graphs(inbox)
    runner = _runner(before, store, "pooled")
    await runner.start()
    try:
        assert runner._worker_owned.get(_TARGET) is False  # the sticky decision FIFO made
        source = runner._sources["IB_FILE"]
        with pytest.raises(WiringError, match="still drained by the pooled OUTBOUND dispatcher"):
            await runner.reload(after)
        # Refused before the quiesce: the running listener was never stopped and rebuilt.
        assert runner._sources["IB_FILE"] is source
        assert runner.registry is before
    finally:
        await runner.stop()


async def test_a_target_still_fifo_gets_the_fifo_refusal_not_restart(
    store: MessageStore, tmp_path: Path
) -> None:
    """Round-2 finding 1: a restart cannot fix a target still declared FIFO, so its refusal is
    the FIFO one, whose remedy is ordering=UNORDERED."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    before, after = _reload_graphs(inbox, after_ordering=OrderingMode.FIFO)
    runner = _runner(before, store, "pooled")
    await runner.start()
    try:
        with pytest.raises(WiringError) as refused:
            await runner.reload(after)
        assert "EFFECTIVE ordering is FIFO" in str(refused.value)
        assert "Restart the engine" not in str(refused.value)
    finally:
        await runner.stop()


async def test_the_runner_build_check_refuses_so_a_dry_run_does_too(
    store: MessageStore, tmp_path: Path
) -> None:
    """Round-2 finding 6: a dry run reuses the runner's build check, so it reports the refusal
    the real reload would meet."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    before, after = _reload_graphs(inbox)
    runner = _runner(before, store, "pooled")
    await runner.start()
    try:
        with pytest.raises(WiringError, match="still drained by the pooled OUTBOUND dispatcher"):
            await runner.build_check_off_loop(after)
        assert runner.registry is before  # a check changes nothing
    finally:
        await runner.stop()


async def test_a_listener_the_reload_would_not_bind_is_not_refused(
    store: MessageStore, tmp_path: Path
) -> None:
    """Round-2 finding 12: an auto_start=false reply_from inbound uses no resolver on this
    reload, so its target's sticky consumer does not refuse the whole reload."""
    inbox = tmp_path / "in"
    inbox.mkdir()
    before, after = _reload_graphs(inbox, http_auto_start=False)
    runner = _runner(before, store, "pooled")
    await runner.start()
    try:
        await runner.build_check_off_loop(after)  # no refusal
        # The control: the same graph with the listener bound is refused.
        _, bound = _reload_graphs(inbox)
        with pytest.raises(WiringError, match="still drained by the pooled OUTBOUND dispatcher"):
            await runner.build_check_off_loop(bound)
    finally:
        await runner.stop()


async def test_per_lane_mode_has_no_sticky_consumer(store: MessageStore) -> None:
    reg, ic = _graph()
    runner = _runner(reg, store, "per_lane")
    assert runner._make_sync_reply_resolver(ic, runner._reply_rendezvous.scope()) is not None
