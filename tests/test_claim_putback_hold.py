# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The per-lane runner holds the rows of a claim that escaped (BACKLOG #5723 design M4).

A per-lane claim commits before it opens its rows, so an error that escapes the open step (a
set-aside write that failed, or one a fenced row refused) leaves every row it claimed in flight. The
claim writes their refs into ``held_out`` first; every engine call site passes a list, and the
worker's fault arm re-pends those refs through ``repend_held`` while it holds the lane, so the rows
are pending again before anything later on the lane is claimed, with no restart.

The fault is injected through a wrapper on ``claim_next_fifo``, a method on every ref: the wrapper
runs the real claim, which commits, and then raises as an escaped claim does. SQLite only; the
store-side ``repend_held`` has live server arms in ``tests/test_claim_per_lane_release.py``.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import BuildupThreshold, ConnectorType, OrderingMode
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
)
from messagefoundry.pipeline import stage_dispatcher
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.cluster import NullCoordinator
from messagefoundry.pipeline.stage_dispatcher import HoldResult
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore, Stage
from messagefoundry.store.queue_tag import RependReport
from tests.test_backlog1611_inflight_watch import (
    RAW,
    RAW_B,
    _fast_backoffs,
    _inflight_at,
    _record_handoffs,
    _RecordingSink,
    _registry,
    _until,
)


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "putback.db")
    yield s
    await s.close()


def _escape_once(
    monkeypatch: pytest.MonkeyPatch, store: MessageStore, stage: str, calls: list[str]
) -> None:
    """The first ``claim_next_fifo`` at ``stage`` that claims a row commits it and then raises,
    as a claim whose set-aside write failed does. Its ``held_out``, when the caller passed one,
    already names the row."""
    real = store.claim_next_fifo

    async def escaping(name: str, *a: Any, **k: Any) -> Any:
        got = await real(name, *a, **k)
        if got is not None and k.get("stage", Stage.OUTBOUND.value) == stage and not calls:
            calls.append(got.id)
            raise OSError("simulated failed set-aside write")
        return got

    monkeypatch.setattr(store, "claim_next_fifo", escaping)


async def _statuses(store: MessageStore, stage: Stage) -> list[str]:
    cur = await store._db.execute(
        "SELECT status FROM queue WHERE stage=? ORDER BY rowid", (stage.value,)
    )
    return [str(r["status"]) for r in await cur.fetchall()]


async def test_a_router_claim_that_escapes_is_put_back_before_a_later_row_routes(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A's claim commits and escapes; B arrives on the same lane. The router worker's fault arm
    re-pends A through its ``held_out`` refs, so A routes first and B second, and nothing is left
    in flight."""
    _fast_backoffs(monkeypatch)
    escaped: list[str] = []
    _escape_once(monkeypatch, store, Stage.INGRESS.value, escaped)
    handed_off: list[str] = []
    _record_handoffs(monkeypatch, store, handed_off)
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        claim_mode="per_lane",
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        a = await store.enqueue_ingress(channel_id="IB", raw=RAW)
        runner.notify_work()

        async def escaped_once() -> bool:
            return bool(escaped)

        await _until(escaped_once)
        b = await store.enqueue_ingress(channel_id="IB", raw=RAW_B)
        runner.notify_work()

        async def both_routed() -> bool:
            return b in handed_off

        await _until(both_routed)
        assert handed_off == [a, b]  # FIFO: the escaped row first
        assert await _inflight_at(store, Stage.INGRESS) == 0
    finally:
        await runner.stop()


async def test_a_delivery_claim_that_escapes_is_put_back_and_delivered(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The delivery worker's FIFO claim commits the head and escapes. The fault arm re-pends it
    through its refs, so it is delivered with the row behind it, and none stays in flight."""
    _fast_backoffs(monkeypatch)
    escaped: list[str] = []
    _escape_once(monkeypatch, store, Stage.OUTBOUND.value, escaped)
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "MSH|one")])
    await store.enqueue_message(channel_id="IB", raw=RAW_B, deliveries=[("OB", "MSH|two")])
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        claim_mode="per_lane",
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        runner.notify_work()

        async def all_done() -> bool:
            return await _statuses(store, Stage.OUTBOUND) == ["done", "done"]

        await _until(all_done)
        assert escaped  # the fault was injected
    finally:
        await runner.stop()


async def test_a_fenced_ref_ends_the_hold_superseded_with_no_retry(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-3 finding 1: a ``fenced`` ref means another lease refused this node's write, so this
    node is a superseded leader and must send no further write. The hold ends ``SUPERSEDED`` at
    once, with no sleep and no retry, and drops the ``ids`` whose ``reschedule_claimed`` landed from
    the caller's list, so no later write re-sends that unfenced re-pend."""
    _fast_backoffs(monkeypatch)
    await store.enqueue_ingress(channel_id="IB", raw=RAW, now=1.0)
    await store.enqueue_ingress(channel_id="IB2", raw=RAW_B, now=1.0)
    a = await store.claim_next_fifo("IB", now=2.0, stage=Stage.INGRESS.value)
    b = await store.claim_next_fifo("IB2", now=2.0, stage=Stage.INGRESS.value)
    assert a is not None and b is not None and a.claim_stamp is not None
    calls = {"reschedule_claimed": 0, "repend_held": 0, "sleep": 0}
    real_reschedule = store.reschedule_claimed

    async def reschedule(*args: Any, **kwargs: Any) -> None:
        calls["reschedule_claimed"] += 1
        await real_reschedule(*args, **kwargs)

    async def repend_held(refs: Any, **kwargs: Any) -> RependReport:
        calls["repend_held"] += 1
        return RependReport(fenced=frozenset(r[0] for r in refs))

    monkeypatch.setattr(store, "reschedule_claimed", reschedule)
    monkeypatch.setattr(store, "repend_held", repend_held)
    runner = RegistryRunner(
        _registry(tmp_path), store, egress=EgressSettings(deny_by_default=False)
    )

    async def no_sleep(delay: float) -> bool:
        calls["sleep"] += 1
        return True  # a stop, so a retrying hold cannot spin this test forever

    monkeypatch.setattr(runner, "_stop_or_sleep", no_sleep)
    ids = [b.id]
    held = await asyncio.wait_for(
        runner._repend_claimed_on_fault("router", "IB", ids, refs=[(a.id, a.claim_stamp)]),
        timeout=5.0,
    )
    assert held is HoldResult.SUPERSEDED
    assert calls == {"reschedule_claimed": 1, "repend_held": 1, "sleep": 0}
    assert ids == []  # landed, so a respawn's recovery would not re-send it
    assert await _statuses(store, Stage.INGRESS) == ["inflight", "pending"]  # a held, b put back


class _EpochLease(NullCoordinator):
    """A coordinator that always leads, under an epoch the test moves."""

    def __init__(self) -> None:
        super().__init__()
        self.epoch = 7

    def is_leader(self) -> bool:
        return True

    def current_epoch(self) -> int | None:
        return self.epoch


@pytest.mark.parametrize("case", ["fenced", "regained"])
async def test_a_superseded_pooled_batch_guard_sends_no_write_only_when_the_store_fenced_it(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Round-5 finding 1, and round-6 review findings 1, 2, 4 and 6. On the pooled path the batch
    guard re-pends the window's extras and an escaped window claim's refs itself.

    ``fenced``: the store's lease guard refused the write, so another lease leads and nothing may
    write for this claim any more: not the extras (one stamp-guarded write, so no unfenced write
    of them lands first and leaves them pending ahead of the head), not the head's T17 re-pend and
    not a tail release. Every row stays in flight for the leader's recovery, and the lane parks
    without counting the end as an infra fault toward the STOP bound.

    ``regained`` (the control): the write raised, and this node leads again under a newer epoch,
    so the hold ends ``SUPERSEDED`` with no store refusal. The T17 arm keeps the head's
    always-sent first write, as a pooled lane without a batch does."""
    _fast_backoffs(monkeypatch)
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "MSH|one")])
    await store.enqueue_message(channel_id="IB", raw=RAW_B, deliveries=[("OB", "MSH|two")])
    head = await store.claim_next_fifo("OB")
    extra = await store.claim_next_fifo("OB")
    assert head is not None and extra is not None and extra.claim_stamp is not None
    writes: list[tuple[str, tuple[str, ...]]] = []
    repended: list[Any] = []

    async def reschedule(ids: Any, *args: Any, **kwargs: Any) -> None:
        writes.append(("reschedule_claimed", tuple(ids)))

    async def release(ids: Any, *args: Any, **kwargs: Any) -> None:
        writes.append(("release_claimed", tuple(ids)))

    async def repend_held(refs: Any, **kwargs: Any) -> RependReport:
        writes.append(("repend_held", tuple(r[0] for r in refs)))
        repended.extend(refs)
        if case == "regained":
            raise RuntimeError("simulated store blip")
        return RependReport(fenced=frozenset(r[0] for r in refs))

    monkeypatch.setattr(store, "reschedule_claimed", reschedule)
    monkeypatch.setattr(store, "release_claimed", release)
    monkeypatch.setattr(store, "repend_held", repend_held)
    lease = _EpochLease()
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        coordinator=lease,
        egress=EgressSettings(deny_by_default=False),
    )

    async def backoff(delay: float) -> bool:
        lease.epoch = 8  # this node leads again, under a newer lease
        return False

    monkeypatch.setattr(runner, "_stop_or_sleep", backoff)

    async def escaping(
        name: str, cfg: Any, items: list[Any], *, window_refs: list[Any] | None = None
    ) -> Any:
        assert window_refs is not None
        items.append(extra)  # the window coalesced one row
        window_refs.append(("f" * 32, 1.0))  # a further claim committed, then escaped
        raise OSError("simulated failed set-aside write")

    monkeypatch.setattr(runner, "_deliver_coalesced_batch", escaping)

    async def body(lane: str, item: Any) -> Any:
        return await runner._process_delivery_batch(lane, item, None)  # type: ignore[arg-type]

    d = stage_dispatcher.StageDispatcher(
        Stage.OUTBOUND,
        store,
        process_item=body,
        lane_provider=lambda: {"OB"},
        per_lane_limit=1,
        alert_sink=LoggingAlertSink(),
        infra_fault_policy="stop",
        infra_fault_stop_after=3,
        call_later=asyncio.get_running_loop().call_later,
        is_leader=lambda: True,
        current_epoch=lambda: lease.epoch,
    )
    d._states["OB"] = stage_dispatcher._LaneState(
        phase=stage_dispatcher._LanePhase.PROCESSING, infra_error_streak=1
    )
    try:
        await asyncio.wait_for(d._run_lane("OB", [head]), timeout=5.0)
        st = d._states["OB"]
        assert st.phase is stage_dispatcher._LanePhase.PARKED
        if case == "fenced":
            # One stamp-guarded write for the extras and the escaped claim, and nothing after it.
            assert writes == [("repend_held", (extra.id, "f" * 32))]
            assert (extra.id, extra.claim_stamp) in repended
            assert st.infra_error_streak == 1  # a lease change neither counts nor resets
            assert await _statuses(store, Stage.OUTBOUND) == ["inflight", "inflight"]
        else:
            assert writes == [
                ("repend_held", (extra.id, "f" * 32)),
                ("reschedule_claimed", (head.id,)),  # the head's first write
            ]
            assert st.infra_error_streak == 2  # counted as the T17 fault it is
    finally:
        d._cancel_timer("OB")


def _paging_registry(tmp_path: Path, *, unordered: bool) -> Registry:
    """``_registry``'s graph, with outbound ``OB`` unordered when asked, and every lane paged at a
    pending depth of one, so the check's outcome needs no clock."""
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir(exist_ok=True)
    outdir.mkdir(exist_ok=True)
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "IB",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 0.05},
            ),
            router="r",
        )
    )
    reg.add_outbound(
        OutboundConnection(
            "OB",
            ConnectionSpec(ConnectorType.FILE, {"directory": str(outdir)}),
            ordering=OrderingMode.UNORDERED if unordered else None,
            buildup=_DEPTH_ONE,
        )
    )
    reg.add_router("r", lambda m: ["h"])
    reg.add_handler("h", lambda m: [])
    return reg


_DEPTH_ONE = BuildupThreshold(max_depth=1, max_oldest_seconds=None)


@pytest.mark.parametrize("error", [TypeError, OSError], ids=["engine_route_c", "store_route_b"])
@pytest.mark.parametrize(
    ("path", "stage", "lane"),
    [
        ("router", Stage.INGRESS, "IB"),
        ("transform", Stage.ROUTED, "IB"),
        ("delivery_fifo", Stage.OUTBOUND, "OB"),
        ("delivery_unordered", Stage.OUTBOUND, "OB"),
    ],
)
async def test_an_always_failing_row_pages_on_every_claim_path(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    path: str,
    stage: Stage,
    lane: str,
    error: type[Exception],
) -> None:
    """Design item 4 (decision C4's condition): a row whose open step always fails with an engine
    error (route c) or a store read error (route b) is set aside by every per-lane claim, which then
    returns nothing. The worker's empty-claim branch is the only place it reaches, so the
    rate-limited build-up check runs there too, and the lane pages ``queue_buildup``. The row is
    never dead-lettered. The fault is injected at ``_outbox_item_from_row`` for ``stage`` only."""
    _fast_backoffs(monkeypatch)
    real = store._outbox_item_from_row

    async def failing(row: Any) -> Any:
        if row["stage"] == stage.value:
            raise error("simulated open failure")
        return await real(row)

    monkeypatch.setattr(store, "_outbox_item_from_row", failing)
    reads: list[tuple[str, str]] = []
    real_depth = store.pending_depth

    async def recording_depth(lane_name: str, *a: Any, **k: Any) -> Any:
        reads.append((lane_name, k.get("stage", Stage.OUTBOUND.value)))
        return await real_depth(lane_name, *a, **k)

    monkeypatch.setattr(store, "pending_depth", recording_depth)
    sink = _RecordingSink()
    runner = RegistryRunner(
        _paging_registry(tmp_path, unordered=path == "delivery_unordered"),
        store,
        claim_mode="per_lane",
        alert_sink=sink,
        buildup_default=_DEPTH_ONE,
        egress=EgressSettings(deny_by_default=False),
    )
    if stage is Stage.OUTBOUND:
        await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "MSH|one")])
    else:
        await store.enqueue_ingress(channel_id="IB", raw=RAW)
    await runner.start()
    try:
        runner.notify_work()

        async def paged() -> bool:
            return any(name == lane for name, _depth, _age in sink.buildup)

        await _until(paged)
        assert (lane, stage.value) in reads  # the page read this stage's lane, not another's
        assert "dead" not in await _statuses(store, stage)
    finally:
        await runner.stop()


def test_every_engine_per_lane_claim_passes_a_held_out_list() -> None:
    """Design M4: with ``held_out=None`` a claim that escapes leaves its rows in flight until the
    next start, so every per-lane claim the runner makes passes ``held_out``. Read from the
    runner's source, so a new claim site without one fails here."""
    import ast  # noqa: PLC0415
    import inspect  # noqa: PLC0415

    from messagefoundry.pipeline import wiring_runner  # noqa: PLC0415

    tree = ast.parse(inspect.getsource(wiring_runner))
    claims = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("claim_next_fifo", "claim_ready", "claim_next_fifo_batch")
    ]
    assert len(claims) >= 8  # delivery 2, batch window 1, router 2, response 1, transform 2
    missing = [
        n.lineno
        for n in claims
        if not any(
            k.arg == "held_out"
            and not (isinstance(k.value, ast.Constant) and k.value.value is None)
            for k in n.keywords
        )
    ]
    assert missing == []
