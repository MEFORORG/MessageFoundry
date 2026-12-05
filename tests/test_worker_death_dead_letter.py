# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A row that kills its stage worker every time it is processed is dead-lettered (vault BACKLOG
#4607 step 6; owner ruling 2026-11-04, "Yes, dead-letter it").

A ``BaseException`` that is not an ``Exception`` passes every worker loop's ``except Exception``
and ends the worker. Before this nothing counted it: the row stayed in flight, came back at the
next start with the same content and killed the next worker too. An ingress, routed or response
row now counts each death in its own ``worker_deaths`` column, which no claim raises and no
release or ``reset_stale_inflight`` lowers, so a batch tail claimed beside the dying row is never
counted. An outbound row counts the death as a failed send under the lane's own retry policy
(owner ruling 2026-11-11). ``KeyboardInterrupt``, ``SystemExit``, ``CancelledError`` and
``GeneratorExit`` are never counted. Both claim modes reach the same per-item bodies: the per_lane
loops call ``_process_*_item`` and the pooled dispatcher calls the ``_dispatch_*`` adapters."""

from __future__ import annotations

import asyncio
import contextlib
import sqlite3
import time
import types
from collections.abc import Awaitable, Callable, Coroutine
from pathlib import Path
from typing import Any, Literal, cast

import pytest

from messagefoundry.config.models import BatchConfig, ConnectorType, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.parsing.message import Message
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.stage_dispatcher import StageDispatcher
from messagefoundry.pipeline.wiring_runner import (
    RegistryRunner,
    _kills_the_worker,
    _records_worker_death,
)
from messagefoundry.store import MessageStore, OutboxItem, OutboxStatus, Stage
from messagefoundry.store.store import MessageStatus
from messagefoundry.transports.base import DeliveryError, NegativeAckError
from tests._store_audit import no_operator_audit

FAR = time.time() + 10_000.0  # a claim clock past every backoff these tests write
LIMIT = wiring_runner._WORKER_DEATH_LIMIT


class _Kill(BaseException):
    """Not an ``Exception``, and none of the four the owner ruled out: what kills a stage worker."""


def _hl7(control_id: str) -> str:
    return f"MSH|^~\\&|A|B|C|D|20260101||ADT^A01|{control_id}|P|2.5.1\r"


def _registry(tmp_path: Path, *, router: Any = None, handler: Any = None) -> Registry:
    """IB -> r -> h -> OB. The file directories exist so a started runner can bind them."""
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir(exist_ok=True)
    outdir.mkdir(exist_ok=True)
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "IB",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 5.0},
            ),
            router="r",
        )
    )
    reg.add_outbound(
        OutboundConnection("OB", ConnectionSpec(ConnectorType.FILE, {"directory": str(outdir)}))
    )
    reg.add_router("r", router or (lambda m: ["h"]))
    reg.add_handler("h", handler or (lambda m: Send("OB", m)))
    return reg


def _runner(reg: Registry, store: MessageStore, claim_mode: str) -> RegistryRunner:
    return RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        pooled_sweep_interval=0.05,
        egress=EgressSettings(deny_by_default=False),
    )


def _kill_on(control_id: str, calls: list[str] | None = None) -> Callable[[Message], list[str]]:
    def router(m: Message) -> list[str]:
        if calls is not None:
            calls.append(m.control_id or "")
        if m.control_id == control_id:
            raise _Kill
        return ["h"]

    return router


Drive = Callable[[str, OutboxItem], Awaitable[Any]]


def _driver(runner: RegistryRunner, claim_mode: str, stage: str) -> Drive:
    """The per_lane loops call the per-item body; the pooled dispatcher calls its adapter."""
    attr = f"_process_{stage}_item" if claim_mode == "per_lane" else f"_dispatch_{stage}"
    return getattr(runner, attr)


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "death.db")
    yield s
    await s.close()


async def _row(store: MessageStore, mid: str, stage: Stage) -> tuple[str, int, int]:
    """``(status, attempts, worker_deaths)`` of the message's row at ``stage``."""
    cur = await store._db.execute(
        "SELECT status, attempts, worker_deaths FROM queue WHERE message_id=? AND stage=?",
        (mid, stage.value),
    )
    row = await cur.fetchone()
    assert row is not None
    return str(row["status"]), int(row["attempts"]), int(row["worker_deaths"])


async def _status(store: MessageStore, mid: str) -> str:
    fetched = await store.get_message(mid)
    assert fetched is not None
    return str(fetched["status"])


async def _claim(store: MessageStore, lane: str, stage: Stage, now: float = FAR) -> OutboxItem:
    item = await store.claim_next_fifo(lane, now, stage=stage.value)
    assert item is not None
    return item


async def _restart(store: MessageStore) -> None:
    """The next start's recovery. These tests drive the per-item bodies with no supervisor, so
    this stands in for what re-pends a dead worker's in-flight row: a respawn in a live per-lane
    engine, or the next start on a pooled lane."""
    await store.reset_stale_inflight()


def _spy_stopped(runner: RegistryRunner, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    stopped: list[str] = []
    monkeypatch.setattr(
        runner._alert_sink, "connection_stopped", lambda name, *, detail: stopped.append(name)
    )
    return stopped


async def _dead_rows(store: MessageStore) -> int:
    cur = await store._db.execute("SELECT COUNT(*) AS c FROM queue WHERE status='dead'")
    fetched = await cur.fetchone()
    assert fetched is not None
    return int(fetched["c"])


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_row_that_kills_the_router_worker_every_time_is_dead_lettered(
    tmp_path: Path, store: MessageStore, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _runner(_registry(tmp_path, router=_kill_on("KILL")), store, claim_mode)
    stopped = _spy_stopped(runner, monkeypatch)
    drive = _driver(runner, claim_mode, "ingress")
    killer = await store.enqueue_ingress(channel_id="IB", raw=_hl7("KILL"))
    after = await store.enqueue_ingress(channel_id="IB", raw=_hl7("OK"))

    for death in range(1, LIMIT + 1):
        item = await _claim(store, "IB", Stage.INGRESS)
        assert item.message_id == killer  # back at its lane position after each restart
        with pytest.raises(_Kill):  # the death still goes on; a supervisor respawns the worker
            await drive("IB", item)
        if death < LIMIT:
            # Below the cap only the count is written: the row is in flight, as the death left it.
            assert await _row(store, killer, Stage.INGRESS) == ("inflight", death, death)
            await _restart(store)
    assert await _row(store, killer, Stage.INGRESS) == ("dead", LIMIT, LIMIT)
    assert await _status(store, killer) == MessageStatus.ERROR.value
    # A pooled serializer is not respawned, so each death pages the lane it leaves stopped.
    assert stopped == (["IB"] * LIMIT if claim_mode == "pooled" else [])

    # The next row is the one after it, untouched by the dead-lettering, and it routes.
    assert await _status(store, after) == MessageStatus.RECEIVED.value
    item = await _claim(store, "IB", Stage.INGRESS)
    assert item.message_id == after and item.attempts == 1
    await drive("IB", item)
    assert await _status(store, after) == MessageStatus.ROUTED.value


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_single_death_then_a_clean_pass_is_not_dead_lettered(
    tmp_path: Path, store: MessageStore, claim_mode: str
) -> None:
    deaths = {"n": 0}

    def router(m: Message) -> list[str]:
        if deaths["n"] == 0:
            deaths["n"] += 1
            raise _Kill
        return ["h"]

    runner = _runner(_registry(tmp_path, router=router), store, claim_mode)
    drive = _driver(runner, claim_mode, "ingress")
    mid = await store.enqueue_ingress(channel_id="IB", raw=_hl7("ONCE"))

    with pytest.raises(_Kill):
        await drive("IB", await _claim(store, "IB", Stage.INGRESS))
    assert await _row(store, mid, Stage.INGRESS) == ("inflight", 1, 1)
    await _restart(store)

    await drive("IB", await _claim(store, "IB", Stage.INGRESS))
    assert await _status(store, mid) == MessageStatus.ROUTED.value
    assert await _dead_rows(store) == 0


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_row_that_kills_the_transform_worker_every_time_is_dead_lettered(
    tmp_path: Path, store: MessageStore, claim_mode: str
) -> None:
    def handler(m: Message) -> Any:
        raise _Kill

    runner = _runner(_registry(tmp_path, handler=handler), store, claim_mode)
    drive = _driver(runner, claim_mode, "routed")
    mid = await store.enqueue_ingress(channel_id="IB", raw=_hl7("XFORM"))
    await runner._process_ingress_item("IB", await _claim(store, "IB", Stage.INGRESS))

    for death in range(1, LIMIT + 1):
        with pytest.raises(_Kill):
            await drive("IB", await _claim(store, "IB", Stage.ROUTED))
        assert await _row(store, mid, Stage.ROUTED) == (
            "dead" if death == LIMIT else "inflight",
            death,
            death,
        )
        await _restart(store)
    assert await _status(store, mid) == MessageStatus.ERROR.value


async def test_a_batch_tail_claimed_beside_a_dying_row_is_not_counted(
    tmp_path: Path, store: MessageStore
) -> None:
    """Finding (A) of the earlier cut: a batch claim raises ``attempts`` on every row it takes, so a
    count kept there let an innocent tail inherit the killer's deaths. ``worker_deaths`` is raised
    for the dying row alone. The tail's ``attempts`` reaching the cap shows what the old count
    would have done to it."""
    runner = _runner(_registry(tmp_path, router=_kill_on("KILL")), store, "per_lane")
    killer = await store.enqueue_ingress(channel_id="IB", raw=_hl7("KILL"))
    tail = await store.enqueue_ingress(channel_id="IB", raw=_hl7("TAIL"))

    for death in range(1, LIMIT + 1):
        batch = await store.claim_next_fifo_batch("IB", FAR, stage=Stage.INGRESS.value, limit=2)
        assert [i.message_id for i in batch] == [killer, tail]
        with pytest.raises(_Kill):
            await runner._process_ingress_item("IB", batch[0])
        assert await _row(store, tail, Stage.INGRESS) == ("inflight", death, 0)
        await _restart(store)
    assert (await _row(store, killer, Stage.INGRESS))[0] == "dead"
    assert await _row(store, tail, Stage.INGRESS) == ("pending", LIMIT, 0)

    item = await _claim(store, "IB", Stage.INGRESS)
    assert item.message_id == tail
    await runner._process_ingress_item("IB", item)
    assert await _status(store, tail) == MessageStatus.ROUTED.value


async def test_the_count_survives_recovery_and_a_claim_never_raises_it(
    store: MessageStore,
) -> None:
    mid = await store.enqueue_ingress(channel_id="IB", raw=_hl7("SURVIVE"))
    item = await _claim(store, "IB", Stage.INGRESS)
    counted = await store.record_worker_death(item.id, LIMIT, "router worker killed by _Kill")
    assert (counted.deaths, counted.dead) == (1, False)
    await store.reset_stale_inflight()
    assert await _row(store, mid, Stage.INGRESS) == ("pending", 1, 1)
    await _claim(store, "IB", Stage.INGRESS)
    assert await _row(store, mid, Stage.INGRESS) == ("inflight", 2, 1)


async def test_a_death_on_a_row_already_re_pended_is_still_counted(store: MessageStore) -> None:
    """A Postgres lease sweep can re-pend the row before the death is recorded; the death is the
    row's all the same (review round 2), or a row that hangs past the lease and then kills its
    worker would never reach the cap."""
    mid = await store.enqueue_ingress(channel_id="IB", raw=_hl7("SWEPT"))
    item = await _claim(store, "IB", Stage.INGRESS)
    await store.reset_stale_inflight()  # stands in for the sweep
    counted = await store.record_worker_death(item.id, LIMIT, "router worker killed by _Kill")
    assert (counted.deaths, counted.dead) == (1, False)
    assert await _row(store, mid, Stage.INGRESS) == ("pending", 1, 1)


async def test_a_resolved_row_is_not_counted(store: MessageStore) -> None:
    mid = await store.enqueue_message(channel_id="IB", raw=_hl7("DONE"), deliveries=[("OB", "p")])
    item = await _claim(store, "OB", Stage.OUTBOUND)
    assert await store.mark_done(item.id)
    counted = await store.record_worker_death(item.id, 1, "delivery worker killed by _Kill")
    assert (counted.deaths, counted.dead) == (0, False)
    assert await _row(store, mid, Stage.OUTBOUND) == ("done", 1, 0)


async def test_a_replay_resets_the_count_with_attempts(store: MessageStore) -> None:
    """An operator's replay gives the row a fresh budget, as it does ``attempts``."""
    mid = await store.enqueue_ingress(channel_id="IB", raw=_hl7("REPLAY"))
    for _ in range(LIMIT):
        item = await _claim(store, "IB", Stage.INGRESS)
        await store.record_worker_death(item.id, LIMIT, "router worker killed by _Kill")
        await store.reset_stale_inflight()
    assert await _row(store, mid, Stage.INGRESS) == ("dead", LIMIT, LIMIT)
    assert await store.replay(mid, audit=no_operator_audit) == 1
    assert await _row(store, mid, Stage.INGRESS) == ("pending", 0, 0)


class _KillingConnector:
    async def send(self, payload: str) -> None:
        raise _Kill

    async def aclose(self) -> None:
        return None


async def _to_outbound(runner: RegistryRunner, store: MessageStore, raw: str) -> str:
    mid = await store.enqueue_ingress(channel_id="IB", raw=raw)
    await runner._process_ingress_item("IB", await _claim(store, "IB", Stage.INGRESS))
    routed = await store.claim_next_fifo("IB", FAR, stage=Stage.ROUTED.value)
    if routed is not None:  # the inline fast path may have transformed at ingress already
        await runner._process_routed_item("IB", routed)
    return mid


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_delivery_death_is_capped_by_the_lanes_retry_policy(
    tmp_path: Path, store: MessageStore, claim_mode: str
) -> None:
    """An outbound death counts as a failed send under the lane's own policy (owner ruling
    2026-11-11): its count is ``attempts``, and its cap the lane's ``max_attempts``. Below the cap a
    per-lane lane re-pends the row through ``mark_failed`` (#1611 step 2), keeping ``attempts`` for
    the respawned worker to re-claim; a dispatcher-drained lane writes nothing."""
    runner = _runner(_registry(tmp_path), store, claim_mode)
    runner._retry["OB"] = RetryPolicy(max_attempts=2, backoff_seconds=0.01)
    runner._destinations["OB"] = _KillingConnector()  # type: ignore[assignment]
    drive = _driver(runner, claim_mode, "delivery")
    mid = await _to_outbound(runner, store, _hl7("SEND"))

    with pytest.raises(_Kill):
        await drive("OB", await _claim(store, "OB", Stage.OUTBOUND))
    below_cap = "pending" if claim_mode == "per_lane" else "inflight"
    assert await _row(store, mid, Stage.OUTBOUND) == (below_cap, 1, 0)
    await _restart(store)
    with pytest.raises(_Kill):
        await drive("OB", await _claim(store, "OB", Stage.OUTBOUND))
    assert await _row(store, mid, Stage.OUTBOUND) == ("dead", 2, 0)
    assert await _status(store, mid) == MessageStatus.ERROR.value


async def test_a_retry_forever_lane_never_dead_letters_on_a_death(
    tmp_path: Path, store: MessageStore
) -> None:
    runner = _runner(_registry(tmp_path), store, "per_lane")
    runner._retry["OB"] = RetryPolicy(max_attempts=None)
    runner._destinations["OB"] = _KillingConnector()  # type: ignore[assignment]
    mid = await _to_outbound(runner, store, _hl7("FOREVER"))
    for death in range(1, LIMIT + 2):
        with pytest.raises(_Kill):
            await runner._process_delivery_item("OB", await _claim(store, "OB", Stage.OUTBOUND))
        # Re-pended as a failed send, with its attempts kept, and never dead-lettered.
        assert await _row(store, mid, Stage.OUTBOUND) == ("pending", death, 0)


async def test_a_death_after_the_send_was_marked_done_leaves_it_done(
    tmp_path: Path, store: MessageStore
) -> None:
    """Finding (B) of the earlier cut: at the cap ``mark_failed``'s DEAD branch had no status term,
    so a death after ``mark_done`` turned a delivered row DEAD and its message ERROR."""
    runner = _runner(_registry(tmp_path), store, "per_lane")
    runner._retry["OB"] = RetryPolicy(max_attempts=1)
    mid = await store.enqueue_message(channel_id="IB", raw=_hl7("DONE"), deliveries=[("OB", "p")])
    item = await _claim(store, "OB", Stage.OUTBOUND)
    assert await store.mark_done(item.id)
    await runner._record_worker_death("delivery", "OB", item, _Kill())
    assert (await _row(store, mid, Stage.OUTBOUND))[0] == OutboxStatus.DONE.value
    assert await _status(store, mid) == MessageStatus.PROCESSED.value
    assert await _dead_rows(store) == 0


@pytest.mark.parametrize(
    "resolved",
    [None, OutboxStatus.DONE.value, OutboxStatus.DEAD.value, OutboxStatus.CANCELLED.value],
)
async def test_a_retry_branch_miss_leaves_a_resolved_row_and_claims_no_re_pend(
    tmp_path: Path,
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    resolved: str | None,
) -> None:
    """The store counted fewer attempts than the claim, so ``mark_failed`` takes its retry branch,
    whose ``retry_at`` comes back even when its status term skipped the row (ADR 0157 Amendment
    A). A resolved row is left as it is, and the log does not call it re-pended. The control arm,
    a row still in flight, is re-pended, so the test can tell the two apart."""
    runner = _runner(_registry(tmp_path), store, "per_lane")
    runner._retry["OB"] = RetryPolicy(max_attempts=1, backoff_seconds=0.01)
    monkeypatch.setattr(runner, "_arm_retry", lambda lane, failed: failed)
    mid = await store.enqueue_message(channel_id="IB", raw=_hl7("MISS"), deliveries=[("OB", "p")])
    item = await _claim(store, "OB", Stage.OUTBOUND)
    assert item.attempts == 1
    await store._db.execute(
        "UPDATE queue SET attempts=0, status=? WHERE id=?",
        (resolved or OutboxStatus.INFLIGHT.value, item.id),
    )
    await store._db.commit()
    with caplog.at_level("ERROR", logger=wiring_runner.log.name):
        await runner._record_worker_death("delivery", "OB", item, _Kill())
    status = (await _row(store, mid, Stage.OUTBOUND))[0]
    assert status == (resolved or OutboxStatus.PENDING.value)
    said = [r.getMessage() for r in caplog.records if str(item.id) in r.getMessage()]
    assert len(said) == 1
    assert "unless it was already resolved" in said[0]
    assert "re-pended to retry" not in said[0]


@pytest.mark.parametrize(
    "status", [OutboxStatus.DONE.value, OutboxStatus.DEAD.value, OutboxStatus.CANCELLED.value]
)
async def test_mark_failed_at_its_cap_leaves_a_resolved_row_as_it_is(
    store: MessageStore, status: str
) -> None:
    mid = await store.enqueue_message(channel_id="IB", raw=_hl7("RES"), deliveries=[("OB", "p")])
    item = await _claim(store, "OB", Stage.OUTBOUND)
    await store._db.execute("UPDATE queue SET status=? WHERE id=?", (status, item.id))
    await store._db.commit()
    outcome = await store.mark_failed(item.id, "late", RetryPolicy(max_attempts=1))
    assert outcome.dead == 0
    assert (await _row(store, mid, Stage.OUTBOUND))[0] == status


async def test_mark_failed_at_its_cap_still_dead_letters_a_pending_row(store: MessageStore) -> None:
    """ADR 0157 C2's case: a lease sweep re-pended the row under a slow send, and the send's own
    terminal write must still land."""
    mid = await store.enqueue_message(channel_id="IB", raw=_hl7("SWEPT"), deliveries=[("OB", "p")])
    item = await _claim(store, "OB", Stage.OUTBOUND)
    await store.reset_stale_inflight()
    outcome = await store.mark_failed(item.id, "exhausted", RetryPolicy(max_attempts=1))
    assert outcome.dead == 1
    assert (await _row(store, mid, Stage.OUTBOUND))[0] == OutboxStatus.DEAD.value


async def test_a_store_fault_leaves_the_row_in_flight_and_the_death_raised(
    tmp_path: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _runner(_registry(tmp_path, router=_kill_on("KILL")), store, "per_lane")
    mid = await store.enqueue_ingress(channel_id="IB", raw=_hl7("KILL"))

    async def broken(*a: Any, **k: Any) -> Any:
        raise RuntimeError("store down")

    monkeypatch.setattr(store, "record_worker_death", broken)
    with pytest.raises(_Kill):  # the store fault never replaces the death
        await runner._process_ingress_item("IB", await _claim(store, "IB", Stage.INGRESS))
    assert await _row(store, mid, Stage.INGRESS) == ("inflight", 1, 0)


@pytest.mark.parametrize(
    ("exc", "counted"),
    [
        (_Kill(), True),
        (KeyboardInterrupt(), False),
        (SystemExit(0), False),
        (asyncio.CancelledError(), False),
        (GeneratorExit(), False),
        (ValueError("an ordinary fault"), False),
        (BaseExceptionGroup("stops", [SystemExit(0), KeyboardInterrupt()]), False),
        (BaseExceptionGroup("mixed", [SystemExit(0), _Kill()]), True),
    ],
)
def test_only_a_death_is_counted(exc: BaseException, counted: bool) -> None:
    """Owner ruling 2026-11-11: ``KeyboardInterrupt`` and ``SystemExit`` end the process for a
    reason that is not the row's; a cancellation is a stop or a teardown, and a closed coroutine
    cannot await the write. An ``Exception`` already takes the worker's own fault arm."""
    assert _kills_the_worker(exc) is counted


@pytest.mark.parametrize(
    ("exc", "counted"),
    [
        (_Kill(), True),  # the positive control: the same path does count a death
        (KeyboardInterrupt(), False),
        (SystemExit(0), False),
        (asyncio.CancelledError(), False),
        (GeneratorExit(), False),
    ],
)
def test_an_excluded_exception_passes_the_body_wrapper_uncounted(
    exc: BaseException, counted: bool
) -> None:
    """Driven by hand, off any event loop: a ``KeyboardInterrupt`` raised inside a task would end
    the test run itself. Nothing here suspends, so one ``send`` runs the wrapper to its raise."""
    recorded: list[str] = []

    class _Runner:
        async def _record_worker_death(self, *args: Any) -> None:
            recorded.append("counted")

    async def body(self: Any, name: str, item: Any) -> Any:
        raise exc

    wrapped = _records_worker_death("router")(body)
    started = wrapped(_Runner(), "IB", object())  # type: ignore[arg-type]
    coro = cast(Coroutine[Any, Any, Any], started)
    with pytest.raises(type(exc)):
        coro.send(None)
    assert recorded == (["counted"] if counted else [])


async def test_the_migration_adds_the_column_to_an_existing_store(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    s = await MessageStore.open(path)
    mid = await s.enqueue_ingress(channel_id="IB", raw=_hl7("OLD"))
    await s.close()
    with sqlite3.connect(path) as conn:  # a store from before the column
        conn.execute("ALTER TABLE queue DROP COLUMN worker_deaths")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(queue)")}
    conn.close()
    assert "worker_deaths" not in cols

    s = await MessageStore.open(path)
    try:
        assert await _row(s, mid, Stage.INGRESS) == ("pending", 0, 0)
        item = await _claim(s, "IB", Stage.INGRESS)
        counted = await s.record_worker_death(item.id, LIMIT, "router worker killed by _Kill")
        assert counted.deaths == 1
    finally:
        await s.close()


async def test_a_live_per_lane_engine_dead_letters_the_killer_in_one_start(
    tmp_path: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end in per_lane mode. The respawned router worker re-pends what the dead one held
    (#1611 step 2), so the killer is re-claimed after each death and one start dead-letters it at
    the cap, with no restart; the next message routes only after that, in FIFO order. Counting
    across real restarts is pinned by the store tests above
    (``test_the_count_survives_recovery_and_a_claim_never_raises_it``)."""
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", 0.02)
    calls: list[str] = []
    killer = await store.enqueue_ingress(channel_id="IB", raw=_hl7("KILL"))
    after = await store.enqueue_ingress(channel_id="IB", raw=_hl7("OK"))
    runner = _runner(_registry(tmp_path, router=_kill_on("KILL", calls)), store, "per_lane")
    await runner.start()
    try:
        deadline = time.monotonic() + 10.0
        while await _status(store, after) == MessageStatus.RECEIVED.value:
            assert time.monotonic() < deadline, calls
            await asyncio.sleep(0.02)
    finally:
        await runner.stop()
    assert calls.count("KILL") == LIMIT
    assert calls[: LIMIT + 1] == ["KILL"] * LIMIT + ["OK"]  # FIFO: OK after the last death
    # attempts 1: each in-process re-pend undoes its claim's increment, as the fault arm's does.
    assert await _row(store, killer, Stage.INGRESS) == ("dead", 1, LIMIT)
    assert await _status(store, killer) == MessageStatus.ERROR.value


# --- vault BACKLOG #8208: the open findings of the step-6 PR --------------------------------------


async def test_a_pooled_batching_lane_death_is_counted_and_stops_the_lane(
    tmp_path: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 1: a death inside a dispatcher-drained batching lane's ``_process_delivery_batch`` is
    counted under the lane's retry policy and fires ``connection_stopped``, as the single-row body's
    is. Before, that body's ``BaseException`` arm re-raised it uncounted and unpaged."""
    runner = _runner(_registry(tmp_path), store, "pooled")
    stopped = _spy_stopped(runner, monkeypatch)
    runner._retry["OB"] = RetryPolicy(max_attempts=2, backoff_seconds=0.01)
    runner._batch["OB"] = BatchConfig(max_count=3, max_wait_ms=1)
    runner._destinations["OB"] = _KillingConnector()  # type: ignore[assignment]
    mid = await _to_outbound(runner, store, _hl7("BATCH"))

    with pytest.raises(_Kill):
        await runner._dispatch_delivery("OB", await _claim(store, "OB", Stage.OUTBOUND))
    assert stopped == ["OB"]
    assert await _row(store, mid, Stage.OUTBOUND) == ("inflight", 1, 0)  # below the cap
    await _restart(store)
    with pytest.raises(_Kill):
        await runner._dispatch_delivery("OB", await _claim(store, "OB", Stage.OUTBOUND))
    assert stopped == ["OB", "OB"]
    assert await _row(store, mid, Stage.OUTBOUND) == ("dead", 2, 0)
    assert await _status(store, mid) == MessageStatus.ERROR.value


class _SendingConnector:
    async def send(self, payload: str) -> None:
        return None

    async def aclose(self) -> None:
        return None


async def _batch_of_three(
    runner: RegistryRunner, store: MessageStore, kill_step: Literal["member", "send"]
) -> tuple[str, str, str]:
    """Three outbound rows on lane ``OB``, the middle one a killer. ``kill_step`` is ``"member"``
    for a death in that member's own re-attach step, or ``"send"`` for a death in the envelope's
    send, which is the whole batch's step."""
    mids = (
        await _to_outbound(runner, store, _hl7("FIRST")),
        await _to_outbound(runner, store, _hl7("KILL")),
        await _to_outbound(runner, store, _hl7("LAST")),
    )
    if kill_step == "member":
        hydrate = runner._hydrate_payload

        async def killing_hydrate(payload: str, message_id: str) -> str:
            if message_id == mids[1]:
                raise _Kill
            return await hydrate(payload, message_id)

        runner._hydrate_payload = killing_hydrate  # type: ignore[method-assign]
        runner._destinations["OB"] = _SendingConnector()  # type: ignore[assignment]
    else:
        runner._destinations["OB"] = _KillingConnector()  # type: ignore[assignment]
    return mids


async def _die_in_batch(runner: RegistryRunner, store: MessageStore, claim_mode: str) -> list[str]:
    """Claim the lane's head and run one batch pass that dies, in ``claim_mode``'s own entry; the
    ids the per_lane worker's list would hold come back (only the head under pooled)."""
    head = await _claim(store, "OB", Stage.OUTBOUND)
    claimed = [head.id]
    cfg = runner._batch["OB"]
    assert cfg is not None
    with pytest.raises(_Kill):
        if claim_mode == "per_lane":
            await runner._process_delivery_batch("OB", head, cfg, extras_out=claimed)
        else:
            await runner._dispatch_delivery("OB", head)
    return claimed


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_tail_members_death_is_charged_to_that_member_not_the_head(
    tmp_path: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch, claim_mode: str
) -> None:
    """Item 1: a death raised in a batch member's own step is that member's, so it is the member
    the lane's retry policy counts and dead-letters at the cap. Charging the claimed head instead
    would dead-letter a valid head while the member that killed the worker kept being retried."""
    runner = _runner(_registry(tmp_path), store, claim_mode)
    details: list[str] = []
    monkeypatch.setattr(
        runner._alert_sink, "connection_stopped", lambda name, *, detail: details.append(detail)
    )
    runner._retry["OB"] = RetryPolicy(max_attempts=1, backoff_seconds=0.01)
    runner._batch["OB"] = BatchConfig(max_count=3, max_wait_ms=1)
    first, killer, last = await _batch_of_three(runner, store, "member")

    claimed = await _die_in_batch(runner, store, claim_mode)
    assert await _row(store, killer, Stage.OUTBOUND) == ("dead", 1, 0)
    assert await _status(store, killer) == MessageStatus.ERROR.value
    assert await _row(store, first, Stage.OUTBOUND) == ("inflight", 1, 0)
    assert await _row(store, last, Stage.OUTBOUND) == ("inflight", 1, 0)
    if claim_mode == "per_lane":
        assert len(claimed) == 3  # the list holds the head and both extras, whoever died
    else:
        cur = await store._db.execute(
            "SELECT id FROM queue WHERE message_id=? AND stage=?",
            (killer, Stage.OUTBOUND.value),
        )
        fetched = await cur.fetchone()
        assert fetched is not None
        assert len(details) == 1 and f"on row {fetched['id']};" in details[0]


async def test_a_tail_members_death_below_the_cap_re_pends_only_that_member(
    tmp_path: Path, store: MessageStore
) -> None:
    """Item 1, per_lane below the cap: the failed send that counts the death is the dying member's,
    so its backoff is the member's and the head keeps its claim for the respawn to re-pend."""
    runner = _runner(_registry(tmp_path), store, "per_lane")
    runner._retry["OB"] = RetryPolicy(max_attempts=5, backoff_seconds=60.0)
    runner._batch["OB"] = BatchConfig(max_count=3, max_wait_ms=1)
    first, killer, _last = await _batch_of_three(runner, store, "member")

    await _die_in_batch(runner, store, "per_lane")
    assert await _row(store, killer, Stage.OUTBOUND) == ("pending", 1, 0)
    assert await _row(store, first, Stage.OUTBOUND) == ("inflight", 1, 0)


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_death_in_the_batch_send_is_still_charged_to_the_head(
    tmp_path: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch, claim_mode: str
) -> None:
    """Item 1: the send is the whole envelope's step, not one member's, so its death stays charged
    to the claimed head, as before."""
    runner = _runner(_registry(tmp_path), store, claim_mode)
    _spy_stopped(runner, monkeypatch)
    runner._retry["OB"] = RetryPolicy(max_attempts=1, backoff_seconds=0.01)
    runner._batch["OB"] = BatchConfig(max_count=3, max_wait_ms=1)
    first, killer, last = await _batch_of_three(runner, store, "send")

    await _die_in_batch(runner, store, claim_mode)
    assert await _row(store, first, Stage.OUTBOUND) == ("dead", 1, 0)
    assert await _row(store, killer, Stage.OUTBOUND) == ("inflight", 1, 0)
    assert await _row(store, last, Stage.OUTBOUND) == ("inflight", 1, 0)


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_send_death_is_charged_to_the_envelopes_head_not_a_refused_claimed_head(
    tmp_path: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch, claim_mode: str
) -> None:
    """Item 1: when the claimed head is refused alone and the next member heads the envelope, a
    death in the send is that envelope's, so its head is charged, never the refused row it did not
    carry."""
    runner = _runner(_registry(tmp_path), store, claim_mode)
    _spy_stopped(runner, monkeypatch)
    runner._retry["OB"] = RetryPolicy(max_attempts=1, backoff_seconds=0.01)
    runner._batch["OB"] = BatchConfig(max_count=3, max_wait_ms=1)
    refused = await _to_outbound(runner, store, _hl7("REFUSED"))
    lead = await _to_outbound(runner, store, _hl7("LEAD"))
    last = await _to_outbound(runner, store, _hl7("LAST"))
    hydrate = runner._hydrate_payload

    async def refusing_hydrate(payload: str, message_id: str) -> str:
        if message_id == refused:
            raise NegativeAckError("refused", code="reattach", permanent=True)
        return await hydrate(payload, message_id)

    runner._hydrate_payload = refusing_hydrate  # type: ignore[method-assign]
    runner._destinations["OB"] = _KillingConnector()  # type: ignore[assignment]

    await _die_in_batch(runner, store, claim_mode)
    assert await _row(store, lead, Stage.OUTBOUND) == ("dead", 1, 0)
    assert await _row(store, refused, Stage.OUTBOUND) == ("inflight", 1, 0)
    assert await _row(store, last, Stage.OUTBOUND) == ("inflight", 1, 0)


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_death_in_a_fault_arm_is_not_charged_to_the_member_it_names(
    tmp_path: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch, claim_mode: str
) -> None:
    """Item 1: a member whose re-attach faulted is named by the arm that handles the fault, but the
    arm's own write is the whole batch's step. A death there is charged to the claimed head, as
    any other batch-wide step's is, not to the member the arm names."""
    runner = _runner(_registry(tmp_path), store, claim_mode)
    _spy_stopped(runner, monkeypatch)
    runner._retry["OB"] = RetryPolicy(max_attempts=1, backoff_seconds=0.01)
    runner._batch["OB"] = BatchConfig(max_count=3, max_wait_ms=1)
    first = await _to_outbound(runner, store, _hl7("FIRST"))
    faulty = await _to_outbound(runner, store, _hl7("FAULT"))
    last = await _to_outbound(runner, store, _hl7("LAST"))
    hydrate = runner._hydrate_payload

    async def faulting_hydrate(payload: str, message_id: str) -> str:
        if message_id == faulty:
            raise DeliveryError("attachment missing")
        return await hydrate(payload, message_id)

    async def dying_write(*args: Any, **kwargs: Any) -> Any:
        raise _Kill

    runner._hydrate_payload = faulting_hydrate  # type: ignore[method-assign]
    runner._mark_batch_failed_and_arm = dying_write  # type: ignore[method-assign]
    runner._destinations["OB"] = _SendingConnector()  # type: ignore[assignment]

    await _die_in_batch(runner, store, claim_mode)
    assert await _row(store, first, Stage.OUTBOUND) == ("dead", 1, 0)
    assert await _row(store, faulty, Stage.OUTBOUND) == ("inflight", 1, 0)
    assert await _row(store, last, Stage.OUTBOUND) == ("inflight", 1, 0)


async def test_a_failed_connection_stopped_is_logged_by_type_only(
    tmp_path: Path,
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Item 9: the alert sink's fault is named by its type, never its text."""
    runner = _runner(_registry(tmp_path, router=_kill_on("KILL")), store, "pooled")

    def broken(name: str, *, detail: str) -> None:
        raise RuntimeError("SECRET-TEXT")

    monkeypatch.setattr(runner._alert_sink, "connection_stopped", broken)
    await store.enqueue_ingress(channel_id="IB", raw=_hl7("KILL"))
    with caplog.at_level("WARNING", logger=wiring_runner.log.name), pytest.raises(_Kill):
        await runner._dispatch_ingress("IB", await _claim(store, "IB", Stage.INGRESS))
    said = [r.getMessage() for r in caplog.records if "connection_stopped" in r.getMessage()]
    assert len(said) == 1
    assert "RuntimeError" in said[0]
    assert "SECRET-TEXT" not in said[0]


async def test_an_outbound_death_at_the_cap_writes_the_retry_exhausted_line(
    tmp_path: Path, store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    """Item 3, its ``_note_retry_exhausted`` half: a death that dead-letters an outbound row at the
    lane's cap writes the same retry-cap line every other cap dead-letter writes."""
    runner = _runner(_registry(tmp_path), store, "per_lane")
    runner._retry["OB"] = RetryPolicy(max_attempts=1)
    runner._destinations["OB"] = _KillingConnector()  # type: ignore[assignment]
    mid = await _to_outbound(runner, store, _hl7("CAP"))
    with caplog.at_level("WARNING"), pytest.raises(_Kill):
        await runner._process_delivery_item("OB", await _claim(store, "OB", Stage.OUTBOUND))
    assert await _row(store, mid, Stage.OUTBOUND) == ("dead", 1, 0)
    said = [r.getMessage() for r in caplog.records if "at the retry cap" in r.getMessage()]
    assert len(said) == 1
    assert "killed its worker" in said[0]


async def test_the_death_logs_name_every_recovery_without_overclaiming(
    tmp_path: Path, store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    """Items 15 and 17: the miss line says a fenced dead-letter re-pends a row still in flight, and
    the pooled below-cap line names the next start as at least one recovery, not the only one."""
    runner = _runner(_registry(tmp_path), store, "pooled")
    runner._retry["OB"] = RetryPolicy(max_attempts=5)
    await store.enqueue_ingress(channel_id="IB", raw=_hl7("GONE"))
    ingress = await _claim(store, "IB", Stage.INGRESS)
    await store._db.execute("UPDATE queue SET status='done' WHERE id=?", (ingress.id,))
    await store._db.commit()
    await store.enqueue_message(channel_id="IB", raw=_hl7("BELOW"), deliveries=[("OB", "p")])
    outbound = await _claim(store, "OB", Stage.OUTBOUND)
    with caplog.at_level("ERROR", logger=wiring_runner.log.name):
        await runner._record_worker_death("router", "IB", ingress, _Kill())
        await runner._record_worker_death("delivery", "OB", outbound, _Kill())
    miss = [r.getMessage() for r in caplog.records if str(ingress.id) in r.getMessage()]
    below = [r.getMessage() for r in caplog.records if str(outbound.id) in r.getMessage()]
    assert len(miss) == 1 and len(below) == 1
    assert "re-pends the row if it was still in flight" in miss[0]
    assert "at least the next start" in below[0]


async def _died(text: str) -> asyncio.Task[None]:
    async def body() -> None:
        raise RuntimeError(text)

    task = asyncio.ensure_future(body())
    with contextlib.suppress(RuntimeError):
        await task
    return task


async def test_the_supervisors_log_a_death_by_type_and_never_its_text(
    tmp_path: Path,
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Item 24: the three supervisors name a dead task's exception by type and never log its text
    or a traceback, which can carry the message (section 9), as ``_record_worker_death`` does."""
    secret = "DOE^JANE^1970"
    runner = _runner(_registry(tmp_path), store, "per_lane")
    monkeypatch.setattr(runner, "_spawn_worker", lambda name: None)
    monkeypatch.setattr(runner, "_spawn_inbound_worker", lambda kind, name: None)
    monkeypatch.setattr(runner, "_running", True)
    delivery, router, lane = await _died(secret), await _died(secret), await _died(secret)
    runner._workers["OB"] = delivery
    runner._router_workers["IB"] = router
    dispatcher = types.SimpleNamespace(
        _lane_tasks={"L": lane}, _stop=asyncio.Event(), _stage=Stage.OUTBOUND
    )
    with caplog.at_level("ERROR"):
        runner._on_worker_done("OB", delivery)
        runner._on_inbound_worker_done("router", "IB", router)
        StageDispatcher._on_lane_task_done(dispatcher, "L", lane)  # type: ignore[arg-type]
    said = [r for r in caplog.records if r.levelname == "ERROR"]
    assert len(said) == 3
    for record in said:
        assert record.exc_info is None
        assert "RuntimeError" in record.getMessage()
        assert secret not in record.getMessage()
