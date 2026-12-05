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
import sqlite3
import threading
import time
from collections.abc import Awaitable, Callable, Coroutine
from pathlib import Path
from typing import Any, cast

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
from messagefoundry.pipeline import stage_dispatcher, wiring_runner
from messagefoundry.pipeline.stage_dispatcher import (
    LaneItemResult,
    LaneResultKind,
    StageDispatcher,
)
from messagefoundry.pipeline.wiring_runner import (
    RegistryRunner,
    _kills_the_worker,
    _records_worker_death,
)
from messagefoundry.store import MessageStore, OutboxItem, OutboxStatus, Stage
from messagefoundry.store.store import FailOutcome, MessageStatus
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


async def _last_error_and_events(store: MessageStore, mid: str) -> tuple[bool, list[str]]:
    """Whether the message's outbound row carries a ``last_error``, and its events' names."""
    cur = await store._db.execute(
        "SELECT last_error FROM queue WHERE message_id=? AND stage=?",
        (mid, Stage.OUTBOUND.value),
    )
    row = await cur.fetchone()
    assert row is not None
    cur = await store._db.execute("SELECT event FROM message_events WHERE message_id=?", (mid,))
    return row["last_error"] is not None, [str(r["event"]) for r in await cur.fetchall()]


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_delivery_death_is_capped_by_the_lanes_retry_policy(
    tmp_path: Path, store: MessageStore, claim_mode: str
) -> None:
    """An outbound death counts as a failed send under the lane's own policy (owner ruling
    2026-11-11): its count is ``attempts``, and its cap the lane's ``max_attempts``. Below the cap a
    per-lane lane re-pends the row through ``mark_failed`` (#1611 step 2), keeping ``attempts`` for
    the respawned worker to re-claim; a dispatcher-drained lane writes nothing, since a dispatcher
    task keeps no record of the rows its pass already failed or handed back."""
    runner = _runner(_registry(tmp_path), store, claim_mode)
    runner._retry["OB"] = RetryPolicy(max_attempts=2, backoff_seconds=0.01)
    runner._destinations["OB"] = _KillingConnector()  # type: ignore[assignment]
    drive = _driver(runner, claim_mode, "delivery")
    mid = await _to_outbound(runner, store, _hl7("SEND"))

    with pytest.raises(_Kill):
        await drive("OB", await _claim(store, "OB", Stage.OUTBOUND))
    below_cap = "pending" if claim_mode == "per_lane" else "inflight"
    assert await _row(store, mid, Stage.OUTBOUND) == (below_cap, 1, 0)
    has_error, events = await _last_error_and_events(store, mid)
    per_lane = claim_mode == "per_lane"
    assert has_error is per_lane and ("failed" in events) is per_lane
    await _restart(store)
    with pytest.raises(_Kill):
        await drive("OB", await _claim(store, "OB", Stage.OUTBOUND))
    assert await _row(store, mid, Stage.OUTBOUND) == ("dead", 2, 0)
    assert await _status(store, mid) == MessageStatus.ERROR.value


class _BatchKill:
    """Stands in for :meth:`RegistryRunner._deliver_coalesced_batch`: the batch window kills the
    worker before it sends anything."""

    async def __call__(self, name: str, cfg: Any, items: list[OutboxItem]) -> Any:
        raise _Kill


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_batching_lane_death_is_counted_and_a_pooled_one_pages(
    tmp_path: Path, store: MessageStore, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #8208 item 1, #4607 step 6's gap: a death inside a batching outbound lane's
    :meth:`_process_delivery_batch` is counted under the lane's retry policy in both claim modes,
    so the head dead-letters at the cap, and on a dispatcher-drained lane it fires
    ``connection_stopped``. Before, the pooled branch re-raised without either, so a head that
    killed every pass was never dead-lettered and its serializer death paged nothing."""
    runner = _runner(_registry(tmp_path), store, claim_mode)
    stopped = _spy_stopped(runner, monkeypatch)
    runner._retry["OB"] = RetryPolicy(max_attempts=2, backoff_seconds=0.01)
    monkeypatch.setattr(runner, "_deliver_coalesced_batch", _BatchKill())
    cfg = BatchConfig(max_count=3, max_wait_ms=1)
    mid = await store.enqueue_message(channel_id="IB", raw=_hl7("B"), deliveries=[("OB", "p")])

    async def die_once() -> None:
        head = await _claim(store, "OB", Stage.OUTBOUND)
        extras_out: list[str] | None = [] if claim_mode == "per_lane" else None
        with pytest.raises(_Kill):
            await runner._process_delivery_batch("OB", head, cfg, extras_out=extras_out)

    pooled = claim_mode == "pooled"
    await die_once()
    assert await _row(store, mid, Stage.OUTBOUND) == ("inflight" if pooled else "pending", 1, 0)
    await _restart(store)  # a pooled serializer is not respawned; the next start re-pends
    await die_once()
    assert await _row(store, mid, Stage.OUTBOUND) == ("dead", 2, 0)
    assert stopped == (["OB", "OB"] if pooled else [])


async def test_a_delivery_death_at_the_cap_writes_the_retry_cap_line(
    tmp_path: Path, store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #8208 item 3: the death's dead-letter at the cap writes the content-free
    retry-cap WARNING every other ``mark_failed`` dead-letter writes (BACKLOG #3108), naming the
    death as its cause. The control is the same death below the cap, which writes none."""
    runner = _runner(_registry(tmp_path), store, "per_lane")
    runner._retry["OB"] = RetryPolicy(max_attempts=2, backoff_seconds=0.01)
    runner._destinations["OB"] = _KillingConnector()  # type: ignore[assignment]
    mid = await _to_outbound(runner, store, _hl7("CAP"))
    with caplog.at_level("WARNING", logger=wiring_runner.log.name):
        with pytest.raises(_Kill):
            await runner._process_delivery_item("OB", await _claim(store, "OB", Stage.OUTBOUND))
        assert "retry cap" not in caplog.text  # below the cap: re-pended, no cap line
        with pytest.raises(_Kill):
            await runner._process_delivery_item("OB", await _claim(store, "OB", Stage.OUTBOUND))
    assert await _row(store, mid, Stage.OUTBOUND) == ("dead", 2, 0)
    cap_lines = [r.getMessage() for r in caplog.records if "retry cap" in r.getMessage()]
    assert len(cap_lines) == 1
    assert "killed its delivery worker" in cap_lines[0]


@pytest.mark.parametrize("wake", [True, False], ids=["wake-on", "control-wake-off"])
async def test_a_per_lane_death_below_the_cap_arms_the_lanes_retry_wake(
    tmp_path: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch, wake: bool
) -> None:
    """Vault BACKLOG #8208 item 11(a): the death's retry branch arms the lane's retry wake on a
    per-lane-drained lane while ``_per_lane_wake`` is on. The control turns the wake off and sees
    none, so the arm is credited to the flag rather than to some other path."""
    runner = _runner(_registry(tmp_path), store, "per_lane")
    runner._per_lane_wake = wake
    runner._retry["OB"] = RetryPolicy(max_attempts=5, backoff_seconds=0.01)
    runner._destinations["OB"] = _KillingConnector()  # type: ignore[assignment]
    woken: list[tuple[Stage, str]] = []
    monkeypatch.setattr(runner, "_wake_lane", lambda stage, lane: woken.append((stage, lane)))
    monkeypatch.setattr(wiring_runner, "_RETRY_WAKE_SLACK_SECONDS", 0.0)
    await _to_outbound(runner, store, _hl7("WAKE"))
    woken.clear()  # the handoffs' own wakes; only the death's retry wake is under test
    with pytest.raises(_Kill):
        await runner._process_delivery_item("OB", await _claim(store, "OB", Stage.OUTBOUND))
    await asyncio.sleep(0.1)  # past the 0.01 s backoff the timer waits out
    assert woken == ([(Stage.OUTBOUND, "OB")] if wake else [])


_SECRET = "PID|1||SECRET-MRN^^^HOSP"  # synthetic; stands in for message text in an exception


async def _died_with_secret() -> asyncio.Task[None]:
    async def body() -> None:
        raise RuntimeError(_SECRET)

    task = asyncio.ensure_future(body())
    await asyncio.gather(task, return_exceptions=True)
    return task


def _assert_type_only(caplog: pytest.LogCaptureFixture, needle: str) -> None:
    lines = [r for r in caplog.records if needle in r.getMessage()]
    assert len(lines) == 1, [r.getMessage() for r in caplog.records]
    record = lines[0]
    assert record.exc_info is None or record.exc_info == (None, None, None)
    assert "SECRET" not in caplog.text
    assert "RuntimeError" in record.getMessage()


@pytest.mark.parametrize("kind", ["delivery", "router", "transform"])
async def test_a_worker_supervisor_logs_the_death_type_never_its_text(
    tmp_path: Path,
    store: MessageStore,
    kind: str,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vault BACKLOG #8208 item 24 (section 9): a per-lane supervisor logs the dead worker's
    exception type and where it was raised, never the exception's text or a traceback, which can
    carry the message, as :meth:`RegistryRunner._record_worker_death` does."""
    runner = _runner(_registry(tmp_path), store, "per_lane")
    runner._running = True
    task = await _died_with_secret()
    respawned: list[str] = []
    with caplog.at_level("ERROR", logger=wiring_runner.log.name):
        if kind == "delivery":
            runner._workers["OB"] = task
            monkeypatch.setattr(runner, "_spawn_worker", lambda name: respawned.append(name))
            runner._on_worker_done("OB", task)
        else:
            runner._inbound_worker_dict(kind)["IB"] = task
            monkeypatch.setattr(
                runner, "_spawn_inbound_worker", lambda k, name: respawned.append(name)
            )
            runner._on_inbound_worker_done(kind, "IB", task)
    assert len(respawned) == 1  # the supervisor still respawns
    _assert_type_only(caplog, "exited unexpectedly; respawning")


async def test_a_serializer_supervisor_logs_the_crash_type_never_its_text(
    store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    """Item 24's third site, :meth:`StageDispatcher._on_lane_task_done`."""

    async def noop(lane: str, item: OutboxItem) -> LaneItemResult:  # pragma: no cover
        return LaneItemResult(kind=LaneResultKind.RESOLVED)

    disp = StageDispatcher(
        Stage.OUTBOUND, store, process_item=noop, lane_provider=set, per_lane_limit=1
    )
    task = await _died_with_secret()
    with caplog.at_level("ERROR", logger=stage_dispatcher.log.name):
        disp._on_lane_task_done("OB", task)
    _assert_type_only(caplog, "serializer task crashed")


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


_MISS_RESOLVED = (
    "either the row was already resolved, and its attempts still hold the claim's count of the "
    "death, or it was gone"
)
_MISS_FENCED = (
    "or the store's leader fence refused the write, which re-pends a row still in flight and "
    "gives back its claim's attempt, so the death is not counted"
)


@pytest.mark.parametrize("path", ["resolved", "fenced"])
async def test_a_dead_letter_miss_says_what_happened_to_the_claims_attempt(
    tmp_path: Path,
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    path: str,
) -> None:
    """Vault BACKLOG #8208: at the cap ``mark_failed`` writes nothing for a resolved or vanished
    row, whose claim's attempt then still counts the death, and on Postgres and SQL Server its H1
    fence re-pends a row still in flight through ``release_claimed``, which gives that attempt
    back. Both return an empty :class:`FailOutcome`, so the line names both. The fenced arm stands
    in for the server fence with the same ``release_claimed`` call, and reads the attempt given
    back, which the earlier line said still counted."""
    runner = _runner(_registry(tmp_path), store, "per_lane")
    runner._retry["OB"] = RetryPolicy(max_attempts=1)
    mid = await store.enqueue_message(channel_id="IB", raw=_hl7("FENCE"), deliveries=[("OB", "p")])
    item = await _claim(store, "OB", Stage.OUTBOUND)
    assert item.attempts == 1
    if path == "resolved":
        assert await store.mark_done(item.id)
    else:

        async def fenced(outbox_id: str, *args: Any, **kwargs: Any) -> FailOutcome:
            await store.release_claimed([outbox_id])
            return FailOutcome()

        monkeypatch.setattr(store, "mark_failed", fenced)
    with caplog.at_level("ERROR", logger=wiring_runner.log.name):
        await runner._record_worker_death("delivery", "OB", item, _Kill())
    expected = ("done", 1, 0) if path == "resolved" else ("pending", 0, 0)
    assert await _row(store, mid, Stage.OUTBOUND) == expected
    said = [r.getMessage() for r in caplog.records if str(item.id) in r.getMessage()]
    assert len(said) == 1
    assert _MISS_RESOLVED in said[0]
    assert _MISS_FENCED in said[0]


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


class _SelfGroup(BaseExceptionGroup[BaseException]):
    """A group whose members read as itself: a class can override ``exceptions``."""

    @property
    def exceptions(self) -> tuple[BaseException, ...]:
        return (self,)


class _EndlessGroup(BaseExceptionGroup[BaseException]):
    """A group whose member is a new group on every read, so no visited set ends the walk."""

    @property
    def exceptions(self) -> tuple[BaseException, ...]:
        return (_EndlessGroup("deeper", [SystemExit(0)]),)


class _RaisingGroup(BaseExceptionGroup[BaseException]):
    """A group whose ``exceptions`` raises, which would replace the death in the caller."""

    @property
    def exceptions(self) -> tuple[BaseException, ...]:
        raise RuntimeError("no members")


def _shared(depth: int) -> BaseExceptionGroup[BaseException]:
    """Each level holds the one below twice: 2**depth paths through ``depth + 1`` groups."""
    group: BaseExceptionGroup[BaseException] = BaseExceptionGroup("leaf", [SystemExit(0)])
    for _ in range(depth):
        group = BaseExceptionGroup("level", [group, group])
    return group


@pytest.mark.parametrize(
    ("exc", "counted"),
    [
        (_SelfGroup("loop", [SystemExit(0)]), False),
        (_SelfGroup("loop", [_Kill()]), True),
        (_EndlessGroup("endless", [SystemExit(0)]), False),
        (_EndlessGroup("endless", [_Kill()]), True),
        (_RaisingGroup("raises", [SystemExit(0)]), False),
        (_RaisingGroup("raises", [_Kill()]), True),
        (_shared(100), False),
        (BaseExceptionGroup("wide", [SystemExit(0), *(ValueError(i) for i in range(2000))]), False),
    ],
    ids=[
        "self-referencing",
        "self-referencing-death",
        "endless",
        "endless-death",
        "raising",
        "raising-death",
        "shared-subgroups",
        "wide-control",
    ],
)
def test_a_group_that_never_ends_is_walked_promptly(exc: BaseException, counted: bool) -> None:
    """Vault BACKLOG #8208: the walk reads the members the group was built with, not an overridden
    ``exceptions``, so a group that names itself, builds a new group on every read, or raises
    cannot hold the event loop or replace the death inside a worker's ``except`` arm, and is judged
    by its real members. Each member is visited once, so shared subgroups are not walked again,
    and a wide finite group of stops and faults is still not a death. Run off the test's thread,
    so an unbounded walk fails the join rather than hanging the run."""
    out: list[bool] = []
    walk = threading.Thread(target=lambda: out.append(_kills_the_worker(exc)), daemon=True)
    walk.start()
    walk.join(timeout=10)
    assert not walk.is_alive(), "_kills_the_worker did not return"
    assert out == [counted]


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
