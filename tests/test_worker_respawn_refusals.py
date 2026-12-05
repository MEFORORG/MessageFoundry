# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Per-lane worker respawn edges left open by the holder-exact recovery (vault BACKLOG #8252).

* A spawn never replaces a worker that is still alive (items 14 and 22). The done-callback and a
  reload door can both spawn for one lane; a second task over a live one is two claimers on one
  lane, the per-lane FIFO break the single-consumer rule exists to stop.
* A replacement for a worker that died waits the worker backoff before it claims on every path,
  not only after a landed re-pend (items 10 and 27): a worker that dies holding nothing, one whose
  uncharged deaths reached the cap and one on a node that no longer leads all ran the replacement
  at once, so a recurring death spun with no pause.
* A respawn the spawn refuses (at least: another shard owns the lane, or the lane went back to
  the dispatcher) keeps the dead worker's record for the next spawn on the lane to re-pend, and is
  logged with the count, rather than dropped silently (items 3 and 33)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry
from messagefoundry.pipeline import stage_dispatcher, wiring_runner
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore, Stage
from tests.test_worker_respawn_recovery import _hl7, _Kill, _registry

LIMIT = wiring_runner._WORKER_DEATH_LIMIT


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "respawn.db")
    yield s
    await s.close()


def _runner(store: MessageStore, registry: Registry | None = None) -> RegistryRunner:
    return RegistryRunner(
        Registry() if registry is None else registry,
        store,
        poll_interval=0.02,
        claim_mode="per_lane",
        egress=EgressSettings(deny_by_default=False),
    )


async def test_a_spawn_over_a_live_delivery_worker_is_refused(
    tmp_path: Path, store: MessageStore
) -> None:
    """The lane's delivery worker is alive. A second spawn for the lane, as a reload door makes
    after the done-callback already respawned it, must leave the live worker registered and start
    no second claimer. Before the refusal the spawn replaced the registered task, and the live one
    kept claiming unregistered beside it."""
    runner = _runner(store, _registry(tmp_path))
    await runner.start()
    try:
        live = runner._workers["OB"]
        assert not live.done()
        before = len(asyncio.all_tasks())
        runner._spawn_worker("OB")
        assert runner._workers["OB"] is live
        assert len(asyncio.all_tasks()) == before  # no second worker task started
        # Control: once that worker is finished, the same spawn does replace it.
        live.cancel()
        await asyncio.gather(live, return_exceptions=True)
        runner._spawn_worker("OB")
        assert runner._workers["OB"] is not live and not runner._workers["OB"].done()
    finally:
        await runner.stop()


@pytest.mark.parametrize("kind", ["router", "transform"])
async def test_a_spawn_over_a_live_inbound_worker_is_refused(
    tmp_path: Path, store: MessageStore, kind: str
) -> None:
    """As for the delivery worker: a live router or transform worker is never replaced, so one
    inbound lane never has two claimers. Before the refusal the spawn replaced it."""
    runner = _runner(store, _registry(tmp_path))
    await runner.start()
    try:
        workers = runner._inbound_worker_dict(kind)
        live = workers["IB"]
        assert not live.done()
        before = len(asyncio.all_tasks())
        runner._spawn_inbound_worker(kind, "IB")
        assert workers["IB"] is live
        assert len(asyncio.all_tasks()) == before
        # Control: once that worker is finished, the same spawn does replace it.
        live.cancel()
        await asyncio.gather(live, return_exceptions=True)
        runner._spawn_inbound_worker(kind, "IB")
        assert workers["IB"] is not live and not workers["IB"].done()
    finally:
        await runner.stop()


async def test_a_worker_that_died_holding_nothing_hands_on_an_empty_record(
    store: MessageStore,
) -> None:
    """A worker that died by an exception before it held any row still hands its replacement a
    record, so the replacement knows it replaces a death and backs off. Before this, it handed on
    nothing and the replacement claimed at once."""
    runner = _runner(store)

    async def die() -> None:
        raise _Kill

    task = asyncio.create_task(die())
    await asyncio.gather(task, return_exceptions=True)
    taken = runner._take_dead_rows(task)
    assert taken is not None and taken.ids == []
    assert task not in runner._held_rows_by_task


@pytest.mark.parametrize(
    "case", ["held-nothing", "uncharged-cap", "not-leading", "re-pended", "no-death"]
)
async def test_the_replacement_backs_off_after_every_death(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Whatever the recovery does with the dead worker's rows, the replacement waits the worker
    backoff before its loop claims, so a death that recurs is retried at that pace rather than in
    a tight loop. ``re-pended`` is the positive control, which backed off before this change too;
    the first three ran the loop at once. ``no-death`` (a first start, or a worker that returned)
    runs its loop at once: the backoff is for a death only."""
    runner = _runner(store)
    dead: wiring_runner._HeldRows | None = None
    if case == "held-nothing":
        dead = wiring_runner._HeldRows([])
    elif case != "no-death":
        await store.enqueue_ingress(channel_id="IB", raw=_hl7("KILL"))
        item = await store.claim_next_fifo("IB", stage=Stage.INGRESS.value)
        assert item is not None
        if case == "uncharged-cap":
            runner._uncharged_deaths[("router", "IB")] = LIMIT - 1
            dead = wiring_runner._HeldRows([item.id])
        elif case == "not-leading":
            fence = stage_dispatcher.RependFence(lambda: False, lambda: None, True, 7)
            dead = wiring_runner._HeldRows([item.id], fence=fence, charged=True)
        else:
            dead = wiring_runner._HeldRows([item.id], charged=True)
    events: list[Any] = []

    async def no_sleep(delay: float) -> bool:
        events.append(("sleep", delay))
        return False

    monkeypatch.setattr(runner, "_stop_or_sleep", no_sleep)

    async def work(name: str) -> None:
        events.append("work")

    await runner._recover_then_run("router", "IB", dead, work)
    backoff = ("sleep", wiring_runner._WORKER_ERROR_BACKOFF_SECONDS)
    assert events == (["work"] if case == "no-death" else [backoff, "work"])
    if case in ("uncharged-cap", "not-leading", "re-pended"):
        # Each case took its own branch: only the re-pend moves the row.
        cur = await store._db.execute("SELECT status FROM queue WHERE stage=?", ("ingress",))
        rows = [str(r["status"]) for r in await cur.fetchall()]
        assert rows == (["pending"] if case == "re-pended" else ["inflight"])


@pytest.mark.parametrize("refused", [True, False], ids=["refused", "control-respawned"])
async def test_a_refused_respawn_keeps_the_rows_for_the_next_spawn(
    tmp_path: Path,
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    refused: bool,
) -> None:
    """The delivery worker dies holding two rows, and the respawn is refused because another
    engine shard now owns the lane. That is logged with their count, and the dead worker's record
    is kept while it stays the lane's registered worker, so the next spawn over it (the lane
    coming back by a reload or an operator start) re-pends those rows before it claims, rather
    than claiming past them. Before this the record was dropped, so the next spawn claimed past
    them. In the control the respawn goes ahead, takes the record and logs nothing."""
    runner = _runner(store, _registry(tmp_path))
    monkeypatch.setattr(runner, "_owns_destination", lambda name: not refused)
    monkeypatch.setattr(runner, "_running", True)

    async def hold_then_die() -> None:
        runner._held_rows().ids.extend(["row-1", "row-2"])
        raise _Kill

    task = asyncio.create_task(hold_then_die())
    await asyncio.gather(task, return_exceptions=True)
    runner._workers["OB"] = task
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        runner._on_worker_done("OB", task)
    left = [r for r in caplog.records if "no respawn" in r.getMessage()]
    if not refused:
        replacement = runner._workers["OB"]
        assert replacement is not task  # respawned over the dead worker
        replacement.cancel()
        await asyncio.gather(replacement, return_exceptions=True)
        assert task not in runner._held_rows_by_task
        assert left == []
        return
    assert runner._workers["OB"] is task  # nothing spawned
    assert len(left) == 1
    assert "2 held row(s)" in left[0].getMessage()
    taken = runner._take_dead_rows(task)  # what the next spawn over it takes
    assert taken is not None and taken.ids == ["row-1", "row-2"]
