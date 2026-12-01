# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A lane whose CA check the store stopped is held on every door, and still pages.

Vault BACKLOG #5147: a connector-less lane charged a claimed row an attempt for a store fault on
every door but the operator's, and a lane that failed at boot on the fault was never held at all.
Vault BACKLOG #5148: such a held lane's buildup and stall pages were off, as on a paused lane.

Each test names the mutation it goes red under.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

import messagefoundry.auth.trust_anchors as ta
from messagefoundry.config.models import RetryPolicy
from messagefoundry.store import MessageStore
from tests.test_dialling_ca_followups import _store_stopped_runner
from tests.test_dr_passive_followups import _runner
from tests.test_outbound_ca_anchors import _at, _ca, _day_schedule, _outbound_registry, _sha
from tests.test_trust_anchors import _FaultyAuditStore, _path_ok

_ADT = "MSH|^~\\&|S|F|R|RF|20260604||ADT^A01|PF1|P|2.5.1\rPID|1||100^^^H^MR||DOE^JANE\r"


@pytest.fixture
def judged(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ACL and path read as owner-only, so only the store fault varies."""
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _path_ok)


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "storehold.db")
    yield s
    await s.close()


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_lane_that_failed_at_boot_on_the_store_fault_charges_no_attempt(
    store: MessageStore, tmp_path: Path, judged: None, claim_mode: str
) -> None:
    """Vault BACKLOG #5147, the claim door: the lane failed at boot on the store fault, so no
    start held it, and its claim of a queued row found no connector. The row stays pending and
    uncharged, and the lane is held. Red under: the missing-connector arms' store-fault check
    removed, which charges the attempt and, at ``max_attempts`` 1, dead-letters the row."""
    runner = _store_stopped_runner(
        store,
        tmp_path,
        connection={"retry": RetryPolicy(max_attempts=1)},
        claim_mode=claim_mode,
    )
    await runner.start()
    try:
        assert runner.failed_on_store_fault("outbound", "OUT")
        row_id = await store.enqueue_message(
            channel_id="IB_X", raw=_ADT, deliveries=[("OUT", _ADT)]
        )
        runner.notify_work()
        for _ in range(250):  # until the claim has found no connector and held the lane
            if runner._holds_store_faulted_lane("OUT") and runner.outbound_quiesced("OUT"):
                break
            await asyncio.sleep(0.02)
        rows = await store.outbox_for(row_id)
        assert [(row["status"], row["attempts"]) for row in rows] == [("pending", 0)]
        assert runner._holds_store_faulted_lane("OUT")
        assert not runner.outbound_running("OUT")
    finally:
        await runner.stop()


async def test_an_in_window_tick_does_not_check_a_held_lane_s_ca_again(
    store: MessageStore, tmp_path: Path, judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #5147: a window open would read the held lane's CA, and write its audit rows,
    every tick for as long as the store stays down. The calendar leaves it alone. Red under: the
    scheduler's store-held check removed."""
    schedule = _day_schedule()
    runner = _store_stopped_runner(
        store,
        tmp_path,
        connection={"schedule": schedule},
        schedule_clock=lambda: _at(9),
    )
    await runner.start()
    try:
        await _drive_the_calendar_by_hand(runner)
        await runner.restart_outbound("OUT")
        assert runner._holds_store_faulted_lane("OUT")
        builds: list[str] = []
        real = runner._ensure_destination_built

        async def counted(name: str) -> Exception | None:
            builds.append(name)
            return await real(name)

        monkeypatch.setattr(runner, "_ensure_destination_built", counted)
        for _ in range(3):
            await runner._reconcile_schedule("OUT", "outbound", schedule)
        assert builds == []
        assert runner._holds_store_faulted_lane("OUT")
        # Once the backoff has passed, one tick re-checks it, and the next waits again.
        runner._store_held_retry_at["OUT"] = 0.0
        for _ in range(3):
            await runner._reconcile_schedule("OUT", "outbound", schedule)
        assert builds == ["OUT"]
        assert runner._holds_store_faulted_lane("OUT")
    finally:
        await runner.stop()


async def _drive_the_calendar_by_hand(runner: Any) -> None:
    """Cancel the scheduler's own tasks, so only the test's ticks run. A task's tick that read the
    lane before the test held it would otherwise start it after, once the reload lock frees."""
    tasks = list(runner._schedule_workers.values())
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


def _healable_runner(store: MessageStore, tmp_path: Path, **kw: Any) -> tuple[Any, Any]:
    """:func:`_store_stopped_runner`, with the faulty store returned so a test can heal it."""
    ca = _ca(tmp_path)
    faulty: Any = _FaultyAuditStore("list_audit")
    check = ta.make_lane_anchor_check(faulty, enforcing=True)
    reg = _outbound_registry(ca, _sha(ca), **kw.pop("connection", {}))
    return _runner(store, reg, lane_anchor_check=check, **kw), faulty


async def test_a_retry_queued_behind_an_operator_stop_does_nothing(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """Vault BACKLOG #5147: a re-check that read the lane held, then waited on the reload lock
    behind an operator stop, must not undo the stop once the store is back. Red under: the
    re-check not reading its state again under the lock."""
    runner, faulty = _healable_runner(store, tmp_path)
    await runner.start()
    try:
        await runner.restart_outbound("OUT")
        assert runner._holds_store_faulted_lane("OUT")
        faulty.fail = None
        runner._store_held_retry_at["OUT"] = 0.0
        holding, release = asyncio.Event(), asyncio.Event()

        async def operator() -> None:
            async with runner._reload_lock:
                holding.set()
                await release.wait()
                runner._operator_stop_unsafe("OUT")

        stop = asyncio.create_task(operator())
        await holding.wait()
        retry = asyncio.create_task(runner._retry_store_held_lane("OUT"))
        await asyncio.sleep(0.05)  # the retry read the lane held and waits on the lock
        assert runner._store_held_retry_at["OUT"] > 0.0
        release.set()
        await asyncio.gather(stop, retry)
        assert not runner.outbound_running("OUT")
        assert "OUT" not in runner._destinations
        assert "OUT" not in runner._store_held
    finally:
        await runner.stop()


async def test_a_retry_queued_behind_a_reload_to_auto_start_false_does_nothing(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """Vault BACKLOG #5147: a re-check queued behind a reload that made the lane
    ``auto_start = false`` must not start it after. Red under: the re-check not reading its
    state again under the lock."""
    ca = _ca(tmp_path)
    faulty: Any = _FaultyAuditStore("list_audit")
    runner = _runner(
        store,
        _outbound_registry(ca, _sha(ca)),
        lane_anchor_check=ta.make_lane_anchor_check(faulty, enforcing=True),
    )
    await runner.start()
    try:
        await runner.restart_outbound("OUT")
        assert runner._holds_store_faulted_lane("OUT")
        faulty.fail = None
        runner._store_held_retry_at["OUT"] = 0.0
        reload = asyncio.create_task(
            runner.reload(_outbound_registry(ca, _sha(ca), auto_start=False))
        )
        for _ in range(100):
            if runner._reload_lock.locked():
                break
            await asyncio.sleep(0)
        assert runner._reload_lock.locked()
        retry = asyncio.create_task(runner._retry_store_held_lane("OUT"))
        await asyncio.gather(reload, retry)
        assert not runner.outbound_running("OUT")
    finally:
        await runner.stop()


async def test_an_out_of_window_re_check_ends_the_hold_and_leaves_the_lane_to_its_calendar(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """Vault BACKLOG #5147: outside its window a held lane is still re-checked. Once the store is
    back the hold ends, and with it the pages, but the lane stays parked for its calendar. Red
    under: the re-check skipped outside the window, or a start in place of the build."""
    schedule = _day_schedule()
    runner, faulty = _healable_runner(
        store, tmp_path, connection={"schedule": schedule}, schedule_clock=lambda: _at(20)
    )
    await runner.start()
    try:
        await _drive_the_calendar_by_hand(runner)
        await runner.restart_outbound("OUT")
        assert runner._holds_store_faulted_lane("OUT")
        faulty.fail = None
        runner._store_held_retry_at["OUT"] = 0.0
        await runner._reconcile_schedule("OUT", "outbound", schedule)
        assert not runner._holds_store_faulted_lane("OUT")
        assert "OUT" in runner._destinations
        assert not runner.outbound_running("OUT")
        assert "OUT" in runner._schedule_parked and "OUT" not in runner._gate_parked
        assert runner._pages_suppressed("OUT")
    finally:
        await runner.stop()


async def test_a_raising_leadership_read_does_not_end_the_watch(
    store: MessageStore, tmp_path: Path, judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #5148: the leadership read in the held-lane step sits inside its per-lane
    guard, so a raise there is logged and the tick returns. Red under: the read outside the
    guard."""
    runner = _store_stopped_runner(store, tmp_path, connection={"auto_start": False})
    await runner.start()
    try:
        await runner.start_outbound("OUT")
        assert runner._holds_store_faulted_lane("OUT")

        def raising() -> bool:
            raise RuntimeError("synthetic leadership read fault")

        monkeypatch.setattr(runner._coordinator, "is_leader", raising)
        await runner._page_fault_held_lanes()
    finally:
        monkeypatch.undo()
        await runner.stop()


@pytest.mark.parametrize("scheduled", [True, False], ids=["scheduled", "unscheduled"])
async def test_a_held_lane_comes_back_on_its_own_once_the_store_is_back(
    store: MessageStore, tmp_path: Path, judged: None, scheduled: bool
) -> None:
    """Vault BACKLOG #5147, owner decision: a held lane recovers with nobody acting. The scheduler
    re-checks a scheduled lane inside its window, and the in-flight watch an unscheduled one, each
    at most once per backoff; once the store is back the check passes and the lane runs. Red
    under: the re-check removed, which leaves the lane held until a reload or a start."""
    schedule = _day_schedule()
    connection: dict[str, Any] = {"schedule": schedule} if scheduled else {}
    runner, faulty = _healable_runner(
        store,
        tmp_path,
        connection=connection,
        schedule_clock=lambda: _at(9),
    )
    await runner.start()
    try:
        await _drive_the_calendar_by_hand(runner)
        await runner.restart_outbound("OUT")
        assert runner._holds_store_faulted_lane("OUT")
        faulty.fail = None
        runner._store_held_retry_at["OUT"] = 0.0
        if scheduled:
            await runner._reconcile_schedule("OUT", "outbound", schedule)
        else:
            await runner._retry_unscheduled_store_held()
        assert runner.outbound_running("OUT") and "OUT" in runner._destinations
        assert not runner._holds_store_faulted_lane("OUT")
    finally:
        await runner.stop()


async def test_an_out_of_window_restart_holds_the_lane_for_the_engine_alone(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """Vault BACKLOG #5147: a restart of a held lane outside its window leaves it the engine's
    park, never the engine's and the calendar's at once. Red under: the hold leaving the
    calendar's marker in place."""
    schedule = _day_schedule()
    runner = _store_stopped_runner(
        store, tmp_path, connection={"schedule": schedule}, schedule_clock=lambda: _at(20)
    )
    await runner.start()
    try:
        await runner.restart_outbound("OUT")
        runner._schedule_parked.add("OUT")  # as a window close would have left it
        await runner.restart_outbound("OUT")
        assert runner._holds_store_faulted_lane("OUT")
        assert "OUT" in runner._gate_parked
        assert "OUT" not in runner._schedule_parked
    finally:
        await runner.stop()


async def test_a_lane_the_store_fault_holds_still_pages(
    store: MessageStore, tmp_path: Path, judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #5148: the held lane is down by a fault, not by design, so its buildup and
    stall checks run on the in-flight watch's clock, as #3263's DR-failed lane's do. An operator
    stop makes the pause the operator's, and then it is silent. Red under: ``_pages_suppressed``
    or ``_page_fault_held_lanes`` not reading the store-held lane."""
    runner = _store_stopped_runner(store, tmp_path, connection={"auto_start": False})
    await runner.start()
    try:
        await runner.start_outbound("OUT")
        assert runner._holds_store_faulted_lane("OUT")
        assert not runner._pages_suppressed("OUT")
        checked: list[str] = []

        async def record(name: str) -> None:
            checked.append(name)

        monkeypatch.setattr(runner, "_delivery_failure_alert_checks", record)
        await runner._page_fault_held_lanes()
        assert checked == ["OUT"]
        await runner.stop_outbound("OUT")
        assert runner._pages_suppressed("OUT")
        await runner._page_fault_held_lanes()
        assert checked == ["OUT"]
    finally:
        await runner.stop()


async def test_the_in_flight_watch_pages_a_held_lane_s_strand(
    store: MessageStore, tmp_path: Path, judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #5148: a held lane's row stranded in flight is paged, not skipped as a paused
    lane's is. Red under: the watch skipping every paused lane."""
    runner = _store_stopped_runner(store, tmp_path, connection={"auto_start": False})
    await runner.start()
    try:
        await runner.start_outbound("OUT")
        assert runner._holds_store_faulted_lane("OUT")
        now = time.time()

        async def held(*, stage: str) -> dict[str, tuple[int, float]]:
            return {"OUT": (1, now - 10_000.0)} if stage == "outbound" else {}

        paged: list[tuple[str, str]] = []

        def page(stage: str, name: str, *_args: Any) -> None:
            paged.append((stage, name))

        monkeypatch.setattr(runner.store, "inflight_by_lane", held)
        monkeypatch.setattr(runner, "_page_inflight", page)
        await runner._check_inflight_strands(now)
        assert paged == [("outbound", "OUT")]
    finally:
        await runner.stop()


async def test_one_held_lane_s_raising_check_does_not_stop_the_others(
    store: MessageStore, tmp_path: Path, judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #5148: the page step is guarded per lane, so one raise neither ends the
    in-flight watch task nor skips the next lane. Red under: the per-lane guard removed."""
    runner = _store_stopped_runner(store, tmp_path, connection={"auto_start": False})
    await runner.start()
    try:
        await runner.start_outbound("OUT")
        runner._store_held.add("ZZ")
        monkeypatch.setattr(runner, "_holds_store_faulted_lane", lambda name: name in {"OUT", "ZZ"})
        monkeypatch.setattr(runner, "_owns_destination", lambda _name: True)
        checked: list[str] = []

        async def record(name: str) -> None:
            checked.append(name)
            if name == "OUT":
                raise RuntimeError("synthetic check fault")

        monkeypatch.setattr(runner, "_delivery_failure_alert_checks", record)
        await runner._page_fault_held_lanes()
        assert checked == ["OUT", "ZZ"]
    finally:
        await runner.stop()
