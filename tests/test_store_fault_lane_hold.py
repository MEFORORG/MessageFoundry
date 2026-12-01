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
from messagefoundry.auth.trust_anchors import TrustAnchorError
from messagefoundry.config.models import RetryPolicy
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.store import MessageStore
from tests.test_dialling_ca_followups import _store_stopped_runner
from tests.test_outbound_ca_anchors import _at, _day_schedule
from tests.test_trust_anchors import _path_ok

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
    finally:
        await runner.stop()


async def _drive_the_calendar_by_hand(runner: Any) -> None:
    """Cancel the scheduler's own tasks, so only the test's ticks run. A task's tick that read the
    lane before the test held it would otherwise start it after, once the reload lock frees."""
    tasks = list(runner._schedule_workers.values())
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


class _HoldSink(LoggingAlertSink):
    """Counts the ``connection_stopped`` alerts a store-fault hold raises."""

    def __init__(self) -> None:
        self.held: list[tuple[str, str]] = []

    def connection_stopped(self, name: str, *, detail: str) -> None:
        if "is held stopped" in detail:
            self.held.append((name, detail))


@pytest.mark.parametrize(
    "door", ["operator-start", "start", "restart", "schedule", "calendar-resume", "claim"]
)
async def test_every_hold_door_raises_one_held_alert(
    store: MessageStore, tmp_path: Path, judged: None, door: str
) -> None:
    """Vault BACKLOG #5147, owner decision: a held lane never retries on its own, so each hold,
    from whichever door, raises one ``connection_stopped`` naming the lane, the cause and the
    remedy. An alert rule's restart is the ``restart`` door. Red under: the hold's alert removed."""
    sink = _HoldSink()
    schedule = _day_schedule()
    connection: dict[str, Any] = {}
    if door == "schedule":
        connection = {"schedule": schedule}
    elif door == "operator-start":
        connection = {"auto_start": False}
    runner = _store_stopped_runner(
        store, tmp_path, connection=connection, schedule_clock=lambda: _at(9), alert_sink=sink
    )
    await runner.start()
    try:
        await _drive_the_calendar_by_hand(runner)
        assert sink.held == []
        if door == "operator-start":
            with pytest.raises(TrustAnchorError):
                await runner.start_outbound("OUT", raise_store_fault=True)
        elif door == "start":
            await runner.start_outbound("OUT")
        elif door == "restart":
            await runner.restart_outbound("OUT")
        elif door == "schedule":
            await runner.stop_outbound("OUT")
            await runner._reconcile_schedule("OUT", "outbound", schedule)
        elif door == "calendar-resume":
            await runner.stop_outbound("OUT")
            runner._schedule_parked.add("OUT")
            await runner._resume_unscheduled_outbound("OUT")
        else:
            await store.enqueue_message(channel_id="IB_X", raw=_ADT, deliveries=[("OUT", _ADT)])
            runner.notify_work()
            for _ in range(250):
                if runner._holds_store_faulted_lane("OUT"):
                    break
                await asyncio.sleep(0.02)
        assert runner._holds_store_faulted_lane("OUT")
        assert len(sink.held) == 1
        name, detail = sink.held[0]
        assert name == "OUT"
        assert "trust-anchor check" in detail and "start the connection or reload" in detail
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

        with monkeypatch.context() as patched:  # only this patch; the fixture's stay to the end
            patched.setattr(runner._coordinator, "is_leader", raising)
            await runner._page_fault_held_lanes()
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
