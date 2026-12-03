# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A lane the store stopped from building (vault BACKLOG #5147, #5148).

When the store stops an outbound lane's CA check, the lane has no connector and its failed line
records a store fault (:meth:`RegistryRunner.failed_on_store_fault`). Only the operator's door held
such a lane (vault BACKLOG #3746). Every other start resumed it, at least a scheduler window open, an
alert rule's restart, the calendar's resume and a plain start, and a lane that failed at boot was
never paused. Its worker then claimed each row with no connector and charged it a failed attempt,
so under a finite ``max_attempts`` a row was dead-lettered with nothing known against the CA.

#5147: the rule now sits at the claim. A connector-less lane whose line is a store fault hands each
claimed row back one backoff ahead with no attempt spent, whichever door resumed it.

#5148: a lane the operator door's hold keeps down is down by a fault, not by design, so its buildup
and stall checks page, as a lane held after a failed DR build already did (vault BACKLOG #3263).
An operator stop makes the pause the operator's, and then it is silent as any paused lane is.

The refused-CA test is a control: a lane whose CA was checked and refused is charged as before.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

import messagefoundry.auth.trust_anchors as ta
from messagefoundry.api.app import _alert_control_action
from messagefoundry.auth.trust_anchors import TrustAnchorError
from messagefoundry.config.models import BuildupThreshold, RetryPolicy
from messagefoundry.pipeline import Engine, wiring_runner
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore
from tests.test_dr_passive_followups import _PageSink, _runner
from tests.test_outbound_ca_anchors import _at, _ca, _day_schedule, _outbound_registry, _sha
from tests.test_trust_anchors import _FaultyAuditStore, _path_ok

_ADT = "MSH|^~\\&|S|F|R|RF|20260604||ADT^A01|PF1|P|2.5.1\rPID|1||100^^^H^MR||DOE^JANE\r"
#: Far past the test, so a row a hold handed back stays not due and reads still.
_LONG_BACKOFF = 600.0


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "storefault.db")
    yield s
    await s.close()


@pytest.fixture
def judged(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ACL and path read as owner-only, so only the store fault stops the check."""
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _path_ok)


def _store_stopped(
    store: MessageStore, tmp_path: Path, *, connection: dict[str, Any] | None = None, **kw: Any
) -> tuple[RegistryRunner, Any]:
    """A runner whose ``OUT`` CA check the store stops, so the lane has no connector, and the
    faulty audit store, whose ``fail`` a test clears to bring the store back. ``OUT`` dead-letters
    at its first failed attempt."""
    ca = _ca(tmp_path)
    faulty: Any = _FaultyAuditStore("list_audit")
    check = ta.make_lane_anchor_check(faulty, enforcing=True)
    reg = _outbound_registry(ca, _sha(ca), retry=RetryPolicy(max_attempts=1), **(connection or {}))
    return _runner(store, reg, lane_anchor_check=check, **kw), faulty


async def _out_row(store: MessageStore, mid: str) -> tuple[str, int, float]:
    """``(status, attempts, next_attempt_at)`` of the message's ``OUT`` row."""
    cur = await store._db.execute(
        "SELECT status, attempts, next_attempt_at FROM queue"
        " WHERE message_id=? AND destination_name='OUT'",
        (mid,),
    )
    row = await cur.fetchone()
    assert row is not None
    return str(row["status"]), int(row["attempts"]), float(row["next_attempt_at"])


async def _after_its_first_claim(store: MessageStore, mid: str, since: float) -> tuple[str, int]:
    """Wait until the row has been claimed once and resolved: handed back past ``since`` plus
    most of the long backoff, or left pending at all. Returns its status and attempts."""
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        status, attempts, due = await _out_row(store, mid)
        if status != "inflight" and (status != "pending" or due > since + _LONG_BACKOFF / 2):
            return status, attempts
        await asyncio.sleep(0.02)
    status, attempts, due = await _out_row(store, mid)
    pytest.fail(f"the OUT row was never claimed; it reads {(status, attempts, due)}")


@pytest.fixture
def long_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", _LONG_BACKOFF)


async def _enqueue(store: MessageStore) -> str:
    return await store.enqueue_message(channel_id="IB_X", raw=_ADT, deliveries=[("OUT", _ADT)])


# --- #5147: no door's resume charges an attempt ---------------------------------------------


@pytest.mark.parametrize("claim_mode", ["pooled", "per_lane"])
async def test_a_lane_that_failed_at_boot_on_a_store_fault_charges_no_attempt(
    store: MessageStore, tmp_path: Path, judged: None, long_backoff: None, claim_mode: str
) -> None:
    """The boot path: the lane failed at start on the store fault and was never paused, so it
    claims at once. Red before: ``('dead', 1)``, the row dead-lettered at ``max_attempts`` 1."""
    runner, _faulty = _store_stopped(store, tmp_path, claim_mode=claim_mode)
    await runner.start()
    try:
        assert runner.outbound_running("OUT") and "OUT" not in runner._destinations
        assert runner.failed_on_store_fault("outbound", "OUT")
        since = time.time()
        mid = await _enqueue(store)
        assert await _after_its_first_claim(store, mid, since) == ("pending", 0)
    finally:
        await runner.stop()


@pytest.mark.parametrize("door", ["start", "restart", "rule", "window-open", "calendar"])
async def test_no_door_that_resumes_a_store_stopped_lane_charges_an_attempt(
    store: MessageStore, tmp_path: Path, judged: None, long_backoff: None, door: str
) -> None:
    """Each door that resumes the lane with no connector, the operator's own with no hold among
    them. The lane is stopped first, so the row is claimed only once the door resumes it. The
    doors keep resuming the lane, which the #3746 tests pin. Red before: ``('dead', 1)``."""
    schedule = _day_schedule()
    connection = {"schedule": schedule} if door == "window-open" else None
    runner, _faulty = _store_stopped(
        store, tmp_path, connection=connection, schedule_clock=lambda: _at(9)
    )
    await runner.start()
    try:
        await runner.stop_outbound("OUT")
        since = time.time()
        mid = await _enqueue(store)
        if door == "start":
            await runner.start_outbound("OUT")
        elif door == "restart":
            await runner.restart_outbound("OUT")
        elif door == "rule":
            engine = cast(Engine, SimpleNamespace(registry_runner=runner))
            await _alert_control_action(engine, "restart_outbound", "OUT", default_target=False)
        elif door == "window-open":
            await runner._reconcile_schedule("OUT", "outbound", schedule)
        else:
            runner._schedule_parked.add("OUT")
            await runner._resume_unscheduled_outbound("OUT")
        assert runner.outbound_running("OUT") and "OUT" not in runner._destinations
        assert await _after_its_first_claim(store, mid, since) == ("pending", 0)
    finally:
        await runner.stop()


async def test_a_refused_ca_still_charges_as_before(
    store: MessageStore, tmp_path: Path, judged: None, long_backoff: None
) -> None:
    """The control: a lane whose CA was checked and refused is not a store fault, so the
    connector-less arm keeps charging it as it always has."""
    ca = _ca(tmp_path)
    pin = _sha(ca)
    ca.write_bytes(b"-----BEGIN CERTIFICATE-----\nc3Vic3RpdHV0ZQ==\n-----END CERTIFICATE-----\n")
    reg = _outbound_registry(ca, pin, retry=RetryPolicy(max_attempts=1))
    runner = _runner(store, reg)
    await runner.start()
    try:
        assert "OUT" not in runner._destinations
        assert not runner.failed_on_store_fault("outbound", "OUT")
        since = time.time()
        mid = await _enqueue(store)
        assert await _after_its_first_claim(store, mid, since) == ("dead", 1)
    finally:
        await runner.stop()


async def test_a_start_that_finds_the_store_back_builds_the_lane(
    store: MessageStore, tmp_path: Path, judged: None, long_backoff: None
) -> None:
    """The hold is not a park: the next start that builds the connector ends it, and the lane
    is no longer failed, so its next claim takes the ordinary send path. That the held row is then
    delivered is not shown here: the outbound is a Rest partner no test reaches."""
    runner, faulty = _store_stopped(store, tmp_path)
    await runner.start()
    try:
        assert "OUT" not in runner._destinations
        later = time.time() + 3600.0
        await store.enqueue_message(
            channel_id="IB_X", raw=_ADT, deliveries=[("OUT", _ADT)], now=later
        )
        head = await store.claim_next_fifo("OUT", now=later + 1.0)
        assert head is not None
        await runner._hold_store_fault_claim("OUT", [head.id])
        assert "OUT" in runner._store_fault_hold_delay  # the hold the build must end
        faulty.fail = None
        await runner.restart_outbound("OUT")
        assert "OUT" in runner._destinations and runner.outbound_running("OUT")
        assert not runner.failed_on_store_fault("outbound", "OUT")
        assert "OUT" not in runner._store_fault_hold_delay
    finally:
        await runner.stop()


async def test_each_hold_doubles_the_delay_to_its_cap(
    store: MessageStore, tmp_path: Path, judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A store that stays down is re-read less and less often: the re-date starts at the worker
    backoff and doubles to the cap, and the row's attempts never move."""
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", 10.0)
    monkeypatch.setattr(wiring_runner, "_STORE_FAULT_HOLD_MAX_SECONDS", 40.0)
    runner, _faulty = _store_stopped(store, tmp_path)
    await runner.start()
    try:
        assert runner.failed_on_store_fault("outbound", "OUT")
        later = time.time() + 3600.0
        mid = await store.enqueue_message(
            channel_id="IB_X", raw=_ADT, deliveries=[("OUT", _ADT)], now=later
        )
        delays: list[float] = []
        for _ in range(4):
            head = await store.claim_next_fifo("OUT", now=later + 10_000.0)
            assert head is not None
            before = time.time()
            deadline = await runner._hold_store_fault_claim("OUT", [head.id])
            delays.append(round(deadline - before))
            status, attempts, _due = await _out_row(store, mid)
            assert (status, attempts) == ("pending", 0)
            # A second hold before the deadline passes shares it and does not double.
            again = await store.claim_next_fifo("OUT", now=later + 10_000.0)
            assert again is not None
            assert await runner._hold_store_fault_claim("OUT", [again.id]) == deadline
            # Let the deadline pass, so the next hold doubles.
            line, step, _deadline = runner._store_fault_hold_delay["OUT"]
            runner._store_fault_hold_delay["OUT"] = (line, step, 0.0)
        assert delays == [10, 20, 40, 40]
    finally:
        await runner.stop()


async def test_each_hold_is_recorded_in_the_row_s_history(
    store: MessageStore, tmp_path: Path, judged: None, long_backoff: None
) -> None:
    """A held row's history still shows each hold, as a charged one does: ``last_error`` names the
    start failure and each hold writes a ``failed`` event, while the attempts stay unspent."""
    runner, _faulty = _store_stopped(store, tmp_path)
    await runner.start()
    try:
        assert runner.failed_on_store_fault("outbound", "OUT")
        later = time.time() + 3600.0
        mid = await store.enqueue_message(
            channel_id="IB_X", raw=_ADT, deliveries=[("OUT", _ADT)], now=later
        )
        for _ in range(2):
            head = await store.claim_next_fifo("OUT", now=later + 10_000.0)
            assert head is not None
            await runner._hold_store_fault_claim("OUT", [head.id])
        [row] = await store.outbox_for(mid)
        assert (row["status"], row["attempts"]) == ("pending", 0)
        assert str(row["last_error"]).startswith("outbound failed to start: ")
        held = [e for e in await store.events_for(mid) if e["event"] == "failed"]
        assert len(held) == 2
        assert all(e["destination"] == "OUT" for e in held)
        assert all(
            str(e["detail"]).startswith("held, attempt not charged: outbound failed to start: ")
            for e in held
        )
    finally:
        await runner.stop()


async def test_a_lane_a_reload_dropped_is_not_held(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """No start can build a lane the graph no longer declares, so its claims are charged as any
    connector-less lane's, and it reaches the dead-letter queue rather than waiting forever."""
    runner, _faulty = _store_stopped(store, tmp_path)
    await runner.start()
    try:
        assert runner._holds_store_fault_claim("OUT")
        reg = runner.registry
        dropped = reg.outbound.pop("OUT")
        try:
            assert runner.failed_on_store_fault("outbound", "OUT")
            assert not runner._holds_store_fault_claim("OUT")
        finally:
            reg.outbound["OUT"] = dropped
    finally:
        await runner.stop()


async def test_a_held_lane_the_dr_profile_then_parks_is_silent(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """A box that goes passive parks the lane by design, and an operator cannot stop or start a
    DR-parked lane to silence it, so the hold must not page there."""
    runner, _faulty = _store_stopped(store, tmp_path, connection={"auto_start": False})
    await runner.start()
    try:
        with pytest.raises(TrustAnchorError, match="could not be checked"):
            await runner.start_outbound("OUT", hold_on_store_fault=True)
        assert not runner._pages_suppressed("OUT")
        runner._filtered[("outbound", "OUT")] = "parked by the DR run-profile"
        assert runner._pages_suppressed("OUT")
    finally:
        runner._filtered.pop(("outbound", "OUT"), None)
        await runner.stop()


async def test_a_teardown_ends_the_hold(store: MessageStore, tmp_path: Path, judged: None) -> None:
    """Neither the operator hold's page nor the claim hold's delay outlives a teardown, as no
    other pause does."""
    runner, _faulty = _store_stopped(store, tmp_path, connection={"auto_start": False})
    await runner.start()
    try:
        with pytest.raises(TrustAnchorError, match="could not be checked"):
            await runner.start_outbound("OUT", hold_on_store_fault=True)
        runner._store_fault_hold_delay["OUT"] = (runner._failed[("outbound", "OUT")], 4.0, 0.0)
        assert "OUT" in runner._store_fault_held
    finally:
        await runner.stop()
    assert runner._store_fault_held == set()
    assert runner._store_fault_hold_delay == {}


# --- #5148: the operator door's hold still pages --------------------------------------------


async def test_a_lane_the_store_fault_hold_keeps_down_still_pages_its_buildup(
    store: MessageStore, tmp_path: Path, judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Beside #3263's ``test_a_lane_that_failed_at_an_activation_still_pages_its_buildup``. The
    operator door holds the lane paused. Red before: the pause suppressed its buildup page and
    nothing else ran the check, so no page arrived."""
    monkeypatch.setattr(wiring_runner, "_INFLIGHT_WATCH_INTERVAL_SECONDS", 0.05)
    sink = _PageSink()
    runner, _faulty = _store_stopped(
        store,
        tmp_path,
        connection={"auto_start": False},
        alert_sink=sink,
        buildup_default=BuildupThreshold(max_depth=1),
    )
    await runner.start()
    try:
        await _enqueue(store)
        with pytest.raises(TrustAnchorError, match="could not be checked"):
            await runner.start_outbound("OUT", hold_on_store_fault=True)
        assert not runner.outbound_running("OUT")
        deadline = time.monotonic() + 10.0
        while "OUT" not in sink.buildup and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
        assert "OUT" in sink.buildup
    finally:
        await runner.stop()


async def test_an_operator_stop_makes_a_held_lane_s_pause_the_operator_s(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """The hold pages; an operator stop after it silences the lane as any paused lane is, and a
    lane paused by ``auto_start = false`` with no hold is silent too. A start that builds the
    connector ends the hold."""
    runner, faulty = _store_stopped(store, tmp_path, connection={"auto_start": False})
    await runner.start()
    try:
        assert runner._pages_suppressed("OUT")  # the boot gate's pause, no hold
        with pytest.raises(TrustAnchorError, match="could not be checked"):
            await runner.start_outbound("OUT", hold_on_store_fault=True)
        assert not runner._pages_suppressed("OUT")
        await runner.stop_outbound("OUT")
        assert runner._pages_suppressed("OUT")
        with pytest.raises(TrustAnchorError, match="could not be checked"):
            await runner.restart_outbound("OUT", hold_on_store_fault=True)
        assert not runner._pages_suppressed("OUT")
        faulty.fail = None
        await runner.start_outbound("OUT", hold_on_store_fault=True)
        assert runner.outbound_running("OUT") and not runner._pages_suppressed("OUT")
        await runner.stop_outbound("OUT")
        assert runner._pages_suppressed("OUT")
    finally:
        await runner.stop()
