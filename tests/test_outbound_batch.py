# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Outbound batch aggregation — BACKLOG #134 / ADR 0082 acceptance criteria.

A batching outbound coalesces its contiguous FIFO head-prefix into one ``BHS``…``BTS`` envelope on a
single send (``_process_delivery_batch``), completing all N atomically. These drive the shared batch
delivery body through a minimal ``RegistryRunner`` + a recording connector, on **both** SQLite and
(gated) SQL Server, and cover every ADR 0082 acceptance criterion.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import time
from collections.abc import AsyncIterator, Sequence
from pathlib import Path
from typing import Any

import pytest
from _pace_probe import install_pace_probe

from messagefoundry.config.models import BatchConfig, ConnectorType, Destination, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry
from messagefoundry.framing import MLLP_CODEC
from messagefoundry.parsing.message import Message
from messagefoundry.parsing.split import split_batch
from messagefoundry.pipeline import stage_dispatcher, wiring_runner
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStatus, MessageStore, OutboxStatus, Stage
from messagefoundry.transports.base import DeliveryError, NegativeAckError
from messagefoundry.transports.mllp import MLLPDestination, parse_encoding_characters
from tests._claim_lock_helpers import claim_past_empty_yield
from tests._mllp_recorder import MllpRecorder, run_one_batch

DEST = "OB_ADT"


def _msg(n: int) -> str:
    return f"MSH|^~\\&|A|B|C|D|2026010100000{n}||ADT^A0{n}|MSG{n}|P|2.5.1\rPID|1||{n}00||DOE^P{n}\r"


# claim_fifo_heads' SQL Server path can transiently yield EMPTY-all (both by_lane and rearm empty) on
# the SET LOCK_TIMEOUT 0 never-block path (ADR 0066 §9) — contract-legal (the pooled caller self-heals
# on retry) but flaky for a single-shot assertion. Re-issue past a transient EMPTY-all; a genuinely
# unclaimable head stays empty every pass and still fails after the cap (masks no real regression).
# No-op on SQLite/Postgres, which never yield here. tests/_claim_lock_helpers.py holds the loop.
async def _claim_heads(store: Any, *args: Any, **kwargs: Any) -> Any:
    return await claim_past_empty_yield(lambda: store.claim_fifo_heads(*args, **kwargs))


# --- store fixture: SQLite always, SQL Server when MEFOR_TEST_SQLSERVER is set --------------------


async def _open_sqlserver() -> Any:
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    store = await SqlServerStore.open(load_settings(environ=os.environ).store)
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        for table in ("message_events", "state", "queue", "response", "messages"):
            await cur.execute(f"DELETE FROM {table}")
        await conn.commit()
    return store


async def _open_postgres() -> Any:
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.postgres import PostgresStore

    store = await PostgresStore.open(load_settings(environ=os.environ).store)
    # Canonical Postgres clean-slate (test_postgres_store.py): one TRUNCATE ... CASCADE, then reload the
    # read-through caches from the empty tables. Postgres has no separate `outbox` table (the SS list's
    # `outbox` is a SQL Server artifact) — the staged queue is the unified `queue` table.
    async with store._pool.acquire() as conn:
        await conn.execute(
            "TRUNCATE message_events, state, queue, response, delivered_keys, messages"
            " RESTART IDENTITY CASCADE"
        )
    await store._load_state_cache()
    await store._load_reference_cache()
    return store


@pytest.fixture(params=["sqlite", "sqlserver", "postgres"])
async def store(request: Any, tmp_path: Path) -> AsyncIterator[Any]:
    if request.param == "sqlserver":
        if not os.getenv("MEFOR_TEST_SQLSERVER"):
            pytest.skip("set MEFOR_TEST_SQLSERVER=1 (+ MEFOR_STORE_* env) for the SQL Server leg")
        s = await _open_sqlserver()
    elif request.param == "postgres":
        if not os.getenv("MEFOR_TEST_POSTGRES"):
            pytest.skip("set MEFOR_TEST_POSTGRES=1 (+ MEFOR_STORE_* env) for the Postgres leg")
        s = await _open_postgres()
    else:
        s = await MessageStore.open(tmp_path / "batch.db")
    yield s
    await s.close()


class _Recorder:
    """A fake outbound connector that records each sent envelope (or fails, per `fail`)."""

    def __init__(self, fail: Exception | None = None) -> None:
        self.sent: list[str] = []
        self.fail = fail

    async def send(self, payload: str) -> None:
        if self.fail is not None:
            raise self.fail
        self.sent.append(payload)

    async def aclose(self) -> None:
        return None


def _runner(store: Any, *, claim_mode: str = "per_lane") -> RegistryRunner:
    return RegistryRunner(
        Registry(),
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        egress=EgressSettings(deny_by_default=False),
    )


def _wire_batch(
    runner: RegistryRunner, connector: Any, cfg: BatchConfig, *, retry: RetryPolicy | None = None
) -> None:
    runner._batch[DEST] = cfg
    runner._destinations[DEST] = connector
    runner._retry[DEST] = retry or RetryPolicy()
    runner._simulate[DEST] = False


async def _enqueue(store: Any, n: int, *, now0: float = 100.0) -> list[str]:
    """Enqueue N single-delivery messages to DEST (seq/FIFO order). Returns message ids."""
    mids = []
    for i in range(1, n + 1):
        mids.append(
            await store.enqueue_message(
                channel_id="c1", raw=_msg(i), deliveries=[(DEST, _msg(i))], now=now0 + i
            )
        )
    return mids


# --- BACKLOG #1582: what each message BECAME, asserted per id ------------------------------------
#
# `pending_depth(DEST) == 0` is an ABSENCE, and a batch completion that does nothing at all satisfies
# it: the rows do not become pending, they stay INFLIGHT. Measured on SQLite with
# `store.mark_batch_done` replaced by a no-op, on the AC1 fixture: depth read **0** and `count_dead()`
# read **0** — identical to the real run — while all three queue rows sat INFLIGHT and all three
# messages sat ROUTED. Both completion assertions the test had, depth and dead-letter count, passed
# against a completion that resolved nothing. The envelope still goes out under that mutation, so the
# `len(rec.sent) == 1` control does not catch it either.
#
# SDS-3.8, the question and what the instrument returns: the question is "what terminal state did each
# message reach", so the instrument reads each id's own message status and its own per-destination
# queue status. A no-op now fails on the state it left behind rather than passing on the state it did
# not create. Because the fixture's enqueued ids are the store's whole population, per-id DONE also
# answers "zero in flight" — stated per id, so a stranded row names itself.
#
# Backend-agnostic: `get_message` and `outbox_for` carry the same status vocabulary on SQLite, SQL
# Server and Postgres, so the gated legs assert exactly what the SQLite leg does.

_State = tuple[str, tuple[str, ...]]

DELIVERED: _State = (MessageStatus.PROCESSED.value, (OutboxStatus.DONE.value,))
QUEUED: _State = (MessageStatus.ROUTED.value, (OutboxStatus.PENDING.value,))
# A dead destination finalizes the MESSAGE as ERROR, not PROCESSED — the finalizer tests DEAD before
# it tests "every outbound row resolved", so dead-lettering is an error disposition rather than a
# completed one. Measured, not assumed: this expectation was written as PROCESSED first and the two
# dead-letter tests failed on it. That agrees with docs/ARCHITECTURE.md and with the finalizer; what
# it contradicts is `MessageStatus.PROCESSED`'s own inline comment in store/store.py, "all
# destinations terminal (done or dead)", which is stale. Left alone here — a comment fix is a
# separate change, and this constant pins the behaviour either way.
DEAD_LETTERED: _State = (MessageStatus.ERROR.value, (OutboxStatus.DEAD.value,))


async def _states(store: Any, mids: Sequence[str]) -> list[_State]:
    """Each id's (message status, per-destination queue statuses), in the order given.

    Returned rather than asserted so a failure prints every id's ACTUAL state side by side with the
    expected one — which is what tells you whether a batch half-resolved or never resolved at all.
    """
    out: list[_State] = []
    for mid in mids:
        msg = await store.get_message(mid)
        assert msg is not None, f"message {mid} vanished from the store"
        rows = await store.outbox_for(mid)
        out.append((str(msg["status"]), tuple(str(r["status"]) for r in rows)))
    return out


# --- AC1: N rows → one BHS…BTS envelope on a single send ------------------------------------------


async def test_n_rows_one_envelope(store: Any) -> None:
    mids = await _enqueue(store, 3)  # retained: the assertion below is per message id (#1582)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))  # 1ms → head ages out at once
    head = await store.claim_next_fifo(DEST)
    outcome, _ = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert len(rec.sent) == 1  # ONE send for all three rows — the no-op-connector negative control
    env = rec.sent[0]
    assert env.startswith("BHS") and "BTS|3" in env
    members = split_batch(env)
    assert [m.split("|")[9] for m in members] == ["MSG1", "MSG2", "MSG3"]  # in FIFO order
    # Every message finalized PROCESSED and every queue row DONE — the state a completion must CREATE,
    # so a completion that resolves nothing fails here (#1582). The depth/dead reads stay as the
    # store-wide cross-check they always were, no longer as the proof of completion.
    assert await _states(store, mids) == [DELIVERED] * 3
    depth, _ = await store.pending_depth(DEST)
    assert depth == 0 and await store.count_dead(allowed_channels=None) == 0


# --- AC2: a crash mid-batch loses no message and reorders none -----------------------------------


async def test_crash_midbatch_no_loss_no_reorder(store: Any) -> None:
    # Part A — a TRUE crash: claim the whole batch INFLIGHT, then die before completing. Nothing is
    # completed; reset_stale_inflight (restart recovery) returns all three to PENDING in seq order.
    mids = await _enqueue(store, 3)
    for _ in range(3):
        assert await store.claim_next_fifo(DEST) is not None  # all three now INFLIGHT
    depth, _ = await store.pending_depth(DEST)
    assert depth == 0  # in flight, not pending
    await store.reset_stale_inflight()  # as if after a restart (recovered rows become due now)
    depth, _ = await store.pending_depth(DEST)
    assert (
        depth == 3 and await store.count_dead(allowed_channels=None) == 0
    )  # all three recovered, none lost
    # Recovery has to RE-QUEUE them, not merely stop counting them as in flight (#1582).
    assert await _states(store, mids) == [QUEUED] * 3

    # Part B — atomic failure: a transient transport failure re-pends ALL three together (never a split
    # batch); a re-delivery then frames them in the identical prefix order. A tiny backoff, slept out
    # below, so the re-pended rows are re-claimable within the test (a zero backoff is refused, vault
    # BACKLOG #2761).
    runner = _runner(store)
    tiny_backoff = RetryPolicy(backoff_seconds=0.01, backoff_multiplier=1.0)
    _wire_batch(
        runner,
        _Recorder(fail=DeliveryError("partner unreachable")),
        BatchConfig(max_count=5, max_wait_ms=1),
        retry=tiny_backoff,
    )
    head = await store.claim_next_fifo(DEST)
    _outcome, retry_until = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert retry_until is not None  # rescheduled, not dead-lettered
    depth, _ = await store.pending_depth(DEST)
    assert (
        depth == 3 and await store.count_dead(allowed_channels=None) == 0
    )  # all three back, none lost
    assert await _states(store, mids) == [QUEUED] * 3  # re-pended, not abandoned INFLIGHT

    # Slept out rather than claimed with a future `now`: the batch body claims the coalesced members
    # itself, at the real clock.
    await asyncio.sleep(0.1)  # past the 0.01 s backoff, so all three are due again
    ok = _Recorder()
    runner._destinations[DEST] = ok
    head2 = await store.claim_next_fifo(DEST)
    await runner._process_delivery_batch(DEST, head2, runner._batch[DEST])
    assert len(ok.sent) == 1  # one envelope
    assert [m.split("|")[9] for m in split_batch(ok.sent[0])] == [
        "MSG1",
        "MSG2",
        "MSG3",
    ]  # order held
    assert await _states(store, mids) == [DELIVERED] * 3  # the re-delivery actually completed them
    assert (await store.pending_depth(DEST))[0] == 0


# --- AC3: a re-run produces the byte-identical envelope (deterministic) ---------------------------


async def test_rerun_identical_envelope(store: Any, tmp_path: Path) -> None:
    # Deliver the same logical batch (identical raws + identical ingest times) against two fresh stores;
    # the envelope must be byte-identical — the at-least-once re-run guarantee at the delivery level.
    async def deliver_once(s: Any) -> str:
        await _enqueue(s, 3, now0=500.0)
        r = _runner(s)
        rec = _Recorder()
        _wire_batch(r, rec, BatchConfig(max_count=5, max_wait_ms=1))
        head = await s.claim_next_fifo(DEST)
        await r._process_delivery_batch(DEST, head, r._batch[DEST])
        return rec.sent[0]

    env1 = await deliver_once(store)
    s2 = await MessageStore.open(tmp_path / "rerun.db")
    try:
        env2 = await deliver_once(s2)
    finally:
        await s2.close()
    assert (
        env1 == env2
    )  # byte-identical: BHS-7 from created_at, BHS-11 from head control id, no clock


# --- AC4a: a permanent envelope reject dead-letters all N (ADR 0082 decision #1) ------------------


async def test_permanent_reject_deadletters_all(store: Any) -> None:
    mids = await _enqueue(store, 3)
    runner = _runner(store)
    reject = _Recorder(fail=NegativeAckError("partner rejected batch", code="AR", permanent=True))
    _wire_batch(runner, reject, BatchConfig(max_count=5, max_wait_ms=1))
    head = await store.claim_next_fifo(DEST)
    _outcome, retry_until = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert retry_until is None
    assert await store.count_dead(allowed_channels=None) == 3  # all three dead-lettered atomically
    # WHICH three: a count alone cannot say the dead rows are these messages' rows (#1582).
    assert await _states(store, mids) == [DEAD_LETTERED] * 3
    depth, _ = await store.pending_depth(DEST)
    assert depth == 0


# --- BACKLOG #2073: a credential fault on a batch STOPs the lane instead ---------------------------


class _StopRecorder(LoggingAlertSink):
    def __init__(self) -> None:
        self.stopped: list[str] = []

    def connection_stopped(self, name: str, *, detail: str) -> None:
        self.stopped.append(name)


def _credential_fault() -> NegativeAckError:
    return NegativeAckError(
        "bad password", code="remotefile", permanent=True, credential_fault=True
    )


async def test_a_credential_fault_on_a_batch_stops_the_lane_and_keeps_every_row(store: Any) -> None:
    # The single-row path STOPs on a permanent credential fault (#109) and keeps the row. The batch
    # path had no such branch, so the fault took the ordinary permanent-reject arm and dead-lettered
    # the whole batch: a bad password emptied the lane's queue into the DLQ.
    mids = await _enqueue(store, 3)
    sink = _StopRecorder()
    runner = RegistryRunner(
        Registry(),
        store,
        poll_interval=0.02,
        alert_sink=sink,
        egress=EgressSettings(deny_by_default=False),
    )
    _wire_batch(
        runner, _Recorder(fail=_credential_fault()), BatchConfig(max_count=5, max_wait_ms=1)
    )
    head = await store.claim_next_fifo(DEST)
    outcome, retry_until = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])

    assert outcome is wiring_runner._ItemOutcome.STOPPED
    assert retry_until is None
    assert await store.count_dead(allowed_channels=None) == 0  # nothing dead-lettered
    assert await _states(store, mids) == [QUEUED] * 3  # every member back PENDING, in place
    rows = [r for mid in mids for r in await store.outbox_for(mid)]
    assert [r["attempts"] for r in rows] == [0, 0, 0]  # the claim's attempt was given back
    assert sink.stopped == [DEST]  # the operator is told the lane stopped
    assert ("outbound", DEST) in runner._stop_held  # and the scheduler will not re-arm it


async def test_the_dead_letter_policy_still_dead_letters_a_credential_faulted_batch(
    store: Any,
) -> None:
    # The control: credential_fault_policy="dead_letter" opts back into the fail-fast reject, for a
    # batch exactly as for a single row. Without this arm the test above would also pass against a
    # batch path that never dead-letters anything.
    mids = await _enqueue(store, 3)
    runner = RegistryRunner(
        Registry(),
        store,
        poll_interval=0.02,
        credential_fault_policy="dead_letter",
        egress=EgressSettings(deny_by_default=False),
    )
    _wire_batch(
        runner, _Recorder(fail=_credential_fault()), BatchConfig(max_count=5, max_wait_ms=1)
    )
    head = await store.claim_next_fifo(DEST)
    outcome, _ = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])

    assert outcome is wiring_runner._ItemOutcome.PROCESSED
    assert await _states(store, mids) == [DEAD_LETTERED] * 3
    assert ("outbound", DEST) not in runner._stop_held


# --- AC4b: a graceful stop flushes the partial batch (decision #4) --------------------------------


async def test_graceful_stop_flushes_partial(store: Any) -> None:
    mids = await _enqueue(store, 2)  # only 2 rows, but max_count=5 and a long wait
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=60000))  # 60s wait
    runner._stop.set()  # a graceful stop is in progress
    head = await store.claim_next_fifo(DEST)
    # Must NOT wait 60s: it drains the 2 instantly-available rows and flushes them at once.
    outcome, _ = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert len(rec.sent) == 1
    assert "BTS|2" in rec.sent[0]  # the partial of two was flushed, not stranded
    # "Not stranded" is the whole claim, so assert the state that proves it (#1582): a stop that sent
    # the envelope and then skipped completion would leave these two INFLIGHT at a zero depth.
    assert await _states(store, mids) == [DELIVERED] * 2
    depth, _ = await store.pending_depth(DEST)
    assert depth == 0


# --- AC5: batching runs within the pooled claim; the default claim_mode is unchanged --------------


async def test_batch_within_pooled_claim(store: Any) -> None:
    # In pooled mode the dispatcher claims one head per lane; _dispatch_delivery routes a batching lane
    # to the same batch body, which coalesces its own tail — so batching works with NO per_lane forcing.
    mids = await _enqueue(store, 3)
    runner = _runner(store, claim_mode="pooled")
    assert runner._claim_mode == "pooled"  # the DEFAULT mode, not forced to per_lane
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    head = await store.claim_next_fifo(DEST)
    result = await runner._dispatch_delivery(DEST, head)  # the pooled dispatch adapter
    assert result.kind.name == "RESOLVED"
    assert len(rec.sent) == 1 and "BTS|3" in rec.sent[0]
    # RESOLVED is what the adapter REPORTED; this is what the store actually holds (#1582).
    assert await _states(store, mids) == [DELIVERED] * 3
    depth, _ = await store.pending_depth(DEST)
    assert depth == 0


# --- fix: claim_fifo_heads (the POOLED claim) projects created_at on every backend ---------------


async def test_pooled_claim_projects_created_at(store: Any) -> None:
    # The pooled dispatcher claims the batch head via claim_fifo_heads; it MUST carry created_at, else a
    # pooled-mode batch on SQL Server frames an empty BHS-7 and measures the window from claim-time.
    await _enqueue(store, 1, now0=700.0)
    result = await _claim_heads(store, Stage.OUTBOUND.value, [DEST], per_lane_limit=1)
    items = result.by_lane[DEST]
    assert len(items) == 1
    assert items[0].created_at == 701.0  # the enqueue ingest time, not None / not claim-time


# --- fix: an unparseable / non-HL7 head DEAD-LETTERS the batch, never strands it INFLIGHT ----------


async def test_unparseable_head_dead_letters_not_strands(store: Any) -> None:
    # An MLLP outbound is payload-agnostic (ADR 0004): a non-HL7 body can reach the batch framer. It must
    # dead-letter (framing inside the try) — NOT leave every claimed row INFLIGHT forever.
    bad = "NOT-HL7|X\r"  # no MSH/BHS/FHS header, so the head parse raises at frame time
    mids = [
        await store.enqueue_message(channel_id="c1", raw=bad, deliveries=[(DEST, bad)], now=now)
        for now in (101.0, 102.0)
    ]
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    head = await store.claim_next_fifo(DEST)
    await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert rec.sent == []  # nothing framed/sent
    assert (
        await store.count_dead(allowed_channels=None) == 2
    )  # both dead-lettered (CONTINUE policy), none stranded INFLIGHT
    # "None stranded INFLIGHT" named per id, which a zero depth cannot say on its own (#1582).
    assert await _states(store, mids) == [DEAD_LETTERED] * 2
    depth, _ = await store.pending_depth(DEST)
    assert depth == 0


# --- fix: the head is carried VERBATIM (parsed only for separators/control-id, never re-encoded) ---


async def test_head_carried_verbatim(store: Any) -> None:
    await _enqueue(store, 2)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    head = await store.claim_next_fifo(DEST)
    await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    env = rec.sent[0]
    # The head member's exact segments (incl its PID) appear verbatim in the envelope body.
    assert "PID|1||100||DOE^P1" in env and "MSG1" in env


async def test_the_head_control_id_is_read_without_a_full_parse(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #5919 step 1: BHS-11 is the head's MSH-10, read from its first line, so a large
    # head is not parsed in full to read one field.
    await _enqueue(store, 2)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    parses: list[object] = []
    real_parse = Message.parse

    def counting_parse(raw: str | bytes) -> Message:
        parses.append(raw)
        return real_parse(raw)

    monkeypatch.setattr(Message, "parse", staticmethod(counting_parse))
    head = await store.claim_next_fifo(DEST)
    await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert parses == []
    env = rec.sent[0]
    assert env.split("\r", 1)[0].split("|")[10] == "MSG1"  # BHS-11, as a parse reads it
    # Negative control: the patch sees a parse when one happens.
    Message.parse(_msg(1))
    assert len(parses) == 1


# --- count trigger: max_count caps a batch even when more are available --------------------------


async def test_max_count_caps_the_batch(store: Any) -> None:
    mids = await _enqueue(store, 5)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=2, max_wait_ms=1))
    # First batch: exactly 2 (the count trigger caps it, leaving 3 pending).
    head = await store.claim_next_fifo(DEST)
    await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert "BTS|2" in rec.sent[0]
    # WHICH two were capped in: the FIFO head pair, and the other three untouched. A depth of 3 alone
    # is equally consistent with completing nothing and leaving the head pair INFLIGHT (#1582).
    assert await _states(store, mids) == [DELIVERED] * 2 + [QUEUED] * 3
    depth, _ = await store.pending_depth(DEST)
    assert depth == 3


# --- ADR 0205 rule 1: a member the frame cannot carry is dead-lettered alone ----------------------


async def _enqueue_bodies(store: Any, bodies: Sequence[str]) -> list[str]:
    return [
        await store.enqueue_message(
            channel_id="c1", raw=body, deliveries=[(DEST, body)], now=100.0 + i
        )
        for i, body in enumerate(bodies, start=1)
    ]


async def _run_one_batch(store: Any, *, simulate: bool, dest: Any = None, **field: Any) -> Any:
    # The shared drive closes the destination, this one or the caller's, once the batch ends.
    runner = _runner(store)
    rec = MllpRecorder(DEST, **field) if dest is None else dest
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    runner._simulate[DEST] = simulate
    await run_one_batch(runner, DEST)
    return rec


@pytest.mark.parametrize("simulate", [False, True], ids=["live", "shadow"])
async def test_a_member_holding_a_frame_byte_is_dead_lettered_alone(
    store: Any, simulate: bool
) -> None:
    # Before ADR 0205's review round the members were joined verbatim and send() checked the
    # whole envelope, so one member holding 0x1C dead-lettered all three rows with one envelope
    # offset; in shadow mode nothing was checked, and all three were PROCESSED.
    bad = _msg(2).replace("DOE^P2", "DOE^P" + chr(0x1C) + "2")
    mids = await _enqueue_bodies(store, [_msg(1), bad, _msg(3)])
    rec = await _run_one_batch(store, simulate=simulate)
    if simulate:
        assert rec.sent == []
    else:
        (envelope,) = rec.sent
        assert [m.split("|")[9] for m in split_batch(envelope)] == ["MSG1", "MSG3"]
    assert await _states(store, mids) == [DELIVERED, DEAD_LETTERED, DELIVERED]
    (row,) = await store.outbox_for(mids[1])
    error = str(row["last_error"])
    assert "frame end byte 0x1C" in error and "DOE" not in error  # content-free


async def test_a_store_fault_dead_lettering_a_refused_member_spares_the_rest(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The refused member is dead-lettered only after the rest are resolved, outside the batch's
    # own error handling, so a store fault there cannot dead-letter clean members that were never
    # sent. The fault escapes to the #1579 guard, which re-pends the refused member.
    bad = _msg(2).replace("DOE^P2", "DOE^P" + chr(0x1C) + "2")
    mids = await _enqueue_bodies(store, [_msg(1), bad, _msg(3)])

    async def locked(outbox_id: str, error: str, now: float | None = None) -> None:
        raise RuntimeError("database is locked")

    monkeypatch.setattr(store, "dead_letter_now", locked)
    rec = MllpRecorder(DEST)
    with pytest.raises(RuntimeError, match="locked"):
        await _run_one_batch(store, simulate=False, dest=rec)
    assert rec._closed  # BACKLOG #4973: closed on the raise path too
    assert await _states(store, mids) == [DELIVERED, QUEUED, DELIVERED]


async def test_a_retryable_member_refusal_re_pends_the_whole_batch(store: Any) -> None:
    # Only a permanent refusal takes one member out; any other is the whole batch's, as a send
    # raising it would be.
    class _Transient(_Recorder):
        def check_frame(self, payload: str, *, rewrite: bool = True) -> None:
            raise NegativeAckError("try later", code="framing", permanent=False)

    mids = await _enqueue_bodies(store, [_msg(1), _msg(2)])
    runner = _runner(store)
    rec = _Transient()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    await run_one_batch(runner, DEST)
    assert rec.sent == []
    assert await _states(store, mids) == [QUEUED, QUEUED]


async def test_a_batch_whose_every_member_holds_a_frame_byte_sends_nothing(store: Any) -> None:
    bodies = [_msg(n).replace("DOE", "DOE" + chr(0x0B)) for n in (1, 2)]
    mids = await _enqueue_bodies(store, bodies)
    rec = await _run_one_batch(store, simulate=False)
    assert rec.sent == []
    assert rec._closed  # BACKLOG #4973: the drive closes the destination it was handed
    assert await _states(store, mids) == [DEAD_LETTERED, DEAD_LETTERED]


@pytest.mark.parametrize("simulate", [False, True], ids=["live", "shadow"])
async def test_a_member_is_judged_as_it_sits_in_the_envelope_not_after_a_rewrite(
    store: Any, simulate: bool
) -> None:
    # A delimiter rewrite would strip a trailing 0x1C from the member alone, but the envelope
    # carries the member as stored and send() rewrites the whole envelope, so the byte is still
    # inside it. Judged after the rewrite, the member passed and send() then refused all three.
    bad = _msg(2) + chr(0x1C)
    mids = await _enqueue_bodies(store, [_msg(1), bad, _msg(3)])
    rec = await _run_one_batch(store, simulate=simulate, hl7_raw_separators=True)
    if not simulate:
        (envelope,) = rec.sent
        assert [m.split("|")[9] for m in split_batch(envelope)] == ["MSG1", "MSG3"]
    assert await _states(store, mids) == [DELIVERED, DEAD_LETTERED, DELIVERED]


@pytest.mark.parametrize("at", [0, 1], ids=["head", "middle"])
@pytest.mark.parametrize("simulate", [False, True], ids=["live", "shadow"])
async def test_a_member_holding_two_messages_is_dead_lettered_alone(
    store: Any, simulate: bool, at: int
) -> None:
    # ADR 0209: a member is judged as stored, before the envelope exists. Before it, the member's
    # second MSH went into the envelope, and BTS-1 counted one message fewer than the batch held.
    # Refused at the head, the envelope's BHS-11 comes from the first member that survived.
    bodies = [_msg(1), _msg(3)]
    bodies.insert(at, _msg(2) + _msg(4))
    mids = await _enqueue_bodies(store, bodies)
    rec = await _run_one_batch(store, simulate=simulate)
    if simulate:
        assert rec.sent == []
    else:
        (envelope,) = rec.sent
        assert [m.split("|")[9] for m in split_batch(envelope)] == ["MSG1", "MSG3"]
        assert envelope.endswith("BTS|2\r")
        assert envelope.split("\r")[0].split("|")[10] == "MSG1"  # BHS-11, the first kept member
    expected = [DELIVERED, DELIVERED]
    expected.insert(at, DEAD_LETTERED)
    assert await _states(store, mids) == expected
    (row,) = await store.outbox_for(mids[at])
    error = str(row["last_error"])
    assert "more than one MSH segment" in error and "DOE" not in error and "MSG" not in error


#: A member whose short MSH-2, ``~``, leaves the parser's default repetition separator the same
#: character as its declared component one, so its header cannot be written (BACKLOG #5972).
_COLLIDING = "MSH|~|A|B|C|D|20260101000009||ADT~A01|MSGX|P|2.5.1\rPID|1||900\r"


@pytest.mark.parametrize("simulate", [False, True], ids=["live", "shadow"])
async def test_a_colliding_head_is_dead_lettered_alone_and_the_rest_batch(
    store: Any, simulate: bool
) -> None:
    # The envelope's BHS is written in its head's delimiters, which a colliding head cannot give.
    # encode_batch refused the whole batch for it, so every member went to the internal-error
    # arm (BACKLOG #5972, review finding 2). Only the head is refused now; the next member heads.
    mids = await _enqueue_bodies(store, [_COLLIDING, _msg(2), _msg(3)])
    rec = await _run_one_batch(store, simulate=simulate)
    if simulate:
        assert rec.sent == []
    else:
        (envelope,) = rec.sent
        assert [m.split("|")[9] for m in split_batch(envelope)] == ["MSG2", "MSG3"]
        assert envelope.startswith("BHS|^~\\&|") and envelope.endswith("BTS|2\r")
    assert await _states(store, mids) == [DEAD_LETTERED, DELIVERED, DELIVERED]
    (row,) = await store.outbox_for(mids[0])
    error = str(row["last_error"])
    assert "cannot be batched" in error and "MSGX" not in error and "ADT" not in error


@pytest.mark.parametrize("raw_separators", [False, True], ids=["plain", "raw-separators"])
async def test_a_verbatim_outbound_carries_a_colliding_member_that_does_not_head(
    store: Any, raw_separators: bool
) -> None:
    # The plain outbound sends each member's own bytes, so a colliding member behind the head is
    # delivered with no write in its own delimiters; only the would-be heads are refused (BACKLOG
    # #5972). hl7_raw_separators is not byte-for-byte: it re-joins the envelope on the delimiters
    # it split it on and emits structural escapes as raw delimiters, so it keeps the bytes of a
    # member that holds no structural escape, as this colliding one holds none, and delivers a
    # colliding member behind the head too (PR 3135 finding f394ede3-2).
    mids = await _enqueue_bodies(store, [_COLLIDING, _COLLIDING, _msg(3), _COLLIDING, _msg(5)])
    dest = MllpRecorder(DEST, hl7_raw_separators=True) if raw_separators else None
    rec = await _run_one_batch(store, simulate=False, dest=dest)
    (envelope,) = rec.sent
    if dest is not None:
        # The send's own rewrite keeps the colliding member's bytes on the wire.
        assert _COLLIDING in dest._rewrite_for_wire(envelope)
    assert envelope.split("\r")[0].split("|")[10] == "MSG3"  # BHS-11, the first kept member
    assert _COLLIDING in envelope and envelope.endswith("BTS|3\r")
    assert await _states(store, mids) == [
        DEAD_LETTERED,
        DEAD_LETTERED,
        DELIVERED,
        DELIVERED,
        DELIVERED,
    ]


async def test_a_rewriting_outbound_refuses_a_colliding_member_wherever_it_sits(
    store: Any,
) -> None:
    # A send that rewrites the envelope's delimiters would rewrite a later colliding member under
    # the BHS's, so MSH-9 "ADT~A01" would read as two repetitions on the wire. There every
    # colliding member is refused alone, wherever it sits (BACKLOG #5972).
    mids = await _enqueue_bodies(store, [_COLLIDING, _COLLIDING, _msg(3), _COLLIDING, _msg(5)])
    dest = MllpRecorder(DEST)
    dest.encoding_characters = parse_encoding_characters("|^~\\&")
    rec = await _run_one_batch(store, simulate=False, dest=dest)
    (envelope,) = rec.sent
    assert envelope.split("\r")[0].split("|")[10] == "MSG3"  # BHS-11, the first kept member
    assert [m.split("|")[9] for m in split_batch(envelope)] == ["MSG3", "MSG5"]
    assert "MSGX" not in envelope and envelope.endswith("BTS|2\r")
    assert await _states(store, mids) == [
        DEAD_LETTERED,
        DEAD_LETTERED,
        DELIVERED,
        DEAD_LETTERED,
        DELIVERED,
    ]


#: A member whose escapes could expand past the parser's budget (ASVS 1.3.3).
_OVER_BUDGET = (
    "MSH|^~\\&|A|B|C|D|20260101000002||ADT^A02|MSG2|P|2.5.1\rOBX|1|TX|||"
    + "\\.in9999999\\" * 20
    + "\r"
)


def _raw_separators_dest(sent: list[str], monkeypatch: pytest.MonkeyPatch) -> MLLPDestination:
    """A real hl7_raw_separators MLLP destination whose send rewrites the envelope as live and
    records the decoded frame instead of writing it to a socket."""

    async def record(wire: bytes, sent_control_id: str | None) -> None:
        (frame,) = list(MLLP_CODEC.decoder().feed(wire))
        sent.append(frame.decode("utf-8"))

    dest = MLLPDestination(
        Destination(
            name=DEST,
            type=ConnectorType.MLLP,
            settings={"host": "127.0.0.1", "port": 1},
            hl7_raw_separators=True,
        )
    )
    monkeypatch.setattr(dest, "_send_once", record)
    return dest


@pytest.mark.parametrize("at", [0, 1], ids=["head", "middle"])
@pytest.mark.parametrize("simulate", [False, True], ids=["live", "shadow"])
async def test_a_member_over_the_escape_budget_is_dead_lettered_alone_on_a_raw_separators_outbound(
    store: Any, monkeypatch: pytest.MonkeyPatch, simulate: bool, at: int
) -> None:
    # hl7_raw_separators parses the whole envelope, and the parse refuses it for one member's
    # escapes, so the send refused every member with it and shadow refused none (BACKLOG #5919
    # step 2). The member is refused alone now, as ADR 0205 rule 1 refuses one, and the rest batch.
    bodies = [_msg(1), _msg(3)]
    bodies.insert(at, _OVER_BUDGET)
    mids = await _enqueue_bodies(store, bodies)
    sent: list[str] = []
    await _run_one_batch(store, simulate=simulate, dest=_raw_separators_dest(sent, monkeypatch))
    if simulate:
        assert sent == []
    else:
        (envelope,) = sent
        assert [m.split("|")[9] for m in split_batch(envelope)] == ["MSG1", "MSG3"]
        assert envelope.split("\r")[0].split("|")[10] == "MSG1"  # BHS-11, the first kept member
        assert envelope.endswith("BTS|2\r")
    expected = [DELIVERED, DELIVERED]
    expected.insert(at, DEAD_LETTERED)
    assert await _states(store, mids) == expected
    (row,) = await store.outbox_for(mids[at])
    error = str(row["last_error"])
    assert "budget" in error and "MSG2" not in error and "OBX" not in error  # content-free


async def test_a_verbatim_outbound_carries_a_member_over_the_escape_budget(store: Any) -> None:
    # Control: an outbound that sends the envelope as joined parses no member behind the head, so
    # nothing expands its escapes and the member goes as queued, as a single send of it would.
    mids = await _enqueue_bodies(store, [_msg(1), _OVER_BUDGET, _msg(3)])
    rec = await _run_one_batch(store, simulate=False)
    (envelope,) = rec.sent
    assert _OVER_BUDGET in envelope and envelope.endswith("BTS|3\r")
    assert await _states(store, mids) == [DELIVERED, DELIVERED, DELIVERED]


@pytest.mark.parametrize("raw_separators", [False, True], ids=["plain", "raw-separators"])
async def test_a_head_over_the_escape_budget_is_dead_lettered_alone_on_any_outbound(
    store: Any, monkeypatch: pytest.MonkeyPatch, raw_separators: bool
) -> None:
    # The batch's header read parses its head, so a head over the budget refused every member
    # with it, on a plain outbound too (BACKLOG #5919, review round-22c406b11d0b finding 2).
    mids = await _enqueue_bodies(store, [_OVER_BUDGET, _msg(3), _msg(4)])
    sent: list[str] = []
    if raw_separators:
        await _run_one_batch(store, simulate=False, dest=_raw_separators_dest(sent, monkeypatch))
    else:
        sent = (await _run_one_batch(store, simulate=False)).sent
    (envelope,) = sent
    assert [m.split("|")[9] for m in split_batch(envelope)] == ["MSG3", "MSG4"]
    assert envelope.split("\r")[0].split("|")[10] == "MSG3"  # BHS-11, the first kept member
    assert await _states(store, mids) == [DEAD_LETTERED, DELIVERED, DELIVERED]


@pytest.mark.parametrize("raw_separators", [False, True], ids=["plain", "raw-separators"])
async def test_a_head_refused_for_its_budget_does_not_hand_the_head_to_a_colliding_member(
    store: Any, monkeypatch: pytest.MonkeyPatch, raw_separators: bool
) -> None:
    # The head is chosen after both verdicts, so a colliding member behind an over-budget head is
    # a would-be head too and is refused alone, and the clean member heads (review
    # round-22c406b11d0b finding 1). Before, it headed, and encode_batch refused the batch.
    mids = await _enqueue_bodies(store, [_OVER_BUDGET, _COLLIDING, _msg(3)])
    sent: list[str] = []
    if raw_separators:
        await _run_one_batch(store, simulate=False, dest=_raw_separators_dest(sent, monkeypatch))
    else:
        sent = (await _run_one_batch(store, simulate=False)).sent
    (envelope,) = sent
    assert [m.split("|")[9] for m in split_batch(envelope)] == ["MSG3"]
    assert await _states(store, mids) == [DEAD_LETTERED, DEAD_LETTERED, DELIVERED]


async def test_a_batch_of_colliding_members_only_sends_nothing(store: Any) -> None:
    mids = await _enqueue_bodies(store, [_COLLIDING, _COLLIDING])
    rec = await _run_one_batch(store, simulate=False)
    assert rec.sent == []
    assert await _states(store, mids) == [DEAD_LETTERED, DEAD_LETTERED]


async def test_the_batch_envelope_still_goes_out_through_the_real_send(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ADR 0209 refuses an MSH-led payload holding a second MSH. The envelope holds N of them, and
    # it leads with BHS, so the real send() frames it: this is the ADR 0082 batch path unharmed.
    sent: list[bytes] = []

    async def record(wire: bytes, sent_control_id: str | None) -> None:
        sent.append(wire)

    dest = MLLPDestination(
        Destination(name=DEST, type=ConnectorType.MLLP, settings={"host": "127.0.0.1", "port": 1})
    )
    monkeypatch.setattr(dest, "_send_once", record)
    mids = await _enqueue(store, 3)
    await _run_one_batch(store, simulate=False, dest=dest)
    (wire,) = sent
    (frame,) = list(MLLP_CODEC.decoder().feed(wire))
    envelope = frame.decode("utf-8")
    assert envelope.startswith("BHS|") and envelope.endswith("BTS|3\r")
    assert [m.split("|")[9] for m in split_batch(envelope)] == ["MSG1", "MSG2", "MSG3"]
    assert await _states(store, mids) == [DELIVERED, DELIVERED, DELIVERED]


async def test_a_non_hl7_member_is_not_rewritten_per_member(store: Any) -> None:
    # Only the envelope is rewritten, in send(). A per-member rewrite raised DeliveryError on a
    # member with no MSH and retried the whole batch.
    mids = await _enqueue_bodies(store, [_msg(1), "plain text, no MSH"])
    rec = await _run_one_batch(store, simulate=False, hl7_raw_separators=True)
    assert len(rec.sent) == 1
    assert await _states(store, mids) == [DELIVERED, DELIVERED]


# --- BACKLOG #82: the BATCH send seam honors send pacing (the key remainder proof) ---------------


async def test_batch_seam_is_paced(store: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    # The pacing gate sits BEFORE the batch body in the delivery seam (_dispatch_delivery pooled /
    # _delivery_worker per_lane), so a whole BHS…BTS batch counts as ONE send interval. Prove it through
    # _dispatch_delivery (the directly-callable pooled seam). This is the remainder that closes #82's
    # unpaced-batch defect.
    #
    # THE ASSERTION IS WHAT THE PACER DECIDED, NOT HOW LONG THE BOX TOOK TO OBEY. Why the
    # `elapsed >= 0.8 * interval` form this replaces could not do that job, and the measurement
    # behind the claim: tests/_pace_probe.py.
    #
    # Mutations this refuses: delete `await self._pace_outbound(lane)` from _dispatch_delivery and
    # `calls` comes back empty; delete the `await asyncio.sleep(...)` from _pace_outbound and `slept`
    # comes back empty; move the gate inside the batch body's per-row loop and `calls` reads six.
    mids = await _enqueue(store, 6)
    runner = _runner(store, claim_mode="pooled")
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=3, max_wait_ms=1))
    interval = 0.05
    runner._send_pace[DEST] = interval  # as _resolve_send_pace sets it from the connection settings
    work = 0.02  # the first batch's body, charged to the pacer's clock
    probe = install_pace_probe(monkeypatch, runner)

    head1 = await store.claim_next_fifo(DEST)
    await runner._dispatch_delivery(DEST, head1)  # first batch: no prior send → nothing owed
    assert "BTS|3" in rec.sent[0]
    assert probe.calls == [DEST]  # the batch seam reached the pacer
    assert probe.slept == []  # …and the pacer correctly asked for no wait

    probe.advance(work)  # the first batch's framing/send/complete, as the pacer's clock sees it
    head2 = await store.claim_next_fifo(DEST)
    # Second batch: held for the REMAINDER of the interval, the first batch's work already credited.
    await runner._dispatch_delivery(DEST, head2)
    assert "BTS|3" in rec.sent[1]
    # ONE pace per BATCH: six messages in two envelopes, so the pacer ran twice, not six times.
    assert probe.calls == [DEST, DEST]
    # Exact, because both the credit for work already done and the wait itself are on a clock the test
    # owns; the 1e-9 absorbs binary float representation only, never a timing difference.
    assert probe.slept == [pytest.approx(interval - work, abs=1e-9)]
    # Both batches DELIVERED, per id — pacing must delay a send, never cost a completion (#1582).
    assert await _states(store, mids) == [DELIVERED] * 6
    depth, _ = await store.pending_depth(DEST)
    assert (
        depth == 0
    )  # both batches delivered; FIFO order preserved (pacing delays, never reorders)


async def test_batch_seam_unpaced_is_byte_identical(store: Any) -> None:
    # send_min_interval_seconds unset (0.0) → NO delay, delivery byte-identical: two back-to-back batch
    # deliveries complete with no pacing wait (the default path is untouched).
    mids = await _enqueue(store, 6)
    runner = _runner(store, claim_mode="pooled")
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=3, max_wait_ms=1))
    # _send_pace unset for DEST → _pace_outbound returns immediately, clock never stamped.
    for _ in range(2):
        head = await store.claim_next_fifo(DEST)
        await runner._dispatch_delivery(DEST, head)
    assert len(rec.sent) == 2 and all("BTS|3" in e for e in rec.sent)
    assert DEST not in runner._send_pace_at  # no pacing → the clock dict was never touched
    assert await _states(store, mids) == [DELIVERED] * 6  # the unpaced path completes too (#1582)
    depth, _ = await store.pending_depth(DEST)
    assert depth == 0


# --- BACKLOG #1579: a fault past the head hands back EVERY coalesced member -----------------------


class _FaultOnce:
    """Wrap a bound store method so call number ``at`` raises, and every other call is the real one.

    One-shot on purpose: a permanently-faulting store lets the worker loop re-fault while the test
    polls, which measures the retry cadence instead of the re-pend this is about.

    ``fired`` is set the instant the injected call raises, and it is what :func:`_await_fault` gates
    on. Set BEFORE the raise so a waiter cannot observe the recovered state without having observed
    the fault that caused it.
    """

    def __init__(self, real: Any, *, at: int = 1) -> None:
        self.real = real
        self.at = at
        self.calls = 0
        self.fired = asyncio.Event()

    async def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self.calls += 1
        if self.calls == self.at:
            self.fired.set()
            raise RuntimeError("injected store fault")
        return await self.real(*args, **kwargs)


@pytest.fixture
def slow_fault_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    """Widen both post-fault backoffs so the recovered state is STABLE while the test reads it.

    Both recovery arms date the rows they hand back by a backoff and then sleep it off, so at stock
    1.0s the "every member is PENDING again" state is a ONE-SECOND window: miss it and the (one-shot)
    fault is spent, the retry succeeds, and depth falls to 0 with nothing left to see. Widening the
    constant does not change WHAT is asserted -- the rows are re-pended not-due either way, and
    ``pending_depth`` counts not-due rows -- it only stops the assertion racing the retry on a loaded
    runner. Both workers are cancelled by the test, so nothing actually sleeps this long.
    """
    # per_lane worker + the #1579 guard itself:
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", 30.0)
    # pooled T17 fix A (the dispatcher's own head re-pend):
    monkeypatch.setattr(stage_dispatcher, "_LANE_ERROR_BACKOFF_SECONDS", 30.0)


async def _await_fault(fault: _FaultOnce, *, timeout: float = 10.0) -> None:
    """Block until the injected fault has actually fired. THE START GATE for every assertion below.

    Without it these tests cannot fail, and that is exactly how they passed on one machine and failed
    on every CI runner. ``_enqueue`` leaves N rows PENDING, so the success condition ``depth == N`` is
    ALSO the state before the worker has claimed anything: a poll that starts at t=0 races the worker's
    first claim against its own first round trip to the store, and whichever wins is pure scheduling.
    Once the fault has fired every member is INFLIGHT, so a later depth of N can only have come from
    the re-pend under test.
    """
    try:
        async with asyncio.timeout(timeout):
            await fault.fired.wait()
    except TimeoutError:
        pytest.fail(f"the injected store fault never fired within {timeout}s")


async def _until_pending(store: Any, want: int, *, timeout: float = 5.0) -> int:
    """Poll DEST's PENDING depth until it reaches ``want``; return the depth actually observed.

    PENDING depth is the instrument for "no member was abandoned INFLIGHT" (SDS-3.8 — name the
    question and what the tool returns): the test enqueues a known N and every row holds exactly one
    status, so ``depth == N`` says none of them is still claimed. It counts NOT-DUE rows too, which is
    required here because the re-pend deliberately dates the recovered rows into the future. Backend-
    agnostic, so the SQL Server and Postgres legs assert the same thing as SQLite.

    Only meaningful AFTER :func:`_await_fault` — before the fault the enqueued rows satisfy it for
    free. Never call it as the first thing a worker-driven test awaits.
    """
    deadline = time.monotonic() + timeout
    depth = -1
    while time.monotonic() < deadline:
        depth, _ = await store.pending_depth(DEST)
        if depth == want:
            return depth
        await asyncio.sleep(0.01)
    return depth


async def _drain_worker(runner: RegistryRunner, task: asyncio.Task[None]) -> None:
    """Stop a per_lane delivery worker task deterministically.

    Cancel rather than wait out the loop: with per-lane wake ON the idle backstop is long, so a
    stop-and-await could block for it. Cancelling is safe at every call site below, which only
    cancels after the rows under test are already back PENDING.
    """
    runner._stop.set()
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


async def test_completion_fault_repends_every_member_per_lane(
    store: Any, slow_fault_backoff: None
) -> None:
    # The batch body claims MSG2/MSG3 itself and the per_lane worker's #1611 arm knows only the head
    # IT claimed, so a completion fault used to leave those two INFLIGHT with no recovery owner until
    # the next service start. Through the real worker: all three must come back PENDING, no restart.
    await _enqueue(store, 3)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    fault = _FaultOnce(store.mark_batch_done)
    store.mark_batch_done = fault

    worker = asyncio.create_task(runner._delivery_worker(DEST))
    try:
        await _await_fault(fault)  # see the helper: without this the test cannot fail
        depth = await _until_pending(store, 3)
    finally:
        await _drain_worker(runner, worker)
    assert depth == 3  # the head (#1611) AND both coalesced members (#1579)
    assert (
        await store.count_dead(allowed_channels=None) == 0
    )  # a store fault is not the message's fault
    # The envelope did go out. At-least-once permits the re-send the recovery costs (ADR 0082);
    # exactly-once is explicitly NOT promised here.
    assert len(rec.sent) == 1 and "BTS|3" in rec.sent[0]


async def test_coalescing_fault_repends_the_claimed_extras_per_lane(
    store: Any, slow_fault_backoff: None
) -> None:
    # The other injection point: fault DURING coalescing, after an extra is already claimed. Call 1 is
    # the worker's own head claim, call 2 pulls MSG2 into the window, call 3 raises — so MSG2 is the
    # stranded member and MSG3 never left PENDING. All three still have to be PENDING afterwards.
    await _enqueue(store, 3)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    fault = _FaultOnce(store.claim_next_fifo, at=3)
    store.claim_next_fifo = fault

    worker = asyncio.create_task(runner._delivery_worker(DEST))
    try:
        await _await_fault(fault)  # MSG1 + MSG2 are INFLIGHT here, so depth is 1, never 3
        depth = await _until_pending(store, 3)
    finally:
        await _drain_worker(runner, worker)
    assert depth == 3
    assert await store.count_dead(allowed_channels=None) == 0
    assert rec.sent == []  # the fault landed before framing, so nothing was sent


async def test_completion_fault_repends_every_member_pooled(
    store: Any, slow_fault_backoff: None
) -> None:
    # The pooled arm, through the REAL StageDispatcher (not the _dispatch_delivery adapter alone): its
    # T17 machinery re-pends the head it claimed and releases its own tail, and it cannot name the
    # members the batch body coalesced — that asymmetry is the defect. Same requirement: all PENDING.
    await _enqueue(store, 3)
    runner = _runner(store, claim_mode="pooled")
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    fault = _FaultOnce(store.mark_batch_done)
    store.mark_batch_done = fault

    dispatcher = runner._make_dispatcher(Stage.OUTBOUND)
    await dispatcher.start()
    try:
        await _await_fault(fault)
        depth = await _until_pending(store, 3)
    finally:
        runner._stop.set()
        await dispatcher.stop()
    assert depth == 3
    assert await store.count_dead(allowed_channels=None) == 0
    assert len(rec.sent) == 1 and "BTS|3" in rec.sent[0]


# --- BACKLOG #5706: the coalescing window honours a pause and the #122 halt, and parses off the loop -


async def _attempts(store: Any, mids: Sequence[str]) -> list[int]:
    return [int(r["attempts"]) for mid in mids for r in await store.outbox_for(mid)]


async def test_a_paused_lane_claims_no_window_and_sends_nothing(store: Any) -> None:
    """A head handed to the batch body of a lane already paused coalesces nothing and sends
    nothing. Before the fix the window asked only the stop event, so it claimed the lane's tail and
    sent the envelope past the pause."""
    mids = await _enqueue(store, 3)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    head = await store.claim_next_fifo(DEST)
    runner._outbound_paused.add(DEST)
    outcome, park_until = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert rec.sent == []  # no egress past the pause
    assert outcome is wiring_runner._ItemOutcome.PROCESSED and park_until is not None
    assert await _states(store, mids) == [QUEUED] * 3  # the head released, the tail never claimed
    assert await _attempts(store, mids) == [0, 0, 0]  # no attempt spent on any of them


async def test_a_pause_mid_window_stops_claiming_and_hands_every_member_back(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pause lands after the window has claimed one extra row. The window claims no further row
    and the body hands the head and that extra back unsent. The control is the claim count: the
    window really was coalescing when the pause landed."""
    mids = await _enqueue(store, 4)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=60000))
    head = await store.claim_next_fifo(DEST)
    real_claim = store.claim_next_fifo
    window_claims = 0

    async def _claim_then_pause(name: str, *args: Any, **kwargs: Any) -> Any:
        nonlocal window_claims
        window_claims += 1
        got = await real_claim(name, *args, **kwargs)
        runner._outbound_paused.add(DEST)  # the operator pause lands inside the window
        return got

    monkeypatch.setattr(store, "claim_next_fifo", _claim_then_pause)
    outcome, park_until = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert window_claims == 1  # the window claimed one extra, then stopped claiming
    assert rec.sent == []
    assert outcome is wiring_runner._ItemOutcome.PROCESSED and park_until is not None
    assert await _states(store, mids) == [QUEUED] * 4
    assert await _attempts(store, mids) == [0, 0, 0, 0]


async def test_a_halt_mid_window_reschedules_every_member_unsent(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The #122 log-write halt lands inside the window. Nothing is sent unlogged, and the claimed
    members are rescheduled into the future rather than released past due, as the pooled claim gate
    does under the halt."""
    mids = await _enqueue(store, 3)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=60000))
    head = await store.claim_next_fifo(DEST)
    real_claim = store.claim_next_fifo

    async def _claim_then_halt(name: str, *args: Any, **kwargs: Any) -> Any:
        got = await real_claim(name, *args, **kwargs)
        runner._log_write_stopped = True  # what both halt sites set
        return got

    monkeypatch.setattr(store, "claim_next_fifo", _claim_then_halt)
    outcome, park_until = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert rec.sent == []  # no unlogged egress
    assert outcome is wiring_runner._ItemOutcome.PROCESSED and park_until is not None
    assert await _states(store, mids) == [QUEUED] * 3
    assert await _attempts(store, mids) == [0, 0, 0]
    assert await real_claim(DEST) is None  # rescheduled: the head is not due yet


async def test_the_batch_head_is_read_off_the_event_loop(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The head member's read for the BHS control id runs in a worker thread, not on the event
    loop, so a large member cannot stall every other lane while it is read."""
    import threading

    await _enqueue(store, 2)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    loop_thread = threading.get_ident()
    read_threads: list[int] = []
    real_read = wiring_runner.head_control_id

    def _recording_read(text: str) -> str | None:
        read_threads.append(threading.get_ident())
        return real_read(text)

    monkeypatch.setattr(wiring_runner, "head_control_id", _recording_read)
    head = await store.claim_next_fifo(DEST)
    await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert len(rec.sent) == 1  # the control: the batch did go out, so the head was read
    assert read_threads and loop_thread not in read_threads


async def test_a_pause_that_lands_while_the_envelope_is_framed_sends_nothing(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pause lands after the window has closed, while the envelope is being framed, which is an
    await in a thread. The gate right before the send stops it, and every member goes back unsent."""
    mids = await _enqueue(store, 3)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    real_encode = wiring_runner.encode_batch
    framed: list[int] = []

    def _encode_then_pause(*args: Any, **kwargs: Any) -> str:
        framed.append(1)
        runner._outbound_paused.add(DEST)  # the operator pause lands mid-framing
        return real_encode(*args, **kwargs)

    monkeypatch.setattr(wiring_runner, "encode_batch", _encode_then_pause)
    head = await store.claim_next_fifo(DEST)
    outcome, park_until = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert framed == [1]  # the control: the window closed and framing really ran
    assert rec.sent == []
    assert outcome is wiring_runner._ItemOutcome.PROCESSED and park_until is not None
    assert await _states(store, mids) == [QUEUED] * 3
    assert await _attempts(store, mids) == [0, 0, 0]


async def test_a_pause_that_lands_before_every_member_is_refused_writes_no_refusal(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every member holds a frame byte, so none survives to an envelope, and the pause lands while
    they hydrate. The members go back for a re-run to refuse rather than being dead-lettered under
    the pause, as they would be had one member survived. The control is the frame-byte test above:
    unpaused, the same bodies are dead-lettered."""
    bodies = [_msg(n).replace("DOE", "DOE" + chr(0x0B)) for n in (1, 2)]
    mids = await _enqueue_bodies(store, bodies)
    runner = _runner(store)
    rec = MllpRecorder(DEST)
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    real_hydrate = runner._hydrate_payload

    async def _hydrate_then_pause(payload: str, message_id: str) -> str:
        runner._outbound_paused.add(DEST)  # the operator pause lands while the members hydrate
        return await real_hydrate(payload, message_id)

    monkeypatch.setattr(runner, "_hydrate_payload", _hydrate_then_pause)
    await run_one_batch(runner, DEST)
    assert rec.sent == []
    assert await _states(store, mids) == [QUEUED, QUEUED]  # handed back, not dead-lettered


# --- the pre-send gate on a demoted node: release and STOP, never send or dead-letter -------------


def _demote(runner: RegistryRunner, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner._coordinator, "is_leader", lambda: False)


async def test_a_demotion_and_a_pause_while_the_envelope_is_framed_send_nothing(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Leadership is lost and a pause lands while the envelope is framed, after the leadership
    check. The gate right before the send refuses on the pause whoever leads: the demoted node
    releases every member and STOPs the lane for the new leader, as its leadership check does.
    Before the repair that gate also asked for leadership, so a demoted node sent the envelope
    past the pause."""
    mids = await _enqueue(store, 3)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    real_encode = wiring_runner.encode_batch
    framed: list[int] = []

    def _encode_then_demote_and_pause(*args: Any, **kwargs: Any) -> str:
        framed.append(1)
        runner._outbound_paused.add(DEST)
        _demote(runner, monkeypatch)
        return real_encode(*args, **kwargs)

    monkeypatch.setattr(wiring_runner, "encode_batch", _encode_then_demote_and_pause)
    head = await store.claim_next_fifo(DEST)
    outcome, park_until = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert framed == [1]  # the control: the leadership check passed and framing really ran
    assert rec.sent == []  # no egress from a demoted node past the pause
    assert outcome is wiring_runner._ItemOutcome.STOPPED and park_until is None
    assert await _states(store, mids) == [QUEUED] * 3  # released for the new leader
    assert await _attempts(store, mids) == [0, 0, 0]


async def test_a_demotion_alone_while_the_envelope_is_framed_sends_nothing(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Leadership is lost while the envelope is framed, with no pause and no halt. The gate right
    before the send asks for leadership too, so a stale ex-leader sends nothing and releases every
    member for the new leader."""
    mids = await _enqueue(store, 3)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    real_encode = wiring_runner.encode_batch

    def _encode_then_demote(*args: Any, **kwargs: Any) -> str:
        _demote(runner, monkeypatch)
        return real_encode(*args, **kwargs)

    monkeypatch.setattr(wiring_runner, "encode_batch", _encode_then_demote)
    head = await store.claim_next_fifo(DEST)
    outcome, _ = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert rec.sent == []
    assert outcome is wiring_runner._ItemOutcome.STOPPED
    assert await _states(store, mids) == [QUEUED] * 3
    assert await _attempts(store, mids) == [0, 0, 0]


async def test_a_demoted_node_with_no_connector_spends_no_attempt_on_a_batch(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A demoted node whose lane has no connector, with no pause and no halt. The leadership check
    comes before the missing-connector arm, so the members are released and the lane STOPs rather
    than every member being charged a failed attempt."""
    mids = await _enqueue(store, 2)
    runner = _runner(store)
    _wire_batch(runner, _Recorder(), BatchConfig(max_count=5, max_wait_ms=1))
    del runner._destinations[DEST]
    _demote(runner, monkeypatch)
    head = await store.claim_next_fifo(DEST)
    outcome, _ = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert outcome is wiring_runner._ItemOutcome.STOPPED
    assert await _attempts(store, mids) == [0, 0]


async def test_a_demotion_and_a_pause_before_every_member_is_refused_writes_no_refusal(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every member holds a frame byte, and leadership is lost with a pause while they hydrate.
    No refusal is written under the pause: the members are released for the new leader and the
    lane STOPs. Before the repair a demoted node dead-lettered them."""
    bodies = [_msg(n).replace("DOE", "DOE" + chr(0x0B)) for n in (1, 2)]
    mids = await _enqueue_bodies(store, bodies)
    runner = _runner(store)
    rec = MllpRecorder(DEST)
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=1))
    real_hydrate = runner._hydrate_payload

    async def _hydrate_then_demote_and_pause(payload: str, message_id: str) -> str:
        runner._outbound_paused.add(DEST)
        _demote(runner, monkeypatch)
        return await real_hydrate(payload, message_id)

    monkeypatch.setattr(runner, "_hydrate_payload", _hydrate_then_demote_and_pause)
    head = await store.claim_next_fifo(DEST)
    try:
        outcome, _ = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    finally:
        await rec.aclose()
    assert rec.sent == []
    assert outcome is wiring_runner._ItemOutcome.STOPPED
    assert await _states(store, mids) == [QUEUED, QUEUED]  # released, not dead-lettered
    assert await _attempts(store, mids) == [0, 0]


async def test_a_halt_mid_window_on_a_demoted_node_with_no_connector_spends_no_attempt(
    store: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The halt and a demotion land inside the window of a lane with no connector. The gate after
    the window releases every member and STOPs the lane. Before the repair it let a demoted node
    through to the missing-connector arm, which charged each member a failed attempt."""
    mids = await _enqueue(store, 3)
    runner = _runner(store)
    rec = _Recorder()
    _wire_batch(runner, rec, BatchConfig(max_count=5, max_wait_ms=60000))
    del runner._destinations[DEST]
    head = await store.claim_next_fifo(DEST)
    real_claim = store.claim_next_fifo

    async def _claim_then_halt_and_demote(name: str, *args: Any, **kwargs: Any) -> Any:
        got = await real_claim(name, *args, **kwargs)
        runner._log_write_stopped = True
        _demote(runner, monkeypatch)
        return got

    monkeypatch.setattr(store, "claim_next_fifo", _claim_then_halt_and_demote)
    outcome, _ = await runner._process_delivery_batch(DEST, head, runner._batch[DEST])
    assert outcome is wiring_runner._ItemOutcome.STOPPED
    assert await _states(store, mids) == [QUEUED] * 3
    assert await _attempts(store, mids) == [0, 0, 0]
