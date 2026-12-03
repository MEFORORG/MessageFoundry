# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The pooled-mode per-stage runner — ``StageDispatcher`` (ADR 0066 §4).

One dispatcher per stage replaces the per-inbound router/transform + per-outbound delivery workers
when ``[pipeline].claim_mode = pooled``. It multiplexes *many* lanes onto a small pool of **claimer**
tasks (default one) that batch-claim contiguous head-prefixes across lanes in a single
:meth:`~messagefoundry.store.base.QueueStore.claim_fifo_heads` round-trip, a clock-driven **sweep**
that is the bounded at-least-once backstop, and an ephemeral per-lane **serializer** task that
processes each claimed prefix strictly oldest-first. Correctness rests on a small per-lane **state
machine** (this module) that permits *at most one* outstanding claim-or-processing episode per lane —
so per-lane FIFO holds by construction and the pooled claimer is every lane's single logical consumer,
time-multiplexed (ADR 0066 §4.5 / §7). This is the FIFO guard leaving the SQL layer and becoming
application code, so the machine is deliberately small, exhaustively unit-tested, and guarded by a
``busy_violations`` tripwire.

**WIRED and DEFAULT (corrected 2026-07-13).** This module's original header said "unwired in this PR
(ADR 0066 PR3) ... imported only by its tests" — that is long stale and materially understates the
blast radius of a change here: ``[pipeline].claim_mode`` now defaults to ``pooled``
(``wiring_runner:513``) and ``RegistryRunner`` constructs ONE dispatcher PER STAGE (ingress / routed /
outbound / response). The dispatcher still depends only on injected callables/values (a store, a
``process_item`` body-callable, a ``lane_provider``, plain knobs) — never on ``RegistryRunner`` — which
keeps this module free of an import cycle and makes the wiring a typed constructor contract rather than
a coupling.

**Supervision (BACKLOG #1609).** A claimer or sweep task that dies with an exception while running is
respawned in place on the same partition, as the per_lane supervisors respawn their workers. The
replacement first releases the rows its predecessor had claimed but not dispatched, so it cannot deliver
a lane's next row ahead of a stranded head. Repeated deaths back off, and a claimer death stays visible
in :attr:`StageDispatcher.claimer_faults`, which the runner reports as a degraded stage. A lane whose
own dispatch keeps killing the claimer is STOPPED after ``infra_fault_stop_after`` deaths in a row
(BACKLOG #2074), so the rest of its partition drains again.

**Concurrency discipline.** All dispatcher state is mutated **only on the event loop, never under a
lock** (mirroring the runner's ``_lane_events`` / ``EmptyClaimCounters``): every transition is
synchronous except a claimer's single ``await claim_fifo_heads`` (plus, only on a supervisor respawn,
its opening backoff sleep and ``await release_claimed`` in ``_adopt_abandoned``) and a serializer's
``await process_item`` / ``await release_claimed``. A state read must never be separated from its mutation by an
``await`` — the conservation law (``slots_free + processing_lanes + reserved == max_processing_lanes``)
and the ``busy_violations`` counter assert this holds.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import time
from collections import deque
from collections.abc import Awaitable, Callable, Coroutine, Iterable
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from typing import Protocol

from messagefoundry.log_backoff import CONSECUTIVE, IN_THIS_RUN, FailureRun
from messagefoundry.pipeline.alerts import AlertSink, LoggingAlertSink
from messagefoundry.pipeline.phase_timing import (
    _DELIVERY_PHASE_EMIT_INTERVAL,  # the ONE definition of this package's log-throttle window
    ClaimPhaseTiming,
    LaneEpisodeTiming,
    delivery_phase_timing_enabled,
    lane_episode_timing_enabled,
)
from messagefoundry.store import ClaimedHeads, OutboxItem, QueueStore, Stage
from messagefoundry.store.queue_tag import QueueOpenFault

log = logging.getLogger(__name__)

# Per-lane re-arm delay after an UNEXPECTED serializer exception — parity with the runner's worker
# backoff (wiring_runner._WORKER_ERROR_BACKOFF_SECONDS). Only the faulting lane pauses; siblings and
# the claimer are untouched.
_LANE_ERROR_BACKOFF_SECONDS = 1.0

# BACKLOG #1611: a serializer whose re-pend of its claimed rows failed retries it on a doubling
# backoff from _LANE_ERROR_BACKOFF_SECONDS, capped here, holding its lane meanwhile.
_REPEND_RETRY_CAP_SECONDS = 30.0
# Claimer store-error backoff: the whole chunk's lanes return to READY and this claimer's partition
# pauses ~this long (chunk-scoped; raise K to shrink the blast radius). ADR 0066 §11 item 1.
_CLAIM_ERROR_BACKOFF_SECONDS = 1.0
# BACKLOG #1844: what a claimer's claim run counts. Not "consecutive": a claim that returns on a lock
# timeout (#1270) does not close the run, so the run can span claims that returned.
_CLAIM_RUN_COUNT = IN_THIS_RUN
# BACKLOG #1609: claimer/sweep respawn pacing. The FIRST respawn is immediate, matching the per_lane
# worker supervisors (wiring_runner._on_worker_done). A replacement that dies again before it has run
# cleanly (iterated, then kept running) for _RESPAWN_STABLE_SECONDS waits base * 2**(streak - 1),
# capped, so a fault that kills every replacement at once backs off instead of spinning. The window is
# measured from the first healthy iteration, never from the spawn, so a capped wait cannot pass it.
_RESPAWN_BACKOFF_BASE_SECONDS = 0.5
_RESPAWN_BACKOFF_CAP_SECONDS = 30.0
_RESPAWN_STABLE_SECONDS = 30.0


def _capped_backoff(base: float, exp: int, cap: float) -> float:
    """``base * 2**exp`` capped at ``cap``. The exponent is clamped to 0..20 so a never-resetting
    streak cannot blow up ``2**exp``; ``float(...)`` pins the type, because ``int ** (variable int)``
    is typed Any by mypy (the negative-exponent overload)."""
    return min(float(base * (2 ** min(max(exp, 0), 20))), cap)


class RependWithoutFault(Exception):  # noqa: N818 - a marker mixin, not an error of its own
    """A mixin for an exception a per-item body raises to hand its row back when nothing failed,
    such as a sandbox refusal a reload overtook (BACKLOG #6830). :meth:`StageDispatcher._drain_lane`
    treats it exactly as a T17 infra fault, escalating backoff and infra-fault STOP bound included,
    so a condition that keeps raising it still stops the lane; only its line differs: INFO, with
    no traceback."""


class RependSuperseded(Exception):  # noqa: N818 - a marker, raised from the body's own fault
    """Raised by a per-item body whose own hold on rows of this claim ended ``SUPERSEDED`` (BACKLOG
    #5723, round-5 finding 1) because the store's lease guard refused its write, so another lease
    leads and this node may send no further write for the claim. Never raised for a hold that
    ends ``SUPERSEDED`` with no such refusal (this node leading again under a newer lease).
    :meth:`StageDispatcher._run_lane` then sends neither the head's re-pend nor the tail's
    release; the rows stay in flight for the leading node's recovery. The body's own fault is its
    ``__cause__``. The lane parks on a T17 backoff, but the end is not counted toward the
    infra-fault STOP bound, since a lease change says nothing about the lane's health."""


class HoldResult(Enum):
    """How a hold on a failed re-pend of claimed rows ended (BACKLOG #1611): the pooled
    :meth:`StageDispatcher._land_while_holding` and the per-lane
    ``RegistryRunner._repend_claimed_on_fault``. Only ``STOPPED`` is a teardown, after which the
    caller returns. Every other end sends no further retry of that write, leaves its rows
    INFLIGHT, and lets the caller go on as it did before step 2 after its one failed write: a
    per-lane worker loops, a pooled serializer runs its terminal transition, after at most one
    tail release (``_run_lane`` says when). ``RegistryRunner._repend_claimed_on_fault`` names
    at least one caller that differs. A pooled lane records the rows an ``ABANDONED`` or
    ``EXHAUSTED`` end left, and re-pends them before it next claims (:class:`_Stranded`)."""

    LANDED = auto()  # the write landed
    STOPPED = auto()  # the engine is stopping: the rows stay INFLIGHT for the next start
    ABANDONED = auto()  # the lane is paused, at least by an operator or the #122 log halt
    SUPERSEDED = auto()  # another node may have led since the fault, so the rows may be its own
    EXHAUSTED = auto()  # infra_fault_policy = stop, at infra_fault_stop_after failures


@dataclass(frozen=True)
class RependFence:
    """The leadership a held re-pend's RETRIES are gated on (BACKLOG #1611). The first write is
    always sent (ADR 0157 C1), except the pooled head's after a body raised
    :class:`RependSuperseded` (BACKLOG #5723); a retry only while this node leads under the lease
    it claimed the rows under. Callers :meth:`capture` that lease before the claim's work runs, so
    a flap during that work, or during a hung first write, is seen.

    The epoch bumps only when the lease changes owner, so a node that regains the lease after
    another node led holds a newer one, and that node may have claimed these rows meanwhile:
    ``reschedule_claimed`` is fenced only by ``status='inflight'``, so a retry would re-pend the
    successor's claim, a duplicate send. :meth:`superseded` reads that. A node that was not the
    leader at the capture cannot tell who led since, so it never retries after regaining the lease.
    A ``None`` epoch while leading (``NullCoordinator``) keeps no fence. That is safe for a single
    node; engine shards also run it, and a lane whose owning shard changes on a reload while a
    hold runs is not fenced here either.

    What is left is the window between the check and the write, a flap inside one store round
    trip. A store-level owner or epoch fence on ``reschedule_claimed`` is the full fix; it is not
    filed yet."""

    is_leader: Callable[[], bool]
    current_epoch: Callable[[], int | None]
    leading: bool
    epoch: int | None

    @classmethod
    def capture(
        cls, is_leader: Callable[[], bool], current_epoch: Callable[[], int | None]
    ) -> RependFence:
        leading = is_leader()
        return cls(is_leader, current_epoch, leading, current_epoch() if leading else None)

    def superseded(self) -> bool:
        """Whether, leading now, this node may lead under a lease other than the one it held at
        the fault."""
        return not self.leading or (self.epoch is not None and self.current_epoch() != self.epoch)

    def moved(self) -> bool:
        """Whether another lease than the captured one is held now: proof another node led, where
        :meth:`superseded` also counts a demotion that no successor may have followed yet."""
        if self.epoch is None:
            return False
        now = self.current_epoch()
        return now is not None and now != self.epoch

    def may_write(self) -> bool:
        """Whether a write sent now, after the first, is fenced as above."""
        return self.is_leader() and not self.superseded()


async def wait_to_retry(
    delay: float,
    *,
    poll: float,
    sleep: Callable[[float], Awaitable[bool]],
    fence: RependFence,
    abandon: Callable[[], bool] | None,
    not_leader: Callable[[], object],
) -> HoldResult | None:
    """Wait out one backoff of a held re-pend, then return None to send the retry, or how the
    hold ends (BACKLOG #1611). ``sleep`` returns True on a stop. With an ``abandon`` predicate the
    backoff is slept in ``poll`` steps, reading it after each, so a pause ends the hold within
    about ``poll`` rather than after a backoff of up to 30 s. Not the leader, the hold waits on
    in ``poll`` steps and calls ``not_leader`` once, to log it; leading again, the fence decides."""
    warned = False
    while True:
        left = delay
        while True:
            step = min(left, poll) if abandon is not None else left
            if await sleep(step):
                return HoldResult.STOPPED
            if abandon is not None and abandon():
                return HoldResult.ABANDONED
            left -= step
            if left <= 0:
                break
        if fence.is_leader():
            return HoldResult.SUPERSEDED if fence.superseded() else None
        if not warned:
            not_leader()
            warned = True
        delay = poll


class LaneResultKind(Enum):
    """How the injected ``process_item`` body resolved one claimed row — the pooled analog of the
    per_lane loop's control flow, carrying the park deadline the ``_ItemOutcome`` two-member enum
    deliberately cannot (wiring_runner ``_ItemOutcome`` docstring)."""

    # terminal for this pass (handed off / delivered / dead-lettered) — advance to the next item.
    RESOLVED = auto()
    # re-pended with backoff by the body (see LaneItemResult for which primitive) — PARK until retry_until.
    RETRY = auto()
    # the lane must halt (a STOP internal-error policy / missing-inbound exit) — STOP the lane.
    STOP = auto()


@dataclass(frozen=True)
class LaneItemResult:
    """The dispatcher's input contract (ADR 0066 §4.5). The body owns the *head's* terminal store write
    per outcome BEFORE returning — RETRY: it has returned the head to PENDING with a future
    ``next_attempt_at``, which it passes back as ``retry_until``; RESOLVED: it has marked the head done
    / dead-lettered; STOP: it has ``mark_failed``'d (or left) the head per policy. The dispatcher only
    handles the unprocessed *tail* (``release_claimed``) and the lane state transition.

    **RETRY has TWO producers and they differ in whether a retry is SPENT.** ``mark_failed`` spends one
    and its additive backoff can eventually write terminal DEAD under a finite ``max_attempts``;
    ``reschedule_claimed`` (the ADR 0070 fix A machinery-fault primitive, which ADR 0189's delivery
    halt gate reuses) undoes the claim's ``attempts`` increment and spends none. The dispatcher reads
    ``retry_until`` only as a park deadline and cannot tell them apart, so a body may return either —
    but a caller reasoning about the poison ceiling must ask which one ran.

    ``hand_back`` marks a RETRY that hands back a head the lane never ran, because a claim gate shut
    after the claim (the #122 log-write halt, BACKLOG #5704). It is neither a fault nor a sign the
    lane is healthy, so at a zero-progress head it leaves the infra-fault streak and the
    ``lane_stuck`` latch as they were rather than resetting them."""

    kind: LaneResultKind
    retry_until: float | None = None
    hand_back: bool = False

    def __post_init__(self) -> None:
        # retry_until is meaningful iff RETRY (the park deadline). Guard the contract so a mis-built
        # result fails loudly in tests rather than silently parking forever / not at all.
        if (self.kind is LaneResultKind.RETRY) != (self.retry_until is not None):
            raise ValueError("retry_until must be set iff kind is RETRY")
        if self.hand_back and self.kind is not LaneResultKind.RETRY:
            raise ValueError("hand_back is meaningful only on a RETRY")


class _LanePhase(Enum):
    """The per-lane phase. A slot is held by CLAIMING (reserved) and PROCESSING (consumed); never by
    IDLE / READY / PARKED / STOPPED / PAUSED (those hold zero decrypted bodies)."""

    IDLE = auto()  # no work known; not queued
    READY = auto()  # queued on its claimer's ready-deque, awaiting a claim
    CLAIMING = auto()  # in the current claim_fifo_heads batch (slot reserved)
    PROCESSING = auto()  # a live serializer is draining its claimed prefix (slot consumed)
    PARKED = auto()  # head backing off until park_until; unpark by timer / sweep-due / notify_work
    # (or claim-gated, ``_LaneState.gated``: no timer unparks it, only release_gated / notify_work)
    # Deliberately halted; re-armed by reload / notify_work or an operator resume_lane (#5700).
    STOPPED = auto()
    # Operator PAUSE (connection controls): delivery halted by an operator; queued rows RETAINED PENDING.
    # A NEW distinct phase — NOT STOPPED, which notify_work/reload deliberately resurrect and which means
    # content-STOP. PAUSED is reload-surviving: only pause_lane's counterpart resume_lane re-arms it; a
    # /config/reload or DR broadcast must never bring a deliberately-paused lane back (see notify_work).
    PAUSED = auto()


@dataclass(frozen=True)
class _Stranded:
    """Claimed rows a pooled serializer's hold left INFLIGHT at a pause (``ABANDONED``) or the
    stop policy's bound (``EXHAUSTED``), with the lane still running (BACKLOG #5744). The claim
    reads PENDING rows only, so a later claim of this lane would take the next row past them; the
    lane's next chunk assembly re-pends them first (:meth:`StageDispatcher._repend_stranded`).

    ``head`` is the T17 head and the date its re-pend was sent with; ``tail`` the rows to release.
    ``fence`` is the lease they were claimed under. A hold that ended on a moved lease
    (``SUPERSEDED``) makes no record. A tail the fence skipped beside a recorded head is recorded,
    whatever the lease, so the write fence is the episode's own check: a record's writes are sent
    only while this node leads under ``fence`` (:class:`RependFence` names the window that leaves),
    kept unwritten while it does not lead, and dropped
    unwritten once it leads under another lease, because another node may hold those rows. It is
    dropped unwritten too once this engine no longer owns the lane (a reload moved it to another
    engine shard or removed it), and a stop, a demotion's included, drops every record with the
    rest of the lane state; each drop logs a WARNING."""

    head: tuple[str, float] | None
    tail: tuple[str, ...]
    fence: RependFence


# The hold ends that leave this node's own rows in flight with the lane still running.
_RECORDED_ENDS = frozenset({HoldResult.ABANDONED, HoldResult.EXHAUSTED})


@dataclass
class _LaneState:
    phase: _LanePhase = _LanePhase.IDLE
    # "a wake landed while this lane could not claim-me-now; re-arm at the end of the episode." Set by
    # mark_ready in CLAIMING/PROCESSING/PARKED/STOPPED; cleared on entry to READY and CLAIMING. A
    # no-op/harmless in IDLE/READY (nothing reads it there).
    dirty: bool = False
    # Whether the wake(s) that set ``dirty`` included a PRODUCER wake (sticky-OR) vs only the clock-driven
    # sweep. The dirty re-arm (T14) passes this as ``ready_woken`` so a sweep-only dirty stays
    # sweep-sourced — otherwise a sweep racing a serializer would flip a backlog-draining lane to
    # wake-sourced and silently defeat T13b's greedy drain. Meaningful only while ``dirty`` is True.
    dirty_woken: bool = False
    park_until: float | None = None
    # D5: how this lane was last made READY (a producer wake vs the clock-driven sweep), so an EMPTY
    # claim is attributed to the right EmptyClaimCounters bucket (wake-fanout vs idle-poll).
    ready_woken: bool = True
    # ADR 0070 fix B: consecutive zero-progress (i==0) T17 infra faults for this lane. Incremented on
    # each such fault, reset to 0 on clean drain / forward-progress-or-non-infra RETRY / the STOPPED→
    # READY notify_work or resume_lane resume (NEVER on a PARKED park-timer/sweep unpark — the sharp
    # edge, §3). A zero-progress hand-back RETRY (LaneItemResult.hand_back, BACKLOG #5704) leaves it
    # unchanged. Reaches
    # infra_fault_stop_after → STOP (stop policy). In-memory only; intentionally lost on restart.
    infra_error_streak: int = 0
    # ADR 0070 retry_forever: True once the throttled lane_stuck alert has fired for the current stuck
    # episode (so it fires once per horizon crossing, not per fault). Cleared alongside the streak.
    lane_stuck_alerted: bool = False
    # Connection controls: an operator pause_lane landed while the lane was mid-episode
    # (CLAIMING/PROCESSING) and so could not go PAUSED immediately (a slot is reserved / a serializer is
    # draining its <=1 in-flight head). Set here; the terminal transition (PROCESSING) or the next empty
    # claim (CLAIMING) routes the now-quiesced lane to PAUSED and fires on_lane_paused — letting the head
    # finish first (COOPERATIVE, never a task.cancel). Meaningful only in CLAIMING/PROCESSING.
    pause_pending: bool = False
    # S_lane (STEP 4 ARM 1, bench-gated): perf_counter_ns stamped when this lane's slot is RESERVED (the
    # READY→CLAIMING transition, where _slots_free decrements) and read back at the slot's RELEASE. 0 ==
    # "no open episode" — the SELF-GUARD: _release_slot() silently CLAMPS an over-release rather than
    # raising, so a leaked/duplicated stamp would produce no runtime signal at all. Booking only a
    # non-zero stamp, and zeroing it at EVERY release site, degrades any such bug to a DROPPED sample
    # rather than a double-book or a poisoned mean. A field on this already-per-lane dataclass (never a
    # new lane→start_ns dict): zero allocation per episode, zero growth with message volume.
    episode_start_ns: int = 0
    # BACKLOG #2075: this lane holds one of the stage's processing slots. Paired by
    # _reserve_lane_slot / _release_lane_slot; why the phase cannot say this is at the release.
    slot_held: bool = False
    # BACKLOG #5704: PARKED because ``may_claim`` refused the lane (the #122 log-write claim gate), not
    # because a head is backing off. The park arms no timer and touches no row; the sweep, and a
    # timer the sweep arms for a head not yet due, leave it parked, and only release_gated or
    # notify_work unparks it. Cleared by _unpark.
    gated: bool = False
    # BACKLOG #2074: consecutive claimer deaths raised while this lane was being dispatched. Reset
    # by a serializer handoff, by the stop itself and by every re-arm; see _stop_claimer_killer.
    claimer_deaths: int = 0
    # BACKLOG #5704: while the lane is STOPPED, whether the STOP that set it left claimed rows whose
    # re-pend did not land, so they are still in flight. _to_stopped writes it on every STOP, and
    # _run_lane's RETRY branch and _repend_stranded's bound also write it before _apply_retry,
    # which passes it to a T17 STOP;
    # so on a lane that is not STOPPED it can hold a stale value. Read by _apply_retry, for that
    # T17 STOP, and by StageDispatcher.stopped_holding_rows, which checks the phase.
    unlanded: bool = False
    # BACKLOG #5744: rows a hold left in flight that this lane re-pends before its next claim.
    stranded: _Stranded | None = None
    # Consecutive re-pend episodes of that record that sent nothing and parked, for their backoff
    # and to log a lease-read fault once. Reset when the record clears.
    stranded_waits: int = 0
    # BACKLOG #5704: this lane's run of pre-claim gate faults (_lane_may_claim), so a gate that keeps
    # raising for it logs on a backoff (BACKLOG #1844). One run per lane, because each lane asks the
    # gate and re-asks on its own timer: a run shared across lanes let one lane's answer close a run
    # another lane's fault opened. The runner's gate (_may_claim_internal) reads mostly shared state,
    # so a fault every lane hits logs once per lane at each backoff step. stop() closes an open one.
    gate_faults: FailureRun = field(default_factory=FailureRun)


@dataclass
class _Claimer:
    """One claimer partition: a ready-deque (FIFO fairness across lanes) + a companion membership set
    for O(1) coalescing (never enqueue a lane twice) + a wake Event. ``task`` is filled at start(), and
    replaced in place when the supervisor respawns a dead claimer (BACKLOG #1609); the partition's
    deque and Event outlive any one task.

    ``abandoned`` and ``orphan_ids`` hand a dead task's interrupted round-trip to its replacement: the
    lanes it had reserved but not dispatched (held CLAIMING, slot still reserved) and the rows it had
    claimed for them (INFLIGHT). ``_claim_and_dispatch`` records both before it re-raises; the
    replacement releases the rows and only then re-readies the lanes (:meth:`_adopt_abandoned`)."""

    # The partition's task name, ``claimer-<index>``: every log line about its runs carries it, so
    # K>1 claimers' interleaved counts and closing lines can be told apart (#1844).
    name: str
    ready: deque[str] = field(default_factory=deque)
    ready_set: set[str] = field(default_factory=set)
    event: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[None] | None = None
    abandoned: list[str] = field(default_factory=list)
    orphan_ids: list[str] = field(default_factory=list)
    # BACKLOG #1844: this claimer's run of failed claims, so a store outage logs on a backoff rather
    # than a traceback per _CLAIM_ERROR_BACKOFF_SECONDS. Per claimer, because each retries on its own.
    faults: FailureRun = field(default_factory=FailureRun)
    # The same for a replacement's retried release of its predecessor's rows (_adopt_abandoned).
    # On the partition, not local to that call, so stop() can close a run its cancel interrupted.
    release_faults: FailureRun = field(default_factory=FailureRun)


@dataclass
class _Supervised:
    """Supervision record for one claimer or sweep task (BACKLOG #1609). Created at its first death;
    a task that never died has none, which keeps the per-iteration health check a failed dict get."""

    is_claimer: bool
    streak: int = (
        0  # consecutive deaths not separated by _RESPAWN_STABLE_SECONDS of healthy running
    )
    healthy_since: float | None = None  # when the current replacement was first seen iterating
    fault: str | None = None  # why it is down; None once recovered


@dataclass(frozen=True)
class _LaneOutcome:
    """Internal: how a serializer's whole prefix resolved, computed inside the task, applied
    synchronously after the (async) tail release so the final state transition is atomic on the loop."""

    kind: LaneResultKind | None  # None == every item RESOLVED (clean lane_done)
    park_until: float | None = None
    # ADR 0070 fix B: True ONLY when set by the :540 T17 machinery except-branch (a store/handoff/infra
    # fault) — the per-item body RETRY (:534) and every content STOP/dead-letter path stay False. This
    # is the single discriminator that drives the infra-fault streak; a wrong True here would let a
    # content poison trip the STOP-the-lane bound (sharp edge §2).
    is_infra_fault: bool = False
    # (i > 0): the prefix made forward progress (>=1 item RESOLVED) before the fault, so this is NOT a
    # head-of-line-blocked zero-progress fault — it resets the streak rather than accruing it.
    made_progress: bool = False
    # LaneItemResult.hand_back, carried to _apply_retry (BACKLOG #5704).
    hand_back: bool = False
    # The body raised RependSuperseded: _run_lane sends no write for this claim (BACKLOG #5723).
    superseded: bool = False


# Timer scheduler seam (injectable for deterministic tests). Mirrors loop.call_later's shape.
_CallLater = Callable[[float, Callable[[], object]], asyncio.TimerHandle]
# The body-callable the serializer invokes per claimed row (PR4 binds the real _process_*_item).
_ProcessItem = Callable[[str, OutboxItem], Awaitable[LaneItemResult]]


class _EmptyClaimObserver(Protocol):
    """The empty-claim accounting sink the dispatcher delegates to (ADR 0066 PR4, B11 split). PR4
    injects the runner's ``EmptyClaimCounters`` here so a dispatcher empty claim lands in the SAME
    ``/stats`` counters the per_lane workers feed — a **structural** contract (the two record_*
    methods only), so the dispatcher never imports ``EmptyClaimCounters`` (no PR4 import cycle). When
    ``None`` is passed the dispatcher uses a private :class:`_LocalEmptyCounter`, so PR3 stays
    self-contained."""

    def record_empty(self, *, woken: bool) -> None: ...

    def record_claim_lock_timeout(self) -> None: ...

    def record_claim_head_skips(self, lanes: int) -> None: ...


@dataclass
class _LocalEmptyCounter:
    """The private default empty-claim counter when no ``empty_counter`` is injected (PR3 / tests) —
    the same (total, wake_fanout, idle_poll) split the runner's ``EmptyClaimCounters`` exposes, so the
    :attr:`StageDispatcher.empty_claims` accessor works identically either way."""

    total: int = 0
    idle_poll: int = 0
    wake_fanout: int = 0
    #: BACKLOG #1270. Claim ROUND-TRIPS the store aborted on a lock timeout. A DIFFERENT UNIT from the
    #: three above, which count lanes — one aborted 256-lane chunk is 256 there and 1 here, so the two
    #: are not a part and a whole and must never be divided.
    claim_lock_timeouts: int = 0
    #: BACKLOG #1270. LANES whose due head the store's claim skipped past a lock (see
    #: ``ClaimedHeads.head_skipped``). Counts lanes, like the three above: it names a CAUSE for
    #: EMPTY lanes, and is not a separate event to add to them.
    claim_head_skips: int = 0

    def record_empty(self, *, woken: bool) -> None:
        self.total += 1
        if woken:
            self.wake_fanout += 1
        else:
            self.idle_poll += 1

    def record_claim_lock_timeout(self) -> None:
        self.claim_lock_timeouts += 1

    def record_claim_head_skips(self, lanes: int) -> None:
        self.claim_head_skips += lanes


@dataclass
class _WindowedCount:
    """A count booked per event and reported at most once per window (BACKLOG #1270's log throttle).

    BOOKING AND REPORTING ARE SEPARATE STEPS, and :meth:`take` runs on EVERY claim round-trip, not
    only on one that booked. Gated behind the booking, the printed number was not the window's number
    in either direction: a burst's suppressed events were flushed by nothing, and the next isolated
    event inherited a total from a window long closed. An EMPTY window returns WITHOUT stamping the
    clock (the rule ``LaneEpisodeTiming.maybe_emit`` states in full): stamping a nothing-to-say tick
    would throttle the next real event for a whole window and consume the ``-inf`` start, which is
    what lets the FIRST event of a process report at once."""

    last_emit: float = float("-inf")
    pending: int = 0

    def book(self, n: int = 1) -> None:
        self.pending += n

    def take(self, now: float) -> int:
        """The window's total when it is due to report (resetting it), else 0."""
        if not self.pending or now - self.last_emit < _DELIVERY_PHASE_EMIT_INTERVAL:
            return 0
        n, self.pending, self.last_emit = self.pending, 0, now
        return n


def _fresh_open_fault(shared: QueueOpenFault) -> QueueOpenFault:
    """A new :class:`QueueOpenFault` with ``shared``'s text, constructed and never raised, so its
    ``__traceback__``, ``__cause__`` and ``__context__`` are all None and logging it reaches no
    frame, the dispatcher's included, whose items hold other rows' plaintext (BACKLOG #6706). The
    claim hands one fault object to every unopened row of a lane, so T17 logs a copy rather than
    ``shared`` itself: whatever chain or traceback ``shared`` may carry stays off the log."""
    return QueueOpenFault(*shared.args)


class StageDispatcher:
    """The pooled-mode runner for ONE stage. See the module docstring for the topology. Construct one
    per stage; call :meth:`mark_ready` from every producer (sync, await-free, ``Event.set()``-shaped),
    :meth:`notify_work` for recovery broadcasts, and :meth:`start` / :meth:`stop` for lifecycle."""

    def __init__(
        self,
        stage: Stage,
        store: QueueStore,
        *,
        process_item: _ProcessItem,
        lane_provider: Callable[[], set[str]],
        per_lane_limit: int,
        claimers_per_stage: int = 1,
        sweep_interval: float = 0.25,
        claim_lane_chunk: int = 200,
        max_processing_lanes: int = 256,
        sweep_page_limit: int = 4096,
        stop_event: asyncio.Event | None = None,
        alert_sink: AlertSink | None = None,
        on_lane_paused: Callable[[str], None] | None = None,
        on_lane_stopped: Callable[[str], None] | None = None,
        stop_rearmed: Callable[[str], bool] | None = None,
        empty_counter: _EmptyClaimObserver | None = None,
        clock: Callable[[], float] | None = None,
        call_later: _CallLater | None = None,
        infra_fault_policy: str = "stop",
        infra_fault_stop_after: int = 10,
        infra_fault_backoff_cap: float = 60.0,
        is_leader: Callable[[], bool] | None = None,
        current_epoch: Callable[[], int | None] | None = None,
        may_claim: Callable[[str], bool] | None = None,
    ) -> None:
        assert claimers_per_stage >= 1
        assert max_processing_lanes >= 1
        assert infra_fault_policy in ("stop", "retry_forever")
        assert infra_fault_stop_after >= 1
        assert infra_fault_backoff_cap > 0
        # claim_lane_chunk stays <= the SMALLEST backend claim clamp (SQLite _FIFO_HEADS_LANE_CHUNK=200;
        # SS/PG=500) so the store never silently drops clamped-off lanes (its "caller covers the
        # remainder" contract is honored by the deque holding the excess for the next claimer pass, not
        # by over-sending). PR4 may raise it per-backend once wired.
        assert claim_lane_chunk >= 1
        assert per_lane_limit >= 1
        self._stage = stage
        self._store = store
        self._process_item = process_item
        self._lane_provider = lane_provider
        # OUTBOUND/RESPONSE are hard-1 in the store (H2 atomicity); keep the caller's knob honest so the
        # claim's per-lane prefix and the serializer agree on batch size.
        self._per_lane_limit = 1 if stage in (Stage.OUTBOUND, Stage.RESPONSE) else per_lane_limit
        self._sweep_interval = sweep_interval
        self._claim_lane_chunk = claim_lane_chunk
        self._max_processing_lanes = max_processing_lanes
        self._sweep_page_limit = sweep_page_limit
        self._alert_sink: AlertSink = alert_sink or LoggingAlertSink()
        # Connection controls: fired (if set) whenever a lane REACHES the PAUSED phase — the runner wires
        # this to set its per-outbound quiescence Event, so 'stopped' means zero in-flight (not merely
        # pause-requested). None keeps PR3/tests self-contained.
        self._on_lane_paused = on_lane_paused
        # Fired (if set) when THIS dispatcher decides to STOP a lane: the ADR 0070 T17 infra-fault
        # bound or the #2074 claimer-death bound. No runner code sees those happen, so the runner wires
        # this to its operator hold and an active-window scheduler never re-arms them (BACKLOG #2072).
        # A T16 content STOP is not reported: its runner STOP site holds it, or not, itself.
        self._on_lane_stopped = on_lane_stopped
        # Asked (if set) as a T16 content STOP ends: True means the body's STOP is void because a
        # reload re-deployed what it stopped for while the episode ran, so the lane goes READY
        # instead (BACKLOG #5708). That reload's notify_work found the lane PROCESSING and only set
        # dirty, which a STOP does not read, and no wake or sweep re-arms a STOPPED lane. Not dirty
        # itself: a producer wake or the sweep sets it too, and a STOP the runner holds (the
        # internal-error policy) must outlive a broadcast that lands mid-episode (_broadcast_to).
        self._stop_rearmed = stop_rearmed
        self._clock: Callable[[], float] = clock or time.time
        self._call_later = call_later  # resolved to loop.call_later at start() when None
        # Pooled T17 (infra/machinery-fault) bound (ADR 0070 fix B). Policy "stop" STOPs a persistently
        # head-of-line-blocked lane after this many consecutive zero-progress infra faults; "retry_forever"
        # never STOPs (alert-only). The backoff cap bounds fix A's exponential head re-pend.
        self._infra_fault_policy = infra_fault_policy
        self._infra_fault_stop_after = infra_fault_stop_after
        self._infra_fault_backoff_cap = infra_fault_backoff_cap
        # Read by _run_lane's RependFence (BACKLOG #1611). None: a single node, always the leader,
        # with no epoch to fence on.
        self._is_leader: Callable[[], bool] = is_leader or (lambda: True)
        self._current_epoch: Callable[[], int | None] = current_epoch or (lambda: None)
        # The pre-claim gate (BACKLOG #5704). A lane it refuses parks at chunk assembly with NO claim
        # and NO row write, so a gate held for hours makes no claim or reschedule for that lane and
        # cannot reach the T17 infra-fault STOP while it is parked. Not no store I/O: the sweep
        # still reads the stage's lane heads every pass (list_fifo_lanes), the gated lane's
        # included. The runner lifts it with release_gated. None: every lane may claim.
        self._may_claim: Callable[[str], bool] = may_claim or (lambda _lane: True)

        self._states: dict[str, _LaneState] = {}
        self._claimers: list[_Claimer] = [
            _Claimer(name=self._task_name(i)) for i in range(claimers_per_stage)
        ]
        # Bench-gated phase timing (default OFF, read ONCE here — never per claim / per episode). The ONE
        # Two SEPARATE bench levers, deliberately.
        # * claim (MEFOR_DELIVERY_PHASE_TIMING): a claimer's loop is serial, so this stage's lanes are
        #   re-fed at most K times per claim round-trip; timing the round-trip makes that bound
        #   measurable instead of inferred.
        # * lane episode (MEFOR_PIPELINE_LANE_EPISODE_TIMING — S_lane, ARM 1): a lane is a single-server
        #   queue, so its max service rate is 1/S_lane, measured directly reserve→release (see
        #   phase_timing.LaneEpisodeTiming).
        #
        # S_lane does NOT ride the claim lever: the rig sets MEFOR_DELIVERY_PHASE_TIMING=1 on EVERY arm,
        # so sharing it would pin S_lane ON everywhere and make the one control that matters impossible —
        # an instrument-OFF rung at the same offered rate, proving this hot-path stamp did not move the
        # ceiling it exists to explain.
        self._claim_phase_timing = delivery_phase_timing_enabled()
        self._claim_phase_stats = ClaimPhaseTiming(logger=log)
        self._lane_episode_timing = lane_episode_timing_enabled()
        self._lane_episode_stats = LaneEpisodeTiming(logger=log)
        self._sweep_task: asyncio.Task[None] | None = None
        self._sweep_now = asyncio.Event()
        # BACKLOG #1844: the sweep retries every sweep_interval (0.25 s by default), so an outage would
        # otherwise log four tracebacks a second per stage. See messagefoundry.log_backoff.
        self._sweep_faults = FailureRun()
        # Per-lane coalesced timer handles + their armed deadlines (earliest-wins refresh).
        self._timers: dict[str, asyncio.TimerHandle] = {}
        self._timer_deadline: dict[str, float] = {}
        # Live serializer tasks; len == number of PROCESSING lanes.
        self._lane_tasks: dict[str, asyncio.Task[None]] = {}
        self._slots_free = max_processing_lanes
        self._stop = stop_event or asyncio.Event()
        self._running = False

        # Empty-claim accounting (B11 split). Delegated to the injected observer so a dispatcher empty
        # claim lands in the SAME /stats counters the per_lane workers feed (PR4 passes the runner's
        # EmptyClaimCounters); the structural _EmptyClaimObserver contract keeps this import-cycle-free.
        # None -> a private _LocalEmptyCounter, so PR3 / tests stay self-contained.
        self._empty: _EmptyClaimObserver = empty_counter or _LocalEmptyCounter()
        # BACKLOG #1270: the lock-timeout INFO line's windowed throttle (the claim/delivery phase
        # summaries' convention, same interval), read off `self._clock` — the ONE base this class's
        # claim due-ness, park deadlines, `_call_later` and sweep already share. `-inf` so the FIRST
        # abort of a process emits at once — a five-second silence at the start is exactly the
        # silence this line exists to break. Aborts are counted into the window even when the line
        # is suppressed AND the window is flushed on any later round-trip, so the emitted number is
        # that window's true total and not a sample of it.
        self._lock_timeout_window = _WindowedCount()
        # The last-seen abort's attempt-scoped detail, for the emitted line's "most recent abort"
        # clause. Held here because the flush may land on a round-trip that did NOT abort, which has
        # no `lock_timeout` of its own to read. Only ever read when the window is non-empty, which
        # means an abort has set them; the initial values are never printed.
        self._lock_timeout_last_phase = ""
        self._lock_timeout_last_lanes = 0
        # BACKLOG #1270, the head-of-line skip: the same throttle, its own window. Separate because
        # the two lines report different routes; sharing one would let a burst on one route suppress
        # the first line of the other.
        self._head_skip_window = _WindowedCount()
        # Debug tripwire: the one-consumer-per-lane invariant. Must stay 0 (the 200-lane soak asserts).
        self._busy_violations = 0
        # BACKLOG #1609 claimer/sweep supervision, keyed by task name (see _Supervised).
        self._supervised: dict[str, _Supervised] = {}
        self._respawns = 0

    # --- lane -> claimer partition ------------------------------------------

    def _owning_claimer(self, lane: str) -> _Claimer:
        """Stable lane->claimer assignment (K=1 default: everything to claimer 0). ``hash`` is the
        builtin (process-stable), never hashlib — no crypto-inventory surface."""
        if len(self._claimers) == 1:
            return self._claimers[0]
        return self._claimers[hash(lane) % len(self._claimers)]

    def _enqueue(self, lane: str) -> None:
        """Append the lane to its claimer's ready-deque (dedup via the companion set) and wake it."""
        claimer = self._owning_claimer(lane)
        if lane not in claimer.ready_set:
            claimer.ready.append(lane)
            claimer.ready_set.add(lane)
        claimer.event.set()

    # --- wake surface (T1-T7) ------------------------------------------------

    def mark_ready(self, key: str, *, woken: bool = True) -> None:
        """Signal that lane ``key`` may have work — SYNC and await-free (``Event.set()`` shape), so
        every producer call site is unchanged in cost. Applies the state machine by current phase
        (ADR 0066 §4.2). Create-or-stick on an unknown key (never drop): a wake to a not-yet-registered
        lane must stick, covering the reload window and a loopback RESPONSE lane's first wake — the
        exact contract of the runner's ``_lane_event`` get-or-create. ``woken`` is False when the
        clock-driven sweep is the source (D5), so an ensuing EMPTY claim is booked as idle-poll, not
        wake-fanout."""
        st = self._states.get(key)
        if st is None:  # T1: create-or-stick
            self._states[key] = _LaneState(phase=_LanePhase.READY, ready_woken=woken)
            self._enqueue(key)
            return
        phase = st.phase
        if phase is _LanePhase.IDLE:  # T2
            st.phase = _LanePhase.READY
            st.dirty = False
            st.ready_woken = woken
            self._enqueue(key)
        elif phase is _LanePhase.READY:  # T3 — coalesced (already queued)
            return
        else:  # T4 CLAIMING / T5 PROCESSING / T6 PARKED / T7 STOPPED / PAUSED — remember, don't claim
            # PAUSED lands here too: the transform-handoff wake-leak (_wake_lane -> mark_ready keeps
            # firing on a paused outbound whose routing/transform still produces rows) sets dirty but
            # NEVER enqueues, so a wake can never re-arm a paused lane — resume_lane clears dirty (via the
            # IDLE->READY mark_ready) when the operator resumes. This is THE pooled pause wake-leak fix.
            # Track the wake source for the dirty re-arm (T14): fresh on this episode's first wake, then
            # sticky-OR (any producer wake ⇒ wake-sourced). Self-initializing — no reset needed at the
            # dirty=False sites, since a new episode's first wake (st.dirty is False) overwrites it.
            st.dirty_woken = (st.dirty and st.dirty_woken) or woken
            st.dirty = True

    def notify_work(self, *, keep_stopped: Callable[[str], bool] | None = None) -> None:
        """Recovery broadcast (replay, DR failback, reload tail, post-recovery nudge): mark every known
        + registry lane READY, UNPARK every PARKED lane and re-arm every STOPPED lane (the broadcast
        overrides a park/stop), then request an immediate sweep. Snapshots the lane set before iterating
        so a concurrent producer can't raise 'set changed size during iteration' (mirrors ``_wake_all``,
        wiring_runner:487). A STOPPED lane ``keep_stopped`` names is left STOPPED (BACKLOG #5704)."""
        lanes = set(self._states) | self._lane_provider()
        for lane in lanes:
            st = self._states.get(lane)
            if (
                st is not None
                and st.phase is _LanePhase.STOPPED
                and keep_stopped is not None
                and keep_stopped(lane)
            ):
                continue
            if st is not None and st.phase is _LanePhase.PAUSED:
                # Reload-survival (connection controls): a recovery broadcast must NEVER resurrect a
                # deliberately operator-PAUSED lane (only resume_lane re-arms it). Skip it entirely —
                # BEFORE the PARKED/STOPPED unpark or the else mark_ready would re-ready it.
                continue
            if st is not None and st.phase in (_LanePhase.PARKED, _LanePhase.STOPPED):
                self._unpark(lane, woken=True)  # override the park/stop (T18/T19)
            else:
                self.mark_ready(lane, woken=True)
        self._sweep_now.set()

    # --- operator pause / resume (connection controls) -----------------------

    def _fire_paused(self, lane: str) -> None:
        """Notify the runner (if wired) that ``lane`` has REACHED the PAUSED phase — the quiescence
        signal the runner's per-outbound ``outbound_quiesced`` Event keys on (delivery halted, zero
        in-flight). Fired exactly once per pause episode, at whichever site drives the lane to PAUSED."""
        if self._on_lane_paused is not None:
            self._on_lane_paused(lane)

    def pause_lane(self, key: str) -> None:
        """Operator PAUSE for one lane (sync, await-free). PAUSED is a NEW distinct phase from STOPPED
        (which notify_work/reload resurrect and which means content-STOP): it RETAINS the lane's queued
        rows PENDING (no drop / no reorder) and halts delivery; only :meth:`resume_lane` re-arms it.

        COOPERATIVE — NEVER ``task.cancel`` a serializer: a cancelled mid-delivery row strands its
        claimed row INFLIGHT until the next start, promotion or (clustered Postgres) lease sweep
        (a reload's ADR 0157 Inc 2 recovery covers only a per-lane worker that returned), which
        purge's PENDING-only ``cancel_queued`` could never clear. So a lane mid-episode
        (CLAIMING/PROCESSING) is
        marked ``pause_pending`` and reaches PAUSED at the terminal transition / next empty claim, after
        its <=1 in-flight OUTBOUND head finishes (delivered, re-pended PENDING by a FIFO RETRY, or
        handed back unsent by the runner's pause gate, BACKLOG #5709) —
        leaving zero rows INFLIGHT, which is exactly the require-stopped-before-purge precondition."""
        st = self._states.get(key)
        if st is None:  # not yet registered — create it already PAUSED so a first wake can't arm it
            self._states[key] = _LaneState(phase=_LanePhase.PAUSED)
            self._fire_paused(key)
            return
        phase = st.phase
        if phase is _LanePhase.PAUSED:  # idempotent — already paused (and already fired)
            return
        if phase in (_LanePhase.IDLE, _LanePhase.READY, _LanePhase.PARKED):
            # No slot held, no live serializer: pause NOW. A stale ready-deque entry (READY) is skipped
            # at _assemble_chunk (phase != READY); a PARKED backoff timer is cancelled here.
            self._cancel_timer(key)
            self._to_paused(key, st)
        elif phase in (_LanePhase.CLAIMING, _LanePhase.PROCESSING):
            # Mid-episode: defer (a slot is held / a serializer is draining). The terminal transition
            # (PROCESSING) or the empty-claim branch (CLAIMING) routes it to PAUSED and fires. Do NOT
            # touch phase here — the reserved/consumed slot is released at that quiesce point.
            st.pause_pending = True
        else:  # STOPPED — operator intent overrides a content-STOP
            self._to_paused(key, st)

    def resume_lane(self, key: str) -> bool:
        """Operator RESUME for a PAUSED or STOPPED lane (sync); returns whether it re-armed the lane.
        Re-arm a fully-PAUSED lane from the head via ``mark_ready`` AND request an immediate sweep,
        so a head that backed off while paused is re-evaluated promptly (never stranded until the
        next periodic sweep) — folds the low finding on a resumed-lane RETRY head. An unknown lane
        is a no-op.

        A STOPPED lane is re-armed too (BACKLOG #5700), for every stage, as :meth:`notify_work`
        already re-arms one. Which callers may reach a STOPPED lane is the runner's to decide
        (``RegistryRunner._resume_pooled_lane`` and ``_schedule_holds``).

        CANCEL A STILL-PENDING PAUSE: a lane paused while mid-episode (CLAIMING/PROCESSING) carries
        ``pause_pending`` and has NOT yet reached PAUSED. A ``restart_outbound`` calls stop+start in ONE
        synchronous lock span, so resume can land in that window — just clear ``pause_pending`` and let
        the in-flight episode continue normally (never route to PAUSED). Without this the lane would
        quiesce to PAUSED after resume returned, with nothing left to re-arm it (a wedged lane)."""
        st = self._states.get(key)
        if st is None:
            return False
        if st.phase in (_LanePhase.CLAIMING, _LanePhase.PROCESSING):
            st.pause_pending = (
                False  # cancel the not-yet-landed pause; the episode resumes normally
            )
            return False
        if st.phase is _LanePhase.STOPPED:
            # BACKLOG #5700: an operator start of a lane still at STOPPED (a credential,
            # configuration or claimer-death STOP it never paused over) re-arms it, as the
            # notify_work broadcast does and with the same fresh budgets. Ignoring it let the start
            # report success while the lane stayed down. Operator intent overrides a content STOP,
            # as pause_lane already lets it.
            self._unpark(key, woken=True)
            self._sweep_now.set()
            return True
        if st.phase is not _LanePhase.PAUSED:
            return False
        st.pause_pending = False
        st.claimer_deaths = 0  # an operator re-arm starts a fresh #2074 budget, as notify_work does
        st.phase = _LanePhase.IDLE
        self.mark_ready(key, woken=True)  # IDLE -> READY + enqueue (T2)
        self._sweep_now.set()
        return True

    # --- lifecycle -----------------------------------------------------------

    async def start(self) -> None:
        """Spawn the K claimer tasks + the sweep task, SEED every registry lane READY, and run ONE
        immediate sweep — the claim-first parity that makes ``reset_stale_inflight``-recovered rows
        (re-pended with ``next_attempt_at ~= now``) reachable with no wake at all (ADR 0066 §4.4)."""
        if self._running:
            return
        self._running = True
        self._stop.clear()
        # Clear the latched teardown signals so a start()-after-stop() (a PR4 restart-in-place) begins
        # clean — stop() SETs these to break the tasks out of their waits; a stale set would otherwise
        # spuriously wake a fresh claimer / trigger one extra immediate sweep.
        self._sweep_now.clear()
        for claimer in self._claimers:
            claimer.event.clear()
        if self._call_later is None:
            self._call_later = asyncio.get_running_loop().call_later
        for lane in self._lane_provider():
            self.mark_ready(lane, woken=False)  # seed-all-READY (recovery-source, not a wake)
        for i in range(len(self._claimers)):
            self._spawn_task(i)
        self._spawn_task(None)
        await self._run_sweep_once()  # immediate first sweep (arms due lanes / not-due timers)

    @staticmethod
    def _task_name(index: int | None) -> str:
        return "sweep" if index is None else f"claimer-{index}"

    def _spawn_task(self, index: int | None, *, delay: float = 0.0) -> None:
        """Start (or, from the supervisor, restart) claimer ``index`` on its existing partition, or
        the sweep when ``index`` is None."""
        name = self._task_name(index)
        task: asyncio.Task[None]
        if index is None:
            task = asyncio.create_task(self._sweep_loop(delay=delay), name=name)
            self._sweep_task = task
        else:
            claimer = self._claimers[index]
            task = asyncio.create_task(self._claimer_loop(claimer, name, delay=delay), name=name)
            claimer.task = task
        task.add_done_callback(functools.partial(self._on_task_done, index))

    async def quiesce(self, budget: float) -> bool:
        """COOPERATIVE stop (ADR 0157 Inc 5): stop claiming, let every live serializer reach its
        terminal transition, CANCEL NOTHING. Returns True iff ``_lane_tasks`` ended empty.

        NEVER raises on timeout — the caller's ``self._running = False`` must stay reachable. The caller
        ALWAYS follows with :meth:`stop`, which is both the state-clearing path and the hard-cancel
        fallback, so there is exactly one dispatcher teardown to keep correct rather than two.

        **THE ORDERING THAT MATTERS (ADR 0157 D8): the serializer drain is NOT gated on the claimer and
        sweep loops exiting.** The demotion fence fires precisely BECAUSE renews failed — i.e. the pool
        is degraded — i.e. the claimer is parked inside ``claim_fifo_heads`` against
        ``[store].command_timeout`` (30s by default). A design that waited for the loops first would
        time out before draining a single serializer, on this increment's dominant trigger. So the loops
        get a SUB-budget and we drain regardless; a claimer that returns mid-drain still spawns its
        serializer (correct — those rows ARE claimed) and the re-snapshot loop picks it up.

        The contract is "zero rows INFLIGHT", not "loops exited" — ``stop()`` cancels the loops anyway.

        NOT safe to call standalone: ``_stop`` is the RUNNER's shared Event, so quiescing one dispatcher
        signals every dispatcher and every per_lane worker in the process.
        """
        if not self._running:
            return True
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, budget)
        self._stop.set()
        self._sweep_now.set()
        for claimer in self._claimers:
            claimer.event.set()
        loops = [c.task for c in self._claimers if c.task is not None]
        if self._sweep_task is not None:
            loops.append(self._sweep_task)
        live_loops = [task for task in loops if not task.done()]
        if live_loops:  # sub-budget only; a timeout here is NOT fatal
            await asyncio.wait(live_loops, timeout=max(0.0, (deadline - loop.time()) * 0.25))
        watched: set[asyncio.Task[None]] = set()
        while True:
            # RE-SNAPSHOT every pass: _run_lane pops itself out of _lane_tasks on the normal path, and a
            # claimer that was mid-round-trip may have dispatched one final serializer after we looked.
            live = [task for task in self._lane_tasks.values() if not task.done()]
            watched.update(live)
            if not live:
                self._reap(watched)
                # A dead claimer's rows that its replacement had not yet released are INFLIGHT too, so
                # the contract is not met. They are NOT released here: this path runs because the
                # lease may be lost, and an unfenced release could re-pend a row a successor holds.
                # A lane's stranded record (BACKLOG #5744) is rows in flight too.
                return not any(claimer.orphan_ids for claimer in self._claimers) and not any(
                    st.stranded is not None for st in self._states.values()
                )
            remaining = deadline - loop.time()
            if remaining <= 0:
                self._reap(watched)
                return False
            await asyncio.wait(live, timeout=remaining)  # never cancels, never raises

    @staticmethod
    def _reap(tasks: set[asyncio.Task[None]]) -> None:
        """Retrieve every drained serializer's exception.

        ``_on_lane_task_done`` returns early once ``_stop`` is set, and ``stop()``'s
        ``gather(return_exceptions=True)`` cannot cover a serializer that already popped itself out of
        ``_lane_tasks`` — so without this a raised serializer logs "exception was never retrieved" at
        GC, hiding a real failover-time crash behind a garbage-collection message.
        """
        for task in tasks:
            if task.done() and not task.cancelled():
                task.exception()

    async def stop(self) -> None:
        """Tear down: signal stop, wake every claimer + the sweep, cancel all tasks + timers, gather,
        then clear state POST-gather (never mid-run). Idempotent (mirrors ``_teardown_unsafe``). A
        cancelled serializer leaves its claimed rows INFLIGHT — ``reset_stale_inflight`` re-pends them
        on restart; we deliberately do NOT release_claimed on cancellation (crash-safety, ADR 0066)."""
        # Flush the last partial episode window BEFORE the teardown clears _states (the emit reads the
        # servable-lane count from it). Without this the tail of every run — the drain, where S_lane is
        # most interesting — is silently discarded. No-op when the bench lever is off.
        self._emit_lane_episode(force=True)
        self._stop.set()
        self._sweep_now.set()
        for claimer in self._claimers:
            claimer.event.set()
        tasks: list[asyncio.Task[None]] = []
        for claimer in self._claimers:
            if claimer.task is not None:
                claimer.task.cancel()
                tasks.append(claimer.task)
        if self._sweep_task is not None:
            self._sweep_task.cancel()
            tasks.append(self._sweep_task)
        for task in list(self._lane_tasks.values()):
            task.cancel()
            tasks.append(task)
        for handle in self._timers.values():
            handle.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        # Rows a dead claimer left claimed and its replacement had not yet released stay INFLIGHT
        # for reset_stale_inflight, exactly like a cancelled serializer's (the rule above).
        # BACKLOG #5744: a stop, a demotion's included, ends this node's hold on every lane, so a
        # stranded record is dropped with the state; say so, since its rows stay in flight.
        if dropped := sum(st.stranded is not None for st in self._states.values()):
            log.warning(
                "StageDispatcher %s: stopping with %d lane(s) holding stranded claimed rows; the "
                "records are dropped and the rows stay in flight for reset_stale_inflight or a "
                "successor's recovery",
                self._stage.value,
                dropped,
            )
        for lane, st in self._states.items():
            if st.gate_faults.count:
                self._close_run_on_stop(st.gate_faults, f"may_claim for lane {lane}")
        # POST-gather clear — safe now that every task is done (mirrors _teardown_unsafe:1187-1204).
        self._states.clear()
        self._timers.clear()
        self._timer_deadline.clear()
        self._lane_tasks.clear()
        for claimer in self._claimers:
            claimer.ready.clear()
            claimer.ready_set.clear()
            claimer.task = None
            claimer.abandoned.clear()
            claimer.orphan_ids.clear()
            claimer.faults = self._close_run_on_stop(
                claimer.faults, f"{claimer.name} claim", count_label=_CLAIM_RUN_COUNT
            )
            claimer.release_faults = self._close_run_on_stop(
                claimer.release_faults, f"{claimer.name} release"
            )
        self._sweep_faults = self._close_run_on_stop(self._sweep_faults, "sweep")
        self._slots_free = self._max_processing_lanes
        # A start()-after-stop() begins with a clean supervision record: every task is new.
        self._supervised.clear()
        self._running = False

    def _close_run_on_stop(
        self, run: FailureRun, what: str, *, count_label: str = CONSECUTIVE
    ) -> FailureRun:
        """The clean run a restart-in-place begins with (#1844), saying so if one was open: without
        the line, the last word on a claimer or sweep stopped mid-outage is its last fault record,
        which reads the same as a fault that never ended.

        Called only at stop(), after the gather, so a run whose task the stop CANCELLED is closed
        too. Never at a supervisor respawn (#1609): a partition outlives its task, so a replacement
        claimer continues its predecessor's runs, as the sweep's replacement does."""
        if run.count:
            log.warning(
                "StageDispatcher %s %s: stopped with %d %s and no recovery",
                self._stage.value,
                what,
                run.count,
                count_label,
            )
        return FailureRun()

    def _on_task_done(self, index: int | None, task: asyncio.Task[None]) -> None:
        """Claimer/sweep supervision (BACKLOG #1609). These tasks should finish only on shutdown:
        their loops catch store errors and back off. One that dies with an exception while running is
        RESPAWNED in place, the way the per_lane supervisors respawn their workers. ``index`` is the
        claimer's partition, or ``None`` for the sweep.

        Without this a dead claimer silently stopped its whole stage (``pooled_claimers_per_stage``
        defaults to 1) while intake kept acknowledging. What its interrupted round-trip left behind was
        recorded on the partition before it died (:meth:`_abandon_claim`), and the replacement repairs
        it before claiming (:meth:`_adopt_abandoned`). Repeated deaths back off; the fault stays in
        :attr:`claimer_faults` per :meth:`_mark_task_healthy`. Expected cancellation/stop, and a stale
        task already replaced, are no-ops."""
        if self._stop.is_set() or not self._running or task.cancelled():
            return
        exc = task.exception()
        if exc is None:
            return  # a loop only returns once _stop is set, which the guard above already covered
        current = self._sweep_task if index is None else self._claimers[index].task
        if current is not task:
            return  # already replaced
        name = self._task_name(index)
        sup = self._supervised.setdefault(name, _Supervised(is_claimer=index is not None))
        if sup.healthy_since is not None and (
            time.monotonic() - sup.healthy_since >= _RESPAWN_STABLE_SECONDS
        ):
            sup.streak = 0  # it had run cleanly for the stable window: this is a fresh fault
        delay = (
            0.0
            if sup.streak == 0
            else _capped_backoff(
                _RESPAWN_BACKOFF_BASE_SECONDS, sup.streak - 1, _RESPAWN_BACKOFF_CAP_SECONDS
            )
        )
        sup.streak += 1
        sup.healthy_since = None
        self._respawns += 1
        # The exception TYPE only: this string reaches /status, and a message could carry anything.
        # No backoff figure: the text outlives the wait it would describe.
        sup.fault = (
            f"{name} exited unexpectedly ({type(exc).__name__}); {sup.streak} consecutive death(s)"
        )
        if index is not None:
            # A death OUTSIDE the dispatch loop (the claim-error handler, _assemble_chunk) records no
            # abandonment of its own. Only this claimer's task moves its lanes into CLAIMING, and it
            # is dead, so every such lane is abandoned by definition. Neither path holds claimed rows.
            claimer = self._claimers[index]
            held = set(claimer.abandoned)
            for lane, st in self._states.items():
                if (
                    st.phase is _LanePhase.CLAIMING
                    and lane not in held
                    and self._owning_claimer(lane) is claimer
                ):
                    claimer.abandoned.append(lane)
        log.error(
            "StageDispatcher %s task %r exited unexpectedly; respawning (consecutive death %d, "
            "delay %.2fs)",
            self._stage.value,
            name,
            sup.streak,
            delay,
            exc_info=exc,
        )
        self._spawn_task(index, delay=delay)

    def _abandon_claim(
        self, claimer: _Claimer, lanes: list[str], by_lane: dict[str, list[OutboxItem]]
    ) -> None:
        """Record, synchronously and before the claimer task dies, what its round-trip had reserved
        and claimed but not dispatched (``lanes`` is the undispatched suffix of the chunk).

        A lane a serializer took is skipped; it finishes normally. A lane already moved on (READY,
        IDLE, PAUSED) is skipped too. Every other lane is still CLAIMING, or PROCESSING with no task.
        Its slot is reserved unless the bookkeeping that returned it raised (``slot_held`` says
        which, BACKLOG #2075), so adoption must never release by phase alone. It is held CLAIMING: a wake only sets ``dirty`` there, a pause only
        sets ``pause_pending``, and the lane is re-readied only after its rows are released
        (:meth:`_adopt_abandoned`). Readying it any earlier would let a pause report the lane
        quiesced while its head is still INFLIGHT."""
        for lane in lanes:
            st = self._states.get(lane)
            if st is None or lane in self._lane_tasks:
                continue
            if st.phase not in (_LanePhase.CLAIMING, _LanePhase.PROCESSING):
                continue
            st.phase = _LanePhase.CLAIMING
            claimer.abandoned.append(lane)
            claimer.orphan_ids.extend(item.id for item in by_lane.get(lane, ()))

    async def _adopt_abandoned(self, name: str, claimer: _Claimer) -> None:
        """A replacement claimer's first act: release its predecessor's claimed-but-undispatched rows,
        then re-ready the lanes it abandoned (:meth:`_abandon_claim`).

        The rows are INFLIGHT, and ``claim_fifo_heads`` reads only PENDING rows. A replacement that
        claimed before releasing would take the NEXT row of the lane and deliver it ahead of the
        stranded head, a per-lane FIFO break, while the head waited for a restart.
        ``release_claimed`` undoes the claim's ``attempts`` increment and keeps each row's ``seq``, so
        the rows come back as the lane's head in their original order. It is retried until it
        succeeds or the dispatcher stops; a stop leaves the rows INFLIGHT for
        ``reset_stale_inflight``, as it does a cancelled serializer's.

        Each abandoned lane then leaves CLAIMING exactly as an empty claim does: slot released, and
        PAUSED if an operator pause landed meanwhile, else READY."""
        # BACKLOG #1844: this retry runs every _CLAIM_ERROR_BACKOFF_SECONDS for as long as the store
        # is down, so its traceback goes on the same backoff as the claim it stands in front of. A
        # stop leaves an open run on the partition, and stop() writes its closing line.
        while claimer.orphan_ids and not self._stop.is_set():
            ids = list(claimer.orphan_ids)
            try:
                await self._store.release_claimed(ids)
            except Exception as exc:  # noqa: BLE001 — retry; claiming past the head would break FIFO
                claimer.release_faults = claimer.release_faults.record(
                    log,
                    exc,
                    "StageDispatcher %s %s could not release %d row(s) its predecessor claimed; "
                    "retrying in %.1fs",
                    self._stage.value,
                    name,
                    len(ids),
                    _CLAIM_ERROR_BACKOFF_SECONDS,
                    level=logging.WARNING,
                )
                await self._sleep_or_stop(_CLAIM_ERROR_BACKOFF_SECONDS)
                continue
            claimer.release_faults = claimer.release_faults.clear(
                log, "StageDispatcher %s %s release", self._stage.value, name, level=logging.WARNING
            )
            claimer.orphan_ids.clear()
            log.warning(
                "StageDispatcher %s %s released %d row(s) its predecessor claimed but never "
                "dispatched",
                self._stage.value,
                name,
                len(ids),
            )
        if self._stop.is_set():
            return
        end_ns = time.perf_counter_ns() if self._lane_episode_timing else 0
        for lane in claimer.abandoned:
            st = self._states.get(lane)
            if st is None or st.phase is not _LanePhase.CLAIMING:
                continue
            if st.pause_pending:
                self._end_claim(lane, st, end_ns, _LanePhase.PAUSED)
            elif st.claimer_deaths >= self._infra_fault_stop_after:
                self._stop_claimer_killer(lane, st, end_ns)
            else:
                self._end_claim(lane, st, end_ns, _LanePhase.READY)
        claimer.abandoned.clear()

    def _stop_claimer_killer(self, lane: str, st: _LaneState, end_ns: int) -> None:
        """STOP a lane whose dispatch has killed the claimer ``infra_fault_stop_after`` times in a
        row (BACKLOG #2074). Runs in the replacement's adoption, AFTER its rows were released, so
        the lane is STOPPED with nothing in flight and its head PENDING in its original place.

        It reuses the ADR 0070 T17 STOP: the STOPPED phase, a ``connection_stopped`` alert, and a
        re-arm only by reload, ``notify_work`` or ``resume_lane`` (#5700), never by a wake or the
        sweep. Without it, the lane is re-readied at every respawn and kills the next claimer too. ``release_claimed`` restores
        the row's attempts, so ``max_attempts`` never dead-letters it, and every other lane on the
        partition waits out the respawn backoff each time. Unlike the T17 bound this applies under
        ``retry_forever`` as well, because the cost of retrying lands on the lane's siblings.

        The streak resets here, so every re-arm path (at least ``notify_work`` and an operator
        resume from PAUSED or, since #5700, STOPPED) starts a fresh budget. A lane at the threshold is therefore always the lane just
        charged, never a sibling abandoned behind it. The wording says the deaths were raised WHILE
        dispatching the lane: a raise from shared machinery in that window is charged to it too."""
        deaths = st.claimer_deaths
        st.claimer_deaths = 0
        log.error(
            "StageDispatcher %s lane %s stopped: %d consecutive claimer death(s) were raised while "
            "dispatching it; its rows were released, and a reload or re-arm resumes it",
            self._stage.value,
            lane,
            deaths,
        )
        self._end_claim(
            lane,
            st,
            end_ns,
            _LanePhase.STOPPED,
            detail=(
                f"{self._stage.value} lane stopped after {deaths} consecutive claimer death(s) "
                f"raised while dispatching it"
            ),
        )
        self._report_own_stop(lane)

    def _mark_task_healthy(self, name: str) -> None:
        """The task named ``name`` is iterating: stamp when its current incarnation was first seen
        doing so. A task that never died has no record, so this is one failed dict get on the hot
        path. Whether the fault still counts is decided at READ time (:meth:`_fault_active`), so an
        idle claimer that never iterates again still ages out of it."""
        sup = self._supervised.get(name)
        if sup is not None and sup.healthy_since is None:
            sup.healthy_since = time.monotonic()

    @staticmethod
    def _fault_active(sup: _Supervised) -> bool:
        """After a single death the fault clears at the replacement's first healthy iteration. After
        repeated deaths it clears only once that replacement has run for ``_RESPAWN_STABLE_SECONDS``,
        so a fault that kills the claimer on some round-trips and not others does not read healthy on
        most polls. Monotonic time: a wall-clock step must not move either window."""
        if sup.fault is None or sup.healthy_since is None:
            return sup.fault is not None
        return sup.streak > 1 and time.monotonic() - sup.healthy_since < _RESPAWN_STABLE_SECONDS

    # --- claimer loop (T8-T12) ----------------------------------------------

    async def _claimer_loop(self, claimer: _Claimer, name: str, *, delay: float = 0.0) -> None:
        """Drain up to ``min(slots_free, claim_lane_chunk)`` READY lanes, claim their head-prefixes in
        ONE ``claim_fifo_heads`` round-trip, and dispatch by outcome. Never awaits processing — a slow
        lane cannot stall its siblings' claim service (ADR 0066 §4.3). Backpressure is claim-gated: when
        no slots are free the claimer parks on its Event until a serializer frees one.

        On a supervisor respawn (BACKLOG #1609) it first backs off ``delay``, then repairs what its
        predecessor abandoned (:meth:`_adopt_abandoned`), and only then claims."""
        if delay > 0:
            await self._sleep_or_stop(delay)
        if claimer.abandoned or claimer.orphan_ids:
            await self._adopt_abandoned(name, claimer)
        while not self._stop.is_set():
            # Wait for BOTH ready work AND a free slot (re-checked at the top, so a dropped Event.set()
            # between wait() and clear() can never lose a wakeup — state, not the event, is the truth).
            if not claimer.ready or self._slots_free <= 0:
                # Reaching the idle wait means this claimer served every lane it had: healthy.
                self._mark_task_healthy(name)
                await claimer.event.wait()
                claimer.event.clear()
                continue
            lanes = self._assemble_chunk(claimer)
            if not lanes:
                # A quiet stage still ticks here (an empty claim on the next pass, or a sweep wake). Flush
                # the episode window from the claimer as well as from the booking site, so the FINAL
                # partial window of a draining rung is not silently discarded (see LaneEpisodeTiming).
                self._emit_lane_episode()
                continue
            await self._claim_and_dispatch(claimer, lanes)
            self._mark_task_healthy(name)  # a completed round-trip: the partition is being served

    def _assemble_chunk(self, claimer: _Claimer) -> list[str]:
        """Pop READY lanes into a claim chunk, reserving one processing slot per lane as it is added
        (T8). Skips stale ready entries (a lane already advanced past READY). Slots reserved here are
        released for any lane the claim does not turn into PROCESSING (§4.3 exact-reservation).
        A lane with a stranded record (BACKLOG #5744) is not returned: it takes a slot and starts
        a :meth:`_repend_stranded` episode in place of a claim."""
        budget = min(self._slots_free, self._claim_lane_chunk)
        lanes: list[str] = []
        # S_lane (ARM 1): ONE clock read for the whole chunk, hoisted out of the loop. The whole
        # assembly is await-free — every lane below is reserved in the SAME instant — so per-lane reads
        # would be up to `claim_lane_chunk` (default 200) syscalls per claim round-trip on the hot
        # claimer path for stamps that are semantically identical. Hoisting makes the "reserved together"
        # invariant literal AND costs one read instead of N. Zero when the lever is off.
        now_ns = time.perf_counter_ns() if self._lane_episode_timing else 0
        repending = 0
        while claimer.ready and len(lanes) + repending < budget:
            lane = claimer.ready.popleft()
            claimer.ready_set.discard(lane)
            st = self._states.get(lane)
            if st is None or st.phase is not _LanePhase.READY:
                continue  # stale: the lane already left READY (e.g. teardown, or a double entry)
            may = self._lane_may_claim(lane, st)
            if may is None:  # the gate raised: a timed park, so the lane asks again after a backoff
                self._park(lane, st, self._clock() + _LANE_ERROR_BACKOFF_SECONDS)
                continue
            if not may:  # BACKLOG #5704: gated, so park, no claim, no slot
                self._park_gated(lane, st)
                continue
            if st.stranded is not None:
                # BACKLOG #5744: re-pend what a hold left in flight before any claim of this lane,
                # which would take the next row past it. The episode holds the lane as a
                # serializer does (PROCESSING, one slot) and readies it again once it lands.
                st.phase = _LanePhase.PROCESSING
                st.dirty = False
                st.episode_start_ns = now_ns  # occupancy, booked as a drop at its release
                self._reserve_lane_slot(st)
                repending += 1
                self._track_lane_task(lane, self._repend_stranded(lane, st.stranded))
                continue
            st.phase = _LanePhase.CLAIMING  # T8
            st.dirty = False
            # The lane EPISODE opens exactly HERE — reserving the slot is the moment the lane stops being
            # idle and starts being served. The `phase is not READY` guard above IS the anti-double-stamp
            # guard (a lane cannot re-enter CLAIMING while an episode is open, and a stale deque duplicate
            # is skipped by it). Await-free from this read to the mutation, so no sibling claimer can
            # interleave.
            st.episode_start_ns = now_ns
            self._reserve_lane_slot(st)
            lanes.append(lane)
        return lanes

    async def _claim_and_dispatch(self, claimer: _Claimer, lanes: list[str]) -> None:
        # perf_counter_ns ONLY when the bench lever is on — otherwise a single bool check, no syscall.
        # A claim that RAISES is not timed: it takes the backoff path below (logged with a traceback),
        # and its timeout-capped duration would distort the very claim-latency figure this measures.
        # The tempdb signature is slow-but-SUCCESSFUL claims, which are recorded.
        _claim_t0 = time.perf_counter_ns() if self._claim_phase_timing else 0
        # ONE clock read for this whole round-trip, on the dispatcher's injected base — the claim's
        # due-ness AND the lock-timeout throttle window below both read it. Hoisted rather than read
        # twice so "the throttle is on the same clock as the claim" is literal, not merely equal.
        # Deliberately NOT `time.monotonic()` like the three `phase_timing` throttles: those live on
        # objects with no injected clock, this one lives on a class whose every other time decision
        # (claim due-ness, park deadlines, `_call_later`, the sweep) is `self._clock` — so a monotonic
        # read here is the one that cannot be advanced by a test, not the one that is consistent.
        now = self._clock()
        try:
            # Pass the dispatcher's clock so claim due-ness uses the SAME time base as the sweep +
            # park timers (one coherent clock). In production clock is time.time(), so this is
            # identical to now=None; it only matters under an injected clock (deterministic tests).
            result: ClaimedHeads = await self._store.claim_fifo_heads(
                self._stage.value, lanes, now=now, per_lane_limit=self._per_lane_limit
            )
        except Exception as exc:  # noqa: BLE001 — a store error must not kill the claimer loop
            # Return the whole chunk to READY, release the reserved slots, back off this partition.
            # The end stamp rides the lane-episode lever, which stamped the start (BACKLOG #5699).
            err_ns = time.perf_counter_ns() if self._lane_episode_timing else 0
            for lane in lanes:
                st = self._states[lane]
                # S_lane DROP (error path): the claim rendered no service — the same exclusion the claim
                # timer already makes for a raised claim — but the lane WAS occupied for that interval,
                # so it is booked as `dropped` (occupancy), never as `episode` (service). A pause that
                # landed mid-claim goes to PAUSED instead: _end_claim honours it (BACKLOG #5699).
                self._end_claim(lane, st, err_ns, _LanePhase.READY)
            # BACKLOG #1844: on a backoff, with the running count (messagefoundry.log_backoff).
            claimer.faults = claimer.faults.record(
                log,
                exc,
                "StageDispatcher %s %s claim failed for %d lane(s); backing off %.1fs",
                self._stage.value,
                claimer.name,
                len(lanes),
                _CLAIM_ERROR_BACKOFF_SECONDS,
                level=logging.WARNING,
                count_label=_CLAIM_RUN_COUNT,
            )
            await self._sleep_or_stop(_CLAIM_ERROR_BACKOFF_SECONDS)
            return
        # BACKLOG #1609: from here to the end of the dispatch loop the claimed rows are INFLIGHT and
        # owned by this task alone. `dispatched` counts the lanes fully handled, so if anything below
        # raises, lanes[dispatched:] is EXACTLY what this round-trip abandoned. It is recorded for
        # the replacement before the exception kills the task (see _abandon_claim).
        dispatched = 0
        # BACKLOG #2074: the lane whose dispatch is under way, so a death can be charged to it. None
        # until the loop starts: a raise before it (the log and timing lines) is no lane's fault.
        culprit: str | None = None
        try:
            if claimer.faults.count and result.lock_timeout is None:
                # A claim that returned is the end of a run of RAISED claims -- unless it yielded on a
                # lock timeout (#1270), which is the store still in trouble, reported on its own line.
                # Inside the try (#1609): the rows are INFLIGHT from here, so even this line is covered.
                claimer.faults = claimer.faults.clear(
                    log,
                    "StageDispatcher %s %s claim",
                    self._stage.value,
                    claimer.name,
                    level=logging.WARNING,
                    count_label=_CLAIM_RUN_COUNT,
                )
            if self._claim_phase_timing:
                # Recorded synchronously (no await between the read and the counter writes), so a sibling
                # claimer at K>1 can never interleave a partial update. Counts only — a lane is a
                # destination_name, so lane NAMES never reach the log (PHI rule). `rearm` lanes were
                # consumed in place by the H2 skip-and-complete: real work, so booking them as empty
                # overhead would invert the churn metric during a dedup/failover pass.
                self._claim_phase_stats.record_claim(
                    time.perf_counter_ns() - _claim_t0,
                    lanes=len(lanes),
                    rows=sum(len(v) for v in result.by_lane.values()),
                    rearm=len(result.rearm),
                )
                self._claim_phase_stats.maybe_emit(
                    stage=self._stage.value, claimers=len(self._claimers)
                )
            # ONE clock read for every non-service release this dispatch pass books (they all end at the same
            # instant — the claim has returned and this loop is await-free). Zero when the lane-episode
            # lever, which stamped the start, is off (#5699).
            rel_ns = time.perf_counter_ns() if self._lane_episode_timing else 0
            # BACKLOG #1270: did THIS round-trip abort on a store lock timeout? An ATTEMPT-level fact, so
            # it is read once here and booked once below — never per lane. Booking it per lane is the
            # arithmetic half of #1270's first defect: at the default chunk one abort moved the operator
            # counter by 256 and the log line said "256 of 256 lane(s)", from zero observations.
            lock_timeout = result.lock_timeout
            for lane in lanes:
                culprit = lane
                st = self._states[lane]
                items = result.by_lane.get(lane)
                if items:  # T9: claimed a prefix -> PROCESSING (the reserved slot is now consumed)
                    if st.phase is not _LanePhase.CLAIMING:
                        self._busy_violations += 1  # invariant break — claimed a non-CLAIMING lane
                    st.phase = _LanePhase.PROCESSING
                    self._spawn_serializer(lane, items)
                    # #2074: only a dispatch that handed rows to a serializer clears the death
                    # streak. An EMPTY or rearm pass (a lock-timeout abort empties a whole chunk)
                    # never ran the path that killed the claimer, so it proves nothing.
                    st.claimer_deaths = 0
                    # A pause_pending lane that claimed items carries pause_pending into the serializer's
                    # terminal transition, which routes it to PAUSED after this <=1 head finishes.
                elif st.pause_pending:
                    # An operator pause landed while CLAIMING and the claim came back EMPTY (or rearm-only):
                    # the lane is already quiesced (no row claimed, the reserved slot never consumed), so
                    # route it STRAIGHT to PAUSED — a pause must never drop to a claimable IDLE / re-ready.
                    # S_lane DROP: no service was rendered.
                    self._end_claim(lane, st, rel_ns, _LanePhase.PAUSED)
                elif (
                    lane in result.rearm
                ):  # T10: head consumed in-store (H2/poison) -> immediate re-claim
                    # S_lane DROP (rearm): claim-only, the lane never entered PROCESSING. These are frequent
                    # and sub-millisecond — booking them as SERVICE would drag S_lane down toward the bare
                    # claim time and manufacture the "lanes do not bind" verdict on the load-bearing question.
                    # They ARE lane occupancy, though (the lane sat reserved across the whole shared claim
                    # round-trip), so they go to `dropped` — discarding them outright is what would make the
                    # negative branch of the ARM 1 test unfalsifiable.
                    self._end_claim(lane, st, rel_ns, _LanePhase.READY)
                else:  # EMPTY
                    # The lane-level books are unchanged: an aborted claim is still an EMPTY claim for
                    # every lane it covered, because that is what happened to each lane. What is NOT
                    # recorded here is any per-lane cause — see the attempt-level booking below.
                    self._record_empty(woken=st.ready_woken)
                    # S_lane DROP: same as rearm — occupancy, not service.
                    if st.dirty:  # T11: a wake raced the claim -> re-claim now, no sweep wait
                        self._end_claim(lane, st, rel_ns, _LanePhase.READY, woken=True)
                    else:  # T12
                        self._end_claim(lane, st, rel_ns, _LanePhase.IDLE)
                dispatched += 1
        except Exception:
            self._abandon_claim(claimer, lanes[dispatched:], result.by_lane)
            if culprit is not None and (st_culprit := self._states.get(culprit)) is not None:
                st_culprit.claimer_deaths += 1
            raise
        # BACKLOG #1270: ONE booking and at most one line per aborted ROUND-TRIP, at INFO, counts only.
        # (1) The unit is the ATTEMPT. The store rolled the transaction back and read no row, so "at
        # least one row this claim needed was held" is the whole of what is known — which lane, and
        # how many, are not. The counter therefore moves by 1 per abort, not by the chunk width.
        # (2) INFO, not DEBUG: the bar is that the silent case becomes visible without raising the
        # whole service to DEBUG, which the PHI rule forbids in production anyway.
        # (3) Counts, never lane NAMES — a lane is a destination_name (the same PHI rule the claim
        # timer above already states), so the chunk width rides out and nothing else.
        # (4) THROTTLED. Contention at scale is normal and one abort per round-trip means a contended
        # stage emits one INFO per claim — measured at 300 round-trips to 300 records, a monitor whose
        # volume scales with the contention it reports. The alarm rides the log; the RATE rides the
        # counter, which is unthrottled. Same window the claim/delivery phase summaries use. The
        # window is per STAGE, not per claimer — like `_claim_phase_stats`, and for the same reason:
        # sibling claimers at K>1 write the same operator's log. Safe to share because this whole
        # block is await-free, so a sibling can never interleave a partial update.
        # (5) BOOKING AND EMITTING ARE SEPARATE STEPS. An abort BOOKS into the open window; the
        # window is evaluated on EVERY round-trip, aborted or not (see `_WindowedCount`), the
        # discipline `_emit_lane_episode()` states at the end of this method, for the same reason.
        # Gated behind the abort branch the printed number was not the window's number, in either direction: a burst
        # under-reported (its suppressed aborts were counted and then flushed by nothing) and the
        # next isolated abort over-reported (inheriting a total from a window long closed).
        # `phase`/`lanes_in_claim` are ATTEMPT-scoped, so the clause below carries the LAST-SEEN
        # abort's values: a flush can now land on a round-trip that did not abort, and such a
        # round-trip has no phase of its own to print.
        if lock_timeout is not None:
            self._empty.record_claim_lock_timeout()
            self._lock_timeout_window.book()
            self._lock_timeout_last_phase = lock_timeout.phase.value
            self._lock_timeout_last_lanes = lock_timeout.lanes_in_claim
        if aborts := self._lock_timeout_window.take(now):
            log.info(
                "StageDispatcher %s: %d claim round-trip(s) in the last window aborted on a "
                "store lock timeout (most recent abort: %s phase, %d lane(s) in the claim); "
                "nothing was claimed, every lane in the chunk drops to IDLE and the sweep "
                "re-readies them. At least one row the claim needed was held — the claim rolled "
                "back before reading a row, so the store cannot say which (BACKLOG #1270)",
                self._stage.value,
                aborts,
                self._lock_timeout_last_phase,
                self._lock_timeout_last_lanes,
            )
        # BACKLOG #1270, the head-of-line skip. A LANE-level observation (the claim completed and read
        # each discovered head), so the counter moves by the number of lanes the store named. Every
        # one of them came back EMPTY in the loop above: this names the cause, it is not a second
        # event. Rules (2) to (5) above apply unchanged: INFO, counts never lane names, throttled,
        # booked and reported as separate steps.
        if n_skipped := len(result.head_skipped):
            self._empty.record_claim_head_skips(n_skipped)
            self._head_skip_window.book(n_skipped)
        if skipped := self._head_skip_window.take(now):
            log.info(
                "StageDispatcher %s: %d lane claim(s) in the last window came back EMPTY because"
                " the store skipped a due head it could not lock (another transaction held it, or"
                " it changed after discovery). Head-of-line order forbids claiming past it, so the"
                " lane waits for its next claim (a wake or the sweep) rather than reading as a"
                " lane with no work (BACKLOG #1270)",
                self._stage.value,
                skipped,
            )
        # Flush the episode window on EVERY claim round-trip, exactly as the claim line already does. A
        # stage that has gone quiet still CLAIMS (empty claims keep firing while the sweep re-readies
        # lanes), so this is what guarantees a draining rung's FINAL window — the tail, where S_lane is
        # most interesting — reaches the log. Booking alone would never flush it, because the last
        # episodes of a rung are followed by no further book.
        self._emit_lane_episode()

    # --- lane serializer (T9, T13-T17) --------------------------------------

    def _spawn_serializer(self, lane: str, items: list[OutboxItem]) -> None:
        self._track_lane_task(lane, self._run_lane(lane, items))

    def _track_lane_task(self, lane: str, work: Coroutine[object, object, None]) -> None:
        if lane in self._lane_tasks:
            self._busy_violations += 1  # a live serializer already owns this lane — invariant break
        task = asyncio.create_task(work, name=f"lane:{lane}")
        task.add_done_callback(functools.partial(self._on_lane_task_done, lane))
        self._lane_tasks[lane] = task

    def _on_lane_task_done(self, lane: str, task: asyncio.Task[None]) -> None:
        """Supervise the serializer — the one otherwise-unsupervised task class. ``_run_lane`` pops
        ``_lane_tasks`` itself on the normal path; this is an idempotent safety net that also SURFACES a
        swallowed terminal-transition bug (the synchronous transition in ``_run_lane`` runs outside a
        try, so a stray error there would otherwise vanish and wedge the lane in PROCESSING)."""
        if self._lane_tasks.get(lane) is task:
            self._lane_tasks.pop(lane, None)
        if task.cancelled() or self._stop.is_set():
            return
        exc = task.exception()
        if exc is not None:
            log.error(
                "StageDispatcher %s lane %s serializer task crashed (state may be inconsistent)",
                self._stage.value,
                lane,
                exc_info=exc,
            )

    async def _run_lane(self, lane: str, items: list[OutboxItem]) -> None:
        """Drain the claimed prefix strictly oldest-first (K fully resolved before K+1 — ADR 0058's
        in-batch head-of-line), then apply the terminal transition. The unprocessed tail is
        ``release_claimed``'d (attempts restored, FIFO-neutral) on a park/stop/exception. The final
        state mutation runs synchronously after the (async) tail release so it is atomic on the loop
        (no double-dispatch window)."""
        # BACKLOG #1611: the lease these rows were claimed under, read before the body runs, so a
        # lease change during the body or the first re-pend still fences the retries.
        fence = RependFence.capture(self._is_leader, self._current_epoch)
        outcome, tail_ids, head_reschedule = await self._drain_lane(lane, items)
        # Fix A (ADR 0070): re-pend the T17 head with a DURABLE backoff BEFORE the tail release.
        # This is NOT release_claimed: it dates the head into the future so it reads not-due (collapsing
        # the ~4×/s spin) rather than past-due (which re-readies it at the sweep cadence).
        #
        # BACKLOG #1611: both writes are retried while this serializer still HOLDS the lane
        # (PROCESSING, slot reserved), so no claim takes a later row past a stranded one. How a hold
        # ends is a HoldResult. A stop is the teardown: the rows stay INFLIGHT for
        # reset_stale_inflight at the next start, as a cancelled serializer's are, and this returns
        # with no terminal transition. Any other end (a pause, an epoch change, the stop policy's
        # bound) sends no further retry and runs the terminal transition below, as before step 2
        # after one failed write; the rows stay in flight and the in-flight watch pages them. A
        # pause or the bound records them (_Stranded), and the lane re-pends them before it claims.
        #
        # After a head re-pend the tail's first write is no longer at fault time, and a successor
        # may hold those rows. When the head landed, it is skipped only if another node's lease is
        # held now; when the head's hold did not land, it is sent once, as before step 2, and only
        # under the fence. _land_while_holding says the rest.
        head = tail = HoldResult.LANDED
        if outcome.superseded:
            # BACKLOG #5723 round-5 finding 1: the store's lease guard refused the body's own write
            # for rows of this claim, so another lease leads and neither write is sent: not the
            # head's re-pend (_drain_lane returns none), the one case without the always-sent first
            # write, nor the tail's release.
            head = HoldResult.SUPERSEDED
            tail = HoldResult.SUPERSEDED if tail_ids else HoldResult.LANDED
        if head_reschedule is not None:
            head_id, when = head_reschedule
            # The head is dated `when`, and _drain_lane parks its RETRY outcome until that same
            # date. Only a retry that runs past it dates the head from now instead, by the same
            # escalated span, so it never lands past-due and fix A's backoff is kept; the lane then
            # parks until the date actually written.
            span = max(when - self._clock(), _LANE_ERROR_BACKOFF_SECONDS)
            dated = when

            def reschedule_head() -> Awaitable[object]:
                nonlocal dated
                now = self._clock()
                dated = when if now < when else now + span
                return self._store.reschedule_claimed([head_id], dated)

            head = await self._land_while_holding(
                lane, "reschedule_claimed of the head", reschedule_head, fence
            )
            outcome = replace(outcome, park_until=dated)
        if tail_ids and not outcome.superseded:
            release = functools.partial(self._store.release_claimed, tail_ids)
            what = f"release_claimed of {len(tail_ids)} row(s)"
            if head is HoldResult.LANDED:
                # Not on leader loss alone: the demotion drain relies on this release (zero rows
                # INFLIGHT at quiesce), as before step 2. Only a lease another node took skips it.
                if head_reschedule is not None and fence.moved():
                    tail = HoldResult.SUPERSEDED
                else:
                    tail = await self._land_while_holding(lane, what, release, fence)
            elif not fence.may_write():
                tail = HoldResult.SUPERSEDED
            else:
                tail = await self._write_once(lane, what, release, head)
        unlanded = (head is not HoldResult.LANDED) + (
            len(tail_ids) if tail is not HoldResult.LANDED else 0
        )
        if HoldResult.STOPPED in (head, tail):
            # No terminal transition, so the dispatcher's quiesce reads this lane as drained; say
            # here that its rows did not come back. Counts only, never content.
            log.warning(
                "StageDispatcher %s lane %s: stopped while holding %d claimed row(s) whose re-pend "
                "had not landed; they stay in flight for the next start or a successor's recovery",
                self._stage.value,
                lane,
                unlanded,
            )
            return
        ended = head if head is not HoldResult.LANDED else tail
        stranded = None
        if unlanded and ended in _RECORDED_ENDS:
            kept_head = None
            if head_reschedule is not None and head in _RECORDED_ENDS:
                kept_head = (head_reschedule[0], dated)
            # A tail the fence skipped is kept too: _repend_stranded reads the fence again.
            kept_tail = tuple(tail_ids) if tail is not HoldResult.LANDED else ()
            stranded = _Stranded(kept_head, kept_tail, fence)
        if unlanded:
            log.warning(
                "StageDispatcher %s lane %s: stopped holding %d claimed row(s) whose re-pend had "
                "not landed (%s); they stay in flight until %s",
                self._stage.value,
                lane,
                unlanded,
                ended.name.lower(),
                "this lane re-pends them before its next claim, or a store recovery path does"
                if stranded is not None
                else "a store recovery path re-pends them, at least the next start",
            )
        # The stop policy's bound on a hold: _apply_retry STOPs a lane only for a zero-progress infra
        # fault at the bound, which a re-pend failing that often is. The streak is raised to the
        # bound in the RETRY branch below, not here, so a pause that wins skips it untouched.
        exhausted = HoldResult.EXHAUSTED in (head, tail) and outcome.kind is LaneResultKind.RETRY
        if exhausted:
            outcome = replace(outcome, is_infra_fault=True, made_progress=False)
        # --- synchronous terminal transition (NO await below) -------------------------------------
        # S_lane (ARM 1): read the episode clock ONCE, here, before the outcome branch — re-reading it
        # inside each branch would silently fold the branch's own work into the episode and costs extra
        # syscalls. The BOOK-vs-DROP split is an explicit statement per branch below: a try/finally around
        # this task would book the CANCELLED (teardown), PAUSED, RETRY and STOP episodes as SERVICES, none
        # of which is one.
        _episode_end_ns = time.perf_counter_ns() if self._lane_episode_timing else 0
        self._lane_tasks.pop(lane, None)
        st = self._states.get(lane)
        if st is None:  # torn down under us: stop() already returned every slot, nothing to book
            return
        self._release_lane_slot(st)
        st.stranded = stranded
        # Consume the stamp UNCONDITIONALLY: whichever branch runs below, this episode is over, and a
        # stamp that survived it could be mis-booked onto the lane's NEXT episode.
        _episode_start_ns = st.episode_start_ns
        st.episode_start_ns = 0
        if st.pause_pending:
            # An operator pause landed mid-PROCESSING: the <=1 claimed OUTBOUND row just finished
            # (delivered, or re-pended PENDING by a FIFO RETRY / a T17 re-pend), so the lane is quiesced
            # with ZERO INFLIGHT. Route it to PAUSED and fire — SKIPPING _lane_done/_apply_retry (no
            # re-ready, no park). The slot is already released above (conservation + busy_violations
            # intact). resume_lane later re-arms from the head (a backed-off head is re-swept promptly).
            #
            # S_lane DROP: an operator pause is not the product's service time — booking it would let an
            # operator action move the ceiling arithmetic. Occupancy, though, so it goes to `dropped`.
            self._book_lane_episode(_episode_start_ns, _episode_end_ns, rows=0, service=False)
            self._to_paused(lane, st)
            return
        if (
            outcome.kind is None
        ):  # every item RESOLVED — a clean drain resets the infra-fault streak
            # THE ONLY BOOKABLE SERVICE: the lane was reserved, claimed a prefix, drained EVERY item and
            # quiesced. `rows=len(items)` is the λ numerator — it must read 1 on the hard-1 OUTBOUND /
            # RESPONSE stages and may exceed 1 on the batching INGRESS / ROUTED prefixes.
            self._book_lane_episode(
                _episode_start_ns, _episode_end_ns, rows=len(items), service=True
            )
            st.infra_error_streak = 0
            st.lane_stuck_alerted = False
            # A full batch (claim hit per_lane_limit) ⇒ more due rows likely remain — feeds T13b's greedy
            # sweep/seed backlog drain (a wake-less residue must not throttle to one row per sweep).
            self._lane_done(
                lane, st, claimed_full=len(items) >= self._per_lane_limit
            )  # T13/T13b/T14
        elif outcome.kind is LaneResultKind.RETRY:  # T15
            # S_lane DROP: a RETRY head was re-pended, not delivered — no completed service. Occupancy.
            self._book_lane_episode(_episode_start_ns, _episode_end_ns, rows=0, service=False)
            if exhausted:
                # _apply_retry adds this fault, which reaches infra_fault_stop_after.
                st.infra_error_streak = max(st.infra_error_streak, self._infra_fault_stop_after - 1)
            st.unlanded = bool(unlanded)  # what a T17 STOP in _apply_retry records
            self._apply_retry(lane, st, outcome)
        else:  # T16 STOP (content-policy STOP — the InternalErrorPolicy path, untouched by ADR 0070)
            # S_lane DROP: a STOPped lane rendered no completed service either. Occupancy.
            self._book_lane_episode(_episode_start_ns, _episode_end_ns, rows=0, service=False)
            st.infra_error_streak = 0
            st.lane_stuck_alerted = False
            # Only with every claimed row re-pended: a READY lane's next claim would pass any still
            # in flight. Not asked otherwise, so the runner's record stays for its next item to clear.
            # A STOP has no head re-pend, so `unlanded` is the tail, whose release _land_while_holding
            # already retried. It ends unlanded at least on SUPERSEDED, where this node may no longer
            # hold the lease it claimed under, so another node may have led and re-claimed these rows,
            # and on EXHAUSTED, the stop policy's bound that also STOPs a T17 lane (BACKLOG #5708). The
            # rows stay INFLIGHT, so the lane stays STOPPED even when a reload restored its inbound:
            # re-arming it here would claim past them at once. This does not keep it down. A later
            # notify_work or resume_lane re-arms a STOPPED lane without checking for rows in flight.
            # On EXHAUSTED the lane then re-pends them before its next claim (_Stranded); on
            # SUPERSEDED nothing does, and that claim can pass them.
            if not unlanded and self._stop_voided(lane):
                self._to_ready(lane, woken=True)  # as the reload's notify_work would have
            else:
                self._to_stopped(
                    lane, st, f"{self._stage.value} lane stopped", unlanded=bool(unlanded)
                )

    async def _repend_stranded(self, lane: str, stranded: _Stranded) -> None:
        """Re-pend the rows a hold left in flight, then ready the lane to claim (BACKLOG #5744).
        Started by :meth:`_assemble_chunk` in place of a claim; it holds the lane as a serializer
        does, so no claim passes the rows while it runs.

        Each write is held by :meth:`_land_while_holding` and sent only under the lease the rows
        were claimed under. A record whose lease moved is dropped unwritten, and the lane claims as
        it did before this fix: another node may hold the rows, and re-pending them could send them
        twice. Not the leader under that lease, nothing is sent and the lane parks for a backoff
        with the record kept. A pause or the stop policy's bound ends the episode as it ends a
        serializer's hold, keeping what did not land; a stop is the teardown, which clears it."""
        fence = stranded.fence
        left = stranded
        ended = HoldResult.LANDED
        due: float | None = None  # the date a landed head was re-pended with
        # A lane this engine no longer owns (a reload moved it to another engine shard, or removed
        # it) is not this node's to write: the new owner may hold the rows. Not the leader, nothing
        # is sent (the lane parks below); leading, the fence decides.
        disowned = False
        try:
            disowned = lane not in self._lane_provider()
            leading = not disowned and fence.is_leader()
            moved = leading and fence.superseded()
        except Exception:  # noqa: BLE001 — a lease read fault must not wedge the held lane
            st0 = self._states.get(lane)
            # Once per record, then quiet: the park below backs off, and its next pass reads again.
            log.log(
                logging.WARNING if st0 is None or st0.stranded_waits == 0 else logging.DEBUG,
                "StageDispatcher %s lane %s: reading ownership or leadership for its stranded rows "
                "failed; sending nothing and asking again after a backoff",
                self._stage.value,
                lane,
                exc_info=True,
            )
            leading = moved = False
        if disowned or moved:
            ended = HoldResult.SUPERSEDED
        elif leading:
            if left.head is not None:
                head_id, dated = left.head
                ended = await self._land_while_holding(
                    lane,
                    "reschedule_claimed of a stranded head",
                    functools.partial(self._store.reschedule_claimed, [head_id], dated),
                    fence,
                )
                if ended is HoldResult.LANDED:
                    left, due = replace(left, head=None), dated
                    if left.tail and fence.moved():
                        # As in _run_lane: a lease another node took while the head's write ran
                        # may cover the tail now, so its release is not sent.
                        ended = HoldResult.SUPERSEDED
            if ended is HoldResult.LANDED and left.tail:
                ended = await self._land_while_holding(
                    lane,
                    f"release_claimed of {len(left.tail)} stranded row(s)",
                    functools.partial(self._store.release_claimed, list(left.tail)),
                    fence,
                )
                if ended is HoldResult.LANDED:
                    left = replace(left, tail=())
        if ended is HoldResult.STOPPED:
            return  # the teardown: stop() clears the lane state, record included
        # --- synchronous terminal transition (NO await below) -------------------------------------
        self._lane_tasks.pop(lane, None)
        st = self._states.get(lane)
        if st is None:
            return
        self._release_lane_slot(st)
        self._drop_lane_episode(st, time.perf_counter_ns() if self._lane_episode_timing else 0)
        if ended is HoldResult.SUPERSEDED:
            log.warning(
                "StageDispatcher %s lane %s: %s since %d stranded row(s) were claimed, so they are "
                "not re-pended here; they stay in flight for a store recovery path, and this "
                "lane's claims may pass them",
                self._stage.value,
                lane,
                "this engine no longer owns the lane" if disowned else "another node may have led",
                (left.head is not None) + len(left.tail),
            )
            st.stranded = None
        else:
            st.stranded = left if left.head is not None or left.tail else None
        if st.stranded is None:
            st.stranded_waits = 0
        if st.pause_pending:
            self._to_paused(lane, st)
        elif ended is HoldResult.EXHAUSTED:
            # The bound STOPs this lane through _apply_retry, as an EXHAUSTED serializer hold does.
            st.infra_error_streak = max(st.infra_error_streak, self._infra_fault_stop_after - 1)
            st.unlanded = True
            self._apply_retry(
                lane,
                st,
                _LaneOutcome(
                    LaneResultKind.RETRY,
                    self._clock() + _LANE_ERROR_BACKOFF_SECONDS,
                    is_infra_fault=True,
                ),
            )
        elif st.stranded is not None:
            # Not the leader, a lease-read fault, or a hold that ended unlanded: ask again on a
            # capped backoff. _sweep_ready_due leaves this park to its own timer.
            wait = _capped_backoff(
                _LANE_ERROR_BACKOFF_SECONDS, st.stranded_waits, _REPEND_RETRY_CAP_SECONDS
            )
            st.stranded_waits += 1
            self._park(lane, st, self._clock() + wait)
        elif due is not None and due > self._clock():
            self._park(lane, st, due)  # the head is not due yet, as _run_lane parks a T17 head
        else:  # a wake during the episode makes it wake-sourced, as T14 does
            self._to_ready(lane, woken=st.dirty_woken if st.dirty else st.ready_woken)

    def _apply_retry(self, lane: str, st: _LaneState, outcome: _LaneOutcome) -> None:
        """Apply a RETRY outcome under the ADR 0070 infra-fault bound (fix B). A T17 zero-progress
        (``i==0``) infra fault accrues the per-lane ``infra_error_streak``; under ``stop`` it STOPs the
        head-of-line-blocked lane at ``infra_fault_stop_after`` (reusing the T16 STOP — phase + alert,
        **no** store write since fix A already re-pended the head PENDING); under ``retry_forever`` it
        never STOPs (throttled ``lane_stuck`` alert past the horizon). Every OTHER RETRY — a
        forward-progress (``i>0``) infra fault or a content (non-infra) body RETRY — **resets** the
        streak and parks normally, except a zero-progress hand-back (``LaneItemResult.hand_back``),
        which leaves it as it was."""
        if outcome.is_infra_fault and not outcome.made_progress:
            # Zero-progress head-of-line-blocked machinery fault: the escalation-less spin case.
            st.infra_error_streak += 1
            if (
                self._infra_fault_policy == "stop"
                and st.infra_error_streak >= self._infra_fault_stop_after
            ):
                # Bound the persistent fault: STOP the lane (reuse T16). NO store mutation — fix A has
                # already re-pended the head PENDING (preserved, never dead-lettered); no park.
                self._to_stopped(
                    lane,
                    st,
                    f"{self._stage.value} lane stopped after {st.infra_error_streak} consecutive "
                    f"infra faults (ADR 0070 T17)",
                    unlanded=st.unlanded,
                )
                self._report_own_stop(lane)
                return
            if self._infra_fault_policy == "retry_forever":
                self._maybe_lane_stuck_alert(lane, st)
            self._park(lane, st, outcome.park_until)  # T15 — retry the head at capped backoff
        else:
            # Forward-progress infra fault (i>0) OR a content (non-infra) body RETRY: reset the streak.
            # A zero-progress hand-back ran nothing, so it says nothing about the lane's health;
            # nor does a superseded end, which is a lease change (BACKLOG #5723).
            if not ((outcome.hand_back or outcome.superseded) and not outcome.made_progress):
                st.infra_error_streak = 0
                st.lane_stuck_alerted = False
            self._park(lane, st, outcome.park_until)  # T15

    def _maybe_lane_stuck_alert(self, lane: str, st: _LaneState) -> None:
        """``retry_forever`` throttle: emit the ``lane_stuck`` alert ONCE per stuck episode — the first
        time the streak crosses ``infra_fault_stop_after`` — never per fault. Re-armable: the flag (and
        streak) reset on the next clean head, so a lane that gets stuck again pages again."""
        if st.infra_error_streak >= self._infra_fault_stop_after and not st.lane_stuck_alerted:
            st.lane_stuck_alerted = True
            self._alert_sink.lane_stuck(
                lane,
                detail=(
                    f"{self._stage.value} lane retrying a persistent infra fault "
                    f"({st.infra_error_streak} consecutive, retry_forever)"
                ),
            )

    def _infra_backoff(self, streak: int) -> float:
        """Fix A's exponential-capped head re-pend backoff: ``base * 2**streak`` capped at
        ``infra_fault_backoff_cap`` (base = :data:`_LANE_ERROR_BACKOFF_SECONDS`). The exponent is
        clamped so a never-resetting ``retry_forever`` streak can't blow up ``2**streak`` (base * 2**6
        already exceeds the ~60 s cap). 10 consecutive zero-progress faults span ~4 min of wall clock —
        the count is really a duration gate."""
        return _capped_backoff(_LANE_ERROR_BACKOFF_SECONDS, streak, self._infra_fault_backoff_cap)

    def _page_held_lane(self, lane: str, what: str, failures: int) -> None:
        """Raise ``lane_stuck`` once for a lane held by :meth:`_land_while_holding` under
        ``retry_forever``: a held lane never reaches :meth:`_apply_retry`, so the ADR 0070 fix B
        streak cannot page it. Marks the episode alerted, so :meth:`_maybe_lane_stuck_alert` does
        not page it again once the write lands, and an episode already alerted (the head's hold,
        then the tail's) is not paged again. A sink that raises is logged and swallowed, as
        :meth:`_to_stopped` does, because the serializer still holds the lane and must not die on
        an alert."""
        st = self._states.get(lane)
        if st is not None:
            if st.lane_stuck_alerted:
                return
            st.lane_stuck_alerted = True
        try:
            self._alert_sink.lane_stuck(
                lane,
                detail=(
                    f"{self._stage.value} lane held: {what} failed {failures} consecutive "
                    "times; retrying (retry_forever)"
                ),
            )
        except Exception:  # noqa: BLE001 — an alert must not kill the serializer holding the lane
            log.warning(
                "StageDispatcher %s: lane_stuck alert for lane %s failed",
                self._stage.value,
                lane,
                exc_info=True,
            )

    def _hold_abandoned(self, lane: str) -> bool:
        """Whether a ``pause_lane`` waits on this lane, so its hold ends and the terminal transition
        reaches PAUSED. On every stage: at least a stop or pause of an outbound (an operator's, a
        schedule window's or a DR park's) pauses an OUTBOUND lane."""
        st = self._states.get(lane)
        return st is not None and st.pause_pending

    async def _slept_into_stop(self, seconds: float) -> bool:
        await self._sleep_or_stop(seconds)
        return self._stop.is_set()

    async def _write_once(
        self, lane: str, what: str, write: Callable[[], Awaitable[object]], failed: HoldResult
    ) -> HoldResult:
        """Send ``write`` once, best-effort, as every re-pend was before BACKLOG #1611: LANDED, or
        ``failed`` when it raises, logged."""
        try:
            await write()
        except Exception:  # noqa: BLE001 — one best-effort write; the rows stay INFLIGHT
            log.warning(
                "StageDispatcher %s lane %s: %s failed; not retried",
                self._stage.value,
                lane,
                what,
                exc_info=True,
            )
            return failed
        return HoldResult.LANDED

    async def _land_while_holding(
        self,
        lane: str,
        what: str,
        write: Callable[[], Awaitable[object]],
        fence: RependFence,
    ) -> HoldResult:
        """Run ``write``, a re-pend of rows this serializer claimed, until it lands, on a capped
        backoff, while the caller holds the lane (BACKLOG #1611). Returns how the hold ended; only
        ``STOPPED`` is a teardown, and :meth:`_run_lane` says what each end does.

        The caller still holds the lane, so nothing claims a later row past the ones being
        re-pended, and no clock or ownership guess is needed: the serializer is the lane's only
        consumer and knows which rows it holds. A failure is logged at WARNING on a backoff (1st,
        2nd, 4th ...) with a line when the write lands; counts and the exception only, never a
        row's content.

        **The first write is always sent; a RETRY only under the fence** (:class:`RependFence`
        says why), read after each backoff, right before it. Not the leader, the serializer sends
        nothing, logs one WARNING, and keeps holding the lane, polling at the base interval: a stop
        (the demotion teardown) returns ``STOPPED``, and leading again under the same lease with no
        teardown (a flap) resumes the retry. Leading under another lease returns ``SUPERSEDED``.

        **A pause ends the hold** (``ABANDONED``). It is read at the base interval through the
        backoff, so a pause, a stop of the outbound, the purge that waits on it and the #122 halt
        of the DELIVERY tier are not held until the store heals. :meth:`_hold_abandoned` says what
        pauses a lane.

        **At ``infra_fault_stop_after`` consecutive failures the policy decides.** Under ``stop``
        the hold ends (``EXHAUSTED``) and :meth:`_run_lane` raises the lane's ``infra_error_streak``
        to the bound, so :meth:`_apply_retry` STOPs the lane with ``connection_stopped``, as a
        persistent T17 fault does; a pending pause wins over that, as it does over a T17 STOP. Under ``retry_forever`` the hold goes on and raises one ``lane_stuck``
        (:meth:`_page_held_lane`)."""
        run = FailureRun()
        while True:
            try:
                await write()
            except Exception as exc:  # noqa: BLE001 — retried while holding the lane; see the docstring
                run = run.record(
                    log,
                    exc,
                    "StageDispatcher %s lane %s: %s failed; holding the lane and retrying, so no "
                    "later row overtakes it",
                    self._stage.value,
                    lane,
                    what,
                    level=logging.WARNING,
                )
                if run.count >= self._infra_fault_stop_after:
                    if self._infra_fault_policy == "stop":
                        return HoldResult.EXHAUSTED
                    if run.count == self._infra_fault_stop_after:
                        self._page_held_lane(lane, what, run.count)
            else:
                run.clear(  # logs only after a failure
                    log,
                    "StageDispatcher %s lane %s: %s",
                    self._stage.value,
                    lane,
                    what,
                    level=logging.WARNING,
                )
                return HoldResult.LANDED
            # One WARNING per leadership loss; a loss after a regain in this retry warns again.
            ended = await wait_to_retry(
                _capped_backoff(
                    _LANE_ERROR_BACKOFF_SECONDS, run.count - 1, _REPEND_RETRY_CAP_SECONDS
                ),
                poll=_LANE_ERROR_BACKOFF_SECONDS,
                sleep=self._slept_into_stop,
                fence=fence,
                abandon=functools.partial(self._hold_abandoned, lane),
                not_leader=functools.partial(
                    log.warning,
                    "StageDispatcher %s lane %s: %s failed %d time(s) and this node is not the "
                    "leader, so no retry is sent; the lane stays held with the rows in flight, "
                    "and the retry resumes only if this node leads again before it stops",
                    self._stage.value,
                    lane,
                    what,
                    run.count,
                ),
            )
            if ended is not None:
                return ended

    async def _drain_lane(
        self, lane: str, items: list[OutboxItem]
    ) -> tuple[_LaneOutcome, list[str], tuple[str, float] | None]:
        """Run each item's body oldest-first. Returns ``(outcome, tail-ids-to-release,
        head-reschedule-or-None)``. On an UNEXPECTED body exception (T17 — a store/handoff/infra fault
        or any raise from OUTSIDE the per-item body) at item ``i``: the head ``items[i]`` was NOT
        resolved, so it is **re-pended with a durable exponential backoff** (fix A — the returned
        ``(head_id, next_attempt_at)``; the caller performs the store write) and its unprocessed tail
        ``items[i+1:]`` is released; the already-RESOLVED prefix ``items[0:i]`` is left alone. Together
        that returns the whole failed set ``items[i:]`` to PENDING (never ``items[1:]``, which stranded
        ``items[0]`` INFLIGHT — invisible to ``claim_fifo_heads``/``list_fifo_lanes`` — and let
        ``items[1]`` overtake it, a per-lane FIFO break with no SQL guard; ADR 0066 §7 neg-1). The head
        is **re-pended not-due** (not plain-released past-due), so ``list_fifo_lanes`` reports it not-due
        and the sweep arms an exact re-claim timer instead of re-readying it ~4×/s — the ADR 0070 fix A
        spin collapse. The body-owned RETRY/STOP paths (``:534``) are UNCHANGED — the body already
        wrote the head's terminal state, so ``is_infra_fault`` stays False there (never trips fix B)."""
        i = 0
        try:
            for i, item in enumerate(items):
                if item.open_fault is not None:
                    # The claim could not open this row for a reason that is not the row (a key
                    # service with no verdict, a failed store read or dead-letter write), so it is
                    # an infra fault at this item, never content poison (BACKLOG #5735). It takes
                    # the T17 outcome directly and this claim-set fault is not raised: a raise would
                    # give it a traceback reaching this frame, whose `items` can hold other rows'
                    # plaintext (BACKLOG #6706). T17 logs a fresh, never-raised copy with no
                    # traceback, cause or context. A QueueOpenFault the re-ingress body raises does
                    # reach this frame, where `items` are response tokens holding references
                    # (BACKLOG #5727; QueueOpenFault's docstring says what that traceback holds).
                    return self._infra_fault_outcome(
                        lane, items, i, _fresh_open_fault(item.open_fault)
                    )
                result = await self._process_item(lane, item)
                if result.kind is LaneResultKind.RESOLVED:
                    continue
                tail = [it.id for it in items[i + 1 :]]
                made_progress = i > 0
                if result.kind is LaneResultKind.RETRY:
                    return (
                        _LaneOutcome(
                            LaneResultKind.RETRY,
                            result.retry_until,
                            made_progress=made_progress,
                            hand_back=result.hand_back,
                        ),
                        tail,
                        None,  # the body already re-pended the head itself; no reschedule here
                    )
                return (
                    _LaneOutcome(LaneResultKind.STOP, made_progress=made_progress),
                    tail,
                    None,  # content STOP: the body owns the head per InternalErrorPolicy — untouched
                )
            return _LaneOutcome(None), [], None  # all RESOLVED
        except asyncio.CancelledError:
            raise  # teardown: leave the whole prefix INFLIGHT for reset_stale_inflight (crash-safety)
        except RependSuperseded as exc:
            # The store's lease guard refused the body's own write: no write for this claim at all,
            # so no head reschedule is returned. A lease change says nothing about the lane's
            # health, so it is not counted toward the infra-fault STOP bound either.
            outcome, tail, _head = self._infra_fault_outcome(lane, items, i, exc)
            return replace(outcome, superseded=True, is_infra_fault=False), tail, None
        except Exception as exc:  # noqa: BLE001 — T17 machinery fault: re-pend head w/ backoff, release tail
            return self._infra_fault_outcome(lane, items, i, exc)

    def _infra_fault_outcome(
        self, lane: str, items: list[OutboxItem], i: int, exc: Exception
    ) -> tuple[_LaneOutcome, list[str], tuple[str, float] | None]:
        """The T17 outcome for an infra fault ``exc`` at ``items[i]`` (see :meth:`_drain_lane`)."""
        # Fix A: re-pend the UNHANDLED head items[i] at an exponential-capped backoff so it reads
        # NOT-due (collapsing the spin). A zero-progress (i==0) fault escalates the backoff by the
        # lane's streak; a fault that made forward progress (i>0) resets the streak (fix B terminal
        # block), so it retries at the base backoff.
        st = self._states.get(lane)
        streak = st.infra_error_streak if (st is not None and i == 0) else 0
        park_until = self._clock() + self._infra_backoff(streak)
        if isinstance(exc, RependWithoutFault):
            # Not a fault (BACKLOG #6830), so no traceback; still counted and backed off as one, so
            # the STOP bound still holds if whatever raises it never stops.
            log.info(
                "StageDispatcher %s lane %s: item %d handed back (%s); re-pending head until %.3f",
                self._stage.value,
                lane,
                i,
                type(exc).__name__,
                park_until,
            )
        elif isinstance(exc, RependSuperseded):
            # A lease change, not a fault: the body's hold already logged the refusal. The body's
            # own fault is named by type only; it is this claim's, and nothing will retry it here.
            log.warning(
                "StageDispatcher %s lane %s: item %d failed (%s) and the store's lease guard "
                "refused its own re-pend, so this node sends no further write for the claim, the "
                "head's T17 re-pend included; its rows stay in flight for the leading node's "
                "recovery",
                self._stage.value,
                lane,
                i,
                type(exc.__cause__).__name__,
            )
        else:
            log.error(
                "StageDispatcher %s lane %s serializer failed at item %d (T17 infra fault); "
                "re-pending head with backoff until %.3f",
                self._stage.value,
                lane,
                i,
                park_until,
                exc_info=exc,
            )
        head_id = items[i].id
        tail = [it.id for it in items[i + 1 :]]  # tail only — the head is re-pended, not released
        return (
            _LaneOutcome(
                LaneResultKind.RETRY, park_until, is_infra_fault=True, made_progress=(i > 0)
            ),
            tail,
            (head_id, park_until),
        )

    # --- lane state transition helpers --------------------------------------

    def _to_ready(self, lane: str, *, woken: bool) -> None:
        """Move a lane to READY and enqueue it (clearing dirty). Used by T10/T11 and the claim-error
        return path — the caller has already released the slot."""
        st = self._states[lane]
        st.phase = _LanePhase.READY
        st.dirty = False
        st.ready_woken = woken
        self._enqueue(lane)

    def _to_paused(self, lane: str, st: _LaneState) -> None:
        """Land a quiesced lane's pending operator pause: PAUSED, and tell the runner."""
        st.phase = _LanePhase.PAUSED
        st.pause_pending = False
        st.dirty = False
        st.gated = False
        self._fire_paused(lane)

    def _to_stopped(
        self, lane: str, st: _LaneState, detail: str, *, unlanded: bool = False
    ) -> None:
        """STOP a lane and raise ``connection_stopped``. ``unlanded`` records whether this STOP
        left claimed rows in flight (:meth:`stopped_holding_rows`). Re-armed only by reload, ``resume_lane``
        (#5700) or ``notify_work`` (:meth:`_unpark`), never by a wake or the sweep. The phase is set first and
        a raising sink is logged, not propagated, as the runner guards the same call: a stop must
        not also kill the claimer or serializer that reached it."""
        st.phase = _LanePhase.STOPPED
        st.unlanded = unlanded
        try:
            self._alert_sink.connection_stopped(lane, detail=detail)
        except Exception:  # noqa: BLE001 — an alert failure must not undo or escalate the stop
            log.warning(
                "StageDispatcher %s alert sink raised on connection_stopped for lane %s",
                self._stage.value,
                lane,
                exc_info=True,
            )

    def _stop_voided(self, lane: str) -> bool:
        """Whether the runner says a T16 STOP of ``lane`` is void (``stop_rearmed``). False when no
        hook is wired, and when the hook raises, which is logged: a fault there keeps the STOP, the
        state the lane had before the hook existed."""
        if self._stop_rearmed is None:
            return False
        try:
            return self._stop_rearmed(lane)
        except Exception:  # noqa: BLE001 — a hook failure must not kill the serializer
            log.warning(
                "StageDispatcher %s stop_rearmed raised for lane %s; stopping it",
                self._stage.value,
                lane,
                exc_info=True,
            )
            return False

    def _report_own_stop(self, lane: str) -> None:
        """Tell the runner (``on_lane_stopped``) about a STOP this dispatcher decided on its own: the
        T17 infra-fault bound or the #2074 claimer-death bound. Called after :meth:`_to_stopped`, so
        after the alert and whether or not it raised: a raising sink does not undo the STOP here.

        NOT for the T16 content STOP. Its body is a runner STOP site, and each such site decides for
        itself whether its STOP is held against the calendar: a credential fault is, a leadership
        loss or a removed inbound is not. Reporting those here would hold lanes nothing needs to
        clear."""
        if self._on_lane_stopped is not None:
            try:
                self._on_lane_stopped(lane)
            except Exception:  # noqa: BLE001 — a hook failure must not undo or escalate the stop
                log.warning(
                    "StageDispatcher %s on_lane_stopped raised for lane %s",
                    self._stage.value,
                    lane,
                    exc_info=True,
                )

    def _end_claim(
        self,
        lane: str,
        st: _LaneState,
        end_ns: int,
        to: _LanePhase,
        *,
        woken: bool | None = None,
        detail: str = "",
    ) -> None:
        """End a CLAIMING lane's episode without a serializer: return its slot, book the episode as
        a drop, and move the lane to ``to``. READY uses ``woken``, defaulting to the lane's own
        ``ready_woken``; STOPPED raises ``connection_stopped`` with ``detail``.

        READY or IDLE on a lane with ``pause_pending`` lands the pause instead (BACKLOG #5699): a
        pause that arrived while the lane was CLAIMING must never leave it claimable, whichever
        release path ends the claim. Such a lane would deliver its next head past the pause.

        BACKLOG #2075. The slot goes back FIRST, and at most once per reservation. If the bookkeeping
        after it raises, the lane is left CLAIMING with its slot already returned, and the claimer
        dies. The respawn's adoption then ends the lane's claim again, and the second release is a
        no-op. Releasing last, in a ``finally``, would instead leak the slot for good if the release
        itself raised after the lane had already left CLAIMING, because nothing would come back."""
        self._release_lane_slot(st)
        self._drop_lane_episode(st, end_ns)
        if to in (_LanePhase.READY, _LanePhase.IDLE) and st.pause_pending:
            to = _LanePhase.PAUSED
        if to is _LanePhase.READY:
            self._to_ready(lane, woken=st.ready_woken if woken is None else woken)
        elif to is _LanePhase.PAUSED:
            self._to_paused(lane, st)
        elif to is _LanePhase.STOPPED:
            self._to_stopped(lane, st, detail)
        else:
            st.phase = to

    def _reserve_lane_slot(self, st: _LaneState) -> None:
        """Take one processing slot for ``st`` (T8). The caller has checked the budget. A lane that
        already holds one would lose a slot for good at its next release, so count it as a
        ``busy_violations`` invariant break."""
        if st.slot_held:
            self._busy_violations += 1
        self._slots_free -= 1
        st.slot_held = True

    def _release_lane_slot(self, st: _LaneState) -> None:
        """Return ``st``'s slot if it still holds one, else do nothing (BACKLOG #2075).

        The phase cannot answer "does this lane hold a slot": a lane whose bookkeeping raised after
        its slot came back is still CLAIMING, and the respawn's adoption, keyed on CLAIMING, used to
        release it a second time. The flag is cleared only after the release returns, so a release
        that raises is retried by whichever path next ends the lane's claim."""
        if st.slot_held:
            self._release_slot()
            st.slot_held = False

    def _lane_done(self, lane: str, st: _LaneState, *, claimed_full: bool) -> None:
        """Every item resolved. Re-arm if a wake raced processing (T14); else, for a FULL batch claimed
        off the sweep/seed rather than a producer wake, re-arm greedily to keep draining (T13b); else go
        IDLE (T13).

        T13b — greedy backlog drain (failover-recovery fix): a lane readied by the sweep/seed
        (``ready_woken is False``) has NO producer driving it, so absent this it advances only one claim
        per ``sweep_interval`` — a large wake-less residue (e.g. a promoted node's recovered routed
        backlog) then can't clear a bounded drain window, stranding acknowledged messages. When such a
        claim came back FULL (``len(items) == per_lane_limit`` ⇒ more due rows likely remain) re-arm at
        once (woken=False, so it stays sweep-sourced). Bounded, not a spin: the first non-full/empty claim
        returns the lane to IDLE. A producer wake mid-drain sets ``dirty`` and takes the T14 path instead,
        so steady-state (wake-driven) behavior is byte-unchanged."""
        if (
            st.dirty
        ):  # T14 — a wake raced processing; re-arm, preserving whether it was a PRODUCER wake
            self._to_ready(lane, woken=st.dirty_woken)
        elif claimed_full and not st.ready_woken:  # T13b
            self._to_ready(lane, woken=False)
        else:  # T13
            st.phase = _LanePhase.IDLE

    def _park(self, lane: str, st: _LaneState, until: float | None) -> None:
        """Retryable head failure (T15): park until the head's re-pended ``next_attempt_at`` and arm an
        exact coalesced timer. A wake meanwhile keeps the lane parked (T6) — the row behind a backing-off
        head is head-of-line blocked; only the timer / a sweep-due / notify_work unparks."""
        st.phase = _LanePhase.PARKED
        st.dirty = False
        st.park_until = until
        st.gated = False  # a backoff park: its timer and the sweep unpark it
        if until is not None:
            self._arm_timer(lane, until)

    def _lane_may_claim(self, lane: str, st: _LaneState) -> bool | None:
        """Ask the pre-claim gate; None when it raised, which is logged. The caller parks the lane
        on a timer rather than letting the raise kill the claimer with the lane popped and READY.

        The fault is logged through the lane's own :class:`FailureRun` (BACKLOG #1844, #5704), so a
        gate that keeps raising for a lane writes that lane's 1st, 2nd, 4th, 8th ... record of a
        cause, each with the run's count and the traceback, rather than one per re-check. The gate
        answering for that lane again closes its run with one recovery line, and :meth:`stop`
        closes a run still open."""
        try:
            may = self._may_claim(lane)
        except Exception as exc:  # noqa: BLE001 — a gate fault must not kill the claimer
            st.gate_faults = st.gate_faults.record(
                log,
                exc,
                "StageDispatcher %s may_claim raised %s for lane %s; parking it for a backoff",
                self._stage.value,
                type(exc).__name__,
                lane,
            )
            return None
        if st.gate_faults.count:
            st.gate_faults = st.gate_faults.clear(
                log,
                "StageDispatcher %s may_claim for lane %s",
                self._stage.value,
                lane,
                level=logging.WARNING,
            )
        return may

    def _park_gated(self, lane: str, st: _LaneState) -> None:
        """Park a lane the pre-claim gate refused (BACKLOG #5704), with no timer: nothing is due to
        re-check, because the gate lifts only when the runner says so, through release_gated. A wake
        meanwhile only sets dirty (T6)."""
        self._cancel_timer(lane)
        st.phase = _LanePhase.PARKED
        st.dirty = False
        st.park_until = None
        st.gated = True

    def release_gated(self, keys: Iterable[str] | None = None) -> None:
        """Unpark lanes the pre-claim gate parked (BACKLOG #5704): ``keys``, or every gate-parked lane
        when None. Sync and await-free. A lane parked for a backing-off head, STOPPED or PAUSED is left
        exactly as it is, so lifting the gate releases no hold and re-arms nothing an operator or the
        T17 bound halted. A lane the gate still refuses parks again at its next chunk assembly."""
        lanes = list(self._states) if keys is None else list(keys)
        for lane in lanes:
            st = self._states.get(lane)
            if st is not None and st.phase is _LanePhase.PARKED and st.gated:
                self._unpark(lane, woken=True)

    def _unpark(self, lane: str, *, woken: bool) -> None:
        """PARKED/STOPPED -> READY (T18/T19): cancel the park timer, clear dirty, enqueue.

        Sharp edge (ADR 0070 fix B, test 3): reset ``infra_error_streak`` ONLY on the STOPPED→READY
        resume — a ``notify_work`` reload re-arm or a ``resume_lane`` operator re-arm (BACKLOG #5700)
        of a deliberately-STOPPED lane, keyed on the lane being STOPPED at entry (the only callers
        that unpark a STOPPED lane). NEVER reset on the shared
        PARKED park-timer / sweep unpark (which keeps ``phase is PARKED`` here): if a still-faulting
        head's park-timer unpark reset the streak, the ``stop`` threshold would never accrue and the
        original ~4×/s spin would silently return. Guard it on the pre-transition phase, not on
        ``woken`` (``notify_work`` unparks a PARKED lane with ``woken=True`` too, and that must NOT
        reset)."""
        self._cancel_timer(lane)
        st = self._states[lane]
        if (
            st.phase is _LanePhase.STOPPED
        ):  # STOPPED to READY resume only — reset the infra-fault and claimer-death streaks
            st.infra_error_streak = 0
            st.lane_stuck_alerted = False
            st.claimer_deaths = 0
        st.phase = _LanePhase.READY
        st.dirty = False
        st.park_until = None
        st.gated = False
        st.ready_woken = woken
        self._enqueue(lane)

    def _release_slot(self) -> None:
        """Return one processing slot to the budget and wake any starved claimer that has queued work
        (so a claimer blocked on budget re-checks). Conservation: slots_free never exceeds the max."""
        if self._slots_free < self._max_processing_lanes:
            self._slots_free += 1
        for claimer in self._claimers:
            if claimer.ready:
                claimer.event.set()

    def _servable_lanes(self) -> int:
        """The lanes that can actually SERVE — the multiplier in ``aggregate_ceiling ~= min(lanes, slots)
        / S_lane``. ``len(self._states)`` would over-count it: a PAUSED (operator-halted) or STOPPED
        (content-halted) lane serves nothing until an operator/reload re-arms it, so counting it inflates
        the printed ceiling. PARKED is deliberately INCLUDED — it is a transient backoff of an otherwise
        servable lane (its timer re-readies it), and excluding it would make the multiplier flap with
        retry noise. O(lanes), and called only on the throttled 5 s emit — never per episode."""
        halted = (_LanePhase.PAUSED, _LanePhase.STOPPED)
        return sum(1 for st in self._states.values() if st.phase not in halted)

    def _emit_lane_episode(self, *, force: bool = False) -> None:
        """Flush the throttled lane-episode window (a no-op between windows). Called from the booking
        sites AND the claimer loop AND once at ``stop()``: booking alone never flushes the FINAL partial
        window of a stage that has gone quiet, which is exactly the drain tail of every bench rung."""
        if not self._lane_episode_timing:
            return
        try:
            self._lane_episode_stats.maybe_emit(
                stage=self._stage.value,
                lanes=self._servable_lanes(),
                slots=self._max_processing_lanes,
                force=force,
            )
        except Exception:  # noqa: BLE001 — a METRICS failure must degrade to silence, never to a wedge
            # This is reached from the serializer's synchronous terminal transition, which runs OUTSIDE a
            # try: a raise there lands after _release_slot() but before _lane_done/_apply_retry, pinning
            # the lane in PROCESSING forever with its slot already returned (the conservation law broken,
            # the lane silently dead, surfaced only as a swallowed line in _on_lane_task_done).
            log.debug("lane episode emit failed", exc_info=True)

    def _book_lane_episode(self, start_ns: int, end_ns: int, *, rows: int, service: bool) -> None:
        """Book ONE lane episode — reserve→release (STEP 4 ARM 1, ``S_lane``).

        ``service=True`` is a COMPLETED SERVICE (the clean-drain branch: a prefix was claimed and every
        item RESOLVED) and lands in ``S_lane``; ``service=False`` is a non-service release (empty / rearm
        / claim error / pause / RETRY / STOP) and lands in ``dropped`` — real lane OCCUPANCY, but not
        service. Both are needed: booking the drops as service would deflate ``S_lane`` toward the bare
        claim time and manufacture the "lanes do not bind" verdict; DISCARDING them would hide that an
        empty-claim lane still cannot serve a delivery while it sits reserved, which is what makes the
        negative branch of the ARM 1 test falsifiable at all (see ``LaneEpisodeTiming``).

        SELF-GUARDING: a zero ``start_ns`` (no open episode — the lever was off when the slot was
        reserved, or a stamp was already consumed) is silently DROPPED, never booked as a 0-length
        sample. ``_release_slot`` CLAMPS an over-release instead of raising and the conservation law is
        asserted only in tests, so a leaked or duplicated stamp would otherwise produce no runtime signal
        at all; degrading it to a lost sample keeps a dispatcher bug from quietly poisoning the very mean
        this exists to measure. Wrapped: a metrics failure must never wedge a lane (see
        :meth:`_emit_lane_episode`)."""
        if not self._lane_episode_timing or start_ns == 0:
            return
        try:
            if service:
                self._lane_episode_stats.record_episode(end_ns - start_ns, rows=rows)
            else:
                self._lane_episode_stats.record_dropped(end_ns - start_ns)
        except Exception:  # noqa: BLE001 — a metrics failure must degrade to silence, never to a wedge
            log.debug("lane episode record failed", exc_info=True)
            return
        # Only a SERVICE book triggers the throttled flush. A drop merely accumulates: the claim round-trip
        # flushes anyway (see _claim_and_dispatch), so an idle-but-churning stage still reports — and a
        # drop-driven emit here would just add a redundant call on the hottest release paths.
        if service:
            self._emit_lane_episode()

    def _drop_lane_episode(self, st: _LaneState, end_ns: int) -> None:
        """Consume ``st``'s open episode stamp and book it as OCCUPANCY (not service). The stamp is
        zeroed UNCONDITIONALLY — a stamp that survived a release could be mis-booked onto the lane's NEXT
        episode, which is the one failure mode `_book_lane_episode`'s zero-guard cannot catch."""
        start_ns = st.episode_start_ns
        st.episode_start_ns = 0
        self._book_lane_episode(start_ns, end_ns, rows=0, service=False)

    def _record_empty(self, *, woken: bool) -> None:
        self._empty.record_empty(woken=woken)

    async def _sleep_or_stop(self, seconds: float) -> None:
        # A set stop is read first: with ``seconds`` 0, wait_for cancels the wait before it runs and
        # raises TimeoutError even on a set Event, so it would wait instead of reading the stop.
        if self._stop.is_set():
            return
        try:  # noqa: SIM105
            await asyncio.wait_for(self._stop.wait(), timeout=seconds)
        except TimeoutError:
            pass

    # --- timers (coalesced, earliest-wins) ----------------------------------

    def _arm_timer(self, lane: str, when: float) -> None:
        """Arm (or refresh) the lane's coalesced timer to fire at ``when`` — EARLIEST-WINS: keep an
        existing earlier deadline, replace a later one. On fire, ``_on_lane_timer`` unparks the lane."""
        existing = self._timer_deadline.get(lane)
        if existing is not None and existing <= when:
            return  # an earlier (or equal) timer already covers it
        self._cancel_timer(lane)
        delay = max(0.0, when - self._clock())
        assert self._call_later is not None  # set in start()
        self._timers[lane] = self._call_later(delay, functools.partial(self._on_lane_timer, lane))
        self._timer_deadline[lane] = when

    def _cancel_timer(self, lane: str) -> None:
        handle = self._timers.pop(lane, None)
        if handle is not None:
            handle.cancel()
        self._timer_deadline.pop(lane, None)

    def _on_lane_timer(self, lane: str) -> None:
        """A park / not-due-sweep / backoff timer fired. Clear it, then unpark a PARKED lane or ready an
        IDLE one (the head's backoff has elapsed). STOPPED/PAUSED/PROCESSING/CLAIMING/READY are left
        alone (a stale fire is a harmless no-op — mark_ready is idempotent by phase; a PAUSED lane in
        particular is never re-armed by a timer, only by resume_lane)."""
        self._timers.pop(lane, None)
        self._timer_deadline.pop(lane, None)
        st = self._states.get(lane)
        if st is None:
            return
        if st.phase is _LanePhase.PARKED and not st.gated:  # T18; a gated park waits for release
            self._unpark(lane, woken=False)  # a due head is a sweep-class readiness, not a wake
        elif st.phase is _LanePhase.IDLE:  # a not-due head became due while the lane was idle
            self.mark_ready(lane, woken=False)

    # --- sweep (T18-T21) — the bounded, clock-driven at-least-once backstop ---

    async def _sweep_loop(self, *, delay: float = 0.0) -> None:
        """Run one sweep every ``sweep_interval`` OR immediately when ``sweep_now`` is set (recovery).
        An independent task, so sustained wake traffic can never starve the backstop (ADR 0066 §4.4).
        ``delay`` is set only on a backed-off supervisor respawn (BACKLOG #1609)."""
        if delay > 0:
            await self._sleep_or_stop(delay)
        while not self._stop.is_set():
            try:  # noqa: SIM105
                await asyncio.wait_for(self._sweep_now.wait(), timeout=self._sweep_interval)
            except TimeoutError:
                pass
            self._sweep_now.clear()
            if self._stop.is_set():
                break
            try:
                await self._run_sweep_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — a sweep error must not kill the backstop
                self._sweep_faults = self._sweep_faults.record(
                    log,
                    exc,
                    "StageDispatcher %s sweep failed",
                    self._stage.value,
                    level=logging.WARNING,
                )
            else:
                if self._sweep_faults.count:
                    self._sweep_faults = self._sweep_faults.clear(
                        log, "StageDispatcher %s sweep", self._stage.value, level=logging.WARNING
                    )
            self._mark_task_healthy(self._task_name(None))  # a pass completed, failed or not

    async def _run_sweep_once(self) -> None:
        """Page ``list_fifo_lanes`` (after-cursor), intersect EACH page with this engine's registry lanes
        (the shard filter — a single capped call could let a foreign shard's earlier lanes crowd owned
        lanes out of the window, silently failing their backstop; D1), and per owned lane: a DUE head ->
        make ready (unparking a PARKED lane whose backoff elapsed — the backstop for a lost park timer);
        a NOT-DUE head -> arm/refresh the lane's coalesced timer at the head's due time (T21)."""
        owned = self._lane_provider()
        now = self._clock()
        after: str | None = None
        while not self._stop.is_set():
            page = await self._store.list_fifo_lanes(
                self._stage.value, now=now, limit=self._sweep_page_limit, after=after
            )
            if not page:
                break
            for lane, head_next_attempt in page:
                if lane not in owned:
                    continue
                if head_next_attempt <= now:
                    self._sweep_ready_due(lane)
                else:  # T21 — not due: arm the exact re-claim timer (unparks when the head becomes due)
                    self._arm_timer(lane, head_next_attempt)
            if len(page) < self._sweep_page_limit:
                break
            after = page[-1][0]  # resume strictly after the last lane

    def _sweep_ready_due(self, lane: str) -> None:
        """The sweep found an owned lane's HEAD due. Ready it per phase (T20), including UNPARKING a
        PARKED lane whose backoff has elapsed (the bounded backstop for a lost park timer — a due head
        is legitimately re-claimable, distinct from a wake behind a still-backing-off head which stays
        parked). A deliberately STOPPED lane is left halted (reload, notify_work or an operator
        resume_lane re-arms it, #5700; the sweep never does)."""
        st = self._states.get(lane)
        if st is None:  # T1 create-or-stick, sweep-sourced
            self.mark_ready(lane, woken=False)
            return
        phase = st.phase
        if phase in (_LanePhase.IDLE, _LanePhase.READY):
            self.mark_ready(lane, woken=False)  # T20
        elif phase is _LanePhase.PARKED and st.gated:
            st.dirty = True  # BACKLOG #5704: a gated park waits for release_gated, not a due head
        elif (
            phase is _LanePhase.PARKED
            and st.stranded is not None
            and st.park_until is not None
            and st.park_until > self._clock()
        ):
            # BACKLOG #5744: the due row is the one behind the stranded rows, so it says nothing
            # about this backoff; the park's own timer ends it.
            st.dirty = True
        elif phase is _LanePhase.PARKED:
            self._unpark(lane, woken=False)  # T18 — backoff elapsed; the backstop
        elif phase in (_LanePhase.CLAIMING, _LanePhase.PROCESSING):
            st.dirty = True  # the in-flight episode re-claims at its end (T4/T5)
        # STOPPED: leave halted (deliberate). PAUSED: leave halted too — a due head must NEVER wake a
        # deliberately operator-paused lane (only resume_lane re-arms it); the sweep is a no-op here.

    # --- read accessors (test-facing; also the PR4 /stats seam) --------------

    @property
    def running(self) -> bool:
        return self._running

    @property
    def slots_free(self) -> int:
        return self._slots_free

    @property
    def busy_violations(self) -> int:
        return self._busy_violations

    @property
    def claimer_faults(self) -> dict[str, str]:
        """``{claimer task name: reason}`` for each claimer that died and has not recovered per
        :meth:`_mark_task_healthy` (BACKLOG #1609): its partition is not draining. Empty when healthy.

        CLAIMERS only. A dead sweep is respawned and logged the same way, but the claimers keep
        draining on producer wakes without it, so it is not reported as a stage that is not draining."""
        return {
            name: sup.fault
            for name, sup in self._supervised.items()
            if sup.is_claimer and sup.fault is not None and self._fault_active(sup)
        }

    @property
    def respawns(self) -> int:
        """How many claimer/sweep tasks the supervisor has respawned since construction."""
        return self._respawns

    @property
    def processing_lanes(self) -> int:
        return len(self._lane_tasks)

    @property
    def paused_count(self) -> int:
        """Number of lanes currently in the operator-PAUSED phase — a PR4 /stats gauge (test-facing)."""
        return sum(1 for st in self._states.values() if st.phase is _LanePhase.PAUSED)

    @property
    def empty_claims(self) -> tuple[int, int, int]:
        """(total, wake_fanout, idle_poll) — the B11 split. Reads the delegated counter: the injected
        observer (PR4's runner ``EmptyClaimCounters``) or the private :class:`_LocalEmptyCounter`
        default. The observer Protocol pins only the record_* methods, so read the triple
        defensively."""
        e = self._empty
        return (getattr(e, "total", 0), getattr(e, "wake_fanout", 0), getattr(e, "idle_poll", 0))

    @property
    def claim_lock_timeouts(self) -> int:
        """Claim ROUND-TRIPS this dispatcher's store aborted on a lock timeout (BACKLOG #1270).

        A different unit from :attr:`empty_claims`, which counts LANES — one aborted 256-lane chunk is
        256 there and 1 here. Read defensively for the same reason as the triple above."""
        return int(getattr(self._empty, "claim_lock_timeouts", 0))

    @property
    def claim_head_skips(self) -> int:
        """LANE claims that came back EMPTY because the store skipped a due head it could not lock
        (BACKLOG #1270). Lanes, like :attr:`empty_claims`. Not quite a subset of that total: a lane an
        operator paused mid-claim goes straight to PAUSED without an empty booking."""
        return int(getattr(self._empty, "claim_head_skips", 0))

    def phase(self, key: str) -> _LanePhase | None:
        st = self._states.get(key)
        return st.phase if st is not None else None

    def paused(self, key: str) -> bool:
        """Whether ``key`` is in the operator-PAUSED phase (mirrors :meth:`phase`; the runner reads it
        to gate outbound status/purge). False for an unknown lane."""
        st = self._states.get(key)
        return st is not None and st.phase is _LanePhase.PAUSED

    def stopped(self, key: str) -> bool:
        """Whether ``key`` is in the STOPPED phase (a STOP not yet re-armed). The runner reads it before
        a :meth:`notify_work` broadcast, to know which lanes the broadcast is about to re-arm. The
        outbound status reads do not read it: they read the runner's stop-hold record
        (``RegistryRunner.outbound_stop_held`` says why). False for an unknown lane."""
        st = self._states.get(key)
        return st is not None and st.phase is _LanePhase.STOPPED

    def stopped_holding_rows(self, key: str) -> bool:
        """Whether ``key`` is STOPPED by an episode that ended with claimed rows still in flight,
        whose re-pend did not land (BACKLOG #5704). A re-arm of such a lane would claim past them,
        so the log halt's recovery restart leaves it STOPPED. False for an unknown lane."""
        st = self._states.get(key)
        return st is not None and st.phase is _LanePhase.STOPPED and st.unlanded

    def is_dirty(self, key: str) -> bool:
        st = self._states.get(key)
        return st.dirty if st is not None else False

    def park_until(self, key: str) -> float | None:
        st = self._states.get(key)
        return st.park_until if st is not None else None

    def infra_error_streak(self, key: str) -> int:
        """The lane's consecutive zero-progress T17 infra-fault count (ADR 0070 fix B) — test/stats
        facing. 0 for an unknown lane."""
        st = self._states.get(key)
        return st.infra_error_streak if st is not None else 0

    def claimer_death_streak(self, key: str) -> int:
        """The lane's consecutive claimer deaths during its dispatch (BACKLOG #2074) — test/stats
        facing. 0 for an unknown lane."""
        st = self._states.get(key)
        return st.claimer_deaths if st is not None else 0
