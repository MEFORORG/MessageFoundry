# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Engine-side sampling — the aggregate view the per-message metrics can't give.

Polls the engine's HTTP API on an interval (``/stats``, ``/connections``, ``/status``) to track
engine-side throughput (Δdone/Δt), backlog, dead-letter accumulation, and DB/WAL growth over the run,
then measures **drain time** after offered load stops. The :class:`~messagefoundry.apiclient`
``EngineClient`` is synchronous (httpx), so every call runs in a thread via ``run_in_executor`` — the
load engine's event loop is never blocked. The harness reaches the engine only through this API; it
never touches the store.

**A signed-in read is not free, and the poller's own reads are in the numbers.** For every
signed-in request the engine stamps the session's last use, one commit. With
``[security].audit_all_authorization_decisions`` on, the shipped default, it also audits the
grant: a second commit and an audit row. A sample is three requests to EACH shard, so its cost
scales with the shard count. Measured 2026-10-10 on one idle SQLite engine: six commits a sample
with the audit on, three with it off.

So this poller measures its own cost rather than assuming one (vault BACKLOG #2794).
:meth:`EnginePoller.calibrate` takes samples back to back at idle, before load. The cheapest
pair's ``committed_txns`` delta is the cost of one sample on this engine, backend, shard count and
audit setting. Every sample also carries ``poller_requests``: the requests each shard handled up to
its ``/stats`` read. A renewal's sign-in is counted apart, as ``poller_renewals``, because
calibration never measured one. The load report takes the poller's
share off ``txn/msg`` and keeps the raw figure beside it.

Subtraction fixes the COUNT, not the perturbation. Those commits take the same write lock as the
pipeline's, so the pipeline still waited on them. Only a slower poll, or unaudited reads, shrinks
that.

**Cluster-wide aggregation.** A ``messagefoundry supervise`` cluster spreads inbounds across several
shard subprocesses, each with its own API. The poller takes a **list** of engine base-URLs (the
primary ``--engine`` plus any ``--shard-engine``, de-duped), polls each in turn off the event loop,
and **sums** each shard's read/written/pending/inflight/in_pipeline/queue_depth/dead into one cluster
sample (the sum is order-independent, so the sequential per-shard reads need no ordering), whose
``backlog`` is then derived from those sums (see :attr:`EngineSample.backlog`) — so the no-loss
reconcile compares cluster-aggregate ``read``/``written``/``backlog`` against the (already cluster-
aggregate) client ``sent``/``sink_received``, and drain requires **every** shard to empty. With a
single URL (the default) a sample is byte-identical to the one-shard behavior.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TypeVar
from urllib.parse import urlsplit

import httpx

from harness.load import rigadmin
from harness.load.metrics import Counters
from messagefoundry.apiclient import ApiError, EngineClient

_log = logging.getLogger(__name__)

#: Hosts whose engine this harness could have spawned itself. Mirrors apiclient's own loopback set;
#: kept local rather than importing a private name from that package.
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})

_T = TypeVar("_T")


#: Samples the idle calibration takes, so it has this many minus one back-to-back pairs.
_CALIBRATION_SAMPLES = 4


def _engine_handled(exc: ApiError) -> bool:
    """Whether a failed call reached the engine, so it is counted as a poller request.

    The rule is "the engine got the request", because what a FAILED request committed is not
    knowable from here: anywhere from none (a 503 before the sign-in gate) to three (a 403 that
    stamps the session, then audits the denial). Each counted one is charged at the read rate, so
    the poller-removed figure is approximate by that much on a run with failed requests.

    - Any status means the engine replied.
    - No status and nothing chained means the engine replied and the client could not decode the
      reply ("invalid response from engine"); the client never chains that error (BACKLOG #2085).
    - A chained connect failure means the request never arrived. Any other transport failure
      came after the request was sent."""
    if exc.status is not None:
        return True
    cause = exc.__cause__
    return cause is None or not isinstance(cause, (httpx.ConnectError, httpx.ConnectTimeout))


def _first_not_none[T](values: Iterable[_T | None]) -> _T | None:
    """The first non-``None`` value, or ``None`` if all are ``None`` (per-process gauges: the connscale
    harness drives a single engine, so this is exactly that engine's reading)."""
    for value in values:
        if value is not None:
            return value
    return None


def _pool_attr(status: Any, name: str) -> int | None:
    """Read ``status.pool.<name>`` (the server-only pool field), or ``None`` on SQLite / an older
    engine whose ``SystemStatus`` has no ``pool`` field."""
    pool = getattr(status, "pool", None)
    if pool is None:
        return None
    value = getattr(pool, name, None)
    return int(value) if value is not None else None


def _pool_wait_attr(status: Any, name: str) -> float | None:
    """Read ``status.pool.acquire_wait.<name>`` (the PRIMARY pool-wait percentiles), or ``None``."""
    pool = getattr(status, "pool", None)
    if pool is None:
        return None
    wait = getattr(pool, "acquire_wait", None)
    if wait is None:
        return None
    value = getattr(wait, name, None)
    return float(value) if value is not None else None


@dataclass(frozen=True)
class EngineSample:
    """One engine-side observation. ``read``/``written``/``done``/``dead`` are cumulative since engine
    start, so run totals are last − first. Under a multi-engine-shard cluster most fields are the
    **sum** across all polled engine shards, store-wide gauges included (BACKLOG #5950). At least
    the per-process executor gauges (the busiest engine shard's), the pool snapshot and the uptime
    are not; :meth:`EnginePoller._sample_sync` names the rule per field."""

    elapsed_s: float
    pending: int  # outbound stage, status=pending
    inflight: int  # outbound stage, status=inflight
    done: int  # outbound stage, status=done (delivered)
    dead: int  # outbound stage, status=dead (dead-lettered)
    read: int  # Σ inbound `read` (messages received)
    written: int  # Σ outbound `written` (deliveries made)
    out_dead: int  # Σ outbound `errored` (deliveries dead-lettered)
    queue_depth: int  # Σ outbound queue_depth (pending + inflight)
    in_pipeline: (
        int  # NOT-DONE rows across ALL stages (ingress+routed+outbound) — whole-pipeline gauge
    )
    db_size_bytes: int
    journal_mode: str
    synchronous: (
        str | None
    )  # SQLite durability mode ("normal"/"full"); None on server backends (B7)
    uptime_s: float
    # B11 connection-scale instrumentation (read-only, additive; default 0/None so an OLDER engine
    # without these fields deserializes to zeros — the established back-compat pattern). Summed across
    # engine shards where summable; executor gauges take the busiest engine shard, and the legacy
    # pool gauges the first server-store engine shard reporting one.
    empty_claims: int = 0  # Σ cumulative empty claims (wall #3)
    empty_claims_idle_poll: int = 0  # the idle-poll re-SELECT share
    empty_claims_wake_fanout: int = 0  # the per-commit wake-fanout (thundering-herd) share
    # BACKLOG #1270. A DIFFERENT UNIT from the three above: claim ROUND-TRIPS the store aborted on a
    # lock timeout, not lanes. One aborted 256-lane chunk adds 256 to empty_claims and 1 here, so
    # never divide one by the other. Zero means NOT ESTABLISHED (pooled mode + SQL Server only), not
    # "no contention".
    claim_lock_timeouts: int = 0
    # BACKLOG #1270, the head-of-line skip: LANES (like empty_claims) whose due head the pooled claim
    # skipped past a lock. Zero means NOT ESTABLISHED (pooled mode, server stores only).
    claim_head_skips: int = 0
    # A1 live cost counters (cumulative since engine start; run totals are last − first). committed_txns =
    # physical transactions committed (the 3+2H+2N/msg cost-model currency, ADR 0051); body_copies =
    # raw/payload body strings durably written (the 2+H+N/msg amplification). Σ across shards; default 0 so
    # an older engine without the /stats fields reads as zero.
    # Pool acquire-wait COUNT + MEAN (2026-07-13). PoolWaitInfo exposes both; the poller read only the
    # percentiles. Differencing mean_ms x count across the soak splits a store round-trip into
    # engine-side QUEUEING vs actual STORE SERVICE:  store_service_ms = claim_mean_ms - acquire_wait_mean_ms.
    # Until now the "~2.84 ms round-trip" was never measured -- it was 20 / 7 (ADR 0057 §1).
    pool_acquire_wait_count: int = 0
    pool_acquire_wait_mean_ms: float = 0.0
    committed_txns: int = 0
    body_copies: int = 0
    executor_queue_depth: int | None = None  # default-pool submit-queue depth (wall #1; shim-only)
    executor_busy: int | None = None  # default-pool in-flight count (wall #1; shim-only)
    pool_size: int | None = None  # server-store pool: connections open (wall #2; None on SQLite)
    pool_idle: int | None = None  # server-store pool: connections free (idle==0 ⇒ saturated)
    pool_wait_p50_ms: float | None = None  # PRIMARY wall #2: acquire-wait percentiles (ms)
    pool_wait_p95_ms: float | None = None
    pool_wait_p99_ms: float | None = None
    pool_wait_max_ms: float | None = None
    # ARTIFACT 2 (2026-07-14). The four fields above take the FIRST shard reporting a pool
    # (`_first_not_none`), which MASKS a per-shard bind: one saturated shard among four averages into
    # invisibility if it is not the first. These are the shard-aware aggregates — added rather than
    # redefining the existing ones, so no banked consumer moves. (`pool_wait_max_ms` was briefly flipped to
    # a max-across-shards; that REDEFINED a field `connscale/report.py` emits as `pool_wait.max_ms` under an
    # unbumped SCHEMA_VERSION, so it is back to first-shard and the max lives here, beside its siblings.)
    #
    # `pool_max_size` is the engine's OWN view of its configured maximum (`status.pool.max_size`), which the
    # poller never read. It is the only way to CHECK the harness's requested MEFOR_STORE_POOL_SIZE actually
    # took effect — a mismatch between requested and observed is itself a finding.
    pool_max_size: int | None = None  # configured pool MAXIMUM (per engine process)
    pool_idle_min: int | None = (
        None  # MIN idle across shards (0 ⇒ at least one shard's pool is dry)
    )
    pool_wait_p95_max_ms: float | None = (
        None  # MAX p95 across shards — the un-maskable saturation read
    )
    pool_wait_p99_max_ms: float | None = None
    #: MAX of the per-shard acquire-wait MAXIMUM — "the worst acquire ANY shard saw". The legacy
    #: `pool_wait_max_ms` is first-shard-wins (like its p50/p95/p99 siblings) and stays that way; this is the
    #: across-shard read, and it is the one :meth:`PoolStats.from_sample` uses.
    pool_wait_max_max_ms: float | None = None
    pool_shards_reporting: int = 0  # how many shards reported a pool at all (0 ⇒ SQLite / no pool)
    # vault BACKLOG #2794: the poller's OWN traffic, cumulative like committed_txns, so a run's share
    # is last - first. Each shard's count is taken at its /stats read, the same instant its
    # committed_txns is, so the two deltas cover the same requests. Summed across shards.
    poller_requests: int = 0  # requests the engine answered, renewal probes included
    poller_renewals: int = 0  # sessions the poller signed in again after the engine ended one
    #: Σ inbound ``errored`` from ``/connections`` (BACKLOG #5436): messages received since engine
    #: start whose disposition is ERROR. That counts a dead-letter at ANY stage, ingress and routed
    #: included, which ``dead`` and ``out_dead`` (outbound stage only) cannot see, and also a frame
    #: the listener refused and NAKed. Like ``read`` it is cumulative and offset by a per-inbound
    #: stats reset, and a replay of an errored message lowers it. Default 0 for a fake sample.
    in_errored: int = 0
    #: The engine process id each polled engine shard's ``/status`` reported, in URL order. A
    #: restart is a new process, so a change between two samples is a restart. Empty for a fake
    #: sample, or when any engine shard reported none, so there is no identity to compare.
    pids: tuple[int, ...] = ()
    #: When this sample's ``/status`` reads were in flight: the earliest request sent and the
    #: latest reply received across the polled engine shards, on the ``elapsed_s`` clock and
    #: again on this process's wall clock (``time.time()``). The engine reads ``uptime_seconds``
    #: somewhere inside that window, so only these bound when it did (see
    #: ``harness.load.report._counter_reset``). ``None`` for a fake sample.
    status_sent_s: float | None = None
    status_received_s: float | None = None
    status_sent_wall_s: float | None = None
    status_received_wall_s: float | None = None

    @property
    def outbound_backlog(self) -> int:
        """Outbound ``pending + inflight`` alone: the delivery queue, blind to ingress and routed."""
        return self.pending + self.inflight

    @property
    def backlog(self) -> int:
        """Undrained rows in ANY stage -- what every no-loss reconcile's drained term reads.

        It was :attr:`outbound_backlog` alone (BACKLOG #5435), so a router or transform that stalled
        left every accepted message in ingress or routed with this reading 0, and a reconcile run on
        a timed-out drain passed. ``in_pipeline`` already counts the outbound rows, so the two are
        not summed; they come from separate store reads, so the larger one is the fail-closed read.
        On a cluster sample the max is taken over the summed totals, and on a unified store every
        engine shard reports the whole store's ``in_pipeline``, so a nonzero reading can be up to N
        times the true count. Only whether it is zero decides a verdict. An older engine without
        ``in_pipeline`` reads 0 there and keeps the outbound reading.

        The emitted ``no_loss.backlog`` changes meaning with this, under unbumped report
        SCHEMA_VERSIONs: it differs from the old reading only when the final sample holds rows
        upstream of the outbound stage, which is exactly a run the old code could pass with
        ``backlog`` 0. A banked report with ``backlog`` 0 does not show that no rows were stranded.
        """
        return max(self.outbound_backlog, self.in_pipeline)


@dataclass(frozen=True)
class PollerCalibration:
    """What one poller sample costs the engine in commits, measured at idle (vault BACKLOG #2794).

    Samples back to back, before any load: the cheapest pair's ``committed_txns`` delta between
    their ``/stats`` reads is the cost of the ``requests_per_sample`` requests between them. That
    is three per shard,
    so the figure belongs to this engine, backend, shard count and grant-audit setting, and is never
    carried to another run.

    ``commits_per_sample`` is ``None`` when the calibration could not be taken, and ``note`` says
    why. A measured 0 is real only on a counter that moves at all: on PostgreSQL ``committed_txns``
    is unwired (vault BACKLOG #2643), so the report also refuses a 0 there rather than trusting it.
    """

    commits_per_sample: int | None
    requests_per_sample: int = 0
    note: str | None = None


@dataclass(frozen=True)
class _ShardSample:
    """A single shard's contribution to one cluster sample (the per-URL summable parts)."""

    pending: int
    inflight: int
    done: int
    dead: int
    read: int
    written: int
    out_dead: int
    queue_depth: int
    in_pipeline: int
    db_size_bytes: int
    uptime_s: float
    journal_mode: str
    synchronous: str | None
    # B11 (read-only, additive): empty-claim counts (summable) + executor gauges + the server-store
    # pool snapshot. All default 0/None so an older engine without these fields reads as zeros.
    empty_claims: int = 0
    empty_claims_idle_poll: int = 0
    empty_claims_wake_fanout: int = 0
    claim_lock_timeouts: int = 0  # BACKLOG #1270 - ROUND-TRIPS aborted on a lock timeout, not lanes
    claim_head_skips: int = 0  # BACKLOG #1270 - LANES whose due head the claim skipped past a lock
    committed_txns: int = 0  # A1 live cost counter (summable across shards)
    # Pool acquire-wait COUNT + MEAN (2026-07-13) — PoolWaitInfo exposes both; the poller read only the
    # percentiles. mean_ms x count differenced across a soak splits a store round-trip into engine-side
    # QUEUEING vs actual STORE SERVICE. Mirrors the same two fields on EngineSample.
    pool_acquire_wait_count: int = 0
    pool_acquire_wait_mean_ms: float = 0.0
    body_copies: int = 0  # A1 live cost counter (summable across shards)
    executor_queue_depth: int | None = None
    executor_busy: int | None = None
    pool_size: int | None = None
    pool_idle: int | None = None
    pool_wait_p50_ms: float | None = None
    pool_wait_p95_ms: float | None = None
    pool_wait_p99_ms: float | None = None
    pool_wait_max_ms: float | None = None
    #: The engine's OWN configured pool maximum (``status.pool.max_size``) — see EngineSample.pool_max_size.
    pool_max_size: int | None = None
    poller_requests: int = 0  # this shard's poller request count at its /stats read (#2794)
    in_errored: int = 0  # Σ this engine shard's inbound `errored` (BACKLOG #5436)
    pid: int | None = None  # this engine shard's /status pid; see EngineSample.pids
    status_sent_s: float | None = None  # see EngineSample.status_sent_s
    status_received_s: float | None = None
    status_sent_wall_s: float | None = None
    status_received_wall_s: float | None = None


#: The pool ``acquire_wait`` MEAN measured on the STEP-2 rig at the ~16 msg/s broadcast plateau, where the
#: pool provably was NOT the constraint (560 txn/s against 32 fleet-wide connections ⇒ ~21% utilisation).
#: Every tripwire bar below is stated as a multiple of THIS, so the numbers are anchored to a measurement
#: rather than to taste.
POOL_ACQUIRE_WAIT_BASELINE_MS = 0.0135

#: PRE-REGISTERED POOL TRIPWIRE (ARTIFACT 2, 2026-07-14). If any of these fires, the STORE POOL is the
#: constraint and the run's ceiling is a POOL BIND — not a claim wall, not a lane wall. A pool bind strands
#: at outbound, grows claim_mean, and is immune to drive and to the drive box's disk, i.e. it is IDENTICAL
#: to the pooled-claim wall in every column we have ever looked at. This is the discriminator.
#:
#: WARNING: The MEAN is the WEAK instrument and must never be the only one. ``AcquireWaitHistogram.record()`` fires
#: on EVERY acquire (``store/sqlserver.py``), not only ones that waited — so ``count`` is really a
#: store-round-trip counter and ``mean_ms`` is DILUTED by the flood of zero-wait acquires. A pool that is dry
#: 5% of the time (and blocking for 20 ms when it is) still reports a ~1 ms mean. Hence the PRIMARY bar is
#: p95: at a healthy pool the 95th percentile acquire is still ~free, so a p95 in the milliseconds means one
#: acquire in twenty is QUEUEING for a connection.
#:
#: WARNING: THE p95 BAR IS NOT ANCHORED TO A MEASUREMENT ON THIS RIG. :data:`POOL_ACQUIRE_WAIT_BASELINE_MS` is a
#: MEAN, and no p95 was recorded at that known-unbound reference point — so only the SECONDARY (mean) bar is
#: stated as a multiple of a measured baseline. The p95 bar below is imported wholesale from the STEP-4
#: falsifier doc. The JSON therefore emits ``baseline_p95_ms: null`` beside ``p95_ms``, so a reader cannot
#: assume the p95 bar shares the mean's anchor. Record a p95 at the unbound reference rung and restate this
#: as an explicit multiple of it.
_POOL_TRIP_P95_MS = (
    5.0  # the STEP-4 falsifier bar (docs/benchmarks/STEP4-bracket-and-littles-law.md) — UN-ANCHORED
)
#: The p99 bar. ``record()`` fires on EVERY acquire, so the flood of zero-wait acquires dilutes the
#: PERCENTILES as well as the mean: a pool that is dry for 4% of acquires (blocking ~12 ms each) leaves
#: p95 ≈ 0 and mean ≈ 0.5 ms — BOTH bars abstain while the pool is materially constraining. p99 is the only
#: instrument that sees a 1–5% bind, and it is already surfaced per-shard (`pool_wait_p99_max_ms`), so it
#: gets a bar. Same 5 ms value as the p95 bar: at a healthy pool even the 99th-percentile acquire is ~free
#: (baseline mean 0.0135 ms), so 5 ms at p99 is a wall of waiters however few of them there are.
_POOL_TRIP_P99_MS = 5.0
_POOL_TRIP_MEAN_MS = 1.0  # ~74x the measured baseline — a mean this high needs a wall of waiters


@dataclass(frozen=True)
class PoolStats:
    """The store connection pool's saturation evidence for ONE rung — the record that makes a POOL BIND
    impossible to mistake for a claim wall ever again (ARTIFACT 2).

    ``requested`` is what the HARNESS asked for (``MEFOR_STORE_POOL_SIZE`` handed to every ``serve --shard``
    subprocess, per PROCESS); ``max_size`` is what the ENGINE says it configured (``/status`` ``pool.max_size``,
    per process). They are recorded SEPARATELY on purpose: asserting the pool size from the harness's own env
    is exactly the kind of unverified assumption this whole exercise exists to kill, so the run also MEASURES
    it, and a divergence is a finding rather than a silent 8-vs-40.

    All sentinels mean "not measured", never "zero": ``requested`` -1, the ``max_size``/``idle`` fields None,
    and ``shards_reporting`` 0 (which is also the honest reading on SQLite, where there IS no pool)."""

    requested: int = (
        -1
    )  # MEFOR_STORE_POOL_SIZE the harness set on each shard process (-1 = unrecorded)
    max_size: int | None = None  # the engine's OWN configured maximum, per process
    size: int | None = None  # connections currently open
    idle_min: int | None = None  # MIN free connections across shards (0 ⇒ a shard's pool is dry)
    shards_reporting: int = (
        0  # shards that reported a pool (0 ⇒ no pool: SQLite, or /status too old)
    )
    acquire_wait_count: int = 0  # Σ acquires (NOT Σ waits — record() fires on every acquire)
    acquire_wait_mean_ms: float = 0.0  # diluted by zero-wait acquires — SECONDARY evidence only
    acquire_wait_p95_ms: float | None = None  # PRIMARY: max across shards
    acquire_wait_p99_ms: float | None = None
    acquire_wait_max_ms: float | None = None

    @property
    def measured(self) -> bool:
        """A pool was actually observed (some shard reported one). ``False`` ⇒ the tripwire ABSTAINS — it
        never reads "no data" as "no queueing" (the dead-gate failure mode this whole PR is about)."""
        return self.shards_reporting > 0

    @property
    def tripped(self) -> bool:
        """THE PRE-REGISTERED TRIPWIRE: the pool is the constraint. p95 is primary, p99 catches the 1–5%
        bind that dilutes p95 to ~0, and the mean is the weakest (most diluted) bar. Never fires on absent
        data — an unmeasured pool is UNKNOWN, not innocent."""
        if not self.measured:
            return False
        p95 = self.acquire_wait_p95_ms
        p99 = self.acquire_wait_p99_ms
        return (
            (p95 is not None and p95 >= _POOL_TRIP_P95_MS)
            or (p99 is not None and p99 >= _POOL_TRIP_P99_MS)
            or (self.acquire_wait_mean_ms >= _POOL_TRIP_MEAN_MS)
        )

    @property
    def trip_reason(self) -> str | None:
        """WHY it tripped, in the operator's own units, or ``None``. Also reports the un-tripped
        ``idle_min == 0`` observation as advisory — it is read at the DRAIN sample (after the offer stopped),
        where an idle pool is expected, so it is NOT a gate; a mid-hold sampler would be needed for that."""
        if not self.measured:
            return None
        p95 = self.acquire_wait_p95_ms
        p99 = self.acquire_wait_p99_ms
        if p95 is not None and p95 >= _POOL_TRIP_P95_MS:
            return (
                f"pool acquire_wait p95={p95:.3f}ms >= {_POOL_TRIP_P95_MS}ms — one acquire in twenty "
                f"QUEUED for a store connection (baseline {POOL_ACQUIRE_WAIT_BASELINE_MS}ms). THE POOL IS "
                f"THE CONSTRAINT: raise --store-pool-size before attributing this rung to the claim query"
            )
        if p99 is not None and p99 >= _POOL_TRIP_P99_MS:
            return (
                f"pool acquire_wait p99={p99:.3f}ms >= {_POOL_TRIP_P99_MS}ms (p95 is BELOW its bar) — the "
                "pool is dry for a MINORITY of acquires (1-5%), which is exactly the bind that dilutes p95 "
                "and the mean toward zero because record() fires on EVERY acquire, not only on the ones "
                "that waited. THE POOL IS THE CONSTRAINT: raise --store-pool-size before attributing this "
                "rung to the claim query"
            )
        if self.acquire_wait_mean_ms >= _POOL_TRIP_MEAN_MS:
            return (
                f"pool acquire_wait mean={self.acquire_wait_mean_ms:.3f}ms >= {_POOL_TRIP_MEAN_MS}ms "
                f"(~{self.acquire_wait_mean_ms / POOL_ACQUIRE_WAIT_BASELINE_MS:.0f}x the "
                f"{POOL_ACQUIRE_WAIT_BASELINE_MS}ms baseline) — and the mean is DILUTED by zero-wait "
                "acquires, so the true queueing is worse. THE POOL IS THE CONSTRAINT"
            )
        return None

    @property
    def requested_matches_engine(self) -> bool | None:
        """Whether the engine CONFIRMED the pool size the harness requested. ``None`` when either side is
        unrecorded (can't compare). ``False`` is a real finding: the env did not reach the process."""
        if self.requested < 0 or self.max_size is None:
            return None
        return self.requested == self.max_size

    @classmethod
    def from_sample(cls, sample: Any | None, *, requested: int = -1) -> PoolStats:
        """Fold a poller sample (the fleet aggregate at drain) into the rung's pool record. ``None`` sample
        ⇒ everything stays at the not-measured sentinels.

        ``getattr``-with-default throughout, and typed ``Any`` rather than ``EngineSample``, for the same
        reason :meth:`EnginePoller._sample_shard` reads the engine's ``/stats`` that way: the caller may hand
        us a partial/older sample object, and a pool record that RAISES rather than reading "not measured" is
        a measurement instrument that takes the whole bench down with it."""
        if sample is None:
            return cls(requested=requested)
        return cls(
            requested=requested,
            max_size=getattr(sample, "pool_max_size", None),
            size=getattr(sample, "pool_size", None),
            idle_min=getattr(sample, "pool_idle_min", None),
            shards_reporting=int(getattr(sample, "pool_shards_reporting", 0) or 0),
            acquire_wait_count=int(getattr(sample, "pool_acquire_wait_count", 0) or 0),
            acquire_wait_mean_ms=float(getattr(sample, "pool_acquire_wait_mean_ms", 0.0) or 0.0),
            acquire_wait_p95_ms=getattr(sample, "pool_wait_p95_max_ms", None),
            acquire_wait_p99_ms=getattr(sample, "pool_wait_p99_max_ms", None),
            # The ACROSS-SHARD max (`pool_wait_max_max_ms`), not the legacy first-shard `pool_wait_max_ms`:
            # this is the only consumer that wants "the worst acquire ANY shard saw", and reading the legacy
            # field would mask a bind on a non-first shard exactly as the p95/p99 fields used to.
            acquire_wait_max_ms=getattr(sample, "pool_wait_max_max_ms", None),
        )

    def to_json_dict(self) -> dict[str, object]:
        return {
            "requested_pool_size": self.requested,
            "engine_max_size": self.max_size,
            "requested_matches_engine": self.requested_matches_engine,
            "size": self.size,
            "idle_min": self.idle_min,
            "shards_reporting": self.shards_reporting,
            "measured": self.measured,
            # count = Σ ACQUIRES (record() fires on every acquire), so mean_ms is diluted by zero-wait
            # acquires. Emitted with that caveat in the key comment because a reader WILL otherwise treat a
            # small mean as proof of no queueing — the exact fake instrument the tripwire is built around.
            "acquire_wait": {
                "count": self.acquire_wait_count,
                "mean_ms": round(self.acquire_wait_mean_ms, 4),
                "p95_ms": self.acquire_wait_p95_ms,
                "p99_ms": self.acquire_wait_p99_ms,
                "max_ms": self.acquire_wait_max_ms,
                "baseline_mean_ms": POOL_ACQUIRE_WAIT_BASELINE_MS,
                # EXPLICITLY null: no p95 was recorded at the known-unbound reference point, so the p95 BAR
                # below is NOT a multiple of a measurement on this rig (it is the STEP-4 doc's bar). Emitted
                # so a reader does not assume it shares `baseline_mean_ms`'s anchor.
                "baseline_p95_ms": None,
            },
            "tripwire": {
                "p95_ms_bar": _POOL_TRIP_P95_MS,
                "p95_bar_anchored_to_baseline": False,  # see baseline_p95_ms
                "p99_ms_bar": _POOL_TRIP_P99_MS,
                "mean_ms_bar": _POOL_TRIP_MEAN_MS,
                "tripped": self.tripped,
                "reason": self.trip_reason,
            },
        }

    @classmethod
    def from_json_dict(cls, d: Mapping[str, Any]) -> PoolStats:
        wait = d.get("acquire_wait") or {}
        wait_map: Mapping[str, Any] = wait if isinstance(wait, Mapping) else {}

        def _opt_f(key: str) -> float | None:
            v = wait_map.get(key)
            return None if v is None else float(v)

        raw_max = d.get("engine_max_size")
        raw_size = d.get("size")
        raw_idle = d.get("idle_min")
        return cls(
            requested=int(d.get("requested_pool_size", -1)),
            max_size=None if raw_max is None else int(raw_max),
            size=None if raw_size is None else int(raw_size),
            idle_min=None if raw_idle is None else int(raw_idle),
            shards_reporting=int(d.get("shards_reporting", 0)),
            acquire_wait_count=int(wait_map.get("count", 0)),
            acquire_wait_mean_ms=float(wait_map.get("mean_ms", 0.0)),
            acquire_wait_p95_ms=_opt_f("p95_ms"),
            acquire_wait_p99_ms=_opt_f("p99_ms"),
            acquire_wait_max_ms=_opt_f("max_ms"),
        )

    def render(self) -> str:
        if not self.measured:
            return (
                f"store pool: (not measured — no shard reported a pool; requested={self.requested})"
            )
        p95 = "n/a" if self.acquire_wait_p95_ms is None else f"{self.acquire_wait_p95_ms:.3f}ms"
        p99 = "n/a" if self.acquire_wait_p99_ms is None else f"{self.acquire_wait_p99_ms:.3f}ms"
        mismatch = "" if self.requested_matches_engine is not False else "  <= REQUESTED != ENGINE"
        return (
            f"store pool: requested={self.requested} engine_max={self.max_size} "
            f"open={self.size} idle_min={self.idle_min} shards={self.shards_reporting} | "
            f"acquire_wait n={self.acquire_wait_count} mean={self.acquire_wait_mean_ms:.4f}ms "
            f"p95={p95} p99={p99}"
            + mismatch
            + ("  <= POOL BIND (tripwire)" if self.tripped else "")
        )


#: A :class:`PoolStats` with nothing measured — the default when a rung's engine report carried no pool
#: block (an older engine half, a lost ENGINE_RUNG_REPORT, or a SQLite store, which has no pool at all).
EMPTY_POOL_STATS = PoolStats()


def _min_not_none[N: (int, float)](values: Iterable[N | None]) -> N | None:
    """The MIN over the non-``None`` values (``None`` if all are ``None``). Used for pool IDLE: taking the
    FIRST shard's reading (as the legacy fields do) masks a bind on any other shard."""
    seen = [v for v in values if v is not None]
    return min(seen) if seen else None


def _max_not_none[N: (int, float)](values: Iterable[N | None]) -> N | None:
    """The MAX over the non-``None`` values (``None`` if all are ``None``). Used for the pool WAIT
    percentiles and the executor gauges: the fleet is bound if ANY engine shard is bound, so the
    worst engine shard is the reading."""
    seen = [v for v in values if v is not None]
    return max(seen) if seen else None


async def sample_until_reconciled(
    poller: EnginePoller, counters: Counters, *, timeout: float, interval: float
) -> EngineSample | None:
    """Re-sample the engine until the no-loss reconcile condition SETTLES — every CONFIRMED send has
    been read (``read >= sent - timeouts``) and every delivery has reached the sink
    (``sink_received >= written``) — or ``timeout`` elapses. The durable fix for the intake/delivery
    count-lag a noisy runner shows even after a clean drain: assert the actual settled condition, not
    a single fixed-instant sample (mf-ci-test-flakes). The baseline-relative deltas are used,
    mirroring the reconcile. On timeout the last sample is returned and the no-loss check reports the
    residual shortfall honestly (no masking).

    ``sent - timeouts`` because a ``timeouts``-counted message (in-flight at a connection close with
    no ACK seen — a mid-run reset or the stop-grace expiring) is UNCONFIRMED: ``sent`` was counted at
    write-buffer time, so the frame may never have left the closed socket. Waiting for ``read`` to
    reach the full ``sent`` would poll the entire timeout for a message that may never arrive; the
    reconcile applies the same accounting, so the settled condition must match it. With
    ``timeouts == 0`` (every healthy run) this is exactly ``read >= sent``.

    **WHAT BACKS THE STOP CONDITION DEPENDS ON WHICH RECONCILE CONSUMES IT, and the two have
    parted.** This used to say the reconcile "additionally caps how many unconfirmed sends are
    excusable, so a timeout flood still fails the run regardless of when sampling stopped". That
    still holds for the connscale and estate copies. It does NOT hold for the load runner's copy
    (``harness/load/report.py``, this function's caller via ``harness/load/runner.py``): that cap no
    longer decides a verdict. Settling here is therefore not evidence of a clean run for that
    caller — this condition and its remaining checks are the same inequalities. ``_reconcile``'s own
    comment is the source of record for what still fails there and what no longer does; read it
    before treating an early settle as a result."""
    loop = asyncio.get_running_loop()
    base = poller.baseline
    start = loop.time()
    last = poller.final
    while loop.time() - start < timeout:
        sample = await poller.sample_once()
        if sample is not None:
            last = sample
            if base is not None:
                read = sample.read - base.read
                written = sample.written - base.written
                # Settled: every confirmed send fully read AND every counted delivery arrived at the
                # sink AND the pipeline is empty (no in-flight rows that could still move the counts).
                if (
                    read >= counters.sent - counters.timeouts
                    and counters.sink_received >= written
                    # `backlog`, not `in_pipeline` alone: the reconcile's drained term reads it,
                    # and the outbound read can lag the in_pipeline read (BACKLOG #5435).
                    and sample.backlog == 0
                ):
                    return sample
        await asyncio.sleep(interval)
    return last


#: How long a rig waits after a step-up re-proof before the client retries the refused write: just
#: past the engine's default [auth].admin_write_min_interval_seconds (0.15 s).
_STEP_UP_RETRY_GAP_SECONDS = 0.25


def adopt_rig_session(client: EngineClient, url: str, cacert: str | None) -> None:
    """Sign ``client`` in as this run's rig Administrator (:mod:`harness.load.rigadmin`).

    The session is the process's one rig session. An engine that refuses it (HTTP 401) is on a store
    that session is not in, or the session has expired, so the rig signs in again there and the
    client takes the new one.

    An engine that does not answer raises ``ApiError``, as every other client call does, so a caller
    that already treats ``ApiError`` as "not reachable yet" needs no second arm. A refused sign-in is
    not that: it raises :class:`~harness.load.rigadmin.RigSignInRefused`, so a caller waiting for an
    engine to come up does not wait out its whole timeout on a credential the engine will never take.
    """
    try:
        token = rigadmin.session_token(url, cacert=cacert)
        try:
            client.set_token(token)
        except ApiError as exc:
            if exc.status != 401:
                raise
            client.set_token(rigadmin.renew_session(url, token, cacert=cacert))
    except rigadmin.RigUnreachable as exc:
        raise ApiError(str(exc)) from exc

    def _step_up() -> bool:
        # A sensitive route (the reload probe's POST /config/reload) wants a credential proved
        # just now, and since vault BACKLOG #2625 the reload takes a proof bound to its action
        # (X-Step-Up-Action: config_reload), which no sign-in mints. So this client signs in to a
        # session of its OWN and re-proves there: reauth() sends the action the client stashed as
        # `purpose` and adopts the re-keyed token. The rotation touches only that private session,
        # never the one every other client holds, which is why this is not renew_session.
        try:
            client.set_token(rigadmin.sign_in(url, cacert=cacert))
            client.reauth(rigadmin.rig_admin().password)
        except (ApiError, rigadmin.RigAdminError):
            return False
        # The refused POST was an admitted admin write, and the engine refuses another from the same
        # actor sooner than [auth].admin_write_min_interval_seconds after it (0.15 s by default,
        # BACKLOG #2301). A rig re-proves at machine speed, so the retry waits the gap out; a person
        # typing a password never comes near it.
        time.sleep(_STEP_UP_RETRY_GAP_SECONDS)
        return True

    client.set_step_up_handler(_step_up)


#: What opening a poller or a client as the rig Administrator can raise: the engine did not
#: answer, or it answered and refused the sign-in. A runner reports either as a setup failure.
SIGN_IN_ERRORS: tuple[type[Exception], ...] = (ApiError, rigadmin.RigAdminError)

#: The engine's default ``[auth].max_sessions_per_user``, which a rig-started engine runs unless the
#: rig raised it in the node's env (a batch cell does, ``connscale/batchbox.py``); a caller that
#: knows the node's env passes the value it set. The harness imports no engine settings, so
#: ``tests/test_rig_admin.py`` pins this to the engine's default (vault BACKLOG #3241, item 5).
RIG_SESSION_CAP = 5


def rig_client(url: str, *, cacert: str | None, allow_insecure: bool = False) -> EngineClient:
    """An :class:`EngineClient` for ``url``, signed in as the rig Administrator.

    For a one-off read of an engine this harness spawned. The caller closes it."""
    client = EngineClient(url, allow_insecure=allow_insecure, cacert=cacert)
    try:
        adopt_rig_session(client, url, cacert)
    except BaseException:
        client.close()
        raise
    return client


class EnginePoller:
    """Samples one or more engine APIs off the event loop, aggregates them, and detects post-load
    drain across the whole cluster."""

    def __init__(
        self,
        engine_urls: str | Sequence[str],
        token: str | rigadmin.RigSession | None,
        *,
        origin: float,
        allow_insecure: bool = False,
        cacert: str | None = None,
        session_cap: int = RIG_SESSION_CAP,
    ) -> None:
        # `session_cap` is the engine's [auth].max_sessions_per_user, which :meth:`reload_client`
        # keeps a session of headroom under (vault BACKLOG #3241, added item 5).
        self._session_cap = session_cap
        # `token` is a bearer token for an engine started OUTSIDE this harness (the CLI's --token),
        # or `rigadmin.RIG_SESSION` for an engine this harness spawned: the poller then signs in as
        # the run's rig Administrator when it opens, which is after the engine starts. `None` sends
        # no credential, which an engine with sign-in on refuses.
        #
        # Accept a single URL (back-compat) or a list. The first URL is the "primary" whose `client`
        # is exposed for one-off preflight reads (served-ports check). `allow_insecure` (default False)
        # is REQUIRED to poll a REMOTE engine over plaintext http (a co-located loopback engine is
        # always allowed) — the two-box shardcert drives thread it True only under their --insecure,
        # for an engine box that serves plain http; without it EngineClient fail-closes on the
        # non-loopback http URL.
        #
        # It buys UNAUTHENTICATED READS ONLY (BACKLOG #1179): EngineClient refuses to put a bearer
        # token on a cleartext non-loopback hop, so passing `allow_insecure=True` AND a `token`
        # raises at open() rather than sending the token in the clear. The two-box drives
        # (`shardcert._remote_engine_poller`) pass `token=None` with `allow_insecure=True`, and
        # otherwise poll https with REMOTE_RIG_SESSION and the operator's `cacert` (BACKLOG #5640).
        # It also does not make a TLS-serving engine answer http -- a stock engine serves TLS
        # (ADR 0172).
        urls = [engine_urls] if isinstance(engine_urls, str) else list(engine_urls)
        if not urls:
            raise ValueError("EnginePoller needs at least one engine URL")
        # De-dup, order-preserving (primary first): passing the primary --engine ALSO as a
        # --shard-engine would otherwise double-count that shard's read/written/backlog and mask real
        # loss. Distinct shard APIs are unaffected; the single-URL default stays exactly one client.
        seen: set[str] = set()
        deduped: list[str] = []
        for url in urls:
            if url not in seen:
                seen.add(url)
                deduped.append(url)
        self._urls = deduped
        self._token = token
        self._origin = origin
        self._allow_insecure = allow_insecure
        # An explicit PEM wins over `_cacert_for` for every URL: the engine was started OUTSIDE this
        # harness (the CLI's --cacert), so it serves its own minted pair, not the run's anchor.
        self._cacert = cacert
        self._clients: list[EngineClient] = []
        self._samples: list[EngineSample] = []
        self._sample_lock: tuple[asyncio.AbstractEventLoop, asyncio.Lock] | None = None
        # vault BACKLOG #2794: requests each shard answered, by URL index, and renewals in all.
        self._requests = [0] * len(deduped)
        self._renewals = 0
        self._calibration: PollerCalibration | None = None

    @property
    def client(self) -> EngineClient | None:
        """The PRIMARY shard's client (set after :meth:`open`) — for one-off preflight reads.

        A call through it is not in ``poller_requests``, so the load report would leave its commits
        in. During a load run, read through a poller method such as :meth:`served_ports`."""
        return self._clients[0] if self._clients else None

    @property
    def samples(self) -> list[EngineSample]:
        return self._samples

    @property
    def baseline(self) -> EngineSample | None:
        return self._samples[0] if self._samples else None

    @property
    def final(self) -> EngineSample | None:
        return self._samples[-1] if self._samples else None

    @property
    def calibration(self) -> PollerCalibration | None:
        """The idle measurement of this poller's own cost, or ``None`` if :meth:`calibrate` never
        ran. Only the load runner calibrates; every other bench leaves it ``None``."""
        return self._calibration

    async def open(self) -> None:
        await asyncio.get_running_loop().run_in_executor(None, self._open_sync)

    async def close(self) -> None:
        loop = asyncio.get_running_loop()
        clients, self._clients = self._clients, []
        for client in clients:
            await loop.run_in_executor(None, client.close)

    @property
    def holds_rig_session(self) -> bool:
        """Whether this poller signs in as the run's rig Administrator, so it can re-prove."""
        return isinstance(self._token, rigadmin.RigSession)

    async def reload_client(self) -> EngineClient | None:
        """A client of its own on the PRIMARY engine, proved for one reload, for a caller about to
        TIME one; ``None`` when this poller holds no rig session.

        ``POST /config/reload`` wants a proof bound to it (vault BACKLOG #2625). A client without
        one is refused, re-proves and asks again, and all of that would land inside the caller's
        timer. So the proof is made here, outside the timer.

        A separate client, not :attr:`client` (vault BACKLOG #3241). Proving re-keys the session,
        and the sampler reads through :attr:`client` on another thread, so proving on it swapped
        the token under a sample in flight. The caller closes the client with
        :meth:`end_reload_client`, which signs its session out, so a run of reloads holds one
        session at a time against ``[auth].max_sessions_per_user``.

        A ``--token`` poller gets ``None``: the rig holds no password for an engine it did not
        start, so it cannot re-prove there. A failed sign-in or proof is also ``None``; a rig
        caller then reports the reload unmeasured rather than reloading through :attr:`client`,
        whose step-up handler would re-key the sampler's session after all."""
        if not self.holds_rig_session or not self._clients:
            return None
        return await asyncio.get_running_loop().run_in_executor(None, self._reload_client_sync)

    def _reload_client_sync(self) -> EngineClient | None:
        url = self._urls[0]
        # Vault BACKLOG #3241, added item 5: a sign-in past [auth].max_sessions_per_user revokes the
        # rig user's OLDEST session, which is the sampler's. So the rig user's live sessions are
        # counted first, on the sampler's client (a plain read, which re-keys nothing), and at the
        # cap the reload goes unmeasured rather than evicting the sampler. Another rig component
        # signing in between this count and the sign-in below is not seen.
        try:
            # Counted, as every poller request is, so the load report leaves its cost out.
            held = len(self._counted(0, self._clients[0].list_sessions))
        except SIGN_IN_ERRORS as exc:
            _log.warning(
                "reload probe: could not count the rig user's sessions: %s (HTTP %s)",
                type(exc).__name__,
                getattr(exc, "status", None),
            )
            return None
        # A cap of 0 or less is no cap at all to the engine, so it is none here either.
        if 0 < self._session_cap <= held:
            _log.warning(
                "reload probe: the rig user holds %d of %d sessions, so another would evict the "
                "sampler's; the reload goes unmeasured",
                held,
                self._session_cap,
            )
            return None
        cacert = self._cacert or self._cacert_for(url)
        client = EngineClient(url, allow_insecure=self._allow_insecure, cacert=cacert)
        try:
            # The action id is spelled out: the harness does not import engine internals.
            client.set_token(rigadmin.sign_in(url, cacert=cacert))
            client.reauth(rigadmin.rig_admin().password, purpose="config_reload")
        except SIGN_IN_ERRORS as exc:
            # The class and status only: an ApiError's text can carry the engine's reply.
            _log.warning(
                "reload probe: the rig could not prove for the reload: %s (HTTP %s)",
                type(exc).__name__,
                getattr(exc, "status", None),
            )
            self._end_reload_client_sync(client)
            return None
        except BaseException:
            self._end_reload_client_sync(client)
            raise
        return client

    async def end_reload_client(self, client: EngineClient) -> None:
        """Sign out and close a client :meth:`reload_client` returned."""
        await asyncio.get_running_loop().run_in_executor(None, self._end_reload_client_sync, client)

    @staticmethod
    def _end_reload_client_sync(client: EngineClient) -> None:
        try:
            if client.token is not None:
                # A failed sign-out leaves the session to its idle timeout; nothing else holds it.
                with contextlib.suppress(ApiError):
                    client.logout()
        finally:
            client.close()

    async def calibrate(self) -> PollerCalibration:
        """Measure what one sample costs the engine, at idle and before load (vault BACKLOG #2794).

        Call it before the baseline sample, so the calibration's own requests fall outside the
        run. None of its samples joins :attr:`samples`."""
        return await asyncio.get_running_loop().run_in_executor(None, self._calibrate_sync)

    def _calibrate_sync(self) -> PollerCalibration:
        self._calibration = self._measure_poller_cost()
        return self._calibration

    def _measure_poller_cost(self) -> PollerCalibration:
        # Several back-to-back pairs, keeping the cheapest. The engine's own background work at
        # idle (a delivery worker connecting, startup housekeeping) can only ADD commits to a pair,
        # never take any away, so the minimum is the closest bound on the poller alone. Several
        # pairs also mean one sample that fails does not cost the run its figure.
        samples: list[EngineSample | None] = []
        for _ in range(_CALIBRATION_SAMPLES):
            samples.append(self._sample_sync())
            if samples[-2:] == [None, None]:
                break  # an engine that is down: leave it to the preflight to say so, quickly
        pairs = [
            (
                later.committed_txns - earlier.committed_txns,
                later.poller_requests - earlier.poller_requests,
            )
            for earlier, later in zip(samples, samples[1:], strict=False)
            if earlier is not None and later is not None
        ]
        if not pairs:
            return PollerCalibration(None, note="no two calibration samples in a row were answered")
        # A counter that went backwards is an engine that restarted between the reads.
        usable = [
            (commits, requests) for commits, requests in pairs if commits >= 0 and requests > 0
        ]
        if not usable:
            commits, requests = pairs[0]
            return PollerCalibration(
                None, requests, f"calibration read {commits} commits over {requests} requests"
            )
        commits, requests = min(usable, key=lambda pair: pair[0] / pair[1])
        return PollerCalibration(commits, requests)

    def served_ports(self) -> set[int]:
        """The inbound ports the PRIMARY shard serves, or an empty set if it did not answer.

        A run's one read outside the samples. It goes through here so the request is counted:
        it falls between the baseline and the final ``/stats`` read, so its commits do too."""
        if not self._clients:
            return set()
        try:
            rows = self._counted(0, self._clients[0].connections)
        except ApiError:
            return set()
        return {r.port for r in rows if r.port}

    def _counted(self, index: int, call: Callable[[], _T]) -> _T:
        """Make ``call`` against shard ``index``, and count it if it reached the engine.

        The report charges each counted request at the calibrated rate, so a request that never
        arrived must not count. See :func:`_engine_handled` for what a failed one counts as."""
        try:
            result = call()
        except ApiError as exc:
            if _engine_handled(exc):
                self._requests[index] += 1
            raise
        self._requests[index] += 1
        return result

    async def sample_once(self) -> EngineSample | None:
        """Take one sample and append it to :attr:`samples`.

        One at a time. A runner's sampler task and its own bracketing calls (a hold's begin and
        end) can ask at once, and two reads on the executor finish in either order, so a later
        read could land before an earlier one. The restart detector then sees counters go
        backwards between two reads that never did. Serialised, :attr:`samples` is in request
        order."""
        loop = asyncio.get_running_loop()
        async with self._sample_lock_for(loop):
            sample = await loop.run_in_executor(None, self._sample_sync)
            if sample is not None:
                self._samples.append(sample)
        return sample

    async def read_once(self) -> EngineSample | None:
        """Take one sample NOW, without storing it and without waiting for a sample in flight.

        For a reading that must be taken at a given instant, such as the begin and end of a
        hold. Queued behind :meth:`sample_once`, a hold's end bracket waited out the sampler's
        read in flight, so it read the counters after the hold had ended, and the idle wait fell
        inside the rate window and pulled the rate down. Not stored, so :attr:`samples` stays in
        request order for the restart detector."""
        return await asyncio.get_running_loop().run_in_executor(None, self._sample_sync)

    def _sample_lock_for(self, loop: asyncio.AbstractEventLoop) -> asyncio.Lock:
        # One lock per event loop: a poller can outlive the loop that first used it (a test that
        # calls asyncio.run twice), and an asyncio.Lock stays bound to the loop it first waited on.
        if self._sample_lock is None or self._sample_lock[0] is not loop:
            self._sample_lock = (loop, asyncio.Lock())
        return self._sample_lock[1]

    async def run(self, interval: float, stop: asyncio.Event) -> None:
        """Sample every ``interval`` seconds until ``stop`` is set."""
        await self.sample_once()
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                await self.sample_once()

    async def await_drain(
        self, *, timeout: float, interval: float, stop: asyncio.Event | None = None
    ) -> float | None:
        """Poll until the **whole cluster's** pipeline is empty and inbound/delivery counters stop
        moving. Returns seconds-to-drain, or ``None`` on timeout.

        Drain requires ``backlog == 0``, which folds in the *aggregate* ``in_pipeline`` (no
        NOT-DONE rows in ANY stage of ANY shard — ingress, routed, or outbound) with the outbound
        reading, per-edge ``queue_depth`` at zero, and ``read``/``written`` unchanged across a
        poll. Because the cluster sample sums every shard, this only completes once **every** shard reports ``in_pipeline == 0`` and an
        empty backlog. The ``in_pipeline`` gauge (from ``/stats``) closes the prior blind spot: a
        fully **stalled** router/transform leaves the outbound backlog at 0 but ``in_pipeline > 0``,
        so it no longer reads as drained.

        ``stop``, once set, ends the poll with ``None`` before its next sample (a sample already in
        flight finishes first), so a caller can end it early without cancelling a sample on the
        executor (BACKLOG #5977)."""
        loop = asyncio.get_running_loop()
        start = loop.time()
        prev = self.final or await self.sample_once()
        while loop.time() - start < timeout:
            if stop is None:
                try:  # noqa: SIM105 - suppress() would drop the pragma below, which coverage reads
                    await asyncio.wait_for(asyncio.sleep(interval), timeout=interval + 1.0)
                except TimeoutError:  # pragma: no cover - defensive
                    pass
            else:
                # Wait on the event itself, as run() does, so a stop wakes the poll at once.
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), timeout=interval)
                if stop.is_set():
                    return None
            cur = await self.sample_once()
            if cur is None:
                continue
            stable = prev is not None and cur.read == prev.read and cur.written == prev.written
            if cur.backlog == 0 and cur.queue_depth == 0 and stable:
                return loop.time() - start
            prev = cur
        return None

    # --- sync helpers (run in the executor) ----------------------------------

    @staticmethod
    def _cacert_for(url: str) -> str | None:
        """The PEM that verifies ``url``, or None to leave the client's default trust in place.

        Every engine this harness SPAWNS is served with the run's own certificate
        (:mod:`harness.load.tlsmat`), which is handed to the node as operator-supplied ``[api]``
        material -- so a loopback ``https`` URL always pins to that one anchor. Resolving it here
        rather than threading a parameter is what keeps the eleven EnginePoller call sites unchanged:
        minting once per run means there is only ever ONE anchor to resolve.

        A NON-loopback ``https`` URL is an engine on another box (shardcert's two-box rig) whose
        certificate this process has never seen. Returning None there is deliberate: it leaves the
        remote posture exactly as it was rather than pinning it to a cert that cannot match.
        """
        parts = urlsplit(url)
        if parts.scheme != "https":
            return None
        if (parts.hostname or "").lower() not in _LOOPBACK_HOSTS:
            return None
        from harness.load.tlsmat import harness_tls_material

        return harness_tls_material()[0]

    def _open_sync(self) -> None:
        if isinstance(self._token, rigadmin.RigSession) and self._token.supplied:
            rigadmin.require_supplied_credential()
        clients: list[EngineClient] = []
        for url in self._urls:
            cacert = self._cacert or self._cacert_for(url)
            client = EngineClient(url, allow_insecure=self._allow_insecure, cacert=cacert)
            if isinstance(self._token, rigadmin.RigSession):
                adopt_rig_session(client, url, cacert)
            elif self._token:
                client.set_token(self._token)  # does a /me request to validate
            clients.append(client)
        self._clients = clients

    def _sample_sync(self) -> EngineSample | None:
        """Sample every shard and SUM into one cluster observation.

        Reachability mirrors the single-shard semantics: a shard that is transiently unreachable makes
        the whole sample unavailable (return ``None`` → skip this tick, keep polling), rather than
        silently reporting a too-low aggregate that would poison the baseline/final no-loss math."""
        if not self._clients:
            return None
        shard_samples: list[_ShardSample] = []
        for index, (client, url) in enumerate(zip(self._clients, self._urls, strict=True)):
            shard = self._sample_shard(index, client)
            if shard is None:
                self._renew_if_signed_out(index, client, url)
                return None  # one shard unreachable → skip the aggregate (keep polling)
            shard_samples.append(shard)
        # Journal mode + synchronous are reported per shard; they share a backend in practice, so take
        # the first (informational only — neither feeds the no-loss check).
        return EngineSample(
            elapsed_s=time.perf_counter() - self._origin,
            pending=sum(s.pending for s in shard_samples),
            inflight=sum(s.inflight for s in shard_samples),
            done=sum(s.done for s in shard_samples),
            dead=sum(s.dead for s in shard_samples),
            read=sum(s.read for s in shard_samples),
            written=sum(s.written for s in shard_samples),
            out_dead=sum(s.out_dead for s in shard_samples),
            queue_depth=sum(s.queue_depth for s in shard_samples),
            in_pipeline=sum(s.in_pipeline for s in shard_samples),
            db_size_bytes=sum(s.db_size_bytes for s in shard_samples),
            journal_mode=shard_samples[0].journal_mode,
            synchronous=shard_samples[0].synchronous,
            uptime_s=max(s.uptime_s for s in shard_samples),
            # B11: empty-claim counts SUM across shards (each shard runs its own workers). Executor
            # gauges + the pool snapshot are per-process; take the MAX queue depth/busy and the first
            # shard reporting a pool (in practice the connscale harness runs a single engine, so this
            # is exactly that one engine's reading). The executor pair read the first engine shard
            # until BACKLOG #5950 item 1, which hid a saturated executor on any later engine shard.
            # Unlike `pool_wait_max_ms` below, this moves no banked key: the MAX was these fields'
            # stated meaning, and their only reader, connscale/runner.py, polls a single engine.
            # Each is its own peak, so one sample's two figures can come from different processes.
            empty_claims=sum(s.empty_claims for s in shard_samples),
            empty_claims_idle_poll=sum(s.empty_claims_idle_poll for s in shard_samples),
            empty_claims_wake_fanout=sum(s.empty_claims_wake_fanout for s in shard_samples),
            claim_lock_timeouts=sum(s.claim_lock_timeouts for s in shard_samples),  # #1270
            claim_head_skips=sum(s.claim_head_skips for s in shard_samples),  # #1270
            committed_txns=sum(s.committed_txns for s in shard_samples),  # A1
            body_copies=sum(s.body_copies for s in shard_samples),  # A1
            # Pool acquire-wait: the COUNT sums across shards, but the MEAN must be N-WEIGHTED —
            # a plain mean-of-means would let an idle shard with 3 waits outvote a busy one with 3,000.
            pool_acquire_wait_count=sum(s.pool_acquire_wait_count for s in shard_samples),
            pool_acquire_wait_mean_ms=(
                sum(s.pool_acquire_wait_mean_ms * s.pool_acquire_wait_count for s in shard_samples)
                / _wait_n
                if (_wait_n := sum(s.pool_acquire_wait_count for s in shard_samples))
                else 0.0
            ),
            executor_queue_depth=_max_not_none(s.executor_queue_depth for s in shard_samples),
            executor_busy=_max_not_none(s.executor_busy for s in shard_samples),
            pool_size=_first_not_none(s.pool_size for s in shard_samples),
            pool_idle=_first_not_none(s.pool_idle for s in shard_samples),
            pool_wait_p50_ms=_first_not_none(s.pool_wait_p50_ms for s in shard_samples),
            pool_wait_p95_ms=_first_not_none(s.pool_wait_p95_ms for s in shard_samples),
            pool_wait_p99_ms=_first_not_none(s.pool_wait_p99_ms for s in shard_samples),
            pool_wait_max_ms=_first_not_none(s.pool_wait_max_ms for s in shard_samples),
            # ARTIFACT 2: the shard-aware pool aggregates. The `_first_not_none` fields above are kept
            # byte-identical — `pool_wait_max_ms` is read by `connscale/runner.py` and emitted as
            # `pool_wait.max_ms` in connscale's OWN report (SCHEMA_VERSION 1), so flipping its aggregation
            # here would silently move a banked key in another bench with no schema bump. It MASKS a
            # per-shard bind, so the honest across-shard reads are ADDED beside it (the same pattern as the
            # p95/p99 pair) and `PoolStats.from_sample` reads those. `pool_max_size` is a per-process CONFIG
            # value (identical across shards by construction), so first-wins is right for it.
            pool_max_size=_first_not_none(s.pool_max_size for s in shard_samples),
            pool_idle_min=_min_not_none(s.pool_idle for s in shard_samples),
            pool_wait_p95_max_ms=_max_not_none(s.pool_wait_p95_ms for s in shard_samples),
            pool_wait_p99_max_ms=_max_not_none(s.pool_wait_p99_ms for s in shard_samples),
            pool_wait_max_max_ms=_max_not_none(s.pool_wait_max_ms for s in shard_samples),
            pool_shards_reporting=sum(1 for s in shard_samples if s.pool_size is not None),
            poller_requests=sum(s.poller_requests for s in shard_samples),  # #2794
            poller_renewals=self._renewals,  # #2794
            # Per engine shard, like `read`: /connections carries only that engine's own inbounds.
            in_errored=sum(s.in_errored for s in shard_samples),  # BACKLOG #5436
            # A partial tuple would compare unequal to a full one and read as a restart.
            pids=(
                ()
                if any(s.pid is None for s in shard_samples)
                else tuple(s.pid for s in shard_samples if s.pid is not None)
            ),
            status_sent_s=_min_not_none(s.status_sent_s for s in shard_samples),
            status_received_s=_max_not_none(s.status_received_s for s in shard_samples),
            status_sent_wall_s=_min_not_none(s.status_sent_wall_s for s in shard_samples),
            status_received_wall_s=_max_not_none(s.status_received_wall_s for s in shard_samples),
        )

    def _renew_if_signed_out(self, index: int, client: EngineClient, url: str) -> None:
        """After a failed sample, sign a rig poller in again if the engine has ended its session.

        A session has an absolute lifetime, and a soak can outlast it. Without this the poller would
        read "unreachable" for the rest of the run. One ``/auth/me`` per failed sample is the whole
        cost, and an engine that is really down answers nothing, so nothing is renewed."""
        if not isinstance(self._token, rigadmin.RigSession):
            return
        try:
            self._counted(index, client.me)
        except ApiError as exc:
            if exc.status != 401:
                return
        else:
            return
        try:
            adopt_rig_session(client, url, self._cacert or self._cacert_for(url))
        except (ApiError, rigadmin.RigAdminError):
            return  # still not reachable, or refused: the next failed sample tries again
        # A sign-in commits more than a read does, and calibration never measured one, so it is
        # counted apart rather than charged at the read rate (vault BACKLOG #2794).
        self._renewals += 1

    def _sample_shard(self, index: int, client: EngineClient) -> _ShardSample | None:
        try:
            stats = self._counted(index, client.stats)
            # Taken here, at the /stats read, so it counts the same requests the committed_txns in
            # that reply does: the engine commits a request's session stamp and grant audit before
            # its handler reads the counter.
            requests_at_stats = self._requests[index]
            conns = self._counted(index, client.connections)
            status_sent_wall_s = time.time()
            status_sent_s = time.perf_counter() - self._origin
            status = self._counted(index, client.status)
            status_received_s = time.perf_counter() - self._origin
            status_received_wall_s = time.time()
        except ApiError:
            return None  # transient unreachability — caller skips the whole sample
        ob = stats.outbox_by_status
        # `read` is populated only on inbound rows, `written` only on outbound rows — so summing the
        # non-None values partitions inbound vs outbound without guessing role/direction strings.
        read = sum(r.read for r in conns if r.read is not None)
        written = sum(r.written for r in conns if r.written is not None)
        out_dead = sum(r.errored or 0 for r in conns if r.written is not None)
        # The same `errored` field on the inbound rows means something else: messages whose
        # disposition is ERROR, a dead-letter at any stage included (BACKLOG #5436).
        in_errored = sum(r.errored or 0 for r in conns if r.read is not None)
        queue_depth = sum(r.queue_depth or 0 for r in conns if r.queue_depth is not None)
        return _ShardSample(
            pending=ob.get("pending", 0),
            inflight=ob.get("inflight", 0),
            done=ob.get("done", 0),
            dead=ob.get("dead", 0),
            read=read,
            written=written,
            out_dead=out_dead,
            queue_depth=queue_depth,
            in_pipeline=stats.in_pipeline,
            db_size_bytes=status.db.size_bytes,
            uptime_s=status.engine.uptime_seconds,
            journal_mode=status.db.journal_mode,
            synchronous=status.db.synchronous,
            # B11 read-only instrumentation. getattr-with-default so an OLDER engine (whose
            # StatsResponse/SystemStatus lack these fields) reads as zeros/None — the established
            # back-compat pattern (mirrors in_pipeline/synchronous). `pool` is the server-only field
            # (None on SQLite); its acquire_wait sub-object carries the PRIMARY pool-wait percentiles.
            empty_claims=getattr(stats, "empty_claims", 0) or 0,
            empty_claims_idle_poll=getattr(stats, "empty_claims_idle_poll", 0) or 0,
            empty_claims_wake_fanout=getattr(stats, "empty_claims_wake_fanout", 0) or 0,
            claim_lock_timeouts=getattr(stats, "claim_lock_timeouts", 0) or 0,  # BACKLOG #1270
            claim_head_skips=getattr(stats, "claim_head_skips", 0) or 0,  # BACKLOG #1270
            committed_txns=getattr(stats, "committed_txns", 0)
            or 0,  # A1 (getattr → older-engine safe)
            body_copies=getattr(stats, "body_copies", 0) or 0,  # A1 (getattr → older-engine safe)
            executor_queue_depth=getattr(stats, "executor_queue_depth", None),
            executor_busy=getattr(stats, "executor_busy", None),
            pool_size=_pool_attr(status, "size"),
            pool_idle=_pool_attr(status, "idle"),
            # The engine's OWN configured maximum. Read so the run can CHECK the pool size it asked for,
            # rather than asserting it from the env it set (ARTIFACT 2).
            pool_max_size=_pool_attr(status, "max_size"),
            pool_wait_p50_ms=_pool_wait_attr(status, "p50_ms"),
            pool_wait_p95_ms=_pool_wait_attr(status, "p95_ms"),
            pool_wait_p99_ms=_pool_wait_attr(status, "p99_ms"),
            pool_wait_max_ms=_pool_wait_attr(status, "max_ms"),
            # The two PoolWaitInfo fields the poller never read (2026-07-13) — see the field comments.
            pool_acquire_wait_count=int(_pool_wait_attr(status, "count") or 0),
            pool_acquire_wait_mean_ms=float(_pool_wait_attr(status, "mean_ms") or 0.0),
            poller_requests=requests_at_stats,
            in_errored=in_errored,
            pid=status.engine.pid,
            status_sent_s=status_sent_s,
            status_received_s=status_received_s,
            status_sent_wall_s=status_sent_wall_s,
            status_received_wall_s=status_received_wall_s,
        )
