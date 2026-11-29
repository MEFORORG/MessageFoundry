# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Cluster coordination seam (active-passive HA — Track B Steps 3-7).

Active-passive HA runs the engine as a leader plus one or more hot standbys against one shared
server-DB store: exactly one node ("the leader") binds listeners and drains the graph, and a standby
takes over on failover. The coordination question is which node runs the **singleton** work that must
not double-execute (the wired graph itself, retention purges, the lease-reclaim sweep — *leader
election*, Step 4). This module answers it. Single-node operation (SQLite and single-node Postgres
alike) stays byte-identical: :class:`NullCoordinator` reports leader ``True``, so the engine runs the
graph directly.

The contract is deliberately tiny and the hot-path gate (:meth:`ClusterCoordinator.is_leader`) is
**synchronous and cheap** — it reads cached in-memory state so a per-message gate check adds no
``await``. :class:`NullCoordinator` is the default used everywhere on a single node; :class:`DbCoordinator`
is the Postgres-backed implementation that registers the node in a ``nodes`` table, heartbeats, runs
(Step 4) **real leader election** via a **self-fencing leadership lease** (a single ``leader_lease``
row with a DB-clock TTL) so exactly one node reports ``is_leader()`` at a time — and, for active-passive
HA (Workstream A2), a partitioned old leader **self-fences** before a standby can acquire it.
:func:`build_coordinator` picks between them defensively — a non-Postgres or not-``[cluster].enabled``
store always gets the :class:`NullCoordinator`.

**Steps 4 + 4b add leader election and leader-gated poll-source intake:** ``is_leader()`` reflects the
held leadership lease, the engine gates its leader-only WRITE work (retention's shared-store phases,
the lease-reclaim sweep) on it, and the runner threads ``is_leader`` as a plain predicate into each source so only the
leader polls a **shared external resource** (a directory / DB table / remote dir) — listen sources
(MLLP/TCP) ignore it and run on every node, but only the leader binds them (the graph runs on the
leader only). Single-node operation stays byte-identical because :class:`NullCoordinator`'s
``is_leader()`` is always ``True``.

**Step 6 / 6b add cross-node CONVERGENCE.** :meth:`is_clustered` (``True`` on :class:`DbCoordinator`,
``False`` on :class:`NullCoordinator`) gates the engine's config-convergence loop and whether an
operator reload bumps the shared config version. :meth:`config_version` / :meth:`config_version_cached`
/ :meth:`bump_config_version` carry a single-row ``cluster_config`` version token: an operator reload
on one node bumps it and every other node's convergence loop reloads its own config dir to converge.
Reference-set convergence is the runner's job (the leader materializes from source; followers
read-through the shared snapshot). Transform-STATE convergence (Step 6b) follows the same shape: a
clustered write bumps a per-namespace ``state_version`` token in-txn and every node's
``StateConvergenceRunner`` read-throughs newer namespaces into its own state cache, so a sibling's
transform-state write reaches all nodes.

**Step 7 adds the read-only OBSERVABILITY API.** The active-passive HA feature set is now complete, so
the coordinator no longer hides behind an "experimental" banner. :meth:`cluster_members` returns one
:class:`ClusterMember` per known node (liveness + derived leadership) for the engine's ``/cluster/nodes``
endpoint; ``/cluster/status`` reads the cheap in-memory gates (:meth:`node_id` / :meth:`is_clustered` /
:meth:`is_leader` / :meth:`config_version_cached`). Cluster-wide leadership is derived from a per-node
``is_leader`` flag folded into the existing ``nodes`` heartbeat (one extra column, zero extra writes):
``cluster_members`` reports leader on the **single freshest** node whose flag is set and whose
``last_seen`` is within the node timeout, so a crashed ex-leader's lingering flag is never reported as
the live leader and a failover window (an old leader's flag not yet cleared while a new leader's flag is
already set) can never surface two leaders — the live, still-beating node wins. Leadership itself is the
``leader_lease`` row (Workstream A2's self-fencing lease); the ``nodes.is_leader`` flag mirrors it for
the observability API. :class:`NullCoordinator` synthesizes a single self-entry (single node, always leader).

Backend-agnostic by design: :class:`DbCoordinator` takes a raw asyncpg pool (typed ``Any``,
duck-typed) and never imports :class:`~messagefoundry.store.postgres.PostgresStore`, so this module
stays importable without the optional ``asyncpg`` extra.
"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import socket
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, NamedTuple, Protocol, runtime_checkable
from uuid import uuid4

from messagefoundry.config.settings import MAX_ACQUIRE_DELAY_SECONDS
from messagefoundry.pipeline.alerts import AlertSink, LoggingAlertSink
from messagefoundry.redaction import safe_exc

log = logging.getLogger(__name__)

__all__ = [
    "ClusterCoordinator",
    "ClusterMember",
    "NullCoordinator",
    "DbCoordinator",
    "StepdownUnavailable",
    "StepdownLockTimeout",
    "StepdownOutcome",
    "StepdownReleaseUnconfirmed",
    "build_coordinator",
    "default_node_id",
]

# Advisory-lock classid for the nodes-table DDL, gated the same way PostgresStore._migrate_lease_columns
# is: serialize concurrent opens so two nodes can't race the CREATE TABLE. A distinct integer
# `classid` keeps this key in its own hashtext namespace, never colliding with the store's audit/
# schema/finalize lock families (which use 1/2/3 — see store/postgres.py). The text key is
# schema-namespaced per node (see DbCoordinator._lock_key), matching PostgresStore._lock_key.
_LOCK_CLASS_CLUSTER = 4

# Leader election (Track B Step 4 / Workstream A2) is a **self-fencing lease**, not an advisory lock.
# A single ``leader_lease`` row carries ``(lease_key, owner, lease_expires_at)``; the leader renews it
# every heartbeat to ``DB_now + leader_lease_ttl`` and a standby may acquire ONLY once the lease has
# expired (per the DB's own clock — ``clock_timestamp()`` — so inter-node clock skew is irrelevant to
# correctness). A leader that cannot renew within ``leader_fence_timeout`` (measured on its own
# monotonic clock, with no DB I/O) halts its leader work BEFORE the lease can expire, so a partitioned
# old leader stops processing before any standby can take over (the split-brain guard). The lease
# replaces the earlier session-level advisory lock, which gave fast crash-release but could not enforce
# the "wait out the TTL" fence a standby needs to be safe.


def default_node_id() -> str:
    """This node's stable identity: ``host:pid:hex`` — the same shape as
    :attr:`PostgresStore._owner`, so when the factory reuses ``store._owner`` the cluster node-id and
    the row-lease owner-id are one value (a useful invariant for Step 4 / failover recovery)."""
    return f"{socket.gethostname()}:{os.getpid()}:{uuid4().hex[:8]}"


@dataclass(frozen=True)
class ClusterMember:
    """One node's membership snapshot for the observability API (Track B Step 7). A plain frozen
    dataclass (no API import) so the coordinator stays free of FastAPI/Pydantic — the API maps it to a
    :class:`~messagefoundry.api.models.ClusterNode` at the boundary. ``is_leader`` is the DERIVED
    leadership: at most one member carries it — the single freshest node whose durable ``nodes.is_leader``
    heartbeat flag is set AND is fresh (``last_seen`` within ``node_timeout_seconds``). At most one
    leader is reported; that it is the *live* one holds only while node clocks agree (see
    :func:`members_from_node_rows`). ``last_seen``/``started_at`` are epoch seconds, ``None`` only
    on the :class:`NullCoordinator` synthetic self-entry (no DB)."""

    node_id: str
    host: str | None
    pid: int | None
    started_at: float | None
    last_seen: float | None
    status: str
    is_leader: bool
    # Leader-preference config (ADR 0096), surfaced for the observability API so an operator can SEE a
    # node's handicap / promotability across the cluster. Defaulted so existing constructors (and the
    # single-node self-entry) stay valid; the DB coordinators read the durable per-node columns.
    acquire_delay_seconds: float = 0.0
    promotable: bool = True
    # Whether ``last_seen`` passed :func:`heartbeat_is_fresh` at the read: the same test the derived
    # ``is_leader`` ANDs with the flag, published so "is this sibling alive" reuses it rather than
    # picking a second window (BACKLOG #1509). Defaults to False so a coordinator that never sets it
    # makes the stepdown refuse rather than count a node it did not check. The single-node self-entry
    # leaves it False: no heartbeat was read, and the stepdown refuses that deployment earlier.
    fresh: bool = False


def heartbeat_is_fresh(last_seen: float | None, now: float, node_timeout_seconds: float) -> bool:
    """Whether a ``nodes`` row heartbeated within ``node_timeout_seconds`` of ``now``.

    The one freshness rule. It decides the derived leader and, since BACKLOG #1509, whether a stepdown
    is refused, so it is applied in one place, :func:`members_from_node_rows`, which both DB
    coordinators call. Upper bound only, so a row stamped by a fast clock stays fresh for longer;
    that function's docstring spells out what that costs."""
    return last_seen is not None and (now - last_seen) <= node_timeout_seconds


def heartbeat_lapsed(last_beat_ok: float, now: float, node_timeout_seconds: float) -> bool:
    """Whether this node's own last heartbeat to return was issued more than
    ``node_timeout_seconds`` before ``now``, both on its monotonic clock (BACKLOG #5710).

    :func:`heartbeat_is_fresh` applied to the node's own record, so the node reads itself lapsed
    about when a sibling reading its ``last_seen`` would. Not exactly then: the sibling compares
    its own wall clock, which may be skewed, against its own ``node_timeout_seconds``, which may be
    set differently, and the watchdog acts up to one fence tick late. Both coordinators stop leading and stop claiming while it holds: a sibling then reads
    the node as dead, and at least the approvals' stranded-release check acts on that reading.
    The callers treat no beat yet, before the first registration, as not lapsed."""
    return not heartbeat_is_fresh(last_beat_ok, now, node_timeout_seconds)


def log_heartbeat_lapse_stand_down(node_id: str, age: float, node_timeout_seconds: float) -> None:
    """The one warning both coordinators log when a lapsed heartbeat demotes them (BACKLOG #5710)."""
    log.warning(
        "cluster: node %s stood down: its last heartbeat to land was issued %.1fs ago, past"
        " node_timeout_seconds (%.1fs), so the cluster reads it as dead; not claiming the lease"
        " until a heartbeat lands",
        node_id,
        age,
        node_timeout_seconds,
    )


#: The SELECT behind :meth:`ClusterCoordinator.cluster_members`, which both DB coordinators send
#: unchanged, and which a refused late hold sends under its own bound (BACKLOG #5711).
NODES_SELECT = (
    "SELECT node_id, host, pid, started_at, last_seen, status, is_leader, "
    "acquire_delay_seconds, promotable FROM nodes ORDER BY node_id"
)


def members_from_node_rows(
    rows: Sequence[Any], now: float, node_timeout_seconds: float
) -> list[ClusterMember]:
    """Turn ``nodes`` rows into :class:`ClusterMember` entries, for both DB coordinators.

    Shared for the reason :func:`stepdown_pause_seconds` is: the freshness verdict, the derived-leader
    pick that reads it and the published ``fresh`` field have to change together, and a per-class copy
    is two files that can drift apart with nothing failing. The coordinators differ only in how they
    run the SELECT that fetches ``rows``. ``pid`` and the two flags are coerced, which changes
    nothing on Postgres.

    Leadership is DERIVED so that **at most one** node is ever reported as leader, and it is always a
    *live* one:

    * A freshness filter (``last_seen`` within ``node_timeout_seconds``) discards a fully-stale
      crashed ex-leader's lingering ``is_leader=true`` flag outright.
    * Among the rows that still carry ``is_leader=true`` AND are fresh, only the **single freshest**
      (largest ``last_seen``) is reported as leader. During a failover window two rows can briefly
      both be fresh-and-flagged — the crashed ex-leader whose ``last_seen`` is frozen at the crash
      instant, and the newly-promoted leader whose ``last_seen`` keeps advancing. Picking the
      freshest collapses that overlap to a single reported leader.

    **This is a cross-node WALL-CLOCK comparison, and it is one-sided.** ``last_seen`` is stamped by
    the beating node's ``time.time()`` and compared against the *reading* node's ``time.time()`` with
    an upper bound only — there is no ``now - last_seen >= 0`` guard — so a row stamped by a node
    whose clock runs ahead has a NEGATIVE age, trivially passes the freshness test, and (being the
    largest ``last_seen``) wins the pick. A fast-clocked node therefore wins the derived-leader pick
    for as long as it is alive, and keeps winning after it hard-crashes until the live successor's
    advancing ``last_seen`` overtakes the frozen stamp (~the skew), while its row stays *eligible*
    for skew + ``node_timeout_seconds``.

    Two consequences a reader must not be surprised by. The derived ``is_leader`` can name a DEAD
    node as leader while the sibling ``lease_owner`` on the same ``/cluster/nodes`` response
    correctly names the live one — the lease, not this field, is authoritative for who processes.
    And because the web console raises engine health to ``down``/"cluster has no leader" only when
    the derived ``leader_node_id`` is ``None``, a skew-frozen row keeps that non-``None`` and can
    mask a genuinely leaderless cluster for that same interval. Do not gate operational decisions on
    the derived leader; gate them on the lease."""
    fresh = {
        r["node_id"]: heartbeat_is_fresh(r["last_seen"], now, node_timeout_seconds) for r in rows
    }
    leader_node_id: str | None = None
    leader_last_seen: float = -1.0
    for r in rows:
        if bool(r["is_leader"]) and fresh[r["node_id"]] and r["last_seen"] > leader_last_seen:
            leader_last_seen = r["last_seen"]
            leader_node_id = r["node_id"]
    return [
        ClusterMember(
            node_id=r["node_id"],
            host=r["host"],
            pid=int(r["pid"]) if r["pid"] is not None else None,
            started_at=r["started_at"],
            last_seen=r["last_seen"],
            status=r["status"],
            is_leader=(r["node_id"] == leader_node_id),
            acquire_delay_seconds=float(r["acquire_delay_seconds"]),
            promotable=bool(r["promotable"]),
            fresh=fresh[r["node_id"]],
        )
        for r in rows
    ]


def has_promotable_sibling(members: Sequence[ClusterMember], node_id: str) -> bool:
    """Whether some node other than ``node_id`` could take the lease if ``node_id`` stepped down.

    The check behind the stepdown's no-promotable-sibling refusal (BACKLOG #1509), and the value its
    ``new_leader_eligible`` reports. A member counts when it is another node, ``active`` (not a
    clean-shutdown ``left`` tombstone), ``promotable`` (ADR 0096), ``fresh``, and has a finite
    ``acquire_delay_seconds``. No window is chosen here: ``fresh`` is the rule
    :meth:`ClusterCoordinator.cluster_members` already applied.

    **A point-in-time read, not a promise.** A sibling that dies after the read still counted. A
    finite delay is not weighed here: a delayed sibling can still take the lease, only later. How
    much later is what :func:`longest_promotable_sibling_delay` reads, from the same set of members,
    so the stepdown pause can wait for it (BACKLOG #1986)."""
    return any(True for _ in _promotable_siblings(members, node_id))


def longest_promotable_sibling_delay(members: Sequence[ClusterMember], node_id: str) -> float:
    """The largest ``acquire_delay_seconds`` among the siblings :func:`has_promotable_sibling`
    counts, or ``0.0`` when there are none. The stepdown adds it to its claim pause
    (:func:`stepdown_pause_seconds`, BACKLOG #1986).

    Why the LONGEST and not the shortest. The release now stamps the lease expiry with the DB's own
    time, so each sibling may claim only once its own delay has passed on the DB clock (ADR 0096,
    AC-2). The drained node's reclaim goes through the renew arm, which has no delay term. So the
    pause must outlast every delay that could still be waiting, or the drained node takes its own
    lease back from a sibling that was one tick away. The shortest would do only while the preferred
    sibling stays alive. Same point-in-time caveat as :func:`has_promotable_sibling`."""
    return max(
        (m.acquire_delay_seconds for m in _promotable_siblings(members, node_id)), default=0.0
    )


def _promotable_siblings(members: Sequence[ClusterMember], node_id: str) -> Iterator[ClusterMember]:
    """The one predicate both functions above apply, so they cannot count different sets. Both take
    a ``Sequence``, not an ``Iterable``: the endpoint calls them on one object in turn, and a one-shot
    iterator would be part-consumed by the first.

    A sibling with a non-finite delay is not counted. Its take-over predicate (expiry + delay < now)
    can never hold, so it cannot take the lease, and counting its delay would make the stepdown pause
    endless. Since BACKLOG #2539 the settings validator accepts only 0 to 3600 s, so a configured
    node cannot publish a non-finite or huge delay. This filter stays for a ``nodes`` row written
    some other way."""
    return (
        m
        for m in members
        if m.node_id != node_id
        and m.status == "active"
        and m.promotable
        and m.fresh
        and math.isfinite(m.acquire_delay_seconds)
    )


_DEMOTE_BUDGET_FRACTION = 0.5
_DEMOTE_BUDGET_FLOOR = 1.0
_DEMOTE_BUDGET_CEILING = 10.0

#: The default bound on each write ``stop()`` sends: the lease release and the ``left`` tombstone
#: (BACKLOG #1987). Shared by both coordinators for the reason :func:`stepdown_pause_seconds` is.
#: Picked, not derived. ``Engine.stop()`` stops the coordinator last, after the graph teardown has
#: spent its own share of NSSM's ``AppStopMethodConsole`` budget in
#: ``scripts/service/install-service.ps1``, so this keeps the coordinator's share small. It does not
#: and cannot guarantee that the whole shutdown fits that budget.
#:
#: **The bound is not the whole cost of a write that misses it.** The borrow and the statement share
#: one deadline at the bound, and then the cancellation has to unwind through the driver:
#:
#: * Postgres: asyncpg's shielded pool release waits for the server to acknowledge the cancel, for as
#:   long as the release's timeout, and then terminates the connection. :func:`_call_within` passes
#:   the bound to that release explicitly, so a write costs at most twice the bound. Through a bare
#:   ``pool.execute`` the release timeout is None and that wait has no limit.
#: * SQL Server: the store quarantines the cancelled connection and may wait up to its
#:   ``_DIRTY_CLOSE_TIMEOUT`` for the close. Its pool release after that is not bounded here.
#:
#: ``stop()`` skips the tombstone once the release spent its whole bound, so a hung pool pays that
#: cost once. A write that misses the bound costs nothing the shutdown did not already accept: the
#: lease row ages out at its TTL, which is what a failed release always meant. The bound applies to a
#: healthy leader's release too, so a release slower than the bound now falls back to that TTL, where
#: it used to hold the shutdown open until it committed.
STOP_WRITE_TIMEOUT_SECONDS = 2.0


#: Marks "the statement has not returned" in :func:`_call_within`. A sentinel rather than None,
#: because ``fetchrow`` legitimately returns None for a missing row.
_NOT_RETURNED: Any = object()


async def _call_within(
    pool: Any, timeout: float, method: Literal["execute", "fetchrow", "fetch"], sql: str, *args: Any
) -> Any:
    """Run one asyncpg statement with a hard bound on the call, the driver's unwind included.

    At least every statement :class:`DbCoordinator` sends after ``start()`` goes through here
    (BACKLOG #2523); the start-up DDL borrows the same way by hand. Why not ``asyncio.timeout(t)``
    around ``pool.execute``: the pool's own ``execute``/``fetchrow``/``fetch`` borrow with no
    timeout, and asyncpg 0.31.0's pool release, which is shielded from a cancel, waits for a
    cancelled statement's server acknowledgement for as long as the release's budget. That budget
    defaults to the borrow's timeout, so None meant no limit at all, and a statement cancelled
    mid-flight, by a ``stop()`` or by a timeout, could hold its caller forever.

    **Two windows, each bounded at ``timeout``, so the call costs at most twice it.** The borrow and
    the statement share one deadline; a caller that needs a whole-call budget passes half of it.
    The release gets ``timeout`` explicitly (``pool.release(con, timeout=...)``), after which asyncpg
    terminates the connection. A borrow that used up the deadline sends no statement at all: an
    expired ``asyncio.timeout`` cancels only at the statement's first suspension, after asyncpg may
    already have written a cached statement to the server, so a write could commit while its caller
    was told it timed out.

    The borrow's wait counts against ``timeout`` on purpose. For the renew, that is ADR 0157 Inc 0's
    premise: the clamp bounds how long a renew stays in flight after it is ISSUED, and the fence
    baseline is stamped before the borrow. A borrow with its own longer wait let a renew commit after
    this node had self-fenced, and promote it again. The cost is that a renew on a pool too busy to
    lend a connection within the clamp fails like any other slow renew.

    A failure AFTER the statement returned is the connection's return to the pool failing, so a
    write has committed and its result is returned rather than lost. Reporting that write as failed
    would leave a release owed that is not, and send the next reader looking for a hang. A read's
    result is just as good after its release fails.

    **A cancel from outside is restored, because the bound would otherwise swallow it.** When the
    release fails, asyncpg terminates the connection and re-raises the release's own error, which
    replaces the ``CancelledError`` the caller was unwinding with. The maintenance loop catches
    ``Exception``, so a ``stop()`` that cancelled it mid-statement would see it carry on to the next
    step, a claim, as if the statement had merely failed. So a cancel that reached the statement is
    raised again when ``cancelling()`` rose during this call: ``asyncio.timeout`` uncancels only its
    own, so a rise is a cancel from outside. A caller already unwinding from an earlier cancel, such
    as ``stop()`` in a cancelled task, does not count, and keeps its ordinary error handling."""
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    baseline = task.cancelling() if task is not None else 0
    result: Any = _NOT_RETURNED
    cancelled = False
    deadline = loop.time() + timeout
    try:
        con = await pool.acquire(timeout=timeout)
        try:
            if loop.time() >= deadline:
                raise TimeoutError("the pool borrow used the whole statement deadline")
            async with asyncio.timeout_at(deadline):
                try:
                    result = await getattr(con, method)(sql, *args)
                except asyncio.CancelledError:
                    cancelled = True
                    raise
        finally:
            await pool.release(con, timeout=timeout)
    except Exception as exc:
        if cancelled and task is not None and task.cancelling() > baseline:
            raise asyncio.CancelledError from exc
        if result is _NOT_RETURNED:
            raise
        log.debug(
            "cluster: a bounded statement returned, then its pool release failed: %s",
            safe_exc(exc),
        )
    return result


async def _execute_within(pool: Any, timeout: float, sql: str, *args: Any) -> Any:
    """:func:`_call_within` for one write, returning its command tag."""
    return await _call_within(pool, timeout, "execute", sql, *args)


async def stop_tasks_within(
    tasks: Sequence[asyncio.Task[None]], timeout: float, node_id: str
) -> None:
    """Cancel a coordinator's background tasks and wait at most ``timeout`` for them to finish.

    Shared by both coordinators' ``stop()`` for the reason :func:`stepdown_pause_seconds` is
    (BACKLOG #2523). A plain ``gather`` waited for each cancelled task to unwind, and a task
    cancelled inside a statement unwinds through its driver's release, which is the wait this item
    names. ``asyncio.wait`` returns at the bound and leaves a slow task finishing on its own.

    **What leaving it behind costs.** The task is cancelled, so it will not run another step. But a
    claim it sent before the cancel may still be on the server, and the server can apply it AFTER
    the release ``stop()`` sends next. The claim's renew arm still matches, because the release
    moves only the expiry, so the stopped node then holds a live lease for one TTL and a standby
    waits that out. The old unbounded gather avoided this only by waiting for the server's cancel
    acknowledgement, which is the wait that never ends on a dead server. The cost is the one a
    failed release already had. A late heartbeat can land the same way, after the ``left``
    tombstone, so the row reads ``active`` and leading until ``node_timeout_seconds`` passes. For
    that time a sibling's stepdown can count this stopped node as a promotable sibling.

    Both are bounded by the cancelled statement's own timeout, the renew clamp on both backends
    (on SQL Server since BACKLOG #5064, and there short of a COMMIT nothing is known to bound), and the
    abandoned task holds its connection that long, so the store's pool close can wait for it.

    Never raises. A task's stored error is read and logged here rather than raised, because the
    caller is shutting down; a cancellation is the expected outcome and is not logged."""
    for task in tasks:
        task.cancel()
    if not tasks:
        return
    done, pending = await asyncio.wait(tasks, timeout=timeout)
    for task in (*done, *pending):
        task.add_done_callback(_log_task_outcome)
    if pending:
        log.warning(
            "cluster: node %s stopped with %d background task(s) still unwinding after %.1fs",
            node_id,
            len(pending),
            timeout,
        )


def _log_task_outcome(task: asyncio.Task[None]) -> None:
    """Read a finished background task's outcome, and log a real error rather than drop it."""
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        log.warning("cluster: a background task ended with an error at stop: %s", safe_exc(exc))


#: One maintenance step: the label its failure is logged under, and the coroutine function.
MaintenanceStep = tuple[str, Callable[[], Awaitable[object]]]

#: How many renew clamps one side step of the maintenance loop may run before the loop cancels it
#: (BACKLOG #5710). Three, because a clamped statement's designed worst case is its borrow, its
#: statement and its rollback, each about one clamp on SQL Server and fewer on Postgres
#: (``SqlServerStore._fetchone_clamped``, :func:`_call_within`); past that only what nothing
#: bounds is left running, at least a SQL Server COMMIT.
SIDE_STEP_CLAMPS = 3.0


async def _run_maintenance_steps(
    steps: Sequence[MaintenanceStep], node_id: str, step_timeout: float | None = None
) -> None:
    """Run ``steps`` in series, logging each failure and going on to the next: a transient blip in
    one must not kill membership, and none of them demotes (the fence watchdog does that). A step
    still running ``step_timeout`` seconds after it began is cancelled and logged as such; None
    sets no bound."""
    for label, step in steps:
        bound = asyncio.timeout(step_timeout)
        try:
            async with bound:
                await step()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if bound.expired():
                log.warning(
                    "cluster: %s for node %s did not finish within %.1fs; cancelled, will retry",
                    label,
                    node_id,
                    step_timeout,
                )
            else:
                log.warning(
                    "cluster: %s failed for node %s; will retry: %s", label, node_id, safe_exc(exc)
                )


class _SideLane:
    """One lane of the maintenance loop's side work (BACKLOG #5710): at most one pass of its steps in
    flight, each step cancelled past ``step_timeout``, and a kick that finds a pass running owes one
    more, run as soon as that pass ends. A flag, not a count, so however many ticks a pass
    outlasted, it owes one."""

    def __init__(
        self,
        steps: Sequence[MaintenanceStep],
        node_id: str,
        step_timeout: float,
        stop: asyncio.Event,
    ) -> None:
        self._steps = steps
        self._node_id = node_id
        self._step_timeout = step_timeout
        self._stop = stop
        self._owed = False
        self.task: asyncio.Task[None] | None = None

    def kick(self) -> None:
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._passes())
            return
        self._owed = True
        log.warning(
            "cluster: node %s deferred this tick's %s: the previous pass is still running,"
            " and the next starts when it ends",
            self._node_id,
            " and ".join(label for label, _ in self._steps),
        )

    async def _passes(self) -> None:
        while True:
            await _run_maintenance_steps(self._steps, self._node_id, self._step_timeout)
            if not self._owed or self._stop.is_set():
                return
            self._owed = False


async def run_maintenance_loop(
    *,
    stop: asyncio.Event,
    interval: float,
    lease_step: MaintenanceStep,
    heartbeat_step: MaintenanceStep,
    side_steps: Sequence[MaintenanceStep],
    side_step_timeout: float,
    node_id: str,
) -> None:
    """Both coordinators' maintenance loop: the lease step on a fixed cadence, and the heartbeat
    and the other statements beside it, never in front of it (BACKLOG #5710).

    **Why the lease step runs alone.** The fence watchdog demotes a leader whose last confirmed
    renew was issued more than the fence timeout ago, so every second between two renews counts
    against the fence. When the heartbeat and the config-version refresh ran in series with the
    renew, each one's bound, up to twice the renew clamp, and the fixed sleep after them all added
    to that gap: on the shipped 10/20/30 timings, a refresh stalled after one renew and a heartbeat
    stalled before the next would have put about 28 s between them, and a healthy leader would have
    self-fenced over two statements that are not the lease. Now the renew is issued at the start of
    each tick, ticks start ``interval`` apart on the loop's monotonic clock whatever the tick
    cost, and the other statements run as tasks of their own, so the gap between two renews is
    ``interval`` or the renew's own round trip, whichever is longer. They can still reach the renew
    through the pool: each holds a connection while the renew borrows one, and the renew's borrow
    counts against its clamp, so on a pool with no connection to spare a slow side statement can
    still fail a renew. They no longer add their own duration to the gap.

    **The heartbeat has a lane and a ticker of its own.** A node whose own heartbeat lapsed stops
    leading (:func:`heartbeat_lapsed`), so the heartbeat cannot wait on the lease step or on the
    config-version refresh, or a slow one of those would push ``last_seen`` toward
    ``node_timeout_seconds`` the way the old serial loop pushed the renew toward the fence. A lease
    step can run long: a refused late hold reads the membership after a claim that was already
    past the fence, and a claim whose COMMIT never returns never ends. So a separate task kicks the
    heartbeat lane every ``interval``, from the loop's start, whatever the lease step is doing; beats
    are issued ``interval`` apart while each lands within its interval. The refresh runs in a second
    lane, kicked once each lease step returns.

    **At most one pass per lane at a time, and none lost.** A tick whose lane is still running
    starts no second pass there, so a stalled statement cannot pile passes up on the pool. It logs
    that it deferred, and the lane runs one more pass as soon as the running one ends, so a slow
    heartbeat delays the next one rather than costing a whole interval.

    **Each side step is cancelled past ``side_step_timeout``.** Before the split a step that never
    returned (a SQL Server COMMIT nothing bounds) held the renew behind it, and the fence demoted the
    leader; beside the renew, the same hung step would leave the node leading with its
    ``last_seen`` and cached config version frozen. The bound lets the next pass borrow a fresh
    connection; the store quarantines the cancelled one. It does not make a heartbeat land, so the
    coordinators also stop leading, and stop claiming, while their own last heartbeat to land was
    issued more than ``node_timeout_seconds`` ago, about when a sibling would read them as dead. At
    the shipped timings that takes about two heartbeats in a row that fail, overrun or are slow,
    so one slow heartbeat followed by a normal one costs the leader nothing.

    Exits when ``stop`` is set, waking at once rather than sleeping out the interval. On exit,
    cancelled or not, it cancels each lane's pass still running and waits for them to unwind. The
    caller's bounded wait on this task, ``stop()``'s :data:`STOP_WRITE_TIMEOUT_SECONDS`, covers
    them only when they unwind within that bound; one that does not is left finishing on its own,
    and a heartbeat it sent can then land after the ``left`` tombstone, as
    :func:`stop_tasks_within` says."""
    loop = asyncio.get_running_loop()
    beat = _SideLane((heartbeat_step,), node_id, side_step_timeout, stop)
    side = _SideLane(side_steps, node_id, side_step_timeout, stop)

    async def every_interval(body: Callable[[], Awaitable[None]]) -> None:
        while not stop.is_set():
            # The next run is due one interval after this one STARTED, so a slow run shortens the
            # wait rather than adding to it.
            due = loop.time() + interval
            await body()
            try:
                await asyncio.wait_for(stop.wait(), timeout=max(0.0, due - loop.time()))
            except TimeoutError:
                continue

    async def kick_beat() -> None:
        beat.kick()

    async def lease_tick() -> None:
        await _run_maintenance_steps((lease_step,), node_id)
        side.kick()

    ticker = asyncio.create_task(every_interval(kick_beat))
    try:
        await every_interval(lease_tick)
    finally:
        ticker.cancel()
        running = [ticker, *(lane.task for lane in (beat, side) if lane.task is not None)]
        for task in running:
            task.cancel()
        await asyncio.wait(running)


class StepdownOutcome(NamedTuple):
    """What :meth:`ClusterCoordinator.step_down_leadership` did, as two separate facts (BACKLOG #1508).

    ``was_leader`` is whether this node held the IN-MEMORY gate when the release ran, and
    ``released_at`` the epoch-seconds instant it cleared that gate (``None`` when it held none).
    ``lease_released`` is whether the owner-scoped write matched a lease row naming this node, so that
    row now reads expired. The two diverge in the self-fence window: the watchdog has cleared the gate
    on the node's own clock while the row is still live on the DB clock. One boolean used to answer
    both questions, and that is how a self-fenced node answered "not the leader" over a row it owned.
    """

    was_leader: bool
    released_at: float | None
    lease_released: bool

    @property
    def drained(self) -> bool:
        """Whether the call drained anything: the rule behind the endpoint's ``200`` versus ``409``,
        and behind the demotion edge a stepdown fires."""
        return self.was_leader or self.lease_released


def rows_affected(status: object) -> int:
    """The row count a release write reported, for BOTH coordinators: an ``int`` from
    ``SqlServerStore._execute_clamped``, which counts the release's ``OUTPUT`` rows rather than
    ``cursor.rowcount`` (BACKLOG #6795), or asyncpg's command tag (``"UPDATE 1"``). ``-1`` when
    there is none to read, the DB-API spelling of "unknown". Neither store's release returns it
    now, so it is a guard, not a path. Callers test ``!= 0``, so an unknown count would read as
    RELEASED: that keeps the stepdown's claim pause armed, which is the safe direction, at the cost
    of a ``200`` that could over-report a drain. Only a node that may own the row sends the write
    at all."""
    if isinstance(status, int):
        return status
    if isinstance(status, str):
        tail = status.rpartition(" ")[2]
        if tail.isdigit():
            return int(tail)
    return -1


class StepdownUnavailable(RuntimeError):
    """Base class for the two ENVIRONMENT conditions that stop a planned failover (ADR 0056 slice 1).
    Both are mapped to ``503`` by ``POST /cluster/stepdown``, the status the ADR's contract and the
    neighbouring DR endpoints already give environment conditions.

    **Never raised directly — raise one of the two subclasses.** They differ in what the operator may
    conclude, and an earlier build lost that difference by mapping both to one message and one audit
    reason. :class:`StepdownLockTimeout` fires BEFORE anything is attempted, on whatever node was
    addressed, leader or not. :class:`StepdownReleaseUnconfirmed` fires only AFTER this node has
    demoted itself, and only about a write whose fate it cannot see. A sentence true of one is false
    of the other, so this class carries no operator-facing wording of its own.

    **Why either exists rather than a best-effort success.** The release write is best-effort on
    :meth:`stop`, where the node is leaving anyway and a lease that ages out costs nothing. It is not
    best-effort on a stepdown, where an operator reads the answer and then starts maintenance.
    """


class StepdownLockTimeout(StepdownUnavailable):
    """A stepdown could not take the coordinator's ``_leadership_lock`` inside the fence timeout, so
    **nothing ran**: no lease row was read or written, and no in-memory state changed.

    **Says nothing about who leads.** The endpoint takes no ``is_leader()`` pre-read, so this can fire
    on a node that never held leadership — a caller who addressed the wrong node, on a box whose lock
    happens to be busy. Any wording here that asserts "it is still the leader" would be a guess.

    **Do not name the holder either.** The lock is taken in exactly two places, ``_maintain_leadership``
    and :meth:`ClusterCoordinator.step_down_leadership`, so a concurrent stepdown holds it as readily
    as a maintenance tick does. What is known is the lock and the bound, and that is what this says.
    """


class StepdownReleaseUnconfirmed(StepdownUnavailable):
    """A stepdown demoted this node, then could not confirm that the write expiring its lease row
    landed. **The outcome is genuinely unknown**: a lost response to a committed ``UPDATE`` is
    indistinguishable here from an ``UPDATE`` that never ran.

    **So the wording is conditional, and that is the whole point of the class.** On the did-not-commit
    branch this node still owns a live lease no standby can take, and it renews itself back in when the
    claim pause ends. On the committed-but-lost-response branch the lease is already expired and a
    sibling is promoting while the operator reads the refusal. Telling the operator "it is still the
    leader" is right in one branch and wrong in the other, and the wrong branch sends them to fix a
    cluster that is already failing over correctly.

    **A row count cannot settle it, which is why one is not read.** The driver reports rows affected
    only on the path where it returns at all, and this class exists precisely for the path where it
    raised instead. On the returning path both outcomes — the row expired, or no row matched because
    the lease is not ours — leave no live lease owned by this node, so neither is a refusal.

    The in-memory demotion, the demote edge and the claim pause are already done by the time this
    raises: they are the conservative direction on both branches. What the caller must NOT conclude is
    that leadership definitely did, or definitely did not, move.
    """


async def acquire_leadership_lock(
    lock: asyncio.Lock, fence_timeout_seconds: float, node_id: str
) -> None:
    """Take a coordinator's ``_leadership_lock`` for a stepdown, or raise :class:`StepdownLockTimeout`.

    Module-level and shared by both coordinators for the reason :func:`stepdown_pause_seconds` is: the
    BOUND is a safety-relevant timing policy, and a per-class copy is two files that can be retuned
    independently with nothing failing.

    The bound is ``leader_fence_timeout_seconds``, derived rather than picked. That is exactly the
    interval after which the node's own watchdog concludes its DB access is not working and demotes on
    the node-local clock, so a stepdown still queued past it is racing a self-fence and can no longer
    report a drain the operator can act on. Refusing leaves leadership exactly as it was found.

    Not an ``async with``: the acquire has to be wrapped in :func:`asyncio.wait_for` and the caller holds
    the lock across work this function does not see, so it releases in its own ``finally``.
    """
    try:
        await asyncio.wait_for(lock.acquire(), timeout=fence_timeout_seconds)
    except TimeoutError:
        # Name the LOCK and the bound, and stop there. Both coordinators take this lock in
        # _maintain_leadership and in step_down_leadership, so the holder is not knowably a maintenance
        # tick; and the caller may have addressed a node that leads nothing, so leadership is not
        # knowably "unchanged for the leader". Both of those were asserted here and neither was earned.
        raise StepdownLockTimeout(
            f"node {node_id}: this coordinator's leadership lock was still held after the "
            f"{fence_timeout_seconds:.1f}s fence timeout, so the stepdown never ran — nothing was "
            "read, written or demoted"
        ) from None


def lease_release_unconfirmed(node_id: str) -> str:
    """The message for a stepdown whose lease-row write did not return. Shared for the reason above:
    both coordinators run the same owner-scoped expiring ``UPDATE`` and owe the operator the same
    sentence.

    Conditional on purpose — see :class:`StepdownReleaseUnconfirmed`. The node demoted itself either
    way; what nobody here can see is whether the write committed."""
    return (
        f"node {node_id}: this node demoted itself, then the write expiring its leadership lease row "
        "did not return, so whether it committed is unknown — if it did not, this node still owns a "
        "live lease no standby can take; if it did, a standby is already promoting"
    )


def log_epoch_change_demotion(node_id: str, held: int | None, prior: int | None) -> None:
    """The WARNING both coordinators log when a leader's claim held at an epoch other than the one
    it led on, and it demotes (BACKLOG #5746)."""
    log.warning(
        "cluster: node %s demoted itself: its lease claim held at epoch %s, not the epoch %s it"
        " led on, so the lease row changed hands or was recreated since its last renew",
        node_id,
        held,
        prior,
    )


def past_fence(baseline: float, now: float, fence_timeout_seconds: float) -> bool:
    """Whether more than the fence timeout has passed since ``baseline``, a lease claim's issue
    instant on the node's monotonic clock. The one test both coordinators' fence watchdogs apply,
    and since BACKLOG #5711 their ticks too, to a claim that held but returned late, so the tick
    and the watchdog cannot disagree about when a baseline has expired."""
    return now - baseline > fence_timeout_seconds


def late_hold_pause_seconds(
    lease_ttl_seconds: float,
    heartbeat_seconds: float,
    members: Sequence[ClusterMember] | None,
    node_id: str,
) -> float:
    """How long ``node_id`` declines to claim after refusing a late hold (BACKLOG #5711), given
    the membership it read just after the refusal, or None when that read failed or has not run
    yet.

    **No pause when no other node could take the lease.** With no other promotable node with a
    fresh heartbeat (:func:`has_promotable_sibling`), pausing only leaves the cluster leaderless:
    this node is the one candidate, so it claims again on its next tick, as before the refusal
    existed, and promotes if that claim returns in time. A node that never promotes cannot open a
    two-leader window, so skipping the pause costs no fencing.

    Otherwise the refused claim renewed the row to the DB clock's then-now plus the TTL, so the row
    stays this node's for up to a TTL, and a sibling can take it only after that. The pause is that
    TTL plus :func:`stepdown_pause_seconds` with no sibling delay, two heartbeats, for the reason
    that pause has them: a sibling looks at the expired row once per interval at an unrelated phase.
    It lifts early once a read shows another node holding the row. An unread membership counts as a
    sibling: the pause only ever delays this node's own claim.

    **The sibling delays are deliberately not waited out**, unlike a stepdown's. A stepdown is an
    operator's request to hand over; this is an automatic reaction to one slow claim, and waiting
    out a DR node's ``acquire_delay_seconds`` (up to an hour) would leave the cluster leaderless
    that long and then hand the lease to the node the operator ranked last (ADR 0096). A sibling
    whose delay exceeds the two heartbeats can therefore lose the row back to this node's
    undelayed renew arm when the pause ends, which keeps the preferred node leading."""
    if members is not None and not has_promotable_sibling(members, node_id):
        return 0.0
    return lease_ttl_seconds + stepdown_pause_seconds(heartbeat_seconds, 0.0)


async def read_members_or_none(
    fetch: Callable[[], Awaitable[Sequence[Any]]], node_id: str, node_timeout_seconds: float
) -> list[ClusterMember] | None:
    """The membership a refused late hold reads (BACKLOG #5711), through each coordinator's own
    bounded ``fetch`` of :data:`NODES_SELECT`; None, logged, when the read fails, which
    :func:`late_hold_pause_seconds` takes as a sibling with no delay."""
    try:
        rows = await fetch()
    except Exception as exc:
        log.warning(
            "cluster: node %s could not read cluster membership after a late lease claim: %s",
            node_id,
            safe_exc(exc),
        )
        return None
    return members_from_node_rows(rows, time.time(), node_timeout_seconds)


def log_late_hold_refusal(
    node_id: str, late_by: float, fence_timeout_seconds: float, pause: float
) -> None:
    """The one warning both coordinators log for a refused late hold (BACKLOG #5711)."""
    if pause > 0:
        outcome = f"not claiming for {pause:.1f}s so another node can take the lease"
    else:
        outcome = "no other promotable node has a fresh heartbeat, so it claims again next tick"
    log.warning(
        "cluster: node %s lease claim returned %.1fs after it was issued, past the %.1fs fence "
        "timeout; not leading on it, and %s",
        node_id,
        late_by,
        fence_timeout_seconds,
        outcome,
    )


def fence_tick_seconds(fence_timeout_seconds: float) -> float:
    """The self-fence watchdog tick. Shared by both coordinators AND by the demotion budget below, so
    the budget and the watchdog it is derived from cannot drift apart."""
    return max(0.05, min(1.0, fence_timeout_seconds / 5.0))


def stepdown_pause_seconds(heartbeat_seconds: float, sibling_acquire_delay_seconds: float) -> float:
    """How long a node declines to claim after a VOLUNTARY stepdown (ADR 0056 slice 1).

    Module-level, and shared by both coordinators, for the reason :func:`fence_tick_seconds` is: it is
    pure arithmetic on a constructor argument with no backend in it, and a per-class copy is a
    safety-relevant timing constant that two files can retune independently with nothing failing.

    Two heartbeats past the longest promotable sibling's ADR 0096 ``acquire_delay_seconds``, and read
    that as a floor rather than a guarantee. A sibling's acquire runs once per ``heartbeat_seconds`` at
    an unrelated phase, so a full interval can elapse before it even looks at the expired lease and a
    second gives it one whole interval in which to look.

    **The delay term is what keeps leader preference from reopening BACKLOG #1507 (BACKLOG #1986).**
    The release writes the DB clock's current time as the lease expiry, so a planned handover honours
    preference the way a crash failover does: each sibling may take the lease only once its own delay
    has passed on the DB clock. The drained node's reclaim goes through the renew arm, which carries no
    delay term. So without this term a drained node whose siblings are all delayed past two heartbeats
    takes its own lease back when the pause ends, which is the defect #1507 described. The caller
    passes :func:`longest_promotable_sibling_delay`; ``0.0`` is the no-sibling case, where only the
    two heartbeats apply. The argument is required for the reason it is required on
    ``step_down_leadership`` (BACKLOG #2539): a forgotten one must fail, not fall back to the bare
    pause. A negative or non-finite value counts as zero, so it can neither shorten the pause below
    two heartbeats nor make it endless, and a value above ``MAX_ACQUIRE_DELAY_SECONDS`` counts as
    that bound. The settings validator refuses such a delay, but this one is read back from a
    ``nodes`` row, which something else may have written. The pause can end early; the pause lift
    in :meth:`DbCoordinator._claim_or_renew_lease` says when.

    Two limits remain. The pause is measured in THIS node's heartbeat and monotonic clock, so a
    sibling configured with a longer heartbeat can miss the window. And the sibling delays are the
    ones the membership read saw, so a sibling that joins afterwards is not waited for.

    **This pause covers the ticks that come AFTER the release. It does not order the release against a
    tick already in flight** — :attr:`DbCoordinator._leadership_lock` does that, and the two are not
    interchangeable. Reading a bounded pause as if it were mutual exclusion is exactly what left the
    two-leader window this pause was once credited with closing.

    Deliberately short rather than lease-length: the cost of the pause is that a cluster with no other
    promotable node is leaderless for it, which is the operator's own request but should not linger.
    """
    delay = sibling_acquire_delay_seconds if math.isfinite(sibling_acquire_delay_seconds) else 0.0
    return 2.0 * heartbeat_seconds + min(max(0.0, delay), MAX_ACQUIRE_DELAY_SECONDS)


#: The share of the fence timeout a paused tick's owner read may hold the leadership lock
#: (BACKLOG #2540). Picked, not derived: the remaining quarter is the margin for the read's own
#: unwind and for a stepdown that queued a moment after the tick took the lock.
_PAUSED_READ_FENCE_SHARE = 0.75


def paused_read_budget_seconds(fence_timeout_seconds: float) -> float:
    """The whole-call budget for the owner read a tick sends while the stepdown pause holds
    (BACKLOG #2540): 75 percent of the fence timeout. Shared by both coordinators for the reason
    :func:`stepdown_pause_seconds` is.

    **Why the read needs its own bound.** The read runs under :attr:`DbCoordinator._leadership_lock`,
    and a stepdown waits for that lock for at most ``leader_fence_timeout_seconds``. During the pause
    the expected next call IS a stepdown: a retry after ``release-unconfirmed``. On SQL Server the
    read inherited ``[store].command_timeout`` (30 s by default, none at 0), longer than the 20 s
    fence, so a read stalled on a slow store held the lock past it and the retry answered
    ``503 lock-timeout``. On Postgres the renew clamp bounded it, but the clamp is validated against
    the detection margin, not the fence, and a long TTL lets it exceed the fence.

    **The decision, recorded in docs/CLUSTERING.md under the stepdown pause:** the read keeps its
    place inside the lock, and it ends by the smaller of its statement timeout and this budget. Two
    other shapes were rejected. Folding the pause into the claim statement breaks the BACKLOG #1508
    retry, which clears the owed release write when the claim returns no row. Moving the read
    outside the lock races a concurrent stepdown.

    How each backend spends it, the driver's unwind included:

    * Postgres: :func:`_call_within` at ``min(renew clamp, budget / 2)``, because that helper costs
      at most twice its timeout. The halving applies only when the clamp is the larger term.
    * SQL Server: an ``asyncio.timeout`` of the whole budget around a store read clamped at
      ``min(renew clamp, budget / 2)`` (BACKLOG #5064), halved because the clamped borrow and
      statement each take up to the clamp. The driver's statement timeout, the smaller of that
      clamp rounded down to whole seconds and the store's ``command_timeout``, ends the statement
      cleanly, so the client-side cancel, which quarantines a pooled connection, fires at least
      when the borrow, the statement and a rollback after it together overrun the budget, when the
      1 s floor on the clamp exceeds half a short budget, or when a COMMIT that nothing is known to
      bound stalls (``SqlServerStore._fetchone_clamped``). A cancel that lands during the stalled statement unwinds at once:
      the store hands the close to that statement rather than waiting on it. One that lands between
      two driver calls can wait up to the store's ``_DIRTY_CLOSE_TIMEOUT`` (5 s) for the close, and
      at the shipped 20 s fence that is enough to reach the fence. The quarter of the fence this
      budget leaves covers that wait only above a 20 s fence."""
    return _PAUSED_READ_FENCE_SHARE * fence_timeout_seconds


def demote_stop_budget(
    *, lease_ttl_seconds: float, fence_timeout_seconds: float
) -> tuple[float, float]:
    """``(budget, raw_headroom)`` for a bounded demotion teardown (ADR 0157 C6).

    A STATIC duration cap on two phases — NOT a lease-anchored absolute deadline: it reads no DB clock,
    compares against no ``lease_expires_at``, makes the Windows monotonic clock load-bearing for
    nothing, and cannot degrade to zero.

    The renew round trip is not subtracted, and since ADR 0157 Inc 0 it no longer needs to be:
    :meth:`DbCoordinator._maintain_leadership` stamps the fence baseline BEFORE it issues the renew, so
    the baseline is never later than the DB clock's own ``lease_expires_at`` stamp and the headroom
    below is a floor rather than a nominal figure. Two things that remain true. This budget bounds the
    DEMOTE source phase, not the whole teardown, so a met budget is not a stopped node. And the
    headroom it is computed from is spent by the ex-leader's own in-flight renew as well — that is what
    ``[cluster].lease_renew_timeout_seconds`` clamps, and what
    ``ClusterSettings._renew_fits_the_margin`` checks at config load.
    """
    headroom = lease_ttl_seconds - fence_timeout_seconds - fence_tick_seconds(fence_timeout_seconds)
    return (
        max(_DEMOTE_BUDGET_FLOOR, min(_DEMOTE_BUDGET_CEILING, _DEMOTE_BUDGET_FRACTION * headroom)),
        headroom,
    )


@runtime_checkable
class ClusterCoordinator(Protocol):
    """The coordination contract every backend (null today, DB-backed later) implements.

    :attr:`node_id` is this node's stable identity. :meth:`start`/:meth:`stop` own any background
    membership task (idempotent — safe to call twice). :meth:`is_leader` is the **cheap, synchronous**
    gate Step 4 consults on the hot path — it must read cached state and never block or ``await``.
    """

    node_id: str

    async def start(self) -> None: ...

    async def stop(self) -> None: ...

    def is_leader(self) -> bool:
        """Whether this node runs the leader-only singletons (at least the wired graph and lease
        reclaim). Cheap/cached — never an ``await`` or a DB round-trip. Always ``True`` on
        :class:`NullCoordinator` (single-node)."""
        ...

    def current_epoch(self) -> int | None:
        """This node's currently-held **leader epoch** (the monotonic fencing token, H1), or ``None``
        when this node is not a fenced leader.

        The epoch is bumped **only on a fresh acquire** (a node taking the lease — not a renew), so a
        superseded ex-leader holds a strictly *older* epoch than the live leader. The engine reads this
        synchronously on promotion and pushes it into the store (:meth:`Store.set_leader_epoch`), where
        every claim path validates ``held_epoch >= leader_lease.leader_epoch`` inside its own claim
        transaction so a paused/superseded ex-leader **claims 0 rows** (Kleppmann fencing token; store ↔
        coordinator import direction is one-way — the engine pushes, the store never
        imports the coordinator, ARCH-6). Cheap + synchronous (cached state). :class:`NullCoordinator`
        returns ``None`` — single-node is unfenced (there is no second writer to fence).

        **Scope of the fence — read this before relying on it. It differs BY BACKEND (ADR 0157).**

        On **Postgres**: every claim path is guarded fail-CLOSED (an unvalidatable claim declines, which
        is free — the row stays PENDING), and every TERMINAL resolve is guarded fail-OPEN with a re-pend
        fallback (a rejected resolve rolls the whole disposition back and returns the row to PENDING, so
        the residue is a duplicate rather than a strand). The on-promotion
        ``recover_inflight_on_promotion`` carries the fail-CLOSED claim guard (BACKLOG #5759).
        Deliberately UNGUARDED there: writes that
        return a row to PENDING (``release_claimed`` / ``reschedule_claimed`` — fencing those would turn
        a permitted duplicate into a forbidden strand), the cross-owner stranded-lease reclaim that runs
        as the first statement of the same claim transaction, the bring-up dead-letter sweeps, and the
        operator paths.

        On **SQL Server** (ADR 0157 Inc 3): the same split. Every claim path, ``claim_ready`` included,
        carries the fail-closed guard, and every terminal resolve carries the fail-open guard with the
        same roll-back-then-re-pend fallback. The same writes are deliberately unguarded, less the
        cross-owner reclaim, which SQL Server's claims do not have.

        The residual case that passes on **both** backends: promote → demote → re-promote *in the same
        process*. ``leader_epoch`` bumps only on a fresh acquire, so the re-promoted node's held epoch
        equals the current one and every guard passes. Only a per-claim token would close that.

        Do not read this token as a general write fence."""
        ...

    def lease_key(self) -> str | None:
        """The schema-namespaced ``leader_lease`` row key whose ``leader_epoch`` the store validates the
        held epoch against (H1), or ``None`` on the single-node :class:`NullCoordinator` (no lease row).
        The engine pushes it alongside :meth:`current_epoch` so the store can locate the authoritative
        epoch row without importing the coordinator (ARCH-6)."""
        ...

    def reclaims_inflight(self) -> bool:
        """Whether crashed-node in-flight recovery is the **leader's periodic reclaim sweep** (True) or
        the engine's **unconditional startup reset** (False).

        This decides which recovery path the engine runs at startup (and whether it spawns the leader
        lease-reclaim task), and it is a property of the *backend*, not of who is currently leader:

        * :class:`DbCoordinator` → ``True``. In a cluster the engine must NOT run the unconditional
          :meth:`Store.reset_stale_inflight` at startup — it ignores leases and would steal a live
          sibling's in-flight rows. Recovery instead comes from the leader periodically calling
          :meth:`Store.reclaim_expired_leases`, which only reclaims rows whose lease has expired.
        * :class:`NullCoordinator` → ``False``. Single-node keeps the unconditional startup reset —
          immediate self-recovery of its own crash residue, byte-identical to before this seam.
        """
        ...

    def is_clustered(self) -> bool:
        """Whether this is a real multi-node deployment (``True`` on :class:`DbCoordinator`) or the
        single-node no-op (``False`` on :class:`NullCoordinator`). The engine consults it to decide
        whether to spawn the config-convergence loop (Track B Step 6) and whether an operator reload
        should bump the cluster-wide config version — so single-node never spawns the loop and never
        touches the version token. Cheap + synchronous (a plain backend property, not who-is-leader)."""
        ...

    async def config_version(self) -> int:
        """The current cluster-wide config-reload version (Track B Step 6). :class:`DbCoordinator` reads
        ``cluster_config`` (initializing the single row to 0 if absent) and caches it; the engine reads
        it once at startup to seed ``_applied_config_version`` so a fresh node doesn't self-reload.
        :class:`NullCoordinator` returns 0 (single-node has no shared token).

        **It must answer BEFORE :meth:`start`.** The engine seeds from it before its first config
        load (:meth:`Engine.seed_config_version`, vault BACKLOG #3076), and that load runs before
        the engine starts this coordinator, so a sibling's reload in between is still ahead of the
        seed (vault BACKLOG #3109). Both shipped DB coordinators meet this: ``cluster_config`` is in
        the store's own schema batch, which runs when the store opens (or which ``provision-schema``
        ran, under ``[store].schema_management = external``), so the read needs no table
        :meth:`start` creates. A backend that cannot meet it raises here; the engine logs that and
        seeds at its own start instead, as it did before the early seed."""
        ...

    def config_version_cached(self) -> int:
        """The cached cluster-wide config version for the convergence loop to poll cheaply each tick
        (no DB round-trip). :class:`DbCoordinator` refreshes it every maintenance tick; reads of a value
        bumped on THIS node are immediate (:meth:`bump_config_version` updates the cache). Cheap +
        synchronous. :class:`NullCoordinator` returns 0."""
        ...

    def config_digest_cached(self, version: int) -> str | None:
        """The digest the initiating node stored with shared config ``version``, as
        :meth:`bump_config_version` wrote it, or ``None`` when it is not known here (vault BACKLOG
        #3109).

        The cache holds the digest read in the same statement as :meth:`config_version_cached`'s
        value, so the two are one pair. ``version`` must be the cached version for the digest to be
        returned: once a refresh has moved the cache on to a later bump, the digest stored with
        ``version`` is gone, and this answers ``None`` rather than the later bump's. So a convergence
        reload reads it at once, beside the version it is handed. ``None`` also when the initiator
        stored none, when what is stored is not stamped with the cached version
        (:func:`stamped_config_digest`), and always on :class:`NullCoordinator`. Cheap +
        synchronous."""
        ...

    async def bump_config_version(self, *, digest: str | None) -> int:
        """Atomically increment the cluster-wide config version and return the new value (Track B
        Step 6). Called when an OPERATOR reload succeeds on this node, so every OTHER node's convergence
        loop sees the higher version and reloads its own config dir. :class:`DbCoordinator` does an
        ``INSERT ... ON CONFLICT DO UPDATE ... RETURNING`` and updates its cache; :class:`NullCoordinator`
        is a no-op returning 0 (single-node has nothing to coordinate).

        ``digest`` is this node's digest of what it applied, which the same statement stores with
        the new version, replacing the previous bump's (vault BACKLOG #3109). ``None`` stores it as
        unknown. It has no default, so a caller that forgets it fails rather than storing a
        known digest as unknown. It is opaque text here; the engine writes
        :func:`~messagefoundry.config.fingerprint.shared_digest_text`."""
        ...

    async def cluster_members(self) -> list[ClusterMember]:
        """Cluster membership for the observability API (Track B Step 7): one entry per known node with
        its liveness + derived leadership. :class:`DbCoordinator` reads the shared ``nodes`` table;
        :class:`NullCoordinator` returns a single synthetic self-entry (single node, always leader). One
        DB read on the clustered path, none single-node — off the message hot path (operator-driven)."""
        ...

    async def leadership_lease(self) -> tuple[str | None, float | None]:
        """The current leadership-lease state for the observability API (Workstream A5): ``(owner,
        lease_expires_at)`` — who holds the self-fencing leadership lease and the DB-clock epoch at which
        it expires (when a standby could acquire if the leader stops renewing). :class:`DbCoordinator`
        reads the single ``leader_lease`` row (one DB read, off the hot path); ``(None, None)`` before any
        lease exists. :class:`NullCoordinator` returns ``(node_id, None)`` — single-node is permanently
        leader with no lease/expiry."""
        ...

    async def step_down_leadership(
        self, *, sibling_acquire_delay_seconds: float
    ) -> StepdownOutcome:
        """Voluntarily release this node's leadership lease and **keep running** as a standby — the
        planned-failover / maintenance-drain control plane behind ``POST /cluster/stepdown``
        (ADR 0056, slice 1).

        ``sibling_acquire_delay_seconds`` lengthens this node's claim pause so every promotable
        sibling's ADR 0096 delay can run out before this node may reclaim (BACKLOG #1986). The
        endpoint passes :func:`longest_promotable_sibling_delay` over the membership read it has
        already taken. ``0.0`` gives the bare two-heartbeat pause, which is right only when no
        delayed sibling exists; see :func:`stepdown_pause_seconds`. **It is required, with no
        default (BACKLOG #2539)**: a default of ``0.0`` let a caller that forgot it fall back to the
        bare pause silently, which is the BACKLOG #1507 reclaim this argument exists to prevent.

        Returns a :class:`StepdownOutcome` ``(was_leader, released_at, lease_released)``: whether this
        node held the in-memory leadership gate at the moment the release ran, the epoch-seconds instant
        it was demoted (``None`` when it held none), and whether the release expired a lease row naming
        this node. **The caller audits this return value, never a prior** :meth:`is_leader` **read** — a
        fence or a lost-lease tick can flip leadership between the read and the release, and auditing
        the pre-read would record ``was_leader=true`` for an action that released nothing.

        The two booleans are separate on purpose; :class:`StepdownOutcome` says why (BACKLOG #1508).
        The endpoint answers ``200`` when :attr:`StepdownOutcome.drained` and ``409`` otherwise.

        This is a **visibility lift** of the release the coordinators already run on a clean
        :meth:`stop`, not a new election mechanism: the lease, the self-fence and the epoch token are
        unchanged. The one difference from :meth:`stop` is that the node stays up and keeps
        heartbeating, so it reports itself a standby rather than leaving. :class:`NullCoordinator`
        releases nothing — single-node has no lease to release (and the endpoint refuses a
        single-node caller before reaching here).

        **Raises one of two** :class:`StepdownUnavailable` **subclasses**, which say different things:
        :class:`StepdownLockTimeout` when the coordinator's leadership lock was still held at the fence
        timeout, so nothing ran at all; :class:`StepdownReleaseUnconfirmed` when this node demoted
        itself but the write expiring its lease row did not return. The DB coordinators raise them;
        :class:`NullCoordinator` never does.

        **A returned outcome does NOT mean a release wrote to the lease row**, and an earlier version of
        this line said it did. All-false is the ordinary answer from a node that has never held the
        lease and owes no write — nothing is sent to the DB, and :class:`NullCoordinator` returns it
        with no DB at all. What a returned outcome does mean is that nothing is left unresolved:
        either a write ran and returned, or there was none to run.

        **The write is sent whenever this node MAY own a lease row**, not only when the gate reads
        True: when it leads, when an earlier write is owed, or when it has confirmed a hold that no
        release has cleared since, which is the self-fence window and the lost-lease case. The
        write is owner-scoped, so on a node whose row a sibling has already taken it matches nothing
        and reports ``lease_released=False`` truthfully.

        **A retry re-attempts a write left unconfirmed**, so re-calling this is the remedy for
        :class:`StepdownReleaseUnconfirmed`. The DB coordinators remember that a release is owed, and
        the next stepdown re-sends the owner-scoped ``UPDATE`` even though the in-memory gate already
        reads False — without that, the retry took an early return, sent nothing, and answered
        "not the leader" while the lease row was still live and still owned by this node.
        """
        ...

    def may_own_lease_row(self) -> bool:
        """Whether a stepdown on this node would send the lease-expiring write, which is the
        engine's own "would this node drain" test (BACKLOG #1508, #1988).

        True when the gate reads True, when an earlier release write is owed, or when a confirmed
        hold has not been cleared since. The last one is at least the self-fence window, where the
        gate is clear on this node's clock while its lease row still names it on the DB clock; a
        stand-down on a lapsed heartbeat (BACKLOG #5710), which leaves the row the same way; and a
        hold refused because its claim returned past the fence (BACKLOG #5711), which can name a
        node that never read leader. False after a release that returned, after a claim the DB
        answered with another owner's lease, after a paused tick's read of a row naming another
        node unless a release write is still owed (that read clears the hold, not the owed write;
        BACKLOG #5711), and always on :class:`NullCoordinator`, which has no lease row. Cheap and synchronous, like
        :meth:`is_leader`: it reads cached state only, outside the leadership lock, so the answer is
        point-in-time.

        It says "may". The write is owner-scoped, so a node whose row a sibling took without this
        node seeing it still reads True here, and its stepdown answers ``409``.

        **This docstring is the source of record for what** ``ClusterStatus.owns_lease_row``
        **means.** ``GET /cluster/status`` publishes this value under that name, and the web console
        reads it to decide whether to offer the stepdown control; the console's own
        ``_control_blocker`` says where it offers less than this."""
        ...


def stamped_config_digest(row: Mapping[str, Any], version: int) -> tuple[str | None, str | None]:
    """A ``cluster_config`` row's ``config_digest`` and the fault that voided it, if any (vault
    BACKLOG #3109). The digest is returned when its ``config_digest_version`` stamp is
    ``version``, the row's ``config_version`` as the caller parsed it, else ``None``.

    A bump writes the digest and the stamp in the same statement as the version. An engine that
    does not write the digest still moves the version, and leaves the previous bump's digest and
    stamp behind: the stamp then names an older version, so that digest is not set beside the new
    one, and that is no fault. Both coordinators read the pair through here. It never raises: the
    digest is advisory, so anything else that voids it reads as unknown, is named as the fault
    for :func:`note_stamp_fault`, and never stops the version from being cached. The stamp is
    read as the store reads its audit ``seq``: an int that is not a bool."""
    try:
        stamp = row["config_digest_version"]
        digest = row["config_digest"]
    except KeyError as exc:
        return None, f"has no {exc.args[0]} column"
    if stamp is None:
        return None, None
    if not isinstance(stamp, int) or isinstance(stamp, bool):
        return None, f"has a stamp that is not an integer ({type(stamp).__name__})"
    if stamp < version:
        return None, None
    if stamp > version:
        return None, f"has a stamp ({stamp}) newer than its version"
    if digest is None or isinstance(digest, str):
        return digest, None
    return None, f"has a digest that is not text ({type(digest).__name__})"


def note_stamp_fault(fault: str | None, version: int, warned: int | None) -> int | None:
    """Log a :func:`stamped_config_digest` fault at WARNING, once per ``version``: ``warned`` is
    the version last logged, and the return value is the one to keep (vault BACKLOG #3109)."""
    if fault is None or warned == version:
        return warned
    log.warning(
        "cluster: the cluster_config row for shared config version %d %s, so its initiator's "
        "digest reads as unknown",
        version,
        fault,
    )
    return version


class NullCoordinator:
    """The single-node default (SQLite and single-node Postgres). Every gate is ``True``, there is no
    DB and no background task, so the engine behaves exactly as it did before this seam existed.

    :meth:`start`/:meth:`stop` are no-ops and idempotent.
    """

    def __init__(self, node_id: str | None = None) -> None:
        self.node_id = node_id or default_node_id()

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    def is_leader(self) -> bool:
        return True

    def current_epoch(self) -> int | None:
        # Single-node: unfenced. There is no second writer to fence, so the store's epoch guard stays
        # disabled (set_leader_epoch(None) is the byte-identical no-op). Returning None — NOT 0 — keeps
        # the "is there a fence to enforce?" question distinct from any real epoch value.
        return None

    def lease_key(self) -> str | None:
        # Single-node: no leader_lease row to validate against.
        return None

    def reclaims_inflight(self) -> bool:
        # Single-node: the engine keeps the unconditional startup reset (immediate self-recovery of
        # this node's own crash residue). Byte-identical to before this seam existed.
        return False

    def is_clustered(self) -> bool:
        # Single-node: NOT a cluster, so the engine spawns no config-convergence loop and an operator
        # reload never bumps a shared version token. Byte-identical to before Step 6.
        return False

    async def config_version(self) -> int:
        # Single-node: no shared config token.
        return 0

    def config_version_cached(self) -> int:
        # Single-node: no shared config token.
        return 0

    def config_digest_cached(self, version: int) -> str | None:
        # Single-node: no shared config token, so no initiator's digest beside one.
        return None

    async def bump_config_version(self, *, digest: str | None) -> int:
        # Single-node: nothing to coordinate (no other node converges), so this is a no-op.
        return 0

    async def cluster_members(self) -> list[ClusterMember]:
        # Single-node: synthesize one self-entry so /cluster/nodes is byte-identical to a real cluster's
        # shape. No DB, always leader; started_at/last_seen are None (there is no heartbeat to record).
        return [
            ClusterMember(
                node_id=self.node_id,
                host=socket.gethostname(),
                pid=os.getpid(),
                started_at=None,
                last_seen=None,
                status="active",
                is_leader=True,
            )
        ]

    async def leadership_lease(self) -> tuple[str | None, float | None]:
        # Single-node: permanently leader, no lease row / expiry. Report self as the holder with no
        # expiry so /cluster/nodes is byte-identical in shape to a real cluster's.
        return (self.node_id, None)

    async def step_down_leadership(
        self, *, sibling_acquire_delay_seconds: float
    ) -> StepdownOutcome:
        # Single-node: there is no lease to release and no standby to promote, so this releases
        # nothing and reports so. Unreachable through the API — POST /cluster/stepdown refuses a
        # single-node caller with 400 before it touches the coordinator (ADR 0056) — but a truthful
        # answer here keeps the Protocol honest for any direct caller.
        return StepdownOutcome(was_leader=False, released_at=None, lease_released=False)

    def may_own_lease_row(self) -> bool:
        # Single-node: there is no lease row, so a stepdown would drain nothing.
        return False


# One-time-per-process info guard: the active-passive HA feature set is COMPLETE — election (Step 4),
# leader-gated WRITE singletons, leader-gated poll-source intake (Step 4b), cross-node convergence
# (Step 6 — leader-materialized reference sets read-through by followers + a config-reload version
# token; Step 6b — transform-STATE writes read-through by followers via a per-namespace version token),
# and the read-only observability API (Step 7 — /cluster/status + /cluster/nodes). So a standby no
# longer double-runs singletons, double-ingests a shared poll source, or starts on stale reference/
# config/state when it takes over, and an operator can SEE membership + leadership. The banner is
# therefore a one-time INFO (not a WARNING) that states the feature set is built and summarizes the
# operational assumptions operators must honor. Logged once so the log isn't spammed when several
# stores/coordinators open in one process (e.g. tests).
_logged_cluster_enabled = False


class DbCoordinator:
    """Postgres-backed cluster membership + **leader election** (Track B Steps 3-7).

    On :meth:`start` it idempotently creates the ``nodes``, ``leader_lease`` and ``cluster_config``
    tables (under
    ``[store].schema_management = auto`` only; under ``external`` the store batch that
    ``provision-schema`` ran created them, #305), upserts this node's row, and spawns two cooperatively-cancellable tasks: a **maintenance** task that each tick
    (a) refreshes ``last_seen`` and (b) maintains leadership via a **self-fencing lease** (the single
    ``leader_lease`` row, renewed to ``DB_now + leader_lease_ttl``; a standby acquires only once that
    lease has expired per the DB clock), and a **fence watchdog** task that does NO DB I/O and demotes
    this node if it has not renewed within ``leader_fence_timeout`` (< the TTL) — so a partitioned old
    leader stops reporting :meth:`is_leader` ``True`` before any standby can acquire the lease (the
    split-brain guard, Workstream A2). Exactly one node holds the lease, so exactly one reports
    :meth:`is_leader` ``True``. :meth:`stop` releases the lease, cancels both tasks, and marks this node
    left.

    Leader-gated poll-source intake (Step 4b) IS built: the runner threads :meth:`is_leader` into each
    source as a plain predicate and the poll sources skip their scan on a follower, so a shared
    directory / DB table / remote dir is ingested by exactly one node (and the graph runs on the leader
    only). Cross-node CONVERGENCE (Steps 6 + 6b) IS built: :meth:`is_clustered` gates the engine's
    config-convergence loop, :meth:`config_version` / :meth:`config_version_cached` /
    :meth:`bump_config_version` carry the ``cluster_config`` version token so an operator reload on one
    node propagates cluster-wide, and transform-STATE writes bump a per-namespace ``state_version`` token
    that every node's ``StateConvergenceRunner`` read-throughs into its own cache. The read-only
    OBSERVABILITY API (Step 7) IS built: a per-node ``is_leader`` flag is folded into the ``nodes``
    heartbeat (one column, zero extra writes) and :meth:`cluster_members` reads the table and derives the
    **single live** leader (the freshest fresh-flagged node) for the engine's ``/cluster/nodes``
    endpoint — so the active-passive HA feature set is complete and a one-time INFO (not a warning)
    records the operational assumptions operators must honor.

    Backend-agnostic: it holds a raw asyncpg ``pool`` (duck-typed ``Any``) and never imports the
    concrete store, so this module imports cleanly without the optional ``asyncpg`` extra.
    """

    def __init__(
        self,
        pool: Any,
        node_id: str,
        *,
        heartbeat_seconds: float = 10.0,
        node_timeout_seconds: float = 30.0,
        leader_lease_ttl_seconds: float = 30.0,
        leader_fence_timeout_seconds: float = 20.0,
        lease_renew_timeout_seconds: float = 5.0,
        acquire_delay_seconds: float = 0.0,
        promotable: bool = True,
        db_schema: str | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        alert_sink: AlertSink | None = None,
        run_schema_ddl: bool = True,
        stop_write_timeout_seconds: float = STOP_WRITE_TIMEOUT_SECONDS,
    ) -> None:
        self._pool = pool
        self.node_id = node_id
        # #305: False under [store].schema_management = external. The store open has already verified
        # the schema_meta marker, and the batch that marker records includes this coordinator's tables
        # (store.postgres.CLUSTER_SCHEMA), so the runtime role need not, and must not, run DDL here.
        self._run_schema_ddl = run_schema_ddl
        # #145: emit an alert on every leadership transition (acquire / lose / self-fence / release) so a
        # failover is never silent. None → the default LoggingAlertSink (logs the transition). Threaded in
        # lockstep with SqlServerCoordinator; NullCoordinator (single node) never transitions, so byte-identical.
        self._alert_sink: AlertSink = alert_sink or LoggingAlertSink()
        self._heartbeat_seconds = heartbeat_seconds
        # A node is considered dead when its last_seen is older than this. Consulted by
        # cluster_members() (Step 7) as the freshness filter that discards a crashed ex-leader's stale
        # is_leader flag (and bounds the failover-overlap window). It is NOT what transfers leadership —
        # the leadership lease is (a standby acquires only once the lease has expired); lowering this
        # shrinks the window in which a just-beaten node can still count toward the derived leader,
        # raising it lets a just-crashed ex-leader's row stay "fresh" (and thus a leader candidate) longer.
        self._node_timeout_seconds = node_timeout_seconds
        # The leadership LEASE TTL (Workstream A2): the leader renews the lease to DB_now + this every
        # heartbeat; a standby may acquire only once the lease has expired (per the DB clock), so it
        # always waits out the full TTL before taking over.
        self._lease_ttl = leader_lease_ttl_seconds
        # ADR 0157 Inc 5: optional demotion edge-trigger. None unless the engine registered
        # one; deliberately NOT part of the ClusterCoordinator Protocol (that Protocol is
        # @runtime_checkable and a standalone test stand-in isinstance-checks against it, so
        # widening it is a multi-site enumeration — the exact defect class this avoids).
        self._on_demote: Callable[[], None] | None = None
        # The SELF-FENCE timeout: a leader that has not renewed within this many seconds (its own
        # monotonic clock, no DB I/O) demotes itself. MUST be < the TTL — but note what that ordering
        # does and does not buy. It bounds when this node stops *calling itself* leader; it does NOT
        # bound when this node stops *acting*. The real margin is (ttl - fence - _fence_tick), because
        # detection lands up to one tick late; ADR 0157 Inc 0 removed the round-trip term by stamping
        # the baseline BEFORE the renew is issued, and settings.py's _renew_fits_the_margin now checks
        # that remainder at config load (_fence_ordering checks the ordering alone). Treat this as the
        # split-brain DETECTION bound, not a proof that the old leader has stopped.
        self._fence_timeout = leader_fence_timeout_seconds
        # ADR 0157 Inc 0: the per-statement clamp on the acquire/renew round trip, replacing the
        # inherited `[store].command_timeout` (30 s — the stock lease TTL itself, and unbounded
        # entirely when an operator sets the documented command_timeout=0). It does not widen the
        # detection margin, which the baseline stamp already fixed; it bounds how long a renew this
        # node issued BEFORE it self-fenced can still be in flight, re-extending the very lease it is
        # standing down from. Since BACKLOG #2523 it bounds every statement in the maintenance loop
        # and a stepdown's release write, borrow and release included (_call_tick).
        self._renew_timeout = lease_renew_timeout_seconds
        # BACKLOG #2540: the paused tick's owner read, as the timeout _call_within takes. That helper
        # costs at most twice its timeout, so the budget is halved, and only when the clamp is the
        # larger term; paused_read_budget_seconds says why the read needs its own bound.
        self._paused_read_timeout = min(
            lease_renew_timeout_seconds,
            paused_read_budget_seconds(leader_fence_timeout_seconds) / 2.0,
        )
        # The fence watchdog polls this often; small relative to the fence timeout so a fence fires
        # promptly (well before the lease TTL). Pure in-memory check — no DB.
        self._fence_tick = max(0.05, min(1.0, leader_fence_timeout_seconds / 5.0))
        # Leader-preference (ADR 0096). `acquire_delay` handicaps ONLY the take-over-of-an-EXPIRED-lease
        # path (added to the lease-expiry time on the DB clock), never a renew; `promotable=False` makes
        # this node never claim/hold the lease at all. Default (0.0, True) = byte-identical to before.
        self._acquire_delay = acquire_delay_seconds
        self._promotable = promotable
        # ADR 0056 slice 1: monotonic instant before which this node declines to claim or renew, set by
        # step_down_leadership() so a voluntarily-drained node does not immediately re-arm itself via the
        # renew branch. 0.0 = no pause. A stepdown and a refused late hold (_refuse_late_hold, BACKLOG
        # #5711) set it, each only ever lengthening it, and only _claim_or_renew_lease clears it
        # early, once the row names another node (BACKLOG #1986).
        self._no_claim_until: float = 0.0
        # ADR 0056 slice 1: a lease-expiring write did not return, so this node may still own a live
        # lease row it has already stopped claiming in memory. _release_leadership ARMS it before the
        # write and clears it only when one returns, so neither a raise nor a cancellation can leave it
        # clear. Read through may_own_lease_row() by step_down_leadership, to force the retry's write
        # past the not-a-leader early return — without it a retry sends nothing and answers "not the
        # leader" over a lease row that is still live and still ours. Since BACKLOG #1988 that method
        # is also read, lock-free, by GET /cluster/status, so a change to when this flag arms or
        # clears also changes what the API publishes as owns_lease_row.
        self._lease_release_owed = False
        # ADR 0056 slice 1: mutual exclusion between _maintain_leadership and the stepdown's release.
        # BOTH of them decide leadership across an await on the pool, and a stepdown runs from an API
        # handler with the maintenance loop LIVE — unlike stop(), which cancels both loops before it
        # releases, and a cancelled tick never promotes. Without this, a maintenance tick
        # interleaving with the release re-promotes the node it just drained, in either order: a tick that STARTS in the release's await window
        # renews the lease the release is expiring, and a tick already suspended inside its claim
        # round-trip returns True afterwards and flips _is_leader back on. The pause above cannot close
        # either — it is checked BEFORE the claim's await, so a claim already in flight has passed it.
        # Held ONLY by those two coroutines: the fence watchdog stays lock-free (it must fence during a
        # DB hang, and it only ever demotes), and stop() releases without it so a shutdown is never
        # blocked behind an in-flight stepdown waiting on a hung pool.
        self._leadership_lock = asyncio.Lock()
        # BACKLOG #1987: the bound on each of stop()'s two writes; STOP_WRITE_TIMEOUT_SECONDS says what
        # a write that misses it still costs.
        self._stop_write_timeout = stop_write_timeout_seconds
        # Monotonic clock for the fence (injectable for deterministic tests). Distinct from the DB clock
        # the lease uses: the fence measures a node-local elapsed duration (free of INTER-NODE skew —
        # that is the property being bought), the lease compares against the DB's own clock_timestamp().
        # Caveat, because "monotonic" is not the same as "always advancing in real time": this measures
        # elapsed AWAKE time on platforms whose monotonic source excludes suspend (CLOCK_MONOTONIC on
        # Linux does; QueryPerformanceCounter on the Windows/NSSM target does not), while the lease it
        # races runs on the DB clock, which never suspends. Where the two differ, the fence is late by
        # the suspended interval and the node keeps reporting leader until its next maintenance tick.
        self._monotonic = monotonic
        # Namespace the nodes-DDL advisory lock by schema, exactly as PostgresStore._lock_key does:
        # advisory locks are database-scoped (not schema-scoped), so two deployments sharing one
        # database via different db_schema values must not contend on this lock. The nodes table
        # itself lands in the right schema via the pool's search_path; the lock key must match.
        self._lock_key = f"{db_schema or 'public'}:mefor_cluster_nodes"
        # The leadership-lease KEY (the single leader_lease row's primary key). Schema-namespaced so two
        # deployments sharing one database via different schemas elect leaders independently.
        # Right HERE only because search_path separates the tables. SqlServerCoordinator's keys are
        # deliberately constant; do not mirror these there (StoreSettings._db_schema_backend says why).
        self._lease_key = f"{db_schema or 'public'}:mefor_cluster_leader"
        self._host = socket.gethostname()
        self._pid = os.getpid()
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._fence_task: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()
        # Cached leadership state read by the cheap/synchronous is_leader() gate (no DB round-trip on
        # the hot path). Maintained by the maintenance task (acquire/renew/lose) and the fence watchdog
        # (self-fence on a stalled renew).
        self._is_leader: bool = False
        # The monotonic time of the last CONFIRMED lease hold (acquire or successful renew), or None if
        # this node has never held the lease. The fence watchdog demotes when now - this > fence_timeout.
        self._last_renew_ok: float | None = None
        # The monotonic instant the last heartbeat to RETURN was issued (the registration counts), or
        # None before start(). Once it is older than node_timeout_seconds, siblings read this node as
        # dead, so it neither leads nor claims (heartbeat_lapsed, BACKLOG #5710).
        self._last_beat_ok: float | None = None
        # H1 fencing token: the leader epoch this node currently holds, or None when not a fenced leader.
        # Bumped in the DB only on a FRESH acquire (a take-over of a free/expired/foreign lease), NOT on a
        # renew, so a superseded ex-leader keeps its now-stale older epoch while the live leader's epoch
        # advances. The claim/renew statement RETURNS the row's leader_epoch; on a confirmed hold we cache
        # it here, and current_epoch() exposes it for the engine to push into the store on promotion.
        self._leader_epoch: int | None = None
        # Cached cluster-wide config-reload version (Track B Step 6), read by the cheap/synchronous
        # config_version_cached() the engine's convergence loop polls. Refreshed once per maintenance
        # tick and updated immediately by bump_config_version() (so the node that bumps sees its own new
        # value at once and does not re-converge). 0 until the first read/refresh.
        self._config_version: int = 0
        # The initiator's digest stored with _config_version, read by the same statement and set with
        # it, so the two are always one pair (vault BACKLOG #3109). None when unknown.
        self._config_digest: str | None = None
        # The version whose stamp fault was last logged, so a refresh every tick logs it once.
        self._stamp_fault_warned: int | None = None

    async def start(self) -> None:
        """Register this node and begin heartbeating. Idempotent: a second call is a no-op while the
        heartbeat is already running (the row upsert is also idempotent on its own)."""
        if self._heartbeat_task is not None:
            return  # already started — don't spawn a second heartbeat
        self._log_cluster_enabled_once()
        if self._run_schema_ddl:
            await self._ensure_nodes_table()
        await self._register()
        self._stop.clear()
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        # The fence watchdog runs SEPARATELY from the maintenance loop and does NO DB I/O, so a hung DB
        # (which would block the maintenance loop mid-await) can never block self-fencing.
        self._fence_task = asyncio.create_task(self._fence_watchdog_loop())

    async def stop(self) -> None:
        """Release leadership, cancel both background tasks, and mark this node left. Idempotent and
        safe even if :meth:`start` raised before the tasks existed (then there's nothing to tear down).
        Ordered so the tasks are cancelled BEFORE the lease is released, so a tick can't START a claim
        after we release. A claim already on the server when the bounded wait gives up can still land
        after the release; :func:`stop_tasks_within` says what that costs. The tombstone is skipped
        when the release spent its whole bound (BACKLOG #1987), so a stopped node's row can then read ``active`` until it goes stale."""
        self._stop.set()
        tasks = [t for t in (self._heartbeat_task, self._fence_task) if t is not None]
        self._heartbeat_task = None
        self._fence_task = None
        # Bounded (BACKLOG #2523): a task cancelled inside a statement unwinds through asyncpg's
        # release, which _call_within now bounds too. This bound is the backstop for whatever does not.
        await stop_tasks_within(tasks, self._stop_write_timeout, self.node_id)
        # Drop leadership: demote the cached gate FIRST so any concurrent is_leader() reader sees "not
        # leader" the instant we begin releasing, then expire the lease row so a standby need not wait
        # out the TTL on a clean shutdown (best-effort — a failed release just lets the lease age out).
        # The release stamps the DB clock's now, so each standby still waits its own acquire_delay and
        # a preferred one wins (BACKLOG #1986). Nothing more is needed here: a stopped node cannot
        # reclaim through the undelayed renew arm, because its maintenance task is gone. A restart
        # normally gets a new node_id (host:pid:random), so it waits like any sibling. Only a pinned
        # [cluster].node_id lets a restart inside that window renew the row that still names it, and
        # that is no two-leader risk: the renew arm matches only because no other node took the row.
        # Deliberately NOT under _leadership_lock. The wait above retired the maintenance loop, but
        # NOT step_down_leadership(), which runs from an API handler this method never sees — so a
        # shutdown concurrent with a stepdown is genuinely unserialized here. That is the trade taken
        # on purpose: taking the lock would queue a shutdown behind a stepdown stalled on a hung pool,
        # and the unserialized case is benign because both coroutines only ever DEMOTE (each sets
        # _is_leader False and issues the same owner-scoped expiring UPDATE, which is idempotent), so
        # no interleaving of the two can leave this node reporting leader. The maintenance tick was the
        # dangerous competitor precisely because it can promote.
        #
        # BACKLOG #1987: the release is FORCED, so a node sends it whatever its gate reads. A
        # self-fenced node is the case the item names: the fence clears the gate on this node's clock
        # while the row stays live on the DB clock, so a release gated on the gate sent nothing and a
        # standby waited out the TTL. Forced unconditionally rather than on may_own_lease_row(),
        # because the cancel above can land on a claim the server had already committed, before the
        # tick recorded it, and nothing in memory can see that. The write is owner-scoped, so on a
        # node that owns no row it matches nothing. The forced write was once tried here and reverted
        # because it had no per-call bound, and a self-fenced node's pool is the one most likely to
        # hang. The bound is the fix; what a write that misses it still costs is on
        # STOP_WRITE_TIMEOUT_SECONDS. Since BACKLOG #2523 the wait above is bounded as well, which
        # costs one case: a cancelled claim the server applies only AFTER this release renews the
        # row for one TTL, and a standby waits that out, as it does after any failed release.
        started = time.monotonic()
        _, _, wrote, _ = await self._release_leadership(
            force_write=True, timeout=self._stop_write_timeout
        )
        if not wrote and time.monotonic() - started >= self._stop_write_timeout:
            # The release spent its whole bound, so the pool is not answering. The tombstone would
            # spend another on the same pool for a row the freshness filter in cluster_members()
            # already handles. A release that failed FAST says nothing about the pool, so the
            # tombstone still goes out then.
            log.warning(
                "cluster: node %s not marked left: the lease release did not return within %.1fs",
                self.node_id,
                self._stop_write_timeout,
            )
            return
        # Mark the row left rather than DELETE it: keeping a 'left' tombstone gives an operator a
        # visible "this node shut down cleanly" signal (vs a crashed node whose row goes stale), which
        # Step 4's election/diagnostics will distinguish. The row is re-activated by the next start().
        try:
            # Also clear is_leader so a clean shutdown immediately stops reporting this node as leader
            # (Step 7). A hard crash skips this UPDATE and leaves the flag stale — the freshness filter in
            # cluster_members() handles that case by AND-ing the flag with a live last_seen.
            # Bounded for the same reason as the release (#1987).
            await _execute_within(
                self._pool,
                self._stop_write_timeout,
                "UPDATE nodes SET status=$1, last_seen=$2, is_leader=FALSE WHERE node_id=$3",
                "left",
                time.time(),
                self.node_id,
            )
        except Exception as exc:  # the pool may already be closing on shutdown — log, don't raise
            # safe_exc keeps the exception type + a redacted/bounded message: this is a connectivity
            # error (no PHI), but route it through the same redactor used everywhere for consistency.
            log.warning("cluster: failed to mark node %s left: %s", self.node_id, safe_exc(exc))

    def is_leader(self) -> bool:
        # Cheap + synchronous: read the cached state the maintenance loop + fence watchdog maintain (no
        # DB round-trip on the hot path). True only while this node holds the leadership lease.
        return self._is_leader

    def current_epoch(self) -> int | None:
        # Cheap + synchronous: the leader epoch captured on the last confirmed hold. None until first
        # acquire (or after a demotion/fence clears it), so the store's epoch guard stays off until this
        # node is genuinely a fenced leader. The engine reads this on promotion (H1).
        return self._leader_epoch

    def lease_key(self) -> str | None:
        # The schema-namespaced leader_lease key whose leader_epoch the store validates against (H1).
        return self._lease_key

    def reclaims_inflight(self) -> bool:
        # Clustered: the leader's periodic reclaim_expired_leases sweep recovers crashed nodes' in-
        # flight rows. The engine must therefore NOT run the unconditional startup reset_stale_inflight,
        # which ignores leases and would steal a live sibling's in-flight rows. See the Protocol method.
        return True

    def is_clustered(self) -> bool:
        # A real multi-node deployment: the engine spawns the config-convergence loop and an operator
        # reload bumps the shared config version so siblings converge. Cheap + synchronous.
        return True

    def config_version_cached(self) -> int:
        # Cheap + synchronous: read the value the maintenance loop refreshes each tick (and that
        # bump_config_version updates immediately on this node). No DB round-trip on the poll path.
        return self._config_version

    def config_digest_cached(self, version: int) -> str | None:
        # The digest read with the cached version, only while that is still the version asked about.
        return self._config_digest if version == self._config_version else None

    async def config_version(self) -> int:
        """Read (and cache) the current shared config version, initializing the single ``cluster_config``
        row to 0 if absent. Used at engine startup to seed ``_applied_config_version`` so a fresh node
        doesn't immediately self-reload, and as the maintenance-tick refresh of the cached value. The
        initiator's digest is read in the same statement and cached with it (vault BACKLOG #3109)."""
        row = await self._call_tick(
            "fetchrow",
            "INSERT INTO cluster_config (id, config_version, updated_at) VALUES (1, 0, $1) "
            "ON CONFLICT (id) DO UPDATE SET id = cluster_config.id "  # no-op update → RETURNING current
            "RETURNING config_version, config_digest, config_digest_version",
            time.time(),
        )
        # An INSERT ... ON CONFLICT ... RETURNING always yields a row; a None here is an impossible
        # state. Assert rather than fall back to 0 — a silent 0 would RESET the cached version
        # mid-cluster (worse than raising, since it could trigger redundant follower reloads).
        assert row is not None, "cluster_config upsert returned no row"
        return self._cache_config_row(row)

    async def bump_config_version(self, *, digest: str | None) -> int:
        """Atomically increment the shared config version and return the new value. Called when an
        operator reload succeeds on THIS node, so every other node's convergence loop sees the higher
        version and reloads its own config dir. Updates the cache immediately so this node's own loop
        sees no change (feedback-avoidance — the initiator does not re-reload). ``digest`` replaces
        the stored one in the same statement, stamped with the new version (vault BACKLOG #3109);
        :func:`stamped_config_digest` says why."""
        row = await self._call(
            "fetchrow",
            "INSERT INTO cluster_config "
            "(id, config_version, config_digest, config_digest_version, updated_at) "
            "VALUES (1, 1, $2, 1, $1) ON CONFLICT (id) DO UPDATE SET "
            "config_version = cluster_config.config_version + 1, "
            "config_digest = excluded.config_digest, "
            "config_digest_version = cluster_config.config_version + 1, "
            "updated_at = excluded.updated_at "
            "RETURNING config_version, config_digest, config_digest_version",
            time.time(),
            digest,
        )
        # RETURNING always yields a row; assert rather than fall back to 0 (a silent 0 would reset the
        # cached version mid-cluster — see :meth:`config_version`).
        assert row is not None, "cluster_config upsert returned no row"
        return self._cache_config_row(row)

    def _cache_config_row(self, row: Any) -> int:
        """Cache a ``cluster_config`` row's version and digest together, and return the version."""
        version = int(row["config_version"])
        digest, fault = stamped_config_digest(row, version)
        self._stamp_fault_warned = note_stamp_fault(fault, version, self._stamp_fault_warned)
        self._config_version, self._config_digest = version, digest
        return version

    async def cluster_members(self) -> list[ClusterMember]:
        """Read the shared ``nodes`` table and return one :class:`ClusterMember` per node (Track B
        Step 7). :func:`members_from_node_rows` builds them, and its docstring explains how the single
        derived leader is picked and what node clock skew does to that pick.

        One DB read, returned ordered by ``node_id`` for a stable listing; off the message hot path
        (operator-driven)."""
        rows = await self._call("fetch", NODES_SELECT)
        return members_from_node_rows(rows, time.time(), self._node_timeout_seconds)

    async def leadership_lease(self) -> tuple[str | None, float | None]:
        """Read the single ``leader_lease`` row — (owner, DB-clock expiry) — for the observability API
        (Workstream A5). One DB read, off the message hot path; ``(None, None)`` before any lease row
        exists. This is the AUTHORITATIVE lease state (the source of truth for who may process), distinct
        from the ``nodes.is_leader`` heartbeat flag :meth:`cluster_members` derives from."""
        row = await self._call(
            "fetchrow",
            "SELECT owner, lease_expires_at FROM leader_lease WHERE lease_key = $1",
            self._lease_key,
        )
        if row is None:
            return (None, None)
        return (row["owner"], row["lease_expires_at"])

    # --- internals -----------------------------------------------------------

    async def _call(
        self, method: Literal["execute", "fetchrow", "fetch"], sql: str, *args: Any
    ) -> Any:
        """A statement OFF the maintenance loop, bounded at the fence timeout (BACKLOG #2523): the
        registration, the operator's config-version bump, and the membership and lease reads behind
        the API. It costs at most twice the fence.

        The pool's own ``execute``/``fetchrow``/``fetch`` borrow with no timeout, so a statement
        cancelled in flight could wait for ever in asyncpg's release; any finite bound closes that.
        These get the fence rather than the renew clamp because none of them delays a renew or holds
        :attr:`_leadership_lock`, and the clamp is sized for one lease row, not for a start-up
        registration or an API read on a busy pool."""
        return await _call_within(self._pool, self._fence_timeout, method, sql, *args)

    async def _call_tick(self, method: Literal["execute", "fetchrow"], sql: str, *args: Any) -> Any:
        """A statement that runs in the maintenance loop or holds :attr:`_leadership_lock`, bounded
        at the renew clamp with its borrow and release (BACKLOG #2523): the heartbeat, the claim, the
        config-version refresh, and a stepdown's release write. Each costs at most twice the clamp.

        The heartbeat and the refresh no longer run in series with the renew (BACKLOG #5710,
        :func:`run_maintenance_loop`), but a pass of them that never ended would starve the next one
        and hold a connection, and a cancelled one would hold up ``stop()``, so they keep the clamp.
        A tick that holds the lock over a hung claim lets it go
        within twice the clamp. And the clamp bounds a renew from the instant it is issued, which is
        ADR 0157 Inc 0's premise; :func:`_call_within` says what that costs on a busy pool."""
        return await _call_within(self._pool, self._renew_timeout, method, sql, *args)

    def _log_cluster_enabled_once(self) -> None:
        global _logged_cluster_enabled
        if _logged_cluster_enabled:
            return
        _logged_cluster_enabled = True
        log.info(
            "cluster coordination is ENABLED ([cluster].enabled); the active-passive HA feature set is "
            "BUILT: leader election (Track B Step 4 — exactly one node holds the leadership lease and "
            "drains the graph; a standby takes over on failover), the leader-gated WRITE singletons "
            "(retention, lease reclaim), leader-gated poll-source intake (Step 4b — only the leader polls "
            "a shared directory / DB table / remote dir), cross-node CONVERGENCE (Step 6 — the leader "
            "materializes each reference set from its source and followers read-through the shared "
            "snapshot; an operator config reload propagates cluster-wide via a version token; Step 6b — "
            "transform-STATE writes bump a per-namespace version token and every node read-throughs newer "
            "namespaces into its own state cache), and the read-only observability API (Step 7 — "
            "/cluster/status + /cluster/nodes). Operational assumptions to honor: (a) keep node clocks "
            "reasonably synced (NTP) — the row leases used for failover recovery are wall-clock; (b) run "
            "IDENTICAL config dirs on every node; (c) apply config changes via a COORDINATED (not "
            "rolling) restart. See docs/CLUSTERING.md."
        )

    async def _ensure_nodes_table(self) -> None:
        """Create the ``nodes``, ``leader_lease`` and ``cluster_config`` tables IF NOT EXISTS,
        serialized across concurrent coordinator starts by a transaction-scoped advisory lock
        (auto-released at commit), so two coordinators starting at once can't race the CREATE. It is
        the same kind of guard the store's schema DDL takes, but not the same lock, so it does not
        serialize against a store batch running at that moment. The lock key is
        schema-namespaced (see :attr:`_lock_key`), matching :meth:`PostgresStore._lock_key`, so two
        deployments sharing one database via different schemas don't contend on it."""
        # Lazy: the store module defers its driver import, but a module-level import here would tie
        # this module's import to the store package for no benefit.
        from messagefoundry.store.postgres import CLUSTER_SCHEMA

        # The borrow and asyncpg's release are bounded at the fence (BACKLOG #2523). The DDL itself
        # is not: it may wait on a peer's advisory lock, so the pool's command_timeout stays its only
        # ceiling.
        conn = await self._pool.acquire(timeout=self._fence_timeout)
        try:
            async with conn.transaction():
                await conn.execute(
                    "SELECT pg_advisory_xact_lock($1, hashtext($2))",
                    _LOCK_CLASS_CLUSTER,
                    self._lock_key,
                )
                # The statements are stated once in CLUSTER_SCHEMA (#305), which the store's own batch
                # also runs; the comments that explain each one live there.
                for statement in CLUSTER_SCHEMA:
                    await conn.execute(statement)
        finally:
            await self._pool.release(conn, timeout=self._fence_timeout)

    async def _register(self) -> None:
        """Upsert this node's row as ``active`` (a restart re-activates a prior 'left' tombstone). The
        ``is_leader`` flag is reset to FALSE on both insert and the conflict-update: a freshly
        (re)registered node holds no leadership until it acquires the advisory lock on its first
        maintenance tick (the heartbeat then folds the true value in)."""
        issued_at = self._monotonic()
        now = time.time()
        # acquire_delay_seconds / promotable are static per-node config (read once at construction), so
        # they are written on register — including a restart's conflict-update, which re-applies any
        # config change — and never touched by the heartbeat (ADR 0096).
        await self._call(
            "execute",
            "INSERT INTO nodes (node_id, host, pid, started_at, last_seen, status, is_leader,"
            " acquire_delay_seconds, promotable)"
            " VALUES ($1,$2,$3,$4,$5,$6,FALSE,$7,$8)"
            " ON CONFLICT (node_id) DO UPDATE SET"
            " host=excluded.host, pid=excluded.pid, started_at=excluded.started_at,"
            " last_seen=excluded.last_seen, status=excluded.status, is_leader=FALSE,"
            " acquire_delay_seconds=excluded.acquire_delay_seconds, promotable=excluded.promotable",
            self.node_id,
            self._host,
            self._pid,
            now,
            now,
            "active",
            self._acquire_delay,
            self._promotable,
        )
        self._last_beat_ok = issued_at

    async def heartbeat_once(self) -> None:
        """Refresh this node's ``last_seen`` (the membership liveness signal Step 4's election reads)
        and fold this node's current leadership into ``is_leader`` for the Step-7 observability API. A
        discrete coroutine (the loop's single beat) so a test can advance the heartbeat deterministically
        without racing the loop's sleep.

        The folded flag rides the EXISTING heartbeat UPDATE — zero extra writes. The loop starts
        each beat with its tick, beside :meth:`_maintain_leadership` (BACKLOG #5710), so a tick's
        own acquire or loss, and a fence or stepdown between beats, are folded in by the next beat.
        That lag of up to one tick, longer while a beat runs past its tick, is fine for an
        observability endpoint
        (and a clean :meth:`stop` clears the flag immediately, while a crash leaves it stale for the
        freshness filter in :meth:`cluster_members` to discard).

        A beat that returns stamps ``_last_beat_ok`` with its issue instant, the instant its
        ``last_seen`` stands for (:func:`heartbeat_lapsed`)."""
        issued_at = self._monotonic()
        await self._call_tick(
            "execute",
            "UPDATE nodes SET last_seen=$1, status=$2, is_leader=$3 WHERE node_id=$4",
            time.time(),
            "active",
            self._is_leader,
            self.node_id,
        )
        self._last_beat_ok = issued_at

    async def _heartbeat_loop(self) -> None:
        """The unified maintenance loop: each ``heartbeat_seconds`` it maintains leadership (acquire
        when not leader, renew when leader), and beside that refreshes ``last_seen`` and the cached
        config version. A DB error in any step is logged and the loop keeps going (a transient blip
        mustn't kill membership); it exits promptly on stop. :func:`run_maintenance_loop` says why
        the renew runs first and alone (BACKLOG #5710)."""
        await run_maintenance_loop(
            stop=self._stop,
            interval=self._heartbeat_seconds,
            # Lease maintenance is best-effort per tick (e.g. a momentary pool hiccup). We do NOT
            # demote on a DB error: _last_renew_ok simply isn't advanced, so the fence watchdog
            # demotes us if the failure persists past the fence timeout.
            lease_step=("leadership maintenance", self._maintain_leadership),
            # A heartbeat miss is recoverable (the freshness filter tolerates a late beat within
            # node_timeout), and a stale config version just delays a follower's reload by one
            # interval (Track B Step 6), so both only log and retry.
            heartbeat_step=("heartbeat", self.heartbeat_once),
            side_steps=(("config-version refresh", self.config_version),),
            side_step_timeout=SIDE_STEP_CLAMPS * self._renew_timeout,
            node_id=self.node_id,
        )

    # --- leader election: self-fencing lease (Track B Step 4 / Workstream A2) ----

    async def _maintain_leadership(self) -> None:
        """One tick of leadership maintenance: try to acquire-or-renew the lease, then reconcile the
        cached gate. A single atomic statement either takes a free/expired lease, renews ours, or no-ops
        if another node holds a live lease (see :meth:`_claim_or_renew_lease`).

        On hold: stamp ``_last_renew_ok`` (monotonic) so the fence watchdog knows we are fresh, and
        promote if we weren't already leader, unless the claim returned past the fence timeout, when
        :meth:`_refuse_late_hold` demotes and pauses instead (BACKLOG #5711). A leader whose claim held at
        another epoch demotes, and promotes on the next tick (:meth:`_demote_on_epoch_change`, BACKLOG
        #5746). No claim at all while
        this node's own heartbeat has lapsed (:meth:`_stand_down_if_lapsed`, BACKLOG #5710). On not-hold: demote if we were leader (someone else holds
        it / our lease expired). A DB error propagates to the loop, which logs and retries — we do NOT
        demote on an error here; ``_last_renew_ok`` simply isn't advanced, so the fence watchdog demotes
        us only if the failure persists past the fence timeout (and always before the lease can expire).

        **The baseline is read BEFORE the claim is issued, not after it returns (ADR 0157 Inc 0), and
        the ordering is the whole point.** The two clocks race: this baseline is on the node's
        monotonic clock, and the ``lease_expires_at`` it has to stay ahead of is stamped on the DB's
        clock at statement execution, which is somewhere inside the round trip. Stamping after the
        return makes the baseline LATER than the DB's stamp by the whole round trip, so the fence fires
        that much later and the margin ``_fence_ordering`` appears to guarantee is short by an amount
        nothing measures. Reading it first makes the baseline no later than the DB's own, so the margin
        is at least ``ttl - fence - _fence_tick`` whatever the round trip costs. It can only make this
        node fence EARLIER, which is the conservative direction: an early fence costs a leaderless
        interval, a late one is the two-leader window the fence exists to prevent.

        The whole tick — the claim AND the bookkeeping that reads its result — runs under
        :attr:`_leadership_lock`, because the promotion decision is made on a value that crossed an
        await. A stepdown that interleaved here would be undone by the tick's own stale result; see the
        lock's comment in ``__init__``.
        """
        async with self._leadership_lock:
            if self._stand_down_if_lapsed():
                return
            # ADR 0157 Inc 0 — read the paragraph above before moving this below the claim.
            issued_at = self._monotonic()
            prior_epoch = self._leader_epoch
            held = await self._claim_or_renew_lease()
            if held:
                self._last_renew_ok = issued_at
                if past_fence(issued_at, self._monotonic(), self._fence_timeout):
                    # BACKLOG #5711, in lockstep with SqlServerCoordinator. The row is ours, so the
                    # baseline stays stamped for may_own_lease_row, but it is already past the
                    # fence: demote and pause rather than promote on it.
                    await self._refuse_late_hold(issued_at)
                    return
                if self._stand_down_if_lapsed():
                    # The watchdog can find the heartbeat lapsed while the claim is in flight, and
                    # demote; promoting on the claim's return would undo that. The row is ours, so
                    # the baseline stays stamped, as after the lapse check before the claim.
                    return
                if self._is_leader and self._leader_epoch != prior_epoch:
                    self._demote_on_epoch_change(prior_epoch)
                    return
                if not self._is_leader:
                    self._is_leader = True
                    log.info("cluster: node %s acquired leadership (lease)", self.node_id)
                    # #145: a non-leader→leader transition is a failover / election edge — alert
                    # (never-raise).
                    self._alert_leadership_acquired()
            elif self._is_leader:
                # The lease is held by another node (or expired and taken over) — we are no longer leader.
                self._is_leader = False
                # Drop the held epoch: we are no longer a fenced leader, and the next acquire will read
                # the (now-higher) epoch the successor bumped. Leaving a stale epoch cached would be
                # harmless (the store guard already lost when the graph stopped) but clearing it keeps
                # current_epoch() honest.
                self._leader_epoch = None
                log.info("cluster: node %s lost leadership (lease taken or expired)", self.node_id)
                self._alert_leadership_lost(
                    "lease taken or expired"
                )  # #145 (inverse → auto-resolves)
                self._fire_on_demote()  # ADR 0157 Inc 5

    def _demote_on_epoch_change(self, prior_epoch: int | None) -> None:
        """Demote a leader whose claim held at an epoch other than the one it led on (BACKLOG
        #5746), so the engine gets the demotion edge now and the promotion edge on the next tick.

        The epoch moves when a claim takes the row from another owner, and also when the INSERT arm
        recreates a missing row at epoch 1. In the first case another node took the row and lost it
        while this one was paused for longer than the lease TTL; after such a pause every due timer
        fires at once, so this tick can run before the fence watchdog. The tick's opening heartbeat
        check (BACKLOG #5710) already stands the node down when its last beat is older than
        ``node_timeout_seconds``, so this branch is reached when a beat landed first after the pause
        or the node timeout exceeds the pause. Either way the demotion is the conservative
        direction. Leading on would skip both edges: the
        engine would neither tear down the graph the pause froze nor run the promotion recovery for
        the rows the other node left in flight. The row is this node's again, so the baseline the
        tick stamped stays, and the next tick renews it at the same epoch and promotes. The epoch is
        compared rather than the time since the last renew, because one failed renew already puts
        that past the fence on the default timings without anyone else having led."""
        log_epoch_change_demotion(self.node_id, self._leader_epoch, prior_epoch)
        self._is_leader = False
        self._leader_epoch = None
        self._alert_leadership_lost("lease epoch moved since the last renew")
        self._fire_on_demote()  # ADR 0157 Inc 5

    async def _refuse_late_hold(self, issued_at: float) -> None:
        """Act on a hold whose claim returned more than the fence timeout after it was issued
        (BACKLOG #5711): never promote on it, demote a node that still reads leader, and pause this
        node's own claims for :func:`late_hold_pause_seconds`, which reads the membership first.

        The baseline such a claim stamps is already past the fence, so the watchdog would demote on
        its next tick. Promoting first would raise an acquire edge, and an engine promotion, for
        that tick at most; and a claim whose return was held up past its own lease stamp plus the
        TTL may return after a standby took the expired row, which is a two-leader window for that
        tick. Not promoting is the conservative direction.

        **The pause is what keeps the refusal from locking the cluster out.** The row this claim
        renewed names this node for a full TTL, and its undelayed ``owner = me`` arm would renew it
        again on every tick. A node whose claims keep returning late would then hold the row for
        ever and never lead, and no standby could take it. Pausing lets the row expire on the DB
        clock, and the pause lifts as soon as a read shows another node took it, as after a
        stepdown. When no other promotable node has a fresh heartbeat there is nobody to lock out,
        so there is no pause, and the next tick claims as it did before this refusal existed.

        **No lease write here.** Expiring the row early would let a sibling take it at once, while
        the DEMOTE teardown this demotion starts still runs on its budget of ``ttl - fence - tick``
        (ADR 0157): that would be the two-leader window the fence exists to prevent. Leaving the row
        to expire keeps the margin a self-fence has.

        The demotion is unconditional rather than through :meth:`_check_fence`, so a second clock
        read cannot leave the gate set with the epoch cleared, and the alert names the cause rather
        than a lease about to expire. Under the caller's :attr:`_leadership_lock`; the demotion and
        the pause are set before the membership read's await, so a cancellation inside it leaves
        the node demoted and paused, and the read is bounded as the paused tick's owner read is
        (:func:`paused_read_budget_seconds`), because a retried stepdown waits on that lock."""
        now = self._monotonic()
        prior = self._no_claim_until
        self._no_claim_until = max(
            prior,
            now
            + late_hold_pause_seconds(self._lease_ttl, self._heartbeat_seconds, None, self.node_id),
        )
        self._leader_epoch = None
        if self._is_leader:
            self._is_leader = False
            self._alert_leadership_lost("lease claim returned past the fence timeout")
            self._fire_on_demote()  # ADR 0157 Inc 5
        members = await read_members_or_none(
            lambda: _call_within(self._pool, self._paused_read_timeout, "fetch", NODES_SELECT),
            self.node_id,
            self._node_timeout_seconds,
        )
        pause = late_hold_pause_seconds(
            self._lease_ttl, self._heartbeat_seconds, members, self.node_id
        )
        self._no_claim_until = max(prior, now + pause)
        log_late_hold_refusal(self.node_id, now - issued_at, self._fence_timeout, pause)

    async def _claim_or_renew_lease(self) -> bool:
        """Atomically acquire OR renew the leadership lease and return whether this node now holds it.

        One statement covers all cases against the DB's own clock (``clock_timestamp()`` — so node
        clock skew never affects who may hold the lease): INSERT the row if absent (we acquire); on
        conflict, UPDATE owner + expiry **only if** we already own it (renew) OR the existing lease has
        expired (take over a dead leader). If another node holds a live lease the WHERE is false, the
        UPDATE no-ops, ``RETURNING`` yields nothing, and we report not-held.

        **H1 fencing token.** The same statement maintains ``leader_epoch`` so the store can fence a
        superseded ex-leader. The epoch is bumped **only on a FRESH acquire** — the INSERT (epoch 1) or a
        take-over of an *expired/foreign* lease (``leader_epoch + 1``) — and **left unchanged on a renew**
        (``owner = me``). So a paused/partitioned ex-leader that comes back keeps its now-stale older
        epoch, while a standby that took over advanced it; the store's claim guard
        (``held >= leader_lease.leader_epoch``) then rejects the ex-leader. ``RETURNING leader_epoch``
        carries the held value back so :meth:`_maintain_leadership` can cache it. (Renew keeps it because
        ``owner = me`` can only be reached when no other node took over in between — a take-over would
        have changed ``owner`` and routed us through the bump branch.)

        **Leader preference (ADR 0096).** A ``promotable=False`` node short-circuits to not-held BEFORE
        touching the DB, so it never inserts, takes over, or renews — it can neither become nor remain
        leader (a node that somehow already holds the lease is demoted by :meth:`_maintain_leadership` on
        this tick; the fence watchdog is the backstop). ``acquire_delay_seconds`` handicaps ONLY the
        take-over-of-an-EXPIRED-lease predicate — the expiry is compared against ``clock_timestamp() -
        delay`` (equivalently ``lease_expires_at + delay < now``) — so a delayed node must wait ``delay``
        seconds PAST the un-handicapped expiry before it may claim, letting a preferred (delay=0) node win
        the routine race. The delay is added to the *expiry* side only, so it is a STRICTLY stricter
        predicate than the base one: it can only make this node claim LATER, never earlier, so it cannot
        open a two-leader window (the split-brain guarantee is preserved). The renew branch
        (``owner = me``) carries NO delay term, so the current leader always renews at ``now`` regardless
        of its own configured delay."""
        if not self._promotable:
            # NON-PROMOTABLE: never acquire (insert / take-over) and never renew, so this node can never
            # become or remain leader. Touch no DB row — returning not-held makes _maintain_leadership
            # demote a node that was somehow already leader (a clean step-down), and the fence watchdog is
            # the backstop. At least one promotable node must exist or the cluster elects no leader.
            return False
        if self._monotonic() < self._no_claim_until:
            # JUST STEPPED DOWN (ADR 0056 slice 1), or JUST REFUSED A LATE HOLD (BACKLOG #5711): decline
            # for a bounded window so a sibling wins the expired lease instead of us renewing it
            # straight back. Same shape as the check above — write no DB row, report not-held — and
            # strictly stricter than the base predicate, so it can only delay a claim, never advance
            # one.
            #
            # THE PAUSE LIFT (BACKLOG #1986), the one place it is described. The pause guards one arm:
            # the undelayed `owner = me` renew of the row this node released, or, after a late hold,
            # of the row it renewed but declined to lead on. Once a read shows the row
            # naming another node, that arm cannot match, so the pause is lifted. Without the lift, a
            # pause that includes the longest sibling delay would also bar this node from taking over
            # a successor that crashed inside it. After the lift only the ordinary predicate runs,
            # under this node's own delay; only this node's own claim could make the row name it again.
            #
            # A missing row keeps the pause: the INSERT arm has no delay term, so lifting there would
            # let this node jump every delayed sibling. The lift tick sends no claim either. That keeps
            # each paused tick to one round trip under the lock, and the next tick's fence baseline
            # is taken before its own claim, as _maintain_leadership expects. The cost is up to one
            # heartbeat before this node may take over a crashed successor.
            #
            # BACKLOG #2540: this read holds _leadership_lock, and a retried stepdown waits for that
            # lock only up to the fence timeout, so the read is bounded under it; see
            # paused_read_budget_seconds. A read that misses the bound raises, the loop logs it, and
            # the pause stays armed, which is the conservative direction.
            row = await _call_within(
                self._pool,
                self._paused_read_timeout,
                "fetchrow",
                "SELECT owner FROM leader_lease WHERE lease_key = $1",
                self._lease_key,
            )
            if row is not None and row["owner"] != self.node_id:
                self._no_claim_until = 0.0
                # The DB answered with another owner, as a claim answered that way does below, so a
                # baseline a refused late hold left stamped no longer names a row this node owns
                # (BACKLOG #5711). _lease_release_owed, a separate disjunct of may_own_lease_row, is
                # left as it was.
                self._last_renew_ok = None
            return False
        row = await self._call_tick(
            "fetchrow",
            "INSERT INTO leader_lease (lease_key, owner, lease_expires_at, leader_epoch) "
            "VALUES ($1, $2, EXTRACT(EPOCH FROM clock_timestamp()) + $3, 1) "
            "ON CONFLICT (lease_key) DO UPDATE SET "
            "owner = EXCLUDED.owner, lease_expires_at = EXCLUDED.lease_expires_at, "
            "leader_epoch = CASE WHEN leader_lease.owner = EXCLUDED.owner "
            "THEN leader_lease.leader_epoch ELSE leader_lease.leader_epoch + 1 END "
            "WHERE leader_lease.owner = $2 "
            # Take-over-of-EXPIRED is handicapped by acquire_delay ($4): add the delay to the expiry so a
            # delayed node only claims once the lease has been expired for `delay` seconds (DB clock). The
            # owner=me renew branch above is NOT delayed. delay=0 → byte-identical to `expires_at < now`.
            "OR leader_lease.lease_expires_at + $4 < EXTRACT(EPOCH FROM clock_timestamp()) "
            "RETURNING owner, leader_epoch",
            self._lease_key,
            self.node_id,
            self._lease_ttl,
            self._acquire_delay,
            # ADR 0157 Inc 0: _call_tick bounds the borrow and the statement together at the renew
            # clamp. The pool's [store].command_timeout still ends the statement first if an operator
            # set it shorter; asyncpg's own per-call timeout, which used to override it, is no longer
            # passed. On expiry it raises TimeoutError, which the
            # maintenance loop logs and retries WITHOUT demoting: _last_renew_ok is simply not
            # advanced, so the watchdog fences only if the failure outlives the fence timeout. That
            # is the same handling a raise already got, so the clamp adds a bound, not a new path.
        )
        if row is None or row["owner"] != self.node_id:
            # The DB answered, and another node holds a live lease: this node owns no row, so drop both
            # things may_own_lease_row reads (BACKLOG #1508). An owed release is moot too: its
            # owner-scoped write can no longer match. Only here, where the row was actually read; the
            # short-circuits above return not-held without looking at it.
            self._last_renew_ok = None
            self._lease_release_owed = False
            return False
        # Cache the epoch we now hold (fresh-acquire bump or renew's unchanged value). The engine reads it
        # on promotion and pushes it into the store; a renew leaves it identical so no push churn.
        self._leader_epoch = int(row["leader_epoch"])
        return True

    async def _fence_watchdog_loop(self) -> None:
        """Self-fence watchdog (Workstream A2). Wakes every ``_fence_tick`` and, doing **no DB I/O**,
        demotes this node if it has not confirmed a lease hold within ``_fence_timeout`` (monotonic).
        Because it never awaits the pool, a hung/partitioned DB — which would block the maintenance loop
        mid-await — cannot stop it from fencing.

        ``_fence_timeout < lease_ttl`` is what makes a partitioned old leader stop *reporting* leader
        before its lease can expire — and that is the whole of it. Two caveats, both load-bearing for
        anyone deriving a safety argument from this ordering. The margin is ``lease_ttl -
        _fence_timeout - _fence_tick``, one tick short of the configured gap, because detection lands
        up to one tick late; the renew round trip is no longer a third term, since ADR 0157 Inc 0
        stamps the baseline before the renew is issued. And demotion here flips a boolean — it cancels
        no listener, worker, or in-flight send. The DEMOTE teardown (ADR 0157 Inc 4/5) budgets the
        source phase against that remainder and nothing budgets the rest, so **"fenced" does not imply
        "stopped processing"**; do not use this as a premise for a write that assumes the prior leader
        is quiescent."""
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self._fence_tick)
                return  # stop requested
            except TimeoutError:
                pass
            self._check_fence()

    def _check_fence(self) -> None:
        """Demote (self-fence) if we are leader but haven't confirmed a lease hold within the fence
        timeout, or else if our own heartbeat has lapsed (:meth:`_stand_down_if_lapsed`); the fence
        first, so a node that is both logs and alerts the self-fence. Pure in-memory; called by the
        watchdog (and directly by tests)."""
        if not self._is_leader:
            return
        last = self._last_renew_ok
        if last is None:
            return  # leader is only set alongside _last_renew_ok; defensive no-op
        if past_fence(last, self._monotonic(), self._fence_timeout):
            self._is_leader = False
            # Drop the held epoch on self-fence too: a fenced node must not present a (now-stale) token.
            self._leader_epoch = None
            log.warning(
                "cluster: node %s SELF-FENCED — leadership lease not renewed within %.1fs (fence "
                "timeout); halting leader work before the lease (TTL %.1fs) can expire",
                self.node_id,
                self._fence_timeout,
                self._lease_ttl,
            )
            self._alert_leadership_lost("self-fenced")  # #145 (inverse → auto-resolves)
            self._fire_on_demote()  # ADR 0157 Inc 5
            return
        self._stand_down_if_lapsed()

    def _stand_down_if_lapsed(self) -> bool:
        """Whether this node's own heartbeat has lapsed (:func:`heartbeat_lapsed`), demoting it first
        if it leads (BACKLOG #5710). Pure in-memory, so the watchdog can call it lock-free.

        :meth:`_maintain_leadership` sends no claim while this holds. A sibling reads a node whose
        heartbeat lapsed as dead, so a leader whose renew still lands but whose heartbeat does not
        would otherwise lead on while at least the approvals' stranded-release check treated it
        as gone. Before the maintenance loop split, a hung heartbeat held the renew and the fence
        demoted; this is that outcome reached without coupling the two statements again. The
        baseline is left stamped: the row stays this node's on the DB clock until it expires, as
        after a self-fence, and :meth:`may_own_lease_row` keeps saying so."""
        now = self._monotonic()
        last = self._last_beat_ok
        if last is None or not heartbeat_lapsed(last, now, self._node_timeout_seconds):
            return False
        # Cleared whether or not it leads: a claim that returned after the lapse cached an epoch.
        self._leader_epoch = None
        if self._is_leader:
            self._is_leader = False
            log_heartbeat_lapse_stand_down(self.node_id, now - last, self._node_timeout_seconds)
            self._alert_leadership_lost("heartbeat lapsed")
            self._fire_on_demote()  # ADR 0157 Inc 5
        return True

    async def step_down_leadership(
        self, *, sibling_acquire_delay_seconds: float
    ) -> StepdownOutcome:
        """Release leadership and stay up as a standby (ADR 0056 slice 1). See the Protocol method.

        It calls the same :meth:`_release_leadership` ``stop()`` does, but **the ordering inside that
        method is not what makes either call safe, and reading it that way is the mistake this
        docstring used to make.** ``stop()`` cancels BOTH loops before it releases, so nothing that
        can promote is running by the time it touches the lease. A stepdown arrives from an
        API handler with both loops LIVE, so it has to supply that exclusion itself. Three things
        ``stop()`` therefore does not need:

        * **Serialize against the maintenance tick** with :attr:`_leadership_lock`. Held across the
          release AND the pause below, so a tick can neither start inside the release's await window
          nor deliver a claim result it obtained before the release began. Both interleavings
          re-promoted the node this endpoint had just drained, one of them into a two-leader window
          against a sibling that had already taken the expired lease.
        * **Fire the demotion edge** so the graph tears down at once instead of waiting out a whole
          ``_graph_reconcile_interval`` poll (ADR 0157 Inc 5). Every other True->False transition
          (``_maintain_leadership``, ``_check_fence``) fires it; a stepdown the node SURVIVES would
          otherwise be the one demotion the engine learns about late.
        * **Pause our own claim** for :func:`stepdown_pause_seconds`, which since BACKLOG #1986
          includes ``sibling_acquire_delay_seconds`` so a delayed sibling's handicap can run out
          first. Without the pause the stepdown is a coin flip: :meth:`_release_leadership` expires ``lease_expires_at`` but leaves ``owner``
          naming us, so the renew branch (``owner = me``, which carries no expiry test) matches on our
          very next maintenance tick and hands leadership straight back — a drained node re-arming
          itself while the endpoint reported 200. The pause is a strictly STRICTER claim predicate on
          this node only (the same shape as ADR 0096's ``acquire_delay``), so it can only make us claim
          LATER, never earlier. It changes nothing about the lease, the self-fence or the epoch token.
          **It is a claim predicate, not mutual exclusion**: it is evaluated before the claim's await,
          so it says nothing about a claim already in flight — that is the lock's job, above. It is
          armed TWICE, before the release AND again after it, taking whichever expiry is later. The
          first arm is what a cancellation landing inside the pool write cannot skip; the second is
          what keeps the write's own duration from being spent out of the pause, since the
          lease row does not become takeable until that write commits. Neither arm buys anything
          against either interleaving above and neither is credited with doing so.

        Deadlock, since the lock is new: it is taken in exactly two coroutines, neither of which calls
        the other, so there is no ordering to invert. A cancelled tick releases it on the way out
        (``async with`` unwinds), and ``stop()`` deliberately does not take it, so a shutdown never
        queues behind a stepdown stalled on a hung pool.

        **What the lock COSTS, stated because a control resting on a false premise is worse than no
        control.** An earlier draft of this docstring said waiting for an in-flight tick "adds no new
        stall to this method either — it already awaits the same pool inside the release". That is
        false, and in the one direction that matters: the first line of :meth:`_release_leadership` is
        the SYNCHRONOUS in-memory demotion, so before this lock that demotion happened immediately and
        now it happens behind a tick's DB round trip. A tick suspended in ``fetchrow`` holds the lock,
        and while this call waits, the node an operator is draining still answers :meth:`is_leader`
        ``True`` and still binds listeners. Since BACKLOG #2523 a tick's claim, borrow included, is
        bounded at the renew clamp, and so is its release (:meth:`_call_tick`), so a hung claim
        holds the lock for at most twice the clamp. It used to have no bound but
        ``[store].command_timeout``, and a release that could wait for ever. **That is a bound on
        the tick, not on this wait**: the clamp is validated against the detection margin, not
        against the fence timeout.

        So the wait is bounded here too, and a timeout refuses with ``503`` rather than demoting
        anything — :func:`acquire_leadership_lock` holds that bound and the reasoning behind it.

        **Retrying a stepdown whose write did not return re-sends that write.** ``_release_leadership``
        demotes the in-memory gate BEFORE the write, so on the retry its not-a-leader early return
        fired, the ``UPDATE`` was never re-attempted, and the caller was told "not the current leader"
        over a lease row still live and still owned by this node — with the endpoint's own remedy for
        that answer pointing back at this same node. :attr:`_lease_release_owed` records the owed write
        so this method can force it past that early return. "Did not return" covers a CANCELLED write
        as well as a raised one — the request deadline can cancel this call mid-write — which is why
        :meth:`_release_leadership` arms that flag *before* the write rather than in its ``except``.

        **A self-fenced node is drained too (BACKLOG #1508).** The fence clears the gate on the node's
        own clock while the row stays live on the DB clock, so gating the write on the gate refused
        exactly the drain an operator reaches for after a fence. The write is now gated on
        :meth:`may_own_lease_row`, and the pause and the demotion edge follow the row as well as the
        gate. A node that has seen a sibling take its lease sends nothing and answers ``409``.
        """
        pause = stepdown_pause_seconds(self._heartbeat_seconds, sibling_acquire_delay_seconds)
        await acquire_leadership_lock(self._leadership_lock, self._fence_timeout, self.node_id)
        try:
            # Arm the claim pause BEFORE the release's await, not after it. Cancelling the request task
            # while the release is suspended in the pool write unwinds this method correctly but would
            # skip an assignment placed after the await, leaving _no_claim_until at 0.0 on a node whose
            # lease row may already be expired — the very re-arm the pause exists to prevent. Reading
            # the leadership state here is exact rather than a "pre-read" of the kind the endpoint
            # refuses to make: nothing suspends between this read and _release_leadership's own read
            # (awaiting a coroutine does not yield to the loop), and the only other writers are
            # _maintain_leadership, which is holding-lock-excluded, and _check_fence, which is
            # synchronous and therefore cannot run in that gap.
            #
            # Held across the await because the second arm below needs the SAME predicate, and
            # `self._is_leader` is already False by then — _release_leadership clears it on its first
            # line, so re-reading it there would silently arm nothing.
            arming = self.may_own_lease_row()
            prior_pause = self._no_claim_until
            if arming:
                # Stand down long enough that every sibling has had a full tick at the expired lease.
                # The retry needs this as much as the first call does: the release expires
                # `lease_expires_at` but leaves `owner` naming us, so a successful retry with no pause
                # re-arms this node through the unfenced `owner = me` branch on its very next tick.
                # The later of the two, so a refused late hold's longer pause (BACKLOG #5711) is
                # never shortened here and left short by a release that does not return.
                self._no_claim_until = max(self._no_claim_until, self._monotonic() + pause)
            was_leader, released_at, wrote, lease_released = await self._release_leadership(
                force_write=arming
            )
            outcome = StepdownOutcome(was_leader, released_at, lease_released)
            if arming and wrote and not outcome.drained:
                # NOTHING TO DRAIN: the write returned and matched no row, so the row names another
                # node. Undo this call's arm, so a 409 leaves a follower that once led exactly as it
                # found it; a pause here would only delay the follower's claim if the leader failed.
                self._no_claim_until = prior_pause
            elif arming:
                # ARMED A SECOND TIME, from the instant the write RETURNED, taking whichever expiry is
                # LATER. The arm above is measured from before the write, so the write's own duration
                # comes out of the pause. Since BACKLOG #2523 that duration is bounded, at the borrow
                # wait plus twice the renew clamp; the SQL Server twin's borrow and statement are
                # bounded by the clamp too since BACKLOG #5064, but its COMMIT is not known to be
                # bounded at all (SqlServerStore._fetchone_clamped), and a bound
                # is still a cost taken out of the pause. The window that matters starts when the row
                # becomes takeable, which is the
                # commit, not the call: measuring from before it would hand a sibling (the pause - write
                # duration), which can reach zero, and the drained node's own queued tick — which
                # waits on this lock for the whole call — would then fall straight through the pause
                # gate and renew itself back in through the unfenced `owner = me` branch, milliseconds
                # after the endpoint answered 200.
                #
                # max(), not a replacement: the pause may only ever move LATER. A real monotonic clock
                # makes the second value the larger one by construction, but an injected or coarse
                # clock must not be able to SHORTEN a pause this call already promised.
                self._no_claim_until = max(self._no_claim_until, self._monotonic() + pause)
            # A row release counts as a demotion edge too (BACKLOG #1508). In the self-fence window
            # the watchdog already fired it; firing again only re-sets the engine's wake event.
            if outcome.drained:
                self._fire_on_demote()
            # NOT nested under `was_leader`. A retry re-sending an owed write has already demoted, so it
            # reports was_leader=False and would otherwise swallow a second failure into a 409.
            if not wrote:
                raise StepdownReleaseUnconfirmed(lease_release_unconfirmed(self.node_id))
        finally:
            self._leadership_lock.release()
        return outcome

    def may_own_lease_row(self) -> bool:
        """Whether this node may own a lease row, so a stepdown must send the expiring write
        (BACKLOG #1508). Pure in-memory, so it adds no round trip to the stepdown's critical section.
        Public since BACKLOG #1988, which publishes it through ``GET /cluster/status``; the Protocol
        method :meth:`ClusterCoordinator.may_own_lease_row` says what that published value means.

        Three disjuncts. The gate reads True. An earlier write is owed
        (:attr:`_lease_release_owed`). Or ``_last_renew_ok`` is set: a hold was confirmed and nothing
        has cleared it since. At least these clear the baseline: a release, a claim the DB answered
        with another owner's live lease (:meth:`_claim_or_renew_lease`), which clears the owed flag
        too, and a paused tick's read of a row naming another owner (BACKLOG #5711), which does not.
        So the last disjunct is the self-fence
        window, where :meth:`_check_fence` clears the gate but not the baseline and the row stays live
        on the DB clock for up to ``ttl - fence`` more. The same disjunct covers a refused late hold
        (:meth:`_refuse_late_hold`, BACKLOG #5711): the claim renewed the row, so this node owns it
        for up to a TTL, possibly without ever having read leader. **Do not clear the baseline in**
        :meth:`_check_fence`: that would bring BACKLOG #1508 back, and the self-fence stepdown tests
        would fail. If a sibling took the row without this node's DB seeing it, the owner-scoped write
        matches nothing, the stepdown answers 409, which is true, and the pause it armed is taken
        back."""
        return self._is_leader or self._lease_release_owed or self._last_renew_ok is not None

    async def _release_leadership(
        self, *, force_write: bool = False, timeout: float | None = None
    ) -> tuple[bool, float | None, bool, bool]:
        """Clean release: demote the cached gate first (so a concurrent is_leader() reader never sees a
        stale True), then expire our lease row at the DB clock's now, so a standby need not wait out
        the TTL and still waits its own ``acquire_delay_seconds`` (BACKLOG #1986). Safe to call when
        never elected (the UPDATE simply matches no owned row).

        Returns ``(was_leader, released_at, wrote, lease_released)`` — whether this node held
        leadership when the release ran, the epoch-seconds instant it was demoted, whether the lease
        row's ``UPDATE`` returned, and whether it matched a row naming this node (BACKLOG #1508).
        ``released_at`` is stamped at the in-memory demotion, not after the DB round trip: that instant
        is when this node stopped answering :meth:`is_leader` ``True``, which is the fact the audit
        trail is recording.

        **``wrote`` exists because the two callers want opposite things from a failed write.**
        :meth:`stop` is best-effort — the node is leaving, so a lease that ages out at its TTL costs
        nothing and a raise would break shutdown. :meth:`step_down_leadership` is not: the node stays
        up possibly holding a live lease no sibling can take, so it turns ``wrote=False`` into
        :class:`StepdownReleaseUnconfirmed`. The exception is raised there rather than here so this
        method keeps exactly one behaviour for both callers.

        **``wrote=True`` means the driver returned, NOT that a row changed**, and the difference does
        not matter to either caller: the ``UPDATE`` is owner-scoped, so it either expired our live
        lease or matched nothing because the lease is not ours, and neither leaves a live lease owned
        by this node. What no row count can answer is the raising path, where the driver returns no
        count at all — see :class:`StepdownReleaseUnconfirmed`.

        ``force_write`` sends the ``UPDATE`` even when this node's in-memory gate already reads False.
        :meth:`step_down_leadership` passes it on :meth:`may_own_lease_row` (BACKLOG #1508), and
        :meth:`stop` passes it always (BACKLOG #1987), so a self-fenced node releases its row on both.

        ``timeout`` bounds the write through :func:`_execute_within`. Only :meth:`stop` passes it. A
        self-fenced node's pool is the one most likely to hang, and a stop must not wait on it; a
        write that misses the bound is a failed write (``wrote=False``, the release still owed) and
        the row ages out at its TTL. A stepdown passes none and gets the lease bounds the claim gets
        (:meth:`_call_tick`, BACKLOG #2523). Its request deadline is an ``asyncio.timeout`` around the
        handler, which could not bound an asyncpg write for the reason :func:`_call_within` gives, so
        before #2523 that write had no bound. A stepdown write that misses the clamp raises
        :class:`StepdownReleaseUnconfirmed`, and a retry re-sends it."""
        was_leader = self._is_leader
        self._is_leader = False
        self._last_renew_ok = None
        self._leader_epoch = None  # released: no longer a fenced leader
        if not was_leader and not force_write:
            return (False, None, True, False)
        released_at = time.time() if was_leader else None
        # #145: clean step-down (inverse -> auto-resolves). Guarded, because a forced retry alerted on
        # its first pass: it is re-sending a write, not demoting a second time.
        if was_leader:
            self._alert_leadership_lost("released")
        # OWED BEFORE THE WRITE, cleared only on a write that returned. The obvious placement — set it
        # in the except arm — leaks on CANCELLATION: `asyncio.CancelledError` derives from
        # BaseException, so `except Exception` below does not see it, and the method unwinds with the
        # in-memory `self._is_leader = False` above already done and nothing owed. The next stepdown
        # would then read owed=False, take the `not was_leader and not force_write` early return above,
        # send no UPDATE, and answer "not the current leader" over a lease row that may still be live
        # and still ours — with no audit row of either kind on that path.
        #
        # Reachable in the shipped configuration, not just in theory: `create_app` registers
        # RequestTimeoutMiddleware unconditionally and its asyncio.timeout cancels the handler at
        # api.request_timeout.DEFAULT_REQUEST_TIMEOUT_SECONDS (120.0). The write is bounded now
        # (BACKLOG #2523), but a client disconnect or a shutdown can still cancel it mid-flight.
        self._lease_release_owed = True
        try:
            # Expire the lease only if we still own it, so a standby need not wait out the full TTL.
            # The expiry is the DB clock's NOW, not the epoch (BACKLOG #1986): the take-over
            # predicate adds each sibling's acquire_delay to it, so a preferred (delay 0) sibling
            # takes over on its next tick and a delayed one waits its delay, as ADR 0096 AC-2 asks
            # of a crash failover. clock_timestamp(), not now(), because the predicate reads
            # clock_timestamp(): now() is the transaction start, which would be a different clock.
            # LEAST, so a release only ever moves the expiry EARLIER: a self-fenced node's row may
            # already have aged out, and stamping it with now would restart every sibling's delay.
            # A bounded write raises TimeoutError at its bound, which the arm below catches like any
            # other failure.
            release_sql = (
                "UPDATE leader_lease SET lease_expires_at = "
                "LEAST(lease_expires_at, EXTRACT(EPOCH FROM clock_timestamp())) "
                "WHERE lease_key = $1 AND owner = $2"
            )
            if timeout is None:  # a stepdown: the lease bounds, as the claim gets
                status = await self._call_tick(
                    "execute", release_sql, self._lease_key, self.node_id
                )
            else:  # stop(): one whole-write bound, borrow included
                status = await _execute_within(
                    self._pool, timeout, release_sql, self._lease_key, self.node_id
                )
        except Exception as exc:  # the pool may already be closing on shutdown — log, don't raise
            log.warning(
                "cluster: node %s failed to release the leadership lease (it will expire on its "
                "own): %s",
                self.node_id,
                safe_exc(exc),
            )
            return (was_leader, released_at, False, False)
        self._lease_release_owed = False
        return (was_leader, released_at, True, rows_affected(status) != 0)

    # --- #145 leadership-transition alerts (never-raise) ---------------------

    def _alert_leadership_acquired(self) -> None:
        """Emit a ``leadership_acquired`` alert (this node became leader). Never-raise: an alert failure
        must never break the maintenance loop. The emit itself is synchronous + non-blocking (the
        NotifierAlertSink only enqueues); the epoch is the H1 token this node just cached."""
        try:
            self._alert_sink.leadership_acquired(
                self.node_id, role="leader", epoch=self._leader_epoch
            )
        except Exception:  # pragma: no cover - defensive; a sink must never break leadership
            log.warning("cluster: leadership_acquired alert failed", exc_info=True)

    def set_on_demote(self, callback: Callable[[], None] | None) -> None:
        """Register an edge-trigger fired the instant this node stops being leader (ADR 0157 Inc 5).

        The engine uses it to start the graph teardown immediately instead of waiting up to a whole
        ``_graph_reconcile_interval`` poll. The callback MUST be synchronous, never-raise, and PURE
        IN-MEMORY: it fires from ``_check_fence``, which runs during a DB partition precisely because
        renews are failing, so touching the store or the pool there would hang the fence itself.
        """
        self._on_demote = callback

    def _fire_on_demote(self) -> None:
        """Never-raise, never touch the pool. Both properties are load-bearing — see set_on_demote."""
        callback = self._on_demote
        if callback is None:
            return
        try:
            callback()
        except Exception:  # pragma: no cover - defensive; a hook must never break demotion
            log.warning("cluster: on_demote hook failed", exc_info=True)

    def _alert_leadership_lost(self, reason: str) -> None:
        """Emit a ``leadership_lost`` inverse (this node is no longer leader) — auto-resolves the open
        ``leadership_acquired`` instance. Never-raise (as :meth:`_alert_leadership_acquired`)."""
        try:
            self._alert_sink.leadership_lost(self.node_id, role="follower", reason=reason)
        except Exception:  # pragma: no cover - defensive
            log.warning("cluster: leadership_lost alert failed", exc_info=True)


#: Fallback renew clamp for a DUCK-TYPED settings stand-in that carries no resolved value. A real
#: ``ClusterSettings`` never reaches this -- its validator derives the clamp from the detection margin
#: and fills the field in, so the attribute is always a concrete float by the time it is read here.
_DUCK_TYPED_RENEW_TIMEOUT_FALLBACK = 5.0


def _renew_timeout_or_default(cluster_settings: Any) -> float:
    """Read the resolved renew clamp off duck-typed settings (ADR 0157 Inc 0).

    ``is None``, not ``or``. A falsy-test also swallows ``0.0`` and substitutes the fallback, which
    would be wrong twice over: ``0.0`` is a value :class:`ClusterSettings` refuses outright, and
    silently turning it into a fixed 5.0 re-introduces exactly the constant this increment removed --
    at the one seam that feeds the live coordinator, where it would be least visible."""
    configured = getattr(cluster_settings, "lease_renew_timeout_seconds", None)
    if configured is None:
        return _DUCK_TYPED_RENEW_TIMEOUT_FALLBACK
    return float(configured)


def build_coordinator(
    store: Any, cluster_settings: Any, *, alert_sink: AlertSink | None = None
) -> ClusterCoordinator:
    """Pick the coordinator for ``store`` + ``cluster_settings`` — defensively.

    Returns a :class:`NullCoordinator` (the byte-identical single-node default) whenever
    ``cluster_settings`` is ``None`` / not ``enabled``, or the store is not a Postgres-backed store
    (no ``_pool`` to drive a :class:`DbCoordinator`). Only an **enabled** ``[cluster]`` on a Postgres
    store yields a :class:`DbCoordinator`.

    Postgres detection is duck-typed (``getattr(store, "_pool", None)``) so this never hard-imports
    ``asyncpg`` — a SQLite-only install with no extra still imports and runs this fine.
    """
    if cluster_settings is None or not getattr(cluster_settings, "enabled", False):
        return NullCoordinator()
    pool = getattr(store, "_pool", None)
    if pool is None:
        # [cluster].enabled is gated to backend=postgres by ServiceSettings, but stay defensive: a
        # non-Postgres store (or one without a pool) can't run the DB coordinator, so fall back to the
        # safe single-node null rather than crash.
        log.warning(
            "cluster coordination is enabled but the store has no Postgres pool; using the "
            "single-node null coordinator"
        )
        return NullCoordinator()
    # Reuse store._owner as the node-id so the cluster node-id == the row-lease owner-id (Track B
    # Step 2's identity), unless the operator pinned [cluster].node_id (stable identity / tests). That
    # shared id lets Step 4 / failover recovery correlate a node's membership row with the leases it holds.
    node_id = (
        getattr(cluster_settings, "node_id", None)
        or getattr(store, "_owner", None)
        or default_node_id()
    )
    settings = getattr(store, "_settings", None)
    # The SQL Server store ALSO exposes a `_pool` (aioodbc), but DbCoordinator drives the asyncpg API, so
    # dispatch a SQL Server store to its own active-passive coordinator instead. Backend is duck-typed off
    # the settings enum's value, so this needs no StoreBackend import. (The module does import
    # config.settings, for MAX_ACQUIRE_DELAY_SECONDS, since BACKLOG #2539.) The import below is local
    # to avoid a cluster.py <-> cluster_sqlserver.py cycle (cluster_sqlserver imports this module).
    backend = getattr(settings, "backend", None)
    # #305: under [store].schema_management = external the runtime login runs no DDL, and the store
    # open has already verified the batch that creates this coordinator's tables. Duck-typed like the
    # backend above; a settings stand-in without the method keeps the coordinator's own DDL (auto).
    resolve = getattr(settings, "resolved_schema_management", None)
    mode = resolve() if callable(resolve) else None
    run_schema_ddl = getattr(mode, "value", mode) != "external"
    if getattr(backend, "value", backend) == "sqlserver":
        from messagefoundry.pipeline.cluster_sqlserver import SqlServerCoordinator

        return SqlServerCoordinator(
            store,
            node_id,
            heartbeat_seconds=getattr(cluster_settings, "heartbeat_seconds", 10.0),
            node_timeout_seconds=getattr(cluster_settings, "node_timeout_seconds", 30.0),
            leader_lease_ttl_seconds=getattr(cluster_settings, "leader_lease_ttl_seconds", 30.0),
            leader_fence_timeout_seconds=getattr(
                cluster_settings, "leader_fence_timeout_seconds", 20.0
            ),
            # ADR 0157 Inc 0, as for DbCoordinator below: the loop's and stepdown's statement clamp.
            lease_renew_timeout_seconds=_renew_timeout_or_default(cluster_settings),
            acquire_delay_seconds=getattr(cluster_settings, "acquire_delay_seconds", 0.0),
            promotable=getattr(cluster_settings, "promotable", True),
            alert_sink=alert_sink,  # #145: failover-transition alerts (lockstep with DbCoordinator)
            run_schema_ddl=run_schema_ddl,
        )
    return DbCoordinator(
        pool,
        node_id,
        heartbeat_seconds=getattr(cluster_settings, "heartbeat_seconds", 10.0),
        node_timeout_seconds=getattr(cluster_settings, "node_timeout_seconds", 30.0),
        leader_lease_ttl_seconds=getattr(cluster_settings, "leader_lease_ttl_seconds", 30.0),
        leader_fence_timeout_seconds=getattr(
            cluster_settings, "leader_fence_timeout_seconds", 20.0
        ),
        # ADR 0157 Inc 0. Threaded to both coordinators; SqlServerCoordinator applies it as the
        # ODBC timeout and borrow bound of the heartbeat, the claim/renew, the config-version
        # refresh and a stepdown's release (BACKLOG #5064; SqlServerStore._fetchone_clamped).
        #
        # ClusterSettings resolves the UNSET case (derive it from the detection margin) inside its own
        # validator, so a real settings object always hands over a concrete float and the derivation
        # is not copied here. The fallback covers a DUCK-TYPED settings stand-in that carries the
        # field unresolved -- this function takes `Any` on purpose and several tests pass a
        # SimpleNamespace. `is None`, never `or`: `or` also swallows a duck-typed 0.0 and silently
        # substitutes 5.0, which is both a value the settings model refuses and the exact fixed
        # constant this increment exists to stop deriving behaviour from.
        lease_renew_timeout_seconds=_renew_timeout_or_default(cluster_settings),
        acquire_delay_seconds=getattr(cluster_settings, "acquire_delay_seconds", 0.0),
        promotable=getattr(cluster_settings, "promotable", True),
        # The store's schema (duck-typed), so the nodes-DDL advisory lock is namespaced identically to
        # the store's own lock keys; 'public' inside DbCoordinator when unset. Read on this path only:
        # the SQL Server store ignores db_schema (StoreSettings._db_schema_backend).
        db_schema=getattr(settings, "db_schema", None),
        alert_sink=alert_sink,  # #145: failover-transition alerts
        run_schema_ddl=run_schema_ddl,
    )
