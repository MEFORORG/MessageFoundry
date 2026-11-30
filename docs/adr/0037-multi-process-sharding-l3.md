# 0037 — Multi-process sharding (L3) — per-connection, N engine subprocesses

- **Status:** **Accepted (implemented, 2026-06-27).** Built in PR #584
  ([`pipeline/sharding.py`](../../messagefoundry/pipeline/sharding.py) +
  [`pipeline/supervisor.py`](../../messagefoundry/pipeline/supervisor.py), the `serve --shard` flag, the
  `supervise` CLI, and the `shard` tag on the inbound connection); the multi-shard console / IDE promote
  views landed alongside (PRs #582/#583).
- **Amended by [ADR 0063](0063-no-split-store-unified-store-for-sharding.md) (2026-07-01):** the
  **SQLite-file-per-shard store split** described below is **deprecated** — a split data store fragments
  reporting/monitoring/audit/replay, a no-go. A `>1`-shard deployment now **requires a server-DB backend**
  (one unified store; a `>1`-shard SQLite config is refused at startup by `require_unified_store`). The rest
  of this ADR — per-connection engine sharding, the `shard` tag, `serve --shard`, per-shard API ports, the
  fleet console — stands.
- **Date:** 2026-06-27
- **Related:** [docs/design/multiproc.md](../design/multiproc.md) (full design) · ADR 0001 (staged
  pipeline — each shard *is* the whole pipeline) · ADR 0039 (DB-tier sharding — L5, generalizes the
  per-shard store) · ADR 0040 (free-threading — the within-process alternative, not adopted) ·
  [CLAUDE.md](../../CLAUDE.md) §2 (asyncio concurrency; Windows/NSSM deployment), §1 (count-and-log,
  no grouping unit)

---

## Context

A single engine process is **GIL-bound**: routing and transform (pure Python — `python-hl7` peek,
routing predicates, `Message` transforms, `hl7apy` strict validation) all execute on **one CPU core**.
asyncio gives *concurrency* (overlapping I/O waits), not *parallelism*, so at high inbound volume the
CPU-bound router/transform path is the ceiling (the load numbers: the WIN2025 ~50 msg/s floor and the
E≈400 enterprise estimate are single-core Python ceilings). The forcing problem: scale past one core
**without a rewrite** and **without breaking** the reliability invariant —

> the transactional **staged queue on SQLite (WAL)** gives at-least-once delivery … the inbound
> connection is ACKed **only after** the raw message is durably committed to the **ingress** stage …

— or the per-channel FIFO and count-and-log invariants, and **without** introducing a "channel"/"route"
grouping element (CLAUDE.md §1, *no grouping unit*).

## Decision

**Run N engine subprocesses, each owning a disjoint subset of inbound connections — partition by
*connection*, never by message key.** An interface admin tags an inbound with a `shard` name
(code-first `inbound(..., shard="a")` or `connections.toml` `shard = "a"`); a supervisor
(`messagefoundry supervise`) spawns, monitors, restarts and stops one `serve --shard <id>` subprocess
per distinct shard.

- **Intake is partitioned; outbound + logic are shared.** A shard's `Registry` (via the pure,
  non-mutating `filter_registry_for_shard`) contains only its inbound connections but the **same**
  outbound connections, routers, handlers, code sets, references and lookups. Routers/handlers are pure
  (no per-process state) and outbound connections are independently re-bindable per process, so each
  shard builds its own delivery worker(s) for the outbounds its handlers actually send to.
- **One SQLite db file + one API port per shard.** Each subprocess owns an independent WAL store
  (`<stem>_<shard>.db`) — no cross-process write contention — and its own API port (`<base>+offset`,
  in sorted shard order, so the mapping is **stable across restarts**). A single default shard
  (`DEFAULT_SHARD = "default"`, every untagged inbound) keeps the bare db path + base port, so
  `supervise` on an untagged config is **byte-identical** to `serve`.
- **Each shard is the *whole* existing pipeline.** Per-channel FIFO is preserved *within* a shard
  exactly as today (a connection lives in one shard, one listener feeds one ordered pipeline); the
  staged-pipeline transactions, at-least-once, replay, dead-lettering and the single-finalizer all hold
  **per shard, unchanged** (each shard runs against its own store). Cross-shard ordering is neither
  provided nor required — shards own disjoint inbound *sources*.

This must **not** introduce a built "channel"/"route" object — a `shard` is a tag on a connection, not a
graph-bundling element — and must **not** weaken count-and-log or FIFO.

## Acceptance Criteria

- **AC-1** — WHEN a config tags inbound connections with distinct `shard` names, THE SYSTEM SHALL
  partition only the **inbound** connections into those shards while sharing outbound connections,
  routers and handlers across them.
  → `tests/test_sharding.py`
- **AC-2** — WHEN a config has no `shard` tags, THE SYSTEM SHALL run a single `"default"` shard whose
  behaviour is byte-identical to a plain `serve` (bare db path, base port).
  → `tests/test_sharding.py`
- **AC-3** — THE SUPERVISOR SHALL derive each shard's db file (`<stem>_<shard>.db`) and API port
  (`<base>+offset` in sorted order) deterministically, so a restart re-attaches the same store and
  re-binds the same port.
  → `tests/test_supervisor.py`
- **AC-4** — WHEN a shard subprocess exits unexpectedly, THE SUPERVISOR SHALL restart it; on a shutdown
  signal THE SUPERVISOR SHALL stop all children cleanly (terminate, then kill after a grace period).
  → `tests/test_supervisor.py`
- **AC-5** — WHILE running, EACH SHARD SHALL preserve per-channel FIFO and the staged-pipeline
  at-least-once guarantees against its own store (a connection lives in exactly one shard).
  → `tests/test_sharding.py`

## Options considered

1. **Per-connection multi-process sharding (this).** **CHOSEN.** Invisible-simple for the admin (tag a
   connection); reuses the whole reliable pipeline per shard; process isolation means no shared-memory
   races; FIFO and at-least-once are untouched.
2. **Per-message-key / per-facility sharding** (hash a message field to a shard). **Rejected** — too
   complex for an interface admin, and it would fan a single source across shards and **break
   per-channel FIFO** and the at-least-once invariants.
3. **Active-active (a second concurrently-writing copy of the data).** **Rejected / deleted** (#396) —
   each shard's store stays share-nothing active-passive; L3 adds intake *partitions*, never a second
   live writer of the same data.
4. **Free-threading (no-GIL) within one process.** A within-process alternative; **not adopted now**
   (see ADR 0040) — sharding stays the recommended multi-core path.

## Consequences

**Positive** — intake parallelizes across cores without a rewrite; share-nothing process isolation
(a shard crash/db-saturation is its own blast radius); FIFO, at-least-once and the single-finalizer are
preserved per shard; sharding is opt-in and byte-identical to `serve` until a connection is tagged.

**Negative / risks** — one db file + API port per shard (file/port sprawl); cross-shard reads (search,
aggregate dashboards) span K stores and are pushed to the Console/IDE control plane; an operator must
choose the shard assignment.

**Out of scope / deferred** — restart backoff / crash-loop breaker; per-shard structured-log
aggregation; graceful in-flight drain on restart; a shared single-db multi-shard mode (the MVP is one
SQLite file per shard); **DB-tier** sharding onto multiple clusters (that is L5 / ADR 0039, which
generalizes the per-shard store).

> **Update — 2026-07-06.** The shared single-db multi-shard mode is now the ONLY multi-shard mode
> ([ADR 0063](0063-no-split-store-unified-store-for-sharding.md) deprecated the SQLite-file-per-shard
> split), and its reliability runtime is built by
> [ADR 0073](0073-ownership-scoped-recovery-single-consumer-lanes.md): ownership-scoped crash recovery
> + a single delivery consumer per outbound lane (so "outbound + logic are shared" now means shared
> *definitions*, not shared *consumers*). Restart backoff / crash-loop breaker and per-shard log
> aggregation remain deferred.

## Amendment (2026-10-06) -- restart backoff and a per-shard crash-loop breaker

AC-4 above restarts a shard every time it exits, and the Consequences list restart backoff and a
crash-loop breaker as deferred. Both are now built in `messagefoundry/pipeline/supervisor.py`, so
AC-4 no longer holds without limit: a shard that keeps exiting soon after it starts stops being
restarted. Without this, a start-up failure that neither the supervisor's config load nor its
pre-flight reproduces (a store that cannot be reached, a port in use, a `serve` gate refusing)
relaunched in a tight loop, each pass a full interpreter start and config load.

- **A fast exit is one within 60 s of the start.** A shard whose child exits after running for less
  than `stable_uptime` (default 60 s) counts as a fast exit. Under `restart`, a launch that raises
  `OSError` counts as one too. The cause is not read, so a process that dies within the window for
  a reason other than start-up counts the same way.
- **The restart delay backs off.** Each fast exit in a row doubles the delay before the next launch,
  starting at `restart_backoff_initial` (1 s) and capped at `restart_backoff_max` (60 s). A child
  that ran for 60 s or more resets the count, so the next fast exit waits 1 s again. No relaunch is
  immediate any more: the one after a stable exit also waits `restart_backoff_initial` (1 s).
- **The breaker trips per shard.** After `crash_loop_limit` (10) fast exits in a row, that shard is
  not restarted again. The supervisor logs it at ERROR, naming the shard and its exit history, and
  the shard stays in `Supervisor.crash_looped` for the rest of that run. The supervisor has no store
  and so no AlertSink; the ERROR line is its alert.
- **The other shards keep running.** A tripped breaker ends only that shard's watcher, so one
  shard's bad start-up is not a fleet outage. `supervise` returns 1 only when every shard has
  tripped; a later shutdown with some shards tripped and some alive still returns 0, and logs at
  ERROR which shards were down.
- **Accepted cost.** The lanes a tripped shard owns have no consumer until the supervisor is
  restarted, and their rows stay queued durably. Those lanes are at least its outbound lanes, since
  under ADR 0073 each has one static owner, and the pass-through and `reingress_to` loopback
  inbounds a sibling shard keeps producing into (vault BACKLOG #2755). Its own listeners are down, so
  a sender to one of them gets no ACK until then. A sibling's non-owned-lane watchdog checks only
  outbound lanes, so the inbound backlog raises no buildup or stall alert; the supervisor's ERROR
  line is the signal.

Per-shard structured-log aggregation and graceful in-flight drain on restart remain deferred. This
implements vault BACKLOG #2773.

**Note (2026-11-18, BACKLOG #5894):** `supervise` now also returns 3, which outranks 0 and 1,
when it returns with `Supervisor.drain_failure` set. It joins the existing non-zero codes, 1 when
every engine shard tripped the breaker and 2 on a config or discovery error. Known limit: at least
these can leave a child running with no exit 3: a second Ctrl-C on Windows, and a `SystemExit` or
`KeyboardInterrupt` raised inside a task, which asyncio re-raises out of the event loop. A launch
that ignores every cancellation, which only an injected spawn can make, is reported as exit 3, and
`asyncio.run`'s teardown may then still wait on it. The `supervise` docstring in
`messagefoundry/pipeline/supervisor.py` lists every code.

**Note (2026-11-28, BACKLOG #5894):** a shutdown signal now calls `Supervisor.stop()`. One that
lands before the supervisor's run task has taken its first step also cancels that unstarted task.
On Windows, `supervise` replaces `asyncio.run`'s own SIGINT handler while
the supervisor runs, so a second Ctrl-C during the drain repeats the stop request instead of
raising `KeyboardInterrupt` out of the loop, and the drain finishes. One set of handlers spans the
supervisor and the CRL reload's stop that follows, so a Ctrl-C during that stop cuts it rather
than cancelling the main task. A signal between the two is dropped, and the stop runs; a further
signal cuts it. A second Ctrl-C during the drain leaves the 2026-11-18 note's known-limit list. A
`SystemExit` or `KeyboardInterrupt` raised inside a task stays on it. So does at least a signal
that arrives before the handlers are installed, or after `supervise` returns, while
`asyncio.run`'s teardown runs, which can wait up to 300 s for the executor to shut down, at least
on an abandoned CRL pass's worker thread. On POSIX the loop handlers stay installed and swallow
it, so the process can ignore SIGINT and SIGTERM for that long. On Windows `asyncio.run`'s own
handler takes a Ctrl-C, and the exit code, 3 included, is lost.

**Note (2026-11-29, BACKLOG #5894, decided under the owner's delegation of 2026-11-29, record
d20261129T034312111-133ec2):** amends the 2026-11-28 note. While the supervisor's handlers are
installed, no number of shutdown signals ends the process sooner. Each wait in the drain is bounded
by `terminate_grace`, and a repeated signal during the drain is logged with how long the stop has
run. A raw exit after N signals is rejected: on POSIX, and wherever a Windows child's kill-on-close
job could not be made, it would let children outlive the process, and everywhere it would skip the
graceful stop and the exit 3 report. The
CLI's `supervise` loop now runs with a default executor whose closing wait is bounded at 10 s
(`TeardownBoundedExecutor` in `messagefoundry/pipeline/supervisor.py`), so the teardown window
the 2026-11-28 note gives as up to 300 s is at most that long; what a signal in that window does is
still as that note says. A signal the loop delivers before the CRL reload's stop has taken its
first step is logged and dropped, so the stop still runs. A cancellation of `supervise`'s own task
from outside is raised once the drain ends, with three exceptions at least: a failed drain still
returns 3, and withdraws no cancel request; a watcher that failed is raised in its place; and once
`asyncio.run`'s own SIGINT handler for the running loop has taken a Ctrl-C, at least with
`install_signal_handlers` false on the main thread, a cancellation that reaches the supervisor
while it runs is read as that Ctrl-C, and returns a code.
**Known limit:** the interpreter's own exit still joins every pool worker thread with no timeout.
A call that never returns, such as an abandoned CRL pass hung on a share, still holds the process
after the loop has closed, and only killing the process bounds that.
