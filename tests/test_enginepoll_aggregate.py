# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Cluster-wide aggregation in :class:`~harness.load.enginepoll.EnginePoller`.

A ``supervise`` cluster spreads inbounds across several shard APIs; the poller must poll EVERY shard
and SUM their /stats so the no-loss reconcile + drain see true cluster totals. These drive the poller
with FAKE per-shard samples (no live engine) and assert: (1) a cluster sample is the per-field sum
across shards; (2) one shard being briefly unreachable skips the whole sample (no too-low aggregate);
(3) ``await_drain`` only completes once ALL shards report ``in_pipeline == 0`` and an empty backlog.

The real :meth:`EnginePoller._sample_sync` aggregation is exercised end-to-end — only the per-shard
read (``_sample_shard``, the one method that touches the HTTP client) is faked, by scripting each fake
"client" object with the sequence of per-tick samples it should return.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from typing import Any

import pytest

from harness.load import enginepoll
from harness.load.enginepoll import EnginePoller, EngineSample, _ShardSample
from messagefoundry.api.models import (
    DbInfo,
    EngineInfo,
    EngineKpis,
    StatsResponse,
    SystemStatus,
)


def _shard(
    *,
    pending: int = 0,
    inflight: int = 0,
    done: int = 0,
    dead: int = 0,
    read: int = 0,
    written: int = 0,
    out_dead: int = 0,
    queue_depth: int = 0,
    in_pipeline: int = 0,
    db_size_bytes: int = 0,
    uptime_s: float = 1.0,
    journal_mode: str = "wal",
    synchronous: str | None = "normal",
    committed_txns: int = 0,
    claim_lock_timeouts: int = 0,
    claim_head_skips: int = 0,
) -> _ShardSample:
    return _ShardSample(
        pending=pending,
        inflight=inflight,
        done=done,
        dead=dead,
        read=read,
        written=written,
        out_dead=out_dead,
        queue_depth=queue_depth,
        in_pipeline=in_pipeline,
        db_size_bytes=db_size_bytes,
        uptime_s=uptime_s,
        journal_mode=journal_mode,
        synchronous=synchronous,
        committed_txns=committed_txns,
        claim_lock_timeouts=claim_lock_timeouts,
        claim_head_skips=claim_head_skips,
    )


class _FakeClient:
    """A scripted stand-in for an opened EngineClient: pops the next per-tick sample on each read."""

    def __init__(self, samples: list[_ShardSample | None]) -> None:
        self._samples = iter(samples)

    def next_sample(self) -> _ShardSample | None:
        return next(self._samples)


def _poller_over(
    per_shard_scripts: list[list[_ShardSample | None]], monkeypatch: pytest.MonkeyPatch
) -> EnginePoller:
    """A 3-URL poller whose ``_sample_shard`` reads from each fake client's script (one list per shard,
    indexed by tick). The REAL ``_sample_sync`` aggregation runs over those per-shard reads."""
    poller = EnginePoller(
        ["http://shard-a", "http://shard-b", "http://shard-c"], None, origin=time.perf_counter()
    )
    fakes: list[Any] = [_FakeClient(s) for s in per_shard_scripts]  # duck-typed EngineClients
    poller._clients = fakes

    def fake_sample_shard(self: EnginePoller, index: int, client: object) -> _ShardSample | None:
        assert isinstance(client, _FakeClient)
        return client.next_sample()

    monkeypatch.setattr(enginepoll.EnginePoller, "_sample_shard", fake_sample_shard)
    return poller


def test_duplicate_engine_urls_are_deduped() -> None:
    # Footgun guard: passing the primary --engine ALSO as a --shard-engine would double-count that
    # shard's read/written/backlog and mask real loss. Constructor de-dups, order-preserving.
    poller = EnginePoller(
        ["http://shard-a", "http://shard-b", "http://shard-a"], None, origin=time.perf_counter()
    )
    assert poller._urls == ["http://shard-a", "http://shard-b"]


def test_sample_is_per_field_sum_across_shards(monkeypatch: pytest.MonkeyPatch) -> None:
    poller = _poller_over(
        [
            [_shard(read=100, written=90, pending=3, inflight=2, in_pipeline=5, queue_depth=5)],
            [_shard(read=50, written=40, pending=1, inflight=0, in_pipeline=1, queue_depth=1)],
            [_shard(read=10, written=10, pending=0, inflight=0, in_pipeline=0, queue_depth=0)],
        ],
        monkeypatch,
    )
    sample = asyncio.run(poller.sample_once())
    assert sample is not None
    assert sample.read == 160  # 100 + 50 + 10
    assert sample.written == 140  # 90 + 40 + 10
    assert sample.outbound_backlog == 6  # (3+2) + (1+0) + 0
    assert sample.backlog == 6  # max(outbound 6, in_pipeline 6) (BACKLOG #5435)
    assert sample.in_pipeline == 6  # 5 + 1 + 0
    assert sample.queue_depth == 6  # 5 + 1 + 0


def test_committed_txns_sums_across_shards(monkeypatch: pytest.MonkeyPatch) -> None:
    # #207: the live committed_txns cost counter must aggregate like read/written — each shard runs
    # its own workers, so the cluster's durable-write cost is the sum. A per-shard read that dropped
    # a shard's txns would understate the measured txn/msg the report divides.
    poller = _poller_over(
        [
            [_shard(read=100, committed_txns=700)],
            [_shard(read=50, committed_txns=350)],
            [_shard(read=10, committed_txns=70)],
        ],
        monkeypatch,
    )
    sample = asyncio.run(poller.sample_once())
    assert sample is not None
    assert sample.committed_txns == 1120  # 700 + 350 + 70


def test_claim_lock_timeouts_sums_across_shards(monkeypatch: pytest.MonkeyPatch) -> None:
    """BACKLOG #1270: the lock-timeout counter aggregates like the other live counters.

    THIS COVERS THE SUM, AND ONLY THE SUM. ``_poller_over`` monkeypatches ``_sample_shard`` away, so
    this arm starts from a ``_ShardSample`` that ALREADY carries the value and never executes the
    line that reads it off ``/stats``. The sibling test below drives that line; the two are kept
    separate because they fail separately. Distinct per-shard values so a dropped shard cannot be
    masked by a coincidental sum.

    THE UNIT SURVIVES THE SUM. These are ROUND-TRIPS, not lanes: summing shards is right (each shard
    runs its own claimers), dividing by ``empty_claims`` would not be.
    """
    poller = _poller_over(
        [
            [_shard(read=100, claim_lock_timeouts=7, claim_head_skips=4)],
            [_shard(read=50, claim_lock_timeouts=2, claim_head_skips=0)],
            [_shard(read=10, claim_lock_timeouts=0, claim_head_skips=11)],
        ],
        monkeypatch,
    )
    sample = asyncio.run(poller.sample_once())
    assert sample is not None
    assert sample.claim_lock_timeouts == 9  # 7 + 2 + 0
    assert sample.claim_head_skips == 15  # 4 + 0 + 11 (lanes; the #1270 head-of-line skip)


def _stats(
    *,
    claim_lock_timeouts: int,
    in_pipeline: int,
    committed_txns: int,
    claim_head_skips: int = 0,
) -> StatsResponse:
    """A real ``/stats`` body. The REAL model, not a stand-in: the reader under test is a
    ``getattr(stats, "<name>", 0)``, so the field NAME is the contract, and only the real model can
    fail this test when that name moves. Named parameters rather than a ``**kwargs`` splat for the
    same reason — a typo'd field name here would be silently accepted by the splat."""
    return StatsResponse(
        outbox_by_status={"pending": 3, "inflight": 2, "done": 40, "dead": 1},
        claim_lock_timeouts=claim_lock_timeouts,
        claim_head_skips=claim_head_skips,
        in_pipeline=in_pipeline,
        committed_txns=committed_txns,
    )


def _status() -> SystemStatus:
    return SystemStatus(
        engine=EngineInfo(
            version="0",
            uptime_seconds=12.5,
            pid=1,
            channels_total=1,
            channels_running=1,
            channels_stopped=0,
            outbox_by_status={},
        ),
        kpis=EngineKpis(),
        db=DbInfo(
            path=":memory:",
            size_bytes=4096,
            disk_free_bytes=1,
            disk_free_status="observed",
            journal_mode="wal",
            messages=0,
            events=0,
            audit=0,
        ),
    )


class _StatsClient:
    """A stand-in for an opened ``EngineClient``: the three reads ``_sample_shard`` performs."""

    def __init__(self, stats: StatsResponse) -> None:
        self._stats = stats

    def stats(self) -> StatsResponse:
        return self._stats

    def connections(self) -> list[object]:
        return []

    def status(self) -> SystemStatus:
        return _status()


def test_sample_shard_reads_claim_lock_timeouts_off_the_stats_body() -> None:
    """BACKLOG #1270: the ONE line in the repo that reads the ``/stats`` field actually runs.

    THE DEFECT THIS PINS, and it is a coverage hole rather than a wrong answer. Every other test in
    this file monkeypatches ``_sample_shard`` away, so ``enginepoll.py``'s
    ``getattr(stats, "claim_lock_timeouts", 0)`` — the field's only reader anywhere — never executed.
    Measured: misspelling that key to ``"claim_lock_timeout"`` left this suite at 7 passed, byte for
    byte, while the harness would have reported 0 lock timeouts forever.

    A ``getattr``-WITH-DEFAULT IS THE SHAPE THAT CANNOT FAIL LOUDLY, which is exactly why it is the
    line that most needed a test. It is there for a real reason — an older engine's ``/stats`` has no
    such field and must read as 0, not raise — so it cannot be replaced with a plain attribute read.
    That makes a test the only way the name is checked at all.

    NO MONKEYPATCH, deliberately: ``_sample_shard`` runs as shipped, over the REAL ``StatsResponse``.
    A stand-in object with the field spelled by hand would pass just as well against a renamed model,
    which would make this test agree with the defect instead of catching it.

    THE OTHER FIELDS ARE ASSERTED TOO, as a non-vacuousness control: if the read were failing wholesale
    the lock-timeout zero would be indistinguishable from a correctly-read zero."""
    poller = EnginePoller(["http://shard-a"], None, origin=time.perf_counter())
    client = _StatsClient(
        _stats(claim_lock_timeouts=7, in_pipeline=5, committed_txns=88, claim_head_skips=6)
    )
    poller._clients = [client]  # type: ignore[list-item]

    sample = asyncio.run(poller.sample_once())

    assert sample is not None
    assert sample.claim_lock_timeouts == 7, (
        "the /stats lock-timeout field did not reach the sample — the harness's only reader of it"
        " looked up a name the engine does not publish, and the getattr default made that silent"
    )
    assert sample.claim_head_skips == 6, "the /stats head-skip field did not reach the sample"
    assert (sample.in_pipeline, sample.committed_txns) == (5, 88), (
        "control: the shard read is working generally, so the assertion above is about THIS field"
    )
    assert (sample.pending, sample.inflight, sample.done, sample.dead) == (3, 2, 40, 1)


def test_sample_shard_reads_the_process_id_and_brackets_the_status_read() -> None:
    """The restart detector's readings reach the sample from the real ``_sample_shard``: the
    engine's own ``/status`` pid, and when that read was in flight, on the ``elapsed_s`` clock."""
    poller = EnginePoller(["http://shard-a"], None, origin=time.perf_counter())
    stats = _stats(claim_lock_timeouts=0, in_pipeline=0, committed_txns=0)
    poller._clients = [_StatsClient(stats)]  # type: ignore[list-item]

    sample = asyncio.run(poller.sample_once())

    assert sample is not None
    assert sample.pids == (1,)  # `_status()` reports pid 1
    assert sample.status_sent_s is not None and sample.status_received_s is not None
    assert 0.0 <= sample.status_sent_s <= sample.status_received_s <= sample.elapsed_s
    assert sample.uptime_s == 12.5, "control: the same /status read supplied the uptime"


def test_a_cluster_sample_carries_every_engine_shards_process_id_and_the_widest_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Every engine shard's id, in URL order, so a restart of any one changes the tuple. The window
    # is the earliest request to the latest reply, so it holds every engine shard's uptime read.
    shards = [
        replace(_shard(uptime_s=5.0), pid=11, status_sent_s=1.0, status_received_s=1.2),
        replace(_shard(uptime_s=9.0), pid=22, status_sent_s=1.3, status_received_s=1.9),
        replace(_shard(uptime_s=7.0), pid=33, status_sent_s=2.0, status_received_s=2.1),
    ]
    poller = _poller_over([[s] for s in shards], monkeypatch)
    sample = asyncio.run(poller.sample_once())
    assert sample is not None
    assert sample.pids == (11, 22, 33)
    assert (sample.status_sent_s, sample.status_received_s) == (1.0, 2.1)
    assert sample.uptime_s == 9.0


class _TimedStatusClient(_StatsClient):
    """Notes the instant ``/status`` ran, on the poller's own clock, so a test can place it
    inside the window the poller stamped around it."""

    def __init__(self, stats: StatsResponse) -> None:
        super().__init__(stats)
        self.status_at: float | None = None

    def status(self) -> SystemStatus:
        time.sleep(0.01)
        self.status_at = time.perf_counter()
        time.sleep(0.01)
        return _status()


def test_the_status_window_brackets_the_status_request() -> None:
    # The restart detector relies on the engine's uptime read falling inside the window. A stamp
    # taken after the request instead of before it would make the window reply-to-reply, the stamp
    # gap that read a slow reply as a restart. Mutation: move the sent stamp below the request.
    origin = time.perf_counter()
    poller = EnginePoller(["http://shard-a"], None, origin=origin)
    client = _TimedStatusClient(_stats(claim_lock_timeouts=0, in_pipeline=0, committed_txns=0))
    poller._clients = [client]  # type: ignore[list-item]

    sample = asyncio.run(poller.sample_once())

    assert sample is not None and client.status_at is not None
    assert sample.status_sent_s is not None and sample.status_received_s is not None
    assert sample.status_sent_s < client.status_at - origin < sample.status_received_s
    assert sample.status_sent_wall_s is not None and sample.status_received_wall_s is not None


def test_a_cluster_sample_with_an_engine_shard_reporting_no_pid_carries_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A partial tuple would compare unequal to a full one and read as a restart, so none at all.
    poller = _poller_over(
        [[replace(_shard(), pid=11)], [_shard()], [replace(_shard(), pid=33)]], monkeypatch
    )
    sample = asyncio.run(poller.sample_once())
    assert sample is not None
    assert sample.pids == ()


_ZERO_SAMPLE = EngineSample(
    elapsed_s=0.0,
    pending=0,
    inflight=0,
    done=0,
    dead=0,
    read=0,
    written=0,
    out_dead=0,
    queue_depth=0,
    in_pipeline=0,
    db_size_bytes=0,
    journal_mode="wal",
    synchronous="normal",
    uptime_s=0.0,
)


def test_overlapping_sample_requests_are_stored_in_request_order() -> None:
    """A runner's sampler task and its own hold-bracketing call can ask for a sample at once
    (connscale/remote.py, multishard.py). Forced here: the first read blocks until the second has
    been asked for. Unserialised, the second read finished and was stored first, so the stored
    counters went backwards (read 2 then 1) and the restart detector called a running engine
    restarted. Mutation: drop the lock in ``sample_once``. Red: reads [2, 1] and a counter reset.
    """
    import threading

    from harness.load.report import _counter_reset

    poller = EnginePoller(["http://shard-a"], None, origin=time.perf_counter())
    first_entered = threading.Event()
    second_entered = threading.Event()
    release_first = threading.Event()
    calls: list[int] = []
    calls_lock = threading.Lock()

    def fake_sample_sync() -> EngineSample:
        with calls_lock:
            n = len(calls) + 1
            calls.append(n)
        if n == 1:
            first_entered.set()
            release_first.wait(timeout=5.0)
        else:
            second_entered.set()
        return replace(_ZERO_SAMPLE, read=n, written=n, uptime_s=100.0 + n, pids=(7,))

    poller._sample_sync = fake_sample_sync  # type: ignore[method-assign]

    async def run() -> None:
        loop = asyncio.get_running_loop()
        first = asyncio.create_task(poller.sample_once())
        assert await loop.run_in_executor(None, first_entered.wait, 5.0)
        second = asyncio.create_task(poller.sample_once())
        # Unserialised, the second read starts and is stored now; serialised, it cannot start
        # until the first is done, so this wait runs out instead.
        await loop.run_in_executor(None, second_entered.wait, 0.15)
        await asyncio.sleep(0.05)
        release_first.set()
        await asyncio.gather(first, second)

    asyncio.run(run())

    assert [s.read for s in poller.samples] == [1, 2]
    assert _counter_reset(poller) is None


def test_a_hold_end_bracket_is_not_queued_behind_a_slow_sampler_read() -> None:
    """connscale/remote.py and multishard.py read a hold's end bracket while their sampler task
    may have a read in flight. Forced here: the sampler's read is held for 0.3 s after the hold
    ends. ``read_once`` takes the bracket at once. The control arm is the bracket as c6a25e72
    took it, through ``sample_once``: it queued behind the slow read, so the counters were read
    after the hold and the idle wait sat inside the rate window. Mutation: take the bracket
    through ``sample_once``. Red: the bracket waits about 0.3 s."""
    import threading

    poller = EnginePoller(["http://shard-a"], None, origin=time.perf_counter())
    # The reads arrive as: sampler (slow), bracket, sampler (slow), bracket.
    slow_reads = iter([0, None, 1, None])
    gates = [threading.Event(), threading.Event()]
    entered = [threading.Event(), threading.Event()]
    reads_lock = threading.Lock()

    def fake_sample_sync() -> EngineSample:
        with reads_lock:
            slow = next(slow_reads)
        if slow is not None:
            entered[slow].set()
            gates[slow].wait(timeout=5.0)
        return replace(_ZERO_SAMPLE, uptime_s=100.0, pids=(7,))

    poller._sample_sync = fake_sample_sync  # type: ignore[method-assign]

    async def bracket_wait(slow: int, take: Any) -> float:
        loop = asyncio.get_running_loop()
        sampler = asyncio.create_task(poller.sample_once())
        assert await loop.run_in_executor(None, entered[slow].wait, 5.0)
        loop.call_later(0.3, gates[slow].set)
        started = loop.time()
        await take()  # the caller's end bracket, then its hold_elapsed_s stamp
        waited = loop.time() - started
        await sampler
        return waited

    async def run() -> tuple[float, float]:
        fixed = await bracket_wait(0, poller.read_once)
        queued = await bracket_wait(1, poller.sample_once)
        return fixed, queued

    fixed, queued = asyncio.run(run())

    assert queued >= 0.25, f"control: the queued bracket should wait out the slow read ({queued})"
    assert fixed < 0.15, f"the end bracket waited {fixed:.3f}s behind the sampler's read"


def test_one_unreachable_shard_skips_the_whole_sample(monkeypatch: pytest.MonkeyPatch) -> None:
    # Shard B unreachable on this tick → no aggregate recorded (a too-low sum would poison the
    # baseline/final no-loss math). Single-shard semantics: skip this tick, keep polling.
    poller = _poller_over([[_shard(read=100)], [None], [_shard(read=10)]], monkeypatch)
    sample = asyncio.run(poller.sample_once())
    assert sample is None
    assert poller.samples == []


def test_await_drain_waits_for_every_shard_to_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    # Drain needs the AGGREGATE in_pipeline==0. Tick layout (prev + 2 polls), per shard:
    #   shard A: empty, empty, empty
    #   shard B: empty, empty, empty
    #   shard C: empty, busy(in_pipeline=2), empty
    # → poll 1 (tick 2) is NOT drained (C busy); poll 2 (tick 3) all empty + stable → drained.
    empty = _shard(read=160, written=160, in_pipeline=0, pending=0, inflight=0, queue_depth=0)
    c_busy = _shard(read=160, written=160, in_pipeline=2, pending=0, inflight=0, queue_depth=0)
    poller = _poller_over(
        [
            [empty, empty, empty],
            [empty, empty, empty],
            [empty, c_busy, empty],
        ],
        monkeypatch,
    )
    drain = asyncio.run(poller.await_drain(timeout=5.0, interval=0.01))
    assert drain is not None
    assert len(poller.samples) == 3  # prev/baseline + the busy poll + the drained poll


def test_await_drain_times_out_if_a_shard_never_empties(monkeypatch: pytest.MonkeyPatch) -> None:
    busy = _shard(read=10, written=8, in_pipeline=2)
    empty = _shard(read=10, written=10, in_pipeline=0)
    # Shard C is perpetually busy → the aggregate never drains within the timeout.
    poller = _poller_over(
        [[empty] * 50, [empty] * 50, [busy] * 50],
        monkeypatch,
    )
    drain = asyncio.run(poller.await_drain(timeout=0.1, interval=0.01))
    assert drain is None


def test_await_drain_ends_at_once_when_stop_is_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """BACKLOG #5977: a set ``stop`` ends the poll with ``None`` before its next sample, so a caller
    can end it early without cancelling a sample in flight. Mutation: ignore ``stop``. Red: the
    poll runs past the outer 5s bound (its own timeout is 30s)."""
    busy = _shard(read=10, written=8, in_pipeline=2)
    poller = _poller_over([[busy] * 50, [busy] * 50, [busy] * 50], monkeypatch)

    async def run() -> float | None:
        stop = asyncio.Event()
        stop.set()
        return await asyncio.wait_for(
            poller.await_drain(timeout=30.0, interval=0.01, stop=stop), timeout=5.0
        )

    assert asyncio.run(run()) is None
    assert len(poller.samples) == 1  # only the baseline sample
