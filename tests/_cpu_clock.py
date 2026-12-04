# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A CPU-time stopwatch for the cost arms whose margin a loaded runner can eat (BACKLOG #2958).

Shared here rather than imported as a private name from one test module. ``tests/test_redaction.py``
built it. Which tests read which sampler, at least, as of BACKLOG #4773 (search for the names for
the current set):

- :func:`cpu_seconds`: ``tests/test_logging.py``'s log read-back arm (BACKLOG #1547).
- :func:`interleaved_thread_cpu`: ``tests/test_logging.py``'s traceback arm (BACKLOG #3456),
  ``tests/test_ad_group_dn_only.py``'s recorded CPU reading, and ``tests/test_scan_forbidden.py``.
  ``tests/test_redaction.py``'s ``_thread_cpu_sample`` is its block-shaped sibling, still private to
  that module.
- :func:`lockstep_thread_cpu`, the form that samples every arm in every pass:
  ``tests/test_redaction_structured_shapes.py``'s cost arms (BACKLOG #4899) and
  ``tests/test_soap_fault_scan_linear.py``'s linear check and its control (BACKLOG #4773). Its
  docstring says when it, rather than :func:`interleaved_thread_cpu`, is the one to use."""

from __future__ import annotations

import random
import time
from collections.abc import Callable

#: The least CPU time one :func:`cpu_seconds` sample spends. **A floor, because the clock is coarse:**
#: ``time.process_time`` reports a resolution of 100 ns on Windows but moves in 15.625 ms ticks,
#: measured 2026-10-13. One call of a 5 ms arm reads 0 or 15.6 ms, so a sample repeats the call
#: until this much CPU time has passed and divides by the count. That caps the tick's error at
#: about 8% of the sample.
CPU_SAMPLE_FLOOR_SECONDS = 0.2


def cpu_seconds(work: Callable[[], object], reps: int = 3) -> float:
    """Best-of-``reps`` CPU seconds per call of ``work``, each sample at least
    :data:`CPU_SAMPLE_FLOOR_SECONDS` long.

    **CPU time rather than wall time, for the arms whose margin a loaded runner can eat (BACKLOG
    #2958).** A busy host delays a process without charging it the delay, so the clock this reads
    stops while the runner is away. **It counts every thread in the process, not only this one**, so
    a thread an earlier test left running is charged here too. It does not stop everything: a shared
    core still slows each instruction through the cache, which is why the arms read a RATIO between
    two sizes timed back to back, under one load, rather than a fixed number of seconds. A wall-clock ratio was built and
    withdrawn in PR 2000, red 12 times in 25 on a shared Linux core; this is not that instrument.

    The MINIMUM over samples, the statistic load inflates least. The coarse tick can read a sample up
    to one tick LOW as well as high, and the floor is what caps that error at about 8%."""
    best = float("inf")
    for _ in range(reps):
        calls = 0
        start = time.process_time()
        while True:
            work()
            calls += 1
            spent = time.process_time() - start
            if spent >= CPU_SAMPLE_FLOOR_SECONDS:
                break
        best = min(best, spent / calls)
    return best


def interleaved_thread_cpu(
    arms: dict[str, Callable[[], object]],
    *,
    floor: float = CPU_SAMPLE_FLOOR_SECONDS,
    min_calls: int = 1,
    once: frozenset[str] = frozenset(),
    max_passes: int = 100_000,
) -> dict[str, float]:
    """CPU seconds per call of each arm on the CALLING thread, with the arms' calls interleaved.

    Each pass calls every arm still pending once, in an order drawn from an unseeded generator (the
    rule ``tests/_growth.py`` gives, BACKLOG #3721), and charges each call the thread clock's move
    across it. An arm is pending until it has spent ``floor`` and had ``min_calls`` calls, however
    long one call is, so one load-skewed call cannot set an arm on its own. An arm named in ``once``
    is called once, in the first pass, for an arm whose one call is many ticks long. Past
    ``max_passes`` passes it raises rather than spin, for an arm that accrues no thread CPU, because
    it blocks or hands its work to another thread.

    **Interleaved call by call rather than one block per arm**, so a stretch of load lifts every
    arm alike instead of landing on one arm's block (BACKLOG #3456: in blocks, beside 64 copying
    processes, a filter read 0.73 to 1.31 times a render it costs about one of).

    The thread clock rather than :func:`cpu_seconds`'s process clock, because a thread an earlier
    test left running would otherwise be billed to whichever arm it overlapped; so every arm must
    run synchronously on the calling thread. On Windows it moves in 15.625 ms ticks; a call's charge
    is off by up to one, in either direction, and those errors average across an arm's calls."""
    if floor <= 0 or min_calls < 1 or max_passes < 1:
        raise ValueError(
            f"floor {floor}, min_calls {min_calls} and max_passes {max_passes} must all be positive"
        )
    spent = dict.fromkeys(arms, 0.0)
    calls = dict.fromkeys(arms, 0)

    def pending(name: str) -> bool:
        if name in once:
            return calls[name] == 0
        return spent[name] < floor or calls[name] < min_calls

    order = random.Random()
    passes = 0
    while due := [name for name in arms if pending(name)]:
        passes += 1
        if passes > max_passes:
            raise RuntimeError(
                f"{due} still under {floor} CPU s after {max_passes} passes: an arm that does its "
                "work off the calling thread reads as free here"
            )
        for name in order.sample(due, k=len(due)):
            start = time.thread_time()
            arms[name]()
            spent[name] += time.thread_time() - start
            calls[name] += 1
    return {name: spent[name] / calls[name] for name in arms}


def lockstep_thread_cpu(
    arms: dict[str, Callable[[], object]],
    *,
    spans: dict[str, int] | None = None,
    floor: float = CPU_SAMPLE_FLOOR_SECONDS,
    min_passes: int = 1,
    max_passes: int = 100_000,
    clock: Callable[[], float] = time.thread_time,
    least: dict[str, float] | None = None,
) -> dict[str, float]:
    """CPU seconds per call of each arm on the CALLING thread, every arm sampled in every pass.

    Each pass runs every arm once, in an order drawn from an unseeded generator, and an arm's run
    is ``spans[name]`` calls in a row (1 where ``spans`` names none), timed as one stretch of
    ``clock``. Passes go on until every arm has spent ``floor`` and ``min_passes`` passes have run.
    The result is each arm's time over its calls. Past ``max_passes`` passes it raises rather than
    spin, for an arm that accrues no thread CPU. ``clock`` is a parameter so a test can pin the
    pass arithmetic; every caller times on the default.

    **Every arm in every pass, where :func:`interleaved_thread_cpu` drops an arm once it is done
    (BACKLOG #4899).** There, a dear arm met its floor in a few calls and the cheap arm then ran
    alone: a code review counted 12 of 15 yardstick calls after the last call of the redactor
    window they were set against, so load on the early passes lifted one arm only. A span is how a
    caller makes the stretches alike: a cheap arm repeated until its run costs about what one run
    of the dear arm does samples the same stretch of time, pass by pass.

    The thread clock, for the reasons :func:`interleaved_thread_cpu` gives, and so with the same
    limits: every arm must run synchronously on the calling thread, and on Windows the clock moves
    in 15.625 ms ticks. A run is timed whole, so its charge is off by about a tick, or a few where
    the thread is preempted, however many calls it holds.

    ``least``, where a caller passes a dict, is filled with each arm's cheapest run over its span:
    the least seconds per call any one pass read. It changes nothing in the result. Tick errors do
    not average out of it as they do out of the result, and a minimum favours a run that read low:
    by about a tick, or by more where the thread was preempted (a code review read one call 2.31
    ticks low). A run shorter than a tick can read 0."""
    if floor <= 0 or min_passes < 1 or max_passes < min_passes:
        raise ValueError(
            f"floor {floor} and min_passes {min_passes} must be positive, and max_passes "
            f"{max_passes} at least min_passes"
        )
    unknown = set(spans or {}) - set(arms)
    if unknown:
        raise ValueError(f"spans name no arm: {sorted(unknown)}")
    span = {name: (spans or {}).get(name, 1) for name in arms}
    if any(count < 1 for count in span.values()):
        raise ValueError(f"every span must be at least 1, not {span}")
    spent = dict.fromkeys(arms, 0.0)
    cheapest = dict.fromkeys(arms, float("inf"))
    order = random.Random()
    passes = 0
    while passes < min_passes or any(spent[name] < floor for name in arms):
        if passes == max_passes:
            under = sorted(name for name in arms if spent[name] < floor)
            raise RuntimeError(
                f"{under} still under {floor} CPU s after {max_passes} passes: an arm that does "
                "its work off the calling thread reads as free here"
            )
        passes += 1
        for name in order.sample(list(arms), k=len(arms)):
            work = arms[name]
            start = clock()
            for _ in range(span[name]):
                work()
            run = clock() - start
            spent[name] += run
            cheapest[name] = min(cheapest[name], run)
    if least is not None:
        least.update({name: cheapest[name] / span[name] for name in arms})
    return {name: spent[name] / (passes * span[name]) for name in arms}
