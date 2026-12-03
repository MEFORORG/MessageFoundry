# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Run the REAL ``static/app.js`` under Node, for the suite's fake-DOM harness tests.

A sibling helper module rather than fixtures in ``conftest.py`` (the pattern ``_ui_clients.py``
uses here). ``test_ui_ws_reconnect.py`` and ``test_ui_flag_read_failed.py`` each load app.js under
their own harness script; both launch node the same way and pay the same first-launch cost, so the
bounds and the warm-up that absorbs that cost live here once.

pytest does not rewrite this module's asserts, so its checks are explicit ``pytest.fail`` calls and
survive ``python -O``.
"""

from __future__ import annotations

import shutil
import subprocess
import time
import warnings
from collections.abc import Callable
from pathlib import Path

import pytest

import messagefoundry_webconsole

APP_JS = Path(messagefoundry_webconsole.__file__).parent / "static" / "app.js"
NODE = shutil.which("node")

#: The bound on ONE harness run, which is what catches a hang in app.js. The harnesses are built so
#: they do not loop on their own -- at least ``setInterval`` is a no-op, ``fetch`` never resolves,
#: and a ``setTimeout`` either does nothing or only pushes onto a list the scenario drains -- so once
#: the cold start below is paid, a run that outlives this bound most likely is app.js looping,
#: synchronously or through a microtask chain, the hang these files must still fail on. It can also
#: be node itself stalling again, which this bound cannot tell apart, or a harness step added later
#: that re-enters. Measured on a 32-core Windows 11 box with node 24 (2026-12-03): 200 warm runs of
#: the flag-read harness took median 0.23 s, p99 1.1 s, max 1.4 s; 150 runs under 48 busy-loop
#: processes took median 0.51 s, p99 2.3 s, max 2.4 s. The bound is 25 times that worst case.
RUN_TIMEOUT_S = 60

#: A run that ends after longer than this warns with its time, pass or fail (one killed at
#: RUN_TIMEOUT_S fails with TimeoutExpired instead), so a stall that lands after
#: the warm-up -- the case the first-launch inference below cannot cover -- leaves a measurement
#: even when it stays inside RUN_TIMEOUT_S. About four times the loaded worst case measured above.
RUN_WARN_S = 10

#: The bound on a module's FIRST harness run, kept apart from the run bound above. On windows-2025
#: under xdist a node launch has stalled past 60 s: run 41141529043 lost the first of
#: ``test_ui_ws_reconnect.py``'s launches and run 41490064678 its first two, and run 47190241685 lost
#: the first launch of ``test_ui_flag_read_failed.py``, which then had no warm-up; every later launch
#: in those jobs, the same harness over the same app.js, passed. So the cost reads as a first-launch
#: one -- an inference, since the logs carry no per-launch timing, and it may be node.exe or the first
#: read of the script files, so the warm-up runs the real harness over the real app.js. Concurrent
#: load, the cause BACKLOG #1304 measured for pwsh launches, is not ruled out. If one stall spanned
#: both of run 41490064678's killed launches, it ran over 120 s and under about 180 s; that is an
#: inference too. In 20 windows web console jobs read on 2026-12-03 the warm-up never ran past
#: COLD_START_WARN_S, so the stall is rare and not reproduced locally.
COLD_START_TIMEOUT_S = 180
COLD_START_WARN_S = 10

#: The most harness runs any one node test makes. Some flag-read tests run twice: the state before
#: their last click, then after it.
MAX_RUNS_PER_TEST = 2

#: The cold start is charged to the setup of whichever node test first asks for its module's
#: harness fixture, which -k or another --dist mode can change, so every node test carries the
#: timeout mark. Under the CI tiers' per-test --timeout, which today sits below it, pytest-timeout's
#: thread method would kill the worker before the cold-start bound fires. One cold start plus the
#: most runs a test makes, plus 60 s of slack, lets each subprocess bound fire first. The cost: a
#: node test that does not pay the cold start is watched at this bound too, not the leg's; each of
#: its runs is still held to RUN_TIMEOUT_S. (func_only=True would keep the call bound tight but
#: leave fixture setup with no watchdog at all.) A cold start past the step's faulthandler_timeout
#: writes a stack dump to the log; the dump does not end the run. A tuple, so a module's
#: ``pytestmark`` built from it cannot change it for another module.
NODE_MARKS = (
    pytest.mark.skipif(NODE is None, reason="node is not installed"),
    pytest.mark.timeout(COLD_START_TIMEOUT_S + MAX_RUNS_PER_TEST * RUN_TIMEOUT_S + 60),
)


def needs_node[F: Callable[..., object]](test: F) -> F:
    """Apply NODE_MARKS to one test, for a module whose other tests do not start node."""
    for mark in NODE_MARKS:
        test = mark(test)
    return test


#: Written to stderr, synchronously, by the first line of every harness this module writes, before
#: the harness reads app.js. A run killed at its bound with this in its captured stderr had node
#: running the script, so the time went to the harness or app.js, not to node starting. A run killed
#: without it never got that far: the cold-start signature.
STARTED_MARKER = "mf-node-harness-started"
_MARKER_JS = f'require("fs").writeSync(2, "{STARTED_MARKER}\\n");\n'

#: Harness path -> why its module's later runs fail at once. Once a run in a module hits its bound
#: past the cold start, a hang in app.js is the likely cause, and every later run would only wait out
#: the same bound: one test per RUN_TIMEOUT_S, which over a module of node tests reaches the step's
#: wall-clock cap before any test fails by name. The breaker makes the rest fail fast, naming the
#: timeout that tripped it.
_TRIPPED: dict[Path, str] = {}


def _launch(
    harness: Path, args: tuple[str, ...], timeout: float
) -> subprocess.CompletedProcess[str]:
    # One launch shape for the warm-up and the runs, so the warm-up pays the cost the runs would.
    # Node writes UTF-8; decoding it as the Windows locale codec could raise on a stack trace.
    if NODE is None:
        pytest.fail("node is not installed; a node test reached the launcher without its skip mark")
    return subprocess.run(
        [NODE, str(harness), str(APP_JS), *args],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _captured(output: str | bytes | None) -> str:
    # subprocess.run hands a timed-out run's output back decoded on Windows (it collects the rest
    # after the kill), but as the raw bytes read so far on POSIX.
    if isinstance(output, bytes):
        return output.decode("utf-8", errors="replace")
    return output or ""


def _timeout_reason(what: str, exc: subprocess.TimeoutExpired) -> str:
    stderr = _captured(exc.stderr)
    started = STARTED_MARKER in stderr
    where = (
        "node was running the harness, so app.js or the harness hung"
        if started
        else "node never started the harness: the cold-start signature"
    )
    return f"{what} timed out at {exc.timeout} s; {where}; stderr: {stderr[-500:]!r}"


def run_harness(harness: Path, *args: str) -> str:
    """Run ``harness`` over the real app.js with ``args`` and return its last stdout line.

    A run killed at RUN_TIMEOUT_S fails, and trips the module's breaker, so its later runs fail at
    once rather than each waiting out the same bound.
    """
    if harness in _TRIPPED:
        pytest.fail(
            f"not launched: an earlier run in this module tripped the breaker: {_TRIPPED[harness]}"
        )
    started = time.monotonic()
    try:
        proc = _launch(harness, args, RUN_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        _TRIPPED[harness] = _timeout_reason("a harness run", exc)
        pytest.fail(_TRIPPED[harness])
    elapsed = time.monotonic() - started
    if elapsed > RUN_WARN_S:
        warnings.warn(
            f"node harness run took {elapsed:.1f} s, exit {proc.returncode}", stacklevel=2
        )
    if proc.returncode != 0:
        pytest.fail(f"node exited {proc.returncode}: {proc.stderr}")
    lines = proc.stdout.strip().splitlines()
    if not lines:
        pytest.fail(f"node exited 0 with no output: {proc.stderr}")
    return lines[-1]


def write_and_warm(directory: Path, source: str, *args: str) -> Path:
    """Write the harness ``source`` and pay the first-launch cost on it, outside the run bound.

    Pass the argv shape the tests use, so whatever the cold cost is, this run pays it. It FAILS SOFT
    on node itself: a cold-start timeout, a launch failure or a non-zero exit only warns, and each
    test then runs under its own RUN_TIMEOUT_S, so a real app.js fault still fails the tests by name.
    A timeout AFTER node started the harness is not a cold start, so it trips the breaker and every
    test fails at once, naming it. It warns past COLD_START_WARN_S too, so the next stall leaves a
    measurement, and the warning says which of those it was, with the stderr node wrote.
    """
    path = directory / "harness.js"
    path.write_text(_MARKER_JS + source, encoding="utf-8")
    _TRIPPED.pop(path, None)
    succeeded = False
    started = time.monotonic()
    try:
        proc = _launch(path, args, COLD_START_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        outcome = _timeout_reason("the warm-up", exc)
        if STARTED_MARKER in _captured(exc.stderr):
            _TRIPPED[path] = outcome
    except (subprocess.SubprocessError, OSError) as exc:
        outcome = f"launch failed: {exc!r}"
    else:
        stderr = proc.stderr.replace(STARTED_MARKER, "").strip()
        if proc.returncode != 0:
            outcome = f"exit {proc.returncode}; stderr: {stderr[-500:]!r}"
        else:
            succeeded = True
            outcome = "slow success" + (f"; stderr: {stderr[-500:]!r}" if stderr else "")
    elapsed = time.monotonic() - started
    if not succeeded or elapsed > COLD_START_WARN_S:
        warnings.warn(f"node warm-up ended after {elapsed:.1f} s: {outcome}", stacklevel=2)
    return path
