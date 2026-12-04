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
#: RUN_TIMEOUT_S fails through ``pytest.fail`` instead, see run_harness), so a stall that lands after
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
#: harness fixture, which -k or another --dist mode can change, so each node test in a module with
#: such a fixture carries the timeout mark, through NODE_MARKS or ``needs_node``. Under the CI tiers' per-test --timeout, which today sits below it, pytest-timeout's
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


#: Written to stderr, synchronously, once app.js has been read and compiled and just before it runs.
#: The prelude below wraps ``vm.runInContext``, which every harness here loads app.js through, so the
#: harness sources stay as they are. A run killed at its bound with this in its captured stderr had
#: node running app.js or the steps, so the time went there: a hang. A run killed without it never
#: got that far -- node starting, or the first read or compile of a script file, all of which the
#: cold-start comment above names as candidates -- so it is the cold-start signature.
STARTED_MARKER = "mf-node-harness-started"
_PRELUDE_JS = (
    'const mfVm = require("vm");\n'
    "mfVm.runInContext = (code, context, options) => {\n"
    "  const script = new mfVm.Script(code, options);\n"
    f'  require("fs").writeSync(2, "{STARTED_MARKER}\\n");\n'
    "  return script.runInContext(context);\n"
    "};\n"
)

#: Harness path -> why its module's later runs fail at once. A run killed at its bound with the
#: marker in its stderr is a hang in app.js or a harness step, and every later run would likely only
#: wait out the same bound: one test per RUN_TIMEOUT_S, which over a module of node tests reaches the
#: step's wall-clock cap before any test fails by name. The breaker makes the rest fail fast, naming
#: the timeout that tripped it. A run killed WITHOUT the marker fails only its own test: a stall in
#: node itself says nothing about the next launch.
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


#: How much of node's stderr a failure or warning quotes. Node puts the error and the app.js frames
#: at the HEAD and its own loader frames at the tail, so a longer stderr keeps its head and only the
#: last few lines past this. An app.js ReferenceError under the prelude measured about 890 characters.
STDERR_KEPT = 2000


def _node_stderr(stderr: str) -> str:
    # What node itself wrote: the marker is the helper's, not the harness's or app.js's.
    text = stderr.replace(STARTED_MARKER + "\n", "").strip()
    if len(text) <= STDERR_KEPT:
        return text
    return f"{text[: STDERR_KEPT - 300]} [...] {text[-300:]}"


def _timed_out(what: str, exc: subprocess.TimeoutExpired) -> tuple[bool, str]:
    """Whether node was running app.js when ``exc`` killed it, and a reason naming which."""
    stderr = _captured(exc.stderr)
    hung = STARTED_MARKER in stderr
    where = (
        "node was running app.js or the harness steps, so they hung"
        if hung
        else "node never reached app.js: the cold-start signature"
    )
    return hung, f"{what} timed out at {exc.timeout} s; {where}; stderr: {_node_stderr(stderr)!r}"


def run_harness(harness: Path, *args: str) -> str:
    """Run ``harness`` over the real app.js with ``args`` and return its last stdout line.

    A run killed at RUN_TIMEOUT_S fails. If node was running app.js by then, it also trips the
    module's breaker, so its later runs fail at once rather than each waiting out the same bound.
    """
    if harness in _TRIPPED:
        pytest.fail(
            f"not launched: an earlier run in this module tripped the breaker: {_TRIPPED[harness]}"
        )
    started = time.monotonic()
    try:
        proc = _launch(harness, args, RUN_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        hung, reason = _timed_out("a harness run", exc)
        if hung:
            _TRIPPED[harness] = reason
        pytest.fail(reason)
    elapsed = time.monotonic() - started
    if elapsed > RUN_WARN_S:
        warnings.warn(
            f"node harness run took {elapsed:.1f} s, exit {proc.returncode}", stacklevel=2
        )
    if proc.returncode != 0:
        pytest.fail(f"node exited {proc.returncode}: {_node_stderr(proc.stderr)}")
    if STARTED_MARKER not in proc.stderr:
        # The hang classifier rests on this marker. A harness that stopped loading app.js through
        # vm.runInContext would read every later hang as a cold start, so it fails here instead.
        pytest.fail(
            "node ran the harness without loading app.js through vm.runInContext: no started "
            "marker in its stderr, so a hang could not be told from a cold start: "
            f"{_node_stderr(proc.stderr)!r}"
        )
    lines = proc.stdout.strip().splitlines()
    if not lines:
        pytest.fail(f"node exited 0 with no output: {_node_stderr(proc.stderr)}")
    return lines[-1]


def write_and_warm(directory: Path, source: str, *args: str) -> Path:
    """Write the harness ``source`` and pay the first-launch cost on it, outside the run bound.

    Pass the argv shape the tests use, so whatever the cold cost is, this run pays it. It FAILS SOFT
    on node itself: a cold-start timeout, a launch failure or a non-zero exit only warns, and each
    test then runs under its own RUN_TIMEOUT_S, so a real app.js fault still fails the tests by name.
    A timeout once node was running app.js is not a cold start, so it trips the breaker and every
    test fails at once, naming it. It warns past COLD_START_WARN_S too, so the next stall leaves a
    measurement, and the warning says which of those it was, with the stderr node wrote.
    """
    path = directory / "harness.js"
    path.write_text(_PRELUDE_JS + source, encoding="utf-8")
    succeeded = False
    started = time.monotonic()
    try:
        proc = _launch(path, args, COLD_START_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        hung, outcome = _timed_out("the warm-up", exc)
        if hung:
            _TRIPPED[path] = outcome
    except (subprocess.SubprocessError, OSError) as exc:
        outcome = f"launch failed: {exc!r}"
    else:
        stderr = _node_stderr(proc.stderr)
        if proc.returncode != 0:
            outcome = f"exit {proc.returncode}; stderr: {stderr!r}"
        else:
            succeeded = True
            outcome = "slow success" + (f"; stderr: {stderr!r}" if stderr else "")
    elapsed = time.monotonic() - started
    if not succeeded or elapsed > COLD_START_WARN_S:
        warnings.warn(f"node warm-up ended after {elapsed:.1f} s: {outcome}", stacklevel=2)
    return path
