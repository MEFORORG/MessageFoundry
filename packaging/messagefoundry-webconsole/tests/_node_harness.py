# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Run the REAL ``static/app.js`` under Node, for the suite's fake-DOM harness tests.

A sibling helper module rather than fixtures in ``conftest.py`` (the pattern ``_ui_clients.py``
uses here). ``test_ui_ws_reconnect.py`` and ``test_ui_flag_read_failed.py`` each load app.js under
their own harness script; both launch node the same way and pay the same first-launch cost, so the
bounds and the warm-up that absorbs that cost live here once.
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

#: The bound on ONE harness run, which is what catches a hang in app.js. Neither harness can loop on
#: its own: ``setInterval`` is a no-op, ``fetch`` never resolves, and a ``setTimeout`` either does
#: nothing or only pushes onto a list the scenario drains. So once the cold start below is paid, a
#: run that outlives this bound is app.js looping -- synchronously or through a microtask chain, the
#: hang these files must still fail on -- or node itself stalling again, which this bound cannot tell
#: apart. Measured on a 32-core Windows 11 box with node 24 (2026-12-03): 200 warm runs of the
#: flag-read harness took median 0.23 s, p99 1.1 s, max 1.4 s; 150 runs under 48 busy-loop
#: processes took median 0.51 s, p99 2.3 s, max 2.4 s. The bound is 25 times that worst case.
RUN_TIMEOUT_S = 60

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

#: The cold start is charged to the setup of whichever node test first asks for its module's
#: harness fixture, which -k or another --dist mode can change, so every node test carries the
#: timeout mark. Under the CI tiers' per-test --timeout, which today sits below it, pytest-timeout's
#: thread method would kill the worker before the cold-start bound fires. One cold start plus one run, plus 60 s of slack,
#: lets each subprocess bound fire first. (func_only=True would keep the call bound tight but leave
#: fixture setup with no watchdog at all.) A cold start past the step's faulthandler_timeout writes a
#: stack dump to the log; the dump does not end the run.
NODE_MARKS = [
    pytest.mark.skipif(NODE is None, reason="node is not installed"),
    pytest.mark.timeout(COLD_START_TIMEOUT_S + RUN_TIMEOUT_S + 60),
]


def needs_node[F: Callable[..., object]](test: F) -> F:
    """Apply NODE_MARKS to one test, for a module whose other tests do not start node."""
    for mark in NODE_MARKS:
        test = mark(test)
    return test


def _launch(
    harness: Path, args: tuple[str, ...], timeout: float
) -> subprocess.CompletedProcess[str]:
    # One launch shape for the warm-up and the runs, so the warm-up pays the cost the runs would.
    assert NODE is not None
    return subprocess.run(
        [NODE, str(harness), str(APP_JS), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def run_harness(harness: Path, *args: str) -> str:
    """Run ``harness`` over the real app.js with ``args`` and return its last stdout line.

    A run that passes but takes longer than COLD_START_WARN_S warns with its time, so a stall that
    lands after the warm-up -- the case the first-launch inference above cannot cover -- leaves a
    measurement even when it stays inside the bound.
    """
    started = time.monotonic()
    proc = _launch(harness, args, RUN_TIMEOUT_S)
    elapsed = time.monotonic() - started
    if elapsed > COLD_START_WARN_S:
        warnings.warn(f"node harness run took {elapsed:.1f} s", stacklevel=2)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip().splitlines()[-1]


def write_and_warm(directory: Path, source: str, *args: str) -> Path:
    """Write the harness ``source`` and pay the first-launch cost on it, outside the run bound.

    Pass the argv shape the tests use, so whatever the cold cost is, this run pays it. It FAILS SOFT:
    a timeout or a non-zero exit only warns, and each test then runs under its own RUN_TIMEOUT_S, so
    the warm-up can never error the tests by itself and a real app.js fault still fails them by name.
    It also warns with its time past COLD_START_WARN_S, so the next stall leaves a measurement.
    """
    path = directory / "harness.js"
    path.write_text(source, encoding="utf-8")
    started = time.monotonic()
    try:
        proc = _launch(path, args, COLD_START_TIMEOUT_S)
        outcome = "ok" if proc.returncode == 0 else f"exit {proc.returncode}"
    except subprocess.TimeoutExpired:
        outcome = "still running at the bound, killed; the real cost is longer"
    except OSError as exc:
        outcome = f"launch failed: {exc!r}"
    elapsed = time.monotonic() - started
    if outcome != "ok" or elapsed > COLD_START_WARN_S:
        warnings.warn(f"node warm-up ended after {elapsed:.1f} s: {outcome}", stacklevel=2)
    return path
