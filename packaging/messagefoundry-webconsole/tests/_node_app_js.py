# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Launching Node for the tests that run the REAL ``static/app.js`` under a fake DOM.

``test_ui_ws_reconnect.py`` and ``test_ui_flag_read_failed.py`` each write a harness script and run
it once per scenario. Neither harness can loop on its own: timers are stubbed or queued, and
``fetch`` never resolves. So once node has started, a run that outlives the run bound below is
app.js looping, or node itself stalling again, which that bound cannot tell apart. Locally a run
takes about 0.05 s.
"""

from __future__ import annotations

import shutil
import subprocess
import time
import warnings
from pathlib import Path

import pytest

import messagefoundry_webconsole

APP_JS = Path(messagefoundry_webconsole.__file__).parent / "static" / "app.js"
NODE = shutil.which("node")

#: The bound on ONE harness run, which is what catches a hang in app.js.
RUN_TIMEOUT_S = 60

#: The bound on a module's FIRST harness run, kept apart from the run bound above. On windows-2025
#: under xdist the first node launch of a module has stalled past 60 s: run 41141529043 lost the
#: first of ``test_ui_ws_reconnect.py``'s four launches, run 41490064678 the first two, and run
#: 47190241685 the first launch of ``test_ui_flag_read_failed.py``, while every later launch in
#: those jobs, the same harness over the same app.js, passed. So the cost reads as a first-launch
#: one -- an inference, since the logs carry no per-launch timing, and it may be node.exe or the
#: first read of the script files, so the warm-up runs the real harness over the real app.js.
#: Concurrent load, the cause BACKLOG #1304 measured for pwsh launches, is not ruled out; there the
#: launch never returned, here the later launches did. If one stall spanned both of run
#: 41490064678's killed launches, it ran over 120 s and under about 180 s; that is an inference too.
COLD_START_TIMEOUT_S = 180
COLD_START_WARN_S = 10

#: The per-test pytest-timeout a test that runs the harness must carry. The cold start is charged
#: to the setup of whichever test first asks for the module's fixture, which -k or another --dist
#: mode can change, so every such test carries it. Under the CI tiers' per-test --timeout, which
#: sits below this, pytest-timeout's thread method would kill the worker before the cold-start
#: bound fires. The worst case for one test is a warm-up killed at its bound, the first run under
#: the cold bound again (``NodeHarness.run`` says why), and one more run, since a test launches the
#: harness at most twice; 60 s of slack lets each subprocess bound fire first. (func_only=True would
#: keep the call bound tight but leave fixture setup with no watchdog at all.) A cold start past the
#: step's faulthandler_timeout writes a stack dump to the log; the dump does not end the run.
HARNESS_TEST_TIMEOUT_S = 2 * COLD_START_TIMEOUT_S + RUN_TIMEOUT_S + 60


class NodeHarness:
    """A harness script written once per module, warmed, then run once per scenario."""

    def __init__(self, path: Path, harness: str, *warm_args: str) -> None:
        if NODE is None:
            pytest.fail("node is not installed; mark the test skipif(NODE is None)", pytrace=False)
        self._node = NODE
        path.write_text(harness, encoding="utf-8")
        self.path = path
        #: The arguments of the first run that outlived its bound, once one has.
        self.hung: str | None = None
        #: True until a launch has finished inside its bound: the next run then gets the cold bound.
        #: The bound itself is read at launch, so a test can patch either one between runs.
        self._cold = not self._warm(warm_args)

    def _launch(self, args: tuple[str, ...], timeout: float) -> subprocess.CompletedProcess[str]:
        # Node writes UTF-8; the locale default on a Windows runner is cp1252, which cannot decode
        # every byte a JS stack trace may quote from app.js.
        return subprocess.run(
            [self._node, str(self.path), str(APP_JS), *args],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def _warm(self, args: tuple[str, ...]) -> bool:
        """Pay node's first-launch cost outside the run bound, and say whether it was paid.

        ``args`` take the same shape every test uses, so whatever the cold cost is, this run pays
        it. The warm-up FAILS SOFT: a timeout, a launch failure or a non-zero exit only warns, so it
        can never error the tests by itself, and a real app.js fault still fails the tests by name.
        It also warns with its time past ``COLD_START_WARN_S``, so the next occurrence leaves a
        measurement. A launch that finished, whatever its exit, has paid the cold cost."""
        started = time.monotonic()
        paid = False
        try:
            proc = self._launch(args, COLD_START_TIMEOUT_S)
            paid = True
            outcome = (
                "ok" if proc.returncode == 0 else f"exit {proc.returncode}: {proc.stderr[-500:]}"
            )
        except subprocess.TimeoutExpired:
            outcome = "still running at the bound, killed: a node stall or an app.js hang at load"
        except OSError as exc:
            outcome = f"launch failed: {exc!r}"
        elapsed = time.monotonic() - started
        if outcome != "ok" or elapsed > COLD_START_WARN_S:
            warnings.warn(f"node warm-up ended after {elapsed:.1f} s: {outcome}", stacklevel=3)
        return paid

    def run(self, *args: str) -> str:
        """Run one scenario and return the last line it printed.

        A warm-up killed at its bound has not paid the cold cost, so the first run after it gets
        the cold bound too. Once a run outlives its bound, every later run in the module fails at
        once, by name, instead of waiting out a bound of its own: a hang in app.js would otherwise
        cost each remaining test the full bound, far past the CI step's cap. The bound cannot tell
        an app.js loop from node stalling again, so a stall then fails the rest of the module too,
        and only the run that timed out has evidence of either."""
        if self.hung is not None:
            pytest.fail(
                f"not run: the harness run {self.hung} outlived its bound earlier in this module; "
                "app.js may hang, or node stalled, and the bound cannot tell which",
                pytrace=False,
            )
        try:
            proc = self._launch(args, COLD_START_TIMEOUT_S if self._cold else RUN_TIMEOUT_S)
        except subprocess.TimeoutExpired as exc:
            self.hung = " ".join(args)
            # Partial output can arrive undecoded, depending on where the timeout fired.
            stderr = exc.stderr or ""
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            pytest.fail(
                f"the harness run {self.hung} outlived its {exc.timeout} s bound and was killed; "
                f"app.js may hang, or node stalled. Its stderr so far:\n{stderr}",
                pytrace=False,
            )
        self._cold = False
        if proc.returncode != 0:
            pytest.fail(f"node exited {proc.returncode}:\n{proc.stderr}", pytrace=False)
        lines = proc.stdout.strip().splitlines()
        if not lines:
            pytest.fail(f"node printed nothing:\n{proc.stderr}", pytrace=False)
        return lines[-1]
