# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The node helper's timeout handling: the started marker, the breaker, and what a kill captured.

``_node_harness.py`` only runs these paths when a node run hits its bound, which a green run never
does, so they are pinned here with the bounds cut to a few seconds and a harness that hangs on
purpose. The harness takes a mode: ``hang-before`` loops before app.js is loaded, as a cold start
would look; ``hang-after`` loops once app.js is running, as an app.js hang would; ``bad-js`` hands
``vm.runInContext`` code that does not compile; ``throw`` runs code that throws a ReferenceError a
few frames deep; ``no-load`` never calls ``vm.runInContext``; anything else prints ``ok``. It loads a
stand-in script rather than the real app.js, which needs a fake DOM, through the same
``vm.runInContext`` the real harnesses use.

The cut bounds apply only once the module's harness has been warmed under the REAL cold-start
bound, so this file is no more exposed to node's first-launch stall than the files it guards.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import _node_harness
import pytest
from _node_harness import needs_node

_HARNESS = r"""
const vm = require("vm");
const mode = process.argv[3];
if (mode === "hang-before") { for (;;) {} }
const code = {
  "bad-js": "(",
  throw: "function a() { missingName; } function b() { a(); } function c() { b(); } c();",
}[mode] ?? "var loaded = 1;";
if (mode !== "no-load") vm.runInContext(code, vm.createContext({}));
if (mode === "hang-after") { for (;;) {} }
console.log("ok");
"""

#: Long enough for a warm node to start and load on a loaded runner (measured worst case 2.4 s),
#: short enough that the hanging cases stay quick.
_BOUND_S = 5


@pytest.fixture(scope="module")
def _warmed(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The module's harness, warmed under the real COLD_START_TIMEOUT_S before any cut bound."""
    return _node_harness.write_and_warm(tmp_path_factory.mktemp("node_harness"), _HARNESS, "ok")


@pytest.fixture
def harness(_warmed: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # A breaker of this test's own, so a trip here never reaches another test.
    monkeypatch.setattr(_node_harness, "_TRIPPED", {})
    monkeypatch.setattr(_node_harness, "RUN_TIMEOUT_S", _BOUND_S)
    monkeypatch.setattr(_node_harness, "COLD_START_TIMEOUT_S", _BOUND_S)
    return _warmed


def _fails(harness: Path, mode: str) -> str:
    with pytest.raises(pytest.fail.Exception) as raised:
        _node_harness.run_harness(harness, mode)
    return str(raised.value)


@needs_node
def test_a_run_that_completes_returns_its_line(harness: Path) -> None:
    assert _node_harness.run_harness(harness, "ok") == "ok"


@needs_node
def test_a_hang_inside_app_js_trips_the_breaker(harness: Path) -> None:
    """RED when the breaker never trips: every later run would wait out its own bound."""
    reason = _fails(harness, "hang-after")
    assert "node was running app.js or the harness steps" in reason
    assert harness in _node_harness._TRIPPED
    later = _fails(harness, "ok")
    assert later.startswith("not launched: an earlier run in this module tripped the breaker")


@needs_node
def test_a_hang_before_app_js_fails_only_its_own_test(harness: Path) -> None:
    """RED when a cold-start signature trips the breaker: one node stall fails the whole module."""
    reason = _fails(harness, "hang-before")
    assert "node never reached app.js: the cold-start signature" in reason
    assert harness not in _node_harness._TRIPPED
    assert _node_harness.run_harness(harness, "ok") == "ok"


@needs_node
def test_the_marker_comes_after_app_js_compiles(harness: Path) -> None:
    """RED when the marker is written before the compile: a stall reading or compiling app.js, a
    cold-start candidate, would then read as a hang and trip the breaker."""
    with pytest.raises(pytest.fail.Exception):
        _node_harness.run_harness(harness, "bad-js")
    proc = _node_harness._launch(harness, ("bad-js",), _BOUND_S)
    assert "SyntaxError" in proc.stderr
    assert _node_harness.STARTED_MARKER not in proc.stderr
    ran = _node_harness._launch(harness, ("ok",), _BOUND_S)
    assert _node_harness.STARTED_MARKER in ran.stderr


@needs_node
def test_a_failure_quotes_the_error_node_put_at_the_head_of_stderr(harness: Path) -> None:
    """RED when a failure quotes only the tail: node prints the error and the app.js frames first
    and its own loader frames last, so the tail alone names no error at all."""
    raw = _node_harness._launch(harness, ("throw",), _BOUND_S).stderr
    assert len(raw) > 500, "the case needs a stderr longer than a tail-only quote keeps"
    reason = _fails(harness, "throw")
    assert "ReferenceError: missingName is not defined" in reason
    assert "evalmachine" in reason


@needs_node
def test_a_run_that_never_loads_app_js_fails(harness: Path) -> None:
    """RED when a run with no marker passes: a harness that stopped loading app.js through
    vm.runInContext would then read every later hang as a cold start, and nothing would say so."""
    reason = _fails(harness, "no-load")
    assert "no started marker" in reason


@needs_node
def test_a_warm_up_that_hangs_in_app_js_trips_the_breaker(harness: Path) -> None:
    with pytest.warns(UserWarning, match="node was running app.js"):
        path = _node_harness.write_and_warm(harness.parent, _HARNESS, "hang-after")
    assert path in _node_harness._TRIPPED


@needs_node
def test_a_warm_up_that_stalls_before_app_js_only_warns(harness: Path) -> None:
    """RED when the warm-up trips on a cold start: the stall it exists to absorb would then fail
    every test in the module."""
    with pytest.warns(UserWarning, match="cold-start signature"):
        path = _node_harness.write_and_warm(harness.parent, _HARNESS, "hang-before")
    assert path not in _node_harness._TRIPPED


@pytest.mark.parametrize(
    "captured",
    [
        (f"{_node_harness.STARTED_MARKER}\n").encode(),
        f"{_node_harness.STARTED_MARKER}\n",
    ],
    ids=["posix-bytes", "windows-str"],
)
def test_a_kill_reads_the_marker_from_either_form_subprocess_returns(
    captured: str | bytes,
) -> None:
    """RED when one form is not decoded: POSIX hands a killed run's partial stderr back as bytes,
    Windows as str, and a missed marker would read an app.js hang as a cold start. No node needed."""
    exc = subprocess.TimeoutExpired(["node"], _BOUND_S, stderr=captured)
    hung, reason = _node_harness._timed_out("a run", exc)
    assert hung, reason


def test_a_kill_with_nothing_captured_reads_as_empty() -> None:
    assert _node_harness._captured(None) == ""
