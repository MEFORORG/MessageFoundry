# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The node helper's timeout handling: the started marker, the breaker, and what a kill captured.

``_node_harness.py`` only runs these paths when a node run hits its bound, which a green run never
does, so they are pinned here with the bounds cut to a few seconds and a harness that hangs on
purpose. The harness takes a mode: ``hang-before`` loops before app.js is loaded, as a cold start
would look; ``hang-after`` loops once app.js is running, as an app.js hang would; ``bad-js`` hands
``vm.runInContext`` code that does not compile; anything else prints ``ok``. It loads a stand-in
script rather than the real app.js, which needs a fake DOM, through the same ``vm.runInContext``
the real harnesses use.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import _node_harness
import pytest
from _node_harness import NODE

pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")

_HARNESS = r"""
const vm = require("vm");
const mode = process.argv[3];
if (mode === "hang-before") { for (;;) {} }
vm.runInContext(mode === "bad-js" ? "(" : "var loaded = 1;", vm.createContext({}));
if (mode === "hang-after") { for (;;) {} }
console.log("ok");
"""

#: Long enough for a warm node to start and load on a loaded runner (measured worst case 2.4 s),
#: short enough that the hanging cases stay quick.
_BOUND_S = 5


@pytest.fixture
def harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    _bounded(monkeypatch)
    monkeypatch.setattr(_node_harness, "RUN_TIMEOUT_S", _BOUND_S)
    return _node_harness.write_and_warm(tmp_path, _HARNESS, "ok")


def _bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    # A breaker of this test's own, so a trip here never reaches another test's harness.
    monkeypatch.setattr(_node_harness, "_TRIPPED", {})
    monkeypatch.setattr(_node_harness, "COLD_START_TIMEOUT_S", _BOUND_S)


def _fails(harness: Path, mode: str) -> str:
    with pytest.raises(pytest.fail.Exception) as raised:
        _node_harness.run_harness(harness, mode)
    return str(raised.value)


def test_a_run_that_completes_returns_its_line(harness: Path) -> None:
    assert _node_harness.run_harness(harness, "ok") == "ok"


def test_a_hang_inside_app_js_trips_the_breaker(harness: Path) -> None:
    """RED when the breaker never trips: every later run would wait out its own bound."""
    reason = _fails(harness, "hang-after")
    assert "node was running app.js or the harness steps" in reason
    assert harness in _node_harness._TRIPPED
    later = _fails(harness, "ok")
    assert later.startswith("not launched: an earlier run in this module tripped the breaker")


def test_a_hang_before_app_js_fails_only_its_own_test(harness: Path) -> None:
    """RED when a cold-start signature trips the breaker: one node stall fails the whole module."""
    reason = _fails(harness, "hang-before")
    assert "node never reached app.js: the cold-start signature" in reason
    assert harness not in _node_harness._TRIPPED
    assert _node_harness.run_harness(harness, "ok") == "ok"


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


def test_a_warm_up_that_hangs_in_app_js_trips_the_breaker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bounded(monkeypatch)
    with pytest.warns(UserWarning, match="node was running app.js"):
        path = _node_harness.write_and_warm(tmp_path, _HARNESS, "hang-after")
    assert path in _node_harness._TRIPPED


def test_a_warm_up_that_stalls_before_app_js_only_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when the warm-up trips on a cold start: the stall it exists to absorb would then fail
    every test in the module."""
    _bounded(monkeypatch)
    with pytest.warns(UserWarning, match="cold-start signature"):
        path = _node_harness.write_and_warm(tmp_path, _HARNESS, "hang-before")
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
    Windows as str, and a missed marker would read an app.js hang as a cold start."""
    exc = subprocess.TimeoutExpired(["node"], _BOUND_S, stderr=captured)
    hung, reason = _node_harness._timed_out("a run", exc)
    assert hung, reason
    assert _node_harness._captured(None) == ""
