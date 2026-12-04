# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The node helper's timeout handling: the started marker, the breaker, and what a kill captured.

``_node_harness.py`` only runs these paths when a node run hits its bound, which a green run never
does. The breaker and the warm-up's outcomes are pure Python over a ``TimeoutExpired``, so those
tests swap ``_launch`` for one that raises it with a chosen stderr, and never start node. Node runs
only where node's own behaviour is the point: where the prelude writes the marker, what a real kill
captures, and what node puts in stderr. Those runs use a stand-in for app.js, which needs a fake
DOM, loaded through the same ``vm.runInContext`` the real harnesses use. The harness takes a mode:
``bad-js`` hands ``vm.runInContext`` code that does not compile; ``throw`` runs code that throws a
ReferenceError; ``deep-throw`` throws it under a stack long enough that stderr passes
``STDERR_KEPT``; ``hang-in-vm`` blocks inside the vm code, without spinning a CPU; ``no-load`` never
calls ``vm.runInContext``; anything else prints ``ok``.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

import _node_harness
import pytest
from _node_harness import STARTED_MARKER, needs_node

_HARNESS = r"""
const vm = require("vm");
const mode = process.argv[3];
const code = {
  "bad-js": "(",
  throw: "missingName;",
  // 150 distinct frames, since node collapses repeated ones.
  "deep-throw": "Error.stackTraceLimit = 200;\n" + Array.from({ length: 150 }, (_, i) =>
    `function f${i}() { ${i === 149 ? "missingName;" : `f${i + 1}();`} }`).join("\n") + "\nf0();",
  "hang-in-vm": "Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);",
}[mode] ?? "var loaded = 1;";
if (mode !== "no-load") vm.runInContext(code, vm.createContext({}));
console.log("ok");
"""

#: The bound on a real node run here. It is the wait the one real hang costs, so it is kept well
#: above the worst warm launch measured under load (about 4 s for a bare node on a saturated box),
#: and the hang blocks rather than spins, so it adds no CPU load while it waits.
_BOUND_S = 30


@pytest.fixture(autouse=True)
def _own_breaker(monkeypatch: pytest.MonkeyPatch) -> None:
    # A breaker of this test's own, so a trip here never reaches another test.
    monkeypatch.setattr(_node_harness, "_TRIPPED", {})


# -- pure Python: the breaker and the warm-up over a chosen TimeoutExpired ------------------------


def _killed(stderr: str | bytes | None) -> Callable[..., object]:
    calls: list[object] = []

    def launch(*args: object) -> object:
        calls.append(args)
        raise subprocess.TimeoutExpired(["node"], 1, stderr=stderr)

    launch.calls = calls  # type: ignore[attr-defined]
    return launch


def _fail_reason(harness: Path) -> str:
    with pytest.raises(pytest.fail.Exception) as raised:
        _node_harness.run_harness(harness, "ok")
    return str(raised.value)


def test_a_run_killed_after_the_marker_trips_the_breaker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when the breaker never trips: every later run would wait out its own bound."""
    launch = _killed(f"{STARTED_MARKER}\n")
    monkeypatch.setattr(_node_harness, "_launch", launch)
    harness = tmp_path / "harness.js"
    assert "node was running app.js or the harness steps" in _fail_reason(harness)
    assert harness in _node_harness._TRIPPED
    later = _fail_reason(harness)
    assert later.startswith("not launched: an earlier run in this module tripped the breaker")
    assert len(launch.calls) == 1  # type: ignore[attr-defined]


@pytest.mark.parametrize("stderr", [b"", "", None, "node: some startup noise\n"])
def test_a_run_killed_before_the_marker_fails_only_its_own_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stderr: str | bytes | None
) -> None:
    """RED when a cold-start signature trips the breaker: one node stall fails the whole module."""
    launch = _killed(stderr)
    monkeypatch.setattr(_node_harness, "_launch", launch)
    harness = tmp_path / "harness.js"
    assert "node never reached app.js: the cold-start signature" in _fail_reason(harness)
    assert harness not in _node_harness._TRIPPED
    _fail_reason(harness)
    assert len(launch.calls) == 2, "the next run launches again"  # type: ignore[attr-defined]


def test_a_warm_up_killed_after_the_marker_trips_the_breaker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_node_harness, "_launch", _killed(f"{STARTED_MARKER}\n".encode()))
    with pytest.warns(UserWarning, match="node was running app.js"):
        path = _node_harness.write_and_warm(tmp_path, "", "ok")
    assert path in _node_harness._TRIPPED


def test_a_warm_up_killed_before_the_marker_only_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when the warm-up trips on a cold start: the stall it exists to absorb would then fail
    every test in the module."""
    monkeypatch.setattr(_node_harness, "_launch", _killed(b""))
    with pytest.warns(UserWarning, match="cold-start signature"):
        path = _node_harness.write_and_warm(tmp_path, "", "ok")
    assert path not in _node_harness._TRIPPED


@pytest.mark.parametrize(
    ("captured", "hung"),
    [
        (f"{STARTED_MARKER}\n".encode(), True),
        (f"{STARTED_MARKER}\n", True),
        (b"", False),
        ("", False),
        (None, False),
        (b"some other output\n", False),
    ],
    ids=["posix-bytes", "windows-str", "posix-empty", "windows-empty", "none", "no-marker"],
)
def test_the_classifier_reads_the_marker_from_either_form_subprocess_returns(
    captured: str | bytes | None, hung: bool
) -> None:
    """RED when one form is not decoded, or when every kill reads as a hang: POSIX hands a killed
    run's partial stderr back as bytes and Windows as str."""
    exc = subprocess.TimeoutExpired(["node"], 1, stderr=captured)
    assert _node_harness._timed_out("a run", exc)[0] is hung


# -- real node: where node's own behaviour is the point --------------------------------------------


@pytest.fixture(scope="module")
def _warmed(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The module's harness, warmed under the real COLD_START_TIMEOUT_S before any run of it."""
    return _node_harness.write_and_warm(tmp_path_factory.mktemp("node_harness"), _HARNESS, "ok")


@pytest.fixture
def harness(_warmed: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(_node_harness, "RUN_TIMEOUT_S", _BOUND_S)
    return _warmed


def _fails(harness: Path, mode: str) -> str:
    with pytest.raises(pytest.fail.Exception) as raised:
        _node_harness.run_harness(harness, mode)
    return str(raised.value)


@needs_node
def test_a_run_that_completes_returns_its_line(harness: Path) -> None:
    assert _node_harness.run_harness(harness, "ok") == "ok"


@needs_node
def test_the_marker_comes_after_app_js_compiles(harness: Path) -> None:
    """RED when the marker is written before the compile: a stall reading or compiling app.js, a
    cold-start candidate, would then read as a hang and trip the breaker."""
    proc = _node_harness._launch(harness, ("bad-js",), _BOUND_S)
    assert "SyntaxError" in proc.stderr
    assert STARTED_MARKER not in proc.stderr


@needs_node
def test_the_marker_comes_before_app_js_runs(harness: Path) -> None:
    """RED when the marker is written after app.js runs: a hang at app.js load would then leave no
    marker, read as a cold start, and never trip the breaker."""
    proc = _node_harness._launch(harness, ("throw",), _BOUND_S)
    assert STARTED_MARKER in proc.stderr
    assert proc.stderr.index(STARTED_MARKER) < proc.stderr.index("ReferenceError")


@needs_node
def test_a_real_kill_inside_app_js_carries_the_marker_and_trips(harness: Path) -> None:
    """What a real kill captures on this platform: the marker the prelude wrote before the vm code
    blocked. It costs one wait of _BOUND_S, with no CPU spent."""
    reason = _fails(harness, "hang-in-vm")
    assert "node was running app.js or the harness steps" in reason
    assert harness in _node_harness._TRIPPED


@needs_node
def test_a_failure_quotes_the_error_node_put_at_the_head_of_stderr(harness: Path) -> None:
    """RED when a failure quotes only the tail: node prints the error first and the frames after,
    so past STDERR_KEPT the tail alone names no error at all."""
    raw = _node_harness._launch(harness, ("deep-throw",), _BOUND_S).stderr
    assert len(raw) > _node_harness.STDERR_KEPT + 1000, len(raw)
    reason = _fails(harness, "deep-throw")
    assert "ReferenceError: missingName is not defined" in reason
    assert " [...] " in reason


@needs_node
def test_a_run_that_never_loads_app_js_fails(harness: Path) -> None:
    """RED when a run with no marker passes: a harness that stopped loading app.js through
    vm.runInContext would then read every later hang as a cold start, and nothing would say so."""
    assert "no started marker" in _fails(harness, "no-load")
