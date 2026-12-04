# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The controls ``_node_app_js.NodeHarness`` adds run only when CI stalls, so they are pinned here.

Each hang below is a script that loops forever, so it outlives any bound on any machine, and a short
bound is patched in only for a run that loops. A run that must finish does so under the default
bounds the real harness tests use, on a script that prints two lines.
"""

from __future__ import annotations

from pathlib import Path

import _node_app_js
import pytest
from _node_app_js import HARNESS_TEST_TIMEOUT_S, NODE, NodeHarness

pytestmark = [
    pytest.mark.skipif(NODE is None, reason="node is not installed"),
    pytest.mark.timeout(HARNESS_TEST_TIMEOUT_S),
]

#: argv[2] is app.js, which these scripts ignore; argv[3] says what to do.
_SCRIPT = r"""
const what = process.argv[3];
if (what === "loop") for (;;) {}
if (what === "throw") throw new Error("boom from the harness");
console.log("first line");
console.log(`ran ${what}`);
"""


def test_a_killed_warm_up_leaves_the_cold_bound_and_a_hang_stops_the_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when a warm-up that was killed hands the next run the short run bound, or when a run
    after a timeout launches node again instead of failing at once."""
    monkeypatch.setattr(_node_app_js, "COLD_START_TIMEOUT_S", 2)
    monkeypatch.setattr(_node_app_js, "RUN_TIMEOUT_S", 1)
    with pytest.warns(UserWarning, match="still running at the bound"):
        harness = NodeHarness(tmp_path / "harness.js", _SCRIPT, "loop")
    with pytest.raises(pytest.fail.Exception, match="outlived its 2 s bound"):
        harness.run("loop")
    with pytest.raises(pytest.fail.Exception, match="^not run: the harness run loop outlived"):
        harness.run("print")


def test_a_run_that_finished_after_a_killed_warm_up_drops_to_the_run_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when the cold bound outlives the first run that finished: every later hang would then
    wait the cold bound rather than the run bound."""
    cold_start = _node_app_js.COLD_START_TIMEOUT_S
    monkeypatch.setattr(_node_app_js, "COLD_START_TIMEOUT_S", 1)
    with pytest.warns(UserWarning, match="still running at the bound"):
        harness = NodeHarness(tmp_path / "harness.js", _SCRIPT, "loop")
    monkeypatch.setattr(_node_app_js, "COLD_START_TIMEOUT_S", cold_start)
    assert harness.run("print") == "ran print"
    monkeypatch.setattr(_node_app_js, "RUN_TIMEOUT_S", 1)
    with pytest.raises(pytest.fail.Exception, match="outlived its 1 s bound"):
        harness.run("loop")


def test_a_paid_warm_up_gives_the_first_run_the_run_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when a warm-up that finished still leaves the first run the cold bound."""
    harness = NodeHarness(tmp_path / "harness.js", _SCRIPT, "print")
    monkeypatch.setattr(_node_app_js, "RUN_TIMEOUT_S", 1)
    with pytest.raises(pytest.fail.Exception, match="outlived its 1 s bound"):
        harness.run("loop")


def test_a_run_returns_its_last_line_and_a_throw_fails_by_name(tmp_path: Path) -> None:
    """The control: a clean run returns the line the harness tests parse, and a run that throws
    fails with node's stderr."""
    harness = NodeHarness(tmp_path / "harness.js", _SCRIPT, "print")
    assert harness.run("print") == "ran print"
    with pytest.raises(pytest.fail.Exception, match="(?s)node exited 1.*boom from the harness"):
        harness.run("throw")
