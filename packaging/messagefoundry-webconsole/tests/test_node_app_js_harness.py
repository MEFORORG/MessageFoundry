# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The controls ``_node_app_js.NodeHarness`` adds run only when CI stalls, so they are pinned here.

Each hang below is a script that loops forever, so it outlives any bound on any machine. No
assertion here needs a run to finish within a time: the only bound a passing run must beat is the
default cold-start one, on a script that prints one line.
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


def test_a_paid_warm_up_gives_the_run_bound_and_a_run_returns_its_last_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: after a warm-up that finished, a run gets the run bound, a clean run returns
    its last line, and a run that throws fails by name with node's stderr."""
    monkeypatch.setattr(_node_app_js, "RUN_TIMEOUT_S", 1)
    harness = NodeHarness(tmp_path / "harness.js", _SCRIPT, "print")
    assert harness.run("print") == "ran print"
    with pytest.raises(pytest.fail.Exception, match="(?s)node exited 1.*boom from the harness"):
        harness.run("throw")
    with pytest.raises(pytest.fail.Exception, match="outlived its 1 s bound"):
        harness.run("loop")
