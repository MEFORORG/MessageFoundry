# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8269 (engine PR 3109 finding 49): ``batchbox._kill_and_reap`` suppressed only
``ProcessLookupError``, so a kill Windows refused with access denied for a child still running
escaped the driver's cleanup as an error. It now reports the child still there, bounded.

The process is a stand-in; no child is spawned.
"""

from __future__ import annotations

import asyncio
from typing import Any, cast

import pytest

import harness.load.connscale.batchbox as bb


class _Child:
    """A process whose kill raises ``refusal`` and whose wait ends when ``exits``."""

    def __init__(self, refusal: BaseException, *, exits: bool) -> None:
        self._refusal = refusal
        self._exits = exits
        self.killed = 0
        self.pid = 4242

    def kill(self) -> None:
        self.killed += 1
        raise self._refusal

    async def wait(self) -> int:
        if not self._exits:
            await asyncio.sleep(3600)
        return 1


@pytest.mark.parametrize("refusal", [ProcessLookupError(), PermissionError(13, "Access is denied")])
async def test_a_refused_kill_of_a_child_that_exits_reaps_it(refusal: BaseException) -> None:
    child = _Child(refusal, exits=True)
    assert await bb._kill_and_reap(cast(Any, child)) is True
    assert child.killed == 1


async def test_a_kill_refused_with_access_denied_is_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Review round 1: suppressed and unlogged, a refused kill of a child that then exits on its own
    # left no trace that the kill itself was refused (CLAUDE.md section 6: never swallow silently).
    child = _Child(PermissionError(13, "Access is denied"), exits=True)
    with caplog.at_level("WARNING", logger=bb.__name__):
        assert await bb._kill_and_reap(cast(Any, child)) is True
    assert any("refused" in r.getMessage() for r in caplog.records), caplog.records


async def test_a_refused_kill_of_a_child_still_running_reports_it_still_there(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bb, "_STOP_GRACE", 0.05)
    child = _Child(PermissionError(13, "Access is denied"), exits=False)
    assert await bb._kill_and_reap(cast(Any, child)) is False
