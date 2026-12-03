# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A cancelled ``preflight_shard_config`` kills and reaps its ``messagefoundry check`` child.

The preflight loads the config once in a child process before any engine shard starts. A
supervisor stopped while that child is still loading (a service stop, a Ctrl+C) cancels the
preflight. The child must not outlive it: it would hold the config's imports and whatever they
opened, with nothing left to wait on it.

Deliberately ASCII-only: pytest echoes a failing body to a cp1252 console on Windows.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.pipeline.supervisor import preflight_shard_config


def _slow_config(tmp_path: Path) -> Path:
    """A config dir whose module sleeps on import, so the preflight child is still loading."""
    config = tmp_path / "config"
    config.mkdir()
    (config / "graph.py").write_text("import time\n\ntime.sleep(120)\n", encoding="utf-8")
    return config


async def test_a_cancelled_preflight_kills_and_reaps_its_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _slow_config(tmp_path)
    spawned: list[asyncio.subprocess.Process] = []
    started = asyncio.Event()
    real_exec = asyncio.create_subprocess_exec

    async def _recording_exec(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        process = await real_exec(*args, **kwargs)
        spawned.append(process)
        started.set()
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _recording_exec)
    task = asyncio.create_task(preflight_shard_config(str(config)))
    try:
        await asyncio.wait_for(started.wait(), 30)
        await asyncio.sleep(0.2)  # the preflight is now awaiting the child
        assert not task.done()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(spawned) == 1
        # Reaped: the preflight waited for the killed child before re-raising the cancel.
        assert spawned[0].returncode is not None
    finally:
        for process in spawned:
            if process.returncode is None:
                process.kill()
                await process.wait()
