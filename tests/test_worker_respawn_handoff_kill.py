# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A per-lane worker killed by a ``BaseException`` in the middle of its stage handoff (vault BACKLOG
#4607 closing step 1, per-lane half).

The step asks for a test that kills a worker mid-handoff, and the respawn tests kill it in the
Router, the Handler, the send and the pacing wait, each before the handoff. Here the store's
handoff write itself raises, after the worker has done its stage's work and before the row is
consumed. The replacement re-pends the row the dead task held, so it is delivered first, ahead
of the row after it, without a restart.

These pin behaviour the per-lane recovery already gives; they are coverage for the step, not a
reproduction of a defect.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.pipeline import stage_dispatcher, wiring_runner
from messagefoundry.store import MessageStore
from messagefoundry.store.store import MessageStatus
from tests.test_worker_respawn_recovery import (
    _hl7,
    _Kill,
    _Recorder,
    _registry,
    _settled,
    _started,
    _until,
)


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "handoffkill.db")
    yield s
    await s.close()


@pytest.fixture(autouse=True)
def _fast_backoffs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stage_dispatcher, "_REPEND_RETRY_CAP_SECONDS", 0.05)
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", 0.02)
    monkeypatch.setattr(wiring_runner, "_REPEND_RETRY_CAP_SECONDS", 0.05)


@pytest.mark.parametrize("method", ["route_handoff", "transform_handoff"])
async def test_a_worker_killed_in_its_handoff_recovers_its_row_in_fifo_order(
    tmp_path: Path, store: MessageStore, monkeypatch: pytest.MonkeyPatch, method: str
) -> None:
    """KILL then OK on one lane. The first ``method`` call for KILL raises a ``BaseException``
    before it writes, killing the router worker (``route_handoff``) or the transform worker
    (``transform_handoff``). KILL is delivered, then OK, with no restart."""
    recorder = _Recorder()
    runner = await _started(_registry(tmp_path), store, recorder)
    real = getattr(store, method)
    killed: list[str] = []

    async def kill_once(*args: Any, **kwargs: Any) -> Any:
        # The lane is FIFO and KILL is enqueued first, so the first call is KILL's.
        if not killed:
            killed.append(str(kwargs.get("message_id")))
            raise _Kill
        return await real(*args, **kwargs)

    monkeypatch.setattr(store, method, kill_once)
    try:
        killer = await store.enqueue_ingress(channel_id="IB", raw=_hl7("KILL"))
        after = await store.enqueue_ingress(channel_id="IB", raw=_hl7("OK"))
        runner.notify_work()

        async def both_sent() -> bool:
            return len(recorder.sent) >= 2

        await _until(both_sent)
        assert killed == [killer]
        assert recorder.sent == ["KILL", "OK"]  # FIFO: the re-pended row first
        assert await _settled(store, killer) == MessageStatus.PROCESSED.value
        assert await _settled(store, after) == MessageStatus.PROCESSED.value
    finally:
        await runner.stop()
