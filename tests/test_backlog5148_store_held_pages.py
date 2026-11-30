# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5148: a lane the store-fault hold keeps down still pages its buildup and stall.

``_pages_suppressed`` exempted only the DR-failed hold (vault BACKLOG #3263), so an outbound
held because the store stopped its CA check sat in the paused set with its pages off, and a
deploying site would not have learned of its growing queue. The in-flight watch now runs the
buildup and stall checks of a store-held lane too, beside the DR-failed one. An operator stop
still makes the pause the operator's, and then the lane is silent as any paused lane is.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

import messagefoundry.auth.trust_anchors as ta
from messagefoundry.auth.trust_anchors import TrustAnchorError
from messagefoundry.config.models import BuildupThreshold
from messagefoundry.pipeline import wiring_runner
from messagefoundry.store import MessageStore
from tests.test_connection_scheduler import _wait_until
from tests.test_dialling_ca_followups import _ADT, _store_stopped_runner
from tests.test_dr_passive_followups import _PageSink
from tests.test_trust_anchors import _path_ok


@pytest.fixture
def judged(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ACL and path read as owner-only, so only the store fault stops the check."""
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _path_ok)


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "b5148.db")
    yield s
    await s.close()


async def _held(
    store: MessageStore, tmp_path: Path, sink: _PageSink
) -> wiring_runner.RegistryRunner:
    """A started runner whose ``OUT`` lane the store-fault hold keeps down, one row queued."""
    runner = _store_stopped_runner(
        store,
        tmp_path,
        connection={"auto_start": False},
        alert_sink=sink,
        buildup_default=BuildupThreshold(max_depth=1),
    )
    await runner.start()
    await store.enqueue_message(channel_id="IB_X", raw=_ADT, deliveries=[("OUT", _ADT)])
    with pytest.raises(TrustAnchorError, match="could not be checked"):
        await runner.start_outbound("OUT", raise_on_store_fault=True)
    assert not runner.outbound_running("OUT")
    return runner


async def test_a_lane_the_store_fault_hold_keeps_down_pages_its_buildup(
    store: MessageStore, tmp_path: Path, judged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red on the base: ``_pages_suppressed`` read the held lane as paused by design, and the
    watch ran only the DR-failed lanes' checks, so no ``queue_buildup`` page ever fired."""
    monkeypatch.setattr(wiring_runner, "_INFLIGHT_WATCH_INTERVAL_SECONDS", 0.05)
    sink = _PageSink()
    runner = await _held(store, tmp_path, sink)
    try:
        assert runner._holds_store_faulted_lane("OUT")
        assert not runner._pages_suppressed("OUT")
        await _wait_until(lambda: "OUT" in sink.buildup)
    finally:
        await runner.stop()


async def test_an_operator_stop_of_a_store_held_lane_silences_it(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """The control: once the operator stops the lane the pause is theirs, by design, so the
    watch's check passes it over, as it does a stopped DR-failed lane."""
    sink = _PageSink()
    runner = await _held(store, tmp_path, sink)
    try:
        await runner.stop_outbound("OUT")
        assert runner._store_held("OUT")
        assert not runner._holds_store_faulted_lane("OUT")
        assert runner._pages_suppressed("OUT")
        await runner._page_fault_held_lanes()
        assert sink.buildup == []
    finally:
        await runner.stop()
