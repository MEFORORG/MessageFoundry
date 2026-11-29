# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""What Engine.start and a first load do before this node may run its graph.

* BACKLOG #5615: an expired store key is refused before any listener binds, and before the
  coordinator contends leadership; the startup attachment sweep keeps a fresh refcount-0
  attachment where another engine process shares the store.
* BACKLOG #5743: a clustered engine started with no graph runs a first load's graph only on the
  leader, under the graph supervisor.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.ai_policy import SecurityEnforcement
from messagefoundry.config.settings import EgressSettings, SecretRotationSettings
from messagefoundry.config.wiring import load_config
from messagefoundry.pipeline import engine as engine_module
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.secret_rotation import StoreKeyRotationOverdueError
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store.crypto import generate_key, make_cipher
from messagefoundry.store.store import MessageStore
from tests.test_cluster_graph_gating import _FlipCoordinator
from tests.test_cluster_graph_gating import _minimal_graph as _graph


def _record_starts(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    real = RegistryRunner.start

    async def recording(self: RegistryRunner, **kwargs: Any) -> None:
        calls.append(kwargs)
        await real(self, **kwargs)

    monkeypatch.setattr(RegistryRunner, "start", recording)
    return calls


# --- BACKLOG #5615: the expiry refusal comes before the graph ---------------------------------


async def _expired_engine(tmp_path: Path, **kwargs: Any) -> Engine:
    store = await MessageStore.open(tmp_path / "e.db", cipher=make_cipher(generate_key()))
    eng = Engine(
        store,
        secret_rotation_settings=SecretRotationSettings(store_key_last_rotated="2020-01-01"),
        security_enforcement=SecurityEnforcement.ENFORCE,
        egress_settings=EgressSettings(deny_by_default=False),
        **kwargs,
    )
    cfg = tmp_path / "cfg"
    _graph(cfg, tmp_path)
    eng.add_registry(load_config(cfg))
    return eng


async def test_a_single_node_refuses_an_expired_key_before_any_listener(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = await _expired_engine(tmp_path)
    calls = _record_starts(monkeypatch)
    try:
        with pytest.raises(StoreKeyRotationOverdueError):
            await eng.start()
        assert calls == []
    finally:
        await eng.stop()


async def test_a_cluster_node_refuses_an_expired_key_before_it_contends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coord = _FlipCoordinator(leader=True)
    started: list[bool] = []

    async def start() -> None:
        started.append(True)

    monkeypatch.setattr(coord, "start", start)
    eng = await _expired_engine(tmp_path, coordinator=coord)
    calls = _record_starts(monkeypatch)
    try:
        with pytest.raises(StoreKeyRotationOverdueError):
            await eng.start()
        assert started == []
        assert calls == []
    finally:
        await eng.stop()


# --- BACKLOG #5615: the attachment sweep on a shared store ------------------------------------


def _record_sweeps(eng: Engine, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []

    async def sweep(**kwargs: Any) -> int:
        seen.append(kwargs)
        return 0

    monkeypatch.setattr(eng.store, "sweep_orphan_attachments", sweep)
    return seen


async def test_a_lone_engine_sweeps_every_refcount_0_attachment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = await Engine.create(
        tmp_path / "e.db", egress_settings=EgressSettings(deny_by_default=False)
    )
    seen = _record_sweeps(eng, monkeypatch)
    try:
        await eng.start()
        assert seen == [{}]
    finally:
        await eng.stop()


async def test_a_cluster_node_sweeps_only_aged_attachments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = await Engine.create(
        tmp_path / "e.db",
        coordinator=_FlipCoordinator(leader=False),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    seen = _record_sweeps(eng, monkeypatch)
    try:
        before = time.time()
        await eng.start()
        assert len(seen) == 1 and set(seen[0]) == {"older_than"}
        grace = engine_module._SHARED_STORE_SWEEP_GRACE_SECONDS
        assert before - grace <= seen[0]["older_than"] <= time.time() - grace
    finally:
        await eng.stop()


@pytest.mark.parametrize("clustered", [True, False])
async def test_a_fresh_orphan_survives_only_a_cluster_node_start(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, clustered: bool
) -> None:
    """End to end on SQLite: the fresh refcount-0 attachment a sibling may be ingesting survives a
    cluster node's start, and a lone engine's start, the control, reclaims it. Both reclaim an old
    one, so the sweep ran."""
    eng = await Engine.create(
        tmp_path / "e.db",
        coordinator=_FlipCoordinator(leader=False) if clustered else None,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    ref = await eng.store.put_attachment(["a sibling's mid-ingest document"], "text/plain")
    old = await eng.store.put_attachment(["an orphan from an old crash"], "text/plain")
    store = eng.store
    assert isinstance(store, MessageStore)
    await store._db.execute("UPDATE attachment SET created_at=? WHERE id=?", (1000.0, old))
    await store._db.commit()
    try:
        await eng.start()
        assert "startup attachment sweep failed" not in caplog.text
        with pytest.raises(KeyError):
            [c async for c in eng.store.read_attachment(old)]
        if clustered:
            assert [c async for c in eng.store.read_attachment(ref)] == [
                "a sibling's mid-ingest document"
            ]
        else:
            with pytest.raises(KeyError):
                [c async for c in eng.store.read_attachment(ref)]
    finally:
        await eng.stop()


# --- BACKLOG #5743: a clustered first load is leader-gated ------------------------------------


async def _clustered(tmp_path: Path, coord: _FlipCoordinator) -> Engine:
    return await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )


async def test_a_standby_first_load_installs_without_starting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cfg"
    _graph(cfg, tmp_path)
    coord = _FlipCoordinator(leader=False)
    eng = await _clustered(tmp_path, coord)
    await eng.start()
    calls = _record_starts(monkeypatch)
    try:
        await eng.reload(cfg)
        runner = eng.registry_runner
        assert runner is not None and runner.running is False
        assert calls == []
        assert eng._graph_supervisor is not None
        # A promotion starts it, through the supervisor's own path.
        coord.leader = True
        await eng._reconcile_graph()
        assert runner.running is True
        assert calls == [{"warn_query_credentials": True, "fhir_lookup_refused": None}]
    finally:
        await eng.stop()


async def test_a_leader_first_load_starts_once_under_the_supervisor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cfg"
    _graph(cfg, tmp_path)
    eng = await _clustered(tmp_path, _FlipCoordinator(leader=True))
    await eng.start()
    pushed: list[Any] = []
    real_push = eng.store.set_leader_epoch

    def push(epoch: Any, **kwargs: Any) -> None:
        pushed.append(epoch)
        real_push(epoch, **kwargs)

    monkeypatch.setattr(eng.store, "set_leader_epoch", push)
    calls = _record_starts(monkeypatch)
    try:
        await eng.reload(cfg)
        runner = eng.registry_runner
        assert runner is not None and runner.running is True
        assert eng._graph_supervisor is not None
        assert pushed, "the leader epoch was not pushed before the start"
        assert calls == [{"warn_query_credentials": False, "fhir_lookup_refused": {}}]
    finally:
        await eng.stop()


async def test_a_failed_leader_first_load_leaves_no_runner_and_no_supervisor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cfg"
    _graph(cfg, tmp_path)
    eng = await _clustered(tmp_path, _FlipCoordinator(leader=True))
    await eng.start()
    before = eng._env_values

    async def failing(self: RegistryRunner, **kwargs: Any) -> None:
        raise RuntimeError("the start failed")

    monkeypatch.setattr(RegistryRunner, "start", failing)
    try:
        with pytest.raises(RuntimeError, match="the start failed"):
            await eng._first_load(load_config(cfg), {"K": "new"})
        assert eng.registry_runner is None
        assert eng._env_values is before
        assert eng._graph_supervisor is None
    finally:
        await eng.stop()
