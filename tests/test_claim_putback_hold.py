# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The per-lane runner holds the rows of a claim that escaped (BACKLOG #5723 design M4).

A per-lane claim commits before it opens its rows, so an error that escapes the open step (a
set-aside write that failed, or one a fenced row refused) leaves every row it claimed in flight. The
claim writes their refs into ``held_out`` first; every engine call site passes a list, and the
worker's fault arm re-pends those refs through ``repend_held`` while it holds the lane, so the rows
are pending again before anything later on the lane is claimed, with no restart.

The fault is injected through a wrapper on ``claim_next_fifo``, a method on every ref: the wrapper
runs the real claim, which commits, and then raises as an escaped claim does. SQLite only; the
store-side ``repend_held`` has live server arms in ``tests/test_claim_per_lane_release.py``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore, Stage
from tests.test_backlog1611_inflight_watch import (
    RAW,
    RAW_B,
    _fast_backoffs,
    _inflight_at,
    _record_handoffs,
    _registry,
    _until,
)


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "putback.db")
    yield s
    await s.close()


def _escape_once(
    monkeypatch: pytest.MonkeyPatch, store: MessageStore, stage: str, calls: list[str]
) -> None:
    """The first ``claim_next_fifo`` at ``stage`` that claims a row commits it and then raises,
    as a claim whose set-aside write failed does. Its ``held_out``, when the caller passed one,
    already names the row."""
    real = store.claim_next_fifo

    async def escaping(name: str, *a: Any, **k: Any) -> Any:
        got = await real(name, *a, **k)
        if got is not None and k.get("stage", Stage.OUTBOUND.value) == stage and not calls:
            calls.append(got.id)
            raise OSError("simulated failed set-aside write")
        return got

    monkeypatch.setattr(store, "claim_next_fifo", escaping)


async def _statuses(store: MessageStore, stage: Stage) -> list[str]:
    cur = await store._db.execute(
        "SELECT status FROM queue WHERE stage=? ORDER BY rowid", (stage.value,)
    )
    return [str(r["status"]) for r in await cur.fetchall()]


async def test_a_router_claim_that_escapes_is_put_back_before_a_later_row_routes(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A's claim commits and escapes; B arrives on the same lane. The router worker's fault arm
    re-pends A through its ``held_out`` refs, so A routes first and B second, and nothing is left
    in flight."""
    _fast_backoffs(monkeypatch)
    escaped: list[str] = []
    _escape_once(monkeypatch, store, Stage.INGRESS.value, escaped)
    handed_off: list[str] = []
    _record_handoffs(monkeypatch, store, handed_off)
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        claim_mode="per_lane",
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        a = await store.enqueue_ingress(channel_id="IB", raw=RAW)
        runner.notify_work()

        async def escaped_once() -> bool:
            return bool(escaped)

        await _until(escaped_once)
        b = await store.enqueue_ingress(channel_id="IB", raw=RAW_B)
        runner.notify_work()

        async def both_routed() -> bool:
            return b in handed_off

        await _until(both_routed)
        assert handed_off == [a, b]  # FIFO: the escaped row first
        assert await _inflight_at(store, Stage.INGRESS) == 0
    finally:
        await runner.stop()


async def test_a_delivery_claim_that_escapes_is_put_back_and_delivered(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The delivery worker's FIFO claim commits the head and escapes. The fault arm re-pends it
    through its refs, so it is delivered with the row behind it, and none stays in flight."""
    _fast_backoffs(monkeypatch)
    escaped: list[str] = []
    _escape_once(monkeypatch, store, Stage.OUTBOUND.value, escaped)
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "MSH|one")])
    await store.enqueue_message(channel_id="IB", raw=RAW_B, deliveries=[("OB", "MSH|two")])
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        claim_mode="per_lane",
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        runner.notify_work()

        async def all_done() -> bool:
            return await _statuses(store, Stage.OUTBOUND) == ["done", "done"]

        await _until(all_done)
        assert escaped  # the fault was injected
    finally:
        await runner.stop()


def test_every_engine_per_lane_claim_passes_a_held_out_list() -> None:
    """Design M4: with ``held_out=None`` a claim that escapes leaves its rows in flight until the
    next start, so every per-lane claim the runner makes passes ``held_out``. Read from the
    runner's source, so a new claim site without one fails here."""
    import ast  # noqa: PLC0415
    import inspect  # noqa: PLC0415

    from messagefoundry.pipeline import wiring_runner  # noqa: PLC0415

    tree = ast.parse(inspect.getsource(wiring_runner))
    claims = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("claim_next_fifo", "claim_ready", "claim_next_fifo_batch")
    ]
    assert len(claims) >= 8  # delivery 2, batch window 1, router 2, response 1, transform 2
    missing = [
        n.lineno
        for n in claims
        if not any(
            k.arg == "held_out"
            and not (isinstance(k.value, ast.Constant) and k.value.value is None)
            for k in n.keywords
        )
    ]
    assert missing == []
