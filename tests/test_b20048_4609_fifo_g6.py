# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The inline G6 attempts ceiling under a batched claim (vault BACKLOG #4609).

ADR 0057 G6 dead-letters an inline ingress row whose ``attempts`` reached the finite delivery
``max_attempts``, so a deterministic process crash inside the inline path cannot re-run forever.
Every batched claim (``fifo_claim_batch > 1``) bumps ``attempts`` on each row it co-claims, and
``reset_stale_inflight`` keeps those bumps, so after the crasher's repeated crash-restarts the rows
claimed beside it carry the crasher's count. Before the fix, the worker then dead-lettered those
innocent rows too, one after the other in the same pass.

The crasher is always the head of the claim that re-runs it: a process crash at row ``i`` leaves
``0..i-1`` already handed off, so the next claim starts at ``i``. The fix judges the ceiling on the
head of each claim only. Synthetic HL7 only.
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStatus, MessageStore, Stage


def _adt(control_id: str) -> str:
    return (
        f"MSH|^~\\&|SENDINGAPP|SENDINGFAC|RECV|RFAC|20260604||ADT^A01|{control_id}|P|2.5.1\r"
        "EVN|A01|20260604\r"
        "PID|1||100^^^H^MR||DOE^JANE\r"
    )


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "g6.db")
    yield s
    await s.close()


def _registry(inbox: Path, outdir: Path) -> Registry:
    reg = Registry()
    reg.add_outbound(
        OutboundConnection(
            "file_out",
            ConnectionSpec(
                ConnectorType.FILE, {"directory": str(outdir), "filename": "{MSH-10}.hl7"}
            ),
        )
    )
    reg.add_inbound(
        InboundConnection(
            "file_in",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 0.02},
            ),
            router="r",
            inline=True,
        )
    )
    reg.add_router("r", lambda m: ["h"])
    reg.add_handler("h", lambda m: Send("file_out", m))
    return reg


def _runner(reg: Registry, store: MessageStore, mode: str) -> RegistryRunner:
    extra: dict[str, Any] = {}
    if mode == "pooled":
        extra = {"claim_mode": "pooled", "pooled_sweep_interval": 0.05}
    return RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
        fifo_claim_batch=2,
        delivery_defaults=RetryPolicy(max_attempts=3),
        **extra,
    )


async def _status(store: MessageStore, message_id: str) -> str | None:
    cur = await store._db.execute("SELECT status FROM messages WHERE id=?", (message_id,))
    row = await cur.fetchone()
    return None if row is None else str(row["status"])


async def _crash_restarts(store: MessageStore, rounds: int) -> None:
    """What ``rounds`` process crashes inside the head's inline run leave behind: each restart's
    batched claim bumps both rows, and ``reset_stale_inflight`` returns them to pending with the
    bump kept."""
    for _ in range(rounds):
        claimed = await store.claim_next_fifo_batch("file_in", stage=Stage.INGRESS.value, limit=2)
        assert len(claimed) == 2
        await store.reset_stale_inflight(stage=Stage.INGRESS.value)


@pytest.mark.parametrize("mode", ["per_lane", "pooled"])
async def test_only_the_claim_head_is_dead_lettered_at_the_g6_ceiling(
    store: MessageStore, tmp_path: Path, mode: str
) -> None:
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir()
    crasher = await store.enqueue_ingress(channel_id="file_in", raw=_adt("MSG1"), control_id="MSG1")
    innocent = await store.enqueue_ingress(
        channel_id="file_in", raw=_adt("MSG2"), control_id="MSG2"
    )
    await _crash_restarts(store, 3)
    cur = await store._db.execute(
        "SELECT attempts FROM queue WHERE stage=? ORDER BY rowid", (Stage.INGRESS.value,)
    )
    assert [r["attempts"] for r in await cur.fetchall()] == [3, 3]  # both at the ceiling

    runner = _runner(_registry(inbox, outdir), store, mode)
    await runner.start()
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            done = await _status(store, crasher) == MessageStatus.ERROR.value and (
                (outdir / "MSG2.hl7").exists()
                or await _status(store, innocent) == MessageStatus.ERROR.value
            )
            if done:
                break
            await asyncio.sleep(0.02)
    finally:
        await runner.stop()

    assert await _status(store, crasher) == MessageStatus.ERROR.value  # the head: dead-lettered
    assert await _status(store, innocent) != MessageStatus.ERROR.value
    assert (outdir / "MSG2.hl7").exists()  # the co-claimed row was delivered, not dead-lettered
    assert not (outdir / "MSG1.hl7").exists()
