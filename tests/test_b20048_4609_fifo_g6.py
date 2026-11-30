# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #4609: the inline G6 attempts ceiling judges only the head of a prefix claim.

With ``fifo_claim_batch`` > 1 every row a claim takes is charged an attempt. A process crash on the
head leaves the whole claim charged, and recovery keeps the count, so after enough crashes the rows
co-claimed behind the crashing head would reach the ceiling too. They did nothing; only the head
crashed. These tests charge two rows as repeated crash-restarts would (claim both, recover both),
then run the runner at ``fifo_claim_batch = 2``: the head is dead-lettered and the row behind it is
delivered. Both claim modes are covered. Synthetic HL7 only.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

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
from messagefoundry.parsing.message import Message, RawMessage
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStatus, MessageStore, Stage

_CAP = 3


def _adt(control_id: str) -> str:
    return (
        f"MSH|^~\\&|SENDINGAPP|SENDINGFAC|RECV|RFAC|20260604||ADT^A01|{control_id}|P|2.5.1\r"
        "EVN|A01|20260604\r"
        "PID|1||100^^^H^MR||DOE^JANE\r"
    )


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "engine.db")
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
    reg.add_router("r", lambda msg: ["arch"])

    def deliver(msg: Message | RawMessage) -> Send:
        return Send("file_out", msg)

    reg.add_handler("arch", deliver)
    return reg


async def _charge_like_crashes(store: MessageStore) -> None:
    """Claim both rows ``_CAP`` times, recovering after each, as a crash on the head would."""
    for _ in range(_CAP):
        claimed = await store.claim_next_fifo_batch("file_in", stage=Stage.INGRESS.value, limit=2)
        assert len(claimed) == 2
        await store.reset_stale_inflight(stage=Stage.INGRESS.value)
    cur = await store._db.execute(
        "SELECT attempts FROM queue WHERE stage=? ORDER BY rowid", (Stage.INGRESS.value,)
    )
    assert [r["attempts"] for r in await cur.fetchall()] == [_CAP, _CAP]


async def _status(store: MessageStore, control_id: str) -> str | None:
    for m in await store.list_messages(channel_id="file_in", allowed_channels=None):
        if m.get("control_id") == control_id:
            return str(m["status"])
    return None


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_g6_dead_letters_only_the_claim_head(
    store: MessageStore, tmp_path: Path, claim_mode: str
) -> None:
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir()
    await store.enqueue_ingress(channel_id="file_in", raw=_adt("MSG1"), control_id="MSG1")
    await store.enqueue_ingress(channel_id="file_in", raw=_adt("MSG2"), control_id="MSG2")
    await _charge_like_crashes(store)

    runner = RegistryRunner(
        _registry(inbox, outdir),
        store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
        delivery_defaults=RetryPolicy(max_attempts=_CAP),
        fifo_claim_batch=2,
        claim_mode=claim_mode,
    )
    await runner.start()
    try:
        for _ in range(200):
            if (await _status(store, "MSG2")) in (
                MessageStatus.PROCESSED.value,
                MessageStatus.ERROR.value,
            ):
                break
            await asyncio.sleep(0.02)
    finally:
        await runner.stop()

    assert await _status(store, "MSG1") == MessageStatus.ERROR.value  # the head reached the ceiling
    assert await _status(store, "MSG2") == MessageStatus.PROCESSED.value  # it rode along only
    assert not (outdir / "MSG1.hl7").exists()
    assert (outdir / "MSG2.hl7").exists()
