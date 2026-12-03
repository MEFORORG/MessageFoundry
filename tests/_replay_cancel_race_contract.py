# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Cross-backend store contract for BACKLOG #5730 and #5732: replay and purge with a sibling in flight.

``replay`` picks its mode from a ``stuck`` count. When that count left ``inflight`` rows out, a
message holding one DELIVERED leg and one leg a delivery worker had claimed read as "nothing stuck",
so replay fell through to RE-SEND: it re-pended the delivered leg, which re-delivers it, while the
claimed sibling was still being sent. An in-flight row is still moving, so the message is in RECOVER
mode with nothing replayable, and replay changes nothing.

``cancel_queued`` purges PENDING rows only; a row a worker has claimed is left alone, and a purge
of a lane deeper than a backend's bound-parameter limit still cancels every pending row.

Extra-free on the ``_replay_settle_contract`` precedent: nothing optional is imported, so the gated
Postgres / SQL Server suites can run the same body on legs that install only their own extra.
"""

from __future__ import annotations

from typing import Any

from messagefoundry.store import MessageStatus, OutboxStatus
from tests._replay_settle_contract import RAW, _status
from tests._store_audit import no_operator_audit, no_purge_audit


async def assert_replay_leaves_an_inflight_sibling_alone(store: Any) -> None:
    """One leg DELIVERED, its sibling CLAIMED: replay re-queues nothing and re-sends nothing."""
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1"), ("OB2", "p2")], now=100.0
    )
    [done] = await store.claim_ready(now=110.0, destination_name="OB1")
    await store.mark_done(done.id, now=120.0)
    [claimed] = await store.claim_ready(now=130.0, destination_name="OB2")
    before = await _status(store, mid)
    assert before == MessageStatus.ROUTED.value  # the claimed leg keeps it moving

    assert await store.replay(mid, now=140.0, audit=no_operator_audit) == 0

    by_id = {r["id"]: r for r in await store.outbox_for(mid)}
    assert by_id[done.id]["status"] == OutboxStatus.DONE.value  # not re-pended, not re-sent
    assert by_id[claimed.id]["status"] == OutboxStatus.INFLIGHT.value  # the worker still owns it
    assert await _status(store, mid) == before
    assert not [e for e in await store.events_for(mid) if e["event"] == "replayed"]


async def assert_replay_still_resends_a_settled_message(store: Any) -> None:
    """The control for the case above: with nothing in flight, the delivered legs are re-sent, so
    the in-flight case is not passing merely because replay stopped re-sending anything."""
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1"), ("OB2", "p2")], now=100.0
    )
    for dest in ("OB1", "OB2"):
        [item] = await store.claim_ready(now=110.0, destination_name=dest)
        await store.mark_done(item.id, now=120.0)
    assert await _status(store, mid) == MessageStatus.PROCESSED.value

    assert await store.replay(mid, now=140.0, audit=no_operator_audit) == 2
    assert {r["status"] for r in await store.outbox_for(mid)} == {OutboxStatus.PENDING.value}
    assert await _status(store, mid) == MessageStatus.ROUTED.value


async def assert_cancel_skips_a_claimed_row_and_cancels_the_rest(store: Any) -> None:
    """A purge cancels the pending rows, counts only those, and leaves a claimed row inflight."""
    m1 = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1")], now=100.0
    )
    m2 = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p2")], now=101.0
    )
    [claimed] = await store.claim_ready(now=110.0, destination_name="OB1", limit=1)
    assert claimed.message_id == m1

    assert await store.cancel_queued(None, "OB1", now=120.0, audit=no_purge_audit) == 1

    assert (await store.outbox_for(m1))[0]["status"] == OutboxStatus.INFLIGHT.value
    assert (await store.outbox_for(m2))[0]["status"] == OutboxStatus.CANCELLED.value
    assert await _status(store, m2) == MessageStatus.PROCESSED.value
    assert not [e for e in await store.events_for(m1) if e["event"] == "cancelled"]


async def assert_deep_purge_cancels_every_pending_row(store: Any, depth: int) -> None:
    """A purge of ``depth`` pending rows on one lane cancels them all, each message finalized."""
    mids = [
        await store.enqueue_message(
            channel_id="IB", raw=RAW, deliveries=[("OB_DEEP", f"p{i}")], now=100.0 + i
        )
        for i in range(depth)
    ]
    assert await store.cancel_queued(None, "OB_DEEP", now=200.0, audit=no_purge_audit) == depth
    for mid in (mids[0], mids[-1]):
        assert (await store.outbox_for(mid))[0]["status"] == OutboxStatus.CANCELLED.value
        assert await _status(store, mid) == MessageStatus.PROCESSED.value
