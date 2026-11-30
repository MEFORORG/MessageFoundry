# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The unordered claim's poison-row scenario (BACKLOG #5723), shared by every backend's suite.

19 healthy rows are due first, then 60 poison rows, then a late row L arrives before claim 5;
``claim_ready`` runs at limit 20, once a second. A poison row's payload does not open, and its
dead-letter write raises an engine error (a ``TypeError``) every time. Before the fix, the first
claim raised and threw away the 19 rows it had opened, the claims that met only poison rows raised
too, and the claimed rows stayed ``inflight`` until recovery; the backoff design tried on engine PR
3444 instead livelocked the lane.

Each backend supplies ``patch_open``, which makes its claim's open raise ``CipherError`` for the
given message ids. The scenario patches ``dead_letter_now`` itself. Synthetic data only.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from messagefoundry.store import MessageStatus, OutboxStatus
from messagefoundry.store.queue_tag import QUEUE_TAG_FAILED_ACTION, QUEUE_UNOPENABLE_ACTION

DEST = "OB_POISON_5723"
HEALTHY = 19
POISON = 60
LIMIT = 20
L_AT = 4  # L is enqueued before the fifth claim (index 4)
CLAIMS = 12


async def _broken_dead_letter(*_a: Any, **_kw: Any) -> None:
    raise TypeError("dead_letter_now() got an unexpected keyword argument")


async def run_poison_scenario(
    store: Any,
    monkeypatch: pytest.MonkeyPatch,
    patch_open: Callable[[set[str]], None],
    *,
    base: float = 1_000_000.0,
) -> None:
    healthy = [
        await store.enqueue_message(
            channel_id="IB", raw="MSH|h", deliveries=[(DEST, f"H{i}")], now=base + i
        )
        for i in range(HEALTHY)
    ]
    poison = [
        await store.enqueue_message(
            channel_id="IB", raw="MSH|p", deliveries=[(DEST, f"P{i}")], now=base + 100 + i
        )
        for i in range(POISON)
    ]
    patch_open(set(poison))
    monkeypatch.setattr(store, "dead_letter_now", _broken_dead_letter)

    delivered: dict[str, int] = {}  # message id -> the claim that returned it
    raised: list[int] = []
    late = ""
    for claim in range(CLAIMS):
        now = base + 1000 + claim
        if claim == L_AT:
            late = await store.enqueue_message(
                channel_id="IB", raw="MSH|l", deliveries=[(DEST, "L")], now=now - 0.5
            )
        try:
            items = await store.claim_ready(LIMIT, now=now, destination_name=DEST)
        except TypeError:
            raised.append(claim)
            continue
        for item in items:
            assert item.message_id not in delivered, "a row was returned twice"
            delivered[item.message_id] = claim

    # Healthy rows drain: the first claim returns all 19 of them, rather than throwing them away.
    assert {m: c for m, c in delivered.items() if m in healthy} == dict.fromkeys(healthy, 0)
    # L is delivered the claim it arrives, as on origin/main, which reaches it by stranding.
    assert delivered.get(late) == L_AT
    # No poison row is ever returned, and none comes back: the claims that met only poison rows
    # raised (the engine error stays loud there), and once the 60 are settled no claim raises.
    assert not set(poison) & set(delivered)
    assert raised == [1, 2, 3]
    # Every poison row reached a terminal, visible disposition: DEAD in the queue, ERROR on the
    # message, so it is counted and listed rather than left inflight or silently dropped.
    refs: list[str] = []
    for message_id in poison:
        rows = list(await store.outbox_for(message_id))
        refs += [str(r["id"])[:12] for r in rows]
        assert [str(r["status"]) for r in rows] == [OutboxStatus.DEAD.value], message_id
        message = await store.get_message(message_id)
        assert message is not None
        assert str(message["status"]) == MessageStatus.ERROR.value, message_id
    # Each poison row has one audit row, which names the plain refusal it is and holds only the
    # row's short id and stage, beside its channel. None says that a tag failed.
    audited = [
        (str(r["channel_id"]), json.loads(str(r["detail"])))
        for r in await store.list_audit(limit=10_000, action=QUEUE_UNOPENABLE_ACTION)
    ]
    ours = [(c, d) for c, d in audited if d["queue_row"] in refs]
    assert sorted(ours, key=lambda a: str(a[1]["queue_row"])) == [
        ("IB", {"queue_row": ref, "stage": "outbound"}) for ref in sorted(refs)
    ]
    tagged = await store.list_audit(limit=10_000, action=QUEUE_TAG_FAILED_ACTION)
    assert not [r for r in tagged if json.loads(str(r["detail"]))["queue_row"] in refs]
    # And every healthy row, L included, is still counted: inflight, claimed once.
    for message_id in [*healthy, late]:
        rows = list(await store.outbox_for(message_id))
        assert [str(r["status"]) for r in rows] == [OutboxStatus.INFLIGHT.value], message_id
