# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5964 item 3: the Transit cipher's tag refusal and its outage, through a store.

A real :class:`TransitCipher` over a fake hvac client that does real AES-GCM with the cell AAD,
as Transit does, and raises what Vault raises: its HTTP 400 with the AEAD's own text when a tag
does not verify, and a connection error while it is down. Through the SQLite store's queue and
cell paths, a moved cell is contained (the row is dead-lettered as a tag failure, and a message
cell is refused as a tag failure), and an outage is never read as one: the row stays pending, so
the stage's re-claim retries it.

SQLite only: the Postgres and SQL Server stores are not driven here, so this file covers one of
the three backends the row names.

Synthetic data only: the key name and message bodies are made up.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("hvac", reason="the Transit cipher tests need the [vault] extra")

import requests  # noqa: E402
from cryptography.exceptions import InvalidTag  # noqa: E402
from hvac.exceptions import InvalidRequest  # type: ignore[import-untyped]  # noqa: E402

from messagefoundry.store.cell_tag import CellTagError  # noqa: E402
from messagefoundry.store.crypto import CipherError, gave_no_verdict  # noqa: E402
from messagefoundry.store.crypto_transit import TransitCipher  # noqa: E402
from messagefoundry.store.queue_tag import QUEUE_TAG_FAILED_ACTION  # noqa: E402
from messagefoundry.store.store import MessageStore, OutboxStatus  # noqa: E402
from tests.test_crypto_transit import _KEY_NAME, _FakeClient, _FakeTransit  # noqa: E402

_RAW = "MSH|^~\\&|SYNTH|F|R|RF|20260101||ADT^A01|TP1|P|2.5.1\rPID|1||SYNTH-100||DOE^JANE\r"


class _VaultShaped(_FakeTransit):
    """The fake Transit, raising Vault's 400 for a refused tag and an outage while ``down``."""

    down = False

    def decrypt_data(self, **kwargs: Any) -> dict[str, Any]:
        if self.down:
            raise requests.exceptions.ConnectionError("synthetic: Vault is unreachable")
        try:
            return super().decrypt_data(**kwargs)
        except InvalidTag:
            raise InvalidRequest(errors=["cipher: message authentication failed"]) from None


async def _open(tmp_path: Path) -> tuple[MessageStore, _VaultShaped]:
    transit = _VaultShaped()
    cipher = TransitCipher(_FakeClient(transit), _KEY_NAME)
    return await MessageStore.open(tmp_path / "parity.db", cipher=cipher), transit


async def _outbound(store: MessageStore, lane: str, body: str) -> tuple[str, str]:
    mid = await store.enqueue_message(channel_id="IB_TP", raw=_RAW, deliveries=[(lane, body)])
    rows = await store.outbox_for(mid)
    assert len(rows) == 1, rows
    return mid, str(rows[0]["id"])


async def _queue_row(store: MessageStore, row_id: str) -> tuple[str, str]:
    async with store._lock:
        cur = await store._db.execute("SELECT status, payload FROM queue WHERE id=?", (row_id,))
        row = await cur.fetchone()
    assert row is not None
    return str(row[0]), str(row[1])


async def _tag_audits(store: MessageStore, row_id: str) -> list[dict[str, Any]]:
    """The queue tag-failure audit rows naming ``row_id``, their detail parsed."""
    async with store._lock:
        cur = await store._db.execute(
            "SELECT detail FROM audit_log WHERE action=? AND detail LIKE ?",
            (QUEUE_TAG_FAILED_ACTION, f"%{row_id[:12]}%"),
        )
        rows = await cur.fetchall()
    return [json.loads(row[0]) for row in rows]


async def _set_payload(store: MessageStore, row_id: str, payload: str) -> None:
    async with store._lock:
        await store._db.execute("UPDATE queue SET payload=? WHERE id=?", (payload, row_id))
        await store._db.commit()


async def test_a_moved_queue_cell_is_dead_lettered_and_an_outage_is_retried(
    tmp_path: Path,
) -> None:
    store, transit = await _open(tmp_path)
    try:
        # Control: an untouched row delivers.
        _, ctl = await _outbound(store, "OB_TP_A", "SYNTH-BODY-A")
        item = await store.claim_next_fifo("OB_TP_A")
        assert item is not None and item.id == ctl and item.payload == "SYNTH-BODY-A"

        # A tag refusal: two rows' sealed payloads swapped outside the store.
        _, r1 = await _outbound(store, "OB_TP_B", "SYNTH-BODY-B1")
        _, r2 = await _outbound(store, "OB_TP_B", "SYNTH-BODY-B2")
        _, p1 = await _queue_row(store, r1)
        _, p2 = await _queue_row(store, r2)
        await _set_payload(store, r1, p2)
        await _set_payload(store, r2, p1)
        assert await store.claim_next_fifo("OB_TP_B") is None
        assert await store.claim_next_fifo("OB_TP_B") is None
        assert (await _queue_row(store, r1))[0] == OutboxStatus.DEAD.value
        assert (await _queue_row(store, r2))[0] == OutboxStatus.DEAD.value
        # Dead-lettered as Vault's tag refusal, not as an unknown refusal; also the positive
        # control for the audit query the outage check below reads.
        for row_id in (r1, r2):
            assert [audit["cause"] for audit in await _tag_audits(store, row_id)] == ["tag"]

        # An outage on an untouched row: never dead-lettered as a tag failure.
        _, r3 = await _outbound(store, "OB_TP_C", "SYNTH-BODY-C")
        transit.down = True
        assert await store.claim_next_fifo("OB_TP_C") is None
        assert (await _queue_row(store, r3))[0] == OutboxStatus.PENDING.value  # set aside
        assert await _tag_audits(store, r3) == []  # no tag failure recorded for an outage
        async with store._lock:
            # Vault back, and the set-aside backoff run out: the same row is claimed and delivers.
            await store._db.execute("UPDATE queue SET next_attempt_at=0 WHERE id=?", (r3,))
            await store._db.commit()
        transit.down = False
        item = await store.claim_next_fifo("OB_TP_C")
        assert item is not None and item.id == r3 and item.payload == "SYNTH-BODY-C"
    finally:
        await store.close()


async def test_a_moved_message_cell_is_a_tag_failure_and_an_outage_is_not(
    tmp_path: Path,
) -> None:
    store, transit = await _open(tmp_path)
    try:
        moved = await store.enqueue_ingress(channel_id="IB_TP_M", raw=_RAW)
        donor = await store.enqueue_ingress(channel_id="IB_TP_M", raw=_RAW + "NTE|1||SYNTH\r")
        # Control: an untouched message opens.
        opened = await store.get_message(moved)
        assert opened is not None and opened["raw"] == _RAW
        async with store._lock:
            cur = await store._db.execute("SELECT raw FROM messages WHERE id=?", (donor,))
            row = await cur.fetchone()
            assert row is not None
            await store._db.execute("UPDATE messages SET raw=? WHERE id=?", (row[0], moved))
            await store._db.commit()
        with pytest.raises(CellTagError):
            await store.get_message(moved)

        transit.down = True
        with pytest.raises(CipherError) as down:
            await store.get_message(donor)
        assert not isinstance(down.value, CellTagError)
        assert gave_no_verdict(down.value)
        transit.down = False
        opened = await store.get_message(donor)
        assert opened is not None and opened["raw"] == _RAW + "NTE|1||SYNTH\r"
    finally:
        await store.close()
