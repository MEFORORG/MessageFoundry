# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The message list and content search audit the tag failures they collected even when a later
row's cell fails the read (BACKLOG #5694 item 2), as ``list_dead`` does since BACKLOG #5650.

A later row's cell raises a cipher error that is not a key the store does not hold (a key-service
outage here), which fails the read under the owner ruling of 2026-11-19 (BACKLOG #5970). Before
the fix that refusal skipped the report, so the earlier row's tag-failed audit row was never
written, on every retry. SQLite; the server twins make the same change. Synthetic data only.
"""

from __future__ import annotations

import pathlib
import sqlite3
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from messagefoundry.store import MessageStore
from messagefoundry.store.cell_tag import MESSAGE_TAG_FAILED_ACTION
from messagefoundry.store.content_search import make_spec
from messagefoundry.store.crypto import (
    AesGcmCipher,
    CipherUnavailableError,
    generate_key,
    make_cipher,
)

RAW = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG5694|P|2.5.1\rPID|1||SYNTH-5694^^^H^MR\r"


class _PoisonCipher:
    """An :class:`AesGcmCipher` that raises a key-service outage for the stored values in
    ``poison``."""

    def __init__(self, inner: AesGcmCipher) -> None:
        self._inner = inner
        self.poison: set[str] = set()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def decrypt(self, stored: str, *, aad: bytes | None = None) -> str:
        if stored in self.poison:
            raise CipherUnavailableError("Transit decrypt failed (key='k'): ConnectionError")
        return self._inner.decrypt(stored, aad=aad)


def _list(store: MessageStore) -> Awaitable[Any]:
    return store.list_messages(allowed_channels=None)


def _search(store: MessageStore) -> Awaitable[Any]:
    return store.search_messages(
        make_spec(content="SYNTH-5694", field_path=None, field_value=None),
        allowed_channels=None,
    )


@pytest.mark.parametrize("read", [_list, _search], ids=["list_messages", "search_messages"])
async def test_a_later_rows_refusal_still_audits_an_earlier_rows_tag_failure(
    tmp_path: pathlib.Path, read: Callable[[MessageStore], Awaitable[Any]]
) -> None:
    db = tmp_path / "list_audit.db"
    inner = make_cipher(generate_key(), write_v2=True)
    assert isinstance(inner, AesGcmCipher)
    cipher = _PoisonCipher(inner)
    store = await MessageStore.open(db, cipher=cipher)  # type: ignore[arg-type]
    try:
        # Both reads walk newest first, so the moved message is opened first.
        moved = await store.enqueue_message(
            channel_id="IB_A", raw=RAW, summary="SYNTH-SUMMARY", deliveries=[], now=20.0
        )
        refused = await store.enqueue_message(
            channel_id="IB_A", raw=RAW, summary="SYNTH-SUMMARY", deliveries=[], now=10.0
        )
        await read(store)  # CONTROL: the read succeeds before the move and the outage
        side = sqlite3.connect(db, timeout=30)  # a writer with no key, outside the store
        try:
            # A message moved to another channel fails its cells' tag (BACKLOG #2593).
            side.execute("UPDATE messages SET channel_id='IB_MOVED' WHERE id=?", (moved,))
            side.commit()
            (summary_cell,) = side.execute(
                "SELECT summary FROM messages WHERE id=?", (refused,)
            ).fetchone()
        finally:
            side.close()
        cipher.poison.add(summary_cell)
        with pytest.raises(CipherUnavailableError):
            await read(store)
    finally:
        await store.close()
    side = sqlite3.connect(db, timeout=30)
    try:
        audited = [
            d
            for (d,) in side.execute(
                "SELECT detail FROM audit_log WHERE action=?", (MESSAGE_TAG_FAILED_ACTION,)
            )
        ]
    finally:
        side.close()
    # The read the outage failed still wrote the moved row's tag-failed audit row.
    assert len(audited) == 1 and moved[:12] in audited[0], audited
