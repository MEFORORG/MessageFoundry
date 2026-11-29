# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5662, #5669 and #5962: a PostgreSQL message event's sealed detail opens whatever numeric
spelling its timestamp was written in, and one sealed under the old spelling fails closed.

``message_events.ts`` is DOUBLE PRECISION, so ``events_for`` rebuilds the AAD from a float. A
writer that passed an int ``now`` bound ``"1000"`` under the old ``str()`` spelling while the read
bound ``"1000.0"``, so the detail never opened. ``cell_aad`` now spells both ``1000``. A detail
sealed under the old spelling of an integral float (``"1000.0"``) is not opened by any fallback:
nothing is deployed, so there are no such cells to keep, and it fails its tag as any cell bound
elsewhere does.

Checked WITHOUT a database, so it runs everywhere: the INSERT is recorded on a fake connection and
``_fetchall`` hands back the row as a DOUBLE PRECISION column would, with ``ts`` a float. The keyed
cipher writes the cell-bound form, the production default. The values are synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest

from messagefoundry.store.crypto import (
    AesGcmCipher,
    CipherError,
    cell_aad,
    generate_key,
    make_cipher,
)
from messagefoundry.store.postgres import PostgresStore

DETAIL = "synthetic event detail"


def _old_spelling(*pk: object) -> bytes:
    """The ``message_events.detail`` AAD the code before BACKLOG #5962 bound: ``str()`` of each
    component, strict UTF-8, under the same scheme tag and framing."""
    fields = (b"mfenc-aad/v1", b"message_events", b"detail", *(str(p).encode() for p in pk))
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


def _store(cipher: AesGcmCipher, stored_rows: list[dict[str, Any]]) -> PostgresStore:
    store = object.__new__(PostgresStore)
    store._cipher = cipher
    store._message_events = "all"

    async def fake_fetchall(sql: str, *params: Any) -> list[dict[str, Any]]:
        assert "FROM message_events" in sql, sql
        return stored_rows

    store._fetchall = fake_fetchall  # type: ignore[method-assign]
    return store


class _Conn:
    """Records the one INSERT ``_event`` makes, as the DOUBLE PRECISION row it would store."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    async def execute(self, sql: str, *args: Any) -> str:
        assert sql.startswith("INSERT INTO message_events"), sql
        message_id, ts, event, destination, detail = args
        self.rows.append(
            {
                "id": len(self.rows) + 1,
                "message_id": message_id,
                "ts": float(ts),  # what a DOUBLE PRECISION column hands back
                "event": event,
                "destination": destination,
                "detail": detail,
            }
        )
        return "INSERT 0 1"


def _keyed() -> AesGcmCipher:
    cipher = make_cipher(generate_key(), write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    return cipher


@pytest.mark.parametrize("now", [1000, 0, -0.0, 1000.0, 1763400000.25])
async def test_an_event_detail_opens_from_its_double_precision_column(now: float) -> None:
    cipher = _keyed()
    conn = _Conn()
    store = _store(cipher, conn.rows)
    await store._event(conn, "m-1", "received", None, DETAIL, now)
    [row] = conn.rows
    assert row["detail"].startswith("mfenc:v")  # sealed, so the read below proves the AAD
    events = await store.events_for("m-1")
    assert [e["detail"] for e in events] == [DETAIL]


def test_a_detail_sealed_under_the_old_spelling_fails_closed() -> None:
    # The old spelling of an integral float is not the current one, so the cell's tag fails and
    # decrypt raises a CipherError. events_for does not contain it: the error leaves the call.
    cipher = _keyed()
    now = 1000.0
    old = _old_spelling("m-1", now, "received")
    assert old != cell_aad("message_events", "detail", "m-1", now, "received")
    sealed = cipher.encrypt(DETAIL, aad=old)
    # The positive control: the seal is sound, so only the spelling mismatch refuses it below.
    assert cipher.decrypt(sealed, aad=old) == DETAIL
    with pytest.raises(CipherError):
        cipher.decrypt(sealed, aad=cell_aad("message_events", "detail", "m-1", now, "received"))
