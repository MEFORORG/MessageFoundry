# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5662, #5669 and #5962: a PostgreSQL message event's sealed detail opens whatever numeric
spelling its timestamp was written in, and a detail sealed under the old spelling still opens.

``message_events.ts`` is DOUBLE PRECISION, so ``events_for`` rebuilds the AAD from a float. A
writer that passed an int ``now`` bound ``"1000"`` under the old ``str()`` spelling while the read
bound ``"1000.0"``, so the detail never opened. ``cell_aad`` now spells both ``1000``. A detail
sealed under the old spelling (a float ``now`` of ``1000.0``, bound as ``"1000.0"``) still opens
through the old spelling ``LegacySpelledAAD`` carries, on the AES-GCM cipher, and a rotation
re-seals it under the current one.

Checked WITHOUT a database, so it runs everywhere: the INSERT is recorded on a fake connection and
``_fetchall`` hands back the row as a DOUBLE PRECISION column would, with ``ts`` a float. The keyed
cipher writes the cell-bound form, the production default. The values are synthetic.
"""

from __future__ import annotations

import copy
import pickle
from typing import Any

import pytest

from messagefoundry.store.crypto import (
    AesGcmCipher,
    CipherError,
    LegacySpelledAAD,
    cell_aad,
    generate_key,
    make_cipher,
)
from messagefoundry.store.postgres import PostgresStore

DETAIL = "synthetic event detail"


def _old_spelling(*pk: object) -> bytes:
    """The ``message_events.detail`` AAD the code before BACKLOG #5962 bound: ``str()`` of each
    component, strict UTF-8, under the same scheme tag and framing. Written out here rather than
    read from ``LegacySpelledAAD.legacy``, so the test does not check the code against itself."""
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


async def test_a_detail_sealed_under_the_old_spelling_still_opens_and_rotation_reseals_it() -> None:
    cipher = _keyed()
    now = 1000.0  # the old code bound this as "1000.0"; the current spelling is "1000"
    old = cipher.encrypt(DETAIL, aad=_old_spelling("m-1", now, "received"))
    current = cell_aad("message_events", "detail", "m-1", now, "received")
    # The control: the current spelling alone does not open it, so the read below uses the old one.
    with pytest.raises(CipherError):
        cipher.decrypt(old, aad=bytes(current))
    assert isinstance(current, LegacySpelledAAD)

    row = {
        "id": 1,
        "message_id": "m-1",
        "ts": now,
        "event": "received",
        "destination": None,
        "detail": old,
    }
    events = await _store(cipher, [row]).events_for("m-1")
    assert [e["detail"] for e in events] == [DETAIL]

    # A rotation's re-seal binds the current spelling, so the cell no longer needs the old one.
    resealed = PostgresStore._reencrypt_value(cipher, old, current)
    assert cipher.decrypt(resealed, aad=bytes(current)) == DETAIL
    with pytest.raises(CipherError):
        cipher.decrypt(resealed, aad=current.legacy)


async def test_the_old_spelling_does_not_open_another_rows_cell() -> None:
    # The fallback binds the same key's old bytes, never a looser match: a detail sealed at one
    # timestamp does not open at a row that differs only in its timestamp, under either spelling.
    cipher = _keyed()
    old = cipher.encrypt(DETAIL, aad=_old_spelling("m-1", 1000.0, "received"))
    other = cell_aad("message_events", "detail", "m-1", 2000.0, "received")
    assert isinstance(other, LegacySpelledAAD)
    with pytest.raises(CipherError):
        cipher.decrypt(old, aad=other)


def test_only_an_integral_float_key_carries_an_old_spelling() -> None:
    # A plain str or int, and a non-integral float, spell the same both ways, so they carry none.
    for pk in (("m-1", 1000, "received"), ("m-1", 1000.5, "received"), ("m-1", "1000.0")):
        assert type(cell_aad("message_events", "detail", *pk)) is bytes
    neg = cell_aad("message_events", "detail", "m-1", -0.0, "received")
    assert isinstance(neg, LegacySpelledAAD) and neg.legacy == _old_spelling(
        "m-1", -0.0, "received"
    )


def test_an_old_spelling_survives_copy_and_pickle() -> None:
    aad = cell_aad("message_events", "detail", "m-1", 1000.0, "received")
    assert isinstance(aad, LegacySpelledAAD)
    for twin in (copy.copy(aad), copy.deepcopy(aad), pickle.loads(pickle.dumps(aad))):
        assert isinstance(twin, LegacySpelledAAD)
        assert twin == aad and twin.legacy == aad.legacy
