# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #6613: every store backend refuses a reference snapshot whose keys some backend could not
hold exactly, before its transaction, as ``SetState`` refuses such a state key on every backend.

The rules: two keys that differ only by trailing spaces (SQL Server pads them in ``pk_reference``),
a key holding U+0000 (Postgres text cannot store it), and a key holding a surrogate code point (no
backend stores one). The SQLite store is opened for real; the
Postgres and SQL Server stores are built bare with ``object.__new__``, so each test shows the guard
runs before the store touches its cipher or its database. Not env-gated.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from messagefoundry.store.base import ReferenceKeyCollision, ReferenceSnapshotRefused
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.reference_keys import refuse_unstorable_reference_keys
from messagefoundry.store.sqlserver import SqlServerStore
from messagefoundry.store.store import MessageStore

#: Each refused shape, with the two ordinals (or the one) the refusal must name.
_COLLISIONS: tuple[tuple[dict[str, Any], int, int], ...] = (
    ({"MRN-1": 1, "MRN-1 ": 2}, 0, 1),
    ({"MRN-1  ": 1, "other": 2, "MRN-1 ": 3}, 0, 2),  # two padded keys, no bare one
    ({"MRN-1 ": 1, "other": 2, "MRN-1": 3}, 0, 2),  # the bare key comes later
)


def test_padded_keys_are_refused_naming_both_ordinals_and_no_key() -> None:
    for rows, first, later in _COLLISIONS:
        with pytest.raises(ReferenceKeyCollision, match="only by trailing spaces") as exc:
            refuse_unstorable_reference_keys("set", rows)
        text = str(exc.value)
        assert f"keys #{first} and #{later} differ" in text
        # The remedy: a lone padded key is accepted, so keeping it padded would miss every lookup.
        assert "remove one of the two and strip the trailing spaces from the one kept" in text
        assert "MRN" not in text and "sha256" not in text  # nothing of the key (PHI)
        assert isinstance(exc.value, ReferenceSnapshotRefused)


def test_a_nul_in_a_key_is_refused_naming_its_ordinal_and_no_key() -> None:
    with pytest.raises(ReferenceSnapshotRefused, match=r"key #1 contains U\+0000") as exc:
        refuse_unstorable_reference_keys("set", {"A": 1, "MRN\x00-2": 2})
    assert "MRN" not in str(exc.value)
    assert "at the source, strip the NUL from that key or remove the key" in str(exc.value)
    assert not isinstance(exc.value, ReferenceKeyCollision)


def test_a_surrogate_in_a_key_is_refused_naming_its_ordinal_and_no_key() -> None:
    """No backend stores a surrogate code point: before this, the bind raised a bare
    ``UnicodeEncodeError`` naming no set, rule or row. A lone one and a pair held as two code
    points are each refused; the control, the same character as one code point, passes."""
    for key in ("MRN-" + chr(0xD800), "MRN-" + chr(0xD83D) + chr(0xDE00)):
        with pytest.raises(ReferenceSnapshotRefused, match="key #1 contains a surrogate") as exc:
            refuse_unstorable_reference_keys("set", {"A": 1, key: 2})
        assert "MRN" not in str(exc.value)
        assert "at the source, write a surrogate pair as its one character" in str(exc.value)
        assert "strip a lone surrogate from that key or remove the key" in str(exc.value)
    refuse_unstorable_reference_keys("set", {"MRN-\U0001f600": 1, "café": 2})


def test_keys_that_every_backend_holds_exactly_pass() -> None:
    """The controls: a lone trailing space, a leading space, a trailing tab, a case variant and
    another control character are each distinct on every backend and pass."""
    refuse_unstorable_reference_keys("set", {"a ": 1, " a": 2, "a\t": 3, "A": 4, "b\x01": 5})
    refuse_unstorable_reference_keys("set", {})


@pytest.mark.parametrize("rows", [{"MRN-1": 1, "MRN-1 ": 2}, {"MRN\x00": 1}])
async def test_the_sqlite_store_refuses_and_keeps_the_last_good_snapshot(
    tmp_path: Path, rows: dict[str, Any]
) -> None:
    """SQLite stores both keys, so before this it took the snapshot. The refusal comes before the
    transaction: the prior snapshot stays active, in the view and in the table."""
    store = await MessageStore.open(tmp_path / "r.db")
    try:
        await store.write_reference_snapshot(name="codes", version="v1", rows={"A": "1"})
        with pytest.raises(ReferenceSnapshotRefused):
            await store.write_reference_snapshot(name="codes", version="v2", rows=rows)
        assert store.reference_view()["codes"] == {"A": "1"}
        stored = await (await store._db.execute("SELECT version, key FROM reference")).fetchall()
        assert [(r["version"], r["key"]) for r in stored] == [("v1", "A")]
    finally:
        await store.close()


@pytest.mark.parametrize("store_class", [PostgresStore, SqlServerStore])
@pytest.mark.parametrize("rows", [{"MRN-1": 1, "MRN-1 ": 2}, {"MRN\x00": 1}])
async def test_the_server_stores_refuse_before_touching_anything(
    store_class: type[Any], rows: dict[str, Any]
) -> None:
    """A bare store has no cipher, pool or cache, so any work before the guard would fail with an
    AttributeError instead of the refusal."""
    store = object.__new__(store_class)
    with pytest.raises(ReferenceSnapshotRefused):
        await store.write_reference_snapshot(name="codes", version="v1", rows=rows)


def test_the_key_refusals_are_exported_where_callers_look() -> None:
    """BACKLOG #6613: ``StateKeyError`` is raised in a Handler author's own code, so it is on the
    package root beside ``SetState``; the reference refusals are in ``store.base.__all__``."""
    import messagefoundry
    from messagefoundry.config.wiring import StateKeyError
    from messagefoundry.store import base

    assert "StateKeyError" in messagefoundry.__all__
    assert messagefoundry.StateKeyError is StateKeyError
    assert {"ReferenceKeyCollision", "ReferenceSnapshotRefused"} <= set(base.__all__)
