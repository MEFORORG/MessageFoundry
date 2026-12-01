# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #4917: the SQL Server state and reference key checks that need no server.

**Deliberately NOT env-gated**, so it runs everywhere. Each store here is built with
``object.__new__`` and given only the one attribute the method under test reads, so a test reaches
the check and nothing else. The live twins, which show the database itself behaving as these checks
assume, are in ``tests/test_sqlserver_store.py`` and run only on the hosted ``sqlserver-store`` legs.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import pytest

from messagefoundry.config.wiring import STATE_KEY_MAX_PAIR_UNITS, STATE_KEY_MAX_UNITS
from messagefoundry.store import sqlserver as ss
from messagefoundry.store.base import ReferenceKeyCollision
from messagefoundry.store.crypto import CipherError, UnauthenticatedCipherError
from messagefoundry.store.sqlserver import SqlServerStore


def _bare_store(rows: list[dict[str, Any]]) -> tuple[SqlServerStore, list[str]]:
    """A store whose ``_fetchall`` answers every query with ``rows`` and records the SQL."""
    store = object.__new__(SqlServerStore)
    seen: list[str] = []

    async def _fetchall(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        seen.append(sql)
        return rows

    store._fetchall = _fetchall  # type: ignore[method-assign]
    return store, seen


def test_the_state_ddl_matches_the_setstate_bounds_and_the_collation() -> None:
    """``SetState``'s bounds and the report are only as good as their constants: both key columns of
    the shipped ``state`` DDL are ``NVARCHAR(STATE_KEY_MAX_UNITS)`` under ``_STATE_KEY_COLLATION``,
    ``pk_state`` is the clustered key, and the pair bound fits its 900-byte cap at two bytes a
    unit. A widened column or a moved constant fails here, not only on the hosted legs."""
    (ddl,) = [stmt for stmt in ss._SCHEMA if "CREATE TABLE state (" in stmt]
    for column in ("namespace", "[key]"):
        assert re.search(
            rf"{re.escape(column)} NVARCHAR\({STATE_KEY_MAX_UNITS}\)"
            rf" COLLATE {ss._STATE_KEY_COLLATION} NOT NULL",
            ddl,
        ), column
    assert "CONSTRAINT pk_state PRIMARY KEY (namespace, [key])" in ddl  # clustered by default
    assert 2 * STATE_KEY_MAX_PAIR_UNITS <= 900 < 2 * (STATE_KEY_MAX_PAIR_UNITS + 1)


def _key_columns(state: str, reference: str = "Latin1_General_100_BIN2") -> list[dict[str, Any]]:
    """``sys.columns`` rows for the key columns of all three tables: ``state``'s under ``state``,
    ``reference``'s and ``reference_version``'s under ``reference`` (BACKLOG #6613)."""
    return [
        {"table_name": "state", "name": "namespace", "collation_name": state},
        {"table_name": "state", "name": "key", "collation_name": state},
        *(
            {"table_name": table, "name": column, "collation_name": reference}
            for table, columns in (
                ("reference", ("name", "version", "key")),
                ("reference_version", ("name", "version")),
            )
            for column in columns
        ),
    ]


async def test_bin2_key_tables_report_nothing(caplog: pytest.LogCaptureFixture) -> None:
    store, seen = _bare_store(_key_columns("Latin1_General_100_BIN2"))
    with caplog.at_level(logging.WARNING, logger=ss.__name__):
        assert await store._report_key_collations() is None
    assert caplog.records == []
    assert len(seen) == 1 and "sys.columns" in seen[0]
    for table in ("state", "reference", "reference_version"):
        assert f"OBJECT_ID('{table}')" in seen[0]


async def test_absent_key_tables_report_nothing(caplog: pytest.LogCaptureFixture) -> None:
    store, _ = _bare_store([])
    with caplog.at_level(logging.WARNING, logger=ss.__name__):
        assert await store._report_key_collations() is None
    assert caplog.records == []


async def test_an_older_state_table_is_reported_and_not_repaired(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A table made before BACKLOG #1588 took the database default. The report names it at
    WARNING, says nothing is repaired, and issues only the one metadata read: no ALTER, no UPDATE."""
    store, seen = _bare_store(_key_columns("SQL_Latin1_General_CP1_CI_AS"))
    with caplog.at_level(logging.WARNING, logger=ss.__name__):
        found = await store._report_key_collations()
    assert found == "SQL_Latin1_General_CP1_CI_AS"
    (record,) = caplog.records
    assert record.levelno == logging.WARNING
    text = record.getMessage()
    assert "SQL_Latin1_General_CP1_CI_AS" in text and ss._STATE_KEY_COLLATION in text
    assert "state table" in text and "does not repair" in text
    assert len(seen) == 1 and seen[0].lstrip().upper().startswith("SELECT")


async def test_a_folding_reference_table_is_reported_on_its_own(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #6613: the ``reference`` and ``reference_version`` key columns are reported too, in
    one WARNING naming those tables and their own remedy. Only ``state``'s collation is returned,
    since only it feeds the state-cache note; here that is ``None``."""
    store, _ = _bare_store(
        _key_columns("Latin1_General_100_BIN2", reference="Latin1_General_CI_AS")
    )
    with caplog.at_level(logging.WARNING, logger=ss.__name__):
        assert await store._report_key_collations() is None
    (record,) = caplog.records
    text = record.getMessage()
    assert "reference.key" in text and "reference_version.name" in text
    assert "reference_version.key" not in text and "Latin1_General_CI_AS" in text
    assert "does not repair" in text and "materializes each set from its source" in text


@pytest.mark.parametrize(
    "collation",
    [
        "Latin1_General_BIN2",
        "SQL_Latin1_General_CP850_BIN2",
        "Latin1_General_100_BIN",
        "Latin1_General_100_BIN2_UTF8",
    ],
)
async def test_any_binary_collation_reports_nothing(collation: str) -> None:
    """A binary collation compares code points, so it cannot merge case variants."""
    store, _ = _bare_store(_key_columns(collation, reference=collation))
    assert await store._report_key_collations() is None


async def test_one_drifted_column_is_enough_to_report() -> None:
    rows = _key_columns("Latin1_General_100_BIN2")
    rows[1]["collation_name"] = "Latin1_General_CI_AS"  # state.key alone
    store, _ = _bare_store(rows)
    assert await store._report_key_collations() == "Latin1_General_CI_AS"


@pytest.mark.parametrize("folded", ["SQL_Latin1_General_CP1_CI_AS", None])
@pytest.mark.parametrize("error", [UnauthenticatedCipherError, CipherError])
async def test_only_an_unauthenticated_row_names_the_drifted_collation(
    monkeypatch: pytest.MonkeyPatch, folded: str | None, error: type[CipherError]
) -> None:
    """The keyed symptom of a merged row is a failed AEAD tag at the cache warm-up, which the
    cipher raises as ``UnauthenticatedCipherError``. It still fails closed, and when the report
    found a folding collation the error carries a note naming it. The controls: with no drift
    found there is no note, and a plain ``CipherError`` (such as a malformed cell) carries none
    either, since a merged row cannot cause it (BACKLOG #6613). A key not supplied also raises
    ``UnauthenticatedCipherError``, so it carries the note, which names only a possible cause."""

    def _refuse(*args: Any, **kwargs: Any) -> Any:
        raise error("could not decrypt a state row")

    monkeypatch.setattr(ss, "decrypt_json_cell", _refuse)
    store, _ = _bare_store([{"namespace": "ns", "key": "k", "value": "mfenc:x"}])
    store._cipher = object()  # type: ignore[assignment]
    with pytest.raises(error) as raised:
        await store._load_state_cache(folded_collation=folded)
    assert type(raised.value) is error
    notes = getattr(raised.value, "__notes__", [])
    if folded is not None and error is UnauthenticatedCipherError:
        assert any(folded in n and "may have been" in n for n in notes)
    else:
        assert notes == []


async def test_reference_keys_differing_only_by_trailing_spaces_are_refused() -> None:
    """``pk_reference`` pads trailing spaces, so these would raise a PK duplicate mid-transaction.
    The write refuses first, through the guard every backend shares (BACKLOG #6613), naming both
    keys by ordinal only: no value, and no hash of one. The rule's own cases and controls are in
    ``tests/test_reference_key_guard.py``; this shows the SQL Server write reaches it."""
    store = object.__new__(SqlServerStore)
    with pytest.raises(ReferenceKeyCollision, match="only by trailing spaces") as exc:
        await store.write_reference_snapshot(
            name="set", version="v1", rows={"MRN-1": 1, "MRN-1 ": 2}
        )
    text = str(exc.value)
    assert "keys #0 and #1 differ" in text
    assert "MRN" not in text and "sha256" not in text  # nothing of the key (PHI)


def test_the_width_guard_counts_utf16_units_against_the_column_widths() -> None:
    """The name is ``NVARCHAR(256)`` and the key ``NVARCHAR(450)``, counted in UTF-16 code units:
    each is accepted at its width and refused one unit over, an astral character counting two. The
    guard's constants are pinned to the shipped DDL, so a widened column fails here."""
    (ddl,) = [stmt for stmt in ss._SCHEMA if "CREATE TABLE reference (" in stmt]
    assert f"name NVARCHAR({ss._REFERENCE_NAME_MAX_UNITS}) COLLATE" in ddl
    assert f"[key] NVARCHAR({ss._REFERENCE_KEY_MAX_UNITS}) COLLATE" in ddl
    assert (ss._REFERENCE_NAME_MAX_UNITS, ss._REFERENCE_KEY_MAX_UNITS) == (256, 450)
    store = object.__new__(SqlServerStore)
    astral = "\U0001f600"
    store._guard_reference_widths("n" * 256, {"k" * 450: 1, astral * 225: 2})
    with pytest.raises(ValueError, match=r"NVARCHAR\(256\) \(257 UTF-16 code units\)"):
        store._guard_reference_widths("n" * 255 + astral, {})
    with pytest.raises(ValueError, match=r"key #1 exceeds NVARCHAR\(450\) \(452 UTF-16"):
        store._guard_reference_widths("set", {"a": 1, astral * 226: 2})
