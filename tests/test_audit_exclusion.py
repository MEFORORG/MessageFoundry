# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``AuditExclusion`` compares exactly and refuses a malformed exclusion (BACKLOG #6496).

The behaviour runs here on SQLite. No Postgres or SQL Server is reachable from a plain test run, so
the SQL each of those backends gets is pinned as text below, and their own suites run the shared
contract in ``tests/_audit_exclusion_exact_contract.py`` when ``MEFOR_TEST_POSTGRES`` or
``MEFOR_TEST_SQLSERVER`` is set. ``HIDDEN_FROM_READERS_WITHOUT_USERS_MANAGE`` is constructed when
this module imports it, so collection proves the constructor checks accept that constant; it says
nothing about an exclusion built in a module this one does not import.
"""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from messagefoundry.auth.audit_visibility import HIDDEN_FROM_READERS_WITHOUT_USERS_MANAGE
from messagefoundry.config.settings import StoreBackend
from messagefoundry.store.audit_exclusion import AuditExclusion
from messagefoundry.store.store import MessageStore
from tests._audit_exclusion_exact_contract import (
    EXACT_EXCLUSION,
    HIDDEN,
    SHOWN,
    check_exclusion_is_exact,
)


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "exclusion.db")
    try:
        yield s
    finally:
        await s.close()


async def test_the_exclusion_is_exact_on_sqlite(store: MessageStore) -> None:
    await check_exclusion_is_exact(store, "sqlite")


def _sql(ex: AuditExclusion, dialect: StoreBackend) -> tuple[list[str], list[str]]:
    params: list[str] = []

    def bind(value: str) -> str:
        params.append(value)
        return f"${len(params)}" if dialect is StoreBackend.POSTGRES else "?"

    return ex.clauses(bind, dialect=dialect), params


@pytest.mark.parametrize("collation", ["NOCASE", "RTRIM"])
def test_the_exclusion_overrides_a_loose_column_collation(collation: str) -> None:
    """A column declared case- or trailing-space-insensitive would have the plain ``=`` and ``IN``
    hide its variants; the predicate's own collation must win over the column's."""
    clauses, params = _sql(EXACT_EXCLUSION, StoreBackend.SQLITE)
    db = sqlite3.connect(":memory:")
    try:
        db.execute(
            f"CREATE TABLE audit_log (action TEXT COLLATE {collation} NOT NULL,"
            f" detail TEXT COLLATE {collation})"
        )
        db.executemany("INSERT INTO audit_log VALUES (?, ?)", HIDDEN + SHOWN)
        where = " AND ".join(clauses)
        got = db.execute(f"SELECT action, detail FROM audit_log WHERE {where}", params).fetchall()
    finally:
        db.close()
    assert sorted(got, key=repr) == sorted(SHOWN, key=repr)


_SMALL = AuditExclusion(actions=frozenset({"a.one", "a.two"}), rows=frozenset({("a.three", "d")}))
_MSSQL_COL = "(action + N'|') COLLATE Latin1_General_100_BIN2"
_MSSQL_DET = "(COALESCE(detail, '') + N'|') COLLATE Latin1_General_100_BIN2"
_MSSQL_VAL = "(CAST(? AS NVARCHAR(MAX)) + N'|')"


@pytest.mark.parametrize(
    ("dialect", "expected"),
    [
        pytest.param(
            StoreBackend.SQLITE,
            [
                "(action) COLLATE BINARY NOT IN (?, ?)",
                "NOT ((action) COLLATE BINARY = ? AND (COALESCE(detail, '')) COLLATE BINARY = ?)",
            ],
            id="sqlite-binary",
        ),
        pytest.param(
            StoreBackend.POSTGRES,
            [
                '(action) COLLATE "C" NOT IN ($1, $2)',
                'NOT ((action) COLLATE "C" = $3 AND (COALESCE(detail, \'\')) COLLATE "C" = $4)',
            ],
            id="postgres-c",
        ),
        # The sentinel is the trailing-space half; the module docstring says why BIN2 alone is not.
        pytest.param(
            StoreBackend.SQLSERVER,
            [
                f"{_MSSQL_COL} NOT IN ({_MSSQL_VAL}, {_MSSQL_VAL})",
                f"NOT ({_MSSQL_COL} = {_MSSQL_VAL} AND {_MSSQL_DET} = {_MSSQL_VAL})",
            ],
            id="sqlserver-bin2-sentinel",
        ),
    ],
)
def test_each_backend_gets_an_exact_predicate(dialect: StoreBackend, expected: list[str]) -> None:
    assert _sql(_SMALL, dialect) == (expected, ["a.one", "a.two", "a.three", "d"])


@pytest.mark.parametrize("dialect", list(StoreBackend))
def test_no_value_reaches_the_sql_text(dialect: StoreBackend) -> None:
    clauses, params = _sql(HIDDEN_FROM_READERS_WITHOUT_USERS_MANAGE, dialect)
    text = " AND ".join(clauses)
    assert params and not [p for p in params if p in text], text


_UNUSABLE = "non-empty string with no surrounding whitespace"


@pytest.mark.parametrize(
    ("actions", "rows", "reason"),
    [
        pytest.param(frozenset({""}), frozenset(), _UNUSABLE, id="empty-action"),
        pytest.param(frozenset({" "}), frozenset(), _UNUSABLE, id="blank-action"),
        pytest.param(frozenset({"a.one "}), frozenset(), _UNUSABLE, id="padded-action"),
        pytest.param(frozenset(), frozenset({("", "d")}), _UNUSABLE, id="empty-pair-action"),
        pytest.param(frozenset(), frozenset({(" a.one", "d")}), _UNUSABLE, id="padded-pair-action"),
        pytest.param(frozenset(), frozenset({("a.one", "")}), _UNUSABLE, id="empty-pair-detail"),
        pytest.param(frozenset(), frozenset({("a.one", "  ")}), _UNUSABLE, id="blank-pair-detail"),
        pytest.param(frozenset(), frozenset({("a.one", "d ")}), _UNUSABLE, id="padded-pair-detail"),
        pytest.param(frozenset(), frozenset({("a.one", None)}), _UNUSABLE, id="none-pair-detail"),
        pytest.param(
            frozenset({"a.one"}), frozenset({("a.one", "d")}), "redundant", id="redundant-pair"
        ),
    ],
)
def test_a_malformed_exclusion_is_refused(
    actions: frozenset[str], rows: frozenset[tuple[str, object]], reason: str
) -> None:
    with pytest.raises(ValueError, match=reason):
        AuditExclusion(actions=actions, rows=rows)  # type: ignore[arg-type]
