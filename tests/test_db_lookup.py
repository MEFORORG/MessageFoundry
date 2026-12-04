# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tests for handler-callable live db_lookup (ADR 0010).

Covers the accessor + active-runner indirection (config/db_lookup.py), the pooled executor against a
FAKED aioodbc pool (transports/database.py), the DatabaseLookup factory + Registry table (config/
wiring.py), the fail-closed egress gate, and the end-to-end dry-run-raises behavior. Synthetic data only.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import sys
import types
from decimal import Decimal
from typing import Any

import pytest

from messagefoundry import db_lookup
from messagefoundry.config.db_lookup import DbLookupError, activated
from messagefoundry.config.run_context import RunContext
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    MLLP,
    DatabaseLookup,
    Registry,
    WiringError,
    build_inbound_connection,
)
from messagefoundry.pipeline import dryrun, wiring_runner
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStatus
from messagefoundry.transports import database
from messagefoundry.transports.database import DatabaseLookupExecutor
from messagefoundry.transports.egress import check_lookup_allowed
from tests._fake_dbapi_driver import DriverError

# --- a faked aioodbc pool/conn/cursor (no driver, no DB) ----------------------


class _FakeCursor:
    """A cursor over ``rows`` that counts every row it hands out, so a test can see how much of a
    result left the driver, not only what the executor returned. ``max_batch`` makes ``fetchmany``
    return fewer rows than asked, as a real driver may while more remain."""

    def __init__(
        self,
        rows: list[tuple[Any, ...]],
        columns: list[str],
        error: Exception | None,
        max_batch: int | None = None,
    ):
        self._rows = rows
        self._columns = columns
        self._error = error
        self._max_batch = max_batch
        self._pos = 0
        self.description = [(c,) for c in columns] if columns else None
        self.executed: tuple[str, tuple[Any, ...]] | None = None
        self.fetched = 0
        self.fetchall_calls = 0

    async def execute(self, sql: str, params: tuple[Any, ...]) -> None:
        self.executed = (sql, params)
        if self._error is not None:
            raise self._error

    def _take(self, n: int) -> list[tuple[Any, ...]]:
        out = self._rows[self._pos : self._pos + n]
        self._pos += len(out)
        self.fetched += len(out)
        return out

    async def fetchall(self) -> list[tuple[Any, ...]]:
        self.fetchall_calls += 1
        return self._take(len(self._rows))

    async def fetchmany(self, size: int) -> list[tuple[Any, ...]]:
        return self._take(min(size, self._max_batch) if self._max_batch else size)


class _FakeConn:
    def __init__(self, cursor: _FakeCursor):
        self._cursor = cursor

    async def cursor(self) -> _FakeCursor:
        return self._cursor


class _FakePool:
    def __init__(self, cursor: _FakeCursor):
        self.cursor_obj = cursor
        self.acquired = 0
        self.released = 0
        self.closed = False

    async def acquire(self) -> _FakeConn:
        self.acquired += 1
        return _FakeConn(self.cursor_obj)

    async def release(self, conn: _FakeConn) -> None:
        self.released += 1

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


def _patch_pool(
    monkeypatch: pytest.MonkeyPatch,
    *,
    rows: list[tuple[Any, ...]] | None = None,
    columns: list[str] | None = None,
    error: Exception | None = None,
    max_batch: int | None = None,
) -> _FakePool:
    """Replace the module-level _make_pool so the executor gets a fake pool (no aioodbc, no DB)."""
    pool = _FakePool(_FakeCursor(rows or [], columns or [], error, max_batch))

    async def fake_make_pool(
        dsn: str, pool_max: int, *, autocommit: bool, login_timeout: int | None
    ) -> _FakePool:
        return pool

    monkeypatch.setattr(database, "_make_pool", fake_make_pool)
    return pool


_CONN = {"clarity": {"server": "db.local", "database": "Clarity"}}


# --- accessor + active-runner indirection ------------------------------------


def test_db_lookup_raises_with_no_active_runner() -> None:
    # Outside a live Handler (Router / dry-run / no lookups) there is no runner → fail loud.
    with pytest.raises(DbLookupError, match="unavailable here"):
        db_lookup("clarity", "SELECT 1", {})


def test_db_lookup_delegates_to_active_runner() -> None:
    calls: list[tuple[str, str, Any]] = []

    def runner(connection: str, statement: str, params: Any) -> list[dict[str, Any]]:
        calls.append((connection, statement, params))
        return [{"npi": "123"}]

    with activated(runner):
        rows = db_lookup("clarity", "SELECT npi FROM p WHERE mrn = :mrn", {"mrn": "M1"})
    assert rows == [{"npi": "123"}]
    assert calls == [("clarity", "SELECT npi FROM p WHERE mrn = :mrn", {"mrn": "M1"})]
    # The runner is reset on exit — calling again raises.
    with pytest.raises(DbLookupError):
        db_lookup("clarity", "SELECT 1", {})


# --- the pooled executor (faked driver) --------------------------------------


async def test_executor_query_returns_rows_as_dicts(monkeypatch: pytest.MonkeyPatch) -> None:
    pool = _patch_pool(
        monkeypatch, rows=[("123", "Smith"), ("456", "Jones")], columns=["npi", "name"]
    )
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    rows = await ex.query("clarity", "SELECT npi, name FROM p WHERE mrn = :mrn", {"mrn": "M1"})
    assert rows == [{"npi": "123", "name": "Smith"}, {"npi": "456", "name": "Jones"}]
    # :name placeholders are translated to positional and bound in order.
    assert pool.cursor_obj.executed is not None
    sql, params = pool.cursor_obj.executed
    assert ":mrn" not in sql and "?" in sql
    assert params == ("M1",)
    # Two borrows: the login role probe's when the pool first opened (BACKLOG #2617), then the
    # lookup's. Each connection is always released.
    assert pool.acquired == 2 and pool.released == 2


async def test_executor_empty_result(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_pool(monkeypatch, rows=[], columns=["npi"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    assert await ex.query("clarity", "SELECT npi FROM p WHERE mrn = :mrn", {"mrn": "X"}) == []


async def test_executor_unknown_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_pool(monkeypatch)
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    with pytest.raises(DbLookupError, match="no DatabaseLookup connection named 'nope'"):
        await ex.query("nope", "SELECT 1", {})


async def test_executor_missing_param(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_pool(monkeypatch, columns=["npi"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    with pytest.raises(DbLookupError, match="missing parameter"):
        await ex.query("clarity", "SELECT npi FROM p WHERE mrn = :mrn", {})  # no 'mrn'


async def test_executor_db_error_is_phi_free(monkeypatch: pytest.MonkeyPatch) -> None:
    # A driver error carrying a SQLSTATE (args[0]) is wrapped as DbLookupError naming the connection +
    # state only — never the statement, params, or data.
    pool = _patch_pool(monkeypatch, columns=["npi"], error=DriverError("08S01", "connection reset"))
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    secret_sql = "SELECT npi FROM patient WHERE ssn = :ssn"
    with pytest.raises(DbLookupError) as ei:
        await ex.query("clarity", secret_sql, {"ssn": "000-00-0000"})
    msg = str(ei.value)
    assert "clarity" in msg and "08S01" in msg
    assert "ssn" not in msg and "000-00-0000" not in msg and "patient" not in msg
    assert pool.released == 2  # the role probe's borrow and the lookup's, released even on error


async def test_executor_aclose_closes_pools(monkeypatch: pytest.MonkeyPatch) -> None:
    pool = _patch_pool(monkeypatch, columns=["x"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    await ex.query("clarity", "SELECT x", {})  # opens the pool lazily
    await ex.aclose()
    assert pool.closed is True


def test_executor_requires_server_and_database() -> None:
    with pytest.raises(ValueError, match="requires a 'database'"):
        DatabaseLookupExecutor(
            {"bad": {"server": "db.local"}}, egress=EgressSettings(deny_by_default=False)
        )


# --- the row ceiling, charged at the fetch (BACKLOG #1730) --------------------


def _capped(max_rows: Any) -> dict[str, dict[str, Any]]:
    return {"clarity": {"server": "db.local", "database": "Clarity", "max_rows": max_rows}}


async def test_executor_refuses_a_result_over_max_rows_at_the_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 10,000 matching rows against a ceiling of 3: the lookup is refused, and the driver handed out
    # max_rows + 1 rows, not the whole result. Before #1730 the executor ran fetchall and returned
    # all 10,000.
    rows = [(f"NPI{i}", f"SSN-{i}") for i in range(10_000)]
    pool = _patch_pool(monkeypatch, rows=rows, columns=["npi", "ssn"])
    ex = DatabaseLookupExecutor(_capped(3), egress=EgressSettings(deny_by_default=False))
    with pytest.raises(DbLookupError) as ei:
        await ex.query("clarity", "SELECT npi, ssn FROM patient WHERE mrn = :mrn", {"mrn": "M1"})
    msg = str(ei.value)
    assert "clarity" in msg and "max_rows=3" in msg
    # PHI-free: no row value, no statement text, no parameter.
    assert "NPI0" not in msg and "SSN-" not in msg and "patient" not in msg and "M1" not in msg
    assert pool.cursor_obj.fetched == 4
    assert pool.cursor_obj.fetchall_calls == 0
    # The role probe's borrow (BACKLOG #2617) and the lookup's; the lookup's goes back even on a
    # refusal.
    assert pool.released == 2


async def test_executor_returns_a_result_of_exactly_max_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The boundary: max_rows rows is a full answer, not an overflow.
    pool = _patch_pool(monkeypatch, rows=[("1",), ("2",), ("3",)], columns=["npi"])
    ex = DatabaseLookupExecutor(_capped(3), egress=EgressSettings(deny_by_default=False))
    rows = await ex.query("clarity", "SELECT npi FROM p", {})
    assert rows == [{"npi": "1"}, {"npi": "2"}, {"npi": "3"}]
    assert pool.cursor_obj.fetched == 3


async def test_executor_ceiling_holds_when_the_driver_returns_short_batches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A driver may return fewer rows than asked while more remain. The executor keeps asking, so a
    # short batch neither hides an overflow nor cuts a legal result short.
    under = _patch_pool(monkeypatch, rows=[(i,) for i in range(5)], columns=["n"], max_batch=2)
    assert (
        len(
            await DatabaseLookupExecutor(
                _capped(5), egress=EgressSettings(deny_by_default=False)
            ).query("clarity", "SELECT n FROM t", {})
        )
        == 5
    )
    assert under.cursor_obj.fetched == 5

    over = _patch_pool(monkeypatch, rows=[(i,) for i in range(50)], columns=["n"], max_batch=2)
    with pytest.raises(DbLookupError, match="max_rows=5"):
        await DatabaseLookupExecutor(
            _capped(5), egress=EgressSettings(deny_by_default=False)
        ).query("clarity", "SELECT n FROM t", {})
    assert over.cursor_obj.fetched == 6


async def test_executor_default_ceiling_is_500(monkeypatch: pytest.MonkeyPatch) -> None:
    # A lookup that sets no max_rows gets DEFAULT_DB_LOOKUP_MAX_ROWS: 500 rows pass, 501 refuse.
    assert database.DEFAULT_DB_LOOKUP_MAX_ROWS == 500
    _patch_pool(monkeypatch, rows=[(i,) for i in range(500)], columns=["n"])
    assert (
        len(
            await DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False)).query(
                "clarity", "SELECT n FROM t", {}
            )
        )
        == 500
    )

    pool = _patch_pool(monkeypatch, rows=[(i,) for i in range(5_000)], columns=["n"])
    with pytest.raises(DbLookupError, match="max_rows=500"):
        await DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False)).query(
            "clarity", "SELECT n FROM t", {}
        )
    assert pool.cursor_obj.fetched == 501


async def test_executor_max_rows_zero_removes_the_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    # The documented opt-out, same convention as poll_max_rows: 0 means no ceiling, read by fetchall.
    pool = _patch_pool(monkeypatch, rows=[(i,) for i in range(2_000)], columns=["n"])
    rows = await DatabaseLookupExecutor(
        _capped(0), egress=EgressSettings(deny_by_default=False)
    ).query("clarity", "SELECT n FROM t", {})
    assert len(rows) == 2_000
    assert pool.cursor_obj.fetchall_calls == 1


@pytest.mark.parametrize(
    "bad", [-1, -1234, True, "many-9876", 2.5, float("inf"), float("nan"), Decimal("2.5")]
)
def test_executor_refuses_a_bad_max_rows_at_construction(bad: Any) -> None:
    # Refused where serve and messagefoundry check build the executor, not at the first message. A
    # bool is an int to Python, so True would otherwise mean a ceiling of one row, and int(2.5) is 2.
    with pytest.raises(ValueError, match="DatabaseLookup 'clarity' max_rows") as ei:
        DatabaseLookupExecutor(_capped(bad), egress=EgressSettings(deny_by_default=False))
    # The value arrives env()-resolved, so the refusal withholds it, chain included (BACKLOG #1183).
    assert str(bad) not in str(ei.value)
    assert ei.value.__cause__ is None


@pytest.mark.parametrize(("given", "rows_allowed"), [("7", 7), (7.0, 7), ("0", None)])
def test_executor_reads_an_env_resolved_max_rows(given: Any, rows_allowed: int | None) -> None:
    # env() values arrive as strings; a whole float is a whole number.
    assert (
        DatabaseLookupExecutor(
            _capped(given), egress=EgressSettings(deny_by_default=False)
        )._max_rows["clarity"]
        == rows_allowed
    )


# --- read-only statement gate, defence in depth (SEC-009 / ADR 0010) ---------


async def test_insert_lookup_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    # A write statement is rejected BEFORE it reaches the autocommit pool — the fake cursor never runs.
    pool = _patch_pool(monkeypatch, columns=["x"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        await ex.query("clarity", "INSERT INTO t VALUES (1)", None)
    assert pool.cursor_obj.executed is None  # the write never reached/committed


@pytest.mark.parametrize(
    "stmt",
    [
        "UPDATE t SET x=1",
        "DELETE FROM t",
        "MERGE t USING s ON t.id=s.id WHEN MATCHED THEN UPDATE SET x=1",
        "EXEC sp_foo",
        "EXECUTE dbo.bar",
        "  exec sp_lower ",
    ],
)
async def test_update_and_exec_rejected(monkeypatch: pytest.MonkeyPatch, stmt: str) -> None:
    pool = _patch_pool(monkeypatch, columns=["x"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        await ex.query("clarity", stmt, None)
    assert pool.cursor_obj.executed is None


async def test_multi_statement_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    pool = _patch_pool(monkeypatch, columns=["x"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        await ex.query("clarity", "SELECT 1; DROP TABLE t", None)
    assert pool.cursor_obj.executed is None


async def test_select_with_leading_comment_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    # A leading comment preamble and a CTE both pass the gate and execute on the fake.
    pool = _patch_pool(monkeypatch, rows=[("123",)], columns=["npi"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    rows = await ex.query(
        "clarity", "-- comment\nSELECT npi FROM provider WHERE mrn = :mrn", {"mrn": "M1"}
    )
    assert rows == [{"npi": "123"}]
    assert pool.cursor_obj.executed is not None

    pool2 = _patch_pool(monkeypatch, rows=[("1",)], columns=["c"])
    ex2 = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    assert await ex2.query("clarity", "WITH cte AS (SELECT 1 AS c) SELECT * FROM cte", None) == [
        {"c": "1"}
    ]
    assert pool2.cursor_obj.executed is not None


async def test_trailing_semicolon_select_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    # A single trailing ';' (with only whitespace/comments after) is NOT a second statement.
    pool = _patch_pool(monkeypatch, rows=[("1",)], columns=["c"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    assert await ex.query("clarity", "SELECT 1 AS c ;  ", None) == [{"c": "1"}]
    assert pool.cursor_obj.executed is not None


# --- write-shaped statements that still OPEN with SELECT/WITH (BACKLOG #1574, #1658) ---------
#
# Each of these passed the former leading-token gate: it read the first six characters and then only
# looked for a ';'. Opening with SELECT or WITH never meant the rest was a read, and T-SQL needs no
# ';' between statements, so the chain shapes below are two statements the ';' rule cannot see.


@pytest.mark.parametrize(
    "stmt",
    [
        # #1574: SELECT ... INTO writes a table while opening with SELECT.
        "SELECT * INTO staging_copy FROM patients",
        "select mrn, name into #tmp from patients",
        # #1574: a CTE preamble followed by a terminal write.
        "WITH doomed AS (SELECT id FROM patients) "
        "DELETE FROM patients WHERE id IN (SELECT id FROM doomed)",
        "WITH c AS (SELECT 1 AS x) UPDATE patients SET mrn='X' FROM c",
        "WITH c AS (SELECT 1 AS x) INSERT INTO audit SELECT x FROM c",
        # #1658: a chained write with NO semicolon between the statements.
        "SELECT 1 UPDATE patients SET mrn='X'",
        "SELECT mrn FROM p WHERE id=1 DELETE FROM p",
        "SELECT 1 MERGE t USING s ON t.id=s.id WHEN MATCHED THEN DELETE",
        "SELECT 1 EXEC sp_who",
        "SELECT 1 DROP TABLE patients",
        # EXEC of dynamic SQL is a statement, not the scalar-function form the gate tolerates.
        "SELECT 1 EXEC('DELETE FROM patients')",
        # A comment preamble cannot mask any of it.
        "-- harmless preamble\nSELECT * INTO copy FROM patients",
        "/* harmless preamble */ SELECT * INTO copy FROM patients",
    ],
)
async def test_write_shaped_select_and_cte_rejected(
    monkeypatch: pytest.MonkeyPatch, stmt: str
) -> None:
    pool = _patch_pool(monkeypatch, columns=["x"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        await ex.query("clarity", stmt, None)
    assert pool.cursor_obj.executed is None  # the write never reached/committed


@pytest.mark.parametrize(
    "stmt",
    [
        # An unreadable remainder is refused rather than guessed at.
        "SELECT 1 /* never closed",
        "SELECT 'never closed",
        "SELECT [never closed",
        # The first token must be the whole word, not a prefix of a longer one.
        "SELECTX 1",
        "WITHOUT ROWID",
    ],
)
def test_unreadable_or_non_select_head_rejected(stmt: str) -> None:
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        database._require_read_only(stmt)


@pytest.mark.parametrize(
    "stmt",
    [
        # The benign CTE contract (shipped, pinned above) restated against the predicate directly.
        "WITH cte AS (SELECT 1 AS c) SELECT * FROM cte",
        "WITH c AS (SELECT 1 AS x) SELECT * FROM c;",
        # A write keyword INSIDE a literal or a quoted identifier is data, not a statement.
        "SELECT npi FROM provider WHERE note = 'DELETE FROM patients'",
        "SELECT note FROM t WHERE note = 'a;b'",
        "SELECT [delete] FROM t",
        'SELECT "update" FROM t',
        # A write keyword is only a keyword as a whole word.
        "SELECT update_ts, deleted_flag, into_bin FROM t",
        # Numeric literals of every T-SQL shape, none of them glued to a word.
        "SELECT 0x1F AS b, 0x AS e, 1e5 AS f, 1.5E-3 AS g, 12. AS h, $12.50 AS m FROM t",
        "SELECT TOP 10 x$1 FROM t WHERE n IN (1,2,3)",
        # Comments are skipped wherever they sit, and T-SQL block comments nest.
        "SELECT 1; -- trailing note",
        "SELECT /* nested /* deep */ still */ 1",
        # The #4954 words as data: in a literal, a T-SQL quoted identifier, a longer name or a comment.
        "SELECT note FROM t WHERE note = 'BEGIN TRAN RECEIVE UPDATETEXT WRITETEXT'",
        'SELECT [updatetext], "writetext" FROM t',
        "SELECT begin_ts, received_at, updatetext_flag, writetext_count FROM t",
        "SELECT 1 -- BEGIN TRAN\n",
    ],
)
def test_read_only_statements_still_admitted(stmt: str) -> None:
    database._require_read_only(stmt)  # admitted: returns rather than raising


# --- two bypasses of the keyword scan ------------------------------------------------------------
#
# Measured by calling _require_read_only at origin/main f0101de6ef. (1) The INSERT()/TRUNCATE()
# function-form exemption looked at the next SURVIVING token, and the scan drops a quoted identifier
# or a comment, so `INSERT [t](c)` read as a call: every _FUNCTION_FORM_BYPASSES row passed. (2) A number with a word glued to its end could tokenize as one non-keyword word (`0xUPDATE`
# became `0` and `XUPDATE`), while SQL Server reads `0x` then `UPDATE`. Of _GLUED_LITERAL_BYPASSES,
# `1e1INTO`, both `0xUPDATE` rows, `0x1FDELETE` and `1eINTO` passed; the rest were refused already,
# as a keyword, and stay as controls that the new refusal covers them too.

_FUNCTION_FORM_BYPASSES = [
    "SELECT 1 INSERT [patients](mrn) VALUES (1)",
    'SELECT 1 INSERT "patients"(mrn) VALUES (1)',
    "SELECT 1 INSERT `patients`(mrn) VALUES (1)",
    "SELECT 1 INSERT/**/(mrn) VALUES (1)",
    "SELECT 1 INSERT--x\n(mrn) VALUES (1)",
    "SELECT 1 TRUNCATE [patients](x)",
    # Whitespace is not "immediately". MySQL would accept a space; the gate refuses it, failing closed.
    "SELECT 1 INSERT (mrn) VALUES (1)",
]

_GLUED_LITERAL_BYPASSES = [
    "SELECT 1e1INTO copy FROM patients",
    "SELECT 0xUPDATE patients SET mrn='X'",
    "SELECT mrn FROM patients FOR 0xUPDATE",
    "SELECT 0xINSERT INTO audit SELECT 1",
    "SELECT 1.5INTO copy FROM patients",
    "SELECT 1E+1INTO copy FROM patients",
    "SELECT 1eINTO copy FROM patients",
    # Refused even where the hex digits swallow the keyword's head (`0xDE` then `LETE`): the glue is
    # the refusal, so the gate never rests on matching where SQL Server ends the literal.
    "SELECT 0x1FDELETE FROM patients",
    # A sigil then a digit is not taken as one name, so a keyword glued behind it is still refused
    # (on the generic dialect `@` and `#` can be operators, and `@1INTO` is `@`, `1`, `INTO`).
    "SELECT @1INTO copy FROM patients",
    "SELECT 1 #1INTO copy FROM patients",
]


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
@pytest.mark.parametrize("stmt", _FUNCTION_FORM_BYPASSES)
def test_function_form_exemption_needs_the_paren_right_after_the_keyword(
    stmt: str, dialect: str
) -> None:
    """Red mutation: test the next surviving token instead of the next raw character, and the quoted
    and commented shapes pass on the generic dialect."""
    with pytest.raises(DbLookupError, match="found a '(INSERT|TRUNCATE)' keyword"):
        database._require_read_only(stmt, dialect=dialect)


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
@pytest.mark.parametrize("stmt", _GLUED_LITERAL_BYPASSES)
def test_a_number_glued_to_a_word_is_refused(stmt: str, dialect: str) -> None:
    """Red mutation: drop the glue check from _scan_sql_tokens and `0x1FDELETE` passes."""
    with pytest.raises(DbLookupError, match="a number runs into a word"):
        database._require_read_only(stmt, dialect=dialect)


@pytest.mark.parametrize(
    "stmt",
    ["SELECT INSERT('abc', 1, 1, 'z') AS s", "SELECT TRUNCATE(1.234, 2) AS s"],
)
def test_mysql_scalar_insert_and_truncate_pass_on_the_generic_dialect_only(stmt: str) -> None:
    """MySQL's scalar INSERT()/TRUNCATE() share a keyword's name but are calls, so the generic dialect
    admits them. SQL Server has neither function, so the default dialect, the one db_lookup and
    DatabaseRef always use, refuses them.

    Red mutation: drop the dialect condition and the sqlserver half passes."""
    database._require_read_only(stmt, dialect="generic")
    with pytest.raises(DbLookupError, match="found a '(INSERT|TRUNCATE)' keyword"):
        database._require_read_only(stmt)
    with pytest.raises(DbLookupError, match="found a '(INSERT|TRUNCATE)' keyword"):
        database._require_read_only(stmt, dialect="sqlserver")


def test_an_unglued_keyword_after_a_number_is_still_seen() -> None:
    """Control for the glue rule: a separated keyword after a literal is refused as a keyword."""
    with pytest.raises(DbLookupError, match="found a 'UPDATE' keyword"):
        database._require_read_only("SELECT 0x UPDATE patients SET mrn='X'")


# --- BACKLOG #5259: misses measured after engine PR 2718 ---------------------------------------------
#
# Each row below passed _require_read_only at origin/main e0f5f744e0, measured by calling it. Nobody has
# run these against a server, and the tests make no claim about how one lexes them: the gate refuses
# each shape whatever a lexer does with it.

_SIGIL_GLUED_WRITES = [
    "SELECT * INTO#x FROM patients",
    "SELECT 1 EXEC@s",
    "SELECT 1 EXECUTE@s",
    "SELECT 1 DELETE#t",
    "SELECT 1 UPDATE@x SET a=1",
    "SELECT 1 INSERT#t(a) VALUES (1)",
]


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
@pytest.mark.parametrize("stmt", _SIGIL_GLUED_WRITES)
def test_a_write_keyword_glued_to_a_sigil_is_refused(stmt: str, dialect: str) -> None:
    """Item 1. A word used to run on through `#` and `@`, so `INTO#x` was one name that matched no
    keyword. Red mutation: let `_SQL_WORD_RE` continue a word through a sigil again."""
    with pytest.raises(DbLookupError, match="found a '(INTO|EXEC|EXECUTE|DELETE|UPDATE|INSERT)'"):
        database._require_read_only(stmt, dialect=dialect)


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
@pytest.mark.parametrize("stmt", ["SELECT#x FROM t", "WITH@c AS (SELECT 1) SELECT 1"])
def test_a_leading_select_glued_to_a_sigil_stays_refused(stmt: str, dialect: str) -> None:
    """Splitting a word at a sigil must not turn `SELECT#x`, one name before the split, into an
    admitted `SELECT`. Red mutation: drop the glue check on the first token."""
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        database._require_read_only(stmt, dialect=dialect)


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
@pytest.mark.parametrize(
    "stmt",
    [
        "SELECT * FROM #tmp",
        "SELECT @@ROWCOUNT AS n, @v AS v FROM ##global",
        "SELECT a#b, x$1 FROM t",
    ],
)
def test_sigil_names_that_hold_no_keyword_are_still_admitted(stmt: str, dialect: str) -> None:
    """Control for item 1: a leading sigil is still part of a name, and so is `$`."""
    database._require_read_only(stmt, dialect=dialect)


_CALL_ESCAPES = [
    "SELECT 1 {call sp_x}",
    "SELECT 1 {?= call sp_x(?)}",
    "SELECT 1 { CALL sp_x }",
    "SELECT 1 {/* note */call sp_x}",
    # db_lookup tests the text before `:r` becomes `?`, so the driver would get `{? = call ...}`.
    "SELECT 1 {:r = call dbo.p}",
    # Still inside the outer `{` after a nested escape closes.
    "SELECT 1 {?= {fn x()} call p}",
]


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
@pytest.mark.parametrize("stmt", _CALL_ESCAPES)
def test_an_odbc_call_escape_after_select_is_refused(stmt: str, dialect: str) -> None:
    """Item 3. Only a leading `{call}` was refused, by the first-token rule. Red mutation: drop the
    CALL check from the keyword loop."""
    with pytest.raises(DbLookupError, match="found a 'CALL' keyword"):
        database._require_read_only(stmt, dialect=dialect)


def test_a_bare_call_is_refused_on_the_generic_dialect_only() -> None:
    """Item 3. MySQL and PostgreSQL run a bare `CALL`; SQL Server has no such statement, so on the
    preset a `call` name is still admitted. Red mutation: refuse CALL only after `{` on generic too."""
    with pytest.raises(DbLookupError, match="found a 'CALL' keyword"):
        database._require_read_only("SELECT 1 CALL sp_x()", dialect="generic")
    database._require_read_only("SELECT call FROM calls")


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
def test_an_odbc_vendor_escape_is_refused(dialect: str) -> None:
    """The ODBC long form of `{call}` hides in what the T-SQL scan reads as a `--` comment.
    Red mutation: drop the `--(*` check, and the sqlserver preset admits it."""
    stmt = "SELECT 1 --(*vendor(Microsoft),product(ODBC) call dbo.p *)--"
    with pytest.raises(DbLookupError, match="found an ODBC vendor escape"):
        database._require_read_only(stmt, dialect=dialect)


_LONE_LINE_BREAKS = [
    "SELECT 1 --x\rDELETE FROM t",
    "SELECT 1 --x\x85DELETE FROM t",
    "SELECT 1 --x\u2028DELETE FROM t",
    "SELECT 1 --x\fDELETE FROM t",
    # MySQL's comment loop stops at a NUL as well as at LF.
    "SELECT 1 -- x\x00DELETE FROM t",
    # Ending the comment at the CR instead would admit this one: the quote would then swallow a
    # DELETE that a lexer ending the comment at the LF runs. So the gate refuses, never guesses.
    "SELECT 1 --x\r' \nDELETE FROM t --'",
]


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
@pytest.mark.parametrize("stmt", _LONE_LINE_BREAKS)
def test_a_dash_comment_holding_a_line_break_other_than_lf_is_refused(
    stmt: str, dialect: str
) -> None:
    """Item 4. The `--` comment ended only at LF. Red mutation: drop the line-break check."""
    with pytest.raises(DbLookupError, match="a line comment holds a line break other than LF"):
        database._require_read_only(stmt, dialect=dialect)


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
def test_a_crlf_ended_dash_comment_is_still_read(dialect: str) -> None:
    """Control for item 4: a CRLF line ending is not a lone break, before a read or a write."""
    database._require_read_only("SELECT 1 -- note\r\nFROM t\r\n-- end\r", dialect=dialect)
    with pytest.raises(DbLookupError, match="found a 'DELETE' keyword"):
        database._require_read_only("SELECT 1 --x\r\nDELETE FROM t", dialect=dialect)


# BACKLOG #5346: T-SQL statements a SELECT can carry with no `;` that the keyword set missed, each
# with the keyword the refusal must name.
_STATE_CHANGING_TSQL = [
    ("SELECT 1 SET IMPLICIT_TRANSACTIONS ON", "SET"),
    ("SELECT 1 USE otherdb", "USE"),
    ("SELECT 1 SETUSER 'dbo'", "SETUSER"),
    ("SELECT 1 COMMIT", "COMMIT"),
    ("SELECT 1 ROLLBACK", "ROLLBACK"),
    ("SELECT 1 SAVE TRANSACTION s", "SAVE"),
    ("SELECT 1 SEND ON CONVERSATION @h MESSAGE TYPE m", "SEND"),
    ("SELECT 1 MOVE CONVERSATION @h TO @g", "MOVE"),
    ("SELECT 1 BACKUP DATABASE d TO DISK = 'x.bak'", "BACKUP"),
    ("SELECT 1 RESTORE DATABASE d FROM DISK = 'x.bak'", "RESTORE"),
    ("SELECT 1 KILL 52", "KILL"),
    ("SELECT 1 SHUTDOWN WITH NOWAIT", "SHUTDOWN"),
    ("SELECT 1 DBCC FREEPROCCACHE", "DBCC"),
    ("SELECT 1 RECONFIGURE", "RECONFIGURE"),
    ("SELECT 1 CHECKPOINT", "CHECKPOINT"),
    ("SELECT 1 ADD SIGNATURE TO p BY CERTIFICATE c", "ADD"),
    ("SELECT 1 DISABLE TRIGGER t ON patients", "DISABLE"),
    ("SELECT 1 ENABLE TRIGGER t ON patients", "ENABLE"),
    ("SELECT 1 REVERT", "REVERT"),
    ("SELECT 1 DECLARE c CURSOR GLOBAL FOR SELECT 1", "DECLARE"),
    ("SELECT 1 OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c", "OPEN"),
    ("SELECT 1 CLOSE ALL SYMMETRIC KEYS", "CLOSE"),
    ("SELECT 1 DEALLOCATE c", "DEALLOCATE"),
    ("SELECT 1 RAISERROR('x', 10, 1) WITH LOG", "RAISERROR"),
    # Already in the set before #5346 (BACKLOG #5259); pinned here because the row names it.
    ("SELECT 1 WRITETEXT t.c @p 'x'", "WRITETEXT"),
    ("SELECT * FROM OPENROWSET('SQLNCLI', 's', 'DELETE FROM p')", "OPENROWSET"),
    ("SELECT * FROM OPENQUERY(linked, 'DELETE FROM p')", "OPENQUERY"),
    ("SELECT * FROM OPENDATASOURCE('SQLNCLI', 's').d.dbo.p", "OPENDATASOURCE"),
]


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
@pytest.mark.parametrize(("stmt", "keyword"), _STATE_CHANGING_TSQL)
def test_a_state_changing_tsql_verb_after_a_select_is_refused(
    stmt: str, keyword: str, dialect: str
) -> None:
    """BACKLOG #5346. Each but the WRITETEXT case passed onto the autocommit lookup pool before.
    Red mutation: drop any one keyword from `_SQL_WRITE_KEYWORDS`. Its case reds."""
    with pytest.raises(DbLookupError, match=f"found a '{keyword}' keyword"):
        database._require_read_only(stmt, dialect=dialect)


@pytest.mark.parametrize(
    "stmt", ["SELECT 1 {call dbo.p}", "SELECT 1 {?= call dbo.p(?)}", "SELECT {fn NOW()}, {call p}"]
)
def test_an_odbc_call_escape_after_a_select_is_refused(stmt: str) -> None:
    """BACKLOG #5346's ODBC limb, pinned on the sqlserver preset the lookup path uses."""
    with pytest.raises(DbLookupError, match="found a 'CALL' keyword"):
        database._require_read_only(stmt)


def test_a_quoted_name_spelled_like_a_new_keyword_is_still_read() -> None:
    """Control for #5346: the refusal is of the bare word, so a quoted name passes."""
    database._require_read_only('SELECT [set], "use", [backup] FROM t WHERE [kill] = 1')


@pytest.mark.parametrize(
    "stmt",
    [
        "SELECT mrn FROM p OPTION (USE HINT ('DISABLE_OPTIMIZER_ROWGOAL'))",
        "SELECT * FROM OPENQUERY(clarity, 'SELECT pat_id FROM patient')",
        "SELECT mrn FROM ext_p OPTION (DISABLE EXTERNALPUSHDOWN)",
        "SELECT send FROM t",
        "SELECT move FROM t",
    ],
)
def test_the_documented_fail_closed_costs_of_5346_are_refused(stmt: str) -> None:
    """Pins some of the costs the keyword-set comment and docs/CONNECTIONS.md name, on the sqlserver
    preset. Red mutation: drop `USE`, `OPENQUERY`, `DISABLE`, `SEND` or `MOVE`; each case holds
    one refused word, so its case reds. `send` and `move` are valid unquoted T-SQL names."""
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        database._require_read_only(stmt)


@pytest.mark.parametrize("stmt", ["SELECT open FROM prices", "SELECT close FROM prices"])
def test_open_and_close_names_are_a_generic_dialect_cost(stmt: str) -> None:
    """SQL Server reserves OPEN and CLOSE, so the cost of refusing them falls on the generic
    dialect, where PostgreSQL and MySQL take them as names. Red mutation: drop `OPEN` or `CLOSE`."""
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        database._require_read_only(stmt, dialect="generic")


_MYSQL_COMMENT_MISSES = [
    # MySQL needs whitespace after `--`, so this is `5 - -1`, then INTO.
    "SELECT 5 --1 INTO OUTFILE '/tmp/x'",
    # MySQL runs the body of an executable comment, MariaDB `/*M!` too, or reads it as a plain one.
    "SELECT 1 /*! INTO OUTFILE '/tmp/x' */",
    "SELECT 1; /*!DELETE FROM t*/",
    "SELECT 1 /*M!100100 DELETE FROM t */",
    # MySQL block comments do not nest, so the comment ends at the first `*/`.
    "SELECT 1 /* /* */ DELETE FROM t */",
    # MySQL `#` starts a comment, so the quote is inside it and DELETE is code.
    "SELECT 1 #'\nDELETE FROM t -- '",
    # The same `#` inside a word: a word that ran on through `#` hid this comment from the MySQL scan.
    "SELECT x#'\nDELETE FROM t -- '",
    # And after a leading sigil, which in the MySQL scan never takes the `#` into a name.
    "SELECT 1 @#x'\nDELETE FROM t -- '",
]


@pytest.mark.parametrize("stmt", _MYSQL_COMMENT_MISSES)
def test_mysql_comment_forms_are_refused_on_the_generic_dialect(stmt: str) -> None:
    """Item 2 and the two misses the row did not list. Red mutation: scan the generic dialect with
    the T-SQL comment model only."""
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        database._require_read_only(stmt, dialect="generic")


def test_the_mysql_scan_reads_dash_del_as_a_comment() -> None:
    """MySQL's lexer counts DEL as a control character after `--`, so the MySQL scan must drop the
    rest of the line. Red mutation: test only `<= " "` after the dashes, and DELETE is a token."""
    tokens = database._scan_sql_tokens("SELECT 1 --\x7fDELETE\nFROM t", mysql_comments=True)
    assert [t.text for t in tokens if t.kind == "word"] == ["SELECT", "FROM", "T"]


def test_a_dash_before_a_non_ascii_character_is_refused_on_the_generic_dialect() -> None:
    """Whether MySQL reads a non-ASCII character after `--` as a space depends on the connection's
    character set, so the generic dialect refuses rather than guess. The sqlserver scan, with one
    comment model, still reads it as a comment."""
    stmt = "SELECT 1 --\xa0 INTO OUTFILE '/tmp/x'"
    with pytest.raises(DbLookupError, match="followed by a non-ASCII character"):
        database._require_read_only(stmt, dialect="generic")
    database._require_read_only("SELECT 1 --\xe9 note\nFROM t")


@pytest.mark.parametrize(
    "stmt",
    [
        # Each reads as code under the T-SQL and PostgreSQL comment model and as a comment under
        # MySQL's, so the generic dialect must still run the first scan.
        "SELECT 1 FROM #t DELETE FROM t",
        "SELECT 1 /* /* */ ' */ DELETE FROM t --'",
        "SELECT 1 --' \nDELETE FROM t --'",
    ],
)
def test_the_generic_dialect_still_refuses_what_the_tsql_reading_sees(stmt: str) -> None:
    """The generic dialect can reach SQL Server and PostgreSQL as well as MySQL, so it is scanned
    under both comment models. Red mutation: scan generic with the MySQL model alone."""
    with pytest.raises(DbLookupError, match="read-only SELECT/WITH"):
        database._require_read_only(stmt, dialect="generic")


def test_any_mysql_executable_comment_is_refused_on_the_generic_dialect_only() -> None:
    """A server runs a `/*!` body, or reads it as a plain comment when its version prefix is too
    high, so the generic dialect refuses even a read. SQL Server reads it as a comment.
    Red mutation: scan the body as code, and a nested comment plus a quote hides a write."""
    stmt = "SELECT /*!40001 SQL_NO_CACHE */ id FROM t"
    with pytest.raises(DbLookupError, match="found a MySQL executable comment"):
        database._require_read_only(stmt, dialect="generic")
    database._require_read_only(stmt)


@pytest.mark.parametrize(
    "stmt",
    [
        "SELECT 1 -- note\nFROM t",
        "SELECT 1 # note\nFROM t",
        "SELECT /* a /* b */ c */ 1",
    ],
)
def test_mysql_comment_reads_are_still_admitted_on_the_generic_dialect(stmt: str) -> None:
    """Control for item 2: a read with MySQL comments still passes both scans."""
    database._require_read_only(stmt, dialect="generic")


# --- T-SQL statements the keyword list lacked (BACKLOG #4954) ------------------------------------
#
# Each row is `(statement, the keyword it must be refused for)`. Every statement opens with SELECT
# and carries no `;`, because T-SQL needs none between most statements. A bare RECEIVE needs one
# before it, per the T-SQL docs (read, not run against a server), so its row chains it inside
# WAITFOR, which needs none. `BEGIN` is refused as a bare word, so each BEGIN TRAN form is refused
# for that one word. The #1658 rows of
# test_write_shaped_select_and_cte_rejected test the same no-`;` shape for verbs listed before.

_TSQL_VERBS_THE_LIST_LACKED = [
    ("SELECT 1 WAITFOR (RECEIVE TOP (1) * FROM dbo.inbound_queue), TIMEOUT 0", "RECEIVE"),
    ("SELECT 1 BEGIN TRAN", "BEGIN"),
    ("SELECT 1 BEGIN TRANSACTION", "BEGIN"),
    ("SELECT 1 begin tran t1", "BEGIN"),
    ("SELECT 1 BEGIN DISTRIBUTED TRANSACTION", "BEGIN"),
    ("SELECT 1 UPDATETEXT patients.note @ptr 0 NULL 'x'", "UPDATETEXT"),
    ("SELECT 1 WRITETEXT patients.note @ptr 'x'", "WRITETEXT"),
]


@pytest.mark.parametrize("dialect", ["sqlserver", "generic"])
@pytest.mark.parametrize(("stmt", "keyword"), _TSQL_VERBS_THE_LIST_LACKED)
def test_a_tsql_verb_the_list_lacked_is_refused(stmt: str, keyword: str, dialect: str) -> None:
    """Red mutation: drop the keyword from _SQL_WRITE_KEYWORDS and its rows pass."""
    with pytest.raises(DbLookupError, match=f"found a '{keyword}' keyword"):
        database._require_read_only(stmt, dialect=dialect)


@pytest.mark.parametrize(
    ("dialect", "quoted"),
    [
        # T-SQL quotes a name in brackets, or in double quotes under QUOTED_IDENTIFIER ON.
        ("sqlserver", '[{n}], "{n}"'),
        # MySQL quotes a name in backticks (a double-quoted word is a string there by default);
        # PostgreSQL in double quotes.
        ("generic", '`{n}`, "{n}"'),
    ],
)
@pytest.mark.parametrize(("name", "keyword"), [("begin", "BEGIN"), ("receive", "RECEIVE")])
def test_a_name_spelled_like_a_new_keyword_fails_closed_until_quoted(
    name: str, keyword: str, dialect: str, quoted: str
) -> None:
    """An unquoted column named like one of the words is refused on either dialect, and the column
    quoted the way that dialect's databases quote a name is admitted. That is a false refusal of a
    valid read for `receive` on any dialect and for `begin` on a generic one; T-SQL reserves
    `begin`, so there it is no valid read."""
    with pytest.raises(DbLookupError, match=f"found a '{keyword}' keyword"):
        database._require_read_only(f"SELECT {name} FROM t", dialect=dialect)
    database._require_read_only(f"SELECT {quoted.format(n=name)} FROM t", dialect=dialect)


def test_lookup_dsn_is_read_only() -> None:
    # The db_lookup pool advertises ApplicationIntent=ReadOnly; the destination default does NOT (so the
    # DATABASE destination/source DSN stays byte-identical).
    settings = {"server": "db.local", "database": "Clarity", "username": "u", "password": "p"}
    assert "ApplicationIntent=ReadOnly" in database._build_dsn(settings, read_only=True)
    assert "ApplicationIntent=ReadOnly" not in database._build_dsn(settings)


# --- DatabaseLookup factory + Registry table ---------------------------------


def test_database_lookup_factory_registers(monkeypatch: pytest.MonkeyPatch) -> None:
    from messagefoundry.config import wiring

    reg = Registry()
    monkeypatch.setattr(wiring, "_active", reg)
    DatabaseLookup("clarity", server="db.local", database="Clarity")
    assert "clarity" in reg.lookups
    assert reg.lookups["clarity"].settings["server"] == "db.local"
    # The factory writes the shipped ceiling explicitly (BACKLOG #1730), and it matches the executor's.
    assert reg.lookups["clarity"].settings["max_rows"] == database.DEFAULT_DB_LOOKUP_MAX_ROWS
    DatabaseLookup("epic", server="db.local", database="Epic", max_rows=25)
    assert reg.lookups["epic"].settings["max_rows"] == 25


def test_database_lookup_duplicate_name(monkeypatch: pytest.MonkeyPatch) -> None:
    from messagefoundry.config import wiring

    reg = Registry()
    monkeypatch.setattr(wiring, "_active", reg)
    DatabaseLookup("clarity", server="a", database="A")
    with pytest.raises(WiringError, match="duplicate database lookup"):
        DatabaseLookup("clarity", server="b", database="B")


# --- fail-closed egress gate -------------------------------------------------


def test_check_lookup_allowed_permits_allowlisted_host() -> None:
    egress = EgressSettings(allowed_db=["db.local:1433"])
    check_lookup_allowed("clarity", {"server": "db.local", "port": 1433}, egress)  # no raise


def test_check_lookup_allowed_denies_unlisted_host() -> None:
    egress = EgressSettings(allowed_db=["db.local:1433"])
    with pytest.raises(WiringError, match="not in the \\[egress\\].allowed_db"):
        check_lookup_allowed("clarity", {"server": "evil.example", "port": 1433}, egress)


def test_check_lookup_allowed_unrestricted_when_empty() -> None:
    check_lookup_allowed(
        "clarity", {"server": "anything", "port": 1433}, EgressSettings(deny_by_default=False)
    )  # no raise


# --- end-to-end: dry-run raises (db_lookup is the live-lookup exception) ------


def test_dry_run_raises_when_handler_calls_db_lookup() -> None:
    reg = Registry()
    reg.add_router("r", lambda msg: ["h"])

    def handler(msg: Any) -> None:
        db_lookup("clarity", "SELECT npi FROM p WHERE mrn = :mrn", {"mrn": msg["PID-3.1"]})
        return None

    reg.add_handler("h", handler)
    reg.add_inbound(build_inbound_connection("IB", MLLP(port=2575), router="r"))
    raw = "MSH|^~\\&|S|F|R|F|20260614||ADT^A01|1|P|2.5\rPID|1||M1^^^MR\r"
    result = dryrun.dry_run(reg, raw, inbound="IB")
    assert result.disposition is MessageStatus.ERROR
    assert "db_lookup" in (result.error or "")


# --- S12 audit anchors (ADDED-4): HL7-as-untrusted-input at db_lookup ----------
# The S12 audit verdict for the db_lookup boundary is CONFORMING (PHI-2/REL-2/NET-2/PROC-1). These pin
# the load-bearing invariants. NOTE — *parameterization* keeps a hostile VALUE from injecting a write.
# Read-only for the STATEMENT itself rests on the privilege of the account the lookup dials. The
# `_require_read_only` statement gate and ApplicationIntent=ReadOnly are defence in depth only. The
# autocommit pool adds no read-only property (BACKLOG #1574, #1791; docs/CONNECTIONS.md). A Handler
# AUTHOR's literal statement is the author's contract, not an attacker-influenceable path. See the
# audit memo + backlog note S12-1.


async def test_audit_attacker_value_cannot_inject_a_write(monkeypatch: pytest.MonkeyPatch) -> None:
    # The threat is untrusted HL7 reaching the DB. A hostile field value is bound as a PARAMETER, never
    # interpolated into SQL — so it can never become a `; DROP TABLE` / write. Pin: the value lands in
    # the positional params tuple and the SQL keeps its single placeholder, byte-for-byte.
    pool = _patch_pool(monkeypatch, rows=[], columns=["npi"])
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    hostile = "1; DROP TABLE patient; --"  # an attacker-influenced HL7 field value
    await ex.query("clarity", "SELECT npi FROM p WHERE mrn = :mrn", {"mrn": hostile})
    assert pool.cursor_obj.executed is not None
    sql, params = pool.cursor_obj.executed
    assert params == (hostile,)  # carried as data, not SQL
    assert sql.count("?") == 1 and "DROP" not in sql  # the hostile text never reached the statement


async def test_audit_query_runs_via_autocommit_readonly_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Pins autocommit=True, the pool mode ADR 0010 chose: each lookup is one self-contained read. The
    # flag gives NO read-only property. A write the statement gate admitted would commit at once, so
    # read-only rests on the lookup account's privilege (BACKLOG #1791; docs/CONNECTIONS.md). The test
    # name predates that correction and is kept.
    seen: dict[str, bool] = {}
    real_pool = _patch_pool(monkeypatch, rows=[], columns=["npi"])

    async def spy_make_pool(
        dsn: str, pool_max: int, *, autocommit: bool, login_timeout: int | None
    ):
        seen["autocommit"] = autocommit
        return real_pool

    monkeypatch.setattr(database, "_make_pool", spy_make_pool)
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    await ex.query("clarity", "SELECT npi FROM p WHERE mrn = :mrn", {"mrn": "M1"})
    assert seen["autocommit"] is True


def test_audit_db_lookup_egress_gate_is_allowed_db(monkeypatch: pytest.MonkeyPatch) -> None:
    # NET-2: a DatabaseLookup dials out, so it is gated by [egress].allowed_db SPECIFICALLY (not a
    # different transport's list). An unlisted server is refused fail-closed at load/reload/start.
    egress = EgressSettings(allowed_db=["db.local:1433"])
    with pytest.raises(WiringError, match="\\[egress\\].allowed_db"):
        check_lookup_allowed("clarity", {"server": "exfil.evil", "port": 1433}, egress)


# --- BACKLOG #2062: the pool open and the bridge timeout are lookup errors ----
# Both once reached the Handler raw, so a lookup against a down database read as a handler crash.
# The pool-open and bridge-timeout cases also run the result through the sandbox worker's own
# classifier: that worker catches only DbLookupError and FhirLookupError, and anything else is
# reported with its text quoted. The messages are asserted whole, so the fake DSN, statement and
# value in the inputs provably stay out.

_SECRET_DSN = "Server=db.local;UID=svc_lookup;PWD=synthetic-not-a-secret"
_SECRET_SQL = "SELECT npi FROM patient WHERE ssn = :ssn"
_SECRET_VALUE = "000-00-0000"


class _FakeDriverError(DriverError):
    """A pyodbc-shaped error: SQLSTATE in args[0], driver text that echoes DSN attributes."""


@pytest.fixture(scope="module")
def sandbox_run_one() -> Any:
    """The sandbox worker's ``_run_one``. Importing the worker installs a stderr root handler, which
    is right in its child process and wrong here, so the root logger is restored after the import."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    try:
        from messagefoundry.pipeline import _sandbox_worker
    finally:
        for h in list(root.handlers):
            root.removeHandler(h)
        for h in handlers:
            root.addHandler(h)
        root.setLevel(level)
    return _sandbox_worker._run_one


def _sandbox_kind(run_one: Any, exc: Exception) -> tuple[str, str]:
    """Raise ``exc`` from a Handler inside the sandbox worker's classifier; return (kind, error)."""

    def handler(msg: Any) -> None:
        raise exc

    registry = types.SimpleNamespace(handlers={"h": handler}, code_sets=None)
    req = types.SimpleNamespace(phase="transform", name="h", payload=None, run_context=RunContext())
    ok, _, kind, error = run_one(registry, req, None)
    assert ok is False
    return kind, error


async def test_a_pool_open_failure_is_a_lookup_error(
    monkeypatch: pytest.MonkeyPatch, sandbox_run_one: Any
) -> None:
    opens = 0

    async def failing_make_pool(
        dsn: str, pool_max: int, *, autocommit: bool, login_timeout: int | None
    ) -> Any:
        nonlocal opens
        opens += 1
        raise _FakeDriverError(
            "08001", f"[08001] cannot connect ({_SECRET_DSN}) (53) (SQLDriverConnect)"
        )

    monkeypatch.setattr(database, "_make_pool", failing_make_pool)
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    for _ in range(2):
        with pytest.raises(DbLookupError) as err:
            await ex.query("clarity", _SECRET_SQL, {"ssn": _SECRET_VALUE})
    assert opens == 2  # a failed open is not cached: the next lookup dials again
    assert isinstance(err.value.__cause__, _FakeDriverError)
    assert str(err.value) == (
        "db_lookup on 'clarity': could not open a connection (_FakeDriverError [08001] driver error 53)"
    )
    assert _sandbox_kind(sandbox_run_one, err.value)[0] == "denied"
    # The control: the raw driver error the executor used to let through is a handler crash there,
    # reported with its text quoted.
    kind, error = _sandbox_kind(sandbox_run_one, _FakeDriverError("08001", _SECRET_DSN))
    assert kind == "error" and "synthetic-not-a-secret" in error


async def test_a_missing_driver_extra_is_a_lookup_error_that_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A None entry in sys.modules makes the real `import aioodbc` raise ImportError, so the real
    # _import_aioodbc and _make_pool run.
    monkeypatch.setitem(sys.modules, "aioodbc", None)
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    with pytest.raises(DbLookupError) as err:
        await ex.query("clarity", _SECRET_SQL, {"ssn": _SECRET_VALUE})
    assert str(err.value) == (
        "db_lookup on 'clarity': could not open a connection; the 'sqlserver' extra is not installed"
    )
    # Still a RuntimeError, which is what the DATABASE source and destination have always seen.
    assert isinstance(err.value.__cause__, RuntimeError)
    assert isinstance(err.value.__cause__.__cause__, ImportError)


async def test_a_failed_acquire_is_a_lookup_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # An acquire can dial a fresh connection, so it fails the way a pool open does. An error with
    # no SQLSTATE is named by its type alone, because its text is not known to be clean.
    pool = _patch_pool(monkeypatch, columns=["npi"])

    async def failing_acquire() -> Any:
        raise OSError(f"link failure ({_SECRET_DSN})")

    monkeypatch.setattr(pool, "acquire", failing_acquire)
    ex = DatabaseLookupExecutor(_CONN, egress=EgressSettings(deny_by_default=False))
    with pytest.raises(DbLookupError) as err:
        await ex.query("clarity", _SECRET_SQL, {"ssn": _SECRET_VALUE})
    assert str(err.value) == "db_lookup on 'clarity': could not open a connection (OSError)"
    assert isinstance(err.value.__cause__, OSError)
    assert pool.released == 0  # nothing was borrowed, so nothing is handed back


async def test_the_bridge_timeout_is_a_lookup_error(
    monkeypatch: pytest.MonkeyPatch, sandbox_run_one: Any
) -> None:
    # The bridge runs here as a Handler's worker thread runs it, against a live loop, with the
    # wait shrunk. The slow query is left to finish on the loop, not cancelled.
    monkeypatch.setattr(wiring_runner, "_LOOKUP_RESULT_TIMEOUT_SECONDS", 0.2)
    release = asyncio.Event()
    finished = asyncio.Event()

    class _Slow:
        async def query(self, *a: object) -> list[dict[str, Any]]:
            await release.wait()
            finished.set()
            return []

    runner = types.SimpleNamespace(_lookup_executor=_Slow(), _loop=asyncio.get_running_loop())
    try:
        with pytest.raises(DbLookupError) as err:
            await asyncio.to_thread(
                RegistryRunner._run_lookup,
                runner,  # type: ignore[arg-type]
                "clarity",
                _SECRET_SQL,
                {"ssn": _SECRET_VALUE},
            )
    finally:
        release.set()
    assert isinstance(err.value.__cause__, TimeoutError)
    assert str(err.value) == "db_lookup on 'clarity': no result within 0.2s"
    await asyncio.wait_for(finished.wait(), 5)
    assert _sandbox_kind(sandbox_run_one, err.value)[0] == "denied"


async def test_a_query_cancelled_on_the_loop_is_a_lookup_error() -> None:
    # A stop or reload cancels the query's task on the loop, and the bridge's future then raises
    # concurrent.futures.CancelledError, an Exception rather than a TimeoutError.
    class _Cancelled:
        async def query(self, *a: object) -> list[dict[str, Any]]:
            raise asyncio.CancelledError

    runner = types.SimpleNamespace(_lookup_executor=_Cancelled(), _loop=asyncio.get_running_loop())
    with pytest.raises(DbLookupError) as err:
        await asyncio.to_thread(
            RegistryRunner._run_lookup,
            runner,  # type: ignore[arg-type]
            "clarity",
            "SELECT 1",
            None,
        )
    assert str(err.value) == "db_lookup on 'clarity': the query was cancelled"
    assert isinstance(err.value.__cause__, concurrent.futures.CancelledError)


def test_a_closed_engine_loop_is_a_lookup_error() -> None:
    # BACKLOG #6777: a Handler still running as the engine loop closes reached the bridge with a
    # loop that refuses new work. run_coroutine_threadsafe raised its RuntimeError into the Handler
    # raw, and left the query coroutine never awaited.
    class _Never:
        async def query(self, *a: object) -> list[dict[str, Any]]:
            raise AssertionError("never scheduled")

    loop = asyncio.new_event_loop()
    loop.close()
    runner = types.SimpleNamespace(_lookup_executor=_Never(), _loop=loop)
    with pytest.raises(DbLookupError) as err:
        RegistryRunner._run_lookup(runner, "clarity", "SELECT 1", None)  # type: ignore[arg-type]
    assert str(err.value) == "db_lookup on 'clarity': the engine loop is closed"
    assert isinstance(err.value.__cause__, RuntimeError)
