# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Every session statement binds exactly as many parameters as it has placeholders (BACKLOG #2283).

The session cap, the inventory and the purge build their SQL from shared clauses, and the cap
repeats a group's parameters once per group. A miscount there fails only when the statement runs.
SQLite runs it in every local suite, so a SQLite miscount is caught there. The SQL Server and
Postgres statements run only on the hosted legs, which a local run skips. A miscount on those two
would surface only in CI, after the Builder that wrote it has gone.

**These tests need no database.** Each store is built with ``__new__``, as
``test_store_pool_acquire_timeout.py`` builds it, and its borrow is replaced by a connection that
records each statement and its parameters instead of running them. Then the count is checked:
``?`` against the parameter tuple on SQL Server, and on Postgres the set of ``$n`` against
``1..len(args)``, so a skipped or an extra number fails too.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

import pytest

from messagefoundry.config.settings import StoreSettings
from messagefoundry.store.pool_metrics import AcquireWaitHistogram
from messagefoundry.store.row_seal import SealPager
from messagefoundry.store.store import GLOBAL_SESSION_EPOCH_SQL, no_audit_row

_HASH = "a" * 64
_OTHER = "b" * 64
_NOW = 1_000_000.0

# One call per session statement shape, with every branch that changes the SQL. Each takes the
# store and awaits one method.
_CALLS: dict[str, Callable[[Any], Awaitable[Any]]] = {
    "create_session": lambda s: s.create_session(
        token_hash=_HASH, user_id="u", expires_at=_NOW + 60, now=_NOW, auth_mechanism="password"
    ),
    "create_session_oidc": lambda s: s.create_session(
        token_hash=_HASH,
        user_id="u",
        expires_at=_NOW + 60,
        now=_NOW,
        auth_mechanism="oidc",
        idp_auth_time=_NOW - 5,
    ),
    "get_session": lambda s: s.get_session(_HASH),
    "list_sessions": lambda s: s.list_sessions("u", now=_NOW),
    "list_sessions_idle": lambda s: s.list_sessions("u", now=_NOW, idle_seconds=1800),
    "touch_session": lambda s: s.touch_session(_HASH, now=_NOW),
    "mark_session_reauthed": lambda s: s.mark_session_reauthed(_HASH, now=_NOW, client="c"),
    "mark_session_reauthed_idp": lambda s: s.mark_session_reauthed(
        _HASH, now=_NOW, client="c", idp_auth_time=_NOW - 5
    ),
    "mark_session_mfa_verified": lambda s: s.mark_session_mfa_verified(_HASH, now=_NOW),
    "rotate_session": lambda s: s.rotate_session(_HASH, new_token_hash=_OTHER),
    "revoke_session": lambda s: s.revoke_session(_HASH, now=_NOW),
    "supersede_session": lambda s: s.supersede_session(_HASH, now=_NOW),
    # Vault BACKLOG #3028: nothing is revoked, so the walk reads the lineage once and stops.
    "supersede_session_lineage": lambda s: s.supersede_session(
        _HASH, now=_NOW, lineage_seconds=360
    ),
    "revoke_user_sessions": lambda s: s.revoke_user_sessions("u", now=_NOW, audit=no_audit_row),
    "revoke_user_sessions_except": lambda s: s.revoke_user_sessions(
        "u", except_token_hash=_HASH, now=_NOW, audit=no_audit_row
    ),
    # BACKLOG #3393: the revoke's clause, counted. Postgres renumbers it rather than sharing it.
    "count_user_sessions": lambda s: s.count_user_sessions("u"),
    "count_user_sessions_except": lambda s: s.count_user_sessions("u", except_token_hash=_HASH),
    "enforce_session_cap": lambda s: s.enforce_session_cap(
        "u", keep=2, idle_seconds=1800, split_mfa_pending=False, now=_NOW
    ),
    "enforce_session_cap_split": lambda s: s.enforce_session_cap(
        "u", keep=2, idle_seconds=1800, split_mfa_pending=True, now=_NOW
    ),
    "purge_expired_sessions": lambda s: s.purge_expired_sessions(now=_NOW),
    "purge_expired_sessions_idle": lambda s: s.purge_expired_sessions(now=_NOW, idle_seconds=1800),
    "purge_expired_sessions_lineage": lambda s: s.purge_expired_sessions(
        now=_NOW, idle_seconds=1800, lineage_seconds=360
    ),
}


# --- SQL Server --------------------------------------------------------------


# BACKLOG #2592: a session write reads the row first, verifies it and rewrites it. So the fakes answer
# that read with one live, unsealed row, which the store accepts with no sealer, and the rewrite then
# runs and is recorded like every other statement.
_SESSION_COLUMNS = (
    "token_hash",
    "user_id",
    "created_at",
    "expires_at",
    "last_used_at",
    "revoked_at",
    "client",
    "reauth_at",
    "mfa_verified_at",
    "auth_mechanism",
    "idp_auth_time",
    "user_epoch",
    "global_epoch",
    "seal",
)
_LIVE_SESSION = (
    _HASH,
    "u",
    _NOW - 60,
    _NOW + 60,
    _NOW - 30,
    None,
    None,
    None,
    None,
    None,
    None,
    0,
    0,
    "",
)


#: The global session epoch read (BACKLOG #5091), which the fakes answer with epoch 0.
_GLOBAL_EPOCH_READ = f"SELECT {GLOBAL_SESSION_EPOCH_SQL}"
#: ``create_session``'s account read, which the fakes answer with an unbound account at epoch 0: a
#: missing account is refused before the INSERT (BACKLOG #2733), which would leave it unchecked.
#: The last three are the eligibility columns ``require_sign_in_eligible`` reads (BACKLOG #5653).
_ACCOUNT_COLUMNS = (
    "oidc_issuer",
    "oidc_subject",
    "session_epoch",
    "disabled",
    "locked_until",
    "second_step_locked_until",
)
_ACCOUNT_READ = f"SELECT {', '.join(_ACCOUNT_COLUMNS)} FROM users"
#: The account row the fakes answer that read with; ``None`` answers it with no row.
_ACCOUNT_ROW: tuple[Any, ...] | None = (None, None, 0, 0, None, None)
#: ``create_session``'s unlocked epoch read before it seals (BACKLOG #5653), answered from
#: ``_ACCOUNT_ROW``'s epoch and a global epoch of 0.
_EPOCH_READ = "SELECT session_epoch, "


def _epoch_row() -> tuple[Any, ...] | None:
    return None if _ACCOUNT_ROW is None else (_ACCOUNT_ROW[2], 0)


def _reads_session_row(sql: str) -> bool:
    return sql.startswith("SELECT * FROM sessions")


class _MssqlCursor:
    """Records each statement. Reports one affected row; answers a session row read with one live
    row, the global epoch read with 0, and everything else with no result rows."""

    def __init__(self, seen: list[tuple[str, tuple[Any, ...]]]) -> None:
        self._seen = seen
        self.rowcount = 1
        self.description: list[tuple[str]] = [("token_hash",)]
        self._last = ""

    async def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        self._seen.append((sql, tuple(params)))
        self._last = sql
        if _reads_session_row(sql):
            self.description = [(c,) for c in _SESSION_COLUMNS]
        elif sql.startswith(_EPOCH_READ):
            self.description = [("session_epoch",), ("global_epoch",)]

    async def fetchall(self) -> list[Any]:
        if _reads_session_row(self._last):
            return [_LIVE_SESSION]
        if self._last.startswith(_GLOBAL_EPOCH_READ):
            return [(0,)]
        if self._last.startswith(_ACCOUNT_READ):
            return [] if _ACCOUNT_ROW is None else [_ACCOUNT_ROW]
        if self._last.startswith(_EPOCH_READ):
            row = _epoch_row()
            return [] if row is None else [row]
        return self._other_rows()

    async def fetchone(self) -> Any:
        # Only an applock reads one row here: the user delete takes the uploader's quota applock
        # (BACKLOG #5671), granted with return code 0.
        if "sp_getapplock" in self._last:
            return (0,)
        rows = await self.fetchall()
        return rows[0] if rows else None

    def _other_rows(self) -> list[Any]:
        return []

    async def close(self) -> None:
        return None


class _MssqlConn:
    def __init__(self, seen: list[tuple[str, tuple[Any, ...]]]) -> None:
        self._seen = seen

    async def cursor(self) -> _MssqlCursor:
        return _MssqlCursor(self._seen)

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


def _mssql_store(seen: list[tuple[str, tuple[Any, ...]]]) -> Any:
    from messagefoundry.store.sqlserver import SqlServerStore

    store: Any = SqlServerStore.__new__(SqlServerStore)
    store._settings = StoreSettings(command_timeout=0)
    store._acquire_wait = AcquireWaitHistogram()
    store.committed_txns = 0
    store._row_sealer = None  # keyless: the write helper rewrites the row with an empty seal
    store._seal_pager = SealPager()  # ADR 0217: a revoke builds its outcome on the store's pager

    @asynccontextmanager
    async def _acquire() -> AsyncIterator[_MssqlConn]:
        yield _MssqlConn(seen)

    store._acquire = _acquire
    store._acquire_after_commit = _acquire  # BACKLOG #3023: the rotate and revoke borrow
    return store


@pytest.mark.parametrize("name", sorted(_CALLS))
async def test_sqlserver_session_statements_bind_every_placeholder(name: str) -> None:
    seen: list[tuple[str, tuple[Any, ...]]] = []
    await _CALLS[name](_mssql_store(seen))
    assert seen, f"{name} ran no statement -- the recorder is not wired, not the SQL"
    for sql, params in seen:
        assert sql.count("?") == len(params), (
            f"{name}: {sql.count('?')} placeholders but {len(params)} parameters in:\n{sql}"
        )


def _nocount_store(seen: list[tuple[str, tuple[Any, ...]]], output_rows: list[Any]) -> Any:
    """A SQL Server store whose driver reports ``-1`` for every row count, as a session-wide
    ``SET NOCOUNT ON`` can, and whose ``OUTPUT`` rowset is ``output_rows``."""
    store = _mssql_store(seen)

    class _NoCountCursor(_MssqlCursor):
        def _other_rows(self) -> list[Any]:
            return output_rows

    class _NoCountConn(_MssqlConn):
        async def cursor(self) -> _MssqlCursor:
            cur = _NoCountCursor(self._seen)
            cur.rowcount = -1
            return cur

    @asynccontextmanager
    async def _acquire() -> AsyncIterator[_MssqlConn]:
        yield _NoCountConn(seen)

    store._acquire = _acquire
    store._acquire_after_commit = _acquire
    return store


@pytest.mark.parametrize("output_rows", [[], [(_OTHER,)]])
async def test_sqlserver_rotate_reads_its_output_rowset_not_the_row_count(
    output_rows: list[Any],
) -> None:
    """BACKLOG #2283: a session-wide ``SET NOCOUNT ON`` can report ``-1`` for a zero-match UPDATE,
    and ``bool(-1)`` is True. Read from the count, a rotation of a revoked session would report
    success and hand the caller a token for nothing. The rowset decides instead, whatever the
    count says."""
    seen: list[tuple[str, tuple[Any, ...]]] = []
    store = _nocount_store(seen, output_rows)
    assert await store.rotate_session(_HASH, new_token_hash=_OTHER) is bool(output_rows)
    # The read comes right before the rewrite (BACKLOG #2592); the rewrite is the statement that
    # reports. What runs ahead of the read, the account lock, is the next test's.
    read = next(i for i, (sql, _) in enumerate(seen) if _reads_session_row(sql))
    assert "OUTPUT inserted.token_hash" in seen[read + 1][0]
    # The lineage link follows the rewrite only when the rowset says it landed (vault BACKLOG
    # #3028), so a refused rotation links nothing.
    links = [sql for sql, _ in seen if sql.startswith("INSERT INTO session_lineage")]
    assert len(links) == (1 if output_rows else 0)
    # The generic placeholder test never lands a rotation, so the link's binding is checked here.
    for sql, params in seen:
        assert sql.count("?") == len(params), f"{len(params)} parameters for:\n{sql}"


_OWNER_READ = "SELECT user_id FROM sessions WHERE token_hash=?"
_ACCOUNT_LOCK = "SELECT id FROM users WITH (UPDLOCK, ROWLOCK) WHERE id=?"
_ACCOUNT_SHARE = "SELECT id FROM users WITH (HOLDLOCK, ROWLOCK) WHERE id=?"
_ACCOUNT_DELETE_LOCK = "SELECT id FROM users WITH (XLOCK, ROWLOCK) WHERE id=?"


#: Each session write that rewrites the whole row, ``user_id`` included, through
#: ``_write_session_txn``.
_SESSION_REWRITES = ("rotate_session", "mark_session_reauthed", "mark_session_mfa_verified")


@pytest.mark.parametrize("owner", [None, "u"])
@pytest.mark.parametrize("call", _SESSION_REWRITES)
async def test_sqlserver_session_rewrites_lock_the_account_row_before_the_session_row(
    owner: str | None, call: str
) -> None:
    """BACKLOG #4974 and #2733: each rewrite takes its account's ``users`` row under ``UPDLOCK,
    ROWLOCK`` before it reads its session row under the same hint, the order every whole-account
    sweep and the user delete take them in. The rewrite sets ``user_id``, so the session key's
    check reads the account row, and a rewrite holding its session row while a sweep or a delete
    held the account row would deadlock with it; a re-key could also be met mid-move. Where the
    session has no row, there is no account to lock, and nothing is locked: the control."""
    seen: list[tuple[str, tuple[Any, ...]]] = []
    store = _mssql_store(seen)

    class _OwnerCursor(_MssqlCursor):
        def _other_rows(self) -> list[Any]:
            return [(owner,)] if owner is not None and self._last == _OWNER_READ else []

    class _OwnerConn(_MssqlConn):
        async def cursor(self) -> _MssqlCursor:
            return _OwnerCursor(self._seen)

    @asynccontextmanager
    async def _acquire() -> AsyncIterator[_MssqlConn]:
        yield _OwnerConn(seen)

    store._acquire = _acquire
    store._acquire_after_commit = _acquire
    await _CALLS[call](store)
    statements = [sql for sql, _ in seen]
    assert seen[0] == (_OWNER_READ, (_HASH,))
    if owner is None:
        assert not [sql for sql in statements if sql.startswith("SELECT id FROM users")]
        assert _reads_session_row(statements[1])
    else:
        assert seen[1] == (_ACCOUNT_LOCK, (owner,))
        assert statements[2].startswith("SELECT * FROM sessions WITH (UPDLOCK, ROWLOCK)")


@pytest.mark.parametrize(
    ("call", "lock"),
    [
        (lambda s: s.delete_user("u"), _ACCOUNT_DELETE_LOCK),
        (
            lambda s: s.remember_login_address("u", "10.0.0.1", now=_NOW),
            _ACCOUNT_SHARE,
        ),
        (
            lambda s: s.reset_login_addresses("u"),
            _ACCOUNT_SHARE,
        ),
    ],
    ids=["delete_user", "remember_login_address", "reset_login_addresses"],
)
async def test_sqlserver_account_row_is_held_before_any_row_keyed_to_it(
    call: Callable[[Any], Awaitable[Any]], lock: str
) -> None:
    """BACKLOG #2733: the user delete holds the account row under ``XLOCK``, which a sign-in's
    ``HOLDLOCK`` read cannot share, so a sign-in inside a delete waits and is then refused for the
    missing account rather than commit a session that fails the delete with error 547. Each write
    of a sign-in address row holds the account row first, so it cannot hold its address row while
    its key check waits on a delete that waits on that row. The first statement each runs is the
    lock; the live interleavings run on the SQL Server leg (``tests/test_sqlserver_store.py``)."""
    seen: list[tuple[str, tuple[Any, ...]]] = []
    await call(_mssql_store(seen))
    assert seen[0] == (lock, ("u",)), seen[0]


@pytest.mark.parametrize("revoked", [0, 3])
async def test_sqlserver_revoke_user_sessions_counts_its_output_rowset(revoked: int) -> None:
    """The same hazard, on a count that is audited and returned to the API caller: read from the
    driver it would be ``-1`` whether three sessions were revoked or none."""
    seen: list[tuple[str, tuple[Any, ...]]] = []
    store = _nocount_store(seen, [(f"{n:064x}",) for n in range(revoked)])

    async def bump(cur: Any, user_id: str, _outcome: Any) -> None:
        # The epoch is raised through the sealed user write helper, which this fake driver cannot
        # read a users row for; its own contract runs against a real server (BACKLOG #2592).
        seen.append(("raise the epoch", (user_id,)))

    store._bump_session_epoch = bump
    result = await store.revoke_user_sessions(
        "u", except_token_hash=_HASH, now=_NOW, audit=no_audit_row
    )
    assert result.count == revoked
    # The account's epoch is raised first (BACKLOG #2592); the sweep is the statement that counts.
    assert seen[0][0] == "raise the epoch"
    assert "OUTPUT inserted.token_hash" in seen[1][0]


async def test_sqlserver_supersede_returns_the_output_row_by_column_name() -> None:
    """``supersede_session`` reads its ``OUTPUT inserted.*`` row through ``_fetch_dicts``, inside
    its own transaction (BACKLOG #2283, vault BACKLOG #3028), which pairs each value with its column
    name. Read by position instead, a reordered column list would fill the record from the wrong
    columns."""
    columns = (
        "user_id",
        "token_hash",
        "revoked_at",
        "expires_at",
        "created_at",
        "last_used_at",
        "seal",
        "user_epoch",
        "global_epoch",
    )
    row = ("u", _HASH, _NOW, _NOW + 60, _NOW - 60, _NOW - 30, "", 0, 0)
    seen: list[tuple[str, tuple[Any, ...]]] = []
    store = _mssql_store(seen)

    class _ColumnsCursor(_MssqlCursor):
        def __init__(self, seen: list[tuple[str, tuple[Any, ...]]]) -> None:
            super().__init__(seen)
            self.description = [(c,) for c in (*columns, "client")]

        async def fetchall(self) -> list[Any]:
            return [(*row, None)]

    class _ColumnsConn(_MssqlConn):
        async def cursor(self) -> _MssqlCursor:
            return _ColumnsCursor(self._seen)

    @asynccontextmanager
    async def _acquire() -> AsyncIterator[_MssqlConn]:
        yield _ColumnsConn(seen)

    store._acquire = _acquire
    ended = await store.supersede_session(_HASH, now=_NOW)
    assert ended is not None
    assert (ended.user_id, ended.token_hash, ended.revoked_at) == ("u", _HASH, _NOW)
    assert (ended.created_at, ended.last_used_at, ended.expires_at) == (
        _NOW - 60,
        _NOW - 30,
        _NOW + 60,
    )
    assert "OUTPUT inserted.*" in seen[0][0]

    empty = _nocount_store([], [])
    assert await empty.supersede_session(_HASH, now=_NOW) is None


@pytest.mark.parametrize("split", [False, True])
@pytest.mark.parametrize("revoked", [0, 2])
async def test_sqlserver_session_cap_counts_its_output_rowset(revoked: int, split: bool) -> None:
    """The cap's count is audited too (BACKLOG #2283, row item 9), so it is read the same way."""
    seen: list[tuple[str, tuple[Any, ...]]] = []
    store = _nocount_store(seen, [(f"{n:064x}",) for n in range(revoked)])
    assert (
        await store.enforce_session_cap(
            "u", keep=2, idle_seconds=1800, split_mfa_pending=split, now=_NOW
        )
        == revoked
    )
    assert "OUTPUT inserted.token_hash" in seen[0][0]


# --- Postgres ----------------------------------------------------------------


class _PgConn:
    """Records each statement and returns what asyncpg would for a one-row change."""

    def __init__(self, seen: list[tuple[str, tuple[Any, ...]]]) -> None:
        self._seen = seen

    async def execute(self, sql: str, *args: Any) -> str:
        self._seen.append((sql, args))
        return "UPDATE 1"

    async def fetch(self, sql: str, *args: Any) -> list[Any]:
        self._seen.append((sql, args))
        return []

    async def fetchrow(self, sql: str, *args: Any) -> Any:
        self._seen.append((sql, args))
        if _reads_session_row(sql):
            return dict(zip(_SESSION_COLUMNS, _LIVE_SESSION, strict=True))
        if sql.startswith(_ACCOUNT_READ) and _ACCOUNT_ROW is not None:
            return dict(zip(_ACCOUNT_COLUMNS, _ACCOUNT_ROW, strict=True))
        epoch = _epoch_row() if sql.startswith(_EPOCH_READ) else None
        if epoch is not None:
            return dict(zip(("session_epoch", "global_epoch"), epoch, strict=True))
        return None

    async def fetchval(self, sql: str, *args: Any) -> Any:
        self._seen.append((sql, args))
        return 0 if sql.startswith(_GLOBAL_EPOCH_READ) else None

    def transaction(self) -> Any:
        @asynccontextmanager
        async def _txn() -> AsyncIterator[None]:
            yield

        return _txn()


class _NoPool:
    """Stands in for the asyncpg pool. A session method that reaches it borrowed outside
    ``_timed_acquire``, so with no acquire timeout (BACKLOG #1052)."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(
            f"a session method used self._pool.{name}, a borrow outside the bounded helper"
        )


def _pg_store(seen: list[tuple[str, tuple[Any, ...]]]) -> Any:
    from messagefoundry.store.postgres import PostgresStore

    store: Any = PostgresStore.__new__(PostgresStore)
    store._settings = StoreSettings()
    store._acquire_wait = AcquireWaitHistogram()
    store._row_sealer = None  # keyless: the write helper rewrites the row with an empty seal
    store._seal_pager = SealPager()  # ADR 0217: a revoke builds its outcome on the store's pager

    @asynccontextmanager
    async def _timed_acquire(*, record: bool = True) -> AsyncIterator[_PgConn]:
        yield _PgConn(seen)

    store._timed_acquire = _timed_acquire

    @asynccontextmanager
    async def _after_commit_txn() -> AsyncIterator[_PgConn]:
        # The one sanctioned unbounded borrow, for the two writes that follow a committed one
        # (BACKLOG #2283). Its statements are recorded like every other.
        yield _PgConn(seen)

    store._after_commit_txn = _after_commit_txn
    # Any other borrow that bypasses the bounded helper reaches this and fails with a message naming
    # the bypass, rather than with a bare AttributeError.
    store._pool = _NoPool()
    return store


_PG_PLACEHOLDER = re.compile(r"\$(\d+)")


@pytest.mark.parametrize("name", sorted(_CALLS))
async def test_postgres_session_statements_bind_every_placeholder(name: str) -> None:
    seen: list[tuple[str, tuple[Any, ...]]] = []
    await _CALLS[name](_pg_store(seen))
    assert seen, f"{name} ran no statement -- the recorder is not wired, not the SQL"
    for sql, args in seen:
        used = {int(n) for n in _PG_PLACEHOLDER.findall(sql)}
        assert used == set(range(1, len(args) + 1)), (
            f"{name}: placeholders {sorted(used)} but {len(args)} parameters in:\n{sql}"
        )


async def test_the_checks_catch_a_miscount(monkeypatch: pytest.MonkeyPatch) -> None:
    """The control: both checks above must be able to fail. A stray placeholder is planted in each
    backend's session-cap clause, the shared piece a miscount would most likely come from, and the
    recorded statement must then fail the same comparison the tests make."""
    from messagefoundry.store import postgres, sqlserver
    from messagefoundry.store.store import _SESSION_LIVE_SQL

    monkeypatch.setattr(sqlserver, "_SESSION_LIVE_SQL", _SESSION_LIVE_SQL + " AND 1=?")
    seen: list[tuple[str, tuple[Any, ...]]] = []
    await _CALLS["enforce_session_cap"](_mssql_store(seen))
    assert any(sql.count("?") != len(params) for sql, params in seen)

    monkeypatch.setattr(postgres, "_pg_session_cap_keep_sql", lambda split: " AND 1=$5")
    seen = []
    await _CALLS["enforce_session_cap"](_pg_store(seen))
    assert any(
        {int(n) for n in _PG_PLACEHOLDER.findall(sql)} != set(range(1, len(args) + 1))
        for sql, args in seen
    )


@pytest.mark.parametrize("backend", ["sqlserver", "postgres"])
@pytest.mark.parametrize("account_found", [True, False])
async def test_create_session_inserts_only_for_an_account_it_found(
    monkeypatch: pytest.MonkeyPatch, backend: str, account_found: bool
) -> None:
    """BACKLOG #2733: ``create_session`` reaches its INSERT, so the placeholder checks above cover
    it, only when its account read found the row. A missing account (one deleted under the sign-in)
    is refused with ``False`` and no INSERT, rather than left to the session key's error."""
    seen: list[tuple[str, tuple[Any, ...]]] = []
    if not account_found:
        monkeypatch.setitem(globals(), "_ACCOUNT_ROW", None)
    store = _mssql_store(seen) if backend == "sqlserver" else _pg_store(seen)
    assert await _CALLS["create_session"](store) is account_found
    inserts = [sql for sql, _ in seen if sql.lstrip().startswith("INSERT INTO sessions")]
    assert len(inserts) == (1 if account_found else 0), seen


@pytest.mark.parametrize("backend", ["sqlserver", "postgres"])
@pytest.mark.parametrize(
    ("row", "refused"),
    [
        ((None, None, 0, 0, None, None), False),
        ((None, None, 0, 1, None, None), True),
        ((None, None, 0, 0, _NOW + 60, None), True),
        ((None, None, 0, 0, None, _NOW + 60), True),
        ((None, None, 0, 0, _NOW - 60, _NOW - 60), False),
    ],
)
async def test_create_session_eligibility_reads_each_column_by_position(
    monkeypatch: pytest.MonkeyPatch, backend: str, row: tuple[Any, ...], refused: bool
) -> None:
    """BACKLOG #5653: with ``require_sign_in_eligible`` each server backend refuses a disabled row
    and one holding either live lock, with no INSERT, and inserts for a lapsed lock. SQL Server
    reads the columns by position, so each column is set alone."""
    seen: list[tuple[str, tuple[Any, ...]]] = []
    monkeypatch.setitem(globals(), "_ACCOUNT_ROW", row)
    store = _mssql_store(seen) if backend == "sqlserver" else _pg_store(seen)
    issued = await store.create_session(
        token_hash=_HASH,
        user_id="u",
        expires_at=_NOW + 60,
        now=_NOW,
        auth_mechanism="kerberos",
        require_federated_subject=(None, None),
        require_sign_in_eligible=True,
    )
    assert issued is not refused
    inserts = [sql for sql, _ in seen if sql.lstrip().startswith("INSERT INTO sessions")]
    assert len(inserts) == (0 if refused else 1), seen


_SEAL_MARK = "-- seal_session_async"
_LOCKED_ACCOUNT_READ = re.compile(r"FOR (SHARE|UPDATE)|WITH \((HOLDLOCK|UPDLOCK), ROWLOCK\)")


@pytest.mark.parametrize("backend", ["sqlserver", "postgres"])
@pytest.mark.parametrize("guarded", [False, True])
async def test_create_session_seals_before_its_locked_read(
    monkeypatch: pytest.MonkeyPatch, backend: str, guarded: bool
) -> None:
    """BACKLOG #5653: the seal, an HTTP call under a Vault Transit sealer, is made before the
    account's row is locked, so no lock or pooled connection is held across it; the INSERT follows
    the locked read. The marker is recorded where the store calls the seal."""
    import importlib

    module = importlib.import_module(f"messagefoundry.store.{backend}")
    seen: list[tuple[str, tuple[Any, ...]]] = []
    real = module.seal_session_async

    async def recording_seal(sealer: Any, record: Any) -> Any:
        seen.append((_SEAL_MARK, ()))
        return await real(sealer, record)

    monkeypatch.setattr(module, "seal_session_async", recording_seal)
    store = _mssql_store(seen) if backend == "sqlserver" else _pg_store(seen)
    assert await store.create_session(
        token_hash=_HASH,
        user_id="u",
        expires_at=_NOW + 60,
        now=_NOW,
        auth_mechanism="kerberos",
        require_federated_subject=(None, None) if guarded else None,
        require_sign_in_eligible=guarded,
    )
    statements = [sql for sql, _ in seen]
    seal = statements.index(_SEAL_MARK)
    locked = next(i for i, s in enumerate(statements) if _LOCKED_ACCOUNT_READ.search(s))
    insert = next(
        i for i, s in enumerate(statements) if s.lstrip().startswith("INSERT INTO sessions")
    )
    assert statements.count(_SEAL_MARK) == 1
    assert seal < locked < insert, statements


@pytest.mark.parametrize("backend", ["sqlserver", "postgres"])
@pytest.mark.parametrize("guarded", [False, True])
async def test_create_session_raises_on_an_epoch_raised_on_every_attempt(
    monkeypatch: pytest.MonkeyPatch, backend: str, guarded: bool
) -> None:
    """BACKLOG #5653: when every locked read finds a session epoch above the one the seal covers,
    each server backend raises ``SessionMintContended``, never ``False``, which reads as the
    account refusing the session, and writes no INSERT. The unlocked read is answered with an
    epoch one below the locked read's, as a revoke between the two would leave it. RED on the head
    that returned ``False``."""
    from messagefoundry.store import SessionMintContended
    from messagefoundry.store.store import SESSION_MINT_ATTEMPTS, SESSION_MINT_EPOCH_RAISED

    monkeypatch.setitem(globals(), "_ACCOUNT_ROW", (None, None, 1, 0, None, None))
    monkeypatch.setitem(globals(), "_epoch_row", lambda: (0, 0))
    seen: list[tuple[str, tuple[Any, ...]]] = []
    store = _mssql_store(seen) if backend == "sqlserver" else _pg_store(seen)
    with pytest.raises(SessionMintContended) as contended:
        await store.create_session(
            token_hash=_HASH,
            user_id="u",
            expires_at=_NOW + 60,
            now=_NOW,
            auth_mechanism="kerberos",
            require_federated_subject=(None, None) if guarded else None,
            require_sign_in_eligible=guarded,
        )
    assert contended.value.cause == SESSION_MINT_EPOCH_RAISED
    assert contended.value.attempts == SESSION_MINT_ATTEMPTS
    assert not [sql for sql, _ in seen if sql.lstrip().startswith("INSERT INTO sessions")]
    assert sum(sql.startswith(_EPOCH_READ) for sql, _ in seen) == SESSION_MINT_ATTEMPTS
