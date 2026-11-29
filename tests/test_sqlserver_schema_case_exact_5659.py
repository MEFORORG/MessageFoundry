# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5659, with no live server: the SQL Server schema's event and audit ids are 64-bit,
its audit text keys are binary, and a channel scope matches only an exact channel name.

Under a case-insensitive database default, ``IB_A`` and ``ib_a`` were one value to a channel
scope's ``IN`` list and to every audit filter, and ``message_events.id`` and ``audit_log.id`` were
32-bit identities. Each test here was red before the change. The scope's behaviour on a real
case-insensitive database runs on the hosted SQL Server leg only."""

from __future__ import annotations

from typing import Any

from messagefoundry.store import sqlserver as sqlserver_module
from messagefoundry.store.sqlserver import SqlServerStore

_BIN2 = "Latin1_General_100_BIN2"


def _columns(table: str) -> Any:
    return sqlserver_module._declared_schema().column_shapes[table]


def test_the_event_and_audit_ids_are_bigint() -> None:
    assert _columns("message_events")["id"].type == "bigint"
    assert _columns("audit_log")["id"].type == "bigint"


def test_the_audit_text_keys_are_binary() -> None:
    audit = _columns("audit_log")
    for column in ("actor", "action", "channel_id"):
        assert audit[column].collation == _BIN2.lower(), (column, audit[column])
    assert audit["detail"].collation is None  # control: an unfiltered body keeps the default


def _exact(column: str, names: int) -> str:
    rows = ",".join(["(?)"] * names)
    return (
        f"{column} IN (SELECT mf_scope.name FROM (VALUES {rows}) AS mf_scope(name)"
        f" WHERE mf_scope.name COLLATE {_BIN2} = {column} COLLATE {_BIN2})"
    )


def test_a_message_scope_also_matches_its_names_under_bin2() -> None:
    where, params = SqlServerStore._message_filter(None, None, None, None, ["IB_A", "IB_B"])
    assert _exact("channel_id", 2) in where  # still an IN on the column, for a seek
    assert params == ("IB_A", "IB_B")
    assert where.count("?") == len(params)


def test_a_dead_letter_scope_also_matches_its_names_under_bin2() -> None:
    where, params = SqlServerStore._dead_filter(None, None, ["IB_A"])
    assert _exact("o.channel_id", 1) in where
    assert where.count("?") == len(params)


def test_a_scope_binds_each_name_once_so_2000_channels_fit_the_parameter_limit() -> None:
    """The exact match bound every name twice, so a scope of 1,051 names went over SQL Server's
    2,100-parameter request limit, where on main a scope stayed under it up to 2,100 names less
    the caller's other parameters (the Lander's hold on PR 3454). A scope of 2,000 names now costs
    2,000 parameters, as the plain scope does. The SQL text meets a live server only on the
    hosted SQL Server leg."""
    names = [f"IB_{i:04d}" for i in range(2000)]
    where, params = SqlServerStore._message_filter(None, None, None, None, names)
    assert len(params) == 2000 and where.count("?") == len(params)  # 4,000 at the held head
    clauses: list[str] = []
    bound: list[object] = []
    sqlserver_module._append_channel_scope_exact(clauses, bound, "connection", names)
    assert len(bound) == len(names) and clauses[0].count("?") == len(names)


def test_a_connection_event_scope_is_exact_on_sql_server_only() -> None:
    """The connection-event builder is shared with SQLite, which keeps its plain scope."""
    from messagefoundry.store.store import _connection_event_where

    exact, params = _connection_event_where(
        None, None, None, None, ["IB_A"], sqlserver_module._append_channel_scope_exact
    )
    assert _exact("connection", 1) in exact and params == ["IB_A"]
    plain, _ = _connection_event_where(None, None, None, None, ["IB_A"])
    assert "COLLATE" not in plain


def test_an_empty_or_absent_scope_is_unchanged() -> None:
    """The controls: no scope adds nothing, and an empty scope still matches nothing."""
    assert SqlServerStore._message_filter(None, None, None, None, None) == ("", ())
    where, params = SqlServerStore._message_filter(None, None, None, None, [])
    assert where == " WHERE 1=0" and params == ()
