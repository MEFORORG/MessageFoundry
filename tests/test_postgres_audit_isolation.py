# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5737 item 1: every Postgres transaction that appends an audit row pins READ COMMITTED.

``_append_audit_row`` takes the audit advisory lock, then reads the chain head and inserts
``head.seq + 1``. Only under READ COMMITTED does that head read see the row the previous lock
holder committed while this one waited. A transaction that names no isolation takes the server,
database or role default, and under REPEATABLE READ its snapshot is taken when the lock statement
starts, before the wait: a second concurrent append would read the old head and fail on
``audit_log``'s unique ``seq``. So each transaction an append runs in names its isolation, as the
finalizer's do (BACKLOG #5674).

Read from the source, so it needs no server; the live suite's role-default test in
``tests/test_postgres_store.py`` is the behavioural half.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

from messagefoundry.store import postgres

_SOURCE = Path(postgres.__file__)
#: The methods that append an audit row on a connection the caller's transaction holds.
_APPENDERS = frozenset({"_append_audit_row", "_append_audits", "_append_operator_audit"})
#: The module constants a pinned transaction may name; each is checked to be READ COMMITTED below.
_PINS = frozenset({"_FINALIZE_ISOLATION", "_AUDIT_ISOLATION"})


def _methods() -> dict[str, ast.AsyncFunctionDef | ast.FunctionDef]:
    tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))
    [cls] = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "PostgresStore"]
    return {
        node.name: node
        for node in cls.body
        if isinstance(node, ast.AsyncFunctionDef | ast.FunctionDef)
    }


def _calls_to(node: ast.AST, names: frozenset[str] | set[str]) -> Iterator[ast.Call]:
    """Every ``<obj>.<name>(...)`` call under ``node`` whose ``name`` is in ``names``."""
    for sub in ast.walk(node):
        if (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr in names
        ):
            yield sub


def _transaction_items(node: ast.AsyncWith) -> list[ast.Call]:
    return [
        item.context_expr
        for item in node.items
        if isinstance(item.context_expr, ast.Call)
        and isinstance(item.context_expr.func, ast.Attribute)
        and item.context_expr.func.attr == "transaction"
    ]


def _names_read_committed(call: ast.Call) -> bool:
    value = next((kw.value for kw in call.keywords if kw.arg == "isolation"), None)
    if isinstance(value, ast.Name):
        return value.id in _PINS
    return isinstance(value, ast.Constant) and value.value == "read_committed"


def _census() -> tuple[dict[str, list[ast.Call]], set[str]]:
    """``(opened, appenders)``: for each method that opens a transaction around an append, the
    transactions that hold one; and every method that appends, a helper that appends on its
    caller's connection without opening a transaction there included, so its callers'
    transactions are followed in turn."""
    methods = _methods()
    appenders: set[str] = set(_APPENDERS)
    opened: dict[str, list[ast.Call]] = {}
    changed = True
    while changed:
        changed = False
        for name, node in methods.items():
            if name in _APPENDERS:
                continue
            holding: list[ast.Call] = []
            enclosed: set[int] = set()
            for sub in ast.walk(node):
                if not isinstance(sub, ast.AsyncWith) or not _transaction_items(sub):
                    continue
                inside = {id(c) for stmt in sub.body for c in _calls_to(stmt, appenders)}
                if inside:
                    holding += _transaction_items(sub)
                    enclosed |= inside
            if holding:
                opened[name] = holding
            # An append outside every transaction makes the method a helper.
            if name not in appenders and any(
                id(c) not in enclosed for c in _calls_to(node, appenders)
            ):
                appenders.add(name)
                changed = True
    return opened, appenders - _APPENDERS


def test_the_pinned_levels_are_read_committed() -> None:
    assert {getattr(postgres, pin) for pin in _PINS} == {"read_committed"}


def test_every_transaction_that_appends_an_audit_row_requests_read_committed() -> None:
    opened, helpers = _census()
    # CONTROL: the census sees the appends at all, so an empty walk cannot pass: a direct append
    # (record_audit), one through _append_audits (create_user) and an operator mutation's
    # (cancel_queued).
    assert {"record_audit", "_execute_with_audits", "create_user", "cancel_queued"} <= set(
        opened
    ), sorted(opened)
    unpinned = [
        f"{name}:{call.lineno}"
        for name, calls in opened.items()
        for call in calls
        if not _names_read_committed(call)
    ]
    assert not unpinned, f"unpinned: {', '.join(unpinned)}; helpers followed: {sorted(helpers)}"


def _call(source: str) -> ast.Call:
    node = ast.parse(source, mode="eval").body
    assert isinstance(node, ast.Call)
    return node


def test_the_census_flags_a_transaction_that_names_no_isolation() -> None:
    """CONTROL for the pin check: a transaction with no ``isolation`` keyword is unpinned, and
    one naming another level is too."""
    assert not _names_read_committed(_call("conn.transaction()"))
    assert not _names_read_committed(_call("conn.transaction(isolation='repeatable_read')"))
    assert not _names_read_committed(_call("conn.transaction(isolation=_OTHER)"))
    assert _names_read_committed(_call("conn.transaction(isolation=_AUDIT_ISOLATION)"))
    assert _names_read_committed(_call("conn.transaction(isolation='read_committed')"))
