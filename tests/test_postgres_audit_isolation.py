# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5737 item 1: Postgres transactions that append an audit row pin READ COMMITTED.

The census below covers every ``PostgresStore`` method that appends inside a
``conn.transaction(...)`` call written as an ``async with`` item, directly or through a store helper
that yields inside one, and fails on an appending method nothing in the class calls, whose
transaction it cannot see.

It is blind to at least two shapes, and an append in either can pass it unpinned: a transaction
bound to a name before its ``async with`` (``txn = conn.transaction(...)``, then ``async with
txn:``), whose ``with`` item is a bare name rather than a call; and an appender reached through
``functools.partial`` or any other call not spelled ``<obj>.<appender>(...)``, which ``_calls_to``
does not match.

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
#: The census's floors, measured on the tree this file landed with: methods holding an audit append
#: in a transaction the census sees, and those transactions. Raise them as appenders are added.
_MIN_APPENDING_METHODS = 25
_MIN_APPENDING_TRANSACTIONS = 25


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


def _transaction_items(node: ast.AsyncWith, openers: dict[str, list[ast.Call]]) -> list[ast.Call]:
    """The transactions ``node`` opens: a ``conn.transaction(...)`` item itself, and for an item
    that calls a transaction-opening helper of the store (``openers``), the transactions that
    helper opens around its ``yield``."""
    found: list[ast.Call] = []
    for item in node.items:
        call = item.context_expr
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
            continue
        if call.func.attr == "transaction":
            found.append(call)
        else:
            found += openers.get(call.func.attr, [])
    return found


def _openers(
    methods: dict[str, ast.AsyncFunctionDef | ast.FunctionDef],
) -> dict[str, list[ast.Call]]:
    """The store's context-manager helpers that yield inside a transaction they open, such as
    ``_after_commit_txn``, each with the transactions it yields inside."""
    found: dict[str, list[ast.Call]] = {}
    for name, node in methods.items():
        for sub in ast.walk(node):
            if isinstance(sub, ast.AsyncWith) and any(
                isinstance(y, ast.Yield) for stmt in sub.body for y in ast.walk(stmt)
            ):
                found.setdefault(name, []).extend(_transaction_items(sub, {}))
    return {name: calls for name, calls in found.items() if calls}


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
    openers = _openers(methods)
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
                if not isinstance(sub, ast.AsyncWith):
                    continue
                transactions = _transaction_items(sub, openers)
                if not transactions:
                    continue
                inside = {id(c) for stmt in sub.body for c in _calls_to(stmt, appenders)}
                if inside:
                    holding += transactions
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
    # (record_audit), one through _append_audits (create_user), an operator mutation's
    # (cancel_queued), and one in a transaction a helper opens (revoke_user_sessions, inside
    # _after_commit_txn).
    assert {
        "record_audit",
        "_execute_with_audits",
        "create_user",
        "cancel_queued",
        "revoke_user_sessions",
    } <= set(opened), sorted(opened)
    # FLOOR, measured on this tree: 25 methods hold an audit append in a transaction the census
    # sees, one transaction each. A census that finds fewer has stopped seeing appends, so the
    # absence assertions below would pass over less than they claim.
    assert len(opened) >= _MIN_APPENDING_METHODS, sorted(opened)
    assert sum(len(calls) for calls in opened.values()) >= _MIN_APPENDING_TRANSACTIONS
    # A method that appends outside every transaction the census can see must be called from
    # one it can see; else its transaction comes from somewhere this census does not read.
    methods = _methods()

    def called(name: str) -> bool:
        return any(next(_calls_to(n, {name}), None) is not None for n in methods.values())

    # CONTROL for ``called``: it finds a call the class makes and refuses a name nobody calls, so
    # the check below can fail. No helper is followed on this tree, so that loop runs zero times;
    # it guards a future helper.
    assert called("_append_audits")
    assert not called("_no_method_has_this_name")
    for helper in sorted(helpers):
        assert called(helper), f"{helper} appends in a transaction this census cannot see"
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
