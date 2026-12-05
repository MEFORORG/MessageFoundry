# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ``Store`` protocol in ``store/base.py`` states the contract, and the three backends meet it.

Arms:

1. every method of every protocol class in ``store/base.py`` has a trivial body, a docstring and
   ``...`` at most (BACKLOG #6005). A protocol method with a real body is a default a nominal
   subclass inherits without a word from mypy: ``require_rcsi_for_pooled`` returned ``None``, so a
   backend that subclassed the protocol and forgot the method would have skipped the pooled
   snapshot-isolation check rather than failing to type-check.
2. ``AuditStore``'s methods take the parameters each shipped backend takes (BACKLOG #6688), so a
   caller typed against the protocol can use what every backend implements, ``expect_prev``
   included.
3. ``get_user_by_directory_object_id`` describes ``set_user_federated_subject`` as that method
   describes itself (BACKLOG #6689): an administrative bind, never one on first presentation.

Reads source and signatures only; no store is opened.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest

from messagefoundry.store.base import AuditStore, AuthStore, Store
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.queue_tag import _AuditSink
from messagefoundry.store.sqlserver import SqlServerStore
from messagefoundry.store.store import MessageStore

_BASE_PY = Path(__file__).resolve().parents[1] / "messagefoundry" / "store" / "base.py"
_BACKENDS = (MessageStore, SqlServerStore, PostgresStore)


def _is_protocol(node: ast.ClassDef) -> bool:
    return any(
        (isinstance(b, ast.Name) and b.id == "Protocol")
        or (isinstance(b, ast.Attribute) and b.attr == "Protocol")
        for b in node.bases
    )


def _trivial(body: list[ast.stmt]) -> bool:
    """A docstring, then ``...`` alone: what mypy treats as no implementation."""
    first = body[0] if body else None
    if (
        isinstance(first, ast.Expr)
        and isinstance(first.value, ast.Constant)
        and isinstance(first.value.value, str)
    ):
        body = body[1:]
    return (
        len(body) == 1
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and body[0].value.value is Ellipsis
    )


def test_every_protocol_method_in_base_has_no_default_body() -> None:
    tree = ast.parse(_BASE_PY.read_text(encoding="utf-8"))
    protocols = [n for n in tree.body if isinstance(n, ast.ClassDef) and _is_protocol(n)]
    assert {"QueueStore", "AuditStore", "AuthStore", "Store"} <= {p.name for p in protocols}, (
        "premise: the scan finds the store protocols"
    )
    assert len(protocols) >= 4
    concrete = [
        f"{cls.name}.{fn.name} (line {fn.lineno})"
        for cls in protocols
        for fn in cls.body
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _trivial(fn.body)
    ]
    assert concrete == [], (
        "a protocol method in store/base.py has a body a nominal subclass would inherit in "
        f"silence; give it `...` and put the behaviour on each backend: {concrete}"
    )


def test_the_body_check_flags_a_default() -> None:
    """Positive control: the old ``require_rcsi_for_pooled`` body is flagged, ``...`` is not."""
    old = ast.parse('async def f(self) -> None:\n    """Doc."""\n    return None\n')
    new = ast.parse('async def f(self) -> None:\n    """Doc."""\n    ...\n')
    assert isinstance(old.body[0], ast.AsyncFunctionDef)
    assert isinstance(new.body[0], ast.AsyncFunctionDef)
    assert not _trivial(old.body[0].body)
    assert _trivial(new.body[0].body)


def _parameters(fn: object) -> list[tuple[str, str]]:
    return [(p.name, p.kind.name) for p in inspect.signature(fn).parameters.values()]  # type: ignore[arg-type]


@pytest.mark.parametrize("backend", _BACKENDS, ids=lambda c: c.__name__)
def test_audit_store_methods_take_what_each_backend_takes(backend: type) -> None:
    methods = [n for n, f in vars(AuditStore).items() if callable(f) and not n.startswith("_")]
    assert len(methods) >= 1
    assert "record_audit" in methods, "premise: the scan reads AuditStore's methods"
    drift: dict[str, list[tuple[str, str]]] = {}
    for name in methods:
        declared = _parameters(getattr(AuditStore, name))
        implemented = _parameters(getattr(backend, name))
        if declared != implemented:
            drift[name] = sorted(set(declared) ^ set(implemented))
    assert drift == {}, f"AuditStore and {backend.__name__} disagree on parameters: {drift}"


def _a_store_is_a_queue_tag_audit_sink(store: Store) -> _AuditSink:
    """Type-level, read by mypy's tests leg: ``report_queue_tag_failure`` takes a sink whose
    ``record_audit`` has ``expect_prev``, and a ``Store`` must be one (BACKLOG #6688)."""
    return store


def test_the_directory_id_read_does_not_say_the_federated_pair_binds_on_first_presentation() -> (
    None
):
    """``set_user_federated_subject`` forbids bind-on-first-presentation (owner ruling 2026-09-06,
    BACKLOG #1143); its sibling's docstring must not say it does it (BACKLOG #6689)."""
    sibling = inspect.getdoc(AuthStore.get_user_by_directory_object_id) or ""
    own = inspect.getdoc(AuthStore.set_user_federated_subject) or ""
    assert "bind-on-first-presentation" in own, "premise: the bind's own docstring forbids it"
    flat = " ".join(sibling.split()).lower()
    assert "on first presentation" not in flat
    assert "administrative bind" in flat
