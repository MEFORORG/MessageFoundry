# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ``Store`` protocol in ``store/base.py`` states the contract, and the three backends meet it.

Arms:

1. every method of every protocol class in the ``store`` package has a trivial body: a docstring,
   ``...``, ``pass`` or ``raise NotImplementedError``, as mypy reads one (BACKLOG #6005). A protocol
   method with a real body is a default a nominal subclass inherits without a word from mypy:
   ``require_rcsi_for_pooled`` returned ``None``, so a backend that subclassed the protocol and forgot
   the method would have skipped the pooled snapshot-isolation check. Its body now raises, and
   ``QueueStore.require_rcsi_for_pooled`` says why mypy alone does not catch the omission.
2. ``AuditStore``'s methods take the parameters each shipped backend takes, each with a default
   where the backend has one (BACKLOG #6688), so a caller typed against the protocol can use what
   every backend implements, ``expect_prev`` included.
3. ``get_user_by_directory_object_id`` describes ``set_user_federated_subject`` as that method
   describes itself (BACKLOG #6689): an administrative bind, never one on first presentation.

Reads source and signatures only; no store is opened.
"""

from __future__ import annotations

import ast
import inspect
from collections.abc import Callable
from pathlib import Path
from typing import Self

import pytest

from messagefoundry.store.base import AuditStore, AuthStore, QueueStore, Store
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.queue_tag import _AuditSink
from messagefoundry.store.sqlserver import SqlServerStore
from messagefoundry.store.store import MessageStore

_STORE_DIR = Path(__file__).resolve().parents[1] / "messagefoundry" / "store"
_BACKENDS = (MessageStore, SqlServerStore, PostgresStore)


def _is_protocol(node: ast.ClassDef) -> bool:
    """A class with ``Protocol`` among its bases, bare, dotted or subscripted (``Protocol[T]``)."""
    bases = [b.value if isinstance(b, ast.Subscript) else b for b in node.bases]
    return any(
        (isinstance(b, ast.Name) and b.id == "Protocol")
        or (isinstance(b, ast.Attribute) and b.attr == "Protocol")
        for b in bases
    )


def _is_docstring(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _raises_not_implemented(exc: ast.expr | None) -> bool:
    """``NotImplementedError`` itself, bare or called, as mypy's trivial-body check reads it; not
    another exception whose message merely names it."""
    target = exc.func if isinstance(exc, ast.Call) else exc
    return isinstance(target, ast.Name) and target.id == "NotImplementedError"


def _trivial(body: list[ast.stmt]) -> bool:
    """A docstring, ``...``, ``pass`` or ``raise NotImplementedError``, or a docstring then one of
    the others: the bodies mypy treats as no implementation."""
    rest = body[1:] if body and _is_docstring(body[0]) else body
    if not rest:
        return True
    only = rest[0]
    return len(rest) == 1 and (
        isinstance(only, ast.Pass)
        or (isinstance(only, ast.Raise) and _raises_not_implemented(only.exc))
        or (
            isinstance(only, ast.Expr)
            and isinstance(only.value, ast.Constant)
            and only.value.value is Ellipsis
        )
    )


def test_every_store_protocol_method_has_no_default_body() -> None:
    protocols = [
        (path.name, node)
        for path in sorted(_STORE_DIR.glob("*.py"))
        for node in ast.parse(path.read_text(encoding="utf-8")).body
        if isinstance(node, ast.ClassDef) and _is_protocol(node)
    ]
    names = {cls.name for _, cls in protocols}
    assert {"QueueStore", "AuditStore", "AuthStore", "Store", "SecretRotationMetaStore"} <= names, (
        "premise: the scan finds the store protocols"
    )
    assert len(protocols) >= 5
    concrete = [
        f"{module}:{cls.name}.{fn.name} (line {fn.lineno})"
        for module, cls in protocols
        for fn in cls.body
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and not _trivial(fn.body)
    ]
    assert concrete == [], (
        "a store protocol method has a body a nominal subclass would inherit in silence; give it "
        f"`...` and put the behaviour on each backend: {concrete}"
    )


def test_the_body_check_flags_a_default() -> None:
    """Positive control: the old ``require_rcsi_for_pooled`` body is flagged, ``...`` is not."""
    old = ast.parse('async def f(self) -> None:\n    """Doc."""\n    return None\n')
    new = ast.parse('async def f(self) -> None:\n    """Doc."""\n    ...\n')
    assert isinstance(old.body[0], ast.AsyncFunctionDef)
    assert isinstance(new.body[0], ast.AsyncFunctionDef)
    assert not _trivial(old.body[0].body)
    assert _trivial(new.body[0].body)
    for stub in (
        '"""Doc."""',
        "pass",
        '"""Doc."""\n    pass',
        "raise NotImplementedError",
        'raise NotImplementedError("why")',
    ):
        tree = ast.parse(f"def f(self) -> None:\n    {stub}\n")
        assert isinstance(tree.body[0], ast.FunctionDef)
        assert _trivial(tree.body[0].body), stub
    # A real raise of another type is a default, even where its message names NotImplementedError.
    for real in ('raise RuntimeError("NotImplementedError")', "raise ValueError"):
        tree = ast.parse(f"def f(self) -> None:\n    {real}\n")
        assert isinstance(tree.body[0], ast.FunctionDef)
        assert not _trivial(tree.body[0].body), real


class _ForgotTheRcsiCheck(QueueStore):
    """A nominal subclass that leaves ``require_rcsi_for_pooled`` out, built as the backends build
    themselves, through a classmethod's ``cls()``."""

    @classmethod
    def build(cls) -> Self:
        return cls()


async def test_a_nominal_subclass_that_omits_the_rcsi_check_refuses() -> None:
    """BACKLOG #6005: the protocol's body is what such a subclass inherits, so it must refuse. The
    runner awaits it at a pooled start, and a raise fails that start closed."""
    assert "require_rcsi_for_pooled" not in vars(_ForgotTheRcsiCheck), "premise: it is inherited"
    store = _ForgotTheRcsiCheck.build()
    with pytest.raises(NotImplementedError, match="refusing the pooled start") as exc:
        await store.require_rcsi_for_pooled()
    assert isinstance(exc.value, RuntimeError), "the runner's start fails closed on a RuntimeError"
    assert "_ForgotTheRcsiCheck" in str(exc.value)


@pytest.mark.parametrize("backend", _BACKENDS, ids=lambda c: c.__name__)
def test_no_backend_resolves_to_the_refusing_protocol_body(backend: type[Store]) -> None:
    """The refusing protocol body must never reach a shipped backend's pooled start."""
    assert backend.require_rcsi_for_pooled is not QueueStore.require_rcsi_for_pooled


def _parameters(fn: Callable[..., object]) -> list[tuple[str, str, str]]:
    """Each parameter's name, kind and default: a keyword a backend requires, or defaults to
    another value, is one a protocol-typed caller that omits it would fail on or misuse."""
    return [
        (p.name, p.kind.name, "<required>" if p.default is p.empty else repr(p.default))
        for p in inspect.signature(fn).parameters.values()
    ]


@pytest.mark.parametrize("backend", _BACKENDS, ids=lambda c: c.__name__)
def test_audit_store_methods_take_what_each_backend_takes(backend: type) -> None:
    methods = [n for n, f in vars(AuditStore).items() if callable(f) and not n.startswith("_")]
    assert len(methods) >= 1
    assert "record_audit" in methods, "premise: the scan reads AuditStore's methods"
    drift: dict[str, tuple[list[tuple[str, str, str]], ...]] = {}
    for name in methods:
        declared = _parameters(getattr(AuditStore, name))
        implemented = _parameters(getattr(backend, name))
        if declared != implemented:
            drift[name] = (declared, implemented)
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
