# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ``Store`` protocol in ``store/base.py`` states the contract, and the three backends meet it.

Arms:

1. every method of every protocol class in ``store/base.py`` has a trivial body, a docstring and
   ``...`` at most (BACKLOG #6005). A protocol method with a real body is a default a nominal
   subclass inherits without a word from mypy: ``require_rcsi_for_pooled`` returned ``None``, so a
   backend that subclassed the protocol and forgot the method would have skipped the pooled
   snapshot-isolation check rather than failing to type-check.

Reads source only; no store is opened.
"""

from __future__ import annotations

import ast
from pathlib import Path

_BASE_PY = Path(__file__).resolve().parents[1] / "messagefoundry" / "store" / "base.py"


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
