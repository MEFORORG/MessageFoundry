# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5559 added item 10: no console module reads the engine's store outside a named list.

The console's user pages once read accounts and role grants straight from ``service.store``, so a
tampered record on a keyed store was shown with no seal failure recorded. They now read through the
engine's checked read. This guard walks the console's source and refuses any ``<x>.store`` access
or ``<x>._store`` access not in ``_ALLOWED``, so a new raw store read, of a user record or anything else, fails here rather
than in review. Each allowed entry is one existing call, named by module and store method. A read
reached some other way, through ``getattr`` or an engine helper that reads the store itself, is
outside what it sees.

The source is read from this checkout, not from the installed package, so a frozen copy in
site-packages cannot hide an edit.
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

_CONSOLE = Path(__file__).resolve().parents[3] / "messagefoundry_webconsole"

#: (module, store method) pairs the console reads today, each with how many times. Neither is a
#: user or role-grant record: the caller's own passkey list and the session row a WebSocket gate
#: re-reads. Counted, so a second read of an allowed method fails too.
_ALLOWED: Counter[tuple[str, str]] = Counter(
    {
        ("routes/account.py", "list_webauthn_credentials"): 1,
        ("routes/core.py", "get_session"): 1,
    }
)


#: The attribute names a store hangs off: the service's public ``store`` and its private ``_store``.
_STORE_NAMES = frozenset({"store", "_store"})


def _store_reads(source: str, module: str) -> Counter[tuple[str, str]]:
    """Every ``<x>.store`` access in ``source``, as (module, the attribute read off it), or
    (module, "") for a bare ``<x>.store`` that is passed on or bound."""
    tree = ast.parse(source)
    inner: set[int] = set()
    found: Counter[tuple[str, str]] = Counter()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Attribute)
            and node.value.attr in _STORE_NAMES
        ):
            inner.add(id(node.value))
            found[(module, node.attr)] += 1
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in _STORE_NAMES and id(node) not in inner:
            found[(module, "")] += 1
    return found


def _console_store_reads() -> Counter[tuple[str, str]]:
    found: Counter[tuple[str, str]] = Counter()
    for path in sorted(_CONSOLE.rglob("*.py")):
        module = path.relative_to(_CONSOLE).as_posix()
        found |= _store_reads(path.read_text(encoding="utf-8"), module)
    return found


def test_the_console_reads_the_store_only_where_named() -> None:
    assert _CONSOLE.is_dir(), _CONSOLE
    reads = _console_store_reads()
    # Equal, both ways: a new read fails, and so does an entry the console no longer makes.
    assert reads == _ALLOWED, reads


def test_the_guard_sees_a_raw_user_read() -> None:
    """Positive control: the shapes #5559 removed are caught, as a call and as a bound store."""
    snippet = (
        "async def f(service, auth, uid):\n"
        "    a = await service.store.get_user(uid)\n"
        "    b = await auth.store.get_user_role_ids(uid)\n"
        "    s = service.store\n"
        "    c = await service._store.get_user(uid)\n"
    )
    assert _store_reads(snippet, "m.py") == Counter(
        {("m.py", "get_user"): 2, ("m.py", "get_user_role_ids"): 1, ("m.py", ""): 1}
    )
