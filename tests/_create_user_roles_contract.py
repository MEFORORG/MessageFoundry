# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Cross-backend store contract: ``create_user`` writes the account and its roles in ONE
transaction (BACKLOG #5968).

The administrator's create used to be two writes: ``create_user`` committed the account, then
``set_user_roles`` committed its roles and its ``user.created`` row. A failure or a crash between
the two left a roleless account holding the username, with no audit row. ``create_user`` now takes
the roles and writes them, with its audits, in the account's own transaction.

``tests/test_create_user_roles.py`` runs these against SQLite; ``tests/test_postgres_store.py`` and
``tests/test_sqlserver_store.py`` run them against the server backends, which only the live-server
CI legs do. Synthetic accounts only.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from messagefoundry.store.store import AuditAppend, RoleGrant, UnknownRoleError

ROLE = "operator"


def _born(username: str) -> AuditAppend:
    return AuditAppend(
        "user.created", actor="t", detail=json.dumps({"username": username, "roles": [ROLE]})
    )


async def _created_rows(store: Any, username: str) -> list[Any]:
    rows = await store.list_audit(action="user.created", limit=50)
    return [r for r in rows if json.loads(r["detail"])["username"] == username]


async def _create(store: Any, username: str, roles: list[str]) -> None:
    await store.create_user(
        user_id=f"id-{username}",
        username=username,
        auth_provider="local",
        password_hash="hash",
        password_generated=False,
        now=1000.0,
        role_ids=roles,
        assigned_by="t",
        audits=(_born(username),),
    )


async def assert_create_user_roles_contract(store: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The account commits with its roles and its audit row, and a failure between the account
    row and its role rows, or a role with no row, leaves no account and no audit row."""
    await store.upsert_role(role_id=ROLE, display_name="Operator", description=None)

    await _create(store, "born", [ROLE])
    assert await store.get_user_role_grants("id-born") == [RoleGrant(ROLE, 1000.0, "t")]
    assert len(await _created_rows(store, "born")) == 1
    # The seal written at birth covers the role rows: the next role write verifies it first.
    await store.set_user_roles("id-born", [ROLE], assigned_by="t", now=2000.0, audits=())
    assert await store.get_user_role_ids("id-born") == [ROLE]

    calls: list[str] = []

    async def failing(*_args: Any, **_kwargs: Any) -> None:
        calls.append("role rows")
        raise RuntimeError("synthetic fault between the account row and its role rows")

    with monkeypatch.context() as m:
        m.setattr(store, "_insert_role_grants", failing)
        with pytest.raises(RuntimeError, match="synthetic fault"):
            await _create(store, "orphan", [ROLE])
    # Control: the fault fired. The reads below show the account INSERT did not outlive it.
    assert calls == ["role rows"]
    assert await store.get_user("id-orphan") is None
    assert await store.get_user_by_username("orphan") is None
    assert await _created_rows(store, "orphan") == []
    # The name is free: a retry creates the account.
    await _create(store, "orphan", [ROLE])
    assert await store.get_user_role_ids("id-orphan") == [ROLE]

    with pytest.raises(UnknownRoleError):
        await _create(store, "ghost", [ROLE, "custom:no-such-role"])
    assert await store.get_user_by_username("ghost") is None
    assert await _created_rows(store, "ghost") == []
