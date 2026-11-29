# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5968: an administrator's create writes the account and its roles in one transaction.

The store contract is in ``tests/_create_user_roles_contract.py``, which says why. This file runs
it on SQLite, and runs the service half: ``create_local_user`` with a fault injected at the role
rows leaves no account. Synthetic accounts only.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.crypto import generate_key, make_cipher
from messagefoundry.store.store import _USER_ROLE_INSERT, MessageStore, user_seal_ok_async
from tests._create_user_roles_contract import assert_create_user_roles_contract


@pytest.fixture
async def store() -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(":memory:")
    try:
        yield s
    finally:
        await s.close()


async def test_create_user_writes_its_roles_in_its_own_transaction(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    await assert_create_user_roles_contract(store, monkeypatch)


async def test_create_user_with_roles_seals_them_on_a_keyed_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The contract on a keyed store, where the seal check is live: the role write the contract
    makes after the create verifies the record the create sealed, role rows included."""
    keyed = await MessageStore.open(
        tmp_path / "keyed.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    try:
        assert keyed._row_sealer is not None, "no sealer, so the seal check asserts nothing"
        await assert_create_user_roles_contract(keyed, monkeypatch)
        record = await keyed._read_user_record("id-born")
        assert record is not None and await user_seal_ok_async(keyed._row_sealer, record)
    finally:
        await keyed.close()


async def test_a_fault_at_the_role_rows_leaves_no_account(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fault is injected at the role-row INSERT statement itself, which every version of the
    create reaches after the account INSERT, so this fails on the two-write create: its account
    row had already committed."""
    service = AuthService(store, AuthSettings(require_mfa=False))
    await service.initialize()
    db = store._db
    original = db.execute
    fired: list[str] = []

    def failing(sql: str, *args: Any, **kwargs: Any) -> Any:
        if sql == _USER_ROLE_INSERT and not fired:
            fired.append(sql)
            raise RuntimeError("synthetic fault at the role rows")
        return original(sql, *args, **kwargs)

    monkeypatch.setattr(db, "execute", failing)
    with pytest.raises(RuntimeError, match="synthetic fault"):
        await service.create_local_user(
            username="newbie",
            display_name=None,
            email="newbie@example.org",
            roles=["viewer"],
            actor="test",
        )
    monkeypatch.undo()
    assert fired, "the fault never fired, so this asserts nothing"
    assert await store.get_user_by_username("newbie") is None
    rows = await store.list_audit(action="user.created", limit=10)
    assert rows == []
    # Control: the same create, with no fault, writes the account with its role.
    created = await service.create_local_user(
        username="newbie",
        display_name=None,
        email="newbie@example.org",
        roles=["viewer"],
        actor="test",
    )
    assert await store.get_user_role_ids(created.user_id) == ["viewer"]
    assert len(await store.list_audit(action="user.created", limit=10)) == 1
