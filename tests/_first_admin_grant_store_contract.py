# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Cross-backend store contract for the first-administrator grant (BACKLOG #3078).

``provision_first_administrator`` refused when ``has_enabled_administrator`` was true, then wrote
the account in later awaits, so two runs with different usernames could each pass the read and
each grant the role. The grant is now ``grant_first_admin_unless_admin_exists``: the guard and the
role write in one transaction, under the last-administrator guard's lock on the server backends.

``tests/test_first_admin_grant.py`` runs these against SQLite; ``tests/test_postgres_store.py`` and
``tests/test_sqlserver_store.py`` run them against the server backends, which only the live-server
CI legs do. :func:`assert_concurrent_grants_leave_one` is the discriminating one. Synthetic accounts
and synthetic hash strings only: nothing here verifies a password.
"""

from __future__ import annotations

import asyncio
import time
from functools import partial
from typing import Any

from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.store import AdminGrant
from tests._last_admin_store_contract import ADMIN, VIEWER, enabled_admins

__all__ = ["enabled_admins"]

TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


def hash_of(user_id: str) -> str:
    """A synthetic stand-in for the argon2 hash a run wrote. The grant compares it byte for byte."""
    return f"synthetic-hash-{user_id}"


async def seed_roles(store: Any) -> None:
    for role in (ADMIN, VIEWER):
        await store.upsert_role(role_id=role, display_name=role, description=None, builtin=True)


async def provisioned_row(store: Any, user_id: str, *, totp: bool) -> str | None:
    """A roleless local account holding the password, and optionally the TOTP, a run wrote.
    Returns the staged TOTP cell, or ``None`` with no TOTP."""
    await store.create_user(
        user_id=user_id,
        username=f"name-{user_id}",
        auth_provider="local",
        now=1.0,
        password_hash=None,
        password_generated=False,
        audits=(),
    )
    await store.set_password(
        user_id,
        password_hash=hash_of(user_id),
        password_generated=False,
        must_change_password=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )
    if not totp:
        return None
    cell = await store.set_totp_secret(user_id, secret=TOTP_SECRET)
    assert cell is not None
    assert await store.enable_totp(user_id, recovery_code_hashes=[], expected_secret_cell=cell)
    return str(cell)


def counts_as_admin(store: Any) -> Any:
    """The test the service passes the grant: its own ``provision-admin`` predicate (vault BACKLOG
    #2711 step 1), so this contract runs the rule the service runs, not a copy of it."""
    service = AuthService(store, AuthSettings())
    return partial(service._signs_in_without_an_outside_service, now=time.time())


async def grant(store: Any, user_id: str, cell: str | None, **overrides: Any) -> AdminGrant:
    kwargs: dict[str, Any] = {
        "admin_role_id": ADMIN,
        "expected_password_hash": hash_of(user_id),
        "expected_totp_secret_cell": cell,
        "counts_as_admin": counts_as_admin(store),
        "assigned_by": "test",
    }
    kwargs.update(overrides)
    result: AdminGrant = await store.grant_first_admin_unless_admin_exists(user_id, **kwargs)
    return result


async def assert_first_admin_grant_contract(store: Any) -> None:
    """Granted only with no other enabled administrator, and only over the caller's credentials."""
    await seed_roles(store)
    a_cell = await provisioned_row(store, "a", totp=True)
    b_cell = await provisioned_row(store, "b", totp=False)
    await provisioned_row(store, "c", totp=False)

    # Credentials that are not the ones on the row write nothing.
    assert (
        await grant(store, "a", a_cell, expected_password_hash="other")
        is AdminGrant.ACCOUNT_CHANGED
    )
    assert await grant(store, "a", None) is AdminGrant.ACCOUNT_CHANGED  # TOTP is on
    assert await grant(store, "a", "not-the-cell") is AdminGrant.ACCOUNT_CHANGED
    assert await grant(store, "b", "a-cell-it-never-had") is AdminGrant.ACCOUNT_CHANGED
    # A secret another run staged but has not enabled is a secret: a TOTP-less grant is refused.
    staged = await store.set_totp_secret("c", secret=TOTP_SECRET)
    assert staged is not None
    assert await grant(store, "c", None) is AdminGrant.ACCOUNT_CHANGED
    await store.disable_totp("c")
    assert await grant(store, "absent", None) is AdminGrant.ACCOUNT_CHANGED
    assert await enabled_admins(store) == set()

    # Paired control: the same account with its own credentials is granted, holding exactly the role.
    assert await grant(store, "a", a_cell) is AdminGrant.GRANTED
    assert await store.get_user_role_ids("a") == [ADMIN]
    # A row that already holds a role is refused: a second run on a row the first already granted
    # is not granted over it. The target is still left out of the count, so it is not ADMIN_EXISTS.
    assert await grant(store, "a", a_cell) is AdminGrant.ACCOUNT_CHANGED

    # Another enabled administrator now exists: refused, writing nothing, whatever the credentials.
    assert await grant(store, "b", b_cell) is AdminGrant.ADMIN_EXISTS
    assert await store.get_user_role_ids("b") == []

    # A disabled administrator is no administrator, so it does not refuse a grant.
    await store.set_user_disabled("a", disabled=True)
    assert await grant(store, "b", b_cell) is AdminGrant.GRANTED
    assert await enabled_admins(store) == {"b"}

    # A disabled target is not granted.
    await store.set_user_disabled("b", disabled=True)
    await store.set_user_disabled("c", disabled=True)
    assert await grant(store, "c", None) is AdminGrant.ACCOUNT_CHANGED
    assert await store.get_user_role_ids("c") == []


async def assert_grant_counts_only_a_local_administrator_that_signs_in(store: Any) -> None:
    """Vault BACKLOG #2711 step 1, owner ruling B258-R4: ``provision-admin`` runs whenever no
    enabled local Administrator has a usable password, so its in-transaction guard must not refuse
    where its refusal did not. A directory Administrator, or a local one with no password, does not
    refuse the grant; a local one with a password does.

    RED when: the guard counts every enabled holder of the role, as it did before step 1."""
    await seed_roles(store)
    await store.create_user(
        user_id="dir",
        username="name-dir",
        auth_provider="ad",
        now=1.0,
        password_hash=None,
        password_generated=False,
        audits=(),
    )
    await store.set_user_roles("dir", [ADMIN], assigned_by="test", audits=())
    # A directory account holding a hash still needs the directory: the provider is what decides.
    await store.create_user(
        user_id="dir-hashed",
        username="name-dir-hashed",
        auth_provider="ad",
        now=1.0,
        password_hash="synthetic-hash-dir-hashed",
        password_generated=False,
        audits=(),
    )
    await store.set_user_roles("dir-hashed", [ADMIN], assigned_by="test", audits=())
    await store.create_user(
        user_id="hashless",
        username="name-hashless",
        auth_provider="local",
        now=1.0,
        password_hash=None,
        password_generated=False,
        audits=(),
    )
    await store.set_user_roles("hashless", [ADMIN], assigned_by="test", audits=())
    # Vault BACKLOG #3849 C1: an admin-issued temporary credential past its deadline signs nobody
    # in, so it does not refuse the grant. Stamped at 1.0, far past the shipped 72-hour expiry.
    await _temporary_credential_admin(store, "lapsed", issued_at=1.0)
    await provisioned_row(store, "a", totp=False)
    await provisioned_row(store, "b", totp=False)

    assert await grant(store, "a", None) is AdminGrant.GRANTED
    assert await enabled_admins(store) == {"dir", "dir-hashed", "hashless", "lapsed", "a"}
    # Paired control: a local Administrator with a usable password now exists, so it refuses.
    assert await grant(store, "b", None) is AdminGrant.ADMIN_EXISTS
    assert await store.get_user_role_ids("b") == []

    # C1: a temporary credential still inside its window does sign in, so it refuses the grant on
    # its own once the usable Administrator above is disabled. Its control: disabled too, the grant
    # goes through.
    await store.set_user_disabled("a", disabled=True)
    await _temporary_credential_admin(store, "in-window", issued_at=time.time())
    assert await grant(store, "b", None) is AdminGrant.ADMIN_EXISTS
    assert await store.get_user_role_ids("b") == []
    await store.set_user_disabled("in-window", disabled=True)
    assert await grant(store, "b", None) is AdminGrant.GRANTED


async def _temporary_credential_admin(store: Any, user_id: str, *, issued_at: float) -> None:
    """A local Administrator holding an admin-issued must-change credential stamped ``issued_at``."""
    await store.create_user(
        user_id=user_id,
        username=f"name-{user_id}",
        auth_provider="local",
        now=issued_at,
        password_hash=f"synthetic-hash-{user_id}",
        must_change_password=True,
        password_generated=True,
        audits=(),
    )
    await store.set_user_roles(user_id, [ADMIN], assigned_by="test", audits=())


async def assert_grant_refuses_a_row_holding_a_passkey(store: Any) -> None:
    """BACKLOG #3078 F2: ``provision-admin`` enrols no passkey and clears an earlier holder's
    before it writes, so a passkey on the row at the grant was enrolled by that holder in the
    repair window. The grant refuses it, writing no role, and grants the same row once it is gone.

    RED when: the grant checks the password and the TOTP cell but not the passkeys."""
    from tests._webauthn_store_contract import _cred

    await seed_roles(store)
    await provisioned_row(store, "a", totp=False)
    await store.add_webauthn_credential(_cred("a", "earlier-holder", id_hash="h-earlier"))
    assert await grant(store, "a", None) is AdminGrant.ACCOUNT_CHANGED
    assert await store.get_user_role_ids("a") == []
    # Paired control: the repair clears it, and then the same credentials are granted.
    assert await store.delete_all_webauthn_credentials("a") == 1
    assert await grant(store, "a", None) is AdminGrant.GRANTED
    assert await store.get_user_role_ids("a") == [ADMIN]


async def assert_concurrent_grants_leave_one(store: Any) -> None:
    """The finding's own scenario at the store: two accounts, two grants at once, no administrator
    before either. Exactly one is granted."""
    await seed_roles(store)
    await provisioned_row(store, "a", totp=False)
    await provisioned_row(store, "b", totp=False)
    results = await asyncio.gather(grant(store, "a", None), grant(store, "b", None))
    assert sorted(results) == sorted([AdminGrant.GRANTED, AdminGrant.ADMIN_EXISTS]), results
    assert len(await enabled_admins(store)) == 1
