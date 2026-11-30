# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #3078: two provision-admin runs with different usernames cannot both create an
Administrator.

``provision_first_administrator`` refused when ``has_enabled_administrator`` was true and wrote the
account in later awaits, so two runs held past that read each granted the role. The grant is now
``grant_first_admin_unless_admin_exists``: the guard and the write in one transaction. The run whose
grant commits second is refused, prints no recovery codes and writes no
``auth.first_administrator_provisioned`` row; its account holds no role (ADR 0183).

The grant is also bound to the credentials the run wrote (the #3025 fold-in): two runs on one row
can interleave so that one run's password sits beside the other's TOTP, and then nothing is granted.

The store contract is in ``tests/_first_admin_grant_store_contract.py``; this file runs it on
SQLite. The race is made deterministic as ``tests/test_create_user_name_race.py`` makes its own: a
barrier holds both runs after the read until both have made it. Two stores opened on one file stand
in for two ``provision-admin`` processes, because SQLite answers their collision with
``SQLITE_BUSY_SNAPSHOT`` rather than a wait. Synthetic accounts only.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.auth.identity import AuthProvider
from messagefoundry.auth.permissions import Role
from messagefoundry.auth.service import AuthService, FirstAdministratorRefused
from messagefoundry.config.settings import AuthSettings
from messagefoundry.password_bounds import PASSWORD_MAX
from messagefoundry.store import store as store_module
from messagefoundry.store.store import (
    LOGIN_ADDRESS_RESET_MARKER,
    AdminGrant,
    MessageStore,
    RevokeResult,
)
from tests._admin_account import PROVISION_EMAIL, create_admin, provision_totp
from tests._first_admin_grant_store_contract import (
    assert_concurrent_grants_leave_one,
    assert_first_admin_grant_contract,
    assert_grant_counts_only_a_local_administrator_that_signs_in,
    assert_grant_refuses_a_row_holding_a_passkey,
    enabled_admins,
    grant,
    provisioned_row,
    seed_roles,
)

_PASSWORD = "a-long-enough-operator-passphrase"
_PROVISIONED = "auth.first_administrator_provisioned"


@pytest.fixture
async def store() -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(":memory:")
    try:
        yield s
    finally:
        await s.close()


# --- the store primitive ---------------------------------------------------------------------------


async def test_the_grant_contract_holds_on_sqlite(store: MessageStore) -> None:
    await assert_first_admin_grant_contract(store)


async def test_the_grant_counts_only_a_local_administrator_that_signs_in_on_sqlite(
    store: MessageStore,
) -> None:
    await assert_grant_counts_only_a_local_administrator_that_signs_in(store)


async def test_two_concurrent_grants_leave_one_administrator(store: MessageStore) -> None:
    await assert_concurrent_grants_leave_one(store)


async def test_the_grant_refuses_a_row_holding_a_passkey_on_sqlite(store: MessageStore) -> None:
    await assert_grant_refuses_a_row_holding_a_passkey(store)


def _busy() -> sqlite3.OperationalError:
    exc = sqlite3.OperationalError("database is locked")
    exc.sqlite_errorcode = sqlite3.SQLITE_BUSY_SNAPSHOT
    return exc


async def test_a_busy_grant_runs_again_rather_than_answering(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A busy is not a refusal: the transaction runs again from its read. Since BEGIN IMMEDIATE
    (F5) a busy arises at the BEGIN, once ``busy_timeout`` is outlasted, not at the write; the
    re-run's handling is the same wherever it is raised in the block, so the write stands in for
    it. The cross-process case is
    :func:`test_a_grant_in_another_process_waits_for_the_open_one_rather_than_racing_it`."""
    await seed_roles(store)
    await provisioned_row(store, "a", totp=False)
    monkeypatch.setattr(store_module, "_ADMIN_GRANT_BUSY_BACKOFF_SECONDS", 0.0)
    real = store._write_user
    calls = 0

    async def busy_once(user_id: str, change: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise _busy()
        return await real(user_id, change)

    monkeypatch.setattr(store, "_write_user", busy_once)
    result = await grant(store, "a", None)
    assert result is AdminGrant.GRANTED
    assert calls == 2
    assert await enabled_admins(store) == {"a"}


async def test_a_busy_that_outlasts_the_bound_is_raised_not_read_as_a_refusal(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    await seed_roles(store)
    await provisioned_row(store, "a", totp=False)
    monkeypatch.setattr(store_module, "_ADMIN_GRANT_BUSY_BACKOFF_SECONDS", 0.0)
    calls = 0

    async def always_busy(user_id: str, change: Any) -> Any:
        nonlocal calls
        calls += 1
        raise _busy()

    monkeypatch.setattr(store, "_write_user", always_busy)
    with pytest.raises(sqlite3.OperationalError):
        await grant(store, "a", None)
    assert calls == store_module._ADMIN_GRANT_BUSY_ATTEMPTS
    monkeypatch.undo()
    assert await enabled_admins(store) == set()


async def test_an_error_that_is_not_busy_is_raised_at_once(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    await seed_roles(store)
    await provisioned_row(store, "a", totp=False)
    calls = 0

    async def broken(user_id: str, change: Any) -> Any:
        nonlocal calls
        calls += 1
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(store, "_write_user", broken)
    with pytest.raises(sqlite3.OperationalError, match="disk I/O"):
        await grant(store, "a", None)
    assert calls == 1


# --- the provisioning race -------------------------------------------------------------------------


def _unguarded_grant(store: MessageStore) -> Callable[..., Awaitable[AdminGrant]]:
    """The check-then-write this item removes: the role written with no re-check. The mutation
    control patches it back in."""

    async def unguarded(
        user_id: str, *, admin_role_id: str, assigned_by: str | None = None, **_: Any
    ) -> AdminGrant:
        await store.set_user_roles(user_id, [admin_role_id], assigned_by=assigned_by, audits=())
        return AdminGrant.GRANTED

    return unguarded


def _hold_both_after_the_read(
    services: list[AuthService], monkeypatch: pytest.MonkeyPatch
) -> asyncio.Event:
    """Hold each run after the refusal's read, ``_administrator_standing`` (vault BACKLOG #2711
    step 1), until both have read it, so each has seen no administrator before either writes. That
    is the race itself. Returns the event both reads set: a caller asserts it, so a refusal that
    stops reading this method fails the test instead of leaving the race to scheduling.

    It counts distinct RUNS, not calls (vault BACKLOG #3849 C3): a run that read twice, such as a
    later re-read through the same method, would otherwise open the barrier alone, and the race
    would not be held."""
    arrived: set[int] = set()
    both_read = asyncio.Event()
    for run, service in enumerate(services):
        original = service._administrator_standing

        async def held(
            original: Callable[[], Awaitable[tuple[bool, tuple[str, ...]]]] = original,
            run: int = run,
        ) -> tuple[bool, tuple[str, ...]]:
            found = await original()
            arrived.add(run)
            if len(arrived) >= 2:
                both_read.set()
            await asyncio.wait_for(both_read.wait(), timeout=10)
            return found

        monkeypatch.setattr(service, "_administrator_standing", held)
    return both_read


async def _provision(service: AuthService, username: str) -> Any:
    return await service.provision_first_administrator(
        username=username,
        password=_PASSWORD,
        notify_email=PROVISION_EMAIL,
        actor="test",
        **provision_totp(),
    )


async def _provisioned_rows(store: MessageStore) -> list[dict[str, Any]]:
    return [
        json.loads(r["detail"]) for r in await store.list_audit() if r["action"] == _PROVISIONED
    ]


async def _open_pair(tmp_path: Path, shared: bool) -> list[MessageStore]:
    if not shared:
        one = await MessageStore.open(":memory:")
        return [one, one]
    db = str(tmp_path / "provision.db")
    first = await MessageStore.open(db)
    return [first, await MessageStore.open(db)]


async def _close_pair(stores: list[MessageStore]) -> None:
    for s in dict.fromkeys(stores):
        await s.close()


@pytest.mark.parametrize(
    "beside_directory",
    [False, True],
    ids=["no-administrator", "beside-a-directory-administrator"],
)
@pytest.mark.parametrize("shared", [False, True], ids=["one-store", "two-stores-one-file"])
async def test_two_runs_with_different_usernames_make_one_administrator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shared: bool, beside_directory: bool
) -> None:
    """``beside_directory`` (vault BACKLOG #3849 C2): the race on a store that already holds a
    directory Administrator, which neither the refusal nor the guard counts (vault BACKLOG #2711
    step 1). Still exactly one local Administrator is made."""
    stores = await _open_pair(tmp_path, shared)
    try:
        services = [AuthService(s, AuthSettings()) for s in stores]
        for service in services:
            await service.initialize()
        directory: set[str] = set()
        if beside_directory:
            await stores[0].create_user(
                user_id="dir-a",
                username="dir-a",
                auth_provider=AuthProvider.AD.value,
                password_hash=None,
                password_generated=False,
                audits=(),
            )
            await stores[0].set_user_roles(
                "dir-a", [Role.ADMINISTRATOR.value], assigned_by="test", audits=()
            )
            directory = {"dir-a"}
        both_read = _hold_both_after_the_read(services, monkeypatch)
        outcomes = await asyncio.gather(
            _provision(services[0], "site-admin-one"),
            _provision(services[1], "site-admin-two"),
            return_exceptions=True,
        )
        assert both_read.is_set(), "both runs must have read before either granted"
        refused = [o for o in outcomes if isinstance(o, FirstAdministratorRefused)]
        won = [o for o in outcomes if not isinstance(o, BaseException)]
        assert len(refused) == 1 and len(won) == 1, outcomes
        assert "another enabled Administrator was created while this command ran" in str(refused[0])
        assert "remove any authenticator entry" in str(refused[0])
        # One enabled local Administrator, and it is the winner's account, beside any directory one.
        assert await enabled_admins(stores[0]) == {won[0].user_id} | directory
        assert won[0].recovery_codes
        # The loser wrote no provisioned row; its account holds no role.
        [row] = await _provisioned_rows(stores[0])
        assert row["username"] == won[0].username
        loser_name = ({"site-admin-one", "site-admin-two"} - {won[0].username}).pop()
        loser = await stores[0].get_user_by_username(loser_name)
        assert loser is not None
        assert await stores[0].get_user_role_ids(loser.id) == []
    finally:
        await _close_pair(stores)


async def test_a_grant_in_another_process_waits_for_the_open_one_rather_than_racing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3078 F5. Two stores on one file stand in for two ``provision-admin`` processes. Run
    B's grant is held inside its transaction, after its guard read, for up to half a second, and
    run A's grant starts meanwhile. ``BEGIN IMMEDIATE`` holds SQLite's write lock from B's
    ``BEGIN``, so A cannot read until B commits: B is granted, and A reads B's Administrator and is
    refused. The deferred ``BEGIN`` it replaced let A read and commit inside B's hold, and B's write
    then failed busy at once, which is how a busy ``serve`` could exhaust the re-runs.

    RED when: the grant's ``_writer_txn`` opens with a deferred ``BEGIN``; A then reads while B is
    open and is the one granted."""
    stores = await _open_pair(tmp_path, True)
    try:
        await seed_roles(stores[0])
        await provisioned_row(stores[0], "a", totp=False)
        await provisioned_row(stores[0], "b", totp=False)
        real_counts = store_module.admin_guard_counts
        real_commit = stores[1]._commit
        b_read = asyncio.Event()
        a_read = asyncio.Event()
        b_open = False
        a_read_while_b_open = False

        async def counts(holders: Any, sealer: Any, reader: Any, *a: Any, **k: Any) -> Any:
            nonlocal b_open, a_read_while_b_open
            found = await real_counts(holders, sealer, reader, *a, **k)
            owner = getattr(reader, "__self__", None)
            if owner is stores[0]:
                a_read_while_b_open = a_read_while_b_open or b_open
                a_read.set()
            elif owner is stores[1] and not b_read.is_set():
                b_open = True
                b_read.set()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(a_read.wait(), timeout=0.5)
            return found

        async def commit_b() -> None:
            nonlocal b_open
            b_open = False  # before the COMMIT: A cannot read before it lands, only after
            await real_commit()

        async def run_a() -> AdminGrant:
            await b_read.wait()
            return await grant(stores[0], "a", None)

        monkeypatch.setattr(store_module, "admin_guard_counts", counts)
        monkeypatch.setattr(stores[1], "_commit", commit_b)
        outcomes = await asyncio.gather(grant(stores[1], "b", None), run_a())
        assert b_read.is_set() and a_read.is_set(), "both grants must have read"
        assert not a_read_while_b_open, "A read inside B's open transaction"
        assert list(outcomes) == [AdminGrant.GRANTED, AdminGrant.ADMIN_EXISTS], outcomes
        monkeypatch.undo()
        assert await enabled_admins(stores[0]) == {"b"}
    finally:
        await _close_pair(stores)


async def test_mutation_control_an_unguarded_grant_lets_both_runs_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With the check-then-write patched back in, the race above makes two Administrators. This is
    what makes the race test's one-Administrator assertion discriminating."""
    store = await MessageStore.open(":memory:")
    try:
        services = [AuthService(store, AuthSettings()) for _ in range(2)]
        for service in services:
            await service.initialize()
        monkeypatch.setattr(store, "grant_first_admin_unless_admin_exists", _unguarded_grant(store))
        both_read = _hold_both_after_the_read(services, monkeypatch)
        outcomes = await asyncio.gather(
            _provision(services[0], "site-admin-one"),
            _provision(services[1], "site-admin-two"),
            return_exceptions=True,
        )
        assert both_read.is_set(), "both runs must have read before either granted"
        assert not any(isinstance(o, BaseException) for o in outcomes), outcomes
        assert len(await enabled_admins(store)) == 2
        assert len(await _provisioned_rows(store)) == 2
    finally:
        await store.close()


async def _roleless_row(store: MessageStore, username: str) -> None:
    """A row an earlier run left roleless, so the next provision takes the repair branch."""
    await store.create_user(
        user_id="halfwritten",
        username=username,
        auth_provider=AuthProvider.LOCAL.value,
        display_name=None,
        email=None,
        password_hash=None,
        must_change_password=True,
        password_generated=False,
        audits=(),
    )


def _out_of_contract_grant(
    store: MessageStore, *, writes_role: bool
) -> Callable[..., Awaitable[object]]:
    """A store answering out of contract: it may write the role, and returns no ``AdminGrant``."""

    async def grant(
        user_id: str, *, admin_role_id: str, assigned_by: str | None = None, **_: Any
    ) -> object:
        if writes_role:
            await store.set_user_roles(user_id, [admin_role_id], assigned_by=assigned_by, audits=())
        return object()

    return grant


def _error_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelname == "ERROR"
        and r.name == "messagefoundry.auth.service"
        and "unexpected outcome" in r.getMessage()
    ]


async def test_an_unknown_grant_outcome_that_wrote_the_role_advises_the_totp_reset(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The grant's outcome fails closed: only ``AdminGrant.GRANTED`` is success. A store that
    WROTE the role and answered out of contract is refused with no recovery codes and no
    provisioned row. The advice reads the row: it holds the Administrator role, so an Administrator
    may now exist under this name and its seed is replaced with ``admin-reset-totp`` -- not "keep
    the entry and re-run", which a re-run would refuse. On the repair branch the second revoke runs,
    and the ERROR line is written before it, so a revoke that raises cannot lose the only trace."""
    await _roleless_row(store, "site-admin")
    service = AuthService(store, AuthSettings())
    await service.initialize()
    monkeypatch.setattr(
        store,
        "grant_first_admin_unless_admin_exists",
        _out_of_contract_grant(store, writes_role=True),
    )
    revokes: list[int] = []
    original_revoke = store.revoke_user_sessions

    async def counted_revoke(user_id: str, **kwargs: Any) -> RevokeResult:
        # How many ERROR lines had landed when this revoke ran.
        revokes.append(len(_error_lines(caplog)))
        return await original_revoke(user_id, **kwargs)

    monkeypatch.setattr(store, "revoke_user_sessions", counted_revoke)
    with (
        caplog.at_level("ERROR", logger="messagefoundry.auth.service"),
        pytest.raises(FirstAdministratorRefused, match="unexpected outcome") as refused,
    ):
        await _provision(service, "site-admin")
    message = str(refused.value)
    assert "holds the Administrator role" in message
    assert "an Administrator may now exist under this name" in message
    assert "showed no recovery codes" in message
    assert "`messagefoundry admin-reset-totp`" in message
    assert "the same --db and --service-config as this run" in message
    assert "keep any authenticator entry" not in message
    [line] = _error_lines(caplog)
    assert "'site-admin'" in line and "object" in line
    # The repair branch's first revoke, then the refusal's, which runs after the ERROR line.
    assert revokes == [0, 1]
    assert await _provisioned_rows(store) == []
    assert await enabled_admins(store) == {"halfwritten"}


async def test_an_unknown_grant_outcome_that_wrote_no_role_advises_a_re_run(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The same refusal when the store wrote no role: the account is roleless, a re-run takes the
    repair branch and enrols a new authenticator, so the advice is to remove the entry and re-run."""
    service = AuthService(store, AuthSettings())
    await service.initialize()
    monkeypatch.setattr(
        store,
        "grant_first_admin_unless_admin_exists",
        _out_of_contract_grant(store, writes_role=False),
    )
    with (
        caplog.at_level("ERROR", logger="messagefoundry.auth.service"),
        pytest.raises(FirstAdministratorRefused, match="unexpected outcome") as refused,
    ):
        await _provision(service, "site-admin")
    message = str(refused.value)
    assert "That account holds no role" in message
    assert "remove any authenticator entry this run showed, then run the command again" in message
    assert "admin-reset-totp" not in message
    assert len(_error_lines(caplog)) == 1
    assert await _provisioned_rows(store) == []
    assert await enabled_admins(store) == set()


async def test_an_unknown_grant_outcome_revokes_even_when_the_re_read_raises(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The refusal's re-read of the row runs AFTER the repair branch's second revoke and the ERROR
    line, so a read that raises can skip neither: a session the earlier holder minted before the
    password write would otherwise survive a role the store may have written."""
    await _roleless_row(store, "site-admin")
    service = AuthService(store, AuthSettings())
    await service.initialize()
    role_writer = _out_of_contract_grant(store, writes_role=True)

    async def read_fails(*_a: Any, **_k: Any) -> None:
        raise sqlite3.OperationalError("synthetic read fault")

    async def grant_then_break_the_read(*a: Any, **k: Any) -> object:
        outcome = await role_writer(*a, **k)
        monkeypatch.setattr(store, "get_user_by_username", read_fails)
        return outcome

    monkeypatch.setattr(store, "grant_first_admin_unless_admin_exists", grant_then_break_the_read)
    revokes: list[str] = []
    original_revoke = store.revoke_user_sessions

    async def counted_revoke(user_id: str, **kwargs: Any) -> RevokeResult:
        revokes.append(user_id)
        return await original_revoke(user_id, **kwargs)

    monkeypatch.setattr(store, "revoke_user_sessions", counted_revoke)
    with (
        caplog.at_level("ERROR", logger="messagefoundry.auth.service"),
        pytest.raises(sqlite3.OperationalError, match="synthetic read fault"),
    ):
        await _provision(service, "site-admin")
    assert revokes == ["halfwritten", "halfwritten"]
    assert len(_error_lines(caplog)) == 1
    assert await _provisioned_rows(store) == []


@pytest.mark.parametrize(
    ("writes_role", "read_fails", "cleared"),
    [
        pytest.param(True, False, True, id="role-written"),
        pytest.param(False, False, False, id="no-role-written"),
        pytest.param(True, True, True, id="re-read-raises"),
        pytest.param(False, True, True, id="re-read-raises-no-role"),
    ],
)
async def test_an_unknown_grant_outcome_clears_the_addresses_only_once_the_role_is_written(
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    writes_role: bool,
    read_fails: bool,
    cleared: bool,
) -> None:
    """Vault BACKLOG #3849 B2, repair 3: on the repair branch an out-of-contract grant clears the
    earlier holder's known sign-in addresses unless the re-read finds this row without the role, as
    SECURITY.md says. A re-read that fails leaves it unknown and clears. A store that wrote no role
    took nothing over and leaves the record alone. The no-role case is RED before repair 3, which
    cleared the record whatever the grant wrote."""
    await _roleless_row(store, "site-admin")
    await store.remember_login_address("halfwritten", "10.9.9.9", now=time.time())
    service = AuthService(store, AuthSettings())
    await service.initialize()
    grant = _out_of_contract_grant(store, writes_role=writes_role)

    async def read_raises(*_a: Any, **_k: Any) -> None:
        raise sqlite3.OperationalError("synthetic read fault")

    async def answer(*a: Any, **k: Any) -> object:
        outcome = await grant(*a, **k)
        if read_fails:
            monkeypatch.setattr(store, "get_user_by_username", read_raises)
        return outcome

    monkeypatch.setattr(store, "grant_first_admin_unless_admin_exists", answer)
    raised = sqlite3.OperationalError if read_fails else FirstAdministratorRefused
    with pytest.raises(raised):
        await _provision(service, "site-admin")
    expected = [LOGIN_ADDRESS_RESET_MARKER] if cleared else ["10.9.9.9"]
    assert await store.list_known_login_addresses("halfwritten", since=0.0) == expected


@pytest.mark.parametrize(
    ("kind", "names_the_other"),
    [
        pytest.param(AuthProvider.LOCAL, True, id="usable-local-administrator"),
        pytest.param(AuthProvider.AD, False, id="directory-administrator"),
    ],
)
async def test_an_unknown_grant_outcome_names_an_administrator_that_appeared_meanwhile(
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    kind: AuthProvider,
    names_the_other: bool,
) -> None:
    """Vault BACKLOG #3849 C5: the ``has_self_sufficient_administrator`` branch of
    ``_unexpected_grant_refusal``. A local Administrator with a usable password that appeared while
    the run held is named as the cause; a directory one is not, because the refusal does not count
    it (vault BACKLOG #2711 step 1), and the advice is the roleless re-run instead."""
    service = AuthService(store, AuthSettings())
    await service.initialize()
    roleless = _out_of_contract_grant(store, writes_role=False)

    async def another_appears_then_answer(*a: Any, **k: Any) -> object:
        if kind is AuthProvider.LOCAL:
            await create_admin(service)
        else:
            await store.create_user(
                user_id="dir-a",
                username="dir-a",
                auth_provider=AuthProvider.AD.value,
                password_hash=None,
                password_generated=False,
                audits=(),
            )
            await store.set_user_roles(
                "dir-a", [Role.ADMINISTRATOR.value], assigned_by="test", audits=()
            )
        return await roleless(*a, **k)

    monkeypatch.setattr(store, "grant_first_admin_unless_admin_exists", another_appears_then_answer)
    with pytest.raises(FirstAdministratorRefused, match="unexpected outcome") as refused:
        await _provision(service, "site-admin")
    message = str(refused.value)
    assert ("another enabled Administrator now exists" in message) is names_the_other
    assert ("That account holds no role" in message) is not names_the_other
    assert await _provisioned_rows(store) == []


async def test_the_guard_counts_only_a_record_that_is_enabled_and_holds_the_role(
    store: MessageStore,
) -> None:
    """Vault BACKLOG #3849 C4: ``admin_guard_counts`` judges the record it reads, not the join that
    listed the holder. A holder whose record reads disabled, or without the role, is not counted,
    on the removal guard and on the grant. RED before #3849, which counted either."""
    service = AuthService(store, AuthSettings())
    other = await create_admin(service)
    holders = [(other.user_id, False)]
    record = await store._read_user_record(other.user_id)
    assert record is not None

    async def read_as(changed: Any) -> Any:
        return changed

    role = Role.ADMINISTRATOR.value
    counted = await store_module.admin_guard_counts(
        holders, None, lambda _id: read_as(record), role_id=role
    )
    assert counted == (0, 1)  # control: the record as it is counts
    disabled = record.changed(disabled=True)
    assert await store_module.admin_guard_counts(
        holders, None, lambda _id: read_as(disabled), role_id=role
    ) == (0, 0)
    roleless = record.with_roles([], assigned_by="test", now=1.0)
    assert await store_module.admin_guard_counts(
        holders, None, lambda _id: read_as(roleless), lambda _row: True, role_id=role
    ) == (0, 0)


# --- the #3025 fold-in: no Administrator over another run's credential -----------------------------


async def test_a_password_beside_another_runs_totp_is_never_granted(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two runs on ONE row: after this run enabled its TOTP, the other run's ``set_password`` lands.
    The row then holds a password this run did not write beside a TOTP the other run did not
    stage, so this run is refused and the row stays roleless. A re-run completes it."""
    service = AuthService(store, AuthSettings())
    await service.initialize()
    real_enable = store.enable_totp

    async def then_a_rival_password(user_id: str, **kwargs: Any) -> bool:
        enabled = await real_enable(user_id, **kwargs)
        await store.set_password(
            user_id,
            password_hash="synthetic-hash-of-the-other-run",
            password_generated=False,
            must_change_password=False,
            audits=(),  # a test's direct store write, not an audited flow: no row, as on main
        )
        return enabled

    monkeypatch.setattr(store, "enable_totp", then_a_rival_password)
    with pytest.raises(FirstAdministratorRefused, match="granted no role") as refusal:
        await _provision(service, "site-admin")
    assert "remove any authenticator entry" in str(refusal.value)
    row = await store.get_user_by_username("site-admin")
    assert row is not None
    assert await store.get_user_role_ids(row.id) == []
    assert await enabled_admins(store) == set()
    assert await _provisioned_rows(store) == []

    # Paired control: with the rival gone, the same command completes the row.
    monkeypatch.undo()
    outcome = await _provision(service, "site-admin")
    assert outcome.repaired is True
    assert await enabled_admins(store) == {row.id}


# --- BACKLOG #5397: a password no sign-in accepts is refused at set time ----------------------------


async def test_a_password_over_the_sign_in_bound_is_refused_and_one_at_it_is_provisioned(
    store: MessageStore,
) -> None:
    """The sign-in surfaces refuse a password over ``PASSWORD_MAX``, so provisioning one would make
    an Administrator nobody can sign in as. One character over is refused before any write; exactly
    at the bound is the paired control and is provisioned."""
    service = AuthService(store, AuthSettings())
    await service.initialize()
    stem = (_PASSWORD + "-") * (PASSWORD_MAX // len(_PASSWORD) + 1)
    with pytest.raises(FirstAdministratorRefused, match=f"be at most {PASSWORD_MAX} characters"):
        await service.provision_first_administrator(
            username="site-admin",
            password=stem[: PASSWORD_MAX + 1],
            notify_email=PROVISION_EMAIL,
            actor="test",
            **provision_totp(),
        )
    assert await enabled_admins(store) == set()
    await service.provision_first_administrator(
        username="site-admin",
        password=stem[:PASSWORD_MAX],
        notify_email=PROVISION_EMAIL,
        actor="test",
        **provision_totp(),
    )
    assert len(await enabled_admins(store)) == 1
