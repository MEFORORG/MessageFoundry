# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ASVS 6.3.2 (BACKLOG #1136, ADR 0183) -- the offline first-administrator provisioning command.

``tests/test_first_run_default_account.py`` pins that the engine creates no account on its own (ADR
0183 Amendment A, Wave 2). This module pins the one way an install gets its first administrator:
``messagefoundry provision-admin`` at the host, before the first ``serve`` or after a refused one.

Severity is conditional (CLAUDE.md section 0): MessageFoundry has zero deployments, so everything
here describes what a deploying site would inherit, never a live exposure.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import sys
import threading
import time
import types
from collections.abc import Callable, Iterator, Sequence
from contextvars import ContextVar
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.__main__ import main
from messagefoundry.auth import totp
from messagefoundry.auth.identity import AuthProvider
from messagefoundry.auth.ldap import LdapError
from messagefoundry.auth.notifications import FIRST_ADMINISTRATOR_TAKEOVER, SecurityEvent
from messagefoundry.auth.passwords import hash_password
from messagefoundry.auth.permissions import Role
from messagefoundry.auth.service import (
    HOLDER_NOTICE_DISPATCHED,
    HOLDER_NOTICE_NO_CHANNEL,
    HOLDER_NOTICE_NO_PRIOR_ADDRESS,
    AuthService,
    FirstAdministratorRefused,
    ProvisionedAdministrator,
)
from messagefoundry.config.secretprovider import SecretProviderError
from messagefoundry.config.settings import AlertsSettings, AuthSettings
from messagefoundry.pipeline.security_notify import _SUBJECTS, _build_body
from messagefoundry.store import base as store_base
from messagefoundry.store.crypto import generate_key, make_cipher
from messagefoundry.store.store import (
    LOGIN_ADDRESS_RESET_MARKER,
    MessageStore,
    WebAuthnCredential,
)
from tests._admin_account import PROVISION_EMAIL, PROVISION_TOTP_SECRET, provision_totp
from tests._totp_clock import fresh_totp

# The directory-sign-in precondition, imported rather than re-derived: that module is where it is
# measured, and this one only builds on it. Same convention as its own `_BACKENDS` import.
from tests.test_first_run_default_account import _directory_signed_in

# Low-entropy on purpose, matching the passphrases in tests/test_auth_service.py: a high-entropy
# literal here trips the gitleaks generic-api-key rule, and the honest fix is a synthetic value that
# does not look like a secret rather than an allowlist entry that teaches the scanner to skip one.
_PASSWORD = "a-long-enough-operator-passphrase"

# BACKLOG #2193: the alert webhook's revocation guard refuses an enforcing posture, which a test
# passing no posture gets, unless the [alerts] webhook attestation pair is set. The tests about
# which transport survives a failed build set it, so the guard is not what they measure.
_WEBHOOK_REVOCATION_REASON = "the synthetic webhook certificate lives 24 hours"


async def test_a_provisioned_administrator_is_usable_and_a_start_adds_no_account() -> None:
    """AC-1, reworded at Wave 2: provision, then start, and the store holds exactly that account.

    Before Wave 2 this was the only way to avoid the default account, so it asserted the seeding path
    declined. Nothing seeds now, so the second half is that a start adds nothing beside it.
    """
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=PROVISION_EMAIL,
            actor="test",
            **provision_totp(),
        )
        assert outcome.repaired is False

        row = await store.get_user_by_username("site-admin")
        assert row is not None and row.disabled is False
        assert Role.ADMINISTRATOR.value in await store.get_user_role_ids(row.id)
        assert row.auth_provider == AuthProvider.LOCAL.value

        # Usable, which is the anti-stranding half. Not must-change: the operator typed it.
        out = await service.login("site-admin", _PASSWORD)
        assert out.ok and out.must_change_password is False
        assert out.identity is not None and Role.ADMINISTRATOR in out.identity.roles

        # CLAIMED AT BIRTH, so there is no half-claimed state to restart into.
        claimed = await store.get_user_by_username("site-admin")
        assert claimed is not None and claimed.password_claimed_at is not None

        # A start after it adds no account beside it.
        await service.initialize()
        assert await store.count_users() == 1
        assert await store.get_user_by_username("admin") is None
    finally:
        await store.close()


async def test_it_refuses_once_an_enabled_administrator_exists() -> None:
    """Not a standing account-creation surface: with an administrator in place it declines."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=PROVISION_EMAIL,
            actor="test",
            **provision_totp(),
        )
        assert await service.has_enabled_administrator() is True

        with pytest.raises(FirstAdministratorRefused, match="already has an enabled Administrator"):
            await service.provision_first_administrator(
                username="second",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
                **provision_totp(),
            )
        assert await store.get_user_by_username("second") is None
    finally:
        await store.close()


async def test_the_guard_asks_for_an_administrator_not_an_empty_table() -> None:
    """The correction this command is built on: a directory sign-in fills the table with no admin.

    ``_upsert_ad_user`` creates a roleless row, so ``count_users() == 0`` -- the guard the 2026-08-20
    research proposed -- would refuse in exactly the state where the install has no way in. Once the
    auto-create is retired that refusal is a stranded install, which is this item's own named risk.
    """
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        # The precondition is consumed from the module that measures it, not re-derived here.
        await _directory_signed_in(store)
        assert await store.count_users() == 1, "the table is no longer empty"
        assert await service.has_enabled_administrator() is False

        # The empty-table guard would have refused here. This one proceeds.
        await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=PROVISION_EMAIL,
            actor="test",
            **provision_totp(),
        )
        row = await store.get_user_by_username("site-admin")
        assert row is not None
        assert Role.ADMINISTRATOR.value in await store.get_user_role_ids(row.id)
    finally:
        await store.close()


@pytest.mark.parametrize("crashed_after", ["create", "set_password"])
async def test_an_interrupted_provision_is_completed_by_re_running(crashed_after: str) -> None:
    """A crash between the command's writes must not strand the install -- at EITHER crash point.

    The writes are create (no hash) -> set_password -> the role grant, so there are exactly two
    half-written states: an account that cannot be signed into, and one that can but holds no role.
    Both are parametrized here because the second is the one an earlier draft got wrong: it also
    refused a stamped ``password_claimed_at``, which ``set_password`` writes, so the second state
    was permanently un-repairable AND permanently exempt from WP-3 -- a stranded install.

    Driven through the store rather than by faking an exception, so each assertion is about the
    persisted row rather than about how the failure was simulated.
    """
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await store.create_user(
            user_id="halfwritten",
            username="site-admin",
            auth_provider=AuthProvider.LOCAL.value,
            display_name=None,
            email=None,
            password_hash=None,
            must_change_password=True,
            password_generated=False,
            audits=(),
        )
        if crashed_after == "set_password":
            await store.set_password(
                "halfwritten",
                password_hash="not-the-operators",
                must_change_password=False,
                password_generated=False,
                audits=(),  # a test's direct store write, not an audited flow: no row, as on main
            )
            row = await store.get_user_by_username("site-admin")
            assert row is not None and row.password_claimed_at is not None, "the state under test"
        # Either way the account is unusable to its intended holder: no credential at all, or one
        # they did not choose.
        assert (await service.login("site-admin", _PASSWORD)).ok is False

        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=PROVISION_EMAIL,
            actor="test",
            **provision_totp(),
        )
        assert outcome.repaired is True and outcome.user_id == "halfwritten"
        # The operator's just-typed credential is authoritative, which matters on the second arm:
        # completing without rewriting it would leave them believing a password that does not work.
        assert (await service.login("site-admin", _PASSWORD)).ok
        assert Role.ADMINISTRATOR.value in await store.get_user_role_ids("halfwritten")
    finally:
        await store.close()


async def test_it_refuses_to_take_over_an_account_somebody_is_using() -> None:
    """The repair is narrow: it completes a ROLELESS local account and nothing else.

    Roleless is the one signal true at both interruption points, and it is also what makes the
    takeover safe -- such an account holds no permission to inherit. The three refusals below are
    the three shapes that are somebody's account rather than a half-written provision.
    """
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await service._seed_roles()

        await store.create_user(
            user_id="roled",
            username="bob",
            auth_provider=AuthProvider.LOCAL.value,
            password_hash=None,
            must_change_password=True,
            password_generated=False,
            audits=(),
        )
        await store.set_user_roles("roled", [Role.OPERATOR.value], assigned_by="test", audits=())
        with pytest.raises(FirstAdministratorRefused, match="holds roles"):
            await service.provision_first_administrator(
                username="bob",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
                **provision_totp(),
            )

        # Disabled is refused rather than silently revived -- and refusing rather than re-enabling
        # is what keeps a provision from reporting success on an account that cannot sign in.
        await store.create_user(
            user_id="off",
            username="carol",
            auth_provider=AuthProvider.LOCAL.value,
            password_hash=None,
            password_generated=False,
            audits=(),
        )
        await store.set_user_disabled("off", disabled=True)
        with pytest.raises(FirstAdministratorRefused, match="is disabled"):
            await service.provision_first_administrator(
                username="carol",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
                **provision_totp(),
            )

        # A directory row is never promoted, whatever its role state: its authority comes from the
        # directory, and this command has no standing to grant it engine roles.
        await store.create_user(
            user_id="dir",
            username="dana",
            auth_provider=AuthProvider.AD.value,
            password_hash=None,
            password_generated=False,
            audits=(),
        )
        with pytest.raises(FirstAdministratorRefused, match="provision a separate"):
            await service.provision_first_administrator(
                username="dana",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
                **provision_totp(),
            )
    finally:
        await store.close()


async def test_a_weak_password_is_refused_and_writes_nothing() -> None:
    """The credential is held to the active policy, and a refusal leaves no partial row behind."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(password_min_length=20))
        with pytest.raises(FirstAdministratorRefused):
            await service.provision_first_administrator(
                username="site-admin",
                password="short",
                notify_email=PROVISION_EMAIL,
                actor="test",
                **provision_totp(),
            )
        assert await store.count_users() == 0
    finally:
        await store.close()


async def test_a_supplied_address_lands_on_the_engine_owned_column() -> None:
    """``notify_email`` is what the PHI security-notice start gate reads. On the fresh path it
    arrives via ``create_user``'s seeding."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email="ops@example.invalid",
            actor="test",
            **provision_totp(),
        )
        fresh = await store.get_user_by_username("site-admin")
        assert fresh is not None and fresh.notify_email == "ops@example.invalid"
    finally:
        await store.close()


async def test_a_supplied_address_also_lands_on_a_repaired_row() -> None:
    """The repaired arm is separate because only the fresh one gets the column for free.

    A repaired row was created by an earlier run, so the seeding already happened without an address
    and the explicit write is the only thing that carries one.
    """
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await store.create_user(
            user_id="halfwritten",
            username="site-admin",
            auth_provider=AuthProvider.LOCAL.value,
            password_hash=None,
            must_change_password=True,
            password_generated=False,
            audits=(),
        )
        row = await store.get_user_by_username("site-admin")
        assert row is not None and row.notify_email is None, "control: it starts without one"

        await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email="ops@example.invalid",
            actor="test",
            **provision_totp(),
        )
        row = await store.get_user_by_username("site-admin")
        assert row is not None and row.notify_email == "ops@example.invalid"
    finally:
        await store.close()


@pytest.mark.parametrize("address", ["   ", "not-a-mailbox"])
async def test_a_blank_or_malformed_address_is_refused_and_writes_nothing(address: str) -> None:
    """BACKLOG #1138: the service checks a given address as ``create_local_user`` does, so a blank
    one is refused rather than read as none (AC-9 before Amendment D), and a malformed one too.

    A whitespace-only ``--email`` once reached ``users.email`` untrimmed while auditing as though a
    notice target had been set. Refusing it first leaves the mirror, the notification column and
    the audit nothing to disagree about."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        with pytest.raises(
            FirstAdministratorRefused, match="notification address was refused"
        ) as refused:
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=address,
                actor="test",
                **provision_totp(),
            )
        # The courtesy pre-check gives the same answer, so no prompt is shown first.
        assert await service.provision_refusal("site-admin", notify_email=address) == str(
            refused.value
        )
        assert await store.get_user_by_username("site-admin") is None
        rows = [dict(r) for r in await store.list_audit(limit=50)]
        assert not any(r["action"] == "auth.first_administrator_provisioned" for r in rows)
    finally:
        await store.close()


async def test_the_provision_is_audited() -> None:
    """Creating the most privileged account on the deployment is a control an attacker wants."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=PROVISION_EMAIL,
            actor="cli:tester",
            **provision_totp(),
        )
        rows = [dict(r) for r in await store.list_audit(limit=50)]
        provisioned = [r for r in rows if r["action"] == "auth.first_administrator_provisioned"]
        assert len(provisioned) == 1
        assert provisioned[0]["actor"] == "cli:tester"
        assert json.loads(provisioned[0]["detail"])["username"] == "site-admin"
    finally:
        await store.close()


# --- the CLI surface ---------------------------------------------------------------------------


def _tty(monkeypatch: pytest.MonkeyPatch, *entries: str) -> None:
    """Present a terminal and queue the prompt answers ``getpass`` will return."""
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    queued = list(entries)
    monkeypatch.setattr("getpass.getpass", lambda *_a, **_k: queued.pop(0))


def _key_in_this_shell(monkeypatch: pytest.MonkeyPatch) -> str:
    """Put a store key in the environment the command runs in, and return it.

    Since BACKLOG #1905 the command refuses a keyless open exactly as ``serve`` does, so a test about
    anything else has to supply the key the documented order now requires. The keyless refusal
    itself is pinned in ``tests/test_audit_keyless_chain_flagged.py``.
    """
    key = generate_key()
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", key)
    return key


def test_cli_refuses_without_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The unattended-install escape hatch is refused in terms rather than left to be added later.

    pytest's captured stdin is already not a terminal, so this runs against the real condition. The
    store must not be created either: a refusal that leaves a database behind would make the next
    ``serve`` see a non-empty directory and read as if something happened.
    """
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    db = tmp_path / "provision.db"
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
                "--json",
            ]
        )
        == 1
    )
    assert "no --password" in json.loads(capsys.readouterr().out)["error"]
    assert not db.exists()


def test_cli_has_no_password_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A negative control on the parser, not on the docstring above it."""
    monkeypatch.chdir(tmp_path)
    for flag in ("--password", "--password-file"):
        with pytest.raises(SystemExit) as exc:
            main(
                [
                    "provision-admin",
                    "--username",
                    "site-admin",
                    "--email",
                    "ops@example.invalid",
                    flag,
                    "x",
                ]
            )
        assert exc.value.code == 2


def test_cli_refuses_a_mismatched_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A typo in a credential nobody can read back is exactly how an install gets stranded."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    _tty(monkeypatch, _PASSWORD, _PASSWORD + "typo")
    db = tmp_path / "provision.db"
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
                "--json",
            ]
        )
        == 1
    )
    assert "did not match" in json.loads(capsys.readouterr().out)["error"]


def test_cli_provisions_and_names_the_store_it_wrote_to(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """End to end, and the resolved store path is in the output.

    Unlike ``admin-unlock`` this command legitimately CREATES the SQLite store, so it cannot carry
    M-31's "refuse a missing store" guard. Naming the path is the substitute: a mistyped ``--db``
    would otherwise provision into a store ``serve`` never opens, and ``serve`` would then start with
    no Administrator -- with the command having reported success.
    """
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    db = tmp_path / "provision.db"
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert str(db) in out
    assert "WARNING" not in out

    async def check() -> None:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        try:
            row = await store.get_user_by_username("site-admin")
            assert row is not None
            assert Role.ADMINISTRATOR.value in await store.get_user_role_ids(row.id)
            # A start adds nothing beside it.
            await AuthService(store, AuthSettings()).initialize()
            assert await store.count_users() == 1
        finally:
            await store.close()

    asyncio.run(check())


def test_cli_refuses_without_an_email_before_the_prompt_and_the_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #1138 (owner ruling 2026-10-10): ``--email`` is required, so no Administrator is born
    without the address its security notices go to.

    The parser refuses, so the refusal comes before the prompt and before any open, and no store is
    left behind. The control is the same argv with ``--email``: it gets past the parser and reaches
    the prompt, where the password policy refuses, so the refusal is about the missing flag."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    _no_prompt(monkeypatch)
    db = tmp_path / "never.db"
    argv = ["provision-admin", "--username", "site-admin", "--db", str(db), "--json"]
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2
    assert "--email" in capsys.readouterr().err
    assert not db.exists(), "a refused provision left a store behind"

    _tty(monkeypatch, "short", "short")
    assert main([*argv, "--email", "ops@example.invalid"]) == 1
    assert "at least 15 characters" in json.loads(capsys.readouterr().out)["error"]
    assert not db.exists(), "a refused password left a store behind"


@pytest.mark.parametrize("blank", ["", "   ", "\t"])
def test_cli_refuses_a_blank_email_before_the_prompt_and_the_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], blank: str
) -> None:
    """A blank ``--email`` was read as no address until BACKLOG #1138. It is refused now, in the
    ``--json`` error object, before the prompt and before any open."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    _no_prompt(monkeypatch)
    db = tmp_path / "never.db"
    argv = ["provision-admin", "--username", "site-admin", "--email", blank]
    assert main([*argv, "--db", str(db), "--json"]) == 1
    assert "notification address was refused" in json.loads(capsys.readouterr().out)["error"]
    assert not db.exists(), "a refused provision left a store behind"


def test_the_provisioned_administrator_carries_the_address_it_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The success half of BACKLOG #1138: the address lands in ``notify_email``, trimmed, and the
    ``--json`` body no longer carries ``notify_email_set``, which could only ever read true."""
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    db = tmp_path / "addressed.db"
    argv = ["provision-admin", "--username", "site-admin", "--email", "  ops@example.invalid "]
    assert main([*argv, "--db", str(db), "--json"]) == 0
    body = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert body["ok"] is True
    assert "notify_email_set" not in body
    assert _stored_notify_email(db, key) == "ops@example.invalid"


def _stored_notify_email(db: Path, key: str) -> str | None:
    """The ``notify_email`` the keyed store at ``db`` holds for ``site-admin``."""

    async def read() -> str | None:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        try:
            row = await store.get_user_by_username("site-admin")
            assert row is not None
            return row.notify_email
        finally:
            await store.close()

    return asyncio.run(read())


# --- AC-15: refuse before prompting where it can, and leave no new store file ------------------


def _no_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    """Present a terminal whose prompt fails the test if it is ever read.

    A terminal is present on purpose: without one, the no-terminal refusal would fire first and
    every assertion below would pass for that reason instead.
    """

    def prompted(*_a: object, **_k: object) -> str:
        raise AssertionError("provision-admin prompted for a password it was going to refuse")

    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("getpass.getpass", prompted)


@pytest.mark.parametrize(
    ("argv", "needle"),
    [
        pytest.param(
            ["--username", "   ", "--email", "ops@example.invalid"], "username", id="blank-username"
        ),
        pytest.param(
            ["--username", "u" * 257, "--email", "ops@example.invalid"],
            "256",
            id="over-long-username",
        ),
        pytest.param(
            ["--username", "site-admin", "--email", "a" * 241 + "@example.invalid"],
            "256",
            id="over-long-address",
        ),
        pytest.param(
            ["--username", "site-admin", "--email", "ops@example.invalid"]
            + ["--display-name", "d" * 257],
            "256",
            id="over-long-name",
        ),
    ],
)
def test_an_argument_it_will_refuse_is_refused_before_the_prompt_and_the_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    needle: str,
) -> None:
    """AC-15. The limits are the web console's, so this offline surface admits nothing it refuses.

    The address limit is the one ``admin-set-notify-email`` applies (a Manager decision carried from
    Wave 1c). A missing or blank address is refused too since BACKLOG #1138; those have their own
    tests above.
    """
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    _no_prompt(monkeypatch)
    db = tmp_path / "never.db"
    assert main(["provision-admin", *argv, "--db", str(db), "--json"]) == 1
    assert needle in json.loads(capsys.readouterr().out)["error"]
    assert not db.exists(), "a refused provision left a store behind"


#: Notification addresses the API and self-service paths refuse, because the alert sender could
#: never put them on the RCPT TO line (vault BACKLOG #2870). Built from parts; the ids are neutral.
_UNSENDABLE_ADDRESSES = {
    "non-ascii-local": "é" + "ops@example.invalid",
    "slash-local": "ops" + "/" + "team@example.invalid",
    "percent-local": "ops" + "%" + "relay@example.invalid",
    # Passes the send rule but not the older shape half, so it pins that half on this command.
    "host-only": "ops" + "@" + "localhost",
}


@pytest.mark.parametrize(
    "address", list(_UNSENDABLE_ADDRESSES.values()), ids=list(_UNSENDABLE_ADDRESSES)
)
def test_an_address_notices_could_not_be_sent_to_is_refused_before_the_prompt_and_the_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    address: str,
) -> None:
    """The same one-mailbox rule the API and self-service paths apply, so the Administrator this
    provisions is not given an address every security notice would fail to reach."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    _no_prompt(monkeypatch)
    db = tmp_path / "never.db"
    argv = ["provision-admin", "--username", "site-admin", "--email", address]
    assert main([*argv, "--db", str(db), "--json"]) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "one email address" in error
    assert address.partition("@")[0] not in error  # names the problem, never the address
    assert not db.exists(), "a refused provision left a store behind"


def test_a_plain_address_still_provisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The control for the refusals above: the rule is not refusing every address.
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    db = tmp_path / "plain.db"
    plain = "ops.team@example.invalid"
    argv = ["provision-admin", "--username", "site-admin", "--email", plain]
    assert main([*argv, "--db", str(db)]) == 0
    assert "WARNING" not in capsys.readouterr().out
    assert _stored_notify_email(db, key) == plain


def test_a_password_the_policy_refuses_leaves_no_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """AC-15, password half. The prompt cannot be skipped for this one, but the open can.

    Before Wave 2 the store was opened with ``create=True`` first, so a refused password left an
    empty store secured to the operator, which a service started later could not open.
    """
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    _tty(monkeypatch, "short", "short")
    db = tmp_path / "never.db"
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
                "--json",
            ]
        )
        == 1
    )
    error = json.loads(capsys.readouterr().out)["error"]
    # Pin the REFUSAL, not just the key. Since BACKLOG #1863 `main`'s dispatch floor also answers
    # an escaped exception with exit 1 and an `error` key, so the key alone no longer proves the
    # policy refused the password rather than something crashing.
    assert "at least 15 characters" in error, error
    assert not db.exists(), "a refused password left a store behind"


def test_an_existing_administrator_is_refused_before_the_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """AC-15, and the answer the IDE Start flow reads as go-ahead (ADR 0183, Wave 5).

    Asking for a password it is about to refuse would make a scripted "provision, then serve" step
    type a credential for nothing, and leave an operator unsure whether it was used.
    """
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    db = tmp_path / "provisioned.db"
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
            ]
        )
        == 0
    )
    capsys.readouterr()

    _no_prompt(monkeypatch)
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "other",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
                "--json",
            ]
        )
        == 1
    )
    assert "already has an enabled Administrator" in json.loads(capsys.readouterr().out)["error"]


def test_an_existing_store_with_no_administrator_still_prompts_and_provisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control on the test above: the early answer is about an ADMINISTRATOR, not about a store.

    A store that exists but holds none, the state a refused start leaves, must still get the prompt.
    Without this arm, a probe that refused every existing store would pass the test above.
    """
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "empty.db"

    async def create_empty() -> None:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        await store.close()

    asyncio.run(create_empty())
    assert db.exists()
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
            ]
        )
        == 0
    )


@pytest.mark.parametrize("error", ["StoreKeylessError", "CipherError"])
def test_a_store_the_probe_cannot_open_is_could_not_start(
    error: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The "an Administrator exists" probe meets a store it cannot open: encrypted rows and no key in
    this shell (``StoreKeylessError``), or a row the key cannot read (``CipherError``, BACKLOG
    #2308). Exit 2, as the keyless checks beside it exit, before the prompt (BACKLOG #2124, a seat
    decision under owner delegation 2026-10-08, not an owner ruling). It exited 1 before."""
    from messagefoundry.store import crypto

    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    _no_prompt(monkeypatch)
    db = tmp_path / "never.db"
    raised = getattr(crypto, error)

    async def unopenable(*_a: object, **_k: object) -> MessageStore:
        raise raised("state: a row this open cannot read")

    monkeypatch.setattr("messagefoundry.store.base.open_store", unopenable)
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    assert main([*argv, "--db", str(db), "--json"]) == 2
    message = json.loads(capsys.readouterr().out)["error"]
    # What the open may have changed before it, never "nothing was written" (BACKLOG #5067).
    assert "a row this open cannot read" in message and "this command makes did not land" in message


def test_a_store_sealed_under_another_key_is_could_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The real case behind the stand-in above: the store holds a row sealed under one key, and this
    shell holds another. The probe's open refuses, so exit 2 before the prompt (BACKLOG #2124)."""
    import sqlite3

    monkeypatch.chdir(tmp_path)
    sealing_key = generate_key()
    db = tmp_path / "sealed.db"

    # A plaintext state row in a store no key has opened yet, sealed by the first keyed open: the
    # migration path the store's own encryption tests use. Synthetic value, no message content. It is
    # planted BEFORE that open, because a keyed open records every cipher surface as keyed (BACKLOG
    # #3383), and a plaintext row written there afterwards is refused as a plant, not sealed.
    async def create_keyless() -> None:
        store = await MessageStore.open(db)
        await store.close()

    asyncio.run(create_keyless())
    con = sqlite3.connect(db)
    con.execute(
        "INSERT INTO state (namespace, key, value, set_at, message_id) VALUES (?,?,?,?,?)",
        ("ns", "k", json.dumps({"v": 1}), 0.0, "m1"),
    )
    con.commit()
    con.close()
    _existing_empty_store(db, sealing_key)
    _key_in_this_shell(monkeypatch)  # a different key from the one the row is sealed under
    _no_prompt(monkeypatch)
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    rc = main([*argv, "--db", str(db), "--json"])
    message = json.loads(capsys.readouterr().out)["error"]
    assert rc == 2, message
    # The CipherError arm's text, not another could-not-start refusal that also exits 2.
    assert "no configured key decrypts" in message and "this command makes did not land" in message


# --- BACKLOG #2034: the trust-anchor enforcement dial reaches this command -----------------------


def _anchored_service_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hop: str, enforcement: str
) -> Path:
    """A service config whose AD (over LDAPS) or OIDC block names a real CA file.

    ``AuthService`` checks that anchor when it is built, and this command builds one. The CA comes
    from the byte-binding module's tiny PKI rather than a second copy of it here. Imported here, not
    at module scope, so a collection error in that module does not take this whole file down.
    """
    from tests.test_trust_anchor_byte_binding import _make_ca

    anchor = tmp_path / f"{hop}-ca.pem"
    anchor.write_bytes(_make_ca(tmp_path, f"{hop}-ca").pem)
    # A TOML literal string, so a Windows path needs no escaping. The secrets go in the environment,
    # where the settings loader wants them. OIDC needs AD enabled too; there the AD block names no CA,
    # so the OIDC anchor is the only one checked.
    monkeypatch.setenv("MEFOR_AUTH_AD_BIND_PASSWORD", "not-a-real-password")
    security = ""
    # The DC is on this host too. Since BACKLOG #2193 the LDAPS bind takes the revocation guard,
    # and this command passes the posture `serve` passes, so an off-box DC with no
    # [auth].ad_tls_crl_file would be refused at enforce before either anchor is judged.
    auth = (
        "ad_enabled = true\n"
        'ad_server = "ldaps://127.0.0.1:636"\n'
        'ad_user_search_base = "DC=example,DC=test"\n'
        'ad_bind_dn = "CN=svc,DC=example,DC=test"\n'
        'ad_domain = "example.test"\n'
    )
    if hop == "ad":
        auth += f"ad_tls_ca_cert_file = '{anchor.as_posix()}'\n"
    else:
        monkeypatch.setenv("MEFOR_AUTH_OIDC_CLIENT_SECRET", "not-a-real-secret")
        security = 'web_console_public_address = "https://ops.example"\n'
        # The IdP is on this host. Since BACKLOG #2081 the command passes the hop posture `serve`
        # passes, so an off-box IdP with no [auth].oidc_tls_crl_file is refused at enforce by the
        # revocation guard (#1887), as `serve` refuses it. On-box, the guard allows, and the anchor
        # verdict is the only thing these tests vary.
        auth += (
            "oidc_enabled = true\n"
            'oidc_issuer = "https://127.0.0.1"\n'
            'oidc_client_id = "mefor-console"\n'
            'oidc_authorization_endpoint = "https://127.0.0.1/authorize"\n'
            'oidc_token_endpoint = "https://127.0.0.1/token"\n'
            'oidc_jwks_uri = "https://127.0.0.1/jwks"\n'
            'oidc_allowed_endpoints = ["127.0.0.1"]\n'
            f"oidc_tls_ca_cert_file = '{anchor.as_posix()}'\n"
        )
    cfg = tmp_path / "service.toml"
    cfg.write_text(
        f'[security]\nenforcement = "{enforcement}"\n{security}[auth]\n{auth}', encoding="utf-8"
    )
    return cfg


def _pin_verdict(monkeypatch: pytest.MonkeyPatch, *, owner_only: bool) -> None:
    """Pin the anchor's ACL verdict with the byte-binding module's helper, so the result does not
    depend on this machine's ACLs. Imported lazily for the reason given above."""
    from tests.test_trust_anchor_byte_binding import _verdicts

    _verdicts(monkeypatch, acl=owner_only, path=True)


def _existing_empty_store(db: Path, key: str) -> None:
    """A keyed store holding no Administrator: the state a refused start leaves behind. The command
    then builds ``AuthService`` early, to ask whether an Administrator exists, before any prompt."""

    async def create_empty() -> None:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        await store.close()

    asyncio.run(create_empty())


_HOPS = [pytest.param("ad", id="ad-ldaps"), pytest.param("oidc", id="oidc")]
_STORES = ["fresh", "existing"]


@pytest.mark.parametrize("hop", _HOPS)
@pytest.mark.parametrize("store", _STORES)
@pytest.mark.parametrize(
    ("enforcement", "owner_only"),
    [
        pytest.param("warn", False, id="weak-anchor-at-warn"),
        pytest.param("enforce", True, id="control-clean-anchor-at-enforce"),
    ],
)
def test_the_command_provisions_where_serve_would_start(
    hop: str,
    store: str,
    enforcement: str,
    owner_only: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """At ``warn``, ``serve`` warns about an anchor others can write and starts. So must this.

    The command built ``AuthService`` with no dial, which enforces, so it refused where ``serve``
    only warned. The control is a clean anchor at ``enforce``: it provisions with no anchor warning,
    so the refusal below comes from the verdict and not from the config. Text mode, not ``--json``:
    ``--json`` replaces the root handler caplog reads. Both stores, because each builds
    ``AuthService`` at a different point and each build must carry the dial.
    """
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    _pin_verdict(monkeypatch, owner_only=owner_only)
    cfg = _anchored_service_config(tmp_path, monkeypatch, hop, enforcement)
    db = tmp_path / "p.db"
    if store == "existing":
        _existing_empty_store(db, key)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    argv = [
        "provision-admin",
        "--username",
        "site-admin",
        "--email",
        "ops@example.invalid",
        "--service-config",
        str(cfg),
    ]
    assert main([*argv, "--db", str(db)]) == 0
    assert "OK: created Administrator" in capsys.readouterr().out
    warned = [r.getMessage() for r in caplog.records if "writable by a non-owner" in r.getMessage()]
    if owner_only:
        assert warned == []
    else:
        # ONE warning, on both stores (BACKLOG #2081). The command builds AuthService once; an
        # existing store used to build it twice, and so printed the same warning twice.
        assert len(warned) == 1, warned
        assert "enforcement=warn, using it anyway" in warned[0]


@pytest.mark.parametrize("hop", _HOPS)
@pytest.mark.parametrize("store", _STORES)
def test_a_weak_anchor_is_refused_cleanly_at_enforce(
    hop: str,
    store: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """At ``enforce`` the command refuses, in words and with exit 1, never as a traceback, and
    before the prompt on both stores (ADR 0183 AC-15).

    On a fresh store the service used to be built only for the write, after the prompt and after
    ``open_store(create=True)``, so the refusal left an empty store behind (BACKLOG #2081). It is
    now built once, before the prompt, whichever store there is.
    """
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    _pin_verdict(monkeypatch, owner_only=False)
    cfg = _anchored_service_config(tmp_path, monkeypatch, hop, "enforce")
    db = tmp_path / "p.db"
    if store == "existing":
        _existing_empty_store(db, key)
    _no_prompt(monkeypatch)
    argv = [
        "provision-admin",
        "--username",
        "site-admin",
        "--email",
        "ops@example.invalid",
        "--service-config",
        str(cfg),
    ]
    assert main([*argv, "--db", str(db), "--json"]) == 1
    captured = capsys.readouterr()
    error = json.loads(captured.out)["error"]
    # The anchor's own refusal, and this command's line after it: not the dispatch floor's report.
    assert "writable by a non-owner" in error and "enforcement=enforce refuses" in error
    assert "provisioned nothing" in error
    assert "Traceback" not in captured.out + captured.err
    assert db.exists() is (store == "existing"), "a refused fresh provision left a store behind"


# --- BACKLOG #2081: every refusal before the prompt, and AuthService built the way serve builds it --

#: A value planted where a secret would be, which must reach neither stream.
_CANARY = "CANARY2081notarealsecret"

#: The environment the ``vault`` key provider reads, cleared so a developer's own Vault wiring
#: cannot turn the refusal into a live unwrap.
_VAULT_ENV = (
    "MEFOR_STORE_VAULT_ADDR",
    "MEFOR_STORE_VAULT_TOKEN",
    "MEFOR_STORE_VAULT_TRANSIT_KEY",
    "MEFOR_STORE_VAULT_WRAPPED_DEK",
    "MEFOR_STORE_VAULT_CA_FILE",
)


@pytest.mark.parametrize("store", _STORES)
def test_a_key_provider_that_cannot_resolve_is_refused_before_the_prompt(
    store: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``key_provider = "vault"`` with no Vault environment in this shell. ``open_store`` refuses an
    absent store before it resolves the key, so on a fresh install the command used to prompt for a
    password and only then fail at the write. The existing store is the control: its open resolves
    the key, and it was refused before the prompt already, but as an escaped exception."""
    monkeypatch.chdir(tmp_path)
    db = tmp_path / "p.db"
    if store == "existing":
        _existing_empty_store(db, _key_in_this_shell(monkeypatch))
        monkeypatch.delenv("MEFOR_STORE_ENCRYPTION_KEY")
    for name in _VAULT_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("MEFOR_STORE_KEY_PROVIDER", "vault")
    _no_prompt(monkeypatch)
    rc = main(
        [
            "provision-admin",
            "--username",
            "site-admin",
            "--email",
            "ops@example.invalid",
            "--db",
            str(db),
            "--json",
        ]
    )
    error = json.loads(capsys.readouterr().out)["error"]
    assert rc == 2, error
    # The Vault refusal itself, with this command's line after it, not the dispatch floor's report.
    # A fixed text since the eighth hold on engine PR 2818.
    assert store_base._KEY_SEAM_TEXTS[4] in error, error
    assert error.endswith("Refusing to provision; nothing was written"), error
    assert db.exists() is (store == "existing"), "a refused fresh provision left a store behind"


def _secret_ad_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, ref: str) -> Path:
    """AD enabled with its bind password held by the ``env`` secret provider under ``ref``, and no
    literal bind password anywhere. No CA is named, so no anchor is checked."""
    monkeypatch.delenv("MEFOR_AUTH_AD_BIND_PASSWORD", raising=False)
    cfg = tmp_path / "service.toml"
    cfg.write_text(
        '[secrets]\nprovider = "env"\n'
        "[auth]\n"
        "ad_enabled = true\n"
        # On this host, so the LDAPS revocation guard (BACKLOG #2193) allows it.
        'ad_server = "ldaps://127.0.0.1:636"\n'
        'ad_user_search_base = "DC=example,DC=test"\n'
        'ad_bind_dn = "CN=svc,DC=example,DC=test"\n'
        'ad_domain = "example.test"\n'
        f'ad_bind_password_secret = "{ref}"\n',
        encoding="utf-8",
    )
    return cfg


def test_an_ad_bind_password_held_by_a_secret_provider_provisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``serve`` hands AuthService the ``[secrets]`` provider; this command did not, so an AD bind
    password held by a provider could not resolve here and the command failed where ``serve``
    starts. The directory is never contacted: the password is resolved when the service is built."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    monkeypatch.setenv("MEFOR_TEST_AD_BIND_2081", _CANARY)
    cfg = _secret_ad_config(tmp_path, monkeypatch, ref="MEFOR_TEST_AD_BIND_2081")
    db = tmp_path / "p.db"
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    argv = [
        "provision-admin",
        "--username",
        "site-admin",
        "--email",
        "ops@example.invalid",
        "--service-config",
        str(cfg),
    ]
    assert main([*argv, "--db", str(db), "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["username"] == "site-admin"
    assert _CANARY not in captured.out + captured.err


def test_a_secret_the_provider_cannot_resolve_is_refused_before_the_prompt_in_fixed_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The control on the test above: the reference names a variable that is unset. The refusal
    is this command's fixed text, before the prompt, and the store is not created. The provider's
    own message does not repeat the reference either (BACKLOG #5326)."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    monkeypatch.delenv("MEFOR_TEST_AD_BIND_2081", raising=False)
    cfg = _secret_ad_config(tmp_path, monkeypatch, ref="MEFOR_TEST_AD_BIND_2081")
    db = tmp_path / "p.db"
    _no_prompt(monkeypatch)
    argv = [
        "provision-admin",
        "--username",
        "site-admin",
        "--email",
        "ops@example.invalid",
        "--service-config",
        str(cfg),
    ]
    assert main([*argv, "--db", str(db), "--json"]) == 1
    captured = capsys.readouterr()
    error = json.loads(captured.out)["error"]
    assert error.startswith("a secret the [auth] settings reference"), error
    assert "MEFOR_TEST_AD_BIND_2081" not in captured.out + captured.err
    assert not db.exists(), "a refused provision left a store behind"


def _refusing_service(exc: BaseException) -> type:
    """An ``AuthService`` stand-in whose construction raises ``exc``."""

    class _Refusing:
        def __init__(self, *_a: object, **_k: object) -> None:
            raise exc

    return _Refusing


@pytest.mark.parametrize("store", _STORES)
@pytest.mark.parametrize(
    ("make_exc", "lead"),
    [
        pytest.param(
            lambda: SecretProviderError(_CANARY),
            "a secret the [auth] settings reference",
            id="secret-provider",
        ),
        pytest.param(lambda: LdapError(_CANARY), "the [auth] Active Directory settings", id="ldap"),
        pytest.param(
            lambda: FileNotFoundError(2, "No such file", _CANARY),
            "a file the [auth] settings name does not exist",
            id="missing-file",
        ),
    ],
)
def test_each_named_build_failure_is_refused_in_fixed_words_before_the_prompt(
    store: str,
    make_exc: Callable[[], BaseException],
    lead: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The three failures a build can give that used to reach the dispatch floor. Each gets a fixed
    text that carries nothing from the exception, which here is a canary standing in for whatever a
    secret backend or a directory library put in its message."""
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    if store == "existing":
        _existing_empty_store(db, key)
    monkeypatch.setattr("messagefoundry.auth.service.AuthService", _refusing_service(make_exc()))
    _no_prompt(monkeypatch)
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
                "--json",
            ]
        )
        == 1
    )
    captured = capsys.readouterr()
    error = json.loads(captured.out)["error"]
    assert error.startswith(lead), error
    assert error.endswith("Refusing to provision; nothing was written"), error
    assert _CANARY not in captured.out + captured.err
    assert db.exists() is (store == "existing"), "a refused fresh provision left a store behind"


@pytest.mark.parametrize("store", _STORES)
def test_the_command_builds_its_auth_service_once(
    store: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One build per run, on both stores: the build is where the anchors are checked and the
    directory secrets resolved, so a second one repeats each check and each warning."""
    import messagefoundry.auth.service as auth_service

    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    if store == "existing":
        _existing_empty_store(db, key)
    real = auth_service.AuthService
    built: list[object] = []

    def counting(*a: object, **k: object) -> object:
        service = real(*a, **k)  # type: ignore[arg-type]
        built.append(service)
        return service

    monkeypatch.setattr(auth_service, "AuthService", counting)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
            ]
        )
        == 0
    )
    assert len(built) == 1


@pytest.mark.parametrize("enforcement", ["enforce", "warn"])
def test_an_off_box_idp_with_no_revocation_check_is_refused_at_enforce_as_serve_refuses_it(
    enforcement: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The hop posture ``serve`` passes reaches this command now, and with it the OIDC revocation
    guard (#1887): an off-box IdP with no ``[auth].oidc_tls_crl_file`` is refused at ``enforce``,
    in the guard's own words, before the prompt. ``warn`` is the control: it provisions, and the
    guard warns, which it does only when the posture arrived. Text mode there, because ``--json``
    replaces the root handler caplog reads."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    _pin_verdict(monkeypatch, owner_only=True)
    cfg = _anchored_service_config(tmp_path, monkeypatch, "oidc", enforcement)
    # The IdP moves off the box; the DC stays on it, so the LDAPS guard (BACKLOG #2193) allows it
    # and the OIDC refusal is the one this test reads.
    text = (
        cfg.read_text(encoding="utf-8")
        .replace("https://127.0.0.1", "https://idp.example")
        .replace('["127.0.0.1"]', '["idp.example"]')
    )
    cfg.write_text(text, encoding="utf-8")
    db = tmp_path / "p.db"
    argv = [
        "provision-admin",
        "--username",
        "site-admin",
        "--email",
        "ops@example.invalid",
        "--service-config",
        str(cfg),
    ]
    if enforcement == "warn":
        _tty(monkeypatch, _PASSWORD, _PASSWORD)
        assert main([*argv, "--db", str(db)]) == 0
        warned = [r.getMessage() for r in caplog.records if "idp.example" in r.getMessage()]
        assert any("revocation" in m for m in warned), warned
        return
    _no_prompt(monkeypatch)
    assert main([*argv, "--db", str(db), "--json"]) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "idp.example" in error and "oidc_tls_crl_file" in error, error
    assert error.endswith("Refusing to provision; nothing was written"), error
    assert not db.exists(), "a refused provision left a store behind"


def test_a_secret_provider_that_cannot_load_is_refused_in_its_own_fixed_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Loading the ``[secrets]`` provider is not resolving an ``[auth]`` reference, so its refusal
    must not send the operator looking for one. No auth setting references a secret here."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)

    def cannot_load(*_a: object, **_k: object) -> None:
        raise SecretProviderError(_CANARY)

    monkeypatch.setattr("messagefoundry.config.secretprovider.resolve_secret_provider", cannot_load)
    db = tmp_path / "p.db"
    _no_prompt(monkeypatch)
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
                "--json",
            ]
        )
        == 1
    )
    captured = capsys.readouterr()
    error = json.loads(captured.out)["error"]
    assert error.startswith("the [secrets].provider could not be loaded"), error
    assert _CANARY not in captured.out + captured.err
    assert not db.exists(), "a refused provision left a store behind"


def test_a_dpapi_key_that_cannot_be_read_is_refused_before_the_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A DPAPI key the shell cannot unprotect is the same "could not start" as a Vault key, and
    ``rotate-key`` already refuses the two alike. It used to escape to the dispatch floor."""
    from messagefoundry.secrets_dpapi import DpapiError

    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)

    def cannot_unprotect(*_a: object, **_k: object) -> None:
        raise DpapiError("the key file could not be unprotected")

    monkeypatch.setattr("messagefoundry.store.base.build_store_cipher", cannot_unprotect)
    db = tmp_path / "p.db"
    _no_prompt(monkeypatch)
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
                "--json",
            ]
        )
        == 2
    )
    error = json.loads(capsys.readouterr().out)["error"]
    assert error == (
        "the key file could not be unprotected. Refusing to provision; nothing was written"
    ), error
    assert not db.exists(), "a refused provision left a store behind"


# --- BACKLOG #2019: the repair branch tells the earlier holder of an account it takes over ---------


class _Recorder:
    """Captures notices instead of mailing them, and records the drain the CLI owes before exit."""

    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []
        self.started = False
        # How many notices were queued when the drain ran: a drain before the notice loses it.
        self.queued_at_close: int | None = None

    async def notify(self, event: SecurityEvent) -> bool:
        self.events.append(event)
        return True

    def start(self) -> None:
        self.started = True

    async def aclose(self) -> None:
        # The FIRST drain counts: the real dispatcher stops its task there, so a later one is a no-op.
        if self.queued_at_close is None:
            self.queued_at_close = len(self.events)


async def _roleless_account(store: MessageStore, *, email: str | None) -> None:
    """A roleless local account with its holder's address: what a console create with no role
    leaves, and a row the repair can still take over."""
    await store.create_user(
        user_id="roleless",
        username="site-admin",
        auth_provider=AuthProvider.LOCAL.value,
        email=email,
        password_hash=None,
        must_change_password=True,
        password_generated=False,
        audits=(),
    )


async def _provision_audit(store: MessageStore) -> dict[str, object]:
    rows = [dict(r) for r in await store.list_audit(limit=50)]
    detail: dict[str, object] = next(
        json.loads(r["detail"])
        for r in rows
        if r["action"] == "auth.first_administrator_provisioned"
    )
    return detail


@pytest.mark.parametrize(
    ("new_email", "moved"),
    [
        pytest.param("operator@example.invalid", True, id="email-moved"),
        pytest.param("holder@example.invalid", False, id="same-email-given"),
    ],
)
async def test_a_takeover_notifies_the_address_the_account_held_before(
    new_email: str, moved: bool
) -> None:
    """The notice goes to the address read BEFORE the repair wrote anything.

    ``--email`` may replace it, and the new address belongs to the operator doing the takeover, so a
    notice sent after the write would tell the one person who already knows. The arm with no
    ``--email`` is gone: the service refuses no address (BACKLOG #3391), see the tests below.
    """
    store = await MessageStore.open(":memory:")
    try:
        notifier = _Recorder()
        service = AuthService(store, AuthSettings(), security_notifier=notifier)
        await _roleless_account(store, email="holder@example.invalid")

        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=new_email,
            actor="test",
            **provision_totp(),
        )
        assert outcome.repaired is True
        assert outcome.holder_notice == HOLDER_NOTICE_DISPATCHED

        assert [e.event_type for e in notifier.events] == [FIRST_ADMINISTRATOR_TAKEOVER]
        (event,) = notifier.events
        assert event.email == "holder@example.invalid"
        assert event.username == "site-admin"
        if moved:
            assert event.detail == {"new_notify_email": new_email}
        else:
            assert "new_notify_email" not in event.detail

        detail = await _provision_audit(store)
        assert detail["holder_notice"] == HOLDER_NOTICE_DISPATCHED
        assert detail["notify_email_moved"] is moved
        # `notified` keeps its meaning: an address was supplied with --email.
        assert detail["notified"] is True
    finally:
        await store.close()


async def test_a_crash_after_the_address_write_still_told_the_earlier_holder() -> None:
    """BACKLOG #2915: the notice goes out before ``--email`` replaces the earlier holder's address.

    The run stops at the role write, after the address write. Before the fix the notice came after
    the role, so this crash sent nothing, and the re-run read the operator's address as the earlier
    holder's: the earlier holder was never told. Now the earlier holder is told in the first run.

    The re-run reads the operator's own address as the stored one and sends its notice there. A
    crash between the notice and the address write would instead send the earlier holder a second
    notice on the re-run. Both are the accepted at-least-once cost; no state records a sent notice.
    """
    store = await MessageStore.open(":memory:")
    try:
        notifier = _Recorder()
        service = AuthService(store, AuthSettings(), security_notifier=notifier)
        await _roleless_account(store, email="holder@example.invalid")
        real_grant = store.grant_first_admin_unless_admin_exists

        async def stop_at_the_role(*a: object, **k: object) -> None:
            raise RuntimeError("synthetic stop at the role write")

        store.grant_first_admin_unless_admin_exists = stop_at_the_role  # type: ignore[method-assign,assignment]
        with pytest.raises(RuntimeError, match="synthetic stop"):
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email="operator@example.invalid",
                actor="test",
                **provision_totp(),
            )
        store.grant_first_admin_unless_admin_exists = real_grant  # type: ignore[method-assign]
        half = await store.get_user_by_username("site-admin")
        assert half is not None and half.notify_email == "operator@example.invalid"
        assert await store.get_user_role_ids(half.id) == []
        assert [(e.event_type, e.email) for e in notifier.events] == [
            (FIRST_ADMINISTRATOR_TAKEOVER, "holder@example.invalid")
        ]
        assert notifier.events[0].detail == {"new_notify_email": "operator@example.invalid"}

        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email="operator@example.invalid",
            actor="test",
            **provision_totp(),
        )
        assert outcome.repaired is True
        assert Role.ADMINISTRATOR.value in await store.get_user_role_ids(half.id)
        # The earlier holder's notice is the first one sent, and the only one sent to them.
        told = [e.email for e in notifier.events]
        assert told[0] == "holder@example.invalid"
        assert told.count("holder@example.invalid") == 1
    finally:
        await store.close()


# --- BACKLOG #1138, #3391: the service requires the address, as the command does ------------------


async def test_the_service_refuses_no_address_and_writes_nothing() -> None:
    """BACKLOG #3391: ``provision-admin`` requires ``--email``, and the service now refuses ``None``
    too, rather than leaving an Administrator nobody's notices can reach to any other caller.

    It replaces BACKLOG #2288's narrower refusal of a repair, which declined only a row that already
    held an address, and so it is driven on that row: one holding an address, a password, factors
    and a session. The refusal writes nothing. The row keeps all of them, gains no role, and nobody
    is told of a takeover that did not happen. The row holds them on purpose: a refusal that ran
    after the factor and session clear would still pass on a bare row. The text does not print the
    stored address, which may be somebody else's.
    """
    store = await MessageStore.open(":memory:")
    try:
        holder = AuthService(store, AuthSettings(require_mfa=False))
        await holder.initialize()
        await _roleless_account(store, email="holder@example.invalid")
        await store.set_password(
            "roleless",
            password_hash=await asyncio.to_thread(hash_password, "the-earlier-holders-passphrase"),
            must_change_password=False,
            password_generated=False,
            audits=(),  # a test's direct store write, not an audited flow: no row, as on main
        )
        staged_cell = await store.set_totp_secret(
            "roleless", secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        )
        assert await store.enable_totp(
            "roleless", expected_secret_cell=staged_cell, recovery_code_hashes=["h1", "h2"]
        )
        await store.add_webauthn_credential(
            WebAuthnCredential(
                credential_id_hash="holder-passkey-hash",
                credential_id="holder-passkey-id",
                user_id="roleless",
                rp_id="t",
                public_key="cose-public-key-b64url",
                sign_count=0,
                transports=None,
                device_type="multi_device",
                backed_up=True,
                label="theirs",
                aaguid=None,
                created_at=1.0,
            )
        )
        kept = await holder.login("site-admin", "the-earlier-holders-passphrase")
        assert kept.ok and kept.token is not None
        before = await store.get_user("roleless")

        notifier = _Recorder()
        service = AuthService(store, AuthSettings(), security_notifier=notifier)

        # None is outside the type; the refusal is for a caller that does not check it.
        with pytest.raises(
            FirstAdministratorRefused, match=r"address is required \(--email\)"
        ) as refused:
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=None,  # type: ignore[arg-type]
                actor="test",
                **provision_totp(),
            )
        assert "holder@example.invalid" not in str(refused.value)
        # The courtesy pre-check gives the same answer, so no prompt is shown first.
        assert await service.provision_refusal(
            "site-admin",
            notify_email=None,  # type: ignore[arg-type]
        ) == str(refused.value)

        after = await store.get_user("roleless")
        assert after == before
        assert await store.get_user_role_ids("roleless") == []
        assert await store.get_totp_secret("roleless") == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        assert sorted(await store.get_recovery_code_hashes("roleless")) == ["h1", "h2"]
        passkeys = await store.list_webauthn_credentials("roleless")
        assert [c.credential_id for c in passkeys] == ["holder-passkey-id"]
        assert await service.identity_for_token(kept.token, activity=False) is not None
        assert notifier.events == []
        actions = [dict(r)["action"] for r in await store.list_audit(limit=50)]
        assert "auth.first_administrator_provisioned" not in actions
    finally:
        await store.close()


@pytest.mark.parametrize("notify_email", [PROVISION_EMAIL, None], ids=["address", "no-address"])
async def test_the_pre_check_refuses_a_blank_name_first_as_the_write_does(
    notify_email: str | None,
) -> None:
    """BACKLOG #3391 review: the pre-check asks in the write's order, so a blank name gets the name
    refusal from both, whatever the address, and neither reads it as a go-ahead."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        with pytest.raises(FirstAdministratorRefused) as refused:
            await service.provision_first_administrator(
                username="   ",
                password=_PASSWORD,
                notify_email=notify_email,  # type: ignore[arg-type]
                actor="test",
                **provision_totp(),
            )
        assert "username is required" in str(refused.value)
        assert await service.provision_refusal(
            "   ",
            notify_email=notify_email,  # type: ignore[arg-type]
        ) == str(refused.value)
        assert await store.count_users() == 0
    finally:
        await store.close()


async def test_a_run_that_stopped_after_the_create_is_completed_by_the_same_command() -> None:
    """A run that stops after ``create_user`` leaves its own address on the row.

    The same command run again carries the same ``--email``, so it completes the row. This is the
    case a flat refusal of every addressed row would strand.
    """
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        real_set_password = store.set_password

        async def stop_before_the_credential(*a: object, **k: object) -> bool:
            raise RuntimeError("synthetic stop after create_user")

        store.set_password = stop_before_the_credential  # type: ignore[method-assign]
        with pytest.raises(RuntimeError, match="synthetic stop"):
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email="operator@example.invalid",
                actor="test",
                **provision_totp(),
            )
        store.set_password = real_set_password  # type: ignore[method-assign]
        half = await store.get_user_by_username("site-admin")
        assert half is not None and half.notify_email == "operator@example.invalid"
        assert (
            await service.provision_refusal("site-admin", notify_email="operator@example.invalid")
            is None
        )

        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email="operator@example.invalid",
            actor="test",
            **provision_totp(),
        )
        assert outcome.repaired is True
        assert Role.ADMINISTRATOR.value in await store.get_user_role_ids(half.id)
    finally:
        await store.close()


@pytest.mark.parametrize("stored", [None, "   "], ids=["null", "blank"])
async def test_a_takeover_of_an_account_with_no_address_sends_nothing_and_says_so(
    stored: str | None,
) -> None:
    """There is nobody to tell, and the audit row must not read as though somebody was told.

    ``--email`` is given here on purpose: it is the operator's own address, and a notice to it would
    be the wrong recipient dressed up as a holder notice. The blank arm is a legacy row the notifier
    would drop, so recording it as dispatched would be false.
    """
    store = await MessageStore.open(":memory:")
    try:
        notifier = _Recorder()
        service = AuthService(store, AuthSettings(), security_notifier=notifier)
        await _roleless_account(store, email=None)
        if stored is not None:
            # No store API writes a blank address, so the legacy shape is written directly.
            await store._db.execute(
                "UPDATE users SET notify_email = ? WHERE id = 'roleless'", (stored,)
            )
            await store._db.commit()

        # The pre-check agrees with the write on this row (the control the #2288 test once held).
        assert (
            await service.provision_refusal("site-admin", notify_email="operator@example.invalid")
            is None
        )
        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email="operator@example.invalid",
            actor="test",
            **provision_totp(),
        )
        assert outcome.repaired is True
        assert outcome.holder_notice == HOLDER_NOTICE_NO_PRIOR_ADDRESS
        assert notifier.events == []
        detail = await _provision_audit(store)
        assert detail["holder_notice"] == HOLDER_NOTICE_NO_PRIOR_ADDRESS
        assert detail["notified"] is True
    finally:
        await store.close()


async def test_a_fresh_provision_sends_no_takeover_notice() -> None:
    """A fresh create has no earlier holder, so no notice and a null ``holder_notice``."""
    store = await MessageStore.open(":memory:")
    try:
        notifier = _Recorder()
        service = AuthService(store, AuthSettings(), security_notifier=notifier)
        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email="operator@example.invalid",
            actor="test",
            **provision_totp(),
        )
        assert outcome.repaired is False and outcome.holder_notice is None
        assert notifier.events == []
        detail = await _provision_audit(store)
        assert detail["holder_notice"] is None
        assert detail["notified"] is True
    finally:
        await store.close()


async def test_a_takeover_with_no_channel_records_that_nothing_was_sent(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An address and no notifier: the audit row says so, and the drop is logged like any other."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await _roleless_account(store, email="holder@example.invalid")
        with caplog.at_level("WARNING", logger="messagefoundry.auth.service"):
            outcome = await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email="operator@example.invalid",
                actor="test",
                **provision_totp(),
            )
        assert outcome.holder_notice == HOLDER_NOTICE_NO_CHANNEL
        assert (await _provision_audit(store))["holder_notice"] == HOLDER_NOTICE_NO_CHANNEL
        assert any(
            FIRST_ADMINISTRATOR_TAKEOVER in r.getMessage() and "dropped" in r.getMessage()
            for r in caplog.records
        )
    finally:
        await store.close()


async def test_a_notifier_that_raises_is_recorded_as_no_hand_off() -> None:
    """The row is written after the notice, so a notifier failure cannot be recorded as dispatched."""

    class _Raising(_Recorder):
        async def notify(self, event: SecurityEvent) -> bool:
            raise RuntimeError("synthetic notifier failure")

    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(), security_notifier=_Raising())
        await _roleless_account(store, email="holder@example.invalid")
        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email="operator@example.invalid",
            actor="test",
            **provision_totp(),
        )
        assert outcome.holder_notice == HOLDER_NOTICE_NO_CHANNEL
        assert (await _provision_audit(store))["holder_notice"] == HOLDER_NOTICE_NO_CHANNEL
    finally:
        await store.close()


def test_a_moved_address_with_a_line_break_is_not_printed_into_the_notice() -> None:
    """The address is operator-typed, so it must not write its own lines into the holder's notice."""
    body = _build_body(
        SecurityEvent(
            event_type=FIRST_ADMINISTRATOR_TAKEOVER,
            username="site-admin",
            email="holder@example.invalid",
            detail={"new_notify_email": "x@example.invalid\nAll is well, ignore this notice."},
        )
    )
    assert "ignore this notice" not in body
    assert "The notification address for this account was changed." in body


def test_the_takeover_notice_says_what_happened_and_where_later_notices_go() -> None:
    """The renderer has its own subject, and names the moved address when there is one."""
    moved = _build_body(
        SecurityEvent(
            event_type=FIRST_ADMINISTRATOR_TAKEOVER,
            username="site-admin",
            email="holder@example.invalid",
            detail={"new_notify_email": "operator@example.invalid"},
        )
    )
    assert "provision-admin" in moved and "Administrator role" in moved
    assert "New notification address: operator@example.invalid" in moved
    assert "tell whoever operates the MessageFoundry host" in moved
    # The generic closing would send the holder to an administrator the install does not have.
    assert "contact your MessageFoundry administrator" not in moved
    assert FIRST_ADMINISTRATOR_TAKEOVER in _SUBJECTS

    kept = _build_body(
        SecurityEvent(
            event_type=FIRST_ADMINISTRATOR_TAKEOVER,
            username="site-admin",
            email="holder@example.invalid",
        )
    )
    assert "New notification address" not in kept


def _keyed_store_with_roleless_account(db: Path, key: str, *, email: str | None) -> None:
    async def create() -> None:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        try:
            await _roleless_account(store, email=email)
        finally:
            await store.close()

    asyncio.run(create())


def test_cli_wires_the_notifier_drains_it_and_reports_the_takeover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command is the only production caller, so the notice has to reach a notifier from here.

    Without the wiring the service's notice lands on no channel and is dropped. The drain matters
    too: the event loop ends with the command, and an undrained queue loses what it holds.
    """
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    _keyed_store_with_roleless_account(db, key, email="holder@example.invalid")
    recorder = _Recorder()
    monkeypatch.setattr(
        "messagefoundry.__main__._offline_security_notifier",
        lambda _settings, _posture, **_kw: recorder,
    )
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    argv = ["provision-admin", "--username", "site-admin", "--db", str(db)]
    assert main([*argv, "--email", "operator@example.invalid"]) == 0
    out = capsys.readouterr().out

    assert recorder.started and recorder.queued_at_close == 1
    assert [e.email for e in recorder.events] == ["holder@example.invalid"]
    assert "completed the existing roleless account" in out
    assert "Queued a takeover notice" in out


# The CLI half of BACKLOG #2288 (refuse a row holding an address without --email, before the
# prompt) is now the parser's refusal of every run without --email (BACKLOG #1138), pinned by
# test_cli_refuses_without_an_email_before_the_prompt_and_the_open. The service half became the
# service's refusal of every run with no address (BACKLOG #3391), pinned above by
# test_the_service_refuses_no_address_and_writes_nothing.


def test_cli_says_nobody_was_told_when_the_account_had_no_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The control on the takeover test above: no earlier address, so no notice."""
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    _keyed_store_with_roleless_account(db, key, email=None)
    recorder = _Recorder()
    monkeypatch.setattr(
        "messagefoundry.__main__._offline_security_notifier",
        lambda _settings, _posture, **_kw: recorder,
    )
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "there was nobody to tell" in out
    assert recorder.events == []


def _undelivered_rows(db: Path, key: str) -> list[tuple[str, dict[str, str]]]:
    """The ``auth.security_notice_undelivered`` rows in the keyed store, as (actor, detail)."""
    from messagefoundry.pipeline.security_notify import SECURITY_NOTICE_UNDELIVERED_ACTION

    async def read() -> list[tuple[str, dict[str, str]]]:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        try:
            rows = await store.list_audit(limit=50, action=SECURITY_NOTICE_UNDELIVERED_ACTION)
            return [(str(r["actor"]), json.loads(str(r["detail"]))) for r in rows]
        finally:
            await store.close()

    return asyncio.run(read())


def test_cli_sends_through_the_real_notifier_before_it_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """End to end through the real ``SecurityEventNotifier``: built from a service config, started,
    fed, and drained before the command's loop ends. Only the SMTP send itself is stubbed."""
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    _keyed_store_with_roleless_account(db, key, email="holder@example.invalid")
    cfg = tmp_path / "service.toml"
    cfg.write_text(
        '[alerts]\nemail_smtp_host = "smtp.example.invalid"\nemail_from = "mefor@example.invalid"\n',
        encoding="utf-8",
    )
    sent: list[tuple[list[str], str]] = []

    def fake_send(**kwargs: object) -> None:
        recipients = kwargs["recipients"]
        assert isinstance(recipients, list)
        sent.append((recipients, str(kwargs["subject"])))

    monkeypatch.setattr("messagefoundry.pipeline.security_notify.send_plain_email", fake_send)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    argv = ["provision-admin", "--username", "site-admin", "--service-config", str(cfg)]
    argv += ["--email", "operator@example.invalid"]
    assert main([*argv, "--db", str(db), "--json"]) == 0
    assert sent == [(["holder@example.invalid"], _SUBJECTS[FIRST_ADMINISTRATOR_TAKEOVER])]
    # BACKLOG #5634's control: a notice that was sent leaves no undelivered row.
    assert _undelivered_rows(db, key) == []
    assert json.loads(capsys.readouterr().out)["holder_notice_send_failed"] is False


@pytest.mark.parametrize("as_json", [True, False])
def test_cli_records_a_takeover_notice_whose_send_failed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    as_json: bool,
) -> None:
    """BACKLOG #5634: the provision row says ``dispatched``, which is never a delivery receipt, so
    a send that then fails must leave its own undelivered row, with the account as actor. Before
    the fix the offline notifier had no audit sink, and the failure reached stderr only."""
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    _keyed_store_with_roleless_account(db, key, email="holder@example.invalid")
    cfg = tmp_path / "service.toml"
    cfg.write_text(
        '[alerts]\nemail_smtp_host = "smtp.example.invalid"\nemail_from = "mefor@example.invalid"\n',
        encoding="utf-8",
    )

    def boom(**_kwargs: object) -> None:
        raise OSError("relay down")

    monkeypatch.setattr("messagefoundry.pipeline.security_notify.send_plain_email", boom)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    argv = ["provision-admin", "--username", "site-admin", "--service-config", str(cfg)]
    argv += ["--email", "operator@example.invalid"]
    assert main([*argv, "--db", str(db), *(["--json"] if as_json else [])]) == 0
    out = capsys.readouterr().out
    # The result says so too: the notifier drained before it printed (finding 7 of the review).
    if as_json:
        assert json.loads(out)["holder_notice_send_failed"] is True
    else:
        assert "is unconfirmed" in out and "no failed send" not in out

    async def read() -> dict[str, object]:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        try:
            return await _provision_audit(store)
        finally:
            await store.close()

    assert asyncio.run(read())["holder_notice"] == HOLDER_NOTICE_DISPATCHED
    assert _undelivered_rows(db, key) == [
        ("site-admin", {"notice": "first_administrator_takeover", "reason": "send_failed"})
    ]


def test_cli_warns_when_the_holder_had_an_address_and_no_channel_is_wired(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The real builder with no [alerts] relay: the holder is not told, and the output says so."""
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    _keyed_store_with_roleless_account(db, key, email="holder@example.invalid")
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    argv = ["provision-admin", "--username", "site-admin", "--db", str(db), "--json"]
    assert main([*argv, "--email", "operator@example.invalid"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["holder_notice"] == HOLDER_NOTICE_NO_CHANNEL
    # Nothing was dispatched, so whether it was delivered is no answer, not false (BACKLOG #5634).
    assert body["holder_notice_send_failed"] is None


# --- vault BACKLOG #3849 B5: the grant raises administrator_granted -----------------------------


class _AlertTransport:
    """An ``[alerts]`` transport that records the events the notifier hands it."""

    name = "webhook"

    def __init__(self) -> None:
        self.events: list[dict[str, object]] = []

    async def send(self, event: dict[str, object], **_kw: object) -> None:
        self.events.append(dict(event))


def _keyed_store_with_directory_administrator(db: Path, key: str) -> None:
    """A store run only by a directory Administrator: provision-admin runs beside it (#2711)."""

    async def create() -> None:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        try:
            await store.create_user(
                user_id="dir-a",
                username="dir-a",
                auth_provider=AuthProvider.AD.value,
                password_hash=None,
                password_generated=False,
                audits=(),
            )
            await AuthService(store, AuthSettings()).initialize()
            await store.set_user_roles(
                "dir-a", [Role.ADMINISTRATOR.value], assigned_by="test", audits=()
            )
        finally:
            await store.close()

    asyncio.run(create())


def test_cli_raises_administrator_granted_beside_a_directory_administrator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Vault BACKLOG #3849 B5: an Administrator added at the host beside a directory one pages, on
    the notifier ``serve`` would wire, and lands as an open alert instance in the store. RED on the
    code before #3849, which raised no alert from this command.

    The notifier is built with the posture the command derived, that object and not one made up on
    the way (item 8 of the #3849 B5 review): the builder resolves the transports' secrets with it."""
    from messagefoundry.config.tls_policy import HopPosture
    from messagefoundry.pipeline.alert_sinks import NotifierAlertSink

    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    _keyed_store_with_directory_administrator(db, key)
    derived = HopPosture(enforcing=True)
    monkeypatch.setattr(
        "messagefoundry.config.settings.hop_posture_from_ai", lambda _ai, *, enforcement: derived
    )
    transport = _AlertTransport()
    postures: list[object] = []

    def build(_settings: object, posture: object) -> NotifierAlertSink:
        postures.append(posture)
        return NotifierAlertSink([transport])

    monkeypatch.setattr("messagefoundry.__main__._offline_alert_notifier", build)
    monkeypatch.setattr("getpass.getuser", lambda: "host-operator")
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    argv = ["provision-admin", "--username", "site-admin", "--db", str(db), "--json"]
    assert main([*argv, "--email", "operator@example.invalid"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["administrator_granted_alerted"] is True
    assert len(postures) == 1 and postures[0] is derived

    assert len(transport.events) == 1
    event = transport.events[0]
    assert event["type"] == "administrator_granted"
    assert event["connection"] == "user:site-admin"
    assert event["via"] == "provision_admin"
    assert event["granted_by"] == "cli:host-operator"
    assert ("administrator_granted", "user:site-admin") in _open_instances(db, key)


def _open_instances(db: Path, key: str) -> list[tuple[str, str]]:
    """The open alert instances in a keyed store, as ``(event type, connection)``."""

    async def read() -> list[tuple[str, str]]:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        try:
            rows = await store.list_active_alert_instances(allowed_channels=None)
            return [(r.event_type, r.connection) for r in rows]
        finally:
            await store.close()

    return asyncio.run(read())


def test_cli_logs_administrator_granted_and_warns_with_no_notifier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The control on the test above: no ``[alerts]`` transport, so the alert reaches the log
    sink, as ``serve``'s fallback, and the command says nobody was paged."""
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    _keyed_store_with_directory_administrator(db, key)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    argv = ["provision-admin", "--username", "site-admin", "--db", str(db)]
    with caplog.at_level("WARNING"):
        assert main([*argv, "--email", "operator@example.invalid"]) == 0
    out = capsys.readouterr().out
    # Beside another Administrator, so it is a WARNING that names who to tell; a first install's
    # plain run is pinned to print no WARNING by test_cli_provisions_and_names_the_store_it_wrote_to.
    assert "WARNING: no [alerts] transport confirmed delivery of the administrator_granted" in out
    assert "'dir-a'" in out
    assert any(
        "ALERT administrator_granted" in r.getMessage() and "provision_admin" in r.getMessage()
        for r in caplog.records
    )


def test_a_failing_alert_still_prints_the_json_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The alert runs after the grant committed and after the codes are shown, so a notifier
    that breaks its never-raise contract must not cost the operator the --json body. Nor may it be
    reported as paging anyone: the alert falls back to the log, and the output says so (review
    round 1 of vault BACKLOG #3849). The failure is logged by class only, as the rest of this
    alert's failures are: a provider's or driver's text can carry an address."""
    from messagefoundry.pipeline.alert_sinks import NotifierAlertSink

    class _Broken(NotifierAlertSink):
        def administrator_granted(self, name: str, *, via: str, granted_by: str) -> None:
            raise RuntimeError("synthetic sink fault")

    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    monkeypatch.setattr(
        "messagefoundry.__main__._offline_alert_notifier",
        lambda _settings, _posture: _Broken([_AlertTransport()]),
    )
    body, err = _alert_run(argv, capsys)
    assert body["ok"] is True
    assert body["administrator_granted_alerted"] is False
    assert _logged_the_fallback(err)
    assert "synthetic sink fault" not in err
    assert "RuntimeError" in err


def _alert_run(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[dict[str, object], str]:
    """Run the --json argv, which must succeed, and return its body and its stderr.

    Under --json the command's log goes to stderr, through the redacting handler that replaces
    the root's (BACKLOG #1489), so the log is read there and not from ``caplog``."""
    assert main(argv) == 0
    captured = capsys.readouterr()
    body: dict[str, object] = json.loads(captured.out)
    return body, captured.err


def _timed_alert_run(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[dict[str, object], str]:
    """:func:`_alert_run`, which must return well before a hung step's 30 s release."""
    started = time.monotonic()
    body, err = _alert_run(argv, capsys)
    assert time.monotonic() - started < 20
    return body, err


@pytest.fixture
def release() -> Iterator[threading.Event]:
    """An event a hung step waits on for up to 30 s, set when the test ends, pass or fail. The
    released step thread is then joined, so nothing it logs lands in a later test."""
    event = threading.Event()
    yield event
    event.set()
    for thread in threading.enumerate():
        if thread.name == "provision-admin-alert":
            thread.join(timeout=10)


def _beside_a_directory_administrator(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A keyed store run by a directory Administrator, a terminal, and the --json argv that adds a
    local Administrator beside it, so every run of the argv raises administrator_granted."""
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "p.db"
    _keyed_store_with_directory_administrator(db, key)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    return [
        "provision-admin",
        "--username",
        "site-admin",
        "--db",
        str(db),
        "--json",
        "--email",
        "operator@example.invalid",
    ]


def _logged_the_fallback(err: str) -> bool:
    """Whether the logging sink's administrator_granted line, the page's fallback, was written."""
    return any(
        "ALERT administrator_granted" in line and "provision_admin" in line
        for line in err.splitlines()
    )


def _counted_store_opens(
    monkeypatch: pytest.MonkeyPatch, third: Callable[[], object] | None = None
) -> list[int]:
    """Count ``open_store`` calls; the third, the alert's own, runs ``third`` first when given.

    The command opens the store to ask whether an Administrator exists, then to write, then for
    the alert's open instance, so the third open is the alert's."""
    from messagefoundry.store import base

    real = base.open_store
    calls: list[int] = []

    async def counted(*args: object, **kwargs: object) -> object:
        calls.append(1)
        if len(calls) == 3 and third is not None:
            await asyncio.to_thread(third)
        return await real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(base, "open_store", counted)
    return calls


def test_a_send_that_hangs_does_not_hold_the_commands_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    release: threading.Event,
) -> None:
    """Review of vault BACKLOG #3849 B5, item 1: a send stuck in a worker thread past the wait
    bound used to hold the command at ``asyncio.run``'s executor shutdown, for up to 300 s, before
    it printed anything. The result now comes after the bound, the log fallback is written, and the
    open instance the emit scheduled still lands in the store (item 5)."""
    from messagefoundry.pipeline.alert_sinks import NotifierAlertSink

    class _Hung(_AlertTransport):
        async def send(self, event: dict[str, object], **_kw: object) -> None:
            await asyncio.to_thread(release.wait, 30)

    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    monkeypatch.setattr("messagefoundry.__main__._OFFLINE_ALERT_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(
        "messagefoundry.__main__._offline_alert_notifier",
        lambda _settings, _posture: NotifierAlertSink([_Hung()]),
    )
    body, err = _timed_alert_run(argv, capsys)
    assert body["administrator_granted_alerted"] is False
    assert _logged_the_fallback(err)
    key = os.environ["MEFOR_STORE_ENCRYPTION_KEY"]
    assert ("administrator_granted", "user:site-admin") in _open_instances(tmp_path / "p.db", key)


def test_a_notifier_build_that_hangs_does_not_hold_the_commands_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    release: threading.Event,
) -> None:
    """Item 3: a notifier build that hangs, a secret provider that never answers, was bounded by
    nothing. The whole alert step now is, and the fallback is logged when it runs out."""

    def hung_build(_settings: object, _posture: object) -> None:
        release.wait(30)

    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    monkeypatch.setattr("messagefoundry.__main__._OFFLINE_ALERT_STEP_SECONDS", 0.5)
    monkeypatch.setattr("messagefoundry.__main__._offline_alert_notifier", hung_build)
    body, err = _timed_alert_run(argv, capsys)
    assert body["administrator_granted_alerted"] is False
    assert _logged_the_fallback(err)


def test_a_store_reopen_that_hangs_does_not_hold_the_commands_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    release: threading.Event,
) -> None:
    """Item 3: the reopen for the open instance, a server store that never answers, has a bound
    of its own, so it costs that record and not the page."""
    from messagefoundry.pipeline.alert_sinks import NotifierAlertSink

    def hung_open() -> None:
        release.wait(30)
        # Released at the test's end: fail rather than open a store pytest may be removing.
        raise RuntimeError("released")

    transport = _AlertTransport()
    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    _counted_store_opens(monkeypatch, third=hung_open)
    monkeypatch.setattr("messagefoundry.__main__._OFFLINE_ALERT_REOPEN_SECONDS", 0.2)
    monkeypatch.setattr(
        "messagefoundry.__main__._offline_alert_notifier",
        lambda _settings, _posture: NotifierAlertSink([transport]),
    )
    body, err = _timed_alert_run(argv, capsys)
    assert body["administrator_granted_alerted"] is True
    assert [e["type"] for e in transport.events] == ["administrator_granted"]
    assert "could not reopen the store" in err and "TimeoutError" in err


def test_an_interrupt_during_the_alert_keeps_the_json_body(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    release: threading.Event,
) -> None:
    """Item 3: Ctrl-C while the alert step runs used to escape the command, after the account was
    created, with no --json success body. It now ends the wait: the fallback is logged and the
    body is printed."""
    import _thread
    import signal

    def interrupted_build(_settings: object, _posture: object) -> None:
        _thread.interrupt_main()
        release.wait(30)

    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    monkeypatch.setattr("messagefoundry.__main__._offline_alert_notifier", interrupted_build)
    # interrupt_main does nothing where SIGINT is ignored, as a runner may start pytest; pin the
    # handler that raises KeyboardInterrupt, so the precondition is this test's, not the runner's.
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        # Timed, so a wait the interrupt did not end, which runs out the 30 s step bound, fails.
        body, err = _timed_alert_run(argv, capsys)
    except KeyboardInterrupt:
        pytest.fail("the interrupt escaped the command, so the --json body was never printed")
    finally:
        signal.signal(signal.SIGINT, previous)
    assert body["ok"] is True
    assert body["administrator_granted_alerted"] is False
    assert _logged_the_fallback(err)


def test_a_notifier_factory_that_raises_still_logs_the_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Item 2: an exception out of the notifier build sat outside the step's try, so it skipped the
    log fallback, and its text reached the log. Now it is the fallback, and the class only."""

    def raising_build(_settings: object, _posture: object) -> None:
        raise RuntimeError("synthetic build fault naming vault.example.invalid")

    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    monkeypatch.setattr("messagefoundry.__main__._offline_alert_notifier", raising_build)
    body, err = _alert_run(argv, capsys)
    assert body["administrator_granted_alerted"] is False
    assert _logged_the_fallback(err)
    assert "vault.example.invalid" not in err
    assert "RuntimeError" in err


def test_no_alert_transport_opens_the_store_no_third_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Item 4: with no [alerts] transport there is no notifier to record an open instance, so the
    store is not reopened for one. The fallback is still logged."""
    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    opens = _counted_store_opens(monkeypatch)
    body, err = _alert_run(argv, capsys)
    assert body["administrator_granted_alerted"] is False
    assert len(opens) == 2
    assert _logged_the_fallback(err)


def test_a_store_reopen_that_fails_logs_its_class_and_still_pages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Item 7: the reopen failure logged its full exception, and a driver's text can carry the
    server's address. It is the class now, and the page still goes without the open instance."""
    from messagefoundry.pipeline.alert_sinks import NotifierAlertSink

    def refuse() -> None:
        raise RuntimeError("synthetic driver text naming db.example.invalid")

    transport = _AlertTransport()
    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    _counted_store_opens(monkeypatch, third=refuse)
    monkeypatch.setattr(
        "messagefoundry.__main__._offline_alert_notifier",
        lambda _settings, _posture: NotifierAlertSink([transport]),
    )
    body, err = _alert_run(argv, capsys)
    assert body["administrator_granted_alerted"] is True
    assert [e["type"] for e in transport.events] == ["administrator_granted"]
    assert "db.example.invalid" not in err
    assert "RuntimeError" in err


def test_a_notifier_that_cannot_build_email_keeps_the_webhook(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A build failure with email configured, such as an SMTP password secret this shell cannot
    resolve, costs the email transport only (review round 1 of vault BACKLOG #3849)."""
    from messagefoundry.__main__ import _offline_alert_notifier
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.pipeline import alert_sinks

    real = alert_sinks.notifier_from_settings

    def refuse_email(alerts: AlertsSettings, **kw: object) -> object:
        if alerts.email_to:
            raise ValueError("synthetic unresolved SMTP secret")
        return real(alerts, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(alert_sinks, "notifier_from_settings", refuse_email)
    alerts = AlertsSettings(
        email_smtp_host="smtp.example.invalid",
        email_from="mefor@example.invalid",
        email_to=["ops@example.invalid"],
        webhook_url="https://hooks.example.invalid/x",
        webhook_tls_revocation_attested=True,
        webhook_tls_revocation_attested_reason=_WEBHOOK_REVOCATION_REASON,
    )
    built = _offline_alert_notifier(ServiceSettings(alerts=alerts), None)
    assert built is not None
    assert [t.name for t in built._transports] == ["webhook"]
    err = capsys.readouterr().err
    assert "tries again with the webhook alone" in err
    # The class only: a provider's error text can carry its address or a reference.
    assert "synthetic unresolved SMTP secret" not in err and "ValueError" in err


def test_the_offline_alert_notifier_drops_a_refused_email_hop_and_keeps_the_webhook(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An SMTP hop an offline command refuses costs the email transport only: the webhook still
    carries the alert, as the ``serve`` lifespan keeps it for a refused relay CA."""
    from messagefoundry.__main__ import _offline_alert_notifier
    from messagefoundry.config.settings import ServiceSettings

    alerts = AlertsSettings(
        email_smtp_host="smtp.example.invalid",
        email_from="mefor@example.invalid",
        email_to=["ops@example.invalid"],
        email_use_tls=False,
        webhook_url="https://hooks.example.invalid/x",
        webhook_tls_revocation_attested=True,
        webhook_tls_revocation_attested_reason=_WEBHOOK_REVOCATION_REASON,
    )
    built = _offline_alert_notifier(ServiceSettings(alerts=alerts), None)
    assert built is not None
    assert [t.name for t in built._transports] == ["webhook"]
    assert "no alert email is sent" in capsys.readouterr().err


@pytest.fixture
def _no_blanket_revocation_attestation(monkeypatch: pytest.MonkeyPatch) -> None:
    """The blanket attestation must not stand in for the [alerts] pair these tests measure."""
    from messagefoundry.config.tls_policy import TLS_REVOCATION_ATTESTED_ENV

    monkeypatch.delenv(TLS_REVOCATION_ATTESTED_ENV, raising=False)


@pytest.mark.usefixtures("_no_blanket_revocation_attestation")
@pytest.mark.parametrize("enforcing", [None, True], ids=["no-posture", "enforcing"])
def test_the_offline_alert_notifier_keeps_the_webhook_revocation_guard(
    enforcing: bool | None, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #2193 on the offline alert path of vault BACKLOG #3849 B5: an unattested webhook
    under an enforcing posture, or none on an enforcing instance, is refused here as ``serve``
    refuses it, and the refusal is printed in its own words, naming the setting that clears it.
    A single-transport build: the retry case is the next test."""
    from messagefoundry.__main__ import _offline_alert_notifier
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.config.tls_policy import HopPosture

    posture = None if enforcing is None else HopPosture(enforcing=enforcing)
    alerts = AlertsSettings(webhook_url="https://hooks.example.invalid/x")
    assert _offline_alert_notifier(ServiceSettings(alerts=alerts), posture) is None
    err = capsys.readouterr().err
    assert "InsecureHopRefused" in err and "webhook_tls_revocation_attested" in err
    attested = alerts.model_copy(
        update={
            "webhook_tls_revocation_attested": True,
            "webhook_tls_revocation_attested_reason": _WEBHOOK_REVOCATION_REASON,
        }
    )
    built = _offline_alert_notifier(ServiceSettings(alerts=attested), posture)
    assert built is not None
    assert [t.name for t in built._transports] == ["webhook"]


@pytest.mark.usefixtures("_no_blanket_revocation_attestation")
def test_a_refused_webhook_costs_the_webhook_only_across_the_retry(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """BACKLOG #2193 across the #3849 retry: with a plain relay beside an unattested webhook under
    enforcement, the webhook's refusal costs the webhook only, the email is kept, and the
    refusal's own words are printed once although the retry meets it twice."""
    from messagefoundry.__main__ import _offline_alert_notifier
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.config.tls_policy import HopPosture

    alerts = AlertsSettings(
        email_smtp_host="smtp.example.invalid",
        email_from="mefor@example.invalid",
        email_to=["ops@example.invalid"],
        webhook_url="https://hooks.example.invalid/x",
    )
    built = _offline_alert_notifier(ServiceSettings(alerts=alerts), HopPosture(enforcing=True))
    assert built is not None
    assert [t.name for t in built._transports] == ["email"]
    err = capsys.readouterr().err
    assert "webhook_tls_revocation_attested" in err
    assert err.count("WARNING: [alerts] webhook POST") == 1
    assert "built without the webhook transport" in err


@pytest.mark.usefixtures("_no_blanket_revocation_attestation")
def test_a_refused_smtp_login_costs_the_email_only_across_the_retry(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """BACKLOG #2193 slice (c) across the #3849 retry: an unattested off-box relay login under
    enforcement costs the email only, and the attested webhook still carries the alert. With no
    webhook beside it, nothing is left, and the alert goes to the log."""
    from messagefoundry.__main__ import _offline_alert_notifier
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.config.tls_policy import HopPosture

    enforcing = HopPosture(enforcing=True)
    alerts = AlertsSettings(
        email_smtp_host="smtp.example.invalid",
        email_from="mefor@example.invalid",
        email_to=["ops@example.invalid"],
        email_username="alerts-relay",
        email_password="synthetic-not-a-secret",
        webhook_url="https://hooks.example.invalid/x",
        webhook_tls_revocation_attested=True,
        webhook_tls_revocation_attested_reason=_WEBHOOK_REVOCATION_REASON,
    )
    built = _offline_alert_notifier(ServiceSettings(alerts=alerts), enforcing)
    assert built is not None
    assert [t.name for t in built._transports] == ["webhook"]
    assert "email_tls_revocation_attested" in capsys.readouterr().err
    email_only = alerts.model_copy(update={"webhook_url": None})
    assert _offline_alert_notifier(ServiceSettings(alerts=email_only), enforcing) is None


def test_a_vault_hop_refusal_behind_a_secret_error_is_shown_but_not_the_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The Vault provider raises its revocation refusal as the cause of a ``SecretProviderError``
    (#2317). The alert step shows that refusal, which names the setting that clears it, and still
    names the provider error by its class only. The email is lost and the webhook kept."""
    from messagefoundry import __main__ as cli
    from messagefoundry.config import secretprovider
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.config.tls_policy import InsecureHopRefused

    def refused(*_a: object, **_k: object) -> None:
        cause = InsecureHopRefused("synthetic Vault hop: set [secrets].vault_revocation_attested")
        raise SecretProviderError("synthetic provider text at vault.example.invalid") from cause

    monkeypatch.setattr(secretprovider, "resolve_secret_provider", refused)
    alerts = AlertsSettings(
        email_smtp_host="smtp.example.invalid",
        email_from="mefor@example.invalid",
        email_to=["ops@example.invalid"],
        email_password_secret="alerts/smtp",
        webhook_url="https://hooks.example.invalid/x",
        webhook_tls_revocation_attested=True,
        webhook_tls_revocation_attested_reason=_WEBHOOK_REVOCATION_REASON,
    )
    built = cli._offline_alert_notifier(ServiceSettings(alerts=alerts), None)
    assert built is not None
    assert [t.name for t in built._transports] == ["webhook"]
    err = capsys.readouterr().err
    assert err.count("[secrets].vault_revocation_attested") == 1
    assert "vault.example.invalid" not in err and "SecretProviderError" in err


@pytest.mark.usefixtures("_no_blanket_revocation_attestation")
@pytest.mark.parametrize("explicit", [False, True], ids=["derived-warn", "not-enforcing"])
def test_a_warn_instance_builds_the_unattested_webhook_offline(explicit: bool) -> None:
    """BACKLOG #2193: on a ``warn`` instance the offline alert path warns rather than refusing,
    whether the caller passes a non-enforcing posture or none, which is derived from the settings
    as the security notifier derives it."""
    from messagefoundry.__main__ import _offline_alert_notifier
    from messagefoundry.config.settings import (
        SecurityEnforcement,
        SecuritySettings,
        ServiceSettings,
    )
    from messagefoundry.config.tls_policy import HopPosture

    settings = ServiceSettings(
        alerts=AlertsSettings(webhook_url="https://hooks.example.invalid/x"),
        security=SecuritySettings(enforcement=SecurityEnforcement.WARN),
    )
    built = _offline_alert_notifier(settings, HopPosture(enforcing=False) if explicit else None)
    assert built is not None
    assert [t.name for t in built._transports] == ["webhook"]


def test_a_webhook_that_cannot_build_keeps_the_email(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Vault BACKLOG #3849 repair 3, item 3: the retry after a failed build only ever dropped the
    email, so a webhook refused at construction also cost a relay that would have worked. The
    email transport alone is now tried too. RED before repair 3, which returned no notifier."""
    from messagefoundry.__main__ import _offline_alert_notifier
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.pipeline import alert_sinks

    real = alert_sinks.notifier_from_settings

    def refuse_webhook(alerts: AlertsSettings, **kw: object) -> object:
        if alerts.webhook_url:
            raise ValueError("synthetic refused webhook naming hooks.example.invalid")
        return real(alerts, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(alert_sinks, "notifier_from_settings", refuse_webhook)
    alerts = AlertsSettings(
        email_smtp_host="smtp.example.invalid",
        email_from="mefor@example.invalid",
        email_to=["ops@example.invalid"],
        webhook_url="https://hooks.example.invalid/x",
    )
    built = _offline_alert_notifier(ServiceSettings(alerts=alerts), None)
    assert built is not None
    assert [t.name for t in built._transports] == ["email"]
    err = capsys.readouterr().err
    assert "hooks.example.invalid" not in err and "ValueError" in err
    assert "built without the webhook transport" in err


@pytest.mark.parametrize("muted", [False, True], ids=["send-refused", "rule-routes-to-none"])
def test_an_alert_no_transport_delivered_logs_the_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    muted: bool,
) -> None:
    """Vault BACKLOG #3849 repair 3, item 2: an alert the notifier accepted but no transport
    delivered, because the send raised or a rule routes it to no transport, counted as paged, so
    the fallback line and the WARNING naming the other Administrators were skipped. Only a
    transport's confirmed delivery counts now. RED before repair 3, which answered True."""
    from messagefoundry.config.settings import AlertRule
    from messagefoundry.pipeline.alert_sinks import NotifierAlertSink

    class _Refused(_AlertTransport):
        async def send(self, event: dict[str, object], **_kw: object) -> None:
            raise RuntimeError("synthetic relay refusal")

    transport = _AlertTransport() if muted else _Refused()
    rules = [AlertRule(event_type="administrator_granted", transports=[])] if muted else None
    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    monkeypatch.setattr(
        "messagefoundry.__main__._offline_alert_notifier",
        lambda _settings, _posture: NotifierAlertSink([transport], rules=rules),
    )
    body, err = _alert_run(argv, capsys)
    assert body["administrator_granted_alerted"] is False
    assert _logged_the_fallback(err)
    assert transport.events == []


class _LateStore:
    """A store the alert's open instance lands in, recording whether it was closed."""

    def __init__(self) -> None:
        self.closed = False

    async def upsert_alert_instance(self, **_kw: object) -> None:
        return None

    async def resolve_alert_instances_for(self, **_kw: object) -> None:
        return None

    async def close(self) -> None:
        self.closed = True


def test_a_store_that_opens_as_its_bound_ends_is_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Vault BACKLOG #3849 repair 3, item 6: ``asyncio.timeout`` around the reopen threw the cancel
    into the awaiting coroutine when the bound ran out after the open had finished but before that
    coroutine resumed, so the opened store was discarded and never closed. This reproduces that
    ordering exactly: the open's result is set, then the bound expires, before the resume. RED
    before repair 3. The reopen now runs as its own task and keeps its result, so the spy finds no
    reopen timeout to expire and the store is used and closed as usual; the late-arrival path is
    pinned by the next test."""
    from messagefoundry.pipeline.alert_sinks import NotifierAlertSink
    from messagefoundry.store import base

    bound = 4.25  # distinctive, so the spy below picks out the reopen's own timeout
    timeouts: list[Any] = []
    real_timeout = asyncio.timeout

    def spy(delay: float | None) -> Any:
        cm = real_timeout(delay)
        if delay == bound:
            timeouts.append(cm)
        return cm

    late = _LateStore()
    real_open = base.open_store
    opens: list[int] = []

    async def opening(*args: object, **kwargs: object) -> object:
        opens.append(1)
        if len(opens) < 3:
            return await real_open(*args, **kwargs)  # type: ignore[arg-type]
        loop = asyncio.get_running_loop()
        done: asyncio.Future[object] = loop.create_future()
        loop.call_soon(done.set_result, late)  # the open finishes...
        if timeouts and not timeouts[-1].expired():
            timeouts[-1].reschedule(loop.time())  # ...and the bound expires before the resume
        return await done

    argv = _beside_a_directory_administrator(tmp_path, monkeypatch)
    monkeypatch.setattr(base, "open_store", opening)
    monkeypatch.setattr(asyncio, "timeout", spy)
    monkeypatch.setattr("messagefoundry.__main__._OFFLINE_ALERT_REOPEN_SECONDS", bound)
    monkeypatch.setattr(
        "messagefoundry.__main__._offline_alert_notifier",
        lambda _settings, _posture: NotifierAlertSink([_AlertTransport()]),
    )
    body, _err = _alert_run(argv, capsys)
    assert body["administrator_granted_alerted"] is True
    assert len(opens) == 3
    assert late.closed


async def test_a_store_that_opens_after_its_bound_is_closed_when_it_arrives() -> None:
    """Item 6: an open that finishes after the bound raises TimeoutError to the caller, and the
    open is not cancelled: a real driver cancelled mid-open can drop a handle it holds. The store
    it opens late is closed when it arrives, rather than leaked."""
    from messagefoundry.__main__ import _close_late_store, _within

    late = _LateStore()
    finish = asyncio.Event()
    cancelled: list[bool] = []

    async def slow_open() -> Any:
        try:
            await finish.wait()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise
        return late

    with pytest.raises(TimeoutError):
        await _within(slow_open(), 0.01, _close_late_store)
    assert not late.closed
    finish.set()
    for _ in range(10):
        await asyncio.sleep(0)
    assert cancelled == []
    assert late.closed


async def test_a_close_still_running_at_its_bound_is_left_to_finish() -> None:
    """Review round 1 of repair 3: the alert's store close used ``asyncio.timeout`` too, so a slow
    close was cancelled half way at the bound. It is left to finish while the loop runs, and the
    caller is told it timed out. This loop outlives the call; the command's step loop does not,
    and its shutdown cancels a close still running then, as ``_within`` says."""
    from messagefoundry.__main__ import _log_late_close, _within

    finish = asyncio.Event()
    closed: list[bool] = []

    async def slow_close() -> None:
        await finish.wait()
        closed.append(True)

    with pytest.raises(TimeoutError):
        await _within(slow_close(), 0.01, _log_late_close)
    finish.set()
    for _ in range(10):
        await asyncio.sleep(0)
    assert closed == [True]


def test_a_secret_provider_this_shell_cannot_reach_costs_the_email_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round 2 of repair 3: the provider was resolved for every build, the webhook alone
    included, so one this shell cannot reach cost the webhook that needs no secret. It is resolved
    only for a build that names a secret reference."""
    from messagefoundry import __main__ as cli
    from messagefoundry.config import secretprovider
    from messagefoundry.config.settings import ServiceSettings

    def unreachable(*_a: object, **_k: object) -> None:
        raise SecretProviderError("synthetic unreachable provider at vault.example.invalid")

    monkeypatch.setattr(secretprovider, "resolve_secret_provider", unreachable)
    alerts = AlertsSettings(
        email_smtp_host="smtp.example.invalid",
        email_from="mefor@example.invalid",
        email_to=["ops@example.invalid"],
        email_password_secret="alerts/smtp",
        webhook_url="https://hooks.example.invalid/x",
        webhook_tls_revocation_attested=True,
        webhook_tls_revocation_attested_reason=_WEBHOOK_REVOCATION_REASON,
    )
    built = cli._offline_alert_notifier(ServiceSettings(alerts=alerts), None)
    assert built is not None
    assert [t.name for t in built._transports] == ["webhook"]
    err = capsys.readouterr().err
    assert "vault.example.invalid" not in err and "SecretProviderError" in err


def test_a_hop_check_that_raises_costs_the_email_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round 1 of repair 3: a relay CA check that raises, rather than refusing, cost the
    webhook too once the checks moved out of the build's retry. It costs the email only."""
    from messagefoundry import __main__ as cli
    from messagefoundry.config.settings import ServiceSettings

    def raising_check(_settings: object, *, what: str) -> bool:
        raise RuntimeError("synthetic anchor parse fault naming ca.example.invalid")

    monkeypatch.setattr(cli, "_offline_smtp_relay_ca_accepted", raising_check)
    alerts = AlertsSettings(
        email_smtp_host="smtp.example.invalid",
        email_from="mefor@example.invalid",
        email_to=["ops@example.invalid"],
        webhook_url="https://hooks.example.invalid/x",
        webhook_tls_revocation_attested=True,
        webhook_tls_revocation_attested_reason=_WEBHOOK_REVOCATION_REASON,
    )
    built = cli._offline_alert_notifier(ServiceSettings(alerts=alerts), None)
    assert built is not None
    assert [t.name for t in built._transports] == ["webhook"]
    err = capsys.readouterr().err
    assert "no alert email is sent" in err and "RuntimeError" in err
    assert "ca.example.invalid" not in err


def _smtp(*, use_tls: bool = True, verify: bool = True) -> AlertsSettings:
    """An [alerts] block with a relay configured, so the notifier can be built."""
    return AlertsSettings(
        email_smtp_host="smtp.example.invalid",
        email_from="mefor@example.invalid",
        email_use_tls=use_tls,
        email_tls_verify=verify,
    )


def test_the_offline_notifier_is_built_on_the_conditions_serve_uses() -> None:
    """``serve`` wires the notifier only with notices on, and an SMTP host and sender."""
    from messagefoundry.__main__ import _offline_security_notifier
    from messagefoundry.config.settings import ServiceSettings
    from messagefoundry.pipeline.security_notify import SecurityEventNotifier

    smtp = _smtp()
    assert _offline_security_notifier(ServiceSettings()) is None
    built = _offline_security_notifier(ServiceSettings(alerts=smtp))
    assert isinstance(built, SecurityEventNotifier)
    off = ServiceSettings(alerts=smtp, auth=AuthSettings(notify_security_events=False))
    assert _offline_security_notifier(off) is None


@pytest.mark.parametrize(
    ("use_tls", "verify"),
    [
        pytest.param(False, True, id="cleartext"),
        pytest.param(True, False, id="unverified"),
    ],
)
def test_the_offline_notifier_refuses_an_unauthenticated_hop_unless_acknowledged(
    use_tls: bool, verify: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    """The SMTP password must not cross a hop that authenticates no relay, which ``serve`` refuses
    on a PHI instance under enforce. This command refuses it everywhere unless acknowledged."""
    from messagefoundry.__main__ import _offline_security_notifier
    from messagefoundry.config.settings import SecuritySettings, ServiceSettings
    from messagefoundry.pipeline.security_notify import SecurityEventNotifier

    alerts = _smtp(use_tls=use_tls, verify=verify)
    assert _offline_security_notifier(ServiceSettings(alerts=alerts)) is None
    assert "does not authenticate the relay" in capsys.readouterr().err
    acked = ServiceSettings(
        alerts=alerts, security=SecuritySettings(allow_unverified_alert_smtp_tls=True)
    )
    assert isinstance(_offline_security_notifier(acked), SecurityEventNotifier)


def test_a_channel_that_fails_to_build_costs_the_notice_not_the_recovery(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Any build error is warned and yields no channel; it must not escape into the command."""
    from messagefoundry.__main__ import _offline_security_notifier
    from messagefoundry.config.settings import ServiceSettings

    def boom(*_a: object, **_k: object) -> None:
        raise ValueError("synthetic build failure")

    monkeypatch.setattr(
        "messagefoundry.pipeline.security_notify.security_notifier_from_settings", boom
    )
    assert _offline_security_notifier(ServiceSettings(alerts=_smtp())) is None
    assert "synthetic build failure" in capsys.readouterr().err


# --- ADR 0197 Amendment A, N-A (AC-A5): the first Administrator enrols TOTP at the terminal --------

#: The secret ``totp.generate_secret`` is pinned to in these tests, so the terminal stub can compute
#: the code the operator would read off the authenticator. Synthetic; not a secret.
_TERMINAL_SECRET = PROVISION_TOTP_SECRET


class _Terminal:
    """A console for the TOTP prompt: ``isatty`` True, ``readline`` answers the queued codes, and
    ``shown`` records what reached the console device (``_show_on_terminal``).

    An entry is a fixed string, or a callable that ``readline`` calls when the prompt asks. The
    callable form is how a LIVE code is queued: an operator reads the authenticator at the prompt,
    not before the command starts, and a code computed earlier belongs to whatever 30 s step that
    earlier moment fell in (BACKLOG #2556)."""

    def __init__(self, codes: Sequence[str | Callable[[], str]]) -> None:
        self._codes = list(codes)
        self.asked = 0
        self.shown: list[str] = []

    def show(self, text: str) -> None:
        self.shown.append(text)

    def fileno(self) -> int:
        # A stand-in stream names no device, as a replaced real stdin would not either.
        raise io.UnsupportedOperation("fileno")

    def isatty(self) -> bool:
        return True

    def readline(self) -> str:
        self.asked += 1
        if not self._codes:
            return ""
        entry = self._codes.pop(0)
        return (entry if isinstance(entry, str) else entry()) + "\n"


def _drive_the_real_prompt(
    monkeypatch: pytest.MonkeyPatch, codes: list[str] | None = None
) -> _Terminal:
    """Replace the suite-wide stub with the REAL ``_enrol_totp_at_terminal``, pin the generated
    secret so a correct code can be computed, and present a terminal that answers ``codes`` (one
    live code by default). ``getpass`` answers the two password prompts.

    The default code is computed WHEN THE PROMPT ASKS, through ``fresh_totp``. The CLI checks the
    code at its own ``time.time()`` with a skew of zero steps, so a code computed here, before the
    command ran its argument checks, its policy build and two password prompts, was refused
    whenever a step boundary fell in between. The prompt then asked again, found the queue empty,
    and the command stopped on "empty authenticator code" (BACKLOG #2556)."""
    import messagefoundry.__main__ as cli
    from messagefoundry.auth import totp

    real = cli._enrol_totp_at_terminal.__wrapped__  # type: ignore[attr-defined]
    monkeypatch.setattr(cli, "_enrol_totp_at_terminal", real)
    monkeypatch.setattr(totp, "generate_secret", lambda: _TERMINAL_SECRET)
    live: list[str | Callable[[], str]] = [lambda: fresh_totp(_TERMINAL_SECRET)]
    terminal = _Terminal(codes if codes is not None else live)
    monkeypatch.setattr(sys, "stdin", terminal)
    monkeypatch.setattr(cli, "_show_on_terminal", terminal.show)
    queued = [_PASSWORD, _PASSWORD]
    monkeypatch.setattr("getpass.getpass", lambda *_a, **_k: queued.pop(0))
    return terminal


def test_the_cli_enrols_totp_and_the_administrator_passes_a_live_lock_with_a_combined_sign_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """AC-A5: provision-admin under the shipped require_mfa leaves TOTP ON before the role, and the
    new Administrator has option E's way past: with the sign-in lock live, a combined sign-in works.
    The key and the recovery codes went to the console device once each, and to neither stream: not
    stdout, which carries the --json body, and not stderr, which a redirect can put in a log (CodeQL
    alert 228). RED against the stderr print this replaced."""
    from messagefoundry.auth import totp

    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    terminal = _drive_the_real_prompt(monkeypatch)
    db = tmp_path / "provision.db"
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
                "--json",
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    body = json.loads(captured.out.strip().splitlines()[-1])
    assert body["ok"] is True and body["totp_enrolled"] is True
    assert body["recovery_codes_shown"] is True
    streams = captured.out + captured.err
    assert _TERMINAL_SECRET not in streams
    # The key, the code prompt and the codes, in that order, all on the console device.
    assert len(terminal.shown) == 3, terminal.shown
    key_text, prompt_text, codes_text = terminal.shown
    assert _TERMINAL_SECRET in key_text and "otpauth://" in key_text
    assert prompt_text == "Authenticator code: "
    assert "Authenticator code" not in streams, "the prompt went to a stream"
    assert "Recovery codes" in codes_text
    codes = [
        line.strip()
        for line in codes_text.split("Recovery codes", 1)[1].splitlines()[1:]
        if line.startswith("  ") and line.strip()
    ]
    assert codes, codes_text
    assert not any(code in streams for code in codes)

    async def check() -> None:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        try:
            row = await store.get_user_by_username("site-admin")
            assert row is not None and row.totp_enabled and not row.password_generated
            assert Role.ADMINISTRATOR.value in await store.get_user_role_ids(row.id)
            assert await store.get_totp_secret(row.id) == totp.new_enrolment(_TERMINAL_SECRET)
            assert len(await store.get_recovery_code_hashes(row.id)) == len(codes)
            service = AuthService(store, AuthSettings(lockout_threshold=3, lockout_minutes=15))
            for _ in range(3):
                assert not (await service.login("site-admin", "a-wrong-guess-for-the-lock")).ok
            row = await store.get_user_by_username("site-admin")
            assert row is not None and row.locked_until is not None, "the sign-in lock is live"
            later = time.time() + 2 * totp.DEFAULT_PERIOD
            code = totp.totp(_TERMINAL_SECRET, now=later)
            monkeypatch.setattr(totp, "time", types.SimpleNamespace(time=lambda: later))
            out = await service.login("site-admin", _PASSWORD, totp_code=code)
            assert out.ok, out.error
        finally:
            await store.close()

    asyncio.run(check())


def test_the_default_prompt_code_is_computed_when_the_prompt_asks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The terminal stub answers with the code of the step the PROMPT falls in, not the step the
    helper was called in. The two differ whenever a 30 s boundary falls between them, and the CLI
    checks with no skew, so a code from the earlier step is refused (BACKLOG #2556).

    RED when: ``_drive_the_real_prompt`` computes its default code up front."""
    from messagefoundry.auth import totp
    from tests._totp_clock import pin_totp_clock

    set_up_at = 1_700_000_000.0
    asked_at = set_up_at + totp.DEFAULT_PERIOD
    stale = totp.totp(_TERMINAL_SECRET, now=set_up_at)
    live = totp.totp(_TERMINAL_SECRET, now=asked_at)
    assert stale != live, "the two pinned steps must give different codes for this to discriminate"
    pin_totp_clock(monkeypatch, set_up_at)
    terminal = _drive_the_real_prompt(monkeypatch)
    pin_totp_clock(monkeypatch, asked_at)
    assert terminal.readline().strip() == live


def test_a_wrong_code_at_the_prompt_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """N-A: the code is checked in memory before any store write. Five wrong codes stop the
    command, and the store is not even created."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    terminal = _drive_the_real_prompt(
        monkeypatch, ["000000", "111111", "222222", "333333", "444444"]
    )
    db = tmp_path / "provision.db"
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
            ]
        )
        != 0
    )
    assert terminal.asked == 5
    # No store exists yet, so the pre-check opened nothing (BACKLOG #5067).
    assert "nothing was written" in capsys.readouterr().err.lower()
    assert not db.exists()


def test_the_key_goes_to_the_console_device_and_nowhere_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """CodeQL alert 228: the real ``_show_on_terminal`` writes to the device
    ``_controlling_terminal_path`` names, here pointed at a file, and prints nothing to either
    stream."""
    import messagefoundry.__main__ as cli

    real = cli._show_on_terminal.__wrapped__  # type: ignore[attr-defined]
    device = tmp_path / "console"
    device.write_text("")  # a device exists before anything writes to it; open() never creates one
    monkeypatch.setattr(cli, "_controlling_terminal_path", lambda: str(device))
    real("  key: SYNTHETICKEY\n")
    assert device.read_text(encoding="utf-8") == "  key: SYNTHETICKEY\n"
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_with_no_console_the_key_is_not_shown_and_nothing_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """No console device to open: the command refuses before any store write, and the key does not
    fall back to a stream."""
    import messagefoundry.__main__ as cli

    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    real = cli._show_on_terminal.__wrapped__  # type: ignore[attr-defined]
    terminal = _drive_the_real_prompt(monkeypatch)
    monkeypatch.setattr(cli, "_show_on_terminal", real)
    missing = tmp_path / "no-such-dir" / "console"
    monkeypatch.setattr(cli, "_controlling_terminal_path", lambda: str(missing))
    db = tmp_path / "provision.db"
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
            ]
        )
        != 0
    )
    captured = capsys.readouterr()
    assert "could not open the console" in captured.err
    assert _TERMINAL_SECRET not in captured.out + captured.err
    assert terminal.asked == 0
    assert not db.exists()


def test_recovery_codes_that_cannot_be_shown_are_not_printed_instead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The console fails after the write, at the recovery codes: the command warns, still succeeds
    (the account is written and has its authenticator), prints no code to either stream, and says
    so in the --json body, for a caller that reads nothing else."""
    import messagefoundry.__main__ as cli

    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    terminal = _drive_the_real_prompt(monkeypatch)

    def show_the_key_only(text: str) -> None:
        if "Recovery codes" in text:
            raise OSError("synthetic console loss")
        terminal.show(text)

    monkeypatch.setattr(cli, "_show_on_terminal", show_the_key_only)
    db = tmp_path / "provision.db"
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
                "--json",
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert json.loads(captured.out.strip().splitlines()[-1])["recovery_codes_shown"] is False
    assert "recovery codes could not be shown" in captured.err
    assert "Recovery codes, shown once" not in captured.out + captured.err
    assert len(terminal.shown) == 2 and _TERMINAL_SECRET in terminal.shown[0]


def test_a_console_that_accepts_no_bytes_raises_rather_than_spins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stalled terminal can return 0 from write(2) without raising. The writer raises then, so
    the caller refuses or warns instead of looping forever."""
    import os

    import messagefoundry.__main__ as cli

    real = cli._show_on_terminal.__wrapped__  # type: ignore[attr-defined]
    device = tmp_path / "console"
    device.write_text("")
    monkeypatch.setattr(cli, "_controlling_terminal_path", lambda: str(device))
    monkeypatch.setattr(os, "write", lambda _fd, _data: 0)
    with pytest.raises(OSError, match="accepted no bytes"):
        real("  key: SYNTHETICKEY\n")


def test_no_totp_is_refused_while_mfa_is_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """N-A: --no-totp is refused under the shipped require_mfa, before the store is created."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    _tty(monkeypatch, _PASSWORD, _PASSWORD)
    db = tmp_path / "provision.db"
    rc = main(
        [
            "provision-admin",
            "--username",
            "site-admin",
            "--email",
            "ops@example.invalid",
            "--db",
            str(db),
            "--no-totp",
        ]
    )
    assert rc != 0
    assert "--no-totp is refused" in capsys.readouterr().err
    assert not db.exists()


async def test_the_service_refuses_no_totp_while_mfa_is_required_and_a_wrong_code() -> None:
    """The service holds both lines too, and writes nothing on either refusal."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        with pytest.raises(FirstAdministratorRefused, match="require_mfa"):
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
            )
        kw = provision_totp()
        kw["totp_code"] = "000000" if kw["totp_code"] != "000000" else "111111"
        with pytest.raises(FirstAdministratorRefused, match="nothing was written"):
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
                **kw,
            )
        assert await store.count_users() == 0
        # With the requirement off, the service provisions without TOTP.
        off = AuthService(store, AuthSettings(require_mfa=False))
        outcome = await off.provision_first_administrator(
            username="site-admin", password=_PASSWORD, notify_email=PROVISION_EMAIL, actor="test"
        )
        assert outcome.recovery_codes == ()
    finally:
        await store.close()


async def test_the_repair_branch_clears_the_earlier_holders_factors_and_sessions() -> None:
    """AC-A5, and the ADR 0183 defect it fixes: a roleless row somebody else held must not carry
    their TOTP, recovery codes, passkeys or a live session onto the new Administrator. Before this,
    a session they kept became an Administrator session when the role was written."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(require_mfa=False))
        await service.initialize()
        await store.create_user(
            user_id="earlier",
            username="site-admin",
            auth_provider="local",
            password_hash=None,
            must_change_password=True,
            password_generated=False,
            audits=(),
        )
        await store.set_password(
            "earlier",
            password_hash=await asyncio.to_thread(hash_password, "the-earlier-holders-passphrase"),
            must_change_password=False,
            password_generated=False,
            audits=(),  # a test's direct store write, not an audited flow: no row, as on main
        )
        staged_cell = await store.set_totp_secret(
            "earlier", secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        )
        assert await store.enable_totp(
            "earlier", expected_secret_cell=staged_cell, recovery_code_hashes=["h1", "h2"]
        )
        await store.add_webauthn_credential(
            WebAuthnCredential(
                credential_id_hash="earlier-passkey-hash",
                credential_id="earlier-passkey-id",
                user_id="earlier",
                rp_id="t",
                public_key="cose-public-key-b64url",
                sign_count=0,
                transports=None,
                device_type="multi_device",
                backed_up=True,
                label="theirs",
                aaguid=None,
                created_at=1.0,
            )
        )
        kept = await service.login("site-admin", "the-earlier-holders-passphrase")
        assert kept.ok and kept.token is not None
        # Vault BACKLOG #3849 B2: an address the earlier holder signed in from.
        await store.remember_login_address("earlier", "10.9.9.9", now=time.time())

        on = AuthService(store, AuthSettings())
        outcome = await on.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=PROVISION_EMAIL,
            actor="test",
            **provision_totp(),
        )
        assert outcome.repaired and outcome.recovery_codes
        # The earlier holder's session is gone: it never becomes an Administrator session.
        assert await on.identity_for_token(kept.token) is None
        assert await store.list_webauthn_credentials("earlier") == []
        row = await store.get_user("earlier")
        assert row is not None and row.totp_enabled
        assert await store.get_totp_secret("earlier") == totp.new_enrolment(PROVISION_TOTP_SECRET)
        assert "h1" not in await store.get_recovery_code_hashes("earlier")
        # B2: the earlier holder's known addresses are gone, down to the reset's marker row, so a
        # sign-in from one of them is judged first-seen. RED before #3849.
        assert await store.list_known_login_addresses("earlier", since=0.0) == [
            LOGIN_ADDRESS_RESET_MARKER
        ]
    finally:
        await store.close()


async def test_a_refused_takeover_leaves_the_holders_known_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vault BACKLOG #3849 B2, review round 1: the clear runs once the role is granted, so a run
    refused at the grant takes nothing over and must not reset the holder's record."""
    from messagefoundry.store.store import AdminGrant

    store = await MessageStore.open(":memory:")
    try:
        await _roleless_account(store, email=None)
        await store.remember_login_address("roleless", "10.9.9.9", now=time.time())
        service = AuthService(store, AuthSettings())

        async def refuse(*_a: object, **_k: object) -> AdminGrant:
            return AdminGrant.ADMIN_EXISTS

        monkeypatch.setattr(store, "grant_first_admin_unless_admin_exists", refuse)
        with pytest.raises(FirstAdministratorRefused, match="granted no role"):
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
                **provision_totp(),
            )
        assert await store.list_known_login_addresses("roleless", since=0.0) == ["10.9.9.9"]
    finally:
        await store.close()


async def test_a_re_run_in_the_same_step_is_not_blocked_by_the_rows_old_step_mark() -> None:
    """Review rounds 1 and 2. The row already spent this step (an interrupted earlier run, or an
    earlier holder signing in with a code of their own). The repair clears the row's factors, and
    since round 2 ``disable_totp`` forgets the old secret's step mark, so the operator's code for the
    same 30 seconds is accepted rather than refused -- an earlier holder cannot block the repair by
    spending each step first."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await store.create_user(
            user_id="half",
            username="site-admin",
            auth_provider="local",
            password_hash=None,
            must_change_password=True,
            password_generated=False,
            audits=(),
        )
        kw = provision_totp()
        from messagefoundry.auth import totp

        spent = totp.verify_totp_step(
            kw["totp_secret"], kw["totp_code"], now=kw["totp_code_read_at"]
        )
        assert spent is not None and await store.consume_totp_step("half", spent)
        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=PROVISION_EMAIL,
            actor="test",
            **kw,
        )
        assert outcome.repaired and outcome.recovery_codes
        row = await store.get_user("half")
        assert row is not None and row.totp_enabled
        assert Role.ADMINISTRATOR.value in await store.get_user_role_ids("half")
    finally:
        await store.close()


async def test_an_enable_that_matches_no_row_refuses_before_the_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #2224: ``enable_totp`` is conditional, so a factor clear landing between the staged
    secret and the enable (another run's repair branch) makes it match no row. The run must refuse
    before the role grant rather than grant the role over an account with TOTP off, and the
    roleless row it leaves must be one a re-run completes."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        real_enable = store.enable_totp

        async def cleared_then_enable(
            user_id: str,
            *,
            recovery_code_hashes: list[str],
            expected_secret_cell: str | None,
            now: float | None = None,
        ) -> bool:
            await store.disable_totp(user_id)
            return await real_enable(
                user_id,
                recovery_code_hashes=recovery_code_hashes,
                expected_secret_cell=expected_secret_cell,
                now=now,
            )

        monkeypatch.setattr(store, "enable_totp", cleared_then_enable)
        kw = provision_totp()
        with pytest.raises(FirstAdministratorRefused, match="changed while this command ran"):
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
                **kw,
            )
        row = await store.get_user_by_username("site-admin")
        assert row is not None and not row.totp_enabled
        assert not await store.get_user_role_ids(row.id)

        monkeypatch.setattr(store, "enable_totp", real_enable)
        outcome = await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=PROVISION_EMAIL,
            actor="test",
            **kw,
        )
        assert outcome.repaired and outcome.recovery_codes
        done = await store.get_user(row.id)
        assert done is not None and done.totp_enabled
        assert Role.ADMINISTRATOR.value in await store.get_user_role_ids(row.id)
    finally:
        await store.close()


async def test_a_re_stage_between_the_stage_and_the_enable_refuses_before_the_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3025: the enable is bound to the cell THIS run staged. Another run that stages its
    own secret in between makes the enable match no row, so the run refuses before the role and
    never turns on a secret it did not prove."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        real_enable = store.enable_totp
        other_seed = PROVISION_TOTP_SECRET[::-1]

        async def restaged_then_enable(user_id: str, **kw: object) -> bool:
            assert await store.set_totp_secret(user_id, secret=other_seed) is not None
            return await real_enable(user_id, **kw)  # type: ignore[arg-type]

        monkeypatch.setattr(store, "enable_totp", restaged_then_enable)
        with pytest.raises(FirstAdministratorRefused, match="changed while this command ran"):
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
                **provision_totp(),
            )
        row = await store.get_user_by_username("site-admin")
        assert row is not None and not row.totp_enabled
        assert await store.get_totp_secret(row.id) == other_seed
        assert not await store.get_user_role_ids(row.id)
    finally:
        await store.close()


async def test_a_stage_that_lands_after_another_runs_enable_refuses_before_the_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #3025: the stage is conditional on TOTP being off. Another run that enabled TOTP on
    the row first makes this run's stage write nothing, so it refuses before hashing any codes or
    granting the role, and the other run's enabled secret stands."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        real_stage = store.set_totp_secret
        other_seed = PROVISION_TOTP_SECRET[::-1]

        async def other_run_enabled_first(user_id: str, **kw: object) -> str | None:
            cell = await real_stage(user_id, secret=other_seed)
            assert await store.enable_totp(
                user_id, recovery_code_hashes=[], expected_secret_cell=cell
            )
            return await real_stage(user_id, **kw)  # type: ignore[arg-type]

        monkeypatch.setattr(store, "set_totp_secret", other_run_enabled_first)
        with pytest.raises(FirstAdministratorRefused, match="did not stage its authenticator"):
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="test",
                **provision_totp(),
            )
        row = await store.get_user_by_username("site-admin")
        assert row is not None and row.totp_enabled
        assert await store.get_totp_secret(row.id) == other_seed
        assert not await store.get_user_role_ids(row.id)
    finally:
        await store.close()


async def test_the_provisioning_codes_step_stays_spent_after_the_stage() -> None:
    """BACKLOG #3025 review: provision consumes its code's step BEFORE it stages the secret, so the
    stage must not reset the step high-water mark, or the code typed at the terminal would pass the
    first sign-in's second factor again (ASVS 6.5.1, BACKLOG #1021)."""
    from messagefoundry.auth import totp

    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        kw = provision_totp()
        await service.provision_first_administrator(
            username="site-admin",
            password=_PASSWORD,
            notify_email=PROVISION_EMAIL,
            actor="test",
            **kw,
        )
        row = await store.get_user_by_username("site-admin")
        assert row is not None and row.totp_enabled
        step = int(kw["totp_code_read_at"] // totp.DEFAULT_PERIOD)
        assert not await store.consume_totp_step(row.id, step)
    finally:
        await store.close()


async def test_a_sign_in_during_the_repair_does_not_survive_into_the_administrator_role() -> None:
    """Review round 2: the earlier holder's password works until the repair writes the new one. A
    session minted in that window must not outlive the repair, so the sessions are revoked again
    after the role is written."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(require_mfa=False))
        await service.initialize()
        await store.create_user(
            user_id="earlier",
            username="site-admin",
            auth_provider="local",
            password_hash=None,
            must_change_password=True,
            password_generated=False,
            audits=(),
        )
        await store.set_password(
            "earlier",
            password_hash=await asyncio.to_thread(hash_password, "the-earlier-holders-passphrase"),
            must_change_password=False,
            password_generated=False,
            audits=(),  # a test's direct store write, not an audited flow: no row, as on main
        )
        minted: list[str] = []
        real_set_password = store.set_password

        async def sign_in_just_before_the_new_password(*a: object, **k: object) -> bool:
            if not minted:
                out = await service.login("site-admin", "the-earlier-holders-passphrase")
                assert out.ok and out.token is not None
                minted.append(out.token)
            return await real_set_password(*a, **k)  # type: ignore[arg-type]

        store.set_password = sign_in_just_before_the_new_password  # type: ignore[method-assign]
        outcome = await service.provision_first_administrator(
            username="site-admin", password=_PASSWORD, notify_email=PROVISION_EMAIL, actor="test"
        )
        assert outcome.repaired and minted
        assert await service.identity_for_token(minted[0]) is None
    finally:
        await store.close()


def test_the_cli_refuses_a_username_it_would_not_complete_before_any_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round 2: an account that holds roles is refused before the password prompt and before
    an authenticator key is shown for it."""
    monkeypatch.chdir(tmp_path)
    key = _key_in_this_shell(monkeypatch)
    db = tmp_path / "provision.db"

    async def seed() -> None:
        cipher = make_cipher(key)
        store = await MessageStore.open(db, cipher=cipher, audit_mac_key=cipher.audit_mac_key())
        try:
            svc = AuthService(store, AuthSettings())
            await svc.initialize()
            await store.create_user(
                user_id="bob",
                username="bob",
                auth_provider="local",
                password_hash="h",
                password_generated=False,
                audits=(),
            )
            await store.set_user_roles("bob", [Role.VIEWER.value], assigned_by="test", audits=())
        finally:
            await store.close()

    asyncio.run(seed())
    _no_prompt(monkeypatch)
    import messagefoundry.__main__ as cli

    def no_enrolment(**_k: object) -> tuple[str, str, float]:
        raise AssertionError("an authenticator key was shown for an account the store refuses")

    monkeypatch.setattr(cli, "_enrol_totp_at_terminal", no_enrolment)
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "bob",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
            ]
        )
        != 0
    )
    assert "holds roles" in capsys.readouterr().err


class _FakeStdin:
    """A stdin that names descriptor 0, for the POSIX console fallback."""

    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return 0


def _no_controlling_terminal(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int]]:
    """POSIX with no controlling terminal (``setsid``): /dev/tty refuses with ENXIO. Returns the
    record of every path the writer then tries to open."""
    import errno
    import os

    opened: list[tuple[str, int]] = []

    def fake_open(path: str, flags: int, *_a: object) -> int:
        opened.append((path, flags))
        if path == "/dev/tty":
            raise OSError(errno.ENXIO, "No such device or address")
        if path == "/dev/pts/9":
            raise PermissionError(errno.EACCES, "the operator's tty")
        raise AssertionError(f"unexpected open {path}")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "stdin", _FakeStdin())
    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "isatty", lambda fd: fd == 0)
    return opened


def test_without_a_controlling_terminal_the_writer_duplicates_stdin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``su <user> -c``: /dev/tty gives ENXIO and the operator's pts refuses the target user by path,
    so the writer duplicates the inherited stdin descriptor, which is already open to that tty."""
    import os

    import messagefoundry.__main__ as cli

    opened = _no_controlling_terminal(monkeypatch)
    monkeypatch.setattr(os, "ttyname", lambda fd: "/dev/pts/9", raising=False)
    monkeypatch.setattr(os, "dup", lambda fd: 4242 if fd == 0 else -1)
    assert cli._open_terminal() == 4242
    assert [p for p, _ in opened] == ["/dev/tty", "/dev/pts/9"]


def test_the_writer_prefers_reopening_stdin_tty_by_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """When the tty CAN be opened by name (same user), a fresh write-only descriptor is used rather
    than stdin's own, which may be read-only or non-blocking."""
    import os

    import messagefoundry.__main__ as cli

    opened = _no_controlling_terminal(monkeypatch)
    real_open = os.open  # already the fake; wrap it so /dev/pts/5 opens

    def open_same_user_tty(path: str, flags: int, *a: int) -> int:
        if path == "/dev/pts/5":
            opened.append((path, flags))
            return 777
        return real_open(path, flags, *a)

    monkeypatch.setattr(os, "open", open_same_user_tty)
    monkeypatch.setattr(os, "ttyname", lambda fd: "/dev/pts/5", raising=False)
    monkeypatch.setattr(os, "dup", lambda fd: pytest.fail("dup used although the path opened"))
    assert cli._open_terminal() == 777
    assert opened[-1] == ("/dev/pts/5", os.O_WRONLY)


def test_a_console_lost_at_the_code_prompt_refuses_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The key is shown, then the console goes away at the prompt: a refusal, and no store."""
    import messagefoundry.__main__ as cli

    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    terminal = _drive_the_real_prompt(monkeypatch)

    def lose_it_at_the_prompt(text: str) -> None:
        if text.startswith("Authenticator code"):
            raise OSError("synthetic console loss")
        terminal.show(text)

    monkeypatch.setattr(cli, "_show_on_terminal", lose_it_at_the_prompt)
    db = tmp_path / "provision.db"
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(db),
            ]
        )
        != 0
    )
    err = capsys.readouterr().err
    assert "console went away" in err and "nothing was written" in err.lower()
    assert terminal.asked == 0
    assert not db.exists()


def test_the_last_wrong_code_is_not_told_to_try_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Five wrong codes: four retry messages, never a fifth, since no attempt is left after it."""
    monkeypatch.chdir(tmp_path)
    _key_in_this_shell(monkeypatch)
    terminal = _drive_the_real_prompt(
        monkeypatch, ["000000", "111111", "222222", "333333", "444444"]
    )
    assert (
        main(
            [
                "provision-admin",
                "--username",
                "site-admin",
                "--email",
                "ops@example.invalid",
                "--db",
                str(tmp_path / "p.db"),
            ]
        )
        != 0
    )
    assert sum("did not match" in text for text in terminal.shown) == 4


# --- vault BACKLOG #3113 item 1: the run that loses an enrolment race --------------------------

#: A second synthetic base32 secret, so the two runs show different entries. Two symbols on
#: purpose, for the reason ``_PASSWORD`` above is low-entropy: it must not look like a secret.
_OTHER_TOTP_SECRET = "ABABABABABABABABABABABABABABABAB"


async def test_the_run_that_loses_an_enrolment_race_is_told_to_remove_its_dead_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two runs repair one roleless row. The second stages its secret after the first, and both
    reach their enables in a fixed order, the first run's first. That is the re-stage race of
    vault BACKLOG #3025. Since #3025 each enable is bound to the cell its own run staged, so the
    first run's enable is refused and the second run turns on its OWN secret, the one it showed.
    So the refused run's entry is dead, and its words tell its operator to remove it (vault
    BACKLOG #3113 item 1 had them say keep it, for the race #3025 closed). The waits are bounded,
    so a run that refuses before its enable fails the test rather than hanging it."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings())
        await service.initialize()
        await _roleless_account(store, email=None)
        first = provision_totp()
        second = provision_totp(_OTHER_TOTP_SECRET)
        real_enable = store.enable_totp
        second_at_enable = asyncio.Event()
        first_enabled = asyncio.Event()
        run: ContextVar[str] = ContextVar("run", default="first")
        tasks: list[asyncio.Task[ProvisionedAdministrator]] = []

        async def run_second() -> ProvisionedAdministrator:
            run.set("second")
            return await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="second",
                **second,
            )

        async def racing_enable(
            user_id: str,
            *,
            recovery_code_hashes: list[str],
            expected_secret_cell: str | None,
            now: float | None = None,
        ) -> bool:
            if run.get() == "first":
                # The first run has staged its secret. The second run now stages its own over it,
                # and stops at its own enable.
                tasks.append(asyncio.create_task(run_second()))
                await asyncio.wait_for(second_at_enable.wait(), timeout=10)
                try:
                    return await real_enable(
                        user_id,
                        recovery_code_hashes=recovery_code_hashes,
                        expected_secret_cell=expected_secret_cell,
                        now=now,
                    )
                finally:
                    first_enabled.set()
            second_at_enable.set()
            await asyncio.wait_for(first_enabled.wait(), timeout=10)
            return await real_enable(
                user_id,
                recovery_code_hashes=recovery_code_hashes,
                expected_secret_cell=expected_secret_cell,
                now=now,
            )

        monkeypatch.setattr(store, "enable_totp", racing_enable)
        with pytest.raises(FirstAdministratorRefused) as lost:
            await service.provision_first_administrator(
                username="site-admin",
                password=_PASSWORD,
                notify_email=PROVISION_EMAIL,
                actor="first",
                **first,
            )
        won = await tasks[0]
        assert won.repaired
        # The #3025 invariant, measured: the secret turned on is the one the winning run showed.
        row = await store.get_user("roleless")
        assert row is not None and row.totp_enabled
        assert await store.get_totp_secret("roleless") == totp.new_enrolment(_OTHER_TOTP_SECRET)
        message = str(lost.value)
        assert "did not turn TOTP on and granted no role" in message
        assert "remove the authenticator entry it showed" in message
    finally:
        # A failure above must not leave the second run running against a closed store.
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await store.close()
