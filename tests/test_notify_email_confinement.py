# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #1139 (ASVS 6.3.7): an account with no notification address sets one before anything else.

The notifier drops a notice for an account with no ``notify_email``, so such an account is told
nothing out of band about a change to its authentication details. At least three paths give birth
to one. This file drives the three known ones to the confinement, the way out of it, and the two
conditions that keep the confinement from doing harm: it applies only while a notice channel is wired, and it never lets a
session that still owes its second factor choose the address.
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from _totp_clock import pin_totp_clock
from starlette.datastructures import Headers

from messagefoundry.api import create_app
from messagefoundry.api.security import NOTIFY_EMAIL_REQUIRED_DETAIL, authorize_ws
from messagefoundry.auth import Permission, Role, totp
from messagefoundry.auth.identity import ALL_CHANNELS
from messagefoundry.auth.ldap import AdPrincipal
from messagefoundry.auth.notifications import (
    ACCOUNT_CREATED,
    EMAIL_CHANGED,
    NOTIFY_EMAIL_SET,
    SecurityEvent,
)
from messagefoundry.auth.service import AuthService, InvalidNotifyEmail, NotifyEmailAlreadySet
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.store import AuditAppend, MessageStore
from tests._admin_account import create_local_user_chosen, forget_addresses, provision_totp
from tests.test_operator_audit_required import signature_problem

PW = "a-strong-test-passphrase"
ADDRESS = "ops@example.org"


class _FakeNotifier:
    """Captures events instead of mailing them. Its presence is what "a channel is wired" means."""

    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    async def notify(self, event: SecurityEvent) -> bool:
        self.events.append(event)
        return True


def _no_mfa(**overrides: Any) -> AuthSettings:
    return AuthSettings(
        admin_write_min_interval_seconds=0,
        require_mfa=False,
        login_rate_limit_enabled=False,
        **overrides,
    )


async def _add_local(service: AuthService, username: str, *, email: str | None = None) -> str:
    """An onboarded local Administrator: the create path, with the forced rotation cleared."""
    user_id = await create_local_user_chosen(
        service,
        username=username,
        password=PW,
        display_name=None,
        email=email,
        roles=[Role.ADMINISTRATOR.value],
        actor="test",
    )
    user = await service.store.get_user(user_id)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        user_id,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )
    await service.set_channel_scope(user_id, [ALL_CHANNELS], actor="test")
    return user_id


async def _flag_after_login(service: AuthService, username: str, password: str = PW) -> bool:
    out = await service.login(username, password)
    assert out.ok and out.identity is not None and out.token is not None
    # Read it back through the token too, which is what every gate resolves.
    resolved = await service.identity_for_token(out.token)
    assert resolved is not None
    assert resolved.must_set_notify_email is out.identity.must_set_notify_email
    return resolved.must_set_notify_email


# --- the three birth paths -------------------------------------------------------------------------
# There were four. The fourth, the first-run bootstrap administrator, was retired by ADR 0183
# Amendment A, Wave 2 (BACKLOG #1136), and its test went with it. The first administrator of an
# install now comes from `provision-admin`. That command requires `--email` since BACKLOG #1138,
# and the service method below does too since #3391, so its no-address arm is gone. An
# Administrator with no address is still reachable, from a directory account granted the role or a
# store an earlier build wrote, and is still confined, which is what this pins.


async def test_a_local_account_created_without_an_address_is_confined_and_one_with_is_not() -> None:
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, _no_mfa(), security_notifier=_FakeNotifier())
        await service.initialize()
        await _add_local(service, "bare")
        await _add_local(service, "addressed", email=ADDRESS)
        assert await _flag_after_login(service, "bare") is True
        assert await _flag_after_login(service, "addressed") is False
    finally:
        await store.close()


async def test_a_provisioned_administrator_that_loses_its_address_is_confined() -> None:
    """The control arm is the service's own output, which always carries an address now; the other
    arm clears it, the state a store an earlier build wrote can hold."""
    for forget, expected in ((False, False), (True, True)):
        store = await MessageStore.open(":memory:")
        try:
            service = AuthService(store, _no_mfa(), security_notifier=_FakeNotifier())
            outcome = await service.provision_first_administrator(
                username="first",
                password=PW,
                notify_email=ADDRESS,
                actor="cli:test",
                **provision_totp(),
            )
            if forget:
                await forget_addresses(store, outcome.user_id)
            assert await _flag_after_login(service, "first") is expected
        finally:
            await store.close()


async def test_a_directory_account_whose_directory_returns_no_mail_is_confined() -> None:
    store = await MessageStore.open(":memory:")
    try:
        settings = AuthSettings(
            require_mfa=False,
            ad_enabled=True,
            ad_server="ldaps://x",
            ad_user_search_base="DC=x",
            ad_bind_dn="CN=svc,DC=x",
            ad_bind_password="x",
        )
        service = AuthService(store, settings, security_notifier=_FakeNotifier())
        await service.initialize()
        for name, mail, expected in (("nomail", None, True), ("withmail", ADDRESS, False)):
            principal = AdPrincipal(
                username=name,
                display_name=name,
                email=mail,
                dn=f"CN={name},DC=x",
                groups=frozenset(),
                directory_object_id=str(uuid.uuid5(uuid.NAMESPACE_URL, name)),
            )
            # The shared completion tail that simple bind, Kerberos and OIDC all reach; its create
            # branch is `_upsert_ad_user` meeting a principal it has not seen.
            out = await service._complete_ad_login(principal, None, mfa_verified=True)
            assert out.ok and out.identity is not None
            assert out.identity.must_set_notify_email is expected, name
            # And on every later request, which resolves the token rather than reusing the login's.
            resolved = await service.identity_for_token(out.token)
            assert resolved is not None and resolved.must_set_notify_email is expected, name
    finally:
        await store.close()


# BACKLOG #2014. A directory `mail` the address form would refuse to suggest. The first puts a
# Cyrillic small a (U+0430) in place of the Latin `a` in `admin@example.org`; the second is the same
# trick in its ASCII Punycode form; the third is not one mailbox at all.
_UNADOPTABLE_DIRECTORY_MAIL = (
    ("cyrillic", "\u0430dmin@example.org"),
    ("punycode", "admin@xn--exmple-cua.com"),
    ("noshape", "not an address"),
)


def _ad_service(store: MessageStore, notifier: _FakeNotifier | None = None) -> AuthService:
    settings = AuthSettings(
        require_mfa=False,
        ad_enabled=True,
        ad_server="ldaps://x",
        ad_user_search_base="DC=x",
        ad_bind_dn="CN=svc,DC=x",
        ad_bind_password="x",
    )
    return AuthService(store, settings, security_notifier=notifier or _FakeNotifier())


def _directory_principal(name: str, mail: str | None) -> AdPrincipal:
    return AdPrincipal(
        username=name,
        display_name=name,
        email=mail,
        dn=f"CN={name},DC=x",
        groups=frozenset(),
        directory_object_id=str(uuid.uuid5(uuid.NAMESPACE_URL, name)),
    )


async def test_a_directory_mail_the_form_would_not_suggest_is_not_adopted_at_birth(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Someone who can write `mail` but cannot sign in must not choose where notices go (#2014)."""
    # Every engine logger. Not the root: aiosqlite logs bound SQL parameters at DEBUG itself.
    caplog.set_level(logging.DEBUG, logger="messagefoundry")
    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        for name, mail in _UNADOPTABLE_DIRECTORY_MAIL:
            # The same test the address form's suggestion applies; this row is only honest while
            # that test refuses the input.
            assert AuthService.suggested_notify_email(mail) is None, name
            out = await service._complete_ad_login(
                _directory_principal(name, mail), None, mfa_verified=True
            )
            assert out.ok and out.identity is not None, name
            user = await store.get_user_by_username(name)
            assert user is not None, name
            assert user.notify_email is None, name
            # The profile mirror still carries what the directory said. Only the engine-owned
            # notification target refuses it.
            assert user.email == mail, name
            # So the holder is confined and chooses an address, as with no `mail` at all.
            assert out.identity.must_set_notify_email is True, name
            rows = await store.list_audit(action="auth.ad_notify_email_not_adopted", actor=name)
            assert len(rows) == 1, name
            # The row says an address was refused, never which one. Compared whole, because a
            # substring test cannot see a non-ASCII address that JSON wrote as an escape.
            assert json.loads(rows[0]["detail"]) == {"user_id": user.id, "source": "directory"}
        # Nor does any engine log line, at any level.
        for _name, mail in _UNADOPTABLE_DIRECTORY_MAIL:
            assert mail not in caplog.text
        assert "created without a notification address" in caplog.text
    finally:
        await store.close()


async def test_a_plain_directory_mail_is_still_adopted_at_birth() -> None:
    """The control for the test above: a plain ASCII address is seeded, confines nothing, and
    records no refusal."""
    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        mail = "admin@example.com"
        out = await service._complete_ad_login(
            _directory_principal("plain", f"  {mail} "), None, mfa_verified=True
        )
        assert out.ok and out.identity is not None
        user = await store.get_user_by_username("plain")
        assert user is not None and user.notify_email == mail
        assert out.identity.must_set_notify_email is False
        assert await store.list_audit(action="auth.ad_notify_email_not_adopted") == []
    finally:
        await store.close()


# BACKLOG #2100. The address the directory later corrects to. A refused mirror must not learn it.
_CORRECTED = "holder@example.org"


@pytest.mark.parametrize(
    ("name", "refused"),
    _UNADOPTABLE_DIRECTORY_MAIL,
    ids=[n for n, _ in _UNADOPTABLE_DIRECTORY_MAIL],
)
@pytest.mark.parametrize("how", ["refused_at_birth", "filled_later"])
async def test_a_repoint_is_not_announced_to_a_mirror_the_birth_test_refuses(
    name: str, refused: str, how: str
) -> None:
    """A repoint is announced to the prior holder, and a refused mirror is no holder (#2100).

    At least two ways put a refused value in the mirror of an account with no notification
    address. The birth refuses it (#2014), or the account is born with no `mail` and the directory
    supplies one later, which nothing checks. Either way the notice would reach whoever planted the
    value, carrying the corrected address in ``new_email``. It goes to the new value instead."""
    store = await MessageStore.open(":memory:")
    try:
        notifier = _FakeNotifier()
        service = _ad_service(store, notifier)
        await service.initialize()
        steps = [None, refused, _CORRECTED] if how == "filled_later" else [refused, _CORRECTED]
        for mail in steps:
            out = await service._complete_ad_login(
                _directory_principal(name, mail), None, mfa_verified=True
            )
            assert out.ok, (how, mail)
        user = await store.get_user_by_username(name)
        # The precondition: no engine-owned address, and the corrected value now in the mirror.
        assert user is not None and user.notify_email is None and user.email == _CORRECTED
        # In `filled_later` the refused value is told once about ITSELF when it arrives, which is
        # the pre-existing first-address rule. What must never reach it is the corrected address.
        assert [
            e for e in notifier.events if e.email == refused and _CORRECTED in repr(e.detail)
        ] == []
        changed = [e for e in notifier.events if e.event_type == EMAIL_CHANGED]
        assert changed and changed[-1].email == _CORRECTED
        assert changed[-1].detail == {"new_email": _CORRECTED, "source": "directory"}
    finally:
        await store.close()


async def test_a_repoint_is_still_announced_to_a_mirror_the_birth_test_would_adopt() -> None:
    """The control for the test above. An account born with no `mail` that later took a plain one
    from the directory has that value only in the mirror. Its next repoint still tells it."""
    store = await MessageStore.open(":memory:")
    try:
        notifier = _FakeNotifier()
        service = _ad_service(store, notifier)
        await service.initialize()
        for mail in (None, "first@example.org", _CORRECTED):
            out = await service._complete_ad_login(
                _directory_principal("plainmirror", mail), None, mfa_verified=True
            )
            assert out.ok, mail
        user = await store.get_user_by_username("plainmirror")
        assert user is not None and user.notify_email is None
        changed = [e for e in notifier.events if e.event_type == EMAIL_CHANGED]
        assert changed[-1].email == "first@example.org"
        assert changed[-1].detail["new_email"] == _CORRECTED
    finally:
        await store.close()


def _refuse_audit_appends(store: Any, *, after: int = 0) -> None:
    """Make audit appends on ``store`` raise once ``after`` more have run (BACKLOG #2100, #2221).

    Any backend. Each append reads the chain key once, so the hook counts appends."""
    allowed = [after]
    key = store._audit_append_mac

    def _refuse() -> Any:
        if allowed[0] > 0:
            allowed[0] -= 1
            return key()
        raise RuntimeError("audit append refused")

    store._audit_append_mac = _refuse


async def test_a_refused_birth_and_its_audit_row_roll_back_together() -> None:
    """BACKLOG #2100. The not-adopted row commits with the INSERT, so no crash can keep one and
    lose the other. Driven by refusing the audit append: before #2100 the account survived it.
    The birth's row comes first (BACKLOG #6589), so the second append, the not-adopted row's, is
    the one refused: the count below proves the refusal reached it, and the birth row the first
    append wrote must have rolled back with the account."""
    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        _refuse_audit_appends(store, after=1)
        refusing = store._audit_append_mac
        appends = [0]

        def counted() -> Any:
            appends[0] += 1
            return refusing()

        store._audit_append_mac = counted  # type: ignore[method-assign]
        with pytest.raises(RuntimeError, match="audit append refused"):
            await service._create_directory_row(
                _directory_principal("torn", _UNADOPTABLE_DIRECTORY_MAIL[0][1]),
                client=None,
                birth=lambda _new_id: AuditAppend("auth.ad_user_created", actor="torn"),
            )
        # Two appends: the birth's, allowed, then the not-adopted row's, refused.
        assert appends[0] == 2
        assert await store.get_user_by_username("torn") is None
        assert await store.list_audit(action="auth.ad_user_created") == []
        # Not vacuous with the count above: a not-adopted row committed on its own, before the
        # INSERT, would take the allowed append and survive here (BACKLOG #2100).
        assert await store.list_audit(action="auth.ad_notify_email_not_adopted") == []
    finally:
        await store.close()


async def test_the_directory_birth_requires_its_row() -> None:
    """BACKLOG #6589: ``_create_directory_row`` takes ``birth`` keyword-only, not ``None``, with no
    default, so each caller states the row that records a birth; a ``birth`` that builds no row is
    refused before anything is written."""
    assert signature_problem(AuthService, "_create_directory_row", "birth") is None
    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        with pytest.raises(TypeError, match="BACKLOG #6589"):
            await service._create_directory_row(
                _directory_principal("empty", "empty@example.org"),
                client=None,
                birth=lambda _new_id: None,  # type: ignore[arg-type,return-value]
            )
        assert await store.get_user_by_username("empty") is None
    finally:
        await store.close()


async def test_a_sign_in_birth_commits_its_own_audit_row() -> None:
    """BACKLOG #6589. A directory sign-in that creates the row records the birth as
    ``auth.ad_user_created``, in the INSERT's transaction: with the append refused, neither the row
    nor the account lands. Control: with the append working, both land, and a second sign-in, which
    finds the row, records no second birth."""
    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        _refuse_audit_appends(store)
        with pytest.raises(RuntimeError, match="audit append refused"):
            await service._upsert_ad_user(
                _directory_principal("born", "born@example.org"), by_name=None, federated=False
            )
        assert await store.get_user_by_username("born") is None
        assert await store.list_audit(action="auth.ad_user_created") == []
    finally:
        await store.close()

    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        for _ in range(2):
            out = await service._complete_ad_login(
                _directory_principal("born", "born@example.org"), None, mfa_verified=True
            )
            assert out.ok
        [row] = await store.list_audit(action="auth.ad_user_created")
        user = await store.get_user_by_username("born")
        assert user is not None
        assert row["actor"] == "born"
        assert json.loads(row["detail"]) == {
            "user_id": user.id,
            "username": "born",
            "provider": "ad",
            "federated": False,
        }
    finally:
        await store.close()


async def test_a_directory_repoint_and_its_audit_row_commit_together() -> None:
    """BACKLOG #2221. The ``auth.ad_profile_email_changed`` row commits in the UPDATE's transaction.

    A refused append now leaves the old address standing. Before #2221 the UPDATE had already
    committed, so the account kept the new address with no record of the change. The upsert is
    called directly, so the profile write is the first thing to append a row and nothing earlier
    on the sign-in path can be what raised."""
    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        out = await service._complete_ad_login(
            _directory_principal("repoint", "first@example.org"), None, mfa_verified=True
        )
        assert out.ok
        before = await service._load_user_by_username("repoint")  # checked (#2592)
        assert before is not None and before.email == "first@example.org"

        _refuse_audit_appends(store)
        with pytest.raises(RuntimeError, match="audit append refused"):
            await service._upsert_ad_user(
                _directory_principal("repoint", _CORRECTED), by_name=before, federated=False
            )
        after = await store.get_user_by_username("repoint")
        assert after is not None and after.email == "first@example.org"
        assert await store.list_audit(action="auth.ad_profile_email_changed") == []
    finally:
        await store.close()


async def test_a_directory_repoint_still_writes_its_row_with_the_change() -> None:
    """The control for the test above: with the append working, both the address and the row land,
    and a sign-in that changes nothing writes no row."""
    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        for mail in ("first@example.org", _CORRECTED, _CORRECTED):
            out = await service._complete_ad_login(
                _directory_principal("repoint", mail), None, mfa_verified=True
            )
            assert out.ok, mail
        user = await store.get_user_by_username("repoint")
        assert user is not None and user.email == _CORRECTED
        [row] = await store.list_audit(action="auth.ad_profile_email_changed")
        assert row["actor"] == "repoint"
        assert json.loads(row["detail"]) == {"user_id": user.id, "source": "directory"}
        ok, message = await store.verify_audit_chain()
        assert ok, message
    finally:
        await store.close()


class _ResolvingDirectory:
    """The one LDAP call an administrator's directory create makes: a lookup by name."""

    def __init__(self, principal: AdPrincipal) -> None:
        self._principal = principal

    def resolve_principal(self, username: str, *, object_id: str | None = None) -> AdPrincipal:
        return self._principal


async def test_an_administrator_directory_create_and_its_row_commit_together() -> None:
    """BACKLOG #2221. The administrator's ``user.created`` row commits in the INSERT's transaction.

    A refused append now takes the account with it. Before #2221 the account had already
    committed, so it stood with no record of who created it."""
    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        service._ldap = _ResolvingDirectory(  # type: ignore[assignment]
            _directory_principal("made", "made@example.org")
        )
        _refuse_audit_appends(store)
        with pytest.raises(RuntimeError, match="audit append refused"):
            await service.create_directory_account("made", actor="admin")
        assert await store.get_user_by_username("made") is None
        assert await store.list_audit(action="user.created") == []
    finally:
        await store.close()


@pytest.mark.parametrize("mail", ["made@example.org", _UNADOPTABLE_DIRECTORY_MAIL[0][1]])
async def test_an_administrator_directory_create_writes_its_rows_with_the_insert(
    mail: str,
) -> None:
    """The control for the test above. The account and its ``user.created`` row both land. When
    the directory's ``mail`` is not adopted, the not-adopted row lands too, after it (BACKLOG
    #6589), in the same transaction, and the chain verifies over both."""
    store = await MessageStore.open(":memory:")
    try:
        service = _ad_service(store)
        await service.initialize()
        service._ldap = _ResolvingDirectory(  # type: ignore[assignment]
            _directory_principal("made", mail)
        )
        adopted = AuthService.suggested_notify_email(mail) is not None
        user_id = await service.create_directory_account(
            "made", actor="admin", notify_email=None if adopted else ADDRESS
        )
        assert await store.get_user(user_id) is not None
        rows = [
            r
            for r in await store.list_audit(actor="admin")
            if r["action"] in ("user.created", "auth.ad_notify_email_not_adopted")
        ]
        expected = (
            ["user.created"] if adopted else ["user.created", "auth.ad_notify_email_not_adopted"]
        )
        assert [r["action"] for r in sorted(rows, key=lambda r: r["seq"])] == expected
        ok, message = await store.verify_audit_chain()
        assert ok, message
    finally:
        await store.close()


async def test_an_administrator_typed_address_is_still_seeded_as_typed() -> None:
    """#2014 narrows the DIRECTORY birth only. An administrator who types an address at creation is
    a different party making a decision, and that path is unchanged."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, _no_mfa(), security_notifier=_FakeNotifier())
        await service.initialize()
        # The punycode entry, not the Cyrillic one: since vault BACKLOG #2870 a typed address must
        # also pass the alert sender's RCPT TO rule, which refuses a non-ASCII local part.
        typed = _UNADOPTABLE_DIRECTORY_MAIL[1][1]
        user_id = await _add_local(service, "typed", email=typed)
        user = await store.get_user(user_id)
        assert user is not None and user.notify_email == typed
        assert await store.list_audit(action="auth.ad_notify_email_not_adopted") == []
    finally:
        await store.close()


# --- the conditions -------------------------------------------------------------------------------


async def test_no_account_is_confined_while_no_notice_channel_is_wired() -> None:
    """A site with no mail relay notifies nobody, so the confinement would lock it out for nothing."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, _no_mfa())  # no security_notifier
        await service.initialize()
        await _add_local(service, "bare")
        assert await _flag_after_login(service, "bare") is False
    finally:
        await store.close()


async def test_filling_the_address_ends_it_audits_and_notifies_the_new_address() -> None:
    store = await MessageStore.open(":memory:")
    try:
        notifier = _FakeNotifier()
        service = AuthService(store, _no_mfa(), security_notifier=notifier)
        await service.initialize()
        await _add_local(service, "bare")
        out = await service.login("bare", PW)
        assert out.identity is not None and out.identity.must_set_notify_email is True

        # Blank, not a mailbox at all, two mailboxes, and a display name: each refused, nothing
        # written. The comma list would fan every later notice out to both addresses.
        for bad in ("   ", "x", "a@b.org, c@d.org", "Ops <a@b.org>", "a b@c.org", "a@localhost"):
            with pytest.raises(ValueError):
                await service.fill_own_notify_email(out.identity, bad)
        user = await store.get_user(out.identity.user_id)
        assert user is not None and user.notify_email is None
        assert await service.fill_own_notify_email(out.identity, f"  {ADDRESS} ") is True
        assert await _flag_after_login(service, "bare") is False
        user = await store.get_user(out.identity.user_id)
        assert user is not None and user.notify_email == ADDRESS

        sent = [e for e in notifier.events if e.event_type == NOTIFY_EMAIL_SET]
        assert len(sent) == 1 and sent[0].email == ADDRESS and sent[0].username == "bare"
        rows = [a for a in await store.list_audit() if a["action"] == "auth.notify_email_set"]
        # Actor is the holder, so the row reaches their own /me/security-events feed; no address in it.
        assert len(rows) == 1 and rows[0]["actor"] == "bare"
        assert ADDRESS not in (rows[0]["detail"] or "")

        # Re-sending the same address writes nothing; a different one is refused, never a repoint.
        assert await service.fill_own_notify_email(out.identity, ADDRESS) is False
        with pytest.raises(NotifyEmailAlreadySet):
            await service.fill_own_notify_email(out.identity, "other@example.org")
        user = await store.get_user(out.identity.user_id)
        assert user is not None and user.notify_email == ADDRESS
        assert len([e for e in notifier.events if e.event_type == NOTIFY_EMAIL_SET]) == 1
    finally:
        await store.close()


# --- the API gate ---------------------------------------------------------------------------------


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "notify_confine.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


def _client(engine: Engine, service: AuthService) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=create_app(engine, auth=service), client=("127.0.0.1", 123))
    return httpx.AsyncClient(transport=transport, base_url="http://t")


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _login(c: httpx.AsyncClient, username: str) -> dict[str, Any]:
    r = await c.post("/auth/login", json={"username": username, "password": PW})
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


def _rotated(response: httpx.Response, token: str) -> str:
    if response.status_code != 200:
        return token
    fresh = response.json().get("token")
    assert isinstance(fresh, str) and fresh
    return fresh


async def test_the_api_confines_a_session_until_it_sets_an_address(engine: Engine) -> None:
    service = AuthService(engine.store, _no_mfa(), security_notifier=_FakeNotifier())
    await service.initialize()
    await _add_local(service, "bare")
    async with _client(engine, service) as c:
        tok = (await _login(c, "bare"))["token"]

        refused = await c.get("/users", headers=_auth(tok))
        assert refused.status_code == 403
        assert refused.json()["detail"] == NOTIFY_EMAIL_REQUIRED_DETAIL
        assert refused.headers.get("X-Notify-Email-Required") == "1"
        # The way out and the harmless self-service reads stay reachable.
        assert (await c.get("/auth/me", headers=_auth(tok))).status_code == 200
        assert (await c.get("/me/mfa", headers=_auth(tok))).status_code == 200
        # Ending one's own sessions is a factor-gate escape (mfa_gate=False), exempt here as it is on
        # the console. Whatever else it answers, it is not the address refusal.
        ended = await c.delete("/me/sessions", headers=_auth(tok))
        assert ended.headers.get("X-Notify-Email-Required") is None, ended.text

        blank = await c.post("/me/notify-email", json={"email": " "}, headers=_auth(tok))
        assert blank.status_code == 400
        two = await c.post(
            "/me/notify-email", json={"email": "a@b.org, c@d.org"}, headers=_auth(tok)
        )
        assert two.status_code == 400
        ok = await c.post("/me/notify-email", json={"email": ADDRESS}, headers=_auth(tok))
        assert ok.status_code == 200, ok.text
        assert (await c.get("/users", headers=_auth(tok))).status_code == 200

        again = await c.post("/me/notify-email", json={"email": ADDRESS}, headers=_auth(tok))
        assert again.status_code == 200
        other = await c.post(
            "/me/notify-email", json={"email": "other@example.org"}, headers=_auth(tok)
        )
        assert other.status_code == 409


async def test_the_api_does_not_confine_without_a_notice_channel(engine: Engine) -> None:
    service = AuthService(engine.store, _no_mfa())
    await service.initialize()
    await _add_local(service, "bare")
    async with _client(engine, service) as c:
        tok = (await _login(c, "bare"))["token"]
        assert (await c.get("/users", headers=_auth(tok))).status_code == 200


# --- an administrator's create requires an address (BACKLOG #2018) ------------------------------


async def _addressed_admin(engine: Engine, notifier: _FakeNotifier) -> AuthService:
    """A service with a notice channel wired, holding an addressed Administrator named ``root``."""
    service = AuthService(engine.store, _no_mfa(), security_notifier=notifier)
    await service.initialize()
    await _add_local(service, "root", email=ADDRESS)
    notifier.events.clear()  # the fixture's own ACCOUNT_CREATED notice is not under test
    return service


async def test_the_api_create_seeds_the_address_and_tells_it(engine: Engine) -> None:
    """The control for the refusals below: a plain address is seeded as the notification address,
    and that address is told the account was created."""
    notifier = _FakeNotifier()
    service = await _addressed_admin(engine, notifier)
    async with _client(engine, service) as c:
        tok = (await _login(c, "root"))["token"]
        r = await c.post(
            "/users",
            headers=_auth(tok),
            json={"username": "newbie", "email": "newbie@example.org"},
        )
        assert r.status_code == 201, r.text
    user = await engine.store.get_user_by_username("newbie")
    assert user is not None and user.notify_email == "newbie@example.org"
    sent = [e for e in notifier.events if e.event_type == ACCOUNT_CREATED]
    assert [e.email for e in sent] == ["newbie@example.org"]


async def test_the_api_create_refuses_a_missing_blank_or_malformed_address(engine: Engine) -> None:
    """An account born with no address is told nothing before its holder's first sign-in, an
    administrator's password reset included. So the create is refused, and nothing is written."""
    notifier = _FakeNotifier()
    service = await _addressed_admin(engine, notifier)
    before = len(await engine.store.list_audit(action="user.created", limit=100_000))
    async with _client(engine, service) as c:
        tok = (await _login(c, "root"))["token"]
        missing = await c.post("/users", headers=_auth(tok), json={"username": "a"})
        assert missing.status_code == 422, missing.text
        for i, bad in enumerate((" ", "x", "a@b.org, c@d.org", "Name <a@b.org>")):
            r = await c.post(
                "/users",
                headers=_auth(tok),
                json={"username": f"bad{i}", "email": bad},
            )
            assert r.status_code == 400, (bad, r.text)
            if "@" in bad:  # the refusal never echoes the value
                assert bad not in r.text
            assert await engine.store.get_user_by_username(f"bad{i}") is None
    assert await engine.store.get_user_by_username("a") is None
    assert len(await engine.store.list_audit(action="user.created", limit=100_000)) == before
    assert [e for e in notifier.events if e.event_type == ACCOUNT_CREATED] == []


async def test_the_service_refuses_a_malformed_address_before_any_write() -> None:
    """The check sits on the service, so a surface that forgets it still cannot seed a bad value.
    ``None`` stays accepted there for internal callers; the admin surfaces never pass it."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, _no_mfa(), security_notifier=_FakeNotifier())
        await service.initialize()
        # The last is one mailbox that the alert sender refuses as RCPT TO (vault BACKLOG #2870), so
        # every notice to it would fail at send.
        for bad in ("", "  ", "a@b.org; c@d.org", "first" + "/" + "last@b.org"):
            with pytest.raises(InvalidNotifyEmail):
                await create_local_user_chosen(
                    service,
                    username="bad",
                    password=PW,
                    display_name=None,
                    email=bad,
                    roles=[],
                    actor="test",
                )
            assert await store.get_user_by_username("bad") is None
        # Surrounding spaces are trimmed rather than refused, as the PATCH path trims them.
        user_id = await _add_local(service, "trimmed", email=f"  {ADDRESS} ")
        user = await store.get_user(user_id)
        assert user is not None and user.notify_email == ADDRESS and user.email == ADDRESS
    finally:
        await store.close()


async def test_a_session_owing_its_factor_cannot_choose_the_address_and_nothing_deadlocks(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``require_mfa`` covers this Administrator, it has no factor, and it has no address.

    Enrolment has to be reachable while the account is address-confined, or the account could never
    satisfy the factor gate that the address route sits behind. Then, on a later sign-in that owes
    the factor, the address route answers with the factor refusal: a password alone must never
    choose where the account's notices go."""
    service = AuthService(
        engine.store,
        AuthSettings(
            mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False
        ),  # require_mfa on, the default
        security_notifier=_FakeNotifier(),
    )
    await service.initialize()
    await _add_local(service, "adm")
    async with _client(engine, service) as c:
        login = await _login(c, "adm")
        assert login["mfa_required"] is True
        tok = login["token"]

        r = await c.post(
            "/me/reauth", json={"password": PW, "purpose": "mfa_enroll"}, headers=_auth(tok)
        )
        assert r.status_code == 200
        tok = _rotated(r, tok)
        r = await c.post("/me/mfa/enroll", headers=_auth(tok))
        assert r.status_code == 200, r.text
        secret = r.json()["secret"]
        r = await c.post(
            "/me/reauth", json={"password": PW, "purpose": "mfa_confirm"}, headers=_auth(tok)
        )
        tok = _rotated(r, tok)
        t0 = 1_000_000.0
        pin_totp_clock(monkeypatch, t0)
        r = await c.post(
            "/me/mfa/confirm", json={"code": totp.totp(secret, now=t0)}, headers=_auth(tok)
        )
        assert r.status_code == 200, r.text

        # A fresh sign-in owes the factor.
        pending = (await _login(c, "adm"))["token"]
        r = await c.post("/me/notify-email", json={"email": ADDRESS}, headers=_auth(pending))
        assert r.status_code == 403 and r.headers.get("X-MFA-Required") == "1"
        user = await engine.store.get_user_by_username("adm")
        assert user is not None and user.notify_email is None

        t1 = t0 + totp.DEFAULT_PERIOD
        pin_totp_clock(monkeypatch, t1)
        r = await c.post(
            "/auth/mfa-verify", json={"code": totp.totp(secret, now=t1)}, headers=_auth(pending)
        )
        assert r.status_code == 200
        pending = _rotated(r, pending)
        # Proven: still confined on an ordinary route, and now free to set the address.
        assert (await c.get("/users", headers=_auth(pending))).status_code == 403
        r = await c.post("/me/notify-email", json={"email": ADDRESS}, headers=_auth(pending))
        assert r.status_code == 200, r.text
        assert (await c.get("/users", headers=_auth(pending))).status_code == 200


class _FakeState:
    auth: object = None


class _FakeApp:
    def __init__(self, auth: object) -> None:
        self.state = _FakeState()
        self.state.auth = auth


class _FakeURL:
    path = "/ws/stats"


class _FakeWS:
    def __init__(self, auth: object, token: str) -> None:
        self.app = _FakeApp(auth)
        self.headers = Headers({"Authorization": f"Bearer {token}"})  # has getlist (BACKLOG #2454)
        self.url = _FakeURL()
        self.scope = {"client": ("192.0.2.77", 51234)}  # what client_ip reads (BACKLOG #2289)


async def test_the_websocket_refuses_a_confined_session(engine: Engine) -> None:
    service = AuthService(engine.store, _no_mfa(), security_notifier=_FakeNotifier())
    await service.initialize()
    user_id = await _add_local(service, "bare")
    out = await service.login("bare", PW)
    assert out.token is not None
    ws = _FakeWS(service, out.token)
    assert await authorize_ws(ws, Permission.MONITORING_READ) is None  # type: ignore[arg-type]
    await service.store.set_user_notify_email(user_id, email=ADDRESS)
    allowed = await authorize_ws(ws, Permission.MONITORING_READ)  # type: ignore[arg-type]
    assert allowed is not None and allowed.username == "bare"


async def test_a_password_only_websocket_probe_is_still_audited(engine: Engine) -> None:
    """The address refusal sits BELOW the factor check on the socket too.

    ``require_mfa`` covers this Administrator, it has no factor and no address. A handshake with its
    password-only token must be refused AND leave the ``auth.mfa_denied`` row, which is the trail a
    stolen-password probe is meant to leave. Refusing on the address first would drop that row."""
    service = AuthService(
        engine.store,
        AuthSettings(login_rate_limit_enabled=False),  # require_mfa on, the default
        security_notifier=_FakeNotifier(),
    )
    await service.initialize()
    await _add_local(service, "adm")
    out = await service.login("adm", PW)
    assert out.token is not None and out.mfa_required is True
    assert await authorize_ws(_FakeWS(service, out.token), Permission.MONITORING_READ) is None  # type: ignore[arg-type]
    rows = [a for a in await engine.store.list_audit() if a["action"] == "auth.mfa_denied"]
    assert len(rows) == 1 and rows[0]["actor"] == "adm"


# --- the three store backends ---------------------------------------------------------------------
# The confinement reads `users.notify_email` and writes it through `set_user_notify_email`, both of
# which each backend already carries. No backend gained a column. So the server legs prove the
# derivation and the fill against a real server row, and they skip locally without their env.


_SQLSERVER_ON = bool(os.getenv("MEFOR_TEST_SQLSERVER"))
_POSTGRES_ON = bool(os.getenv("MEFOR_TEST_POSTGRES"))


async def _open_backend(backend: str, tmp_path: Path) -> Any:
    if backend == "sqlite":
        return await MessageStore.open(tmp_path / "confine.db")
    from messagefoundry.config.settings import load_settings

    settings = load_settings(environ=os.environ).store
    if backend == "sqlserver":
        from messagefoundry.store.sqlserver import SqlServerStore

        return await SqlServerStore.open(settings)
    from messagefoundry.store.postgres import PostgresStore

    return await PostgresStore.open(settings)


@pytest.fixture(params=["sqlite", "sqlserver", "postgres"])
async def backend_store(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncIterator[Any]:
    backend = request.param
    if backend == "sqlserver" and not _SQLSERVER_ON:
        pytest.skip("set MEFOR_TEST_SQLSERVER=1 (+ MEFOR_STORE_* env) to run the SQL Server case")
    if backend == "postgres" and not _POSTGRES_ON:
        pytest.skip("set MEFOR_TEST_POSTGRES=1 (+ MEFOR_STORE_* env) to run the Postgres case")
    store = await _open_backend(backend, tmp_path)
    try:
        yield store
    finally:
        await store.close()


async def test_the_confinement_holds_on_every_store_backend(backend_store: Any) -> None:
    service = AuthService(backend_store, _no_mfa(), security_notifier=_FakeNotifier())
    # A server database is shared across the run, so the name is unique rather than truncated.
    name = f"confine-{uuid4().hex[:12]}"
    user_id = uuid4().hex
    await backend_store.create_user(
        user_id=user_id, username=name, auth_provider="local", password_generated=False, audits=()
    )
    try:
        identity = await service.identity_for_user_id(user_id)
        assert identity is not None and identity.must_set_notify_email is True
        assert await service.fill_own_notify_email(identity, ADDRESS) is True
        after = await service.identity_for_user_id(user_id)
        assert after is not None and after.must_set_notify_email is False
        with pytest.raises(NotifyEmailAlreadySet):
            await service.fill_own_notify_email(identity, "other@example.org")
    finally:
        # The server databases outlive the run, so the row this test wrote goes with it.
        await backend_store.delete_user(user_id)


async def test_every_store_backend_can_create_an_account_without_adopting_its_address(
    backend_store: Any,
) -> None:
    """BACKLOG #2014. The directory birth keeps the profile address and seeds no notification
    target. Each backend binds its own INSERT, so each one is driven."""
    name = f"noadopt-{uuid4().hex[:12]}"
    user_id = uuid4().hex
    mail = _UNADOPTABLE_DIRECTORY_MAIL[0][1]
    await backend_store.create_user(
        user_id=user_id,
        username=name,
        auth_provider="ad",
        email=mail,
        adopt_notify_email=False,
        password_generated=False,
        audits=(),
    )
    try:
        user = await backend_store.get_user(user_id)
        assert user is not None and user.email == mail and user.notify_email is None
    finally:
        await backend_store.delete_user(user_id)


async def test_every_store_backend_commits_the_audit_row_with_the_insert(
    backend_store: Any,
) -> None:
    """BACKLOG #2100. The positive control for the rollback below: both rows land. On SQLite the
    chain also verifies over the appended row. A server database is shared across the run, so a
    whole-chain verify there would judge history this test does not own."""
    name = f"withaudit-{uuid4().hex[:12]}"
    user_id = uuid4().hex
    detail = json.dumps({"user_id": user_id, "source": "directory"})
    await backend_store.create_user(
        user_id=user_id,
        username=name,
        auth_provider="ad",
        email=_UNADOPTABLE_DIRECTORY_MAIL[0][1],
        adopt_notify_email=False,
        audits=(AuditAppend("auth.ad_notify_email_not_adopted", actor=name, detail=detail),),
        password_generated=False,
    )
    try:
        assert await backend_store.get_user(user_id) is not None
        rows = await backend_store.list_audit(action="auth.ad_notify_email_not_adopted", actor=name)
        assert len(rows) == 1 and rows[0]["detail"] == detail
        if isinstance(backend_store, MessageStore):
            ok, message = await backend_store.verify_audit_chain()
            assert ok, message
    finally:
        await backend_store.delete_user(user_id)


async def test_every_store_backend_rolls_the_insert_back_with_a_refused_audit_row(
    backend_store: Any,
) -> None:
    """BACKLOG #2100. An audit append that fails takes the account row with it, so the not-adopted
    record cannot be lost while the account it describes survives."""
    name = f"torn-{uuid4().hex[:12]}"
    user_id = uuid4().hex
    _refuse_audit_appends(backend_store)
    try:
        with pytest.raises(RuntimeError, match="audit append refused"):
            await backend_store.create_user(
                user_id=user_id,
                username=name,
                auth_provider="ad",
                email=_UNADOPTABLE_DIRECTORY_MAIL[0][1],
                adopt_notify_email=False,
                audits=(AuditAppend("auth.ad_notify_email_not_adopted", actor=name),),
                password_generated=False,
            )
        assert await backend_store.get_user(user_id) is None
        rows = await backend_store.list_audit(action="auth.ad_notify_email_not_adopted", actor=name)
        assert rows == []
    finally:
        # A server database outlives the run, so a regression's leftover row goes with the test.
        await backend_store.delete_user(user_id)


async def test_every_store_backend_commits_several_audit_rows_with_the_insert_in_order(
    backend_store: Any,
) -> None:
    """BACKLOG #2221. An administrator's directory create carries two rows: ``user.created`` and
    the not-adopted one, the birth first (BACKLOG #6589). Both join the INSERT's transaction, in
    the order given."""
    name = f"tworows-{uuid4().hex[:12]}"
    user_id = uuid4().hex
    await backend_store.create_user(
        user_id=user_id,
        username=name,
        auth_provider="ad",
        email=_UNADOPTABLE_DIRECTORY_MAIL[0][1],
        adopt_notify_email=False,
        notify_email=ADDRESS,
        audits=(
            AuditAppend("user.created", actor=name),
            AuditAppend("auth.ad_notify_email_not_adopted", actor=name),
        ),
        password_generated=False,
    )
    try:
        rows = sorted(await backend_store.list_audit(actor=name), key=lambda r: r["seq"])
        assert [r["action"] for r in rows] == ["user.created", "auth.ad_notify_email_not_adopted"]
        assert rows[1]["seq"] == rows[0]["seq"] + 1
    finally:
        await backend_store.delete_user(user_id)


async def test_every_store_backend_rolls_everything_back_when_the_second_row_fails(
    backend_store: Any,
) -> None:
    """BACKLOG #2221. A refusal on the second of two rows takes the first row and the account with
    it, so no partial record survives a birth that did not happen."""
    name = f"secondrow-{uuid4().hex[:12]}"
    user_id = uuid4().hex
    _refuse_audit_appends(backend_store, after=1)
    try:
        with pytest.raises(RuntimeError, match="audit append refused"):
            await backend_store.create_user(
                user_id=user_id,
                username=name,
                auth_provider="ad",
                email=_UNADOPTABLE_DIRECTORY_MAIL[0][1],
                adopt_notify_email=False,
                notify_email=ADDRESS,
                audits=(
                    AuditAppend("user.created", actor=name),
                    AuditAppend("auth.ad_notify_email_not_adopted", actor=name),
                ),
                password_generated=False,
            )
        assert await backend_store.get_user(user_id) is None
        assert await backend_store.list_audit(actor=name) == []
    finally:
        await backend_store.delete_user(user_id)


async def test_every_store_backend_commits_the_audit_row_with_the_profile_update(
    backend_store: Any,
) -> None:
    """BACKLOG #2221. The directory repoint's row joins the UPDATE's transaction: with the append
    working both land, and with it refused the old address stands and no row is written."""
    name = f"repoint-{uuid4().hex[:12]}"
    user_id = uuid4().hex
    await backend_store.create_user(
        user_id=user_id,
        username=name,
        auth_provider="ad",
        email="first@example.org",
        password_generated=False,
        audits=(),
    )
    try:
        detail = json.dumps({"user_id": user_id, "source": "directory"})
        changed = (AuditAppend("auth.ad_profile_email_changed", actor=name, detail=detail),)
        await backend_store.update_user_profile(
            user_id, display_name=name, email="second@example.org", audits=changed
        )
        user = await backend_store.get_user(user_id)
        assert user is not None and user.email == "second@example.org"
        rows = await backend_store.list_audit(action="auth.ad_profile_email_changed", actor=name)
        assert len(rows) == 1 and rows[0]["detail"] == detail
        _refuse_audit_appends(backend_store)
        with pytest.raises(RuntimeError, match="audit append refused"):
            await backend_store.update_user_profile(
                user_id, display_name=name, email="third@example.org", audits=changed
            )
        user = await backend_store.get_user(user_id)
        assert user is not None and user.email == "second@example.org"
        rows = await backend_store.list_audit(action="auth.ad_profile_email_changed", actor=name)
        assert len(rows) == 1
    finally:
        await backend_store.delete_user(user_id)


async def test_every_store_backend_binds_a_typed_address_in_the_same_insert(
    backend_store: Any,
) -> None:
    """BACKLOG #2021. An administrator's address for a directory account whose `mail` was not
    adopted is bound by the INSERT itself, so no crash can leave that row with none. The profile
    mirror still holds the directory's value."""
    name = f"typed-{uuid4().hex[:12]}"
    user_id = uuid4().hex
    mail = _UNADOPTABLE_DIRECTORY_MAIL[0][1]
    await backend_store.create_user(
        user_id=user_id,
        username=name,
        auth_provider="ad",
        email=mail,
        adopt_notify_email=False,
        notify_email=ADDRESS,
        password_generated=False,
        audits=(),
    )
    try:
        user = await backend_store.get_user(user_id)
        assert user is not None and user.email == mail and user.notify_email == ADDRESS
    finally:
        await backend_store.delete_user(user_id)
