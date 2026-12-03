# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``verify_mfa`` asks the directory before it renews a directory account's step-up window.

BACKLOG #2023. A good second factor renews the step-up window. ``verify_mfa`` used to refuse only
when the ENGINE row was disabled, and the reconciliation pass is what updates that row. So an account
disabled in the directory could keep renewing its window until the next pass revoked it.

The refusals are the subject here, and each one asserts three things: nothing was renewed, the code
was never checked (the same code verifies once the directory answers), and nothing was charged to the
lockout. A local account is the control that must never reach the directory. All directory data here
is synthetic.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import json
import textwrap
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import httpx
import pytest
from _totp_clock import fresh_totp, pin_totp_clock

from messagefoundry.api import create_app
from messagefoundry.auth import reconcile, totp
from messagefoundry.auth import service as service_module
from messagefoundry.auth.audit_visibility import LOCKED_REFUSAL_DETAIL
from messagefoundry.auth.identity import SessionMechanism
from messagefoundry.auth.ldap import (
    AdPrincipal,
    DirectoryAnswer,
    LdapReferralError,
    LdapUnansweredError,
)
from messagefoundry.auth.service import (
    DIRECTORY_UNCONFIRMED,
    AuthService,
    DirectoryRefusal,
    _opened_totp_state,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.base import Store
from messagefoundry.store.crypto import CipherError
from messagefoundry.store.store import MessageStore
from tests._admin_account import login_admin
from tests._enrolment_code import enrolment_code_for
from tests._fake_directory import FakeDirectory as _Directory

_T0 = 1_700_000_000.0
_T1 = _T0 + totp.DEFAULT_PERIOD
# Synthetic base32, a second secret for a factor enrolled again during a code check.
_REPLACING_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

_PRINCIPAL = AdPrincipal(
    username="jdoe",
    display_name="J Doe",
    email="jdoe@test.invalid",
    dn="CN=jdoe,OU=Staff,DC=test,DC=invalid",
    groups=frozenset(),
    directory_object_id="6f1d3c52-0e0b-4a57-9d52-1c2a3b4c5d6e",
)


@dataclass
class _Enrolled:
    service: AuthService
    store: Store
    directory: _Directory
    secret: str
    token: str  # a fresh directory session that still owes its second factor
    user_id: str


def _settings(**overrides: object) -> AuthSettings:
    return AuthSettings(
        mfa_verify_min_elapsed_seconds=0,
        ad_enabled=True,
        ad_server="ldaps://dc.test.invalid",
        ad_user_search_base="OU=Staff,DC=test,DC=invalid",
        ad_bind_dn="CN=svc-mefor,OU=Service,DC=test,DC=invalid",
        ad_bind_password="synthetic",
        **overrides,  # type: ignore[arg-type]
    )


async def _enrolled_directory_session(
    store: Store,
    monkeypatch: pytest.MonkeyPatch,
    principal: AdPrincipal = _PRINCIPAL,
    settings: AuthSettings | None = None,
) -> _Enrolled:
    """A directory account with an enrolled TOTP factor, and a new session owing that factor.

    Mints through ``_complete_ad_login``, the shared tail Kerberos and OIDC both reach, because the
    subject is the second-factor leg and not the login mechanism.
    """
    directory = _Directory(principal)
    service = AuthService(store, settings or _settings(), ldap=directory)  # type: ignore[arg-type]
    await service.initialize()
    first = await service._complete_ad_login(principal, None, mfa_verified=False)
    assert first.token is not None and first.identity is not None
    pin_totp_clock(monkeypatch, _T0)
    enroll = await service.begin_mfa_enrollment(first.identity)
    confirmed = await service.confirm_mfa_enrollment(
        first.identity,
        totp.totp(enroll.secret, now=_T0),
        token=first.token,
        # ADR 0207: a directory account's first factor binds only with an issued code.
        enrolment_code=await enrolment_code_for(service, first.identity.user_id),
    )
    assert confirmed.ok
    second = await service._complete_ad_login(principal, None, mfa_verified=False)
    assert second.token is not None and second.identity is not None
    pin_totp_clock(monkeypatch, _T1)  # enrollment consumed _T0's step (BACKLOG #1021)
    directory.probes.clear()
    return _Enrolled(
        service, store, directory, enroll.secret, second.token, second.identity.user_id
    )


async def _audited_mfa_failures(store: Store) -> list[dict[str, object]]:
    rows = await store.list_audit(action="auth.mfa_failed")
    return [json.loads(r["detail"]) for r in rows if r["detail"]]


@pytest.fixture
async def store() -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(":memory:")
    yield s
    await s.close()


@pytest.mark.parametrize(
    ("answer", "unreachable", "outcome"),
    [
        (DirectoryAnswer.DISABLED, False, "disabled"),
        (DirectoryAnswer.NOT_FOUND, False, "absent"),
        (DirectoryAnswer.UNDETERMINED, False, "undetermined"),
        (DirectoryAnswer.FOUND, True, "unavailable"),
    ],
    ids=["disabled", "absent", "undetermined", "unavailable"],
)
async def test_a_directory_the_account_is_not_confirmed_in_refuses_the_renewal(
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    answer: DirectoryAnswer,
    unreachable: bool,
    outcome: str,
) -> None:
    """RED when: ``verify_mfa`` renews a directory account's window without asking the directory,
    or asks only after the code is checked (which would spend it), or fails open on an outage."""
    e = await _enrolled_directory_session(store, monkeypatch)
    e.directory.answer = answer
    e.directory.unreachable = unreachable
    code = totp.totp(e.secret, now=_T1)

    refused = await e.service.verify_mfa(e.token, code)

    assert refused.ok is False
    assert refused.directory_refusal is DirectoryRefusal.UNCONFIRMED
    assert refused.session_lost is False
    assert e.directory.probes == [("jdoe", _PRINCIPAL.directory_object_id)]  # by the immutable id
    session = await store.get_session(hash_token(e.token))
    assert session is not None and session.revoked_at is None  # the token still authenticates
    assert session.reauth_at is None  # no window was opened or renewed
    assert session.mfa_verified_at is None
    user = await store.get_user(e.user_id)
    # Nothing charged to either lockout counter (ADR 0197 splits them).
    assert user is not None and user.failed_attempts == 0
    assert user.second_step_failed_attempts == 0
    assert {"reason": DIRECTORY_UNCONFIRMED, "outcome": outcome} in await _audited_mfa_failures(
        store
    )

    # The code was never checked, so its step was not spent: the same code verifies once the
    # directory confirms the account.
    e.directory.answer = DirectoryAnswer.FOUND
    e.directory.unreachable = False
    assert (await e.service.verify_mfa(e.token, code)).ok is True


@pytest.mark.parametrize(
    ("raised", "outcome"),
    [
        (LdapReferralError("synthetic: AD answered the user search with a referral"), "referred"),
        # BACKLOG #3100: a fault, not an outage, so the audit row says which.
        (KeyError("userAccountControl"), "probe_fault"),
        (ValueError("synthetic: malformed objectGUID"), "probe_fault"),
        # A network-class error that escaped the directory layer is still unreachable.
        (TimeoutError("synthetic: read timed out"), "unavailable"),
        # BACKLOG #3010: a code that points at the configuration, and one that does not.
        (
            LdapUnansweredError("synthetic: noSuchObject", code=32, code_name="noSuchObject"),
            "misconfigured",
        ),
        (LdapUnansweredError("synthetic: busy", code=51, code_name="busy"), "unavailable"),
        # BACKLOG #8161: a service-account bind the directory refused, invalidCredentials included,
        # points at the configuration too.
        (
            LdapUnansweredError(
                "synthetic: service bind refused",
                code=49,
                code_name="invalidCredentials",
                operation="service-account bind",
                refused_bind=True,
            ),
            "misconfigured",
        ),
    ],
    ids=[
        "referral",
        "key-error",
        "value-error",
        "timeout",
        "no-such-object",
        "busy",
        "service-bind-49",
    ],
)
async def test_a_lookup_that_raises_refuses_the_renewal_rather_than_failing(
    store: MessageStore,
    monkeypatch: pytest.MonkeyPatch,
    raised: Exception,
    outcome: str,
) -> None:
    """BACKLOG #2241 and #2538. A referral, or a fault that is not an LdapError, still refuses as
    an audited directory_unconfirmed, spending no code and charging no lockout.

    RED when: the non-LdapError escapes verify_mfa (a 500 at the route), or the referral is read
    as anything that lets the renewal through."""
    e = await _enrolled_directory_session(store, monkeypatch)
    e.directory.raises = raised
    code = totp.totp(e.secret, now=_T1)

    refused = await e.service.verify_mfa(e.token, code)

    assert refused.ok is False and refused.directory_refusal is DirectoryRefusal.UNCONFIRMED
    session = await store.get_session(hash_token(e.token))
    assert session is not None and session.revoked_at is None and session.reauth_at is None
    user = await store.get_user(e.user_id)
    assert user is not None and user.failed_attempts == 0
    assert user.second_step_failed_attempts == 0
    assert {"reason": DIRECTORY_UNCONFIRMED, "outcome": outcome} in await _audited_mfa_failures(
        store
    )

    e.directory.raises = None
    assert (await e.service.verify_mfa(e.token, code)).ok is True


async def test_a_present_enabled_directory_account_still_renews(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the re-check must not refuse the account it exists to let through."""
    e = await _enrolled_directory_session(store, monkeypatch)

    verified = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert verified.ok is True and verified.token is not None
    assert e.directory.probes == [("jdoe", _PRINCIPAL.directory_object_id)]
    assert await e.service.has_recent_step_up(verified.token) is True


@pytest.mark.parametrize("bound", [True, False], ids=["bound", "unbound"])
async def test_a_row_with_no_directory_id_is_refused_unasked(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, bound: bool
) -> None:
    """ADR 0184 AC-5, BACKLOG #2027: a row with no ``directory_object_id`` has only its name to be
    asked by, and a directory may reissue a name. So it is refused without a lookup, bound or not.

    RED when: the unbound arm probes the directory by name, as this leg did before #2027's
    remainder, or a refusal spends the code or charges the lockout."""
    e = await _enrolled_directory_session(store, monkeypatch)
    # No sign-in mints an id-less row since BACKLOG #2027, which refuses a principal with no id. So
    # the legacy row is planted: the keyed row's column is cleared under its live session.
    await store._db.execute(
        "UPDATE users SET directory_object_id = NULL WHERE id = ?", (e.user_id,)
    )
    if bound:
        # Straight to the columns, like the id above. The store's bind ends the account's sessions
        # (vault BACKLOG #2609), and this leg needs the session that owes the factor.
        await store._db.execute(
            "UPDATE users SET oidc_issuer = ?, oidc_subject = ? WHERE id = ?",
            ("https://idp.test.invalid", "synthetic-sub", e.user_id),
        )
    await store._db.commit()
    code = totp.totp(e.secret, now=_T1)

    refused = await e.service.verify_mfa(e.token, code)

    assert refused.ok is False and refused.directory_refusal is DirectoryRefusal.UNCONFIRMED
    assert refused.session_lost is False
    assert e.directory.probes == []  # never a name-only probe
    assert {
        "reason": DIRECTORY_UNCONFIRMED,
        "outcome": "directory_object_id_missing",
    } in await _audited_mfa_failures(store)
    user = await store.get_user(e.user_id)
    assert user is not None and user.failed_attempts == 0
    assert user.second_step_failed_attempts == 0

    # The code was never checked, so its step was not spent: it verifies once the row has an id.
    await store._db.execute(
        "UPDATE users SET directory_object_id = ? WHERE id = ?",
        (_PRINCIPAL.directory_object_id, e.user_id),
    )
    await store._db.commit()
    assert (await e.service.verify_mfa(e.token, code)).ok is True


async def test_a_confirmed_directory_accounts_wrong_code_still_feeds_the_lockout(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pathway rows say a directory account's TOTP leg feeds the lockout. The directory check
    must add a refusal and exempt nothing, so a confirmed account's wrong code still counts. ADR
    0197: it counts on the SECOND-STEP counter, because the caller holds a session."""
    e = await _enrolled_directory_session(store, monkeypatch)

    wrong = await e.service.verify_mfa(e.token, "000000")

    assert wrong.ok is False and wrong.directory_refusal is None
    user = await store.get_user(e.user_id)
    assert user is not None and user.second_step_failed_attempts == 1
    assert user.failed_attempts == 0


async def _lock_second_step(store: MessageStore, user_id: str) -> None:
    """A live SECOND-STEP lock, the one ``verify_mfa`` is refused by (ADR 0197)."""
    await store.increment_login_failure(
        user_id,
        counter="second_step",
        threshold=1,
        lockout_seconds=900.0,
        max_lockout_seconds=86_400.0,
        totp_usable=_opened_totp_state,
        passkey_escalates=None,
    )


async def test_a_locked_directory_account_is_refused_as_locked_before_any_lookup(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock is the cheap local check, so it runs first and costs no directory round trip. It
    also keeps its own answer, even when the directory would have refused the account too."""
    e = await _enrolled_directory_session(store, monkeypatch)
    await _lock_second_step(store, e.user_id)
    e.directory.answer = DirectoryAnswer.DISABLED

    refused = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert refused.locked is True and refused.directory_refusal is None
    assert e.directory.probes == []


async def test_a_directory_accounts_sign_in_lock_alone_does_not_refuse_the_second_step(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0197: ``verify_mfa`` is refused by the SECOND-STEP lock only, on the directory branch too.
    A sign-in lock is the one a caller who knows only the username can set, and this session has
    already passed the step it guards. Covers both lock checks, before the lookup and inside the
    account's queue (BACKLOG #3780 item 2)."""
    e = await _enrolled_directory_session(store, monkeypatch)
    # Wall clock, not the pinned TOTP clock: the service reads the lock against time.time().
    await store.record_login_failure(e.user_id, failed_attempts=5, locked_until=time.time() + 900.0)
    user = await store.get_user(e.user_id)
    assert user is not None and user.sign_in_locked(time.time())  # the sign-in lock is live

    verified = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert verified.ok is True and verified.locked is False
    assert e.directory.probes == [("jdoe", _PRINCIPAL.directory_object_id)]


# BACKLOG #2240: a present account's stored roles must all be among the roles its current groups
# map to. Synthetic groups; the map gives each one role.
_OPERATORS = "CN=MF-Operators,OU=Groups,DC=test,DC=invalid"
_VIEWERS = "CN=MF-Viewers,OU=Groups,DC=test,DC=invalid"


async def _mapped_session(store: Store, monkeypatch: pytest.MonkeyPatch, *groups: str) -> _Enrolled:
    """A directory session whose roles the sign-in wrote from ``groups``, under the synthetic map."""
    await AuthService(store, _settings()).initialize()  # the map's role ids need the seeded roles
    await store.set_ad_group_role_map([(_OPERATORS, "operator"), (_VIEWERS, "viewer")])
    return await _enrolled_directory_session(
        store, monkeypatch, replace(_PRINCIPAL, groups=frozenset(groups))
    )


@pytest.mark.parametrize("now_in", [(_VIEWERS,), ()], ids=["one-role-lost", "every-role-lost"])
async def test_a_directory_account_demoted_since_sign_in_is_refused_the_renewal(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, now_in: tuple[str, ...]
) -> None:
    """RED when: ``verify_mfa`` renews the window of an account the directory has since demoted, so
    it steps up with roles it no longer holds until the reconciler's role pass. The refusal must
    spend no code, charge nothing, and leave the stored roles for the reconciler to re-sync."""
    e = await _mapped_session(store, monkeypatch, _OPERATORS, _VIEWERS)
    assert set(await store.get_user_role_ids(e.user_id)) == {"operator", "viewer"}
    e.directory.principal = replace(_PRINCIPAL, groups=frozenset(now_in))
    code = totp.totp(e.secret, now=_T1)

    refused = await e.service.verify_mfa(e.token, code)

    assert refused.ok is False and refused.directory_refusal is DirectoryRefusal.DEMOTED
    assert refused.session_lost is False
    session = await store.get_session(hash_token(e.token))
    assert session is not None and session.revoked_at is None
    assert session.reauth_at is None and session.mfa_verified_at is None
    user = await store.get_user(e.user_id)
    assert user is not None and user.failed_attempts == 0
    assert user.second_step_failed_attempts == 0
    assert {
        "reason": DIRECTORY_UNCONFIRMED,
        "outcome": "directory_roles_demoted",
    } in await _audited_mfa_failures(store)
    assert set(await store.get_user_role_ids(e.user_id)) == {"operator", "viewer"}  # wrote nothing

    # The code was never checked: once the directory gives the groups back, the same code verifies.
    e.directory.principal = replace(_PRINCIPAL, groups=frozenset({_OPERATORS, _VIEWERS}))
    assert (await e.service.verify_mfa(e.token, code)).ok is True


async def test_a_role_map_that_fails_its_seal_is_not_called_a_demotion(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3082: a role map that fails its seal grants nothing, so every stored role would read
    as lost. That is no demotion: nothing changed in the directory, and a new sign-in takes its
    roles from the same failing map. So the refusal is UNCONFIRMED, whose text never says to sign
    out, and the audit row names the map.

    RED when the seal failure is refused as DEMOTED, which tells the operator to sign out."""
    e = await _mapped_session(store, monkeypatch, _OPERATORS, _VIEWERS)
    # The map fails its seal check (BACKLOG #2592). This store holds no sealing key, so the check is
    # failed directly, as tests/test_role_seal.py does.
    from messagefoundry.auth import service as service_module

    monkeypatch.setattr(service_module, "ad_map_seal_ok_async", _map_fails)
    assert await e.service._ad_roles_for_groups([_OPERATORS]) == set(), "control: it fails"

    refused = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert refused.ok is False
    assert refused.directory_refusal is DirectoryRefusal.UNCONFIRMED
    assert {
        "reason": DIRECTORY_UNCONFIRMED,
        "outcome": "directory_role_map_unsealed",
    } in await _audited_mfa_failures(store)


@pytest.mark.parametrize(
    "now_in", [(_VIEWERS,), (_OPERATORS, _VIEWERS)], ids=["unchanged", "promoted"]
)
async def test_a_directory_account_not_demoted_still_renews(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, now_in: tuple[str, ...]
) -> None:
    """The control: an unchanged account renews, and so does a promoted one, whose token holds fewer
    roles than the directory grants rather than more."""
    e = await _mapped_session(store, monkeypatch, _VIEWERS)
    e.directory.principal = replace(_PRINCIPAL, groups=frozenset(now_in))

    verified = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert verified.ok is True and verified.token is not None
    assert await e.service.has_recent_step_up(verified.token) is True


async def test_the_role_test_judges_the_roles_read_after_the_lookup(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3081 item 8: the role test judges the roles of the row read AFTER the lookup. Pinned
    by a bare role write during the lookup, with no session revocation. That is an instrument, not
    a production interleaving: every production role writer also revokes the account's sessions.
    RED when the test compares the roles read before the lookup, which still hold the role the
    directory took away."""
    e = await _mapped_session(store, monkeypatch, _OPERATORS, _VIEWERS)
    e.directory.principal = replace(_PRINCIPAL, groups=frozenset({_VIEWERS}))
    original = e.service._directory_presence

    async def lookup_then_resync(user: Any) -> reconcile.Probe | str:
        answer = await original(user)
        await store.set_user_roles(e.user_id, ["viewer"], assigned_by="ad-sync", audits=())
        return answer

    monkeypatch.setattr(e.service, "_directory_presence", lookup_then_resync)

    verified = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert verified.ok is True and verified.token is not None


async def test_a_local_account_is_never_role_checked(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local account reads no group map: its roles are never compared with a directory's."""
    directory = _Directory(_PRINCIPAL)
    service = AuthService(store, _settings(), ldap=directory)  # type: ignore[arg-type]
    identity, token, _ = await login_admin(service)
    await store.set_ad_group_role_map([(_OPERATORS, "operator")])
    enroll = await service.begin_mfa_enrollment(identity)
    confirmed = await service.confirm_mfa_enrollment(
        identity,
        fresh_totp(enroll.secret),
        token=token,
        # ADR 0207: a directory account's first factor binds only with an issued code.
        enrolment_code=await enrolment_code_for(service, identity.user_id),
    )
    assert confirmed.ok and confirmed.recovery_codes

    async def _never(name: str) -> object:
        raise AssertionError(f"a local account was compared with the directory map {name}")

    # The service reads the AD directory maps only through this reader (BACKLOG #2592).
    monkeypatch.setattr(store, "get_ad_map", _never)

    verified = await service.verify_mfa(confirmed.token, confirmed.recovery_codes[0])

    assert verified.ok is True
    assert directory.probes == []


async def test_a_lock_set_during_the_lookup_is_honoured(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lookup is a network round trip, so the row is read again after it: inside the account's
    queue, before the code is checked (BACKLOG #3780 item 2). Without that read, a lock set
    meanwhile by a concurrent guess would not stop this attempt."""
    e = await _enrolled_directory_session(store, monkeypatch)

    async def _probe_while_a_guess_locks(user: object) -> reconcile.Probe:
        await _lock_second_step(store, e.user_id)
        return reconcile.Probe(e.user_id, "jdoe", reconcile.ProbeOutcome.PRESENT)

    monkeypatch.setattr(e.service, "_probe_principal", _probe_while_a_guess_locks)

    refused = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert refused.locked is True and refused.ok is False
    session = await store.get_session(hash_token(e.token))
    assert session is not None and session.reauth_at is None


async def test_a_directory_attempt_reads_its_holder_once_between_the_lookup_and_the_code(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 2. ``verify_mfa`` read the session, the account and its lock right after
    the lookup and again inside the account's queue, with only the queue's acquisition between.
    The in-queue read is now the one re-read after the lookup. RED when: a second read of the
    session, of the account, or a second lock check, comes back between the lookup and the code
    check. The account is read twice: once by the directory check's role test, right after the
    probe, and once in the queue. The control is that the attempt still succeeds, so the count is
    of a leg that ran."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_probe = e.service._probe_principal
    real_load = e.service._load_session
    real_load_user = e.service._load_user
    real_lock_refused = e.service._mfa_lock_refused
    real_verify = e.service._verify_second_factor
    looked_up = False
    reads_after_lookup = 0
    account_reads_after_lookup = 0
    lock_checks_after_lookup = 0
    reads_before_code: list[tuple[int, int, int]] = []

    async def _probe(user: Any) -> reconcile.Probe:
        nonlocal looked_up
        probe = await real_probe(user)
        looked_up = True
        return probe

    async def _load(token_hash: str) -> Any:
        nonlocal reads_after_lookup
        if looked_up:
            reads_after_lookup += 1
        return await real_load(token_hash)

    async def _load_user(user_id: str) -> Any:
        nonlocal account_reads_after_lookup
        if looked_up:
            account_reads_after_lookup += 1
        return await real_load_user(user_id)

    async def _lock_refused(*args: Any, **kwargs: Any) -> bool:
        nonlocal lock_checks_after_lookup
        if looked_up:
            lock_checks_after_lookup += 1
        return await real_lock_refused(*args, **kwargs)

    async def _verify(*args: Any, **kwargs: Any) -> bool:
        reads_before_code.append(
            (reads_after_lookup, account_reads_after_lookup, lock_checks_after_lookup)
        )
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(e.service, "_probe_principal", _probe)
    monkeypatch.setattr(e.service, "_load_session", _load)
    monkeypatch.setattr(e.service, "_load_user", _load_user)
    monkeypatch.setattr(e.service, "_mfa_lock_refused", _lock_refused)
    monkeypatch.setattr(e.service, "_verify_second_factor", _verify)

    verified = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert verified.ok is True
    assert looked_up
    assert reads_before_code == [(1, 2, 1)]


@pytest.mark.parametrize("change", ["nothing", "revoke", "disable", "lock"])
async def test_what_lands_during_the_lookup_is_refused_before_the_code_is_checked(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """BACKLOG #3780 item 2. With one re-read after the lookup, that read must still come before
    the code is checked, so a revocation, a disable or a lock that lands during the lookup spends
    no TOTP step and charges nothing. RED when: the in-queue re-read is removed, since the read
    after the code check would then refuse only once the step is spent. ``nothing`` is the
    positive control: with nothing landing, the counter sees the one code check."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_probe = e.service._probe_principal
    checks = 0
    real_verify = e.service._verify_second_factor

    async def _probe_while_something_lands(user: Any) -> reconcile.Probe:
        probe = await real_probe(user)
        if change == "revoke":
            await store.revoke_session(hash_token(e.token))
        elif change == "disable":
            await store.set_user_disabled(e.user_id, disabled=True)
        elif change == "lock":
            await _lock_second_step(store, e.user_id)
        return probe

    async def _counted(*args: Any, **kwargs: Any) -> bool:
        nonlocal checks
        checks += 1
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(e.service, "_probe_principal", _probe_while_something_lands)
    monkeypatch.setattr(e.service, "_verify_second_factor", _counted)

    refused = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    if change == "nothing":
        assert refused.ok is True
        assert checks == 1, "the counter did not see the code check"
        return
    assert refused.ok is False
    assert refused.session_lost is (change != "lock")
    assert refused.locked is (change == "lock")
    assert checks == 0, "the code was checked, so its TOTP step was spent"
    reason = "locked" if change == "lock" else "session_lost"
    assert {"reason": reason} in await _audited_mfa_failures(store)
    user = await store.get_user(e.user_id)
    # The lock case's one failure is the lock itself; the code adds none.
    assert user is not None and user.second_step_failed_attempts == (1 if change == "lock" else 0)


@dataclass
class _Local:
    service: AuthService
    token: str  # a fresh local session that still owes its second factor
    user_id: str
    username: str
    code: str  # a single-use recovery code, so the TOTP clock does not matter


async def _enrolled_local_session(store: MessageStore) -> _Local:
    """A local account with an enrolled TOTP factor, and a fresh session that still owes it."""
    service = AuthService(store, _settings())
    identity, first, _ = await login_admin(service)
    enroll = await service.begin_mfa_enrollment(identity)
    confirmed = await service.confirm_mfa_enrollment(
        identity,
        fresh_totp(enroll.secret),
        token=first,
        enrolment_code=await enrolment_code_for(service, identity.user_id),
    )
    assert confirmed.ok and confirmed.token is not None and confirmed.recovery_codes
    token = await service._issue_session(
        identity.user_id,
        None,
        mfa_verified=False,
        seed_reauth=False,
        mechanism=SessionMechanism.PASSWORD,
        idp_auth_time=None,
    )
    return _Local(service, token, identity.user_id, identity.username, confirmed.recovery_codes[0])


async def test_a_directory_rename_during_the_lookup_is_queued_under_the_new_name(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 2. The queue is keyed by the account's name (BACKLOG #1943), and a
    directory rename needs no queue to land. A rename during the probe, before the directory
    check's role test reads the row, is queued under the new name, keyed by that row. RED when: the
    code is checked while holding the old name's queue, which attempts reading the new name do not
    join, so a burst split across a rename would overshoot the lockout."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_probe = e.service._probe_principal
    real_lock = e.service._account_credential_lock
    real_verify = e.service._verify_second_factor
    queued_as: list[str] = []
    held_at_check: list[set[str]] = []

    async def _probe(user: Any) -> reconcile.Probe:
        probe = await real_probe(user)
        assert await store.set_user_username(
            e.user_id, "jdoe-renamed", expected_username="jdoe", audits=()
        )
        return probe

    @asynccontextmanager
    async def _queue(username: str) -> AsyncIterator[None]:
        queued_as.append(username)
        async with real_lock(username):
            yield

    async def _verify(*args: Any, **kwargs: Any) -> bool:
        held_at_check.append(set(e.service._credential_locks))
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(e.service, "_probe_principal", _probe)
    monkeypatch.setattr(e.service, "_account_credential_lock", _queue)
    monkeypatch.setattr(e.service, "_verify_second_factor", _verify)

    verified = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert verified.ok is True
    assert queued_as == ["jdoe-renamed"]  # keyed by the row read after the lookup
    assert held_at_check == [{service_module._credential_lock_key("jdoe-renamed")}]
    assert e.service._credential_locks == {}
    rows = await store.list_audit(action="auth.mfa_verified")
    assert [r["actor"] for r in rows] == ["jdoe-renamed"]


@pytest.mark.parametrize("window", ["none", "role-test", "while-queued"])
async def test_a_directory_account_renamed_after_the_role_test_is_refused_as_a_lost_session(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, window: str
) -> None:
    """BACKLOG #3780 item 2. Main read the session and the account once more right after the
    directory check's role test, and answered ``session_lost`` when that account read came back
    empty, which a rename, rebind or re-key racing the seal check's second read causes. The
    in-queue read stands in for that read and cannot tell whether such a race would have been lost,
    so for a directory account it refuses as ``session_lost``, with main's ``auth.mfa_failed`` row,
    whenever the lookup keys moved after the role test's read: during the role test, or while the
    attempt waits. RED when: the moved account's code is checked, as it was when the attempt
    rejoined the queue under the new name. ``none`` is the positive control: nothing moves, and the
    counter sees the one code check."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_roles_lost = e.service._directory_roles_lost
    real_lock = e.service._account_credential_lock
    real_verify = e.service._verify_second_factor
    checks = 0

    async def _rename() -> None:
        assert await store.set_user_username(
            e.user_id, "jdoe-renamed", expected_username="jdoe", audits=()
        )

    async def _roles_lost(*args: Any, **kwargs: Any) -> str | None:
        if window == "role-test":
            await _rename()  # after the role test read the row
        return await real_roles_lost(*args, **kwargs)

    @asynccontextmanager
    async def _queue(username: str) -> AsyncIterator[None]:
        if window == "while-queued":
            await _rename()
        async with real_lock(username):
            yield

    async def _counted(*args: Any, **kwargs: Any) -> bool:
        nonlocal checks
        checks += 1
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(e.service, "_directory_roles_lost", _roles_lost)
    monkeypatch.setattr(e.service, "_account_credential_lock", _queue)
    monkeypatch.setattr(e.service, "_verify_second_factor", _counted)

    answer = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    if window == "none":
        assert answer.ok is True
        assert checks == 1, "the counter did not see the code check"
        return
    assert answer.ok is False and answer.session_lost is True and answer.locked is False
    assert checks == 0, "the code was checked, so its TOTP step was spent"
    # Vault BACKLOG #8242 item 1: the route answers "session ended; sign in again" and the browser
    # drops its token, so the session is ended too. RED when: the refusal leaves it live.
    assert not await _live_session(store, e.token), "the session called lost was left live"
    rows = await store.list_audit(action="auth.mfa_failed")
    assert [(r["actor"], json.loads(r["detail"])) for r in rows] == [
        ("jdoe-renamed", {"reason": "session_lost"})
    ]
    assert await store.list_audit(action="auth.mfa_verified") == []
    user = await store.get_user(e.user_id)
    assert user is not None and user.second_step_failed_attempts == 0


@pytest.mark.parametrize("lands", ["nothing", "rename", "lock-and-rename"])
async def test_a_lock_and_a_key_move_during_the_lookup_answer_locked(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, lands: str
) -> None:
    """BACKLOG #3780 item 2, review of PR 2971. A lock and a rename both land in the directory
    check's role test. Main's dropped re-read found the renamed row, asked its lock and answered
    ``locked`` with the shared locked detail, so the in-queue read asks the lock before it refuses
    a key move. RED when: the key move answers ``session_lost`` and the locked row is never
    written. ``nothing`` and ``rename`` are the controls: nothing landing checks the code once, and
    a rename alone is refused as ``session_lost``."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_roles_lost = e.service._directory_roles_lost
    real_verify = e.service._verify_second_factor
    checks = 0

    async def _roles_lost(*args: Any, **kwargs: Any) -> str | None:
        if lands == "lock-and-rename":
            await _lock_second_step(store, e.user_id)
        if lands != "nothing":
            assert await store.set_user_username(
                e.user_id, "jdoe-renamed", expected_username="jdoe", audits=()
            )
        return await real_roles_lost(*args, **kwargs)

    async def _counted(*args: Any, **kwargs: Any) -> bool:
        nonlocal checks
        checks += 1
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(e.service, "_directory_roles_lost", _roles_lost)
    monkeypatch.setattr(e.service, "_verify_second_factor", _counted)

    answer = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    if lands == "nothing":
        assert answer.ok is True
        assert checks == 1, "the counter did not see the code check"
        return
    assert answer.ok is False and checks == 0
    rows = [(r["actor"], r["detail"]) for r in await store.list_audit(action="auth.mfa_failed")]
    if lands == "rename":
        assert answer.session_lost is True and answer.locked is False
        assert rows == [("jdoe-renamed", json.dumps({"reason": "session_lost"}, sort_keys=True))]
        # Vault BACKLOG #8242 item 1: the key-move refusal ends the session it calls lost.
        assert not await _live_session(store, e.token)
    else:
        assert answer.locked is True and answer.session_lost is False
        assert rows == [("jdoe-renamed", LOCKED_REFUSAL_DETAIL)]
        assert await _live_session(store, e.token), "a lock refusal ended the session"


@pytest.mark.parametrize("lock", [False, True], ids=["control", "lock-cleared-in-the-wait"])
async def test_a_local_rejoin_refuses_a_lock_read_before_it_lets_the_queue_go(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, lock: bool
) -> None:
    """BACKLOG #3780 item 2, review of PR 2971. A local account is renamed and second-step locked
    while its attempt waits; the lock is cleared while the attempt waits to rejoin. Main's one
    in-queue read found the lock and answered ``locked``, so the first pass asks the lock before it
    lets the queue go. RED when: the lock is asked only after the rejoin, so the code is checked
    and the session elevated. ``control`` renames without a lock: the attempt rejoins and the code
    is checked once."""
    a = await _enrolled_local_session(store)
    real_lock = a.service._account_credential_lock
    real_verify = a.service._verify_second_factor
    renamed = f"{a.username}-renamed"
    calls = 0
    checks = 0

    @asynccontextmanager
    async def _queue(username: str) -> AsyncIterator[None]:
        nonlocal calls
        calls += 1
        if calls == 1:
            assert await store.set_user_username(
                a.user_id, renamed, expected_username=a.username, audits=()
            )
            if lock:
                await _lock_second_step(store, a.user_id)
        elif calls == 2 and lock:
            await store.record_login_success(a.user_id, audits=())  # clears the second-step lock
        async with real_lock(username):
            yield

    async def _counted(*args: Any, **kwargs: Any) -> bool:
        nonlocal checks
        checks += 1
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(a.service, "_account_credential_lock", _queue)
    monkeypatch.setattr(a.service, "_verify_second_factor", _counted)

    answer = await a.service.verify_mfa(a.token, a.code)

    if not lock:
        assert answer.ok is True
        assert calls == 3 and checks == 1
        return
    assert answer.ok is False and answer.locked is True
    assert checks == 0, "the code was checked"
    assert calls == 1, "the attempt let its queue go before refusing the lock"
    rows = [r["detail"] for r in await store.list_audit(action="auth.mfa_failed")]
    assert rows == [LOCKED_REFUSAL_DETAIL]


@pytest.mark.parametrize("lapsed", [False, True], ids=["control", "lapsed"])
async def test_a_key_move_with_a_lapse_ends_the_session(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, lapsed: bool
) -> None:
    """BACKLOG #3780 item 2, review of PR 2971. A rename lands in the directory check's role test
    and the temporary credential has lapsed. Main's dropped re-read found the renamed row, and its
    in-queue read then ended the lapsed session with ``auth.temp_password_expired``, so the lapse
    is asked before a key move is refused. RED when: the key move answers ``session_lost`` and
    leaves the lapsed session live. ``control`` has no lapse: the key move is refused as
    ``session_lost`` with its own row and ends the session without a lapse row (vault BACKLOG
    #8242 item 1)."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_roles_lost = e.service._directory_roles_lost
    real_lapsed = e.service._credential_lapsed
    renamed = False

    async def _roles_lost(*args: Any, **kwargs: Any) -> str | None:
        nonlocal renamed
        assert await store.set_user_username(
            e.user_id, "jdoe-renamed", expected_username="jdoe", audits=()
        )
        renamed = True
        return await real_roles_lost(*args, **kwargs)

    def _lapsed_once_renamed(user: Any, now: float) -> bool:
        return (lapsed and renamed) or real_lapsed(user, now)

    monkeypatch.setattr(e.service, "_directory_roles_lost", _roles_lost)
    monkeypatch.setattr(e.service, "_credential_lapsed", _lapsed_once_renamed)

    answer = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert answer.ok is False and answer.session_lost is True
    # Ended either way; vault BACKLOG #8242 item 1 for the control's key-move refusal.
    assert not await _live_session(store, e.token), "the session called lost was left live"
    expired = await store.list_audit(action="auth.temp_password_expired")
    if lapsed:
        assert len(expired) == 1
    else:
        assert expired == []
        assert await _audited_mfa_failures(store) == [{"reason": "session_lost"}]


async def test_an_account_read_lost_in_the_queue_ends_the_live_session(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #8242 item 1. The in-queue account read can come back empty while the session
    is still live, as when a rename or re-key races the seal check's two reads (``_verified``).
    That is answered ``session_lost`` too, which the route turns into "session ended; sign in
    again", so the session is ended as the key-move refusal ends it. RED when: the empty read
    answers ``session_lost`` and leaves the session live."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_lock = e.service._account_credential_lock
    real_load_user = e.service._load_user
    queued = False

    @asynccontextmanager
    async def _queue(username: str) -> AsyncIterator[None]:
        nonlocal queued
        async with real_lock(username):
            queued = True
            yield

    async def _load_user(*args: Any, **kwargs: Any) -> Any:
        if queued:
            return None  # the in-queue read finds no account it can vouch for
        return await real_load_user(*args, **kwargs)

    monkeypatch.setattr(e.service, "_account_credential_lock", _queue)
    monkeypatch.setattr(e.service, "_load_user", _load_user)

    answer = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert queued
    assert answer.ok is False and answer.session_lost is True
    assert not await _live_session(store, e.token), "the session called lost was left live"
    assert await _audited_mfa_failures(store) == [{"reason": "session_lost"}]


@pytest.mark.parametrize("change", ["rename", "re-key"])
async def test_a_directory_object_id_moved_during_the_probe_is_refused(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """Vault BACKLOG #8242 item 4. The directory is asked about the account by the directory object
    id the row read before the lookup holds. A re-key that lands during the probe moves that id
    before the role test reads the row, and the in-queue read compares against the role-test row,
    so on its own it cannot see that the directory vouched for a different id. The id the probe
    asked by is compared too, and a move refuses as a lost session and ends it. RED when: the code
    is checked and the session elevated on a row the directory was not asked about. ``rename`` is
    the control: a rename during the probe moves no key the directory was asked by, so the code is
    checked once and verifies."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_probe = e.service._probe_principal
    real_verify = e.service._verify_second_factor
    checks = 0

    async def _probe_while_the_row_moves(user: Any) -> reconcile.Probe:
        probe = await real_probe(user)
        if change == "rename":
            assert await store.set_user_username(
                e.user_id, "jdoe-renamed", expected_username="jdoe", audits=()
            )
        else:
            # Straight to the column, as the id-less test above plants its row, so the move is the
            # only thing that lands and the session this leg needs stays as it was.
            await store._db.execute(
                "UPDATE users SET directory_object_id = ? WHERE id = ?",
                ("0b7c9e14-5a2d-4f3e-8c61-2d4e6f8a9b0c", e.user_id),
            )
            await store._db.commit()
        return probe

    async def _counted(*args: Any, **kwargs: Any) -> bool:
        nonlocal checks
        checks += 1
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(e.service, "_probe_principal", _probe_while_the_row_moves)
    monkeypatch.setattr(e.service, "_verify_second_factor", _counted)

    answer = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    if change == "rename":
        assert answer.ok is True
        assert checks == 1, "the counter did not see the code check"
        return
    assert answer.ok is False and answer.session_lost is True and answer.locked is False
    assert checks == 0, "the code was checked on a row the directory was not asked about"
    assert not await _live_session(store, e.token), "the session called lost was left live"
    assert await _audited_mfa_failures(store) == [{"reason": "session_lost"}]
    assert await store.list_audit(action="auth.mfa_verified") == []
    user = await store.get_user(e.user_id)
    assert user is not None and user.second_step_failed_attempts == 0


async def test_a_local_rename_while_queued_rejoins_the_queue_under_the_new_name(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 2. A local account's rename while the attempt waits is caught by the
    in-queue re-read: a name that keys a different queue from the one held makes the attempt, once,
    let its queue go, then take the queue of the name it first joined and the queue of the new name
    together, and read and check again; while it waits for them it holds neither. RED when: the
    code is checked without the new name's queue, which attempts reading the new name join
    (BACKLOG #1943)."""
    a = await _enrolled_local_session(store)
    real_lock = a.service._account_credential_lock
    real_verify = a.service._verify_second_factor
    renamed = f"{a.username}-renamed"
    queued_as: list[str] = []
    held_at_check: list[set[str]] = []

    @asynccontextmanager
    async def _queue(username: str) -> AsyncIterator[None]:
        queued_as.append(username)
        if len(queued_as) == 1:
            assert await store.set_user_username(
                a.user_id, renamed, expected_username=a.username, audits=()
            )
        async with real_lock(username):
            yield

    async def _verify(*args: Any, **kwargs: Any) -> bool:
        held_at_check.append(set(a.service._credential_locks))
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(a.service, "_account_credential_lock", _queue)
    monkeypatch.setattr(a.service, "_verify_second_factor", _verify)

    verified = await a.service.verify_mfa(a.token, a.code)

    assert verified.ok is True
    # Queued under the old name, then both queues in key order, once.
    assert queued_as == [a.username, a.username, renamed]
    key = service_module._credential_lock_key
    assert held_at_check == [{key(a.username), key(renamed)}]
    assert a.service._credential_locks == {}
    rows = await store.list_audit(action="auth.mfa_verified")
    assert [r["actor"] for r in rows] == [renamed]


@pytest.mark.parametrize("window", ["probe", "role-test"])
@pytest.mark.parametrize("also", ["totp-off", "lapse"])
async def test_a_lock_set_during_the_lookup_is_refused_as_locked_whatever_else_lands(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, also: str, window: str
) -> None:
    """BACKLOG #3780 item 2. A lock that lands during the lookup, in the probe or in the role test
    that follows it, writes its ``auth.mfa_failed`` locked row when a TOTP disable or a lapse
    landed in the same window, as the re-read the item dropped did. A revocation, a disable or a
    delete landing with it is not covered here: the in-queue read answers those as a lost session
    first, with no lock row. With a self-service TOTP disable it answers
    ``locked``, as main did. With a temporary credential that lapsed, main answered ``locked`` and
    left the session live, never asking about the lapse; now the lapse is asked too and ends the
    session with its ``auth.temp_password_expired`` row, a stronger end state, so both rows are
    written. RED when: the TOTP disable answers first, with no row and no ``locked``, or a lapse
    goes unasked, or either row is missing. The lapse cases fail on main by design."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_probe = e.service._probe_principal
    real_roles_lost = e.service._directory_roles_lost
    real_lapsed = e.service._credential_lapsed
    landed = False

    async def _land() -> None:
        nonlocal landed
        await _lock_second_step(store, e.user_id)
        if also == "totp-off":
            await store.disable_totp(e.user_id)
        landed = True

    async def _probe(user: Any) -> reconcile.Probe:
        probe = await real_probe(user)
        if window == "probe":
            await _land()
        return probe

    async def _roles_lost(*args: Any, **kwargs: Any) -> str | None:
        if window == "role-test":
            await _land()
        return await real_roles_lost(*args, **kwargs)

    def _lapsed_once_landed(user: Any, now: float) -> bool:
        return (also == "lapse" and landed) or real_lapsed(user, now)

    monkeypatch.setattr(e.service, "_probe_principal", _probe)
    monkeypatch.setattr(e.service, "_directory_roles_lost", _roles_lost)
    monkeypatch.setattr(e.service, "_credential_lapsed", _lapsed_once_landed)

    refused = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert landed
    assert await _audited_mfa_failures(store) == [{"reason": "locked"}]
    expired = await store.list_audit(action="auth.temp_password_expired")
    if also == "lapse":
        assert refused.ok is False and refused.session_lost is True and refused.locked is False
        assert len(expired) == 1
        assert not await _live_session(store, e.token), "the lapsed session was not ended"
    else:
        assert refused.ok is False and refused.locked is True and refused.session_lost is False
        assert expired == []
        assert await _live_session(store, e.token)


async def _live_session(store: MessageStore, token: str) -> bool:
    """Whether the session ``token`` names is still there and not revoked."""
    session = await store.get_session(hash_token(token))
    return session is not None and session.revoked_at is None


@pytest.mark.parametrize("account", ["directory", "local"])
async def test_a_lock_and_a_lapse_during_the_wait_end_the_session_and_keep_both_rows(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, account: str
) -> None:
    """BACKLOG #3780 item 2. A lock and a lapse that land while the attempt waits in the queue: the
    lapse ends the session and writes ``auth.temp_password_expired``, answering ``session_lost``,
    as on main, where the lapse was asked ahead of the lock. For a directory account the lock's
    ``auth.mfa_failed`` row is now written too; main wrote none, so that assertion fails on main by
    design. A local account keeps main's order, so it writes no lock row. RED when: the lock
    answers alone and the lapsed session is left live, or the directory lock row is missing, or a
    local account's order moved."""
    if account == "directory":
        e = await _enrolled_directory_session(store, monkeypatch)
        service, token, user_id, code = e.service, e.token, e.user_id, totp.totp(e.secret, now=_T1)
    else:
        a = await _enrolled_local_session(store)
        service, token, user_id, code = a.service, a.token, a.user_id, a.code
    real_lock = service._account_credential_lock
    real_lapsed = service._credential_lapsed
    queued = False

    @asynccontextmanager
    async def _queue_while_both_land(username: str) -> AsyncIterator[None]:
        nonlocal queued
        await _lock_second_step(store, user_id)
        queued = True
        async with real_lock(username):
            yield

    def _lapsed_once_queued(user: Any, now: float) -> bool:
        return queued or real_lapsed(user, now)

    monkeypatch.setattr(service, "_account_credential_lock", _queue_while_both_land)
    monkeypatch.setattr(service, "_credential_lapsed", _lapsed_once_queued)

    refused = await service.verify_mfa(token, code)

    assert queued
    assert refused.ok is False and refused.session_lost is True
    assert len(await store.list_audit(action="auth.temp_password_expired")) == 1
    assert not await _live_session(store, token), "the lapsed session was not ended"
    locked_rows = [{"reason": "locked"}] if account == "directory" else []
    assert await _audited_mfa_failures(store) == locked_rows


@pytest.mark.parametrize("account", ["directory", "local"])
async def test_a_lock_with_totp_off_and_a_lapse_writes_no_factor_lapse_row(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, account: str
) -> None:
    """BACKLOG #3780 item 2. A lock, a TOTP disable and a lapse all land while the attempt waits.
    The account then holds no factor, so no ``auth.temp_password_expired`` row with
    ``proof=factor`` is written for it, and the session is left live, as main left it. A directory
    account answers ``locked`` with its lock row, as the dropped re-read answered a lock that
    landed during the lookup; main answered a lock that landed during the wait with the plain
    refusal instead, so that case differs from main by design, and both refuse. A local account
    keeps main's answer, the plain refusal, with no row. RED when: either account writes a lapse
    row or ends the session, or a local account answers ``locked`` or writes a lock row."""
    if account == "directory":
        e = await _enrolled_directory_session(store, monkeypatch)
        service, token, user_id, code = e.service, e.token, e.user_id, totp.totp(e.secret, now=_T1)
    else:
        a = await _enrolled_local_session(store)
        service, token, user_id, code = a.service, a.token, a.user_id, a.code
    real_lock = service._account_credential_lock
    real_lapsed = service._credential_lapsed
    real_verify = service._verify_second_factor
    landed = False
    checks = 0

    @asynccontextmanager
    async def _queue_while_all_land(username: str) -> AsyncIterator[None]:
        nonlocal landed
        await _lock_second_step(store, user_id)
        await store.disable_totp(user_id)
        landed = True
        async with real_lock(username):
            yield

    def _lapsed_once_landed(user: Any, now: float) -> bool:
        return landed or real_lapsed(user, now)

    async def _counted(*args: Any, **kwargs: Any) -> bool:
        nonlocal checks
        checks += 1
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(service, "_account_credential_lock", _queue_while_all_land)
    monkeypatch.setattr(service, "_credential_lapsed", _lapsed_once_landed)
    monkeypatch.setattr(service, "_verify_second_factor", _counted)

    refused = await service.verify_mfa(token, code)

    assert landed
    assert refused.ok is False and refused.session_lost is False
    assert refused.locked is (account == "directory")
    assert checks == 0
    assert await store.list_audit(action="auth.temp_password_expired") == []
    assert await _live_session(store, token), "the session was ended"
    locked_rows = [{"reason": "locked"}] if account == "directory" else []
    assert await _audited_mfa_failures(store) == locked_rows


@pytest.mark.parametrize("unknown", [True, False], ids=["unknown", "control"])
@pytest.mark.parametrize("leg", ["verify_mfa", "helper-reread"])
async def test_a_directory_answer_of_an_unknown_type_refuses(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, leg: str, unknown: bool
) -> None:
    """BACKLOG #3780 item 2. ``_directory_vouches_for_factor`` carries on only with the vouched
    account row. An answer that is neither a known refusal reason nor that row, here an ``int``,
    refuses as unconfirmed, on ``verify_mfa`` (``reread=False``) and on the re-reading path the
    passkey and enrolment legs take, and its row carries one fixed ``outcome`` slug, never the
    value's own text. RED when: a non-``str`` answer is taken for a vouch, so the code is checked
    or the helper hands back an account, or the row carries the value. ``control`` keeps the real
    answer: the code is checked once and the helper hands back the account."""
    e = await _enrolled_directory_session(store, monkeypatch)
    checks = 0
    real_verify = e.service._verify_second_factor

    async def _unknown_answer(user: Any) -> object:
        return 7

    async def _counted(*args: Any, **kwargs: Any) -> bool:
        nonlocal checks
        checks += 1
        return await real_verify(*args, **kwargs)

    if unknown:
        monkeypatch.setattr(e.service, "_directory_step_up_refusal", _unknown_answer)
    monkeypatch.setattr(e.service, "_verify_second_factor", _counted)

    if leg == "verify_mfa":
        answer: object = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))
    else:
        user = await e.service._load_user(e.user_id)
        assert user is not None
        answer = await e.service._directory_vouches_for_factor(
            e.token, user, event="auth.mfa_failed", client=None, report_lock=True
        )

    if not unknown:
        if leg == "verify_mfa":
            assert isinstance(answer, service_module.Elevation) and answer.ok is True
            assert checks == 1, "the counter did not see the code check"
        else:
            assert not isinstance(answer, service_module.Elevation)
        assert await _audited_mfa_failures(store) == []
        return
    assert isinstance(answer, service_module.Elevation) and answer.ok is False
    assert answer.directory_refusal is not None
    assert checks == 0
    assert await _audited_mfa_failures(store) == [
        {"reason": "directory_unconfirmed", "outcome": service_module._UNKNOWN_DIRECTORY_ANSWER}
    ]


async def test_a_lost_session_after_a_rename_during_the_lookup_names_the_new_name(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 2, the #2291 class. A rename lands during the lookup, and the account is
    deleted while the attempt waits in the queue. The ``session_lost`` row names the account as
    the read after the lookup found it, as the re-read the item dropped did. RED when: it names
    the account as it was before the lookup."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_probe = e.service._probe_principal
    real_lock = e.service._account_credential_lock

    async def _probe_while_renamed(user: Any) -> reconcile.Probe:
        probe = await real_probe(user)
        assert await store.set_user_username(
            e.user_id, "jdoe-renamed", expected_username="jdoe", audits=()
        )
        return probe

    @asynccontextmanager
    async def _queue_while_deleted(username: str) -> AsyncIterator[None]:
        await store.delete_user(e.user_id)
        async with real_lock(username):
            yield

    monkeypatch.setattr(e.service, "_probe_principal", _probe_while_renamed)
    monkeypatch.setattr(e.service, "_account_credential_lock", _queue_while_deleted)

    refused = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert refused.ok is False and refused.session_lost is True
    rows = await store.list_audit(action="auth.mfa_failed")
    lost = [
        r for r in rows if r["detail"] and json.loads(r["detail"]) == {"reason": "session_lost"}
    ]
    assert [r["actor"] for r in lost] == ["jdoe-renamed"]


async def test_an_account_deleted_after_the_rejoin_is_audited_under_its_last_read_name(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 2, the #2291 class. A local account's rename sends the attempt to the new
    name's queue, and the account is deleted while it waits there. RED when: the ``session_lost``
    row names the account as it was before the queue rather than as the first in-queue read found
    it."""
    a = await _enrolled_local_session(store)
    real_lock = a.service._account_credential_lock
    renamed = f"{a.username}-renamed"
    queued_as: list[str] = []

    @asynccontextmanager
    async def _queue(username: str) -> AsyncIterator[None]:
        queued_as.append(username)
        if len(queued_as) == 1:
            assert await store.set_user_username(
                a.user_id, renamed, expected_username=a.username, audits=()
            )
        elif len(queued_as) == 2:
            await store.delete_user(a.user_id)
        async with real_lock(username):
            yield

    monkeypatch.setattr(a.service, "_account_credential_lock", _queue)

    refused = await a.service.verify_mfa(a.token, a.code)

    assert refused.ok is False and refused.session_lost is True
    assert queued_as == [a.username, a.username, renamed]
    rows = await store.list_audit(action="auth.mfa_failed")
    lost = [
        r for r in rows if r["detail"] and json.loads(r["detail"]) == {"reason": "session_lost"}
    ]
    assert [r["actor"] for r in lost] == [renamed]


async def test_a_second_rename_carries_on_in_the_queue_held(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 2. The rejoin runs once, so a name that keeps moving cannot keep an
    attempt cycling through queues. RED when: the rejoin is unbounded (the attempt queues a third
    time) or a second rename refuses the attempt. A second rename of a local account carries on in
    the queues then held, as one during the code check does; the success is still filed under the
    name written last."""
    a = await _enrolled_local_session(store)
    real_lock = a.service._account_credential_lock
    names = [a.username, f"{a.username}-renamed", f"{a.username}-third"]
    queued_as: list[str] = []

    @asynccontextmanager
    async def _queue(username: str) -> AsyncIterator[None]:
        queued_as.append(username)
        if len(queued_as) < len(names):
            step = len(queued_as)
            assert await store.set_user_username(
                a.user_id, names[step], expected_username=names[step - 1], audits=()
            )
        async with real_lock(username):
            yield

    monkeypatch.setattr(a.service, "_account_credential_lock", _queue)

    verified = await a.service.verify_mfa(a.token, a.code)

    assert verified.ok is True
    assert queued_as == [names[0], names[0], names[1]]
    assert a.service._credential_locks == {}
    rows = await store.list_audit(action="auth.mfa_verified")
    assert [r["actor"] for r in rows] == [names[2]]


async def test_a_rename_put_back_while_rejoining_holds_the_first_queue_at_the_check(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 2, review of PR 2971. A local account renamed while its attempt waits,
    then renamed back before the rejoin's read: the account's name keys the queue the attempt first
    joined, which main held at its code check. The rejoin lets its queue go, then takes the queue
    of the name it first joined and the queue of the new name together; while it waits for them it
    holds neither. RED when: the code is checked without the first name's queue, so it runs beside
    attempts that read the name put back and queue on it (BACKLOG #1943), where main's did not."""
    a = await _enrolled_local_session(store)
    real_lock = a.service._account_credential_lock
    real_verify = a.service._verify_second_factor
    renamed = f"{a.username}-renamed"
    calls = 0
    held_at_check: list[set[str]] = []

    @asynccontextmanager
    async def _queue(username: str) -> AsyncIterator[None]:
        nonlocal calls
        calls += 1
        if calls == 1:
            assert await store.set_user_username(
                a.user_id, renamed, expected_username=a.username, audits=()
            )
        elif calls == 2:
            assert await store.set_user_username(
                a.user_id, a.username, expected_username=renamed, audits=()
            )
        async with real_lock(username):
            yield

    async def _verify(*args: Any, **kwargs: Any) -> bool:
        held_at_check.append(set(a.service._credential_locks))
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(a.service, "_account_credential_lock", _queue)
    monkeypatch.setattr(a.service, "_verify_second_factor", _verify)

    verified = await a.service.verify_mfa(a.token, a.code)

    assert verified.ok is True
    assert len(held_at_check) == 1
    assert service_module._credential_lock_key(a.username) in held_at_check[0]
    assert a.service._credential_locks == {}


@pytest.mark.parametrize(
    "change",
    [
        "lock",
        "revoke",
        "disable",
        "factor-off",
        "factor-replaced",
        "factor-replaced-same-stamp",
        "factor-restamped",
        "secret-unopenable",
    ],
)
@pytest.mark.parametrize("account", ["directory", "local"])
async def test_what_lands_during_the_code_check_stops_the_factor_write(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, change: str, account: str
) -> None:
    """BACKLOG #3068, item 2. A revocation, a disable or a factor reset needs no account queue to
    land, and the code check awaits, so the session, the account and its lock are read again right
    before the factor is written, for every account. RED when: a change that lands during a good
    code's check does not stop the write, which would then mark the factor, stamp the window and
    clear the lockout counters. ``factor-replaced`` turns TOTP off and enrols it again with a new
    secret, so the row holds a factor again but not the one the code proved; it is audited
    ``factor_replaced``, apart from a plain disable. ``factor-restamped`` enrols the SAME secret
    again under a new stamp, so only the stamp tells the enrolments apart. ``secret-unopenable``
    does the same and then makes the fresh row's secret fail to open once the code is spent: the
    moved stamp makes the after-check comparison open the cell (BACKLOG #5781: an unmoved row is
    not opened again), so it is refused and audited ``factor_unverified``, never raised."""
    if account == "directory":
        e = await _enrolled_directory_session(store, monkeypatch)
        service, token, user_id, code = e.service, e.token, e.user_id, totp.totp(e.secret, now=_T1)
        secret = e.secret
    else:
        service = AuthService(store, _settings())
        identity, first, _ = await login_admin(service)
        enroll = await service.begin_mfa_enrollment(identity)
        confirmed = await service.confirm_mfa_enrollment(
            identity,
            fresh_totp(enroll.secret),
            token=first,
            # ADR 0207: a directory account's first factor binds only with an issued code.
            enrolment_code=await enrolment_code_for(service, identity.user_id),
        )
        assert confirmed.ok and confirmed.token is not None and confirmed.recovery_codes
        # A fresh session that still owes its factor, proved by a single-use recovery code.
        token = await service._issue_session(
            identity.user_id,
            None,
            mfa_verified=False,
            seed_reauth=False,
            mechanism=SessionMechanism.PASSWORD,
            idp_auth_time=None,
        )
        user_id, code = identity.user_id, confirmed.recovery_codes[0]
        secret = enroll.secret
    real_verify = service._verify_second_factor

    async def _verify_while_something_lands(*args: Any, **kwargs: Any) -> bool:
        good = await real_verify(*args, **kwargs)
        if change == "lock":
            await _lock_second_step(store, user_id)
        elif change == "revoke":
            await store.revoke_session(hash_token(token))
        elif change == "disable":
            await store.set_user_disabled(user_id, disabled=True)
        elif change in ("factor-restamped", "secret-unopenable"):
            before = await store.get_user(user_id)
            assert before is not None and before.totp_enrolled_at is not None
            await store.disable_totp(user_id)
            cell = await store.set_totp_secret(user_id, secret=secret)
            assert cell is not None
            assert await store.enable_totp(
                user_id,
                recovery_code_hashes=[],
                expected_secret_cell=cell,
                now=before.totp_enrolled_at + 1.0,
            )
            if change == "secret-unopenable":

                def _refuse(*_args: object) -> str | None:
                    raise CipherError("synthetic: the cell does not open")

                monkeypatch.setattr(store, "open_totp_secret", _refuse)
        else:
            before = await store.get_user(user_id)
            assert before is not None
            await store.disable_totp(user_id)
            if change.startswith("factor-replaced"):
                cell = await store.set_totp_secret(user_id, secret=_REPLACING_SECRET)
                assert cell is not None
                # ``-same-stamp`` gives the new enrolment the old one's stamp, so only the secret
                # tells them apart; the other passes an explicit, different stamp.
                stamp = before.totp_enrolled_at if change.endswith("same-stamp") else _T1
                assert stamp is not None
                assert await store.enable_totp(
                    user_id, recovery_code_hashes=[], expected_secret_cell=cell, now=stamp
                )
        return good

    monkeypatch.setattr(service, "_verify_second_factor", _verify_while_something_lands)

    refused = await service.verify_mfa(token, code)

    assert refused.ok is False
    assert refused.session_lost is (change in ("revoke", "disable"))
    assert refused.locked is (change == "lock")
    reason = {
        "lock": "locked",
        "factor-off": "factor_removed",
        "factor-replaced": "factor_replaced",
        "factor-replaced-same-stamp": "factor_replaced",
        "factor-restamped": "factor_replaced",
        "secret-unopenable": "factor_unverified",
    }.get(change, "session_lost")
    assert {"reason": reason} in await _audited_mfa_failures(store)
    session = await store.get_session(hash_token(token))
    assert session is not None
    assert session.mfa_verified_at is None and session.reauth_at is None
    if change == "lock":
        user = await store.get_user(user_id)
        assert user is not None and user.second_step_locked_until is not None  # not cleared


#: Each case: the change landing during the check, whether the code sent is the correct one, and the
#: reason it is refused with (``None``: charged as a wrong code).
_CHANGED_FACTOR_CASES: dict[str, tuple[str, bool, str | None]] = {
    "factor-off": ("factor-off", True, "factor_removed"),
    "factor-replaced": ("factor-replaced", True, "factor_replaced"),
    "factor-replaced-same-stamp": ("factor-replaced-same-stamp", True, "factor_replaced"),
    "wrong-code-meets-a-change": ("factor-off", False, None),
    "wrong-code": ("none", False, None),
}


@pytest.mark.parametrize("case", list(_CHANGED_FACTOR_CASES))
async def test_a_factor_changed_during_the_check_charges_no_lockout(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """BACKLOG #3780 item 1. A self-service disable or re-enrolment takes no queue and clears the
    recovery codes the check spends, so a CORRECT recovery code whose factor is turned off, or
    turned off and enrolled again, while the code is checked fails its spend. RED when: that code
    falls through to the wrong-code branch, which charges the second-step lockout, rather than
    being refused with its own reason. ``-same-stamp`` gives the new enrolment the old stamp, so
    only the secret tells them apart. The controls: a WRONG code is charged whether or not a change
    lands during its check, since it matched nothing."""
    change, correct, reason = _CHANGED_FACTOR_CASES[case]
    service = AuthService(store, _settings())
    identity, first, _ = await login_admin(service)
    enroll = await service.begin_mfa_enrollment(identity)
    confirmed = await service.confirm_mfa_enrollment(
        identity,
        fresh_totp(enroll.secret),
        token=first,
        # ADR 0207: a directory account's first factor binds only with an issued code.
        enrolment_code=await enrolment_code_for(service, identity.user_id),
    )
    assert confirmed.ok and confirmed.token is not None and confirmed.recovery_codes
    user_id = identity.user_id
    real_verify = service._verify_second_factor

    async def _verify_while_the_factor_changes(*args: Any, **kwargs: Any) -> bool:
        # The check holds the row it loaded, so a change landing now is one it cannot see.
        before = await store.get_user(user_id)
        assert before is not None
        if change != "none":
            await store.disable_totp(user_id)
        if change.startswith("factor-replaced"):
            cell = await store.set_totp_secret(user_id, secret=_REPLACING_SECRET)
            assert cell is not None
            stamp = before.totp_enrolled_at if change.endswith("same-stamp") else _T1
            assert stamp is not None
            assert await store.enable_totp(
                user_id, recovery_code_hashes=[], expected_secret_cell=cell, now=stamp
            )
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(service, "_verify_second_factor", _verify_while_the_factor_changes)
    code = confirmed.recovery_codes[0] if correct else "ZZZZ-ZZZZ-ZZZZ"

    refused = await service.verify_mfa(confirmed.token, code)

    assert refused.ok is False and refused.locked is False and refused.session_lost is False
    user = await store.get_user(user_id)
    assert user is not None
    if reason is None:
        assert user.second_step_failed_attempts == 1
        return
    assert {"reason": reason} in await _audited_mfa_failures(store)
    assert user.second_step_failed_attempts == 0
    # No plain wrong-code row: the refusal is audited once, with its reason.
    rows = await store.list_audit(action="auth.mfa_failed")
    assert all(r["detail"] for r in rows)


@pytest.mark.parametrize("change", ["reset", "admin-replace"])
async def test_a_factor_changed_with_the_sessions_revoked_answers_a_lost_session(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """BACKLOG #3780 item 1, the review of PR 2392 at 5d8901d8. An MFA reset, or an administrator's
    replace, turns the factor off (and enrols a new one) and revokes the sessions, so a CORRECT
    recovery code checked meanwhile fails its spend on a session that no longer authenticates. RED
    when: the failed-spend branch answers ``factor_removed`` or ``factor_replaced`` with
    ``session_lost`` unset, because it skipped the holder re-read the proved branch runs. The code
    matched, so it is still charged nothing."""
    service = AuthService(store, _settings())
    identity, first, _ = await login_admin(service)
    enroll = await service.begin_mfa_enrollment(identity)
    confirmed = await service.confirm_mfa_enrollment(
        identity,
        fresh_totp(enroll.secret),
        token=first,
        # ADR 0207: a directory account's first factor binds only with an issued code.
        enrolment_code=await enrolment_code_for(service, identity.user_id),
    )
    assert confirmed.ok and confirmed.token is not None and confirmed.recovery_codes
    token = confirmed.token
    user_id = identity.user_id
    real_verify = service._verify_second_factor

    async def _verify_while_an_admin_changes_the_factor(*args: Any, **kwargs: Any) -> bool:
        # The check holds the row it loaded, so a change landing now is one it cannot see.
        await store.disable_totp(user_id)
        if change == "admin-replace":
            cell = await store.set_totp_secret(user_id, secret=_REPLACING_SECRET)
            assert cell is not None
            assert await store.enable_totp(
                user_id, recovery_code_hashes=[], expected_secret_cell=cell, now=_T1
            )
        await store.revoke_session(hash_token(token))
        return await real_verify(*args, **kwargs)

    monkeypatch.setattr(service, "_verify_second_factor", _verify_while_an_admin_changes_the_factor)

    refused = await service.verify_mfa(token, confirmed.recovery_codes[0])

    assert refused.ok is False and refused.session_lost is True and refused.locked is False
    failures = await _audited_mfa_failures(store)
    assert {"reason": "session_lost"} in failures
    assert {"reason": "factor_removed"} not in failures
    assert {"reason": "factor_replaced"} not in failures
    user = await store.get_user(user_id)
    assert user is not None and user.second_step_failed_attempts == 0


#: Each case: what lands with the factor turned off during the check, and what the refusal is:
#: ``session_lost``, ``locked``, or ``charged`` (the re-read raised, which proves no change).
_FAILED_SPEND_REREAD_CASES = {
    "disable": "session_lost",
    "lock": "locked",
    "reread-raises": "charged",
}


@pytest.mark.parametrize("change", list(_FAILED_SPEND_REREAD_CASES))
async def test_the_failed_spend_reread_answers_the_holder_first(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """BACKLOG #3780 item 1, the review of PR 2392. A CORRECT recovery code whose factor is turned
    off during the check fails its spend, and the branch that then asks why reads the session, the
    account and its lock first. RED when: an account disabled meanwhile answers ``factor_removed``
    rather than a lost session, a lock landing meanwhile is not answered ``locked``, or either
    charges the matched code; or when a re-read that raises is not charged (fail closed)."""
    outcome = _FAILED_SPEND_REREAD_CASES[change]
    service = AuthService(store, _settings())
    identity, first, _ = await login_admin(service)
    enroll = await service.begin_mfa_enrollment(identity)
    confirmed = await service.confirm_mfa_enrollment(
        identity,
        fresh_totp(enroll.secret),
        token=first,
        # ADR 0207: a directory account's first factor binds only with an issued code.
        enrolment_code=await enrolment_code_for(service, identity.user_id),
    )
    assert confirmed.ok and confirmed.token is not None and confirmed.recovery_codes
    user_id = identity.user_id
    real_verify = service._verify_second_factor

    async def _verify_while_something_lands(*args: Any, **kwargs: Any) -> bool:
        await store.disable_totp(user_id)
        if change == "disable":
            await store.set_user_disabled(user_id, disabled=True)
        elif change == "lock":
            await _lock_second_step(store, user_id)
        return await real_verify(*args, **kwargs)

    async def _reread_fails(*_args: Any, **_kwargs: Any) -> object:
        raise RuntimeError("synthetic: the holder re-read failed")

    monkeypatch.setattr(service, "_verify_second_factor", _verify_while_something_lands)
    if change == "reread-raises":
        monkeypatch.setattr(service, "_factor_holder_current", _reread_fails)

    refused = await service.verify_mfa(confirmed.token, confirmed.recovery_codes[0])

    assert refused.ok is False
    assert refused.session_lost is (outcome == "session_lost")
    assert refused.locked is (outcome == "locked")
    failures = await _audited_mfa_failures(store)
    assert {"reason": "factor_removed"} not in failures
    if outcome == "session_lost":
        assert {"reason": "session_lost"} in failures
    user = await store.get_user(user_id)
    assert user is not None
    # The lock case's one failure is the lock itself; the code adds none.
    assert user.second_step_failed_attempts == (0 if outcome == "session_lost" else 1)


async def test_a_rename_during_the_code_check_is_audited_under_the_new_name(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3068 (the #2291 class). A directory rename needs no account queue to land, so the
    success is filed under the name the row holds when the factor is written. RED when: the
    ``auth.mfa_verified`` row names the account as it was before the rename."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_verify = e.service._verify_second_factor

    async def _verify_while_renamed(*args: Any, **kwargs: Any) -> bool:
        good = await real_verify(*args, **kwargs)
        assert await store.set_user_username(
            e.user_id, "jdoe-renamed", expected_username="jdoe", audits=()
        )
        return good

    monkeypatch.setattr(e.service, "_verify_second_factor", _verify_while_renamed)

    verified = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert verified.ok
    rows = await store.list_audit(action="auth.mfa_verified")
    assert [r["actor"] for r in rows] == ["jdoe-renamed"]


async def test_a_replayed_code_checked_across_a_rename_is_charged_under_the_new_name(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 1, the review of PR 2392 at fcac75a5. A replayed code MATCHES but fails its
    spend with the factor unchanged, so it is charged as a wrong code, and against the row the
    holder re-read returned: a rename landing during the check must not leave the wrong-code row
    and the lockout naming the account as it was. RED when: the ``auth.mfa_failed`` row names the
    old username, or the replay is not charged."""
    e = await _enrolled_directory_session(store, monkeypatch)
    (second,) = await _more_sessions(e, 1)
    code = totp.totp(e.secret, now=_T1)
    assert (await e.service.verify_mfa(e.token, code)).ok
    real_verify = e.service._verify_second_factor

    async def _verify_while_renamed(*args: Any, **kwargs: Any) -> bool:
        good = await real_verify(*args, **kwargs)
        assert await store.set_user_username(
            e.user_id, "jdoe-renamed", expected_username="jdoe", audits=()
        )
        return good

    monkeypatch.setattr(e.service, "_verify_second_factor", _verify_while_renamed)

    refused = await e.service.verify_mfa(second, code)

    assert refused.ok is False and refused.session_lost is False and refused.locked is False
    rows = await store.list_audit(action="auth.mfa_failed")
    assert [r["actor"] for r in rows] == ["jdoe-renamed"]
    user = await store.get_user(e.user_id)
    assert user is not None and user.second_step_failed_attempts == 1


async def test_a_secret_that_does_not_open_for_the_check_still_takes_a_recovery_code(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3068, review of the merged head; BACKLOG #5783, owner ruling 2026-11-28. A TOTP
    cell that does not open before the code is checked never raises, and a valid recovery code
    still verifies while the cell stays unopenable. RED when: verify_mfa raises ``CipherError``,
    or the recovery code is refused."""
    service = AuthService(store, _settings())
    identity, first, _ = await login_admin(service)
    enroll = await service.begin_mfa_enrollment(identity)
    confirmed = await service.confirm_mfa_enrollment(
        identity,
        fresh_totp(enroll.secret),
        token=first,
        # ADR 0207: a directory account's first factor binds only with an issued code.
        enrolment_code=await enrolment_code_for(service, identity.user_id),
    )
    assert confirmed.ok and confirmed.recovery_codes
    token = await service._issue_session(
        identity.user_id,
        None,
        mfa_verified=False,
        seed_reauth=False,
        mechanism=SessionMechanism.PASSWORD,
        idp_auth_time=None,
    )

    def _refuses(*_args: Any) -> str | None:
        raise CipherError("synthetic: the cell does not open")

    monkeypatch.setattr(store, "open_totp_secret", _refuses)

    assert (await service.verify_mfa(token, confirmed.recovery_codes[0])).ok


async def _more_sessions(e: _Enrolled, count: int) -> list[str]:
    """``count`` further sessions on the enrolled directory account, each still owing its factor."""
    tokens = []
    for _ in range(count):
        minted = await e.service._complete_ad_login(_PRINCIPAL, None, mfa_verified=False)
        assert minted.token is not None
        tokens.append(minted.token)
    return tokens


def _wrong_code(e: _Enrolled) -> str:
    live = totp.totp(e.secret, now=_T1)
    return f"{(int(live[0]) + 1) % 10}{live[1:]}"


async def test_a_slow_lookup_does_not_hold_the_accounts_credential_queue(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``verify_mfa`` takes the per-account queue (BACKLOG #1943) before the directory
    lookup, so one slow lookup stalls every other attempt on that account.

    The first attempt's lookup blocks until the test releases it. While it is blocked the queue
    must be empty, and a second attempt on the same account must get through its own lookup, its
    code check and its failure count. Only then is the first lookup released."""
    e = await _enrolled_directory_session(
        store, monkeypatch, settings=_settings(max_sessions_per_user=0)
    )
    (second,) = await _more_sessions(e, 1)
    first_in_lookup = asyncio.Event()
    release_first = asyncio.Event()
    lookups = 0

    async def _probe(user: object) -> reconcile.Probe:
        nonlocal lookups
        lookups += 1
        if lookups == 1:
            first_in_lookup.set()
            await release_first.wait()
        return reconcile.Probe(e.user_id, "jdoe", reconcile.ProbeOutcome.PRESENT)

    monkeypatch.setattr(e.service, "_probe_principal", _probe)
    wrong = _wrong_code(e)
    first = asyncio.ensure_future(e.service.verify_mfa(e.token, wrong))
    try:
        await asyncio.wait_for(first_in_lookup.wait(), timeout=5)
        assert e.service._credential_locks == {}, "the queue is held across the directory lookup"

        # The queue is free, so the second attempt runs to the end while the first is still asking.
        other = await asyncio.wait_for(e.service.verify_mfa(second, wrong), timeout=5)

        assert not first.done()
        assert other.ok is False and other.locked is False
        user = await store.get_user(e.user_id)
        assert user is not None and user.second_step_failed_attempts == 1
    finally:
        release_first.set()
        result = await asyncio.wait_for(first, timeout=5)
    assert result.ok is False
    user = await store.get_user(e.user_id)
    assert user is not None and user.second_step_failed_attempts == 2
    assert e.service._credential_locks == {}


async def test_a_burst_on_a_directory_account_gets_exactly_threshold_code_checks(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the lock check after the lookup and the count after the code check are not one
    step per account (BACKLOG #1943), so a burst gets one code check per attempt.

    Every attempt passes the first lock check and then waits in its lookup until all of them are
    there, so all of them read the account unlocked before any code is checked. Only the check
    inside the per-account queue can then stop the attempts after the locking one. The same
    barrier proves the lookups run side by side: held inside the queue, they could not all meet."""
    threshold, burst = 3, 5
    settings = _settings(lockout_threshold=threshold, lockout_minutes=15, max_sessions_per_user=0)
    e = await _enrolled_directory_session(store, monkeypatch, settings=settings)
    tokens = [e.token, *await _more_sessions(e, burst - 1)]
    in_lookup = 0
    all_in_lookup = asyncio.Event()

    async def _probe(user: object) -> reconcile.Probe:
        nonlocal in_lookup
        in_lookup += 1
        if in_lookup == burst:
            all_in_lookup.set()
        await all_in_lookup.wait()
        return reconcile.Probe(e.user_id, "jdoe", reconcile.ProbeOutcome.PRESENT)

    checks = 0
    real_check = e.service._verify_second_factor

    async def _counted(user: object, code: str, **kwargs: Any) -> bool:
        nonlocal checks
        checks += 1
        return await real_check(user, code, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(e.service, "_probe_principal", _probe)
    monkeypatch.setattr(e.service, "_verify_second_factor", _counted)
    wrong = _wrong_code(e)

    results = await asyncio.wait_for(
        asyncio.gather(*(e.service.verify_mfa(t, wrong) for t in tokens)), timeout=10
    )

    assert in_lookup == burst
    assert not any(r.ok for r in results)
    assert checks == threshold, "codes past the lock check were still checked"
    assert sum(1 for r in results if r.locked) == burst - threshold
    user = await store.get_user(e.user_id)
    assert user is not None and user.second_step_failed_attempts == threshold
    assert user.second_step_locked_until is not None
    assert user.failed_attempts == 0
    assert e.service._credential_locks == {}


async def test_a_directory_account_with_no_directory_configured_is_refused(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An AD row left behind after the directory is unwired has nothing to confirm it, so it fails
    closed rather than renewing on the engine row alone."""
    e = await _enrolled_directory_session(store, monkeypatch)
    unwired = AuthService(store, AuthSettings(mfa_verify_min_elapsed_seconds=0))

    refused = await unwired.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert refused.ok is False and refused.directory_refusal is DirectoryRefusal.UNCONFIRMED
    assert {"reason": DIRECTORY_UNCONFIRMED, "outcome": "not_configured"} in (
        await _audited_mfa_failures(store)
    )


async def test_a_local_account_is_never_probed(store: MessageStore) -> None:
    """A local account's second factor is unchanged, and it costs no directory round trip."""
    directory = _Directory(_PRINCIPAL)
    service = AuthService(store, _settings(), ldap=directory)  # type: ignore[arg-type]
    identity, token, _ = await login_admin(service)
    enroll = await service.begin_mfa_enrollment(identity)
    confirmed = await service.confirm_mfa_enrollment(
        identity,
        fresh_totp(enroll.secret),
        token=token,
        # ADR 0207: a directory account's first factor binds only with an issued code.
        enrolment_code=await enrolment_code_for(service, identity.user_id),
    )
    assert confirmed.ok and confirmed.recovery_codes

    verified = await service.verify_mfa(confirmed.token, confirmed.recovery_codes[0])

    assert verified.ok is True
    assert directory.probes == []


@pytest.mark.parametrize(
    ("cause", "outcome", "refusal"),
    [
        ("disabled", "disabled", DirectoryRefusal.UNCONFIRMED),
        ("outage", "unavailable", DirectoryRefusal.UNCONFIRMED),
        ("demotion", "directory_roles_demoted", DirectoryRefusal.DEMOTED),
    ],
)
async def test_the_route_says_which_fix_clears_the_directory_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cause: str,
    outcome: str,
    refusal: DirectoryRefusal,
) -> None:
    """The API answers 403, not the wrong-code 401, with the text for the fix that clears the cause
    (BACKLOG #3082; docs/SECURITY.md states which). A demotion is told to sign in again, which takes
    the roles the groups grant now. A disabled account or an outage is told to try later or ask an
    administrator, and never to sign out: a new sign-in fails the same way, and the working session
    would be gone. RED when the outage text tells the operator to sign out, or the demotion text
    only to wait. Neither names a group or a role."""
    engine = await Engine.create(
        tmp_path / "mfa_directory.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        if cause == "demotion":
            e = await _mapped_session(engine.store, monkeypatch, _OPERATORS, _VIEWERS)
            e.directory.principal = replace(_PRINCIPAL, groups=frozenset({_VIEWERS}))
        else:
            e = await _enrolled_directory_session(engine.store, monkeypatch)
            e.directory.answer = DirectoryAnswer.DISABLED
            e.directory.unreachable = cause == "outage"
        transport = httpx.ASGITransport(
            app=create_app(engine, auth=e.service), client=("127.0.0.1", 123)
        )
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r = await c.post(
                "/auth/mfa-verify",
                json={"code": totp.totp(e.secret, now=_T1)},
                headers={"Authorization": f"Bearer {e.token}"},
            )
        assert r.status_code == 403
        detail = r.json()["detail"]
        if refusal is DirectoryRefusal.DEMOTED:
            assert "access changed in the directory" in detail
            assert "sign out and sign in again" in detail
            assert "try again later" not in detail
        else:
            assert "directory could not confirm this account" in detail
            assert "try again later" in detail and "ask an administrator" in detail
            assert "sign out" not in detail and "sign in" not in detail
        for internal in (
            "MF-Operators",
            "MF-Viewers",
            "operator",
            "viewer",
            "demoted",
            "group",
            "role",
        ):
            assert internal not in detail
        # The cause the test set is the one the engine met: the precise reason is on the audit row.
        audited = [row["outcome"] for row in await _audited_mfa_failures(engine.store)]
        assert audited == [outcome]
    finally:
        await engine.stop()


async def test_the_route_refuses_and_does_not_500_when_the_lookup_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2241, where the operator meets it: a lookup fault that is not an LdapError used to
    reach the route as a 500. It is the same 403 refusal as any other unconfirmed account."""
    engine = await Engine.create(
        tmp_path / "mfa_directory_raises.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        e = await _enrolled_directory_session(engine.store, monkeypatch)
        e.directory.raises = KeyError("userAccountControl")
        transport = httpx.ASGITransport(
            app=create_app(engine, auth=e.service), client=("127.0.0.1", 123)
        )
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r = await c.post(
                "/auth/mfa-verify",
                json={"code": totp.totp(e.secret, now=_T1)},
                headers={"Authorization": f"Bearer {e.token}"},
            )
        assert r.status_code == 403
        assert "directory could not confirm this account" in r.json()["detail"]
    finally:
        await engine.stop()


@pytest.mark.parametrize("change", ["revoke", "disable"])
async def test_a_session_lost_while_queued_is_audited_once(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """BACKLOG #3780 item 2. ``verify_mfa`` reads the session and the account again once it holds
    the account's queue, and a session revoked or an account disabled while it waited answers
    ``session_lost``. RED when: that refusal writes no ``auth.mfa_failed`` row, as the
    ``session_lost`` refusal ``_factor_holder_current`` gives does, or writes two, or names the
    account as it was before a rename that landed with the change (#2291 class). The code is never
    checked, so nothing is charged."""
    e = await _enrolled_directory_session(store, monkeypatch)
    real_lock = e.service._account_credential_lock

    @asynccontextmanager
    async def _queue_while_something_lands(username: str) -> AsyncIterator[None]:
        assert await store.set_user_username(
            e.user_id, "jdoe-renamed", expected_username="jdoe", audits=()
        )
        if change == "revoke":
            await store.revoke_session(hash_token(e.token))
        else:
            await store.set_user_disabled(e.user_id, disabled=True)
        async with real_lock(username):
            yield

    monkeypatch.setattr(e.service, "_account_credential_lock", _queue_while_something_lands)

    refused = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert refused.ok is False and refused.session_lost is True and refused.locked is False
    rows = await store.list_audit(action="auth.mfa_failed")
    lost = [
        r for r in rows if r["detail"] and json.loads(r["detail"]) == {"reason": "session_lost"}
    ]
    assert [r["actor"] for r in lost] == ["jdoe-renamed"]
    user = await store.get_user(e.user_id)
    assert user is not None and user.second_step_failed_attempts == 0


async def test_the_directory_check_asks_the_shared_provider_reading(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 2. ``_directory_vouches_for_factor`` decides whether an account is a
    directory account through ``_is_directory_account``, the one reading the rest of the service
    uses (BACKLOG #3117). RED when: it reads ``auth_provider`` itself, so a reading taught a new
    provider would leave this check behind. Here the shared reading calls the account local, so
    the directory is not asked."""
    e = await _enrolled_directory_session(store, monkeypatch)
    monkeypatch.setattr(service_module, "_is_directory_account", lambda user: False)

    verified = await e.service.verify_mfa(e.token, totp.totp(e.secret, now=_T1))

    assert verified.ok is True  # control: the leg reached the check and passed it
    assert e.directory.probes == []


async def test_the_session_loader_refuses_a_revoked_row(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3780 item 2. The premise the second-factor legs rest on when they ask no
    ``revoked_at`` of the session they load: ``_load_session`` answers ``None`` for a revoked row.
    RED when: the loader hands a revoked row back, which would let those legs act on it."""
    e = await _enrolled_directory_session(store, monkeypatch)
    assert await e.service._load_session(hash_token(e.token)) is not None  # control
    await store.revoke_session(hash_token(e.token))

    assert await e.service._load_session(hash_token(e.token)) is None


@pytest.mark.parametrize(
    "method",
    [
        "verify_mfa",
        "_factor_holder_current",
        "_enrolment_too_early",
        "begin_webauthn_assertion",
        "finish_webauthn_assertion",
    ],
)
def test_the_second_factor_legs_ask_no_revoked_at_of_a_loaded_session(method: str) -> None:
    """BACKLOG #3780 item 2. A ``revoked_at`` test after ``_load_session`` can never be true, by
    the premise the test above pins, so these legs carry none on the ``session`` they load. RED
    when: one comes back."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(getattr(AuthService, method))))
    nodes = list(ast.walk(tree))
    assert len(nodes) >= 1
    # Every local the leg binds from `_load_session(...)`, whatever it is named.
    loaded = {
        target.id
        for node in nodes
        if isinstance(node, ast.Assign)
        and any(
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "_load_session"
            for call in ast.walk(node.value)
        )
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    # THE CONTROL: the leg loads its session here, so a leg turned into a delegate fails rather
    # than passing the absence below on a body that never loads one. A check moved into a helper
    # the leg calls, or spelt `getattr(session, "revoked_at")`, is not seen.
    assert loaded
    reads = [
        node.lineno
        for node in nodes
        if isinstance(node, ast.Attribute)
        and isinstance(node.ctx, ast.Load)
        and node.attr == "revoked_at"
        and isinstance(node.value, ast.Name)
        and node.value.id in loaded
    ]
    assert reads == []


async def _map_fails(*_: object) -> bool:
    """The service's map seal check, switched to fail (ADR 0217 slice 1b: it is awaitable now)."""
    return False
