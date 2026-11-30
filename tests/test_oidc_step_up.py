# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The federated step-up leg and the session mechanism field (BACKLOG #296, #295).

ADR 0184 item (iv) adds ``sessions.auth_mechanism``: how a session was minted. ADR 0142 Amendment B
gives it its one consumer: a session the federated login minted steps up at the IdP, with
``max_age=0`` and ``prompt=login``, and never by a password.

Hermetic, on the ``test_auth_oidc_service`` scaffolding: the ``id_token`` is minted with the shipped
signer over a throwaway key and the token exchange is stubbed at the seam the service calls. The
cross-backend half of the field (persisted at mint, carried by rotation) is in
``tests/_session_rotation_contract.py``, which the Postgres and SQL Server suites also run.
"""

from __future__ import annotations

import ast
import asyncio
import json
import logging
import time
import urllib.parse
from collections.abc import Callable, Coroutine
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from _totp_clock import pin_totp_clock
from cryptography.hazmat.primitives.asymmetric import rsa

import messagefoundry
from messagefoundry.auth import oidc, totp
from messagefoundry.auth.identity import SessionMechanism
from messagefoundry.auth.ldap import AdPrincipal, DirectoryAnswer, DirectoryBind, DirectoryProbe
from messagefoundry.auth.service import (
    DIRECTORY_IDENTITY_CONFLICT,
    DIRECTORY_OBJECT_ID_MISSING,
    DIRECTORY_ROLES_DEMOTED,
    FLOW_PURPOSE_MISMATCH,
    IDP_STEP_UP_REQUIRED,
    STEP_UP_ACTION_SESSION_TERMINATE,
    STEP_UP_IDP_AUTH_TIME_MISSING,
    STEP_UP_IDP_AUTH_TIME_NOT_LATER,
    STEP_UP_NOT_FRESH,
    STEP_UP_SUBJECT_MISMATCH,
    AuthService,
    OidcStepUpFlow,
    _raised_in_an_outage,
)
from messagefoundry.auth.tokens import hash_token, mint_token
from messagefoundry.config.settings import AuthSettings
from messagefoundry.store.crypto import CipherError
from messagefoundry.store.row_seal import TransitSealUnavailableError
from messagefoundry.store.store import MessageStore, SessionRecord
from tests._admin_account import ADMIN_USERNAME, login_admin
from tests._ast_sites import call_sites, find_funcs, parse_source
from tests._enrolment_code import enrolment_code_for
from tests.test_auth_oidc_service import (
    AUTH_CODE,
    DEFAULT_SUB,
    PRINCIPAL,
    _audit_rows,
    _claims,
    _FakeLdap,
    _flow,
    _mint,
    _oidc_login,
    _service,
    _stub_exchange,
)

ORIGIN = "https://ops.example"
#: A second directory account, with no federated binding, so Windows SSO still signs it in.
UNBOUND_PRINCIPAL = AdPrincipal(
    username="asmith",
    display_name="A Smith",
    email="a@corp.example",
    dn="CN=asmith,DC=corp,DC=example",
    groups=PRINCIPAL.groups,
    directory_object_id="guid-asmith",
)
NEXT = "/ui/config/reload"


@pytest.fixture(scope="module")
def rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(autouse=True)
def _no_failure_pad(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _no_sleep(deadline: float) -> None:
        return None

    monkeypatch.setattr("messagefoundry.auth.service._sleep_until", _no_sleep)


class _CountingLdap(_FakeLdap):
    """Records every password bind, so a test can prove none was attempted."""

    def __init__(self, principal: AdPrincipal | None = PRINCIPAL) -> None:
        super().__init__(principal)
        self.binds: list[str] = []

    def authenticate(self, username: str, password: str, **_: object) -> DirectoryBind:
        self.binds.append(username)
        return super().authenticate(username, password)


async def _oidc_session(
    service: AuthService,
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: rsa.RSAPrivateKey,
    *,
    client: str | None = None,
    **claim_over: Any,
) -> str:
    out = await _oidc_login(service, monkeypatch, rsa_key, client=client, **claim_over)
    assert out.ok and out.token is not None, out
    return out.token


async def _begin(
    service: AuthService, token: str, *, purpose: str | None = None, client: str = "10.0.0.9"
) -> tuple[str, str]:
    return await service.begin_oidc_step_up(
        token, return_to=NEXT, purpose=purpose, client=client, public_origin=ORIGIN
    )


def _staged(service: AuthService, flow_id: str) -> oidc.PendingFlow:
    assert service._oidc_flows is not None
    flow = service._oidc_flows.peek(flow_id)
    assert flow is not None
    return flow


async def _return_from_idp(
    service: AuthService,
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: rsa.RSAPrivateKey,
    flow_id: str,
    *,
    client: str | None = "10.0.0.9",
    **claim_over: Any,
) -> Any:
    """Answer the staged flow the way the IdP would, with claims the test may vary."""
    flow = _staged(service, flow_id)
    claim_over.setdefault("nonce", flow.nonce)
    claim_over.setdefault("auth_time", time.time())
    _stub_exchange(monkeypatch, _mint(rsa_key, _claims(**claim_over)))
    return await service.complete_oidc_step_up(
        flow_id=flow_id, state=flow.state, code=AUTH_CODE, client=client, public_origin=ORIGIN
    )


async def _mechanism(store: MessageStore, token: str) -> str | None:
    session = await store.get_session(hash_token(token))
    assert session is not None
    return session.auth_mechanism


# --- the field: each mint path states its mechanism -------------------------------------------------


async def test_a_federated_session_is_minted_as_oidc_and_a_kerberos_one_as_kerberos(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0184 item (iv): two mechanisms, and the SESSION says which ran.

    Two directory accounts, because one account no longer holds both: a bound account is refused
    Windows SSO, and the bind ends the sessions it held (vault BACKLOG #2609)."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        federated = await _oidc_session(service, monkeypatch, rsa_key)
        kerberos = await service._complete_ad_login(UNBOUND_PRINCIPAL, None, mfa_verified=False)
        assert kerberos.ok and kerberos.token is not None
        assert await _mechanism(store, federated) == SessionMechanism.OIDC.value
        assert await _mechanism(store, kerberos.token) == SessionMechanism.KERBEROS.value
        assert await service.session_steps_up_at_idp(federated)
        assert not await service.session_steps_up_at_idp(kerberos.token)
    finally:
        await store.close()


# --- the regression: an OIDC session cannot step up with a password ---------------------------------


async def test_an_oidc_session_cannot_step_up_with_a_password(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``reauth`` re-binds a password for a session the federated login minted.

    The directory would ACCEPT this password (the fake answers every bind), so a pass here is the
    refusal itself and not a wrong password. Nothing is sent to the directory and nothing is charged:
    the caller asked the wrong leg, it did not guess wrong."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _CountingLdap()
        service = await _service(store, rsa_key, ldap=ldap)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        identity = await service.identity_for_token(token)
        assert identity is not None

        elevation = await service.reauth(identity, "correct-horse", token=token)

        assert not elevation.ok and elevation.idp_step_up_required
        assert not elevation.session_lost
        assert ldap.binds == [], "a password was sent to the directory for an OIDC session"
        assert await service.identity_for_token(token) is not None, "the session must survive"
        assert not await service.has_recent_step_up(token)
        user = await store.get_user(identity.user_id)
        assert user is not None and user.failed_attempts == 0
        rows = [json.loads(str(r["detail"])) for r in await _audit_rows(store, "auth.reauth")]
        assert rows[-1]["reason"] == IDP_STEP_UP_REQUIRED and rows[-1]["ok"] is False
    finally:
        await store.close()


async def test_a_kerberos_session_of_the_same_account_keeps_the_password_leg(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """The inverse: the refusal keys on the SESSION, so a Kerberos session still re-binds (ADR 0142
    Amendment B: "those sessions keep their existing step-up"). The account has no binding, because
    a bound account holds no Kerberos session (vault BACKLOG #2609)."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _CountingLdap()
        service = await _service(store, rsa_key, ldap=ldap, bind=None)
        login = await service._complete_ad_login(PRINCIPAL, None, mfa_verified=False)
        assert login.ok and login.token is not None and login.identity is not None

        elevation = await service.reauth(login.identity, "pw", token=login.token)

        assert elevation.ok and not elevation.idp_step_up_required
        assert ldap.binds == ["jdoe"]
    finally:
        await store.close()


# --- the start leg -----------------------------------------------------------------------------------


async def test_the_step_up_request_sends_max_age_zero_and_prompt_login(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key, oidc_prompt="select_account")
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, url = await _begin(service, token)
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        assert query["max_age"] == "0"
        # prompt=login REPLACES the operator's configured prompt: select_account could answer from
        # the IdP's existing session, which is the single sign-on a step-up must not reuse.
        assert query["prompt"] == "login"
        flow = _staged(service, flow_id)
        assert flow.step_up_session_hash == hash_token(token)
        assert flow.return_to == NEXT
        assert flow.issued_at > 0
        # BACKLOG #3374: the flow names the user whose session staged it, which the callback
        # charges the ceremony budget under because it cannot read the session cookie.
        identity = await service.identity_for_token(token)
        assert identity is not None
        assert flow.step_up_user_id == identity.user_id
        assert service.oidc_step_up_flow(flow_id) == OidcStepUpFlow(identity.user_id, NEXT)
    finally:
        await store.close()


async def test_a_non_oidc_session_cannot_start_the_idp_leg(rsa_key: rsa.RSAPrivateKey) -> None:
    store = await MessageStore.open(":memory:")
    try:
        # An account with no binding: a bound one holds no Kerberos session (vault BACKLOG #2609).
        service = await _service(store, rsa_key, bind=None)
        login = await service._complete_ad_login(PRINCIPAL, None, mfa_verified=False)
        assert login.token is not None
        with pytest.raises(oidc.FlowError):
            await _begin(service, login.token)
    finally:
        await store.close()


def test_a_step_up_url_refuses_a_second_prompt() -> None:
    with pytest.raises(ValueError, match="prompt=login"):
        oidc.build_authorization_url(
            authorization_endpoint="https://idp.example/authorize",
            client_id="c",
            redirect_uri="https://ops.example/ui/oidc/callback",
            state="s",
            nonce="n",
            code_challenge="x",
            scopes=["openid"],
            max_age=300,
            prompt="consent",
            step_up=True,
        )


# --- the callback: success -------------------------------------------------------------------------


async def test_a_fresh_idp_proof_elevates_rotates_and_grants(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The success path runs the password leg's order: stamp, rotate, then the action grant."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token, purpose=STEP_UP_ACTION_SESSION_TERMINATE)

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id)

        assert out.ok and out.reason is None and out.return_to == NEXT
        new = out.elevation.token
        assert new is not None and new != token
        assert await service.identity_for_token(token) is None, "the old token still works"
        assert await service.identity_for_token(new) is not None
        assert await service.has_recent_step_up(new)
        assert await service.mfa_satisfied(new), "rotation dropped mfa_verified_at"
        assert await _mechanism(store, new) == SessionMechanism.OIDC.value
        assert await service.has_action_step_up(new, STEP_UP_ACTION_SESSION_TERMINATE)
        rows = [json.loads(str(r["detail"])) for r in await _audit_rows(store, "auth.reauth")]
        assert rows[-1]["ok"] is True and rows[-1]["mech"] == "oidc"
        # Single use: the flow is gone.
        assert service.oidc_step_up_flow(flow_id) is None
    finally:
        await store.close()


async def test_the_idp_step_up_re_anchors_the_session_and_clears_the_new_address_signal(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``POST /me/reauth`` refuses an ``oidc`` session, so the IdP leg is how such a session clears
    the admin new-address signal. Without the re-anchor, every admin action from the new address
    would demand another step-up.

    The browser starts the step-up from one address and returns from another, on purpose. This pins
    today's behaviour: the session moves to the callback's address. The signal still fires for any
    other address."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key, admin_new_ip_step_up=True)
        _stub_exchange(monkeypatch, _mint(rsa_key, _claims()))
        login = await service.authenticate_oidc(
            AUTH_CODE,
            _flow(),
            redirect_uri="https://ops.example/ui/oidc/callback",
            client="10.0.0.1",
        )
        assert login.ok and login.token is not None, login
        token = login.token
        anchored = await store.get_session(hash_token(token))
        assert anchored is not None and anchored.client == "10.0.0.1"
        assert await service.flag_new_client_ip(token, "10.0.0.9", path=NEXT)

        flow_id, _url = await _begin(service, token, client="10.0.0.8")
        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, client="10.0.0.9")

        assert out.ok, out
        new = out.elevation.token
        assert new is not None
        session = await store.get_session(hash_token(new))
        assert session is not None and session.client == "10.0.0.9"
        assert not await service.flag_new_client_ip(new, "10.0.0.9", path=NEXT)
        # Moved, not disarmed: the old anchor and the start leg's address both count as new now.
        assert await service.flag_new_client_ip(new, "10.0.0.1", path=NEXT)
        assert await service.flag_new_client_ip(new, "10.0.0.8", path=NEXT)
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("start", "callback", "start_client", "moved"),
    [
        # The re-anchor test's own pair: started at one address, returned from another.
        ("10.0.0.8", "10.0.0.9", "10.0.0.8", True),
        ("10.0.0.9", "10.0.0.9", "10.0.0.9", False),
        # One host in two spellings: compared as the new-address signal compares (BACKLOG #2159).
        ("::ffff:10.0.0.9", "10.0.0.9", "::ffff:10.0.0.9", False),
        ("127.0.0.1", "::1", "127.0.0.1", False),
        # An address missing on either leg proves no move either way.
        ("", "10.0.0.9", None, None),
        ("10.0.0.8", None, "10.0.0.8", None),
    ],
    ids=["moved", "same", "mapped-same-host", "loopback", "start-unknown", "callback-unknown"],
)
async def test_the_step_up_row_records_whether_the_address_moved_mid_ceremony(
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    start: str,
    callback: str | None,
    start_client: str | None,
    moved: bool | None,
) -> None:
    """BACKLOG #2160. The start leg stages its caller's address and the callback re-anchors to its
    own. The success row records both and whether they differ. A move is recorded, never refused,
    and the anchor stays on the callback's address: either change is an ADR 0142 Amendment B
    ruling."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token, client=start)
        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, client=callback)

        assert out.ok, out
        assert out.elevation.token is not None
        session = await store.get_session(hash_token(out.elevation.token))
        assert session is not None
        if callback is not None:  # with none, the store keeps the earlier anchor
            assert session.client == callback
        rows = await _audit_rows(store, "auth.reauth")
        assert len(rows) == 1, rows
        row = rows[0]
        assert row["client"] == callback
        detail = json.loads(str(row["detail"]))
        assert detail["ok"] is True
        assert detail["start_client"] == start_client
        assert detail["client_moved"] is moved
    finally:
        await store.close()


async def test_a_refusal_after_the_flow_is_redeemed_records_the_address_fields(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: a step-up refused after its flow was redeemed leaves out ``start_client`` and
    ``client_moved``, which the success row carries (vault BACKLOG #3145 item 4). They come from the
    flow the start leg staged, never from the token."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token, client="10.0.0.8")
        stale = _staged(service, flow_id).issued_at - 2 * service._settings.oidc_clock_skew_seconds
        out = await _return_from_idp(
            service, monkeypatch, rsa_key, flow_id, client="10.0.0.9", auth_time=stale - 1
        )

        assert not out.ok and out.reason == STEP_UP_NOT_FRESH
        detail = json.loads(str((await _audit_rows(store, "auth.reauth"))[-1]["detail"]))
        assert detail["reason"] == STEP_UP_NOT_FRESH
        assert (detail["start_client"], detail["client_moved"]) == ("10.0.0.8", True)
    finally:
        await store.close()


async def test_a_refusal_before_the_state_matches_records_no_address_fields(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for vault BACKLOG #3145 item 4: before ``state`` matches, the callback is not
    shown to belong to the flow, so its row compares nothing with the flow's start address."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token, client="10.0.0.8")
        out = await service.complete_oidc_step_up(
            flow_id=flow_id, state="forged", code=AUTH_CODE, client="10.0.0.9", public_origin=ORIGIN
        )

        assert not out.ok and out.reason == "state_mismatch"
        detail = json.loads(str((await _audit_rows(store, "auth.reauth"))[-1]["detail"]))
        assert "start_client" not in detail and "client_moved" not in detail
    finally:
        await store.close()


# --- the callback: every refusal elevates nothing -----------------------------------------------------


async def _assert_untouched(service: AuthService, token: str) -> None:
    assert await service.identity_for_token(token) is not None, "a refusal ended the session"
    assert not await service.has_recent_step_up(token), "a refusal opened the step-up window"


async def test_an_idp_answer_from_before_the_request_is_refused(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the engine trusts an IdP that ignored max_age=0 and answered from its own session.

    ``auth_time`` two skew-widths before the flow was staged is still inside
    ``oidc_max_age_seconds``, so the sign-in ladder accepts it. Only the step-up check refuses it.

    The sign-in is older still, so the stored IdP ``auth_time`` (BACKLOG #2143) does not refuse this
    answer. What refuses it is the engine-clock test, which that item kept."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        skew = service._settings.oidc_clock_skew_seconds
        token = await _oidc_session(
            service, monkeypatch, rsa_key, auth_time=time.time() - 10 * skew
        )
        flow_id, _url = await _begin(service, token)
        stale = _staged(service, flow_id).issued_at - 2 * skew - 1
        held = await store.get_session(hash_token(token))
        assert held is not None and held.idp_auth_time is not None
        assert stale > held.idp_auth_time, "the stored auth_time would refuse this on its own"

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, auth_time=stale)

        assert not out.ok and out.reason == STEP_UP_NOT_FRESH
        assert out.error and "max_age=0" in out.error
        await _assert_untouched(service, token)
        # Filed under the staged session's account, not an anonymous actor.
        assert (await _audit_rows(store, "auth.reauth"))[-1]["actor"] == "jdoe"
    finally:
        await store.close()


# --- freshness against the IdP's own clock (BACKLOG #2143, ADR 0142 AC-15) --------------------------


async def _seed_oidc_session(store: MessageStore, *, idp_auth_time: float | None) -> str:
    """An ``oidc`` session for ``jdoe`` written straight into the store, past the mint guard, so a
    test can hold a NULL ``idp_auth_time`` as a row from before the column would."""
    user = await store.get_user_by_username("jdoe")
    assert user is not None
    token = mint_token()
    assert await store.create_session(
        token_hash=hash_token(token),
        user_id=user.id,
        expires_at=time.time() + 3600,
        seed_reauth=False,
        auth_mechanism=SessionMechanism.OIDC.value,
        idp_auth_time=idp_auth_time,
    )
    return token


async def _held_auth_time(store: MessageStore, token: str) -> float | None:
    session = await store.get_session(hash_token(token))
    assert session is not None
    return session.idp_auth_time


async def test_the_sign_in_stores_the_raw_idp_auth_time(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the session stores the clamped ``min(auth_time, now)`` the lifetime cap uses, or
    nothing. An IdP clock ahead of ours, inside the skew, shows the difference."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        ahead = time.time() + 30.5
        token = await _oidc_session(service, monkeypatch, rsa_key, auth_time=ahead)
        assert await _held_auth_time(store, token) == ahead
    finally:
        await store.close()


async def test_an_idp_answering_from_the_sign_in_within_the_skew_is_refused(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the residual AC-15 named is open again. An IdP that ignores ``max_age=0`` answers
    with the sign-in's own ``auth_time``. That is inside the engine-clock skew, so only the stored
    IdP value can refuse it. A later ``auth_time`` from the same IdP still passes."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        signed_in_at = await _held_auth_time(store, token)
        assert signed_in_at is not None
        flow_id, _url = await _begin(service, token)
        skew = service._settings.oidc_clock_skew_seconds
        assert signed_in_at >= _staged(service, flow_id).issued_at - skew, "not inside the skew"

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, auth_time=signed_in_at)

        assert not out.ok and out.reason == STEP_UP_IDP_AUTH_TIME_NOT_LATER
        rows = [json.loads(str(r["detail"])) for r in await _audit_rows(store, "auth.reauth")]
        assert rows and rows[-1]["reason"] == STEP_UP_IDP_AUTH_TIME_NOT_LATER, rows
        await _assert_untouched(service, token)
        assert await _held_auth_time(store, token) == signed_in_at, "a refusal moved the value"

        flow_id, _url = await _begin(service, token)
        later = await _return_from_idp(
            service, monkeypatch, rsa_key, flow_id, auth_time=signed_in_at + 1
        )
        assert later.ok, later
    finally:
        await store.close()


async def test_a_replayed_step_up_answer_is_refused_the_second_time(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: a successful step-up does not write its ``auth_time`` back. The IdP answers a
    second step-up with the first one's ``auth_time``, which is still inside the engine-clock skew
    and later than the sign-in's, so only the write-back refuses it. Rotation carries the value."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token)
        first_at = time.time()
        first = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, auth_time=first_at)
        assert first.ok, first
        rotated = first.elevation.token
        assert rotated is not None
        assert await _held_auth_time(store, rotated) == first_at, "not written back, or not carried"

        flow_id, _url = await _begin(service, rotated)
        replay = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, auth_time=first_at)

        assert not replay.ok and replay.reason == STEP_UP_IDP_AUTH_TIME_NOT_LATER
        assert await service.identity_for_token(rotated) is not None
        assert await _held_auth_time(store, rotated) == first_at
    finally:
        await store.close()


@pytest.mark.parametrize(("held", "elevates"), [(None, False), (1.0, True)], ids=["null", "held"])
async def test_an_oidc_session_with_no_stored_auth_time_is_refused(
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    held: float | None,
    elevates: bool,
) -> None:
    """RED when: an ``oidc`` session with no stored IdP ``auth_time`` (a row written before the
    column existed) steps up at all. Nothing can be compared, so it is refused with its own reason,
    not the engine-clock ``step_up_not_fresh``. The control arm is the same row holding a value,
    which elevates on the same answer."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _seed_oidc_session(store, idp_auth_time=held)
        assert await _held_auth_time(store, token) == held
        flow_id, _url = await _begin(service, token)

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id)

        if elevates:
            assert out.ok, out
        else:
            assert not out.ok and out.reason == STEP_UP_IDP_AUTH_TIME_MISSING
            rows = [json.loads(str(r["detail"])) for r in await _audit_rows(store, "auth.reauth")]
            assert rows and rows[-1]["reason"] == STEP_UP_IDP_AUTH_TIME_MISSING, rows
            await _assert_untouched(service, token)
    finally:
        await store.close()


def test_the_idp_clock_refusals_have_their_own_reasons_and_say_sign_in_again() -> None:
    """BACKLOG #2143. RED when: the IdP-clock refusals fold back into ``step_up_not_fresh``, or the
    missing-value text offers a retry. A retry on a session holding no IdP ``auth_time`` cannot
    pass, so that text sends the operator to sign in again and nowhere else. The not-later text
    offers a retry first, which a later IdP answer can pass, then the new sign-in (ADR 0142 AC-15).
    The engine-clock refusal keeps its own text."""
    from messagefoundry.auth.service import _STEP_UP_ERRORS

    assert STEP_UP_NOT_FRESH == "step_up_not_fresh"
    assert STEP_UP_IDP_AUTH_TIME_MISSING == "step_up_idp_auth_time_missing"
    assert STEP_UP_IDP_AUTH_TIME_NOT_LATER == "step_up_idp_auth_time_not_later"
    missing = _STEP_UP_ERRORS[STEP_UP_IDP_AUTH_TIME_MISSING].lower()
    assert "sign in again" in missing, missing
    for retry_word in ("try", "again later", "in a moment"):
        assert retry_word not in missing, (retry_word, missing)
    not_later = _STEP_UP_ERRORS[STEP_UP_IDP_AUTH_TIME_NOT_LATER].lower()
    assert "try again" in not_later and "sign in again" in not_later, not_later
    assert not_later.index("try again") < not_later.index("sign in again"), not_later
    assert "max_age=0" in not_later, not_later
    assert "Try again" in _STEP_UP_ERRORS[STEP_UP_NOT_FRESH]


async def test_an_account_gone_from_the_directory_is_refused(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The password re-bind this leg replaces failed for a deleted or disabled AD object, so the IdP
    leg asks the directory too, even though the IdP signed the user in."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _CountingLdap()
        service = await _service(store, rsa_key, ldap=ldap)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token)
        ldap._principal = None  # the directory no longer returns the account

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id)

        assert not out.ok and out.reason == "not_in_directory"
        await _assert_untouched(service, token)
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("answer_id", "reason"),
    [
        ("guid-someone-else", DIRECTORY_IDENTITY_CONFLICT),
        (None, DIRECTORY_OBJECT_ID_MISSING),
        ("guid-jdoe", None),
    ],
    ids=["another-object", "no-id", "same-object"],
)
async def test_a_directory_answer_for_another_object_is_refused_before_its_groups(
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    answer_id: str | None,
    reason: str | None,
) -> None:
    """BACKLOG #3174 (engine PR 2110, item 11). RED when: the IdP leg trusts the groups of a
    directory answer whose object id is not the row's own. The lookup is keyed on that id, but a
    directory that does not check it could answer for whoever holds the name now. The answer here
    keeps the account's groups, so only the id test can refuse it. The same-object arm elevates."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _CountingLdap()
        service = await _service(store, rsa_key, ldap=ldap)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token)
        ldap._principal = replace(PRINCIPAL, directory_object_id=answer_id)

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id)

        if reason is None:
            assert out.ok, out
        else:
            assert not out.ok and out.reason == reason
            rows = [json.loads(str(r["detail"])) for r in await _audit_rows(store, "auth.reauth")]
            assert rows and rows[-1]["reason"] == reason, rows
            await _assert_untouched(service, token)
    finally:
        await store.close()


@pytest.mark.parametrize("held", [None, "sign-in"], ids=["missing", "not-later"])
async def test_the_idp_clock_test_refuses_before_the_directory_is_asked(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch, held: str | None
) -> None:
    """BACKLOG #3174 (engine PR 2110, item 4). RED when: the directory lookup moves ahead of the
    IdP-clock test. ADR 0142 AC-16 orders the freshness tests before the directory checks, so an
    answer the IdP clock refuses costs no directory round trip and is never filed as a directory
    reason. The directory here would refuse too, so the reason also shows which test ran first."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _CountingLdap()
        service = await _service(store, rsa_key, ldap=ldap)
        if held is None:
            token = await _seed_oidc_session(store, idp_auth_time=None)
            answered_at = time.time()
            expected = STEP_UP_IDP_AUTH_TIME_MISSING
        else:
            token = await _oidc_session(service, monkeypatch, rsa_key)
            signed_in_at = await _held_auth_time(store, token)
            assert signed_in_at is not None
            answered_at = signed_in_at
            expected = STEP_UP_IDP_AUTH_TIME_NOT_LATER
        flow_id, _url = await _begin(service, token)
        ldap.resolved.clear()
        ldap._principal = None  # the directory would refuse as not_in_directory

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, auth_time=answered_at)

        assert not out.ok and out.reason == expected
        assert ldap.resolved == [], "the directory was asked before the IdP-clock test"
    finally:
        await store.close()


async def test_an_oidc_session_is_never_minted_without_an_idp_auth_time(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #3174 (engine PR 2110, item 3). RED when: a caller that reaches ``_issue_session``
    directly, past ``_complete_ad_login``'s guard, can mint an ``oidc`` session holding NULL. Every
    IdP step-up on such a session is refused, so the mint itself refuses, and writes nothing. The
    control is the same call with a value, which mints."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        user = await store.get_user_by_username("jdoe")
        assert user is not None
        with pytest.raises(ValueError, match="IdP auth_time"):
            await service._issue_session(
                user.id,
                None,
                mfa_verified=False,
                seed_reauth=False,
                mechanism=SessionMechanism.OIDC,
                idp_auth_time=None,
            )
        assert await store.list_sessions(user.id) == []
        token = await service._issue_session(
            user.id,
            None,
            mfa_verified=False,
            seed_reauth=False,
            mechanism=SessionMechanism.OIDC,
            idp_auth_time=time.time(),
        )
        assert await _mechanism(store, token) == SessionMechanism.OIDC.value
    finally:
        await store.close()


def test_issue_session_is_the_only_engine_caller_of_create_session() -> None:
    """BACKLOG #3174. The guard above sits in ``_issue_session`` because it is the one place the
    engine mints a session. A second caller of ``Store.create_session`` would mint past it, so this
    pins that there is none. Call nodes are counted in the AST, so a comment or a docstring cannot
    hide or fake one, and a call inside a nested function counts once. The text test only skips
    files that cannot hold a call."""
    root = Path(messagefoundry.__file__).parent
    sites: dict[str, int] = {}
    for path in sorted(root.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if "create_session" not in source:
            continue
        found = call_sites(parse_source(source), "create_session")
        if found:
            sites[path.relative_to(root).as_posix()] = len(found)
    assert sites == {"auth/service.py": 1}, sites
    service = parse_source((root / "auth" / "service.py").read_text(encoding="utf-8"))
    [issuer] = find_funcs(service, "_issue_session")
    assert len(call_sites(issuer, "create_session")) == 1


#: A second mapped group, for the demotion arms below (BACKLOG #2154). Synthetic.
_VIEWERS = "cn=mf-viewers,dc=corp,dc=example"


@pytest.mark.parametrize(
    ("now_in", "elevates"),
    [
        (frozenset(), False),
        (frozenset({_VIEWERS}), False),
        (PRINCIPAL.groups, True),
        (PRINCIPAL.groups | {_VIEWERS}, True),
    ],
    ids=["every-role-lost", "moved-to-another-role", "unchanged", "promoted"],
)
async def test_an_account_demoted_in_the_directory_since_sign_in_is_refused(
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    now_in: frozenset[str],
    elevates: bool,
) -> None:
    """BACKLOG #2154. RED when: the IdP leg elevates a session whose account lost a role in the
    directory after it signed in, or refuses one whose groups are unchanged or only grew.

    The roles are compared by id, as the TOTP and passkey legs compare them (#2240), so a move to
    another role refuses even though it is not a strict subset. A refusal writes no roles."""
    store = await MessageStore.open(":memory:")
    try:
        ldap = _CountingLdap()
        service = await _service(store, rsa_key, ldap=ldap)
        await service.set_ad_group_map(
            [("cn=mf-ops,dc=corp,dc=example", "operator"), (_VIEWERS, "viewer")], actor="admin"
        )
        token = await _oidc_session(service, monkeypatch, rsa_key)
        user_id = await _user_id(service, token)
        assert set(await store.get_user_role_ids(user_id)) == {"operator"}
        flow_id, _url = await _begin(service, token)
        ldap._principal = replace(PRINCIPAL, groups=now_in)

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id)

        rows = [json.loads(str(r["detail"])) for r in await _audit_rows(store, "auth.reauth")]
        assert len(rows) == 1, rows
        if elevates:
            assert out.ok, out
            assert rows[0]["ok"] is True
        else:
            assert not out.ok and out.reason == DIRECTORY_ROLES_DEMOTED
            assert out.error and "sign in again" in out.error, out.error
            assert "administrator" not in out.error, out.error
            assert rows[0] == {
                "ok": False,
                "provider": "ad",
                "mech": "oidc",
                "reason": DIRECTORY_ROLES_DEMOTED,
                # Both legs at the helpers' default address (vault BACKLOG #3145 item 4).
                "start_client": "10.0.0.9",
                "client_moved": False,
            }
            await _assert_untouched(service, token)
        assert set(await store.get_user_role_ids(user_id)) == {"operator"}, "roles were written"
    finally:
        await store.close()


async def test_a_role_map_that_fails_its_seal_is_not_called_a_demotion(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3082: a failing role map grants nothing, so every stored role would read as lost.
    The IdP leg refuses it with its own reason, whose text never says to sign out: a new sign-in
    reads the same map. RED when it is refused as a demotion."""
    from messagefoundry.auth import service as service_module
    from messagefoundry.auth.service import DIRECTORY_ROLE_MAP_UNSEALED

    store = await MessageStore.open(":memory:")
    try:
        ldap = _CountingLdap()
        service = await _service(store, rsa_key, ldap=ldap)
        await service.set_ad_group_map(
            [("cn=mf-ops,dc=corp,dc=example", "operator")], actor="admin"
        )
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token)
        monkeypatch.setattr(service_module, "ad_map_seal_ok_async", _map_fails)

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id)

        assert not out.ok and out.reason == DIRECTORY_ROLE_MAP_UNSEALED
        assert out.error and "sign out" not in out.error.lower(), out.error
        assert "administrator" in out.error, out.error
        # The row comes from the bound refuse partial, so it carries the flow's address fields as
        # the demotion arm's row does (vault BACKLOG #3145 item 4). Pins the merge of main's #3082
        # reason with that partial.
        rows = [json.loads(str(r["detail"])) for r in await _audit_rows(store, "auth.reauth")]
        assert rows == [
            {
                "ok": False,
                "provider": "ad",
                "mech": "oidc",
                "reason": DIRECTORY_ROLE_MAP_UNSEALED,
                "start_client": "10.0.0.9",
                "client_moved": False,
            }
        ], rows
        await _assert_untouched(service, token)
    finally:
        await store.close()


async def test_a_different_idp_subject_is_refused(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The IdP signed in someone, but not the identity bound to this session's account."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token)

        out = await _return_from_idp(
            service, monkeypatch, rsa_key, flow_id, sub=DEFAULT_SUB + "-someone-else"
        )

        assert not out.ok and out.reason == STEP_UP_SUBJECT_MISMATCH
        assert not out.elevation.session_lost
        await _assert_untouched(service, token)
    finally:
        await store.close()


@pytest.mark.parametrize("which", ["engine-clock-stale", "idp-clock-not-later"])
async def test_another_persons_older_idp_answer_is_a_subject_mismatch_not_stale(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    """BACKLOG #2143. RED when: either freshness test runs before the subject check again.

    Another person's IdP session answers with an ``auth_time`` that exactly one freshness test
    refuses. ``engine-clock-stale`` is older than the staged moment less the skew, but later than
    the older sign-in this arm holds, so only the engine-clock test refuses it.
    ``idp-clock-not-later`` is inside the skew but equal to the value this session holds, so only
    the IdP-clock test refuses it. The subject test refuses both.
    The audit row must say subject mismatch, which is the signal that another person's IdP session
    answered; a freshness reason would hide it. Both answers pass the claims ladder."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        skew = service._settings.oidc_clock_skew_seconds
        signed_in = {"engine-clock-stale": time.time() - 10 * skew, "idp-clock-not-later": None}
        over: dict[str, Any] = {} if signed_in[which] is None else {"auth_time": signed_in[which]}
        token = await _oidc_session(service, monkeypatch, rsa_key, **over)
        held = await _held_auth_time(store, token)
        assert held is not None
        flow_id, _url = await _begin(service, token)
        floor = _staged(service, flow_id).issued_at - skew
        if which == "engine-clock-stale":
            answered_at = floor - skew - 1
            assert held < answered_at < floor, "only the engine-clock test should refuse this arm"
        else:
            answered_at = held
            assert answered_at >= floor, "only the IdP-clock test should refuse this arm"

        out = await _return_from_idp(
            service,
            monkeypatch,
            rsa_key,
            flow_id,
            sub=DEFAULT_SUB + "-someone-else",
            auth_time=answered_at,
        )

        assert not out.ok and out.reason == STEP_UP_SUBJECT_MISMATCH
        rows = [json.loads(str(r["detail"])) for r in await _audit_rows(store, "auth.reauth")]
        assert len(rows) == 1, rows
        assert rows[0]["reason"] == STEP_UP_SUBJECT_MISMATCH
        await _assert_untouched(service, token)
    finally:
        await store.close()


async def test_a_session_revoked_mid_flight_is_not_elevated(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token)
        await service.logout(token, client=None, proven_at=None)

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id)

        assert not out.ok and out.elevation.session_lost
    finally:
        await store.close()


async def test_a_wrong_state_is_refused(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token)
        out = await service.complete_oidc_step_up(
            flow_id=flow_id, state="forged", code=AUTH_CODE, client=None, public_origin=ORIGIN
        )
        assert not out.ok and out.reason == "state_mismatch"
        await _assert_untouched(service, token)
        # PEEKED, not popped: a forged callback must not cancel the step-up in flight.
        assert service.oidc_step_up_flow(flow_id) is not None
        rows = await _audit_rows(store, "auth.reauth")
        assert rows[-1]["actor"] == "<oidc>", "an unverified refusal was filed under the account"
    finally:
        await store.close()


async def test_a_step_up_flow_never_mints_and_a_sign_in_flow_never_elevates(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each completion refuses the other kind of flow, so a cookie swap cannot cross the legs."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        step_up_id, _url = await _begin(service, token)
        flow = _staged(service, step_up_id)
        _stub_exchange(monkeypatch, _mint(rsa_key, _claims(nonce=flow.nonce)))
        sessions_before = len(await store.list_sessions(await _user_id(service, token)))

        login = await service.complete_oidc_login(
            flow_id=step_up_id, state=flow.state, code=AUTH_CODE, client=None, public_origin=ORIGIN
        )

        assert not login.ok and login.reason == FLOW_PURPOSE_MISMATCH and login.token is None
        assert len(await store.list_sessions(await _user_id(service, token))) == sessions_before

        sign_in_id, _url = await service.begin_oidc_login(client=None, public_origin=ORIGIN)
        sign_in = _staged(service, sign_in_id)
        out = await service.complete_oidc_step_up(
            flow_id=sign_in_id,
            state=sign_in.state,
            code=AUTH_CODE,
            client=None,
            public_origin=ORIGIN,
        )
        assert not out.ok and out.reason == FLOW_PURPOSE_MISMATCH
        await _assert_untouched(service, token)
    finally:
        await store.close()


async def test_the_sign_in_abandon_refuses_a_step_up_flow_as_the_wrong_kind(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3198. ``abandon_oidc_login`` re-checks the kind of flow it consumed, as the other
    completions do, so a step-up flow that reaches the sign-in leg is audited as
    ``flow_purpose_mismatch`` rather than as the route's ``idp_error``."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token)
        state = _staged(service, flow_id).state

        consumed = await service.abandon_oidc_login(
            flow_id, state=state, reason="idp_error", client="10.0.0.9"
        )

        assert consumed is True
        assert service._oidc_flows is not None and service._oidc_flows.peek(flow_id) is None
        reasons = [
            json.loads(str(r["detail"]))["reason"]
            for r in await _audit_rows(store, "auth.login_failed")
        ]
        assert reasons == [FLOW_PURPOSE_MISMATCH], reasons
    finally:
        await store.close()


async def test_an_abandoned_step_up_consumes_the_flow_and_keeps_the_continuation(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The user cancelled at the IdP: the operator lands back on the page they started from."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        flow_id, _url = await _begin(service, token)

        forged = await service.abandon_oidc_step_up(
            flow_id, state="forged", reason="idp_error", client=None
        )
        # A cancel without the flow's own state (any page can send error=) consumes nothing.
        assert not forged.ok and forged.reason == "state_mismatch"
        assert service.oidc_step_up_flow(flow_id) is not None

        out = await service.abandon_oidc_step_up(
            flow_id, state=_staged(service, flow_id).state, reason="idp_error", client=None
        )

        assert not out.ok and out.reason == "idp_error" and out.return_to == NEXT
        assert service.oidc_step_up_flow(flow_id) is None
        await _assert_untouched(service, token)
    finally:
        await store.close()


async def _user_id(service: AuthService, token: str) -> str:
    identity = await service.identity_for_token(token, activity=False)
    assert identity is not None
    return identity.user_id


# --- the known-address record (vault BACKLOG #2145) --------------------------------------------------


@pytest.mark.parametrize(("require_mfa", "recorded"), [(False, ["10.0.0.9"]), (True, [])])
async def test_the_idp_step_up_records_its_address_only_for_an_account_that_owes_no_factor(
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    require_mfa: bool,
    recorded: list[str],
) -> None:
    """A step-up is how a first-seen address passes its challenge, so the IdP leg writes the
    callback's address to the account's known-address record. It writes only for an account that
    owes no second factor, asked of the account and not of this session's own MFA stamp. Under the
    shipped ``require_mfa`` every directory account owes one (the directory floor), so there the
    step-up writes nothing, even though the IdP re-proved the MFA claim. A later sign-in from the
    host records it once that sign-in finishes.

    The sign-in passes no client address, so it writes nothing itself; the row the first case finds
    can only have come from the step-up."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key, require_mfa=require_mfa)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        uid = await _user_id(service, token)
        assert await store.list_known_login_addresses(uid, since=0.0) == []
        flow_id, _url = await _begin(service, token, client="10.0.0.8")

        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id, client="10.0.0.9")

        assert out.ok, out
        assert await store.list_known_login_addresses(uid, since=0.0) == recorded
    finally:
        await store.close()


# --- BACKLOG #2142: a TOTP code completes an OIDC session's factor but opens no window ---------------
#
# Seat decision under owner delegation 2026-10-08, not an owner ruling (ADR 0142 Amendment F). It
# extends ADR 0142 Amendment B: an OIDC session's step-up window and its address anchor move only at
# the IdP. A local session's code still opens the window, which the last test pins.

_T0 = 1_700_000_000.0
_T1 = _T0 + totp.DEFAULT_PERIOD


class _ProbingLdap(_FakeLdap):
    """Also answers ``verify_mfa``'s directory check (BACKLOG #2023) with the account present."""

    def probe_principal(self, username: str, *, object_id: str | None = None) -> DirectoryProbe:
        return DirectoryProbe(DirectoryAnswer.FOUND, PRINCIPAL)


async def _enrol_totp(
    service: AuthService, monkeypatch: pytest.MonkeyPatch, token: str
) -> tuple[str, str, tuple[str, ...]]:
    """Enrol a TOTP on the session's account; return ``(secret, the session's rotated token, the
    recovery codes)``.

    The enrolment spends ``_T0``'s step, so the code the test verifies uses ``_T1``'s."""
    identity = await service.identity_for_token(token, activity=False)
    assert identity is not None
    pin_totp_clock(monkeypatch, _T0)
    enroll = await service.begin_mfa_enrollment(identity)
    confirmed = await service.confirm_mfa_enrollment(
        identity,
        totp.totp(enroll.secret, now=_T0),
        token=token,
        # ADR 0207: an unstamped federated session (the claim gate off) needs an issued code.
        enrolment_code=await enrolment_code_for(service, identity.user_id),
    )
    assert confirmed.ok and confirmed.token is not None, confirmed
    pin_totp_clock(monkeypatch, _T1)
    return enroll.secret, confirmed.token, confirmed.recovery_codes


async def test_a_code_completes_a_pending_oidc_factor_but_opens_no_window(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``verify_mfa`` stamps ``reauth_at`` or re-anchors the address for an OIDC session.

    The sign-in carries no accepted MFA claim, so the session owes the engine factor. The code meets
    it, and the session rotates, but the window stays shut and the anchor stays at the sign-in's
    address: the new address still trips the new-address signal until the IdP step-up. The address
    record still learns the address, because a factor was proved from it."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(
            store,
            rsa_key,
            ldap=_ProbingLdap(),
            oidc_require_mfa_claim=False,
            mfa_verify_min_elapsed_seconds=0,
            admin_new_ip_step_up=True,
        )
        first = await _oidc_session(service, monkeypatch, rsa_key, client="10.0.0.1")
        secret, _enrolled, _codes = await _enrol_totp(service, monkeypatch, first)
        pending = await _oidc_session(service, monkeypatch, rsa_key, client="10.0.0.1")
        assert not await service.mfa_satisfied(pending)

        verified = await service.verify_mfa(pending, totp.totp(secret, now=_T1), client="10.0.0.9")

        assert verified.ok and verified.token is not None and verified.token != pending
        new = verified.token
        assert await service.mfa_satisfied(new), "the code no longer completes the factor"
        session = await store.get_session(hash_token(new))
        assert session is not None and session.auth_mechanism == SessionMechanism.OIDC.value
        assert session.reauth_at is None, "a TOTP code opened an OIDC session's step-up window"
        assert not await service.has_recent_step_up(new)
        assert session.client == "10.0.0.1", "a TOTP code re-anchored an OIDC session"
        assert await service.flag_new_client_ip(new, "10.0.0.9", path=NEXT)
        uid = await _user_id(service, new)
        assert "10.0.0.9" in await store.list_known_login_addresses(uid, since=0.0)
        assert await _audit_rows(store, "auth.mfa_verified")
    finally:
        await store.close()


@pytest.mark.parametrize("uv", [True, False])
async def test_a_passkey_completes_a_pending_oidc_factor_but_opens_no_window(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch, uv: bool
) -> None:
    """RED when: ``finish_webauthn_assertion`` stamps, clears or re-anchors an OIDC session.

    Vault BACKLOG #2964 item 14 made the passkey re-anchor as a code does, and kept BACKLOG #2142's
    exclusion: on an OIDC session the window and the anchor move only at the IdP. The window is
    seeded first, so the non-UV case shows it is left as it was rather than cleared."""
    pytest.importorskip("webauthn")
    from webauthn.helpers import base64url_to_bytes

    from tests._soft_webauthn import SoftAuthenticator

    rp = "ops.example"
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(
            store,
            rsa_key,
            ldap=_ProbingLdap(),
            oidc_require_mfa_claim=False,
            mfa_verify_min_elapsed_seconds=0,
            admin_new_ip_step_up=True,
        )
        first = await _oidc_session(service, monkeypatch, rsa_key, client="10.0.0.1")
        identity = await service.identity_for_token(first, activity=False)
        assert identity is not None
        auth = SoftAuthenticator(rp_id=rp, origin=ORIGIN)
        staged = json.loads(
            await service.begin_webauthn_registration(
                identity, token=first, rp_id=rp, rp_name="MessageFoundry"
            )
        )
        registered = await service.finish_webauthn_registration(
            identity,
            auth.create_response(base64url_to_bytes(staged["challenge"])),
            label="k",
            token=first,
            rp_id=rp,
            origin=ORIGIN,
            enrolment_code=await enrolment_code_for(service, identity.user_id),
        )
        assert registered.ok, registered
        pending = await _oidc_session(service, monkeypatch, rsa_key, client="10.0.0.1")
        assert not await service.mfa_satisfied(pending)
        seeded = time.time() - 60
        await store.mark_session_reauthed(hash_token(pending), now=seeded)
        options = await service.begin_webauthn_assertion(pending, rp_id=rp)
        assert options is not None

        verified = await service.finish_webauthn_assertion(
            pending,
            # With UV, only the oidc branch can keep the window as it was.
            auth.get_response(
                base64url_to_bytes(json.loads(options)["challenge"]), user_verified=uv
            ),
            client="10.0.0.9",
            rp_id=rp,
            origin=ORIGIN,
        )

        assert verified.ok and verified.token is not None, verified
        assert await service.mfa_satisfied(verified.token)
        session = await store.get_session(hash_token(verified.token))
        assert session is not None and session.auth_mechanism == SessionMechanism.OIDC.value
        assert session.reauth_at == seeded, "a passkey moved an OIDC session's step-up window"
        assert session.client == "10.0.0.1", "a passkey re-anchored an OIDC session"
        assert await service.flag_new_client_ip(verified.token, "10.0.0.9", path=NEXT)
    finally:
        await store.close()


@pytest.mark.parametrize("kind", ["totp", "recovery"])
async def test_a_code_on_a_satisfied_oidc_session_is_refused_unread(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """RED when: an OIDC session whose holder enrolled a TOTP renews its window with a code alone,
    or spends a code that can do nothing.

    The sign-in's MFA claim already met the factor, so the code has nothing to complete. Before
    BACKLOG #2142 it opened the window with no IdP round trip, which is the case the decision
    closes. Verifying it now would only burn a TOTP step or a single-use recovery code, so it is
    refused unread, as ``reauth`` refuses a password: the session survives, nothing rotates, no
    recovery code is spent and nothing is charged. The IdP step-up still opens the window."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(
            store, rsa_key, ldap=_ProbingLdap(), mfa_verify_min_elapsed_seconds=0
        )
        token = await _oidc_session(service, monkeypatch, rsa_key, client="10.0.0.1")
        assert await service.mfa_satisfied(token)
        secret, token, recovery = await _enrol_totp(service, monkeypatch, token)
        identity = await service.identity_for_token(token, activity=False)
        assert identity is not None and recovery
        left = (await service.mfa_status(identity)).recovery_codes_remaining
        code = totp.totp(secret, now=_T1) if kind == "totp" else recovery[0]

        refused = await service.verify_mfa(token, code, client="10.0.0.1")

        assert not refused.ok and refused.idp_step_up_required and not refused.session_lost
        session = await store.get_session(hash_token(token))
        assert session is not None and session.revoked_at is None, "the token must still work"
        assert session.reauth_at is None
        assert not await service.has_recent_step_up(token)
        assert (await service.mfa_status(identity)).recovery_codes_remaining == left
        user = await store.get_user(identity.user_id)
        assert user is not None and user.second_step_failed_attempts == 0
        rows = [json.loads(str(r["detail"])) for r in await _audit_rows(store, "auth.mfa_failed")]
        assert rows[-1] == {"reason": IDP_STEP_UP_REQUIRED}
        # The TOTP step was not consumed either: the store still takes it as new. Asked last,
        # because asking consumes it.
        step = int(_T1 // totp.DEFAULT_PERIOD)
        assert await store.consume_totp_step(identity.user_id, step), "the code was read"

        flow_id, _url = await _begin(service, token)
        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id)
        assert out.ok and out.elevation.token is not None, out
        assert await service.has_recent_step_up(out.elevation.token)
    finally:
        await store.close()


async def test_a_code_on_a_local_session_still_opens_the_window_and_re_anchors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The control: the OIDC arm keys on the session's mechanism, so a password-minted session's
    code still opens the window and moves the anchor to the address that proved it."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(mfa_verify_min_elapsed_seconds=0))
        await service.initialize()
        _identity, token, password = await login_admin(service)
        secret, _enrolled, _codes = await _enrol_totp(service, monkeypatch, token)
        out = await service.login(ADMIN_USERNAME, password, client="10.0.0.1")
        assert out.ok and out.token is not None and out.mfa_required

        verified = await service.verify_mfa(
            out.token, totp.totp(secret, now=_T1), client="10.0.0.9"
        )

        assert verified.ok and verified.token is not None
        session = await store.get_session(hash_token(verified.token))
        assert session is not None and session.auth_mechanism == SessionMechanism.PASSWORD.value
        assert session.reauth_at is not None
        assert await service.has_recent_step_up(verified.token)
        assert session.client == "10.0.0.9"
    finally:
        await store.close()


# --- BACKLOG #2153: the reads after the token exchange are freshness checks -------------------------


async def _revoke(store: MessageStore, token: str, user_id: str) -> None:
    await store.revoke_session(hash_token(token))


async def _disable(store: MessageStore, token: str, user_id: str) -> None:
    await store.set_user_disabled(user_id, disabled=True)


async def _rebind(store: MessageStore, token: str, user_id: str) -> None:
    await store.set_user_federated_subject(user_id, "https://idp.example", "someone-else")
    user = await store.get_user(user_id)
    # Without this the arm could pass on a write that never happened.
    assert user is not None and user.oidc_subject == "someone-else"


async def _nothing(store: MessageStore, token: str, user_id: str) -> None:
    return None


@pytest.mark.parametrize(
    ("change", "elevated"),
    [(_revoke, False), (_disable, False), (_rebind, False), (_nothing, True)],
    ids=["revoked", "disabled", "rebound", "control"],
)
async def test_an_account_change_during_the_token_exchange_is_not_elevated(
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    change: Callable[[MessageStore, str, str], Coroutine[Any, Any, None]],
    elevated: bool,
) -> None:
    """BACKLOG #2153 step 2 asked to reuse the reads taken before the exchange. It is declined, and
    this pins why. The exchange is a network round trip, and the session or the account can change
    while it runs. The session and user reads after it are what see that change, so reusing the
    earlier reads would elevate a session revoked, disabled or re-bound in the meantime. The control
    arm changes nothing and must elevate, or the refusals prove nothing about the race."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        token = await _oidc_session(service, monkeypatch, rsa_key)
        uid = await _user_id(service, token)
        flow_id, _url = await _begin(service, token)
        loop = asyncio.get_running_loop()
        real = service._exchange_and_validate

        def _racing(code: str, flow: oidc.PendingFlow, redirect_uri: str) -> Any:
            principal = real(code, flow, redirect_uri)
            # This runs in the worker thread while the loop waits on it, so the loop is free to
            # run the change. It lands after the IdP answered and before the service reads again.
            asyncio.run_coroutine_threadsafe(change(store, token, uid), loop).result(timeout=10)
            return principal

        monkeypatch.setattr(service, "_exchange_and_validate", _racing)
        out = await _return_from_idp(service, monkeypatch, rsa_key, flow_id)

        assert out.ok is elevated, out
        if elevated:
            assert out.elevation.token is not None
            session = await store.get_session(hash_token(out.elevation.token))
            assert session is not None and session.reauth_at is not None
        else:
            # The staged session was neither rotated nor stamped.
            session = await store.get_session(hash_token(token))
            assert session is not None and session.reauth_at is None
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("session_hash", "user_id"), [("a-session-hash", None), (None, "a-user-id")]
)
def test_a_step_up_flow_stages_its_session_and_user_together(
    session_hash: str | None, user_id: str | None
) -> None:
    """BACKLOG #3374. RED when: a step-up flow can be staged naming its session but no user. The
    callback would then find no user to charge, and draw the sign-in window for that return."""
    cache = oidc.FlowCache()
    with pytest.raises(ValueError, match="both its session hash and its user id"):
        oidc.start_flow(
            cache,
            return_to="/ui",
            client_ip="198.51.100.7",
            step_up_session_hash=session_hash,
            step_up_user_id=user_id,
        )


def _stage_step_up_flow(service: AuthService, user_id: str, client_ip: str) -> str:
    """A live step-up flow naming ``user_id``, staged as ``begin_oidc_step_up`` stages one. A
    ``state`` mismatch reads only the flow, so no session or account stands behind it."""
    assert service._oidc_flows is not None
    flow_id, _flow = oidc.start_flow(
        service._oidc_flows,
        return_to=NEXT,
        client_ip=client_ip,
        step_up_session_hash=f"session-of-{user_id}",
        step_up_user_id=user_id,
    )
    return flow_id


async def _forged_return(service: AuthService, flow_id: str, n: int) -> Any:
    """One forged return to a live step-up flow, alternating the completion and the abandon leg,
    each with a ``state`` that does not match."""
    if n % 2:
        return await service.abandon_oidc_step_up(
            flow_id, state="forged", reason="idp_error", client="203.0.113.9"
        )
    return await service.complete_oidc_step_up(
        flow_id=flow_id, state="forged", code=AUTH_CODE, client="203.0.113.9", public_origin=ORIGIN
    )


def _stage_sign_in_flow(service: AuthService) -> str:
    """A live SIGN-IN flow, which names no user."""
    assert service._oidc_flows is not None
    flow_id, _flow = oidc.start_flow(service._oidc_flows, return_to=NEXT, client_ip="198.51.100.1")
    return flow_id


async def _forged_return_from(service: AuthService, flow_id: str, client: str) -> Any:
    """One forged completion return to ``flow_id`` from ``client``, its ``state`` not matching."""
    return await service.complete_oidc_step_up(
        flow_id=flow_id, state="forged", code=AUTH_CODE, client=client, public_origin=ORIGIN
    )


async def test_one_account_spending_its_step_up_return_audit_budget_stops_only_its_own_rows(
    rsa_key: rsa.RSAPrivateKey, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3965. RED when: the ``state_mismatch`` rows of step-up returns are bounded only per
    user with no backstop, or by a ceiling one source can spend for everyone. Each account has a
    budget of its own. Past it that account's return is refused exactly as before, consumes
    nothing, and is logged instead of audited, while another account's row is still written."""
    caplog.set_level(logging.WARNING, logger="messagefoundry.auth.service")
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        per_user = service._settings.login_rate_limit_per_ip
        spender = _stage_step_up_flow(service, "user-a", "198.51.100.1")
        other = _stage_step_up_flow(service, "user-b", "198.51.100.2")
        rows_before = await store.count_audit(limit=None, action="auth.reauth")

        for n in range(per_user + 2):
            out = await _forged_return(service, spender, n)
            assert not out.ok and out.reason == "state_mismatch" and not out.flow_consumed
        assert await store.count_audit(limit=None, action="auth.reauth") - rows_before == per_user
        assert "its audit budget is spent" in caplog.text

        out = await _forged_return(service, other, 0)
        assert not out.ok and out.reason == "state_mismatch" and not out.flow_consumed
        assert (
            await store.count_audit(limit=None, action="auth.reauth") - rows_before == per_user + 1
        ), "one account's spent budget stopped another account's row"
        # Refused as before: no flow was consumed, so each still waits for its real IdP return.
        assert service.oidc_step_up_flow(spender) is not None
        assert service.oidc_step_up_flow(other) is not None
        # The budget is its own: no ceremony key and no sign-in bucket recorded a single hit.
        assert service._reauth_limiter is not None and service._login_limiter is not None
        assert not service._reauth_limiter._hits, "a forged return drew the ceremony limiter"
        assert not service._login_limiter._hits and not service._login_limiter._global_hits
    finally:
        await store.close()


async def test_many_accounts_spending_the_backstop_still_leave_each_account_its_first_row(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #3965. RED when: the step-up return audit budget's all-callers ceiling, once spent
    by some accounts, silences every other account's ``state_mismatch`` row. Past the backstop each
    account still writes one row a window, whatever it wrote before, and only that one."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        per_user = service._settings.login_rate_limit_per_ip
        ceiling = service._settings.login_rate_limit_global
        spenders = ceiling // per_user + 1  # enough accounts to pass the backstop
        assert per_user * spenders > ceiling, "fixture: the per-user budgets alone pass it"
        # An account that writes one row while the backstop has room, far below its own budget.
        early = _stage_step_up_flow(service, "early-user", "203.0.113.40")
        await _forged_return(service, early, 0)
        for i in range(spenders):
            flow_id = _stage_step_up_flow(service, f"user-{i}", f"198.51.100.{i}")
            for n in range(per_user):
                await _forged_return(service, flow_id, n)
        rows_spent = await store.count_audit(limit=None, action="auth.reauth")

        late = _stage_step_up_flow(service, "late-user", "203.0.113.50")
        for n in range(3):
            out = await _forged_return(service, late, n)
            assert not out.ok and out.reason == "state_mismatch" and not out.flow_consumed
        assert await store.count_audit(limit=None, action="auth.reauth") - rows_spent == 1, (
            "past the backstop, a fresh account must write exactly its first row"
        )
        # An account that wrote a row before the backstop filled gets its one row past it too,
        # and no second.
        for n in range(1, 4):
            await _forged_return(service, early, n)
        assert await store.count_audit(limit=None, action="auth.reauth") - rows_spent == 2, (
            "past the backstop, an account must write exactly one row a window"
        )
    finally:
        await store.close()


async def test_a_client_address_with_no_user_cannot_spend_the_budget_for_anyone_else(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #3965. RED when: a flow that names no user is charged under one shared key, so one
    address spending it stops every other such address's rows, or a named user's. A flow with no
    user is keyed by the callback's client address."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        per_user = service._settings.login_rate_limit_per_ip
        sign_in = _stage_sign_in_flow(service)
        rows_before = await store.count_audit(limit=None, action="auth.reauth")

        for _ in range(per_user + 3):
            out = await _forged_return_from(service, sign_in, "198.51.100.77")
            assert not out.ok and out.reason == "state_mismatch" and not out.flow_consumed
        assert await store.count_audit(limit=None, action="auth.reauth") - rows_before == per_user

        # Another address with no user has its own budget.
        await _forged_return_from(service, sign_in, "198.51.100.78")
        assert (
            await store.count_audit(limit=None, action="auth.reauth") - rows_before == per_user + 1
        ), "one address's spent budget stopped another address's row"
        # A named user is untouched by it.
        named = _stage_step_up_flow(service, "user-n", "198.51.100.79")
        await _forged_return(service, named, 0)
        assert (
            await store.count_audit(limit=None, action="auth.reauth") - rows_before == per_user + 2
        ), "an address with no user stopped a named user's row"
    finally:
        await store.close()


async def test_hitting_the_step_up_return_audit_backstop_pages_once_a_window(
    rsa_key: rsa.RSAPrivateKey, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3965. RED when: the backstop across every key is spent and nothing is raised, so
    the lost rows show only in the log. The first row it stops in a window pages through the alert
    callable the API lifespan injects, naming that row's action. A row it admits under the
    per-account floor pages nothing, and later stops of the same action in the window do not page
    again, while a stop of the other action does."""
    caplog.set_level(logging.WARNING, logger="messagefoundry.auth.service")
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        pages: list[str] = []
        service._step_up_return_audit_alert = pages.append
        per_user = service._settings.login_rate_limit_per_ip
        ceiling = service._settings.login_rate_limit_global
        for i in range(ceiling // per_user):
            flow_id = _stage_step_up_flow(service, f"user-{i}", f"198.51.100.{i}")
            for n in range(per_user):
                await _forged_return(service, flow_id, n)
        assert pages == [], "paged before the backstop was spent"

        first = _stage_step_up_flow(service, "over-first", "203.0.113.99")
        await _forged_return(service, first, 0)
        assert pages == [], "paged for a row the per-account floor wrote"

        for i in range(3):
            flow_id = _stage_step_up_flow(service, f"over-{i}", f"203.0.113.{i}")
            for n in range(2):
                await _forged_return(service, flow_id, n)
        assert pages == ["auth.reauth"], pages
        assert "backstop" in caplog.text
        # The other action, stopped in the same window, pages on its own.
        assert not service.allow_step_up_return_audit(
            "over-0", client="203.0.113.0", reason="non_navigation_fetch"
        )
        assert pages == ["auth.reauth", "auth.login_failed"], pages
    finally:
        await store.close()


async def test_a_window_of_zero_removes_the_whole_step_up_return_audit_budget() -> None:
    """BACKLOG #3965: a window of 0 removes the whole budget. This first planted a negative
    global, which refused every row there; the load now refuses that (BACKLOG #5318), and a window
    of 0 prunes every hit before it counts, so this pins the behaviour rather than the
    ``backstop_on`` window term; the backstop is asserted unbuilt to pin that term."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(
            store,
            AuthSettings(login_rate_limit_window_seconds=0.0, login_rate_limit_global=1),
        )
        assert service._step_up_return_audit_backstop is None
        assert service._step_up_return_audit_floor is None
        pages: list[str] = []
        service._step_up_return_audit_alert = pages.append
        assert all(
            service.allow_step_up_return_audit(None, client="198.51.100.1", reason="state_mismatch")
            for _ in range(100)
        )
        assert pages == []
    finally:
        await store.close()


async def test_a_step_up_return_audit_reason_outside_the_closed_set_fails_on_every_call(
    rsa_key: rsa.RSAPrivateKey,
) -> None:
    """BACKLOG #3965. RED when: an unknown ``reason`` passes until the backstop is spent and only
    then raises, inside the flood the budget exists for."""
    store = await MessageStore.open(":memory:")
    try:
        service = await _service(store, rsa_key)
        with pytest.raises(KeyError):
            service.allow_step_up_return_audit(
                "user-1",
                client="198.51.100.1",
                reason="non_navigation",  # type: ignore[arg-type]
            )
    finally:
        await store.close()


def test_the_backstop_page_is_the_audit_write_failed_alert_the_lifespan_injects() -> None:
    """BACKLOG #3965. RED when: the backstop's page reaches no alert sink. The lifespan builds the
    service with the factory, and the factory raises ``audit_write_failed`` under its own key with
    the stopped row's action, and swallows a sink failure."""
    from messagefoundry.pipeline.alerts import STEP_UP_RETURN_AUDIT_KEY, step_up_return_audit_alert

    raised: list[tuple[str, str]] = []

    class _Sink:
        def audit_write_failed(self, name: str, *, action: str) -> None:
            raised.append((name, action))

    step_up_return_audit_alert(_Sink())("auth.login_failed")  # type: ignore[arg-type]
    # The action is in the key, so the sink throttles each action apart.
    assert raised == [(f"{STEP_UP_RETURN_AUDIT_KEY}:auth.login_failed", "auth.login_failed")]

    class _Broken:
        def audit_write_failed(self, name: str, *, action: str) -> None:
            raise OSError("sink down")

    step_up_return_audit_alert(_Broken())("auth.reauth")  # type: ignore[arg-type]

    app_source = Path(messagefoundry.__file__).parent.joinpath("api", "app.py")
    wired = [
        keyword
        for call in call_sites(parse_source(app_source.read_text(encoding="utf-8")), "AuthService")
        for keyword in call.keywords
        if keyword.arg == "step_up_return_audit_alert"
    ]
    assert len(wired) == 1, "the API lifespan no longer injects the backstop's page"
    assert isinstance(wired[0].value, ast.Call)
    assert wired[0].value.func.id == "step_up_return_audit_alert"  # type: ignore[attr-defined]


async def test_the_step_up_return_audit_budget_goes_with_the_login_limiter_switch() -> None:
    """BACKLOG #3965: one switch, as for every limiter on the login knobs. Off, every row is
    written."""
    store = await MessageStore.open(":memory:")
    try:
        service = AuthService(store, AuthSettings(login_rate_limit_enabled=False))
        assert service._step_up_return_audit_limiter is None
        assert all(
            service.allow_step_up_return_audit(
                "user-1", client="198.51.100.1", reason="state_mismatch"
            )
            for _ in range(1000)
        )
    finally:
        await store.close()


async def _map_fails(*_: object) -> bool:
    """The service's map seal check, switched to fail (ADR 0217 slice 1b: it is awaitable now)."""
    return False


# --- BACKLOG #8289 item 66: a raised hard row drops the grant; outside an Outage it ends the session --


@pytest.mark.parametrize(
    ("exc", "committed"),
    [
        (OSError("synthetic: the connection was lost"), False),
        (OSError("synthetic: the connection was lost after the commit"), True),
    ],
    ids=["raised", "committed-then-raised"],
)
async def test_a_raised_hard_row_drops_the_grant_and_ends_the_rotated_session(
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    exc: BaseException,
    committed: bool,
) -> None:
    """The federated step-up rotates, mints its grant, and then writes its hard ``auth.reauth``
    row. A plain store error there propagates, so the rotated token is never handed back; the grant
    minted for it is dropped and the store is asked to end the rotated session, as the password
    re-auth does, rather than leave that session live with no holder. Whether the row committed is
    not checked, so a row that committed before the raise ends the session too."""
    store = await MessageStore.open(":memory:")
    try:
        session = await _step_up_whose_hard_row_raises(
            store, rsa_key, monkeypatch, exc, committed=committed
        )
        assert await store.list_sessions(session.user_id, now=0.0) == [], (
            "the rotated session was left live after its hard row raised"
        )
        rows = await _audit_rows(store, "auth.reauth")
        assert len(rows) == (1 if committed else 0), rows
    finally:
        await store.close()


async def _step_up_whose_hard_row_raises(
    store: MessageStore,
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    exc: BaseException,
    *,
    committed: bool = False,
) -> SessionRecord:
    """Run a federated step-up whose hard ``auth.reauth`` row raises ``exc``, after committing the
    row when ``committed``, and return the session it started from. Asserts what every arm of
    BACKLOG #8289 item 66 shares: the raise propagates, a grant was minted and then dropped, and
    the old token is dead."""
    service = await _service(store, rsa_key)
    token = await _oidc_session(service, monkeypatch, rsa_key)
    session = await store.get_session(hash_token(token))
    assert session is not None
    flow_id, _url = await _begin(service, token, purpose=STEP_UP_ACTION_SESSION_TERMINATE)
    record_audit = store.record_audit
    refused: list[str] = []

    async def refuse_reauth_row(action: str, **kwargs: Any) -> Any:
        if action == "auth.reauth":
            refused.append(action)
            if committed:
                await record_audit(action, **kwargs)
            raise exc
        return await record_audit(action, **kwargs)

    monkeypatch.setattr(store, "record_audit", refuse_reauth_row)
    grant = service._grant_action_step_up
    minted: list[str] = []

    def minting(token_hash: str, action: str) -> None:
        minted.append(action)
        grant(token_hash, action)

    monkeypatch.setattr(service, "_grant_action_step_up", minting)
    with pytest.raises(type(exc)):
        await _return_from_idp(service, monkeypatch, rsa_key, flow_id)
    assert refused == ["auth.reauth"]
    assert minted == [STEP_UP_ACTION_SESSION_TERMINATE]  # control: a grant was minted first
    assert service._action_step_up_grants == {}, "the rotated token's grant was kept"
    assert await service.identity_for_token(token) is None, "the old token still works"
    return session


def test_the_outage_walk_follows_both_links_and_ends_on_a_loop() -> None:
    """The item 66 Outage test reads ``__cause__``, ``__context__`` and a group's members, and
    stops on a chain that loops, answering False when no Outage type is on it (BACKLOG #8289)."""
    caused = RuntimeError("synthetic: wrapped")
    caused.__cause__ = TransitSealUnavailableError()
    assert _raised_in_an_outage(caused)
    assert _raised_in_an_outage(_os_error_over(CipherError("synthetic")))
    assert _raised_in_an_outage(ExceptionGroup("synthetic", [CipherError("synthetic: member")]))
    first, second = OSError("synthetic: first"), OSError("synthetic: second")
    first.__context__, second.__context__ = second, first
    assert not _raised_in_an_outage(first)
    assert not _raised_in_an_outage(OSError("synthetic: plain"))


def _long_chain(links: int) -> OSError:
    """A plain error with ``links`` distinct errors behind it on ``__context__``, each kept alive by
    the one before it, so a bounded walk passes its bound before it reaches the end."""
    head = OSError("synthetic: link 0")
    for index in range(1, links):
        link = OSError(f"synthetic: link {index}")
        link.__context__ = head
        head = link
    return head


class _RaisingReason(OSError):
    """A test-own error whose ``reason`` raises when read."""

    @property
    def reason(self) -> OSError:
        raise KeyError("synthetic: reason")


@pytest.mark.parametrize(
    ("exc", "logged"),
    [(_long_chain(1100), "passed its bound"), (_RaisingReason(), "raised")],
    ids=["past-the-bound", "walk-raised"],
)
def test_a_walk_that_cannot_finish_reads_as_an_outage(
    exc: BaseException, logged: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Inside the hard row's ``except``, a walk that passes its bound or raises must not replace the
    caller's exception: it reads as an Outage, the side that keeps the session as before, and is
    logged (BACKLOG #8289 item 66)."""
    with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
        assert _raised_in_an_outage(exc)
    assert [r.getMessage() for r in caplog.records if logged in r.getMessage()], caplog.text


def _os_error_over(cause: BaseException) -> OSError:
    """A plain store error that replaced ``cause``, as a rollback or release that fails after a
    ``CipherError`` leaves it: only on ``__context__``."""
    error = OSError("synthetic: the rollback failed")
    error.__context__ = cause
    return error


@pytest.mark.parametrize(
    "exc",
    [
        CipherError("synthetic: Transit audit HMAC failed (key='audit'): unreachable"),
        TransitSealUnavailableError(),
        _os_error_over(CipherError("synthetic: Transit audit HMAC failed (key='audit')")),
        asyncio.CancelledError(),
    ],
    ids=["cipher-error", "seal-unavailable", "oserror-over-cipher-error", "cancelled"],
)
async def test_an_outage_at_the_hard_row_drops_the_grant_and_ends_no_session(
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    exc: BaseException,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A Transit Outage at the hard ``auth.reauth`` row keeps main's result: an Outage ends nothing
    (ADR 0217). The grant minted for the rotated token is still dropped, since nobody holds that
    token, but the rotated session is left live rather than ended, the old token stays retired, and
    the raise propagates (BACKLOG #8289 item 66). A store error whose ``__context__`` is a
    ``CipherError`` reads as an Outage, and so does a cancel, which can land while the row's MAC
    call waits on one. Each error is the test's own instance; no product code is changed."""
    store = await MessageStore.open(":memory:")
    try:
        with caplog.at_level(logging.WARNING, logger="messagefoundry.auth.service"):
            session = await _step_up_whose_hard_row_raises(store, rsa_key, monkeypatch, exc)
        live = await store.list_sessions(session.user_id, now=0.0)
        assert [row.token_hash != session.token_hash for row in live] == [True], (
            "an Outage at the hard row ended the rotated session, which main leaves live"
        )
        # Nothing in this arm writes a row, so the WARNING is the only record of the live session.
        assert [
            r for r in caplog.records if "left the session it rotated live" in r.getMessage()
        ], caplog.text
    finally:
        await store.close()
