# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ASVS 6.3.3 / 6.3.4 — MFA as an ACCESS gate, and per-mechanism directory strength.

6.3.3 moved the second factor from the step-up boundary to the front door: an MFA-pending session is
refused on every authorized route, not merely on sensitive ones. 6.3.4 stopped minting every directory
session MFA-verified regardless of what the directory actually enforced. 6.8.4 finished that: the
Kerberos leg asserts nothing the engine can read, so it grants nothing, and a directory account enrols
an engine factor like any other (BACKLOG #1144).

Each test names the mutation that must turn it RED, because several of these would pass either way if
written carelessly — a session's ``mfa_verified_at`` column can be correct while nothing gates on it.
"""

from __future__ import annotations

import ast
import asyncio
import json
import time
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import cast

import httpx
import pytest
from _mfa_grant import mfa_grant_values
from _totp_clock import fresh_totp, pin_totp_clock

from messagefoundry.api import create_app
from messagefoundry.auth import Role, totp
from messagefoundry.auth.identity import ALL_CHANNELS, Identity
from messagefoundry.auth.ldap import AdPrincipal
from messagefoundry.auth.service import (
    STEP_UP_ACTION_SESSION_TERMINATE,
    AuthService,
    _requirement_covers,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store import MessageStore
from messagefoundry.store.crypto import CipherError
from messagefoundry.store.row_seal import TransitSealUnavailableError
from messagefoundry.store.store import WebAuthnCredential
from tests._admin_account import create_admin, create_local_user_chosen
from tests._enrolment_code import enrolment_code_for
from tests._fake_directory import DirectoryOf

PW = "a-strong-test-passphrase"  # ≥15, no app/vendor terms — satisfies the ASVS policy (WP-3)


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "mfa_gate.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def _service(
    engine: Engine, settings: AuthSettings | None = None, *, ldap: DirectoryOf | None = None
) -> AuthService:
    """``ldap`` for a test that enrols a directory account: since BACKLOG #3061 the enrolment
    legs ask the directory first, and with none wired they refuse."""
    service = AuthService(
        engine.store,
        settings or AuthSettings(mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False),
        ldap=ldap,  # type: ignore[arg-type]
    )
    await service.initialize()
    return service


#: httpx's own ASGITransport default, named rather than left implicit. ``_client`` in
#: tests/test_api_auth.py carries the reasoning; this is the same constant for the same reason.
_DEFAULT_PEER = ("127.0.0.1", 123)


def _client(
    engine: Engine, service: AuthService, *, peer: tuple[str, int] | None = None
) -> httpx.AsyncClient:
    """``peer`` pins the ASGI scope's client address; omitted, ``_DEFAULT_PEER`` stands.

    Either way ``request.client`` is a real address and never None, so an assertion on the audited
    ``client`` cannot degenerate to ``None == None`` and pass against unfixed code. Pass ``peer``
    wherever the address is the subject.

    The full rationale -- including when modelling an absent peer IS the right thing to do, and why
    the loopback default is not neutral for the network allowlist -- is on ``_client`` in
    tests/test_api_auth.py, stated once there rather than restated here (BACKLOG #1644)."""
    transport = httpx.ASGITransport(
        app=create_app(engine, auth=service), client=_DEFAULT_PEER if peer is None else peer
    )
    return httpx.AsyncClient(transport=transport, base_url="http://t")


async def _add(service: AuthService, username: str, *roles: Role) -> str:
    user_id = await create_local_user_chosen(
        service,
        username=username,
        password=PW,
        display_name=None,
        email=None,
        roles=[r.value for r in roles],
        actor="test",
    )
    # BACKLOG #1152: an unset channel scope now DENIES. Grant the estate explicitly so this
    # fixture still stands for an operator who has been provisioned; the channel axis itself
    # is exercised in tests/test_channel_rbac.py.
    await service.set_channel_scope(user_id, [ALL_CHANNELS], actor="test")
    # Admin-created accounts force first-login rotation; clear it so must_change does not mask the
    # MFA refusal under test (must_change is enforced FIRST by design).
    user = await service.store.get_user(user_id)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        user_id,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )
    return user_id


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _login(c: httpx.AsyncClient, username: str) -> str:
    r = await c.post(
        "/auth/login", json={"username": username, "password": PW, "provider": "local"}
    )
    assert r.status_code == 200
    return str(r.json()["token"])


async def _add_passkey(service: AuthService, username: str, *, beside_totp: bool = False) -> None:
    """Give ``username`` one stored passkey. Without ``beside_totp`` the account must hold no TOTP,
    so the passkey is its only factor."""
    user = await service.store.get_user_by_username(username)
    assert user is not None and user.totp_enabled is beside_totp
    await service.store.add_webauthn_credential(
        WebAuthnCredential(
            credential_id_hash=f"{username}-passkey-hash",
            credential_id=f"{username}-passkey-id-b64url",
            user_id=user.id,
            rp_id="t",
            public_key="cose-public-key-b64url",
            sign_count=0,
            transports=None,
            device_type="multi_device",
            backed_up=True,
            label="yubikey",
            aaguid="aaguid-0000",
            created_at=1000.0,
            last_used_at=None,
        )
    )
    assert await service.store.has_webauthn_credentials(user.id) is True


def _principal(username: str = "aduser", groups: frozenset[str] = frozenset()) -> AdPrincipal:
    return AdPrincipal(
        username=username,
        display_name="AD User",
        email=None,
        dn=f"CN={username},DC=x",
        groups=groups,
        directory_object_id=str(uuid.uuid5(uuid.NAMESPACE_URL, username)),
    )


# --- 6.3.3: the access gate -------------------------------------------------


async def test_pending_session_is_refused_on_an_ordinary_authorized_route(
    engine: Engine,
) -> None:
    """RED when: the MFA block in api/security.py:require() is deleted.

    The route chosen is a plain read on require(), NOT a step-up route — a step-up route would 403
    from the pre-existing WP-14 check and pass either way, proving nothing about 6.3.3.
    """
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    async with _client(engine, service) as c:
        tok = await _login(c, "vw")
        r = await c.get("/messages", headers=_auth(tok))
        assert r.status_code == 403
        assert r.headers.get("X-MFA-Required") == "1"


async def test_the_refusal_is_audited_so_probing_is_not_silent(engine: Engine) -> None:
    """RED when: the ``audit_mfa_denied`` call is removed from require().

    The gate sits ABOVE the permission loop, so ``auth.permission_denied`` never fires for a pending
    session. Without its own row a stolen password-only token could sweep the whole surface and leave
    the audit log completely empty.
    """
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    # RFC 5737 TEST-NET-1, so it cannot resolve to a real host. See ``_client`` for why the address
    # has to be set here at all.
    async with _client(engine, service, peer=("192.0.2.77", 51234)) as c:
        tok = await _login(c, "vw")
        assert (await c.get("/messages", headers=_auth(tok))).status_code == 403
    denied = [a for a in await engine.store.list_audit() if a["action"] == "auth.mfa_denied"]
    assert denied, "an MFA refusal must leave an audit row; otherwise probing is invisible"
    assert denied[-1]["actor"] == "vw"
    assert "/messages" in (denied[-1]["detail"] or "")
    # The row must never carry the bearer token or a code — only the path.
    assert "Bearer" not in (denied[-1]["detail"] or "")
    # BACKLOG #1644 (ADR 0150): and it records WHERE FROM. This row is the ONLY evidence a stolen
    # password-only token was used at all — the paragraph above says the trail would otherwise be
    # empty — so the address is the half an incident responder acts on. RED when ``client=`` is
    # dropped from require()'s ``audit_mfa_denied`` call.
    assert denied[-1]["client"] == "192.0.2.77"


async def test_exempt_routes_stay_reachable_while_pending(engine: Engine) -> None:
    """RED when: an entry is dropped from _MFA_EXEMPT_ROUTES.

    These are the self-service routes a pending session must keep, or the account is bricked.
    """
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    async with _client(engine, service) as c:
        tok = await _login(c, "vw")
        h = _auth(tok)
        assert (await c.get("/auth/me", headers=h)).status_code == 200
        assert (await c.get("/me/mfa", headers=h)).status_code == 200
        assert (await c.post("/me/reauth", json={"password": PW}, headers=h)).status_code == 200


def test_the_exempt_set_is_keyed_on_method_and_path() -> None:
    """RED when: _MFA_EXEMPT_ROUTES is flattened to bare paths.

    STRUCTURAL on purpose. The behavioural version of this test does NOT work, and finding that out
    was the point of running the mutation: flattening the set to paths leaves ``DELETE /me/mfa``
    refused anyway, because ``require_step_up_action`` applies its own ``mfa_satisfied`` check. A
    behavioural assertion therefore passes under both spellings and proves nothing.

    So the keying is asserted directly. ``GET /me/mfa`` (read your factor status) and ``DELETE
    /me/mfa`` (turn your factor OFF) are the same path string; keying on the path alone would exempt
    the disable route the moment that second control is ever refactored away — a latent hole rather
    than a live one, which is precisely what a structural guard is for.
    """
    from messagefoundry.api.security import _MFA_EXEMPT_ROUTES

    assert all(isinstance(entry, tuple) and len(entry) == 2 for entry in _MFA_EXEMPT_ROUTES), (
        "_MFA_EXEMPT_ROUTES must stay keyed on (METHOD, path) — a path-only set exempts every verb"
    )
    assert ("GET", "/me/mfa") in _MFA_EXEMPT_ROUTES
    assert ("DELETE", "/me/mfa") not in _MFA_EXEMPT_ROUTES
    assert not any(path == "/me/sessions" for _, path in _MFA_EXEMPT_ROUTES)


async def test_disabling_your_second_factor_is_refused_while_pending(engine: Engine) -> None:
    """RED when: BOTH the base gate and require_step_up_action's mfa_satisfied check are removed.

    Two independent controls hold this line. The step-up check is defence-in-depth **that is
    currently load-bearing for this route** under a path-keyed exempt set — do not delete it as
    "redundant" (see the structural test above for why that is not a safe simplification).
    """
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    async with _client(engine, service) as c:
        h = _auth(await _login(c, "vw"))
        assert (await c.get("/me/mfa", headers=h)).status_code == 200
        assert (await c.delete("/me/mfa", headers=h)).status_code == 403


async def test_session_inventory_is_not_readable_while_pending(engine: Engine) -> None:
    """RED when: /me/sessions or /me/security-events is added back to _MFA_EXEMPT_ROUTES.

    A pending session has proven ONE factor — the attacker-holds-the-password case. Its session list
    and client-IP history are reconnaissance, and neither route is on the escape path.
    """
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    async with _client(engine, service) as c:
        tok = await _login(c, "vw")
        h = _auth(tok)
        assert (await c.get("/me/sessions", headers=h)).status_code == 403
        assert (await c.get("/me/security-events", headers=h)).status_code == 403


async def test_scope_administrators_restores_the_pre_633_posture(engine: Engine) -> None:
    """RED when: require_mfa_scope stops being consulted in _mfa_required_for.

    Both arms are asserted from one settings dial, so a change that hard-wires either answer reds.
    """
    narrowed = await _service(
        engine,
        AuthSettings(login_rate_limit_enabled=False, require_mfa_scope="administrators"),
    )
    await _add(narrowed, "vw", Role.VIEWER)
    await _add(narrowed, "adm", Role.ADMINISTRATOR)
    async with _client(engine, narrowed) as c:
        assert (await c.get("/messages", headers=_auth(await _login(c, "vw")))).status_code == 200
        r = await c.get("/messages", headers=_auth(await _login(c, "adm")))
        assert r.status_code == 403 and r.headers.get("X-MFA-Required") == "1"


async def test_an_enrolled_account_cannot_self_promote_by_binding_a_second_factor(
    engine: Engine,
) -> None:
    """RED when: the factor-binding guard is removed from AuthService.reauth.

    The bypass an adversarial pass found in this very change, reproduced as its exploit chain. The
    gate's carve-out lets an MFA-pending session reach the ENROLLMENT routes, which is correct while
    the account has no factor — but ``confirm_mfa_enrollment`` marks the session MFA-satisfied on
    success. For an account that ALREADY has a factor that turns enrollment into a promotion path:
    an attacker holding only the password re-auths (password-only, MFA-exempt), enrols a NEW
    authenticator it controls, and is promoted — defeating the second factor outright and leaving a
    durable attacker-bound authenticator behind.

    Note the chain uses nothing but the password. That precondition is precisely what MFA exists to
    survive, which is why this is the whole cell rather than a hardening nicety.
    """
    service = await _service(engine)
    await _add(service, "vic", Role.VIEWER)

    # The victim already holds a factor, so the deadlock carve-out does NOT apply to them.
    victim = await service.store.get_user_by_username("vic")
    assert victim is not None
    identity = await service.identity_for_user_id(victim.id)
    assert identity is not None
    setup = await service.login("vic", PW)
    assert setup.ok and setup.token is not None
    enrollment = await service.begin_mfa_enrollment(identity)
    assert (
        await service.confirm_mfa_enrollment(
            identity, fresh_totp(enrollment.secret), token=setup.token
        )
    ).ok

    async with _client(engine, service) as c:
        # The attacker knows the password and nothing else.
        tok = await _login(c, "vic")
        h = _auth(tok)
        assert (await c.get("/messages", headers=h)).status_code == 403  # gate holds, for now

        # Step 1 of the chain: password-only re-auth naming a factor-binding purpose. It still
        # succeeds as a re-auth (the session window legitimately refreshes)...
        r = await c.post("/me/reauth", json={"password": PW, "purpose": "mfa_enroll"}, headers=h)
        assert r.status_code == 200
        # The re-auth re-keyed the session (ASVS 7.2.4), so the rest of the chain has to be driven
        # with the ROTATED bearer -- otherwise the enroll below would 401 on a dead token and the
        # test would "pass" without ever reaching the guard it exists to prove.
        tok = str(r.json()["token"])
        h = _auth(tok)

        # ...but it must NOT have minted the action grant, so the enrollment route stays shut.
        enroll = await c.post("/me/mfa/enroll", headers=h)
        assert enroll.status_code == 403, (
            "an MFA-pending session with an EXISTING factor bound a new one using the password "
            "alone — the 6.3.3 gate is bypassable by anyone who knows the password"
        )
        # And the gate still holds afterwards: no promotion happened.
        assert await service.mfa_satisfied(tok) is False
        assert (await c.get("/messages", headers=h)).status_code == 403


async def test_bootstrap_enrollment_from_a_pending_session_still_works(engine: Engine) -> None:
    """RED when: the factor-binding guard over-reaches and blocks the un-enrolled case too.

    The other side of the same coin. An account with NO factor MUST be able to enrol from a
    password-only pending session — that is the deadlock carve-out, and blocking it bricks every
    account on the day require_mfa_scope widens. Pinned beside the bypass test so a fix for one
    cannot silently break the other.
    """
    service = await _service(engine)
    await _add(service, "fresh", Role.VIEWER)
    async with _client(engine, service) as c:
        tok = await _login(c, "fresh")
        h = _auth(tok)
        assert (await c.get("/messages", headers=h)).status_code == 403
        elevated = await c.post(
            "/me/reauth", json={"password": PW, "purpose": "mfa_enroll"}, headers=h
        )
        assert elevated.status_code == 200
        h = _auth(str(elevated.json()["token"]))  # re-keyed by the re-auth
        assert (await c.post("/me/mfa/enroll", headers=h)).status_code == 200


@pytest.mark.parametrize("action_step_up", (True, False), ids=("enforced", "opted-out"))
async def test_the_existing_factor_is_required_whatever_the_step_up_knob_says(
    engine: Engine, action_step_up: bool
) -> None:
    """RED when: the ``factor_binding_is_blocked`` refusal leaves ``_action_step_up_ok``.

    The ``opted-out`` arm is the one that matters. The guard in ``AuthService.reauth`` is keyed on
    the re-auth's ``purpose``, so a purpose-LESS re-auth walks past it while still refreshing the
    session window — and under ``[auth].require_action_step_up = false`` that window is the whole
    gate. A password holder would therefore be able to enrol a NEW factor on an account that already
    holds one, then be promoted by the confirm ceremony, which is an account takeover reachable by
    flipping a config knob. A control a knob can switch off is not a control, so the refusal sits
    above the fork and the ``enforced`` arm pins that the same refusal covers both branches.

    THE VICTIM HOLDS A PASSKEY, NOT A TOTP SECRET, AND THAT IS DELIBERATE. Against a TOTP holder
    ``begin_mfa_enrollment`` refuses on its own ("MFA is already enabled") with a 400, so the route
    answers 400 whether the gate opened or not and a 403 assertion would grade a gate that is wide
    open. A passkey holder has ``totp_enabled`` False, so the TOTP lane is a real second-factor
    bind: measured against the unfixed code, the opted-out arm enrolls and returns **200**.
    """
    service = await _service(
        engine,
        AuthSettings(login_rate_limit_enabled=False, require_action_step_up=action_step_up),
    )
    await _add(service, "vic", Role.VIEWER)

    # The victim really holds a factor, so the enrollment deadlock carve-out does not cover them.
    await _add_passkey(service, "vic")
    victim = await service.store.get_user_by_username("vic")
    assert victim is not None

    async with _client(engine, service) as c:
        tok = await _login(c, "vic")  # the attacker knows the password and nothing else
        h = _auth(tok)
        # A purpose-LESS re-auth. Nothing refuses it: it is a genuine password proof, and the
        # factor-binding guard on the mint never runs because there is no purpose to bind.
        r = await c.post("/me/reauth", json={"password": PW}, headers=h)
        assert r.status_code == 200
        tok = str(r.json()["token"])  # the re-auth re-keys the session (ASVS 7.2.4)
        h = _auth(tok)
        # The positive control. Without it a refusal for some OTHER reason (a stale window) would
        # read as this guard working, and the opted-out arm would pass while the hole stood open.
        assert await service.has_recent_step_up(tok) is True

        enroll = await c.post("/me/mfa/enroll", headers=h)
        assert enroll.status_code == 403, (
            "an MFA-pending session on an ALREADY-ENROLLED account bound a new factor with the "
            "password alone — the existing passkey is what should have been required"
        )
        # The confirm lane is refused on its own, not merely starved of a staged secret.
        confirm = await c.post("/me/mfa/confirm", json={"code": "000000"}, headers=h)
        assert confirm.status_code == 403
        # Nothing was staged, so the takeover has no second step to take.
        assert await service.store.get_totp_secret(victim.id) is None
        # No promotion happened: the session is still behind the 6.3.3 gate.
        assert await service.mfa_satisfied(tok) is False
        assert (await c.get("/messages", headers=h)).status_code == 403


# --- 6.3.3 / 7.5.2: ending sessions from a pending session (BACKLOG #1951) -------------------


async def _enroll_totp_out_of_band(
    service: AuthService, username: str, *, now: float | None = None
) -> tuple[str, str]:
    """Activate TOTP on a service-level session; return ``(secret, that session's token)``.

    The ceremony runs on its OWN session, which ``confirm_mfa_enrollment`` marks MFA-satisfied and
    re-keys. That session stands in for the real user's signed-in device, so a terminate that
    reaches it shows up as a dead token. A caller that later verifies a code pins the TOTP clock and
    passes that instant as ``now``: enrollment consumes the activating step (BACKLOG #1021)."""
    user = await service.store.get_user_by_username(username)
    assert user is not None
    identity = await service.identity_for_user_id(user.id)
    assert identity is not None
    setup = await service.login(username, PW)
    assert setup.ok and setup.token is not None
    enrollment = await service.begin_mfa_enrollment(identity)
    code = (
        totp.totp(enrollment.secret, now=now) if now is not None else fresh_totp(enrollment.secret)
    )
    confirmed = await service.confirm_mfa_enrollment(identity, code, token=setup.token)
    assert confirmed.ok and confirmed.token is not None
    return enrollment.secret, confirmed.token


async def _reauth_to_terminate(c: httpx.AsyncClient, tok: str) -> str:
    """Re-prove the password for ``session_terminate``; assert it succeeds, return the new token.

    It succeeds even where the grant is refused: it is still a genuine password proof, and the
    session is re-keyed either way (ASVS 7.2.4)."""
    r = await c.post(
        "/me/reauth",
        json={"password": PW, "purpose": STEP_UP_ACTION_SESSION_TERMINATE},
        headers=_auth(tok),
    )
    assert r.status_code == 200
    return str(r.json()["token"])


@pytest.mark.parametrize("action_step_up", (True, False), ids=("enforced", "opted-out"))
async def test_a_pending_session_cannot_end_an_enrolled_accounts_sessions(
    engine: Engine, action_step_up: bool
) -> None:
    """RED when: ``session_terminate`` leaves the set ``_factor_binding_is_blocked`` refuses.

    The chain BACKLOG #1951 records. ``POST /me/reauth`` is MFA-exempt, and both terminate routes
    ride ``require_reauth_only_action`` (``mfa_gate=False``). So a caller holding only the password
    could re-prove it from a pending session and sign an enrolled user out of every other session.
    The exemption exists for an account with NO factor, which cannot satisfy a gate. This account
    has one, so it must prove it first.

    The ``opted-out`` arm is the one the route-side refusal carries alone. Under
    ``require_action_step_up = false`` a re-auth refreshes the session window, and the window is the
    whole gate. The ``enforced`` arm also pins the MINT-side refusal: the re-auth must leave no
    ``session_terminate`` grant behind for a later request to spend.
    """
    service = await _service(
        engine,
        # The floor is off: _enroll_totp_out_of_band confirms at once on the session it signed
        # in, and the login-to-MFA floor covers that confirm (BACKLOG #2389).
        AuthSettings(
            login_rate_limit_enabled=False,
            mfa_verify_min_elapsed_seconds=0,
            require_action_step_up=action_step_up,
        ),
    )
    await _add(service, "vic", Role.VIEWER)
    _secret, victim_token = await _enroll_totp_out_of_band(service, "vic")
    assert await service.mfa_satisfied(victim_token) is True  # the real user's signed-in device

    async with _client(engine, service) as c:
        tok = await _login(c, "vic")  # the attacker knows the password and nothing else
        assert await service.mfa_satisfied(tok) is False

        for path in (f"/me/sessions/{hash_token(victim_token)}", "/me/sessions"):
            tok = await _reauth_to_terminate(c, tok)
            # The positive control. Without it a refusal for some OTHER reason (a stale window)
            # would read as this guard working, and the opted-out arm would pass with the hole open.
            assert await service.has_recent_step_up(tok) is True

            ended = await c.delete(path, headers=_auth(tok))
            assert ended.status_code == 403, (
                f"DELETE {path} from an MFA-pending session on an ENROLLED account succeeded "
                "with the password alone"
            )
            # MFA-required, not step-up: a step-up header would send the client back to
            # POST /me/reauth, which mints nothing here, in a loop.
            assert ended.headers.get("X-MFA-Required") == "1"
            assert "X-Step-Up-Required" not in ended.headers
            if action_step_up:
                # The route refuses BEFORE it pops a grant, so a minted one would still be here.
                assert (
                    await service.has_action_step_up(tok, STEP_UP_ACTION_SESSION_TERMINATE) is False
                ), "the re-auth minted a session_terminate grant for a pending session"

        # The real user's device was not signed out, and nothing promoted the attacker.
        assert await service.identity_for_token(victim_token) is not None
        assert await service.mfa_satisfied(tok) is False

    # The trail tells a refused re-proof from a granted one, and records each refused terminate.
    audit = await engine.store.list_audit()
    reauths = [json.loads(a["detail"]) for a in audit if a["action"] == "auth.reauth"]
    assert [r["grant_refused"] for r in reauths] == [True, True]
    denied = [a["detail"] or "" for a in audit if a["action"] == "auth.mfa_denied"]
    assert any("/me/sessions" in d for d in denied)


async def test_a_session_that_proved_its_second_factor_can_end_sessions(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the refusal ignores ``mfa_satisfied`` and blocks every enrolled account.

    The other side of the test above. Proving the existing factor at ``POST /auth/mfa-verify`` is
    the way through, so a session that did it ends other sessions exactly as before.
    """
    service = await _service(engine)
    await _add(service, "vic", Role.VIEWER)
    t0 = 1_000_000.0
    pin_totp_clock(monkeypatch, t0)
    secret, other_token = await _enroll_totp_out_of_band(service, "vic", now=t0)

    async with _client(engine, service) as c:
        tok = await _login(c, "vic")
        t1 = t0 + totp.DEFAULT_PERIOD  # a strictly later step: enrollment consumed its own
        pin_totp_clock(monkeypatch, t1)
        r = await c.post(
            "/auth/mfa-verify", json={"code": totp.totp(secret, now=t1)}, headers=_auth(tok)
        )
        assert r.status_code == 200
        tok = await _reauth_to_terminate(c, str(r.json()["token"]))
        r = await c.delete("/me/sessions", headers=_auth(tok))
        assert r.status_code == 200
        assert await service.identity_for_token(other_token) is None
        assert await service.identity_for_token(tok) is not None


_ENROL_NAMED = "enrol one first"


@pytest.mark.parametrize("action_step_up", (True, False), ids=("enforced", "opted-out"))
async def test_a_pending_session_with_no_factor_cannot_end_sessions(
    engine: Engine, action_step_up: bool
) -> None:
    """RED when: ``session_terminate`` is refused only to a pending session that HAS a factor.

    BACKLOG #1149 (ASVS 7.5.2). Under the default ``require_mfa`` a session on an account with no
    factor is MFA-pending. It may reach enrolment and sign-out, and is refused elsewhere, the
    terminate routes included, with a refusal that names enrolment. Before this the password
    re-proof below minted it a ``session_terminate`` grant and the terminate ran.

    The ``opted-out`` arm is the one the route-side refusal carries alone: there a re-auth refreshes
    the session window, which is the whole gate. The ``enforced`` arm also pins the mint-side
    refusal: the re-auth leaves no grant behind for a later request to spend.
    """
    service = await _service(
        engine,
        AuthSettings(
            login_rate_limit_enabled=False,
            mfa_verify_min_elapsed_seconds=0,
            require_action_step_up=action_step_up,
        ),
    )
    await _add(service, "fresh", Role.VIEWER)
    other = await service.login("fresh", PW)
    assert other.ok and other.token is not None

    async with _client(engine, service) as c:
        tok = await _login(c, "fresh")
        assert await service.mfa_satisfied(tok) is False  # pending, with nothing to prove

        for path in (f"/me/sessions/{hash_token(other.token)}", "/me/sessions"):
            tok = await _reauth_to_terminate(c, tok)
            assert await service.has_recent_step_up(tok) is True  # the positive control
            ended = await c.delete(path, headers=_auth(tok))
            assert ended.status_code == 403, (
                f"DELETE {path} from an MFA-pending session with no factor succeeded"
            )
            assert ended.headers.get("X-MFA-Required") == "1"
            assert "X-Step-Up-Required" not in ended.headers
            assert _ENROL_NAMED in ended.json()["detail"], ended.json()
            if action_step_up:
                assert (
                    await service.has_action_step_up(tok, STEP_UP_ACTION_SESSION_TERMINATE) is False
                ), "the re-auth minted a session_terminate grant for a pending session"

        assert await service.identity_for_token(other.token) is not None

    audit = await engine.store.list_audit()
    reauths = [json.loads(a["detail"]) for a in audit if a["action"] == "auth.reauth"]
    assert [r["grant_refused"] for r in reauths] == [True, True]
    denied = [a["detail"] or "" for a in audit if a["action"] == "auth.mfa_denied"]
    assert any("/me/sessions" in d for d in denied)


@pytest.mark.parametrize("purpose", ("save_ends_own_sessions", "revoke_all_sessions"))
async def test_a_pending_session_with_no_factor_is_minted_no_session_ending_grant(
    engine: Engine, purpose: str
) -> None:
    """RED when: a password re-proof from a pending session with no factor mints a grant for an
    action that ends sessions.

    BACKLOG #1149, the vault's residual (g): such a session minted a ``save_ends_own_sessions``
    grant, carried it through its first enrolment, which satisfies the session, and spent it on a
    save that ended its own sessions. The grant must not exist to carry.
    """
    service = await _service(engine)
    await _add(service, "fresh", Role.VIEWER)

    async with _client(engine, service) as c:
        tok = await _login(c, "fresh")
        r = await c.post(
            "/me/reauth", json={"password": PW, "purpose": purpose}, headers=_auth(tok)
        )
        assert r.status_code == 200  # a genuine password proof, re-keyed either way
        tok = str(r.json()["token"])
        assert await service.has_recent_step_up(tok) is True  # the positive control
        assert await service.holds_action_step_up(tok, purpose) is False


async def test_a_no_factor_session_ends_sessions_once_it_has_enrolled(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the refusal outlives enrolment. The way out the refusal names must work.

    Enrolment is reachable from the pending session, the confirm that binds the first factor
    satisfies the session, and the terminate then runs on a fresh password proof.
    """
    service = await _service(engine)
    await _add(service, "fresh", Role.VIEWER)
    other = await service.login("fresh", PW)
    assert other.ok and other.token is not None
    t0 = 1_000_000.0
    pin_totp_clock(monkeypatch, t0)

    async with _client(engine, service) as c:
        tok = await _login(c, "fresh")
        r = await c.post(
            "/me/reauth", json={"password": PW, "purpose": "mfa_enroll"}, headers=_auth(tok)
        )
        assert r.status_code == 200
        tok = str(r.json()["token"])
        enrolled = await c.post("/me/mfa/enroll", headers=_auth(tok))
        assert enrolled.status_code == 200, enrolled.text
        secret = str(enrolled.json()["secret"])
        r = await c.post(
            "/me/reauth", json={"password": PW, "purpose": "mfa_confirm"}, headers=_auth(tok)
        )
        assert r.status_code == 200
        tok = str(r.json()["token"])
        confirmed = await c.post(
            "/me/mfa/confirm", json={"code": totp.totp(secret, now=t0)}, headers=_auth(tok)
        )
        assert confirmed.status_code == 200, confirmed.text
        tok = str(confirmed.json()["token"])
        assert await service.mfa_satisfied(tok) is True

        tok = await _reauth_to_terminate(c, tok)
        r = await c.delete("/me/sessions", headers=_auth(tok))
        assert r.status_code == 200, r.text
        assert await service.identity_for_token(other.token) is None


async def test_the_access_gate_names_enrolment_to_a_pending_session_with_no_factor(
    engine: Engine,
) -> None:
    """RED when: the 6.3.3 refusal tells a session with no factor to verify one.

    It has nothing to give ``/auth/mfa-verify``, so the refusal names enrolment (BACKLOG #1149).
    The control: a pending session on an account that HAS a factor keeps the verify wording.
    """
    service = await _service(engine)
    await _add(service, "fresh", Role.VIEWER)
    await _add(service, "vic", Role.VIEWER)
    await _add_passkey(service, "vic")

    async with _client(engine, service) as c:
        fresh = await c.get("/messages", headers=_auth(await _login(c, "fresh")))
        enrolled = await c.get("/messages", headers=_auth(await _login(c, "vic")))
    for r in (fresh, enrolled):
        assert r.status_code == 403
        assert r.headers.get("X-MFA-Required") == "1"
        assert r.json()["detail"].startswith("multi-factor verification required")
    assert _ENROL_NAMED in fresh.json()["detail"]
    assert enrolled.json()["detail"] == (
        "multi-factor verification required; POST /auth/mfa-verify then retry"
    )


@pytest.mark.parametrize(
    "fault",
    (
        OSError("synthetic store fault"),
        TransitSealUnavailableError(),
        CipherError("synthetic undecryptable row"),
    ),
    ids=("store", "transit", "cipher"),
)
async def test_a_store_fault_on_the_wording_read_keeps_the_mfa_refusal(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, fault: Exception
) -> None:
    """RED when: the read that picks the refusal's wording lets a store, seal or Transit fault
    through, so the 403 + ``X-MFA-Required`` becomes a 500. The fault answers with the verify
    wording."""
    service = await _service(engine)
    await _add(service, "fresh", Role.VIEWER)

    async def broken(*_: object, **__: object) -> bool:
        raise fault

    async with _client(engine, service) as c:
        tok = await _login(c, "fresh")
        monkeypatch.setattr(service, "factor_binding_is_blocked", broken)
        r = await c.get("/messages", headers=_auth(tok))
    assert r.status_code == 403
    assert r.headers.get("X-MFA-Required") == "1"
    assert r.json()["detail"] == (
        "multi-factor verification required; POST /auth/mfa-verify then retry"
    )


async def test_a_no_factor_session_without_require_mfa_still_ends_sessions(
    engine: Engine,
) -> None:
    """The control for the refusals above. RED when: they reach a session that owes no factor.

    With ``require_mfa`` off an account with no factor is not pending, so a password re-proof ends
    its other sessions as it did before BACKLOG #1149.
    """
    service = await _service(
        engine,
        AuthSettings(
            require_mfa=False, mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False
        ),
    )
    await _add(service, "fresh", Role.VIEWER)
    other = await service.login("fresh", PW)
    assert other.ok and other.token is not None

    async with _client(engine, service) as c:
        tok = await _login(c, "fresh")
        assert await service.mfa_satisfied(tok) is True
        tok = await _reauth_to_terminate(c, tok)
        r = await c.delete("/me/sessions", headers=_auth(tok))
        assert r.status_code == 200
        assert await service.identity_for_token(other.token) is None


def test_every_reauth_only_gate_action_is_refused_to_a_pending_enrolled_session() -> None:
    """RED when: a route takes a ``*_reauth_only_action`` gate for an action that is not in
    ``AuthService._PENDING_REFUSED_ACTIONS``.

    Those gates skip the MFA access gate so an account with no factor is not locked out. That skip
    is safe for an account WITH a factor only because the refusal set names the action. #1951 was
    exactly this omission: ``session_terminate`` was wired onto the gate and never added to the set.
    So every action either gate is called with must be in it. The scan covers every module of the
    engine and console packages, as a bare name or an attribute call. It does not reach the
    action-less ``require_ui_reauth_only``, which never consults the set.
    """
    import messagefoundry
    import messagefoundry.auth.service as service_module
    import messagefoundry_webconsole

    gates = {"require_reauth_only_action", "require_ui_reauth_only_action"}
    roots = [Path(messagefoundry.__file__).parent, Path(messagefoundry_webconsole.__file__).parent]
    wired: set[str] = set()
    for source in (f for root in roots for f in root.rglob("*.py")):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name not in gates:
                continue
            kw = [k.value for k in node.keywords if k.arg == "action"]
            arg = node.args[0] if node.args else kw[0]
            assert isinstance(arg, (ast.Name, ast.Attribute)), f"{source}: {ast.dump(arg)}"
            const = arg.id if isinstance(arg, ast.Name) else arg.attr
            wired.add(getattr(service_module, const))
    # The positive control: an empty or narrowed scan would make the subset check pass vacuously.
    assert {STEP_UP_ACTION_SESSION_TERMINATE, "mfa_enroll", "webauthn_enroll"} <= wired
    missing = wired - AuthService._PENDING_REFUSED_ACTIONS
    assert not missing, f"reauth-only gate actions a pending enrolled session could use: {missing}"


# --- 6.3.3 / 7.5.1: changing the password from a pending session (BACKLOG #1954) -------------

PW2 = "another-strong-test-passphrase"  # the rotated password; satisfies the same policy


async def _change_password(
    c: httpx.AsyncClient, tok: str, *, current: str = PW, new: str = PW2
) -> httpx.Response:
    return await c.post(
        "/me/password",
        json={"current_password": current, "new_password": new},
        headers=_auth(tok),
    )


async def test_a_pending_session_cannot_change_an_enrolled_accounts_password(
    engine: Engine,
) -> None:
    """RED when: ``POST /me/password`` stops refusing a pending session on an account with a factor.

    The chain BACKLOG #1954 records. The route is MFA-exempt so an account with NO factor can
    rotate, and changing the password revokes every session. So a caller holding only the password
    could, from a pending session, lock the real user out and sign them out everywhere. This account
    has a factor, so it must prove it first.
    """
    service = await _service(engine)
    await _add(service, "vic", Role.VIEWER)
    _secret, victim_token = await _enroll_totp_out_of_band(service, "vic")

    async with _client(engine, service, peer=("192.0.2.54", 40000)) as c:
        tok = await _login(c, "vic")  # the attacker knows the password and nothing else
        r = await _change_password(c, tok)
        assert r.status_code == 403, "a pending session changed an enrolled account's password"
        assert r.headers.get("X-MFA-Required") == "1"
        assert "X-Step-Up-Required" not in r.headers

    # Nothing changed: the real user's device is still signed in, and the old password still works.
    assert await service.identity_for_token(victim_token) is not None
    assert (await service.login("vic", PW)).ok
    denied = [a for a in await engine.store.list_audit() if a["action"] == "auth.mfa_denied"]
    assert any("/me/password" in (a["detail"] or "") for a in denied)
    assert denied[-1]["client"] == "192.0.2.54"


async def test_a_pending_session_cannot_change_a_passkey_only_accounts_password(
    engine: Engine,
) -> None:
    """RED when: the #1954 refusal counts only TOTP as a factor, or leaves the route entirely.

    The test above enrolls TOTP, so a check narrowed to ``totp_enabled`` would still pass it. This
    account holds a passkey and no TOTP secret, and the owner's #1954 ruling covers it the same
    way: a caller holding only the password must prove the passkey before rotating.
    """
    service = await _service(engine)
    await _add(service, "vic", Role.VIEWER)
    await _add_passkey(service, "vic")
    other = await service.login("vic", PW)  # a session the change would revoke
    assert other.ok and other.token is not None

    async with _client(engine, service) as c:
        tok = await _login(c, "vic")  # the attacker knows the password and nothing else
        assert await service.mfa_satisfied(tok) is False
        r = await _change_password(c, tok)
        assert r.status_code == 403, "a pending session changed a passkey-only account's password"
        assert r.headers.get("X-MFA-Required") == "1"
        assert "X-Step-Up-Required" not in r.headers

    # Nothing changed: the other session survives, and the old password still works.
    assert await service.identity_for_token(other.token) is not None
    assert (await service.login("vic", PW)).ok
    denied = [a for a in await engine.store.list_audit() if a["action"] == "auth.mfa_denied"]
    assert any("/me/password" in (a["detail"] or "") for a in denied)


async def test_a_reset_account_with_a_factor_proves_it_and_then_rotates(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``/auth/mfa-verify`` leaves ``_MUST_CHANGE_EXEMPT_PATHS``.

    The flow the refusal above must not strand. ``admin_reset_password`` sets must-change and keeps
    the account's factors, so the next session is both must-change and pending. The password route
    now wants the factor first, so the factor step has to be reachable under the must-change
    confinement. Without it this account could neither rotate nor verify: the brick.
    """
    service = await _service(engine)
    user_id = await _add(service, "vic", Role.VIEWER)
    t0 = 1_000_000.0
    pin_totp_clock(monkeypatch, t0)
    secret, _ = await _enroll_totp_out_of_band(service, "vic", now=t0)
    temp = (await service.admin_reset_password(user_id, actor="test")).password

    async with _client(engine, service) as c:
        r = await c.post("/auth/login", json={"username": "vic", "password": temp})
        assert r.status_code == 200 and r.json()["must_change_password"] is True
        tok = str(r.json()["token"])
        # must_change still outranks the second factor on an ordinary route.
        refused = await c.get("/messages", headers=_auth(tok))
        assert refused.status_code == 403 and "X-MFA-Required" not in refused.headers
        # The rotation route names the missing factor instead of refusing blind.
        r = await _change_password(c, tok, current=temp)
        assert r.status_code == 403 and r.headers.get("X-MFA-Required") == "1"

        t1 = t0 + totp.DEFAULT_PERIOD  # a strictly later step: enrollment consumed its own
        pin_totp_clock(monkeypatch, t1)
        r = await c.post(
            "/auth/mfa-verify", json={"code": totp.totp(secret, now=t1)}, headers=_auth(tok)
        )
        assert r.status_code == 200, r.text
        tok = str(r.json()["token"])
        # Proving the factor opens the rotation route and nothing else: still must-change.
        still = await c.get("/messages", headers=_auth(tok))
        # A prefix, not equality: the detail may name the credential's deadline (BACKLOG #1141).
        assert still.status_code == 403
        assert still.json()["detail"].startswith("password change required")
        r = await _change_password(c, tok, current=temp)
        assert r.status_code == 200, r.text
    assert (await service.login("vic", PW2)).ok


async def test_a_must_change_account_with_no_factor_enrols_before_it_rotates(
    engine: Engine,
) -> None:
    """ADR 0197 Amendment A, AC-A3, JSON plane. REWRITTEN: this test used to be
    ``test_a_must_change_account_with_no_factor_still_rotates_from_a_pending_session`` and pinned the
    opposite order, rotate first. That order passed every holder through "a chosen password, no
    factor, no session", because the rotation ends every session, and anyone who knows the username
    could lock the account at that moment.

    Under the default ``require_mfa``, a must-change account with no TOTP -- an Administrator whose
    password was typed for it, and a Viewer created through the real, generated-credential path --
    is refused ``POST /me/password`` with the fixed detail, may reach the TOTP enrolment from its
    pending session, and rotates once TOTP is on. RED against the old gate: the first rotation
    returned 200 and the enrolment returned "password change required"."""
    # The floor is off: the confirm below runs at once on the signed-in session (BACKLOG #2389).
    service = AuthService(
        engine.store, AuthSettings(mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False)
    )
    admin = await create_admin(service)
    created = await service.create_local_user(
        username="newbie",
        display_name=None,
        email=None,
        roles=[Role.VIEWER.value],
        actor="test",
    )
    arms = ((admin.username, admin.password), ("newbie", created.credential.password))
    async with _client(engine, service) as c:
        for username, password in arms:
            r = await c.post("/auth/login", json={"username": username, "password": password})
            assert r.status_code == 200 and r.json()["must_change_password"] is True
            tok = str(r.json()["token"])
            assert await service.mfa_satisfied(tok) is False  # pending, with nothing to prove

            refused = await _change_password(c, tok, current=password)
            assert refused.status_code == 403, f"{username}: {refused.text}"
            assert refused.json()["detail"] == "enrol an authenticator app first"
            # The enrol-first path is (METHOD, path): GET /me/mfa is on it, DELETE /me/mfa is not.
            assert (await c.get("/me/mfa", headers=_auth(tok))).status_code == 200
            deleted = await c.delete("/me/mfa", headers=_auth(tok))
            assert deleted.status_code == 403 and "password change required" in deleted.text
            # Every other route still says rotate, and now says what comes first.
            blocked = await c.get("/users", headers=_auth(tok))
            assert blocked.status_code == 403
            assert "password change required" in blocked.text
            assert "enrol an authenticator app first" in blocked.text

            r = await c.post(
                "/me/reauth",
                json={"password": password, "purpose": "mfa_enroll"},
                headers=_auth(tok),
            )
            assert r.status_code == 200, f"{username}: {r.text}"
            tok = str(r.json()["token"])
            enrolled = await c.post("/me/mfa/enroll", headers=_auth(tok))
            assert enrolled.status_code == 200, f"{username}: {enrolled.text}"
            secret = str(enrolled.json()["secret"])
            r = await c.post(
                "/me/reauth",
                json={"password": password, "purpose": "mfa_confirm"},
                headers=_auth(tok),
            )
            assert r.status_code == 200
            tok = str(r.json()["token"])
            confirmed = await c.post(
                "/me/mfa/confirm", json={"code": fresh_totp(secret)}, headers=_auth(tok)
            )
            assert confirmed.status_code == 200, f"{username}: {confirmed.text}"
            tok = str(confirmed.json()["token"])

            rotated = await _change_password(c, tok, current=password)
            assert rotated.status_code == 200, f"{username}: {rotated.text}"
            row = await service.store.get_user_by_username(username)
            assert row is not None and row.totp_enabled and not row.password_generated


async def test_a_passkey_that_is_not_discoverable_does_not_open_the_rotation_gate(
    engine: Engine,
) -> None:
    """ADR 0197 Amendment A, AC-A3: a passkey not recorded as discoverable is a second factor but
    not a way past the sign-in lock, so an account holding only such a passkey is still refused the
    rotation. From wave 2 a passkey registration may START, because its options require a
    discoverable credential; the finish refuses one its client reports is not (test_webauthn.py)."""
    service = AuthService(engine.store, AuthSettings(login_rate_limit_enabled=False))
    await _add(service, "pk")
    await _add_passkey(service, "pk")
    user = await service.store.get_user_by_username("pk")
    assert user is not None
    identity = await service.identity_for_user_id(user.id)
    assert identity is not None
    assert await service.must_enrol_before_rotating(identity)
    out = await service.login("pk", PW)
    assert out.ok and out.identity is not None and out.token is not None
    from messagefoundry.auth.service import FactorEnrolmentRequired

    with pytest.raises(FactorEnrolmentRequired):
        await service.change_password(out.identity, PW2)


async def test_an_account_with_no_must_change_flag_is_gated_on_the_json_plane(
    engine: Engine,
) -> None:
    """AC-A3, "with or without the must-change flag": a claimed account with no TOTP (its factor
    went while the requirement was off) is refused ``POST /me/password`` once the requirement is on
    again. With the requirement off it rotates as today."""
    service_off = await _service(
        engine, AuthSettings(require_mfa=False, login_rate_limit_enabled=False)
    )
    await _add(service_off, "claimed")
    user = await service_off.store.get_user_by_username("claimed")
    assert user is not None and not user.must_change_password and not user.totp_enabled
    service_on = AuthService(engine.store, AuthSettings(login_rate_limit_enabled=False))
    async with _client(engine, service_on) as c:
        tok = await _login(c, "claimed")
        refused = await _change_password(c, tok)
        assert refused.status_code == 403
        assert refused.json()["detail"] == "enrol an authenticator app first"
    async with _client(engine, service_off) as c:
        tok = await _login(c, "claimed")
        assert (await _change_password(c, tok)).status_code == 200


async def test_a_satisfied_session_changes_the_password_as_before(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the refusal ignores ``mfa_satisfied`` and blocks every enrolled account."""
    service = await _service(engine)
    await _add(service, "vic", Role.VIEWER)
    t0 = 1_000_000.0
    pin_totp_clock(monkeypatch, t0)
    secret, other_token = await _enroll_totp_out_of_band(service, "vic", now=t0)
    async with _client(engine, service) as c:
        tok = await _login(c, "vic")
        t1 = t0 + totp.DEFAULT_PERIOD
        pin_totp_clock(monkeypatch, t1)
        r = await c.post(
            "/auth/mfa-verify", json={"code": totp.totp(secret, now=t1)}, headers=_auth(tok)
        )
        assert r.status_code == 200
        r = await _change_password(c, str(r.json()["token"]))
        assert r.status_code == 200, r.text
    # A real change still signs the account out everywhere.
    assert await service.identity_for_token(other_token) is None


@pytest.mark.parametrize(
    ("mfa_verified", "enrolled"),
    ((False, False), (True, False), (False, True)),
    ids=("pending", "verified", "pending-with-a-factor"),
)
async def test_a_directory_account_is_still_told_its_password_lives_in_the_directory(
    engine: Engine, mfa_verified: bool, enrolled: bool
) -> None:
    """RED when: the refusal pre-empts the directory 400.

    A directory session with no engine factor is pending under the default ``require_mfa`` (the
    directory floor in ``mfa_satisfied``), and it has nothing to prove. One WITH an engine factor
    (BACKLOG #1144) is left to the handler too: its 400 changes nothing, so a 403 asking for the
    factor would only spend a code to learn the same answer.
    """
    service = await _service(engine, ldap=DirectoryOf(_principal("aduser9")))
    if enrolled:
        setup = await service._complete_ad_login(_principal("aduser9"), None, mfa_verified=False)
        assert setup.identity is not None and setup.token is not None
        enrollment = await service.begin_mfa_enrollment(setup.identity)
        code = fresh_totp(enrollment.secret)
        issued = await enrolment_code_for(service, setup.identity.user_id)  # ADR 0207
        assert (
            await service.confirm_mfa_enrollment(
                setup.identity, code, token=setup.token, enrolment_code=issued
            )
        ).ok
    out = await service._complete_ad_login(_principal("aduser9"), None, mfa_verified=mfa_verified)
    assert out.ok and out.token is not None
    assert await service.mfa_satisfied(out.token) is mfa_verified
    async with _client(engine, service) as c:
        r = await _change_password(c, out.token)
        assert r.status_code == 400
        assert "managed in AD" in r.json()["detail"]


async def test_an_unrecognized_provider_row_still_owes_its_factor(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the #1954 check exempts every provider that is not exactly LOCAL.

    ``_build_identity`` maps an unrecognized provider back to LOCAL, so the password handler treats
    such a row as local and changes it. Only AD may skip the factor here; anything else fails closed.
    """
    import dataclasses

    service = await _service(engine)
    await _add(service, "vic", Role.VIEWER)
    t0 = 1_000_000.0
    pin_totp_clock(monkeypatch, t0)
    await _enroll_totp_out_of_band(service, "vic", now=t0)
    async with _client(engine, service) as c:
        tok = await _login(c, "vic")
        # POSITIVE CONTROL: the real local row owes its factor before any tampering.
        assert await service.password_change_owes_factor(tok) is True
        real_get_user = engine.store.get_user

        async def rogue_get_user(user_id: str) -> object:
            user = await real_get_user(user_id)
            if user is None:
                return None
            return dataclasses.replace(user, auth_provider="saml-from-the-future")

        monkeypatch.setattr(engine.store, "get_user", rogue_get_user)
        assert await service.password_change_owes_factor(tok) is True
        r = await _change_password(c, tok)
        assert r.status_code == 403 and r.headers.get("X-MFA-Required") == "1"
    monkeypatch.undo()
    assert (await service.login("vic", PW)).ok  # nothing changed


# --- 6.3.4: per-mechanism directory strength --------------------------------


async def test_a_federated_session_minted_unverified_is_not_mfa_satisfied(
    engine: Engine,
) -> None:
    """RED when: the AD branch in ``mfa_satisfied`` is removed (the pre-6.3.4 behaviour).

    THIS is the cell. Before the fix, ``_mfa_required_for`` short-circuited on every non-LOCAL
    provider, so ``mfa_satisfied`` returned True for a directory session no matter what
    ``mfa_verified`` was at issuance — making the conditional OIDC mint a timestamp with no
    consequence. Asserting on the sessions column alone would pass either way, so this asserts on
    ``mfa_satisfied``, which is what the gates actually call.
    """
    service = await _service(engine)
    out = await service._complete_ad_login(_principal(), None, mfa_verified=False)
    assert out.ok and out.token is not None
    assert await service.mfa_satisfied(out.token) is False


async def test_a_directory_session_minted_verified_is_satisfied(engine: Engine) -> None:
    """RED when: the directory floor starts refusing unconditionally.

    A verified mint has to keep working: it is what the federated leg produces once the claim gate has
    checked the token's ``amr``/``acr``, and refusing it would strand every directory operator whose
    IdP did assert a factor. This is the guard against over-correcting into a mass lockout.
    """
    service = await _service(engine)
    out = await service._complete_ad_login(_principal("aduser2"), None, mfa_verified=True)
    assert out.ok and out.token is not None
    assert await service.mfa_satisfied(out.token) is True


async def test_require_mfa_off_is_still_a_global_escape_for_the_directory_leg(
    engine: Engine,
) -> None:
    """RED when: the directory floor stops honouring require_mfa.

    An operator who deliberately turned the claim gate off must not be left without an off-switch.
    With the knob off and no factor enrolled, the floor falls through to the shared per-user rule,
    which also says not required — so an un-enrolled directory session is satisfied.
    """
    service = await _service(
        engine, AuthSettings(login_rate_limit_enabled=False, require_mfa=False)
    )
    out = await service._complete_ad_login(_principal("aduser3"), None, mfa_verified=False)
    assert out.ok and out.token is not None
    assert await service.mfa_satisfied(out.token) is True


async def test_scope_administrators_frees_a_local_non_admin_and_no_directory_session(
    engine: Engine,
) -> None:
    """RED when: the directory floor starts honouring require_mfa_scope.

    Vault BACKLOG #2798: the ``require_mfa_scope`` advisory in ``config/settings.py`` names only a
    local account without the Administrator role as freed by ``"administrators"``. This pins the
    behaviour behind that text. The local arm is the positive control on the same dial, so a floor
    that refused everything would red here rather than pass."""
    service = await _service(
        engine,
        AuthSettings(login_rate_limit_enabled=False, require_mfa_scope="administrators"),
    )
    directory = await service._complete_ad_login(_principal("aduser4"), None, mfa_verified=False)
    assert directory.ok and directory.token is not None
    assert await service.mfa_satisfied(directory.token) is False
    await _add(service, "vw4", Role.VIEWER)
    local = await service.login("vw4", PW)
    assert local.ok and local.token is not None
    assert await service.mfa_satisfied(local.token) is True


async def test_the_status_and_last_factor_guards_skip_the_directory_floor_the_gate_applies(
    engine: Engine,
) -> None:
    """RED when: ``mfa_status`` or a last-factor guard starts applying the directory floor, or the
    access gate stops applying it.

    BACKLOG #2490 asked whether to align the two. The batch 196 Manager decided on 2026-10-06 to
    keep the split and pin it here. ``_mfa_required_for`` answers "does this person owe a factor"
    for ``mfa_status.required`` and both last-factor guards, and it reads no provider. The access
    gate adds the directory floor on top, per unstamped session, because such a session proved
    nothing to the engine at mint. So under ``require_mfa_scope="administrators"`` a directory
    non-admin reads as not required and may drop its last factor. The gate still confines it.

    The local non-admin arm is the positive control. The same dial frees it on every path, so the
    directory arm's confinement comes from the floor. The directory Administrator arm is the
    negative control. Both guards refuse it, so the directory arm's removals come from the scope.
    In ``disable_mfa`` the ``_mfa_required_for`` refusal is reached only by an account that is not
    LOCAL, a directory account here: a covered local account meets the AC-A3a refusal first. Both
    guards' refusals are matched on "enroll another factor first", which the AC-A3a text lacks."""
    service = await _service(
        engine,
        AuthSettings(
            mfa_verify_min_elapsed_seconds=0,
            login_rate_limit_enabled=False,
            require_mfa_scope="administrators",
            mfa_recovery_code_count=1,  # this test never spends one; fewer argon2 hashes
        ),
        ldap=DirectoryOf(
            _principal("adview"), _principal("adadmin", groups=frozenset({"CN=MF-Admins,DC=x"}))
        ),
    )
    await service.set_ad_group_map([("CN=MF-Admins,DC=x", "administrator")], actor="test")

    async def enrol_totp(identity: Identity, token: str) -> None:
        enrollment = await service.begin_mfa_enrollment(identity)
        confirmed = await service.confirm_mfa_enrollment(
            identity,
            fresh_totp(enrollment.secret),
            token=token,
            enrolment_code=await enrolment_code_for(service, identity.user_id),  # ADR 0207
        )
        assert confirmed.ok

    # The directory non-admin: the status and the guards say "not owed", the gate says "owed".
    first = await service._complete_ad_login(_principal("adview"), None, mfa_verified=False)
    assert first.ok and first.token is not None and first.identity is not None
    directory = first.identity
    assert (await service.mfa_status(directory)).required is False
    assert await service.mfa_satisfied(first.token) is False
    # Passkey guard: removing the only passkey succeeds.
    await _add_passkey(service, "adview")
    assert (await service.mfa_status(directory)).required is True  # enrolled, so owed
    assert await service.delete_webauthn_credential(directory, "adview-passkey-hash") is True
    assert (await service.mfa_status(directory)).required is False
    # TOTP guard: disabling the only TOTP succeeds. AC-A3a covers local accounts only.
    await enrol_totp(directory, first.token)
    assert (await service.mfa_status(directory)).required is True
    await service.disable_mfa(directory)
    assert (await service.mfa_status(directory)).required is False
    # The removals left the gate as it was: the floor reads no factor state, so a fresh unstamped
    # session is refused as the first one was.
    again = await service._complete_ad_login(_principal("adview"), None, mfa_verified=False)
    assert again.ok and again.token is not None
    assert await service.mfa_satisfied(again.token) is False

    # Positive control, the local non-admin: freed by the dial on every path.
    await _add(service, "lview", Role.VIEWER)
    local_login = await service.login("lview", PW)
    assert local_login.ok and local_login.token is not None and local_login.identity is not None
    local = local_login.identity
    assert (await service.mfa_status(local)).required is False
    assert await service.mfa_satisfied(local_login.token) is True
    await _add_passkey(service, "lview")
    assert await service.delete_webauthn_credential(local, "lview-passkey-hash") is True
    assert (await service.mfa_status(local)).required is False
    await enrol_totp(local, local_login.token)
    await service.disable_mfa(local)
    assert (await service.mfa_status(local)).required is False

    # Negative control, the directory Administrator: owed on every path, so both guards refuse.
    admin_login = await service._complete_ad_login(
        _principal("adadmin", groups=frozenset({"CN=MF-Admins,DC=x"})), None, mfa_verified=False
    )
    assert admin_login.ok and admin_login.token is not None
    admin = admin_login.identity
    assert admin is not None and Role.ADMINISTRATOR in admin.roles
    assert (await service.mfa_status(admin)).required is True
    assert await service.mfa_satisfied(admin_login.token) is False
    await _add_passkey(service, "adadmin")
    with pytest.raises(ValueError, match="enroll another factor first"):
        await service.delete_webauthn_credential(admin, "adadmin-passkey-hash")
    # Enrol TOTP, then drop the passkey, so TOTP is the last factor; disabling it must refuse. The
    # passkey is set aside through the store first because confirm_mfa_enrollment refuses a pending
    # session on an account that holds a passkey (BACKLOG #3061), as the confirm route's gate does,
    # and put back once TOTP is on, so the service's delete is still exercised beside TOTP.
    admin_row = await service.store.get_user_by_username("adadmin")
    assert admin_row is not None
    assert await service.store.delete_webauthn_credential(admin_row.id, "adadmin-passkey-hash")
    await enrol_totp(admin, admin_login.token)
    await _add_passkey(service, "adadmin", beside_totp=True)
    assert await service.delete_webauthn_credential(admin, "adadmin-passkey-hash") is True
    with pytest.raises(ValueError, match="enroll another factor first"):
        await service.disable_mfa(admin)


async def test_require_mfa_off_still_holds_an_enrolled_account_to_its_factor(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: turning require_mfa off starts excusing a factor the account already enrolled.

    Vault BACKLOG #2798: the ``require_mfa`` advisory in ``config/settings.py`` says the switch frees
    only an account with no factor enrolled. The un-enrolled arm is the positive control."""
    service = await _service(
        engine, AuthSettings(login_rate_limit_enabled=False, require_mfa=False)
    )
    await _add(service, "enr", Role.VIEWER)
    await _add(service, "bare", Role.VIEWER)
    t0 = 1_000_000.0
    pin_totp_clock(monkeypatch, t0)
    await _enroll_totp_out_of_band(service, "enr", now=t0)
    enrolled = await service.login("enr", PW)
    assert enrolled.ok and enrolled.token is not None
    assert await service.mfa_satisfied(enrolled.token) is False
    bare = await service.login("bare", PW)
    assert bare.ok and bare.token is not None
    assert await service.mfa_satisfied(bare.token) is True


def test_the_per_user_rule_reads_no_provider_at_all(engine: Engine) -> None:
    """RED when: ``_mfa_required_for`` re-adds ANY provider branch, allow-list or deny-list.

    Two failures the shape guards against at once. A ``!= LOCAL`` denylist would exempt an
    unrecognized provider, which ``_identity_for_user`` maps back to LOCAL when it builds the
    Identity — so such a row would present as local everywhere else while silently skipping the second
    factor here. An ``== AD`` allow-list was the shipped code until BACKLOG #1144 and exempted every
    directory account on a delegation the directory never asserted. Reading no provider closes both.
    """
    from types import SimpleNamespace

    service = AuthService.__new__(AuthService)
    service._settings = AuthSettings()
    for provider in ("saml-from-the-future", "ad", "local"):
        rogue = SimpleNamespace(auth_provider=provider)
        assert (
            service._mfa_required_for(
                # A duck with no UserRecord behind it IS the input under test.
                rogue,  # type: ignore[arg-type]
                frozenset({Role.VIEWER}),
                second_factor_enrolled=False,
            )
            is True
        ), f"provider {provider!r} must not change the answer"


async def test_an_unrecognized_provider_row_is_covered_by_the_gates_and_the_census(
    engine: Engine,
) -> None:
    """RED when: ``_requirement_covers`` allow-lists ``LOCAL`` again (BACKLOG #3117).

    A local account with a chosen password and no factor is covered. Planting an unknown provider
    on its row must leave it covered: AC-A3a's helper says so, and the enrol-first gate still sends
    it to enrolment. ``ad`` is the one value that leaves it out. The census names only the local
    row: password sign-in refuses every other provider before it counts a failure, so no other row
    can be locked, and naming one would ask for a reset that issues it nothing."""
    service = await _service(engine)
    user_id = await _add(service, "rogue", Role.VIEWER)
    identity = await service.identity_for_user_id(user_id)
    assert identity is not None
    db = cast(MessageStore, engine.store)._db
    for provider, covered, censused in (
        ("local", True, True),
        ("saml-from-the-future", True, False),
        ("ad", False, False),
    ):
        await db.execute("UPDATE users SET auth_provider = ? WHERE id = ?", (provider, user_id))
        await db.commit()
        row = await engine.store.get_user(user_id)
        assert row is not None and not row.totp_enabled and row.password_hash is not None
        roles = frozenset({Role.VIEWER})
        assert _requirement_covers(service._settings, row, roles) is covered, provider
        assert await service.must_enrol_before_rotating(identity) is covered, provider
        census = await service.lockable_account_census()
        assert ("rogue" in census.no_way_past) is censused, provider


# --- 6.8.4: the directory legs assert nothing, so the engine assumes nothing --


def test_the_kerberos_leg_mints_at_the_minimum() -> None:
    """RED when: ``_authenticate_kerberos`` goes back to passing ``mfa_verified=True``.

    A Kerberos service ticket carries no factor-strength assertion ``pyspnego`` surfaces, so the leg
    must grant nothing. The source read lives in ``tests/_mfa_grant.py``, shared with the doc-drift
    guard that pins ``docs/SECURITY.md``'s Kerberos rows against this same fact. The paired
    behavioural test is
    ``test_a_directory_session_minted_at_the_minimum_is_confined_until_it_enrolls``.
    """
    grants = mfa_grant_values(AuthService._authenticate_kerberos)
    assert grants, "the Kerberos leg passes no mfa_verified at all — the seam moved"
    assert all(isinstance(v, ast.Constant) and v.value is False for v in grants), (
        "the Kerberos leg mints MFA-satisfied again; docs/SECURITY.md's Kerberos rows say it does "
        "not, and every engine MFA gate would clear on evidence the engine never received."
    )


async def test_a_directory_session_minted_at_the_minimum_is_confined_until_it_enrolls(
    engine: Engine,
) -> None:
    """RED when: minting at the minimum ships WITHOUT directory-account factor enrollment.

    This is the co-landing invariant as one test. A minimum-minted directory session must be refused
    on an ordinary authorized route (otherwise the mint gates nothing) AND must be able to reach the
    enrollment ceremony and satisfy the gate (otherwise the mint is a lockout, not a control). Either
    half alone passes trivially; asserting both is what pins them together.
    """
    service = await _service(engine, ldap=DirectoryOf(_principal("aduser4")))
    out = await service._complete_ad_login(_principal("aduser4"), None, mfa_verified=False)
    assert out.ok and out.token is not None and out.identity is not None
    async with _client(engine, service) as c:
        headers = {"Authorization": f"Bearer {out.token}"}
        refused = await c.get("/connections", headers=headers)
        assert refused.status_code == 403
        assert refused.headers.get("X-MFA-Required") == "1"

    # The confinement is survivable: the ceremony accepts the directory account, with the
    # enrolment code issued for its first factor (ADR 0207).
    enroll = await service.begin_mfa_enrollment(out.identity)
    confirmed = await service.confirm_mfa_enrollment(
        out.identity,
        fresh_totp(enroll.secret),
        token=out.token,
        enrolment_code=await enrolment_code_for(service, out.identity.user_id),
    )
    assert confirmed.recovery_codes
    # Confirming ROTATES the session (ASVS 7.2.4, BACKLOG #1146): the gate lifts on the NEW token,
    # and the one that walked into the ceremony has stopped authenticating by design.
    assert isinstance(confirmed.token, str)
    assert await service.mfa_satisfied(confirmed.token) is True


async def test_the_directory_login_outcome_reports_the_debt_it_created(engine: Engine) -> None:
    """RED when: the directory tail returns ``mfa_required=False`` for a session the gate will refuse.

    A JSON client (``POST /auth/negotiate``) is told whether it still owes a factor. Before BACKLOG
    #1144 a directory session was minted satisfied and the answer was always False, so the tail
    hardcoded it. Minting at the minimum without moving this would tell a client no factor is needed
    and then refuse its very next call with ``X-MFA-Required: 1`` and no earlier signal.

    The second half pins the flag to the GATE rather than to the grant: with ``require_mfa`` off, an
    un-enrolled directory session grants nothing yet owes nothing, and reporting True there would
    prompt for a factor the caller does not need.
    """
    service = await _service(engine)
    owes = await service._complete_ad_login(_principal("aduser5"), None, mfa_verified=False)
    assert owes.ok and owes.mfa_required is True

    granted = await service._complete_ad_login(_principal("aduser6"), None, mfa_verified=True)
    assert granted.ok and granted.mfa_required is False

    lax = await _service(engine, AuthSettings(login_rate_limit_enabled=False, require_mfa=False))
    off = await lax._complete_ad_login(_principal("aduser7"), None, mfa_verified=False)
    assert off.ok and off.mfa_required is False


# --- BACKLOG #2298 (ASVS 6.4.1): a lapsed temporary credential cannot finish the factor step -------


async def _reset_with_a_factor(
    service: AuthService, monkeypatch: pytest.MonkeyPatch, t0: float
) -> tuple[str, str, str]:
    """A reset account that keeps its TOTP factor, signed in with the temporary password BEFORE its
    deadline. Returns ``(user id, secret, that must-change session's token)``. One wrong code is
    recorded first, so a later success that zeroes the counter shows up as a changed count."""
    user_id = await _add(service, "vic", Role.VIEWER)
    pin_totp_clock(monkeypatch, t0)
    secret, _ = await _enroll_totp_out_of_band(service, "vic", now=t0)
    temp = (await service.admin_reset_password(user_id, actor="test")).password
    outcome = await service.login("vic", temp)
    assert outcome.ok and outcome.token is not None and outcome.must_change_password
    assert not (await service.verify_mfa(outcome.token, "000000")).ok
    user = await service.store.get_user(user_id)
    assert user is not None and user.second_step_failed_attempts == 1
    return user_id, secret, outcome.token


async def _lapse(engine: Engine, service: AuthService, user_id: str) -> None:
    """Move the stored stamp so the temporary credential's deadline was one second ago."""
    hours = service._settings.initial_password_expiry_hours
    db = cast(MessageStore, engine.store)._db  # the fixture's store is the SQLite one
    await db.execute(
        "UPDATE users SET password_changed_at=? WHERE id=?",
        (time.time() - hours * 3600 - 1, user_id),
    )
    await db.commit()


async def _assert_not_elevated(engine: Engine, user_id: str, token: str) -> None:
    """The refused attempt marked no factor, re-keyed nothing and zeroed no counter."""
    session = await engine.store.get_session(hash_token(token))
    assert session is not None, "the session was re-keyed"
    assert session.revoked_at is not None and session.mfa_verified_at is None
    user = await engine.store.get_user(user_id)
    assert user is not None and user.second_step_failed_attempts == 1


async def _expired_rows(engine: Engine) -> list[dict[str, object]]:
    return [dict(r) for r in await engine.store.list_audit(action="auth.temp_password_expired")]


async def test_a_factor_attempt_one_second_past_the_deadline_is_refused(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``identity_for_token`` stops asking the deadline.

    The session was opened before the deadline and the code is right. Before #2298 the attempt
    re-keyed the session and zeroed the failure counter, although the credential no longer signs
    in. The control is ``test_a_reset_account_with_a_factor_proves_it_and_then_rotates``."""
    service = await _service(engine)
    t1 = 1_000_000.0 + totp.DEFAULT_PERIOD
    user_id, secret, tok = await _reset_with_a_factor(service, monkeypatch, 1_000_000.0)
    await _lapse(engine, service, user_id)
    pin_totp_clock(monkeypatch, t1)
    async with _client(engine, service) as c:
        r = await c.post(
            "/auth/mfa-verify", json={"code": totp.totp(secret, now=t1)}, headers=_auth(tok)
        )
        assert r.status_code == 401, r.text
        await _assert_not_elevated(engine, user_id, tok)
        rows = await _expired_rows(engine)
        assert len(rows) == 1 and rows[0]["actor"] == "vic"
        assert '"at": "session"' in str(rows[0]["detail"])
        # The session is ended, so a retry is refused before any check and writes no second row.
        again = await c.post(
            "/auth/mfa-verify", json={"code": totp.totp(secret, now=t1)}, headers=_auth(tok)
        )
        assert again.status_code == 401
        assert len(await _expired_rows(engine)) == 1


async def test_verify_mfa_refuses_a_lapsed_session_that_passed_the_gate_before_the_deadline(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``verify_mfa`` drops its own ask of the deadline.

    Called directly, as a request does that passed its gate before the deadline and then waited in
    the account's queue past it. The ask comes before the code, so the right code is not spent."""
    service = await _service(engine)
    t1 = 1_000_000.0 + totp.DEFAULT_PERIOD
    user_id, secret, tok = await _reset_with_a_factor(service, monkeypatch, 1_000_000.0)
    await _lapse(engine, service, user_id)
    pin_totp_clock(monkeypatch, t1)
    elevation = await service.verify_mfa(tok, totp.totp(secret, now=t1), client="192.0.2.7")
    assert elevation.session_lost and not elevation.ok
    await _assert_not_elevated(engine, user_id, tok)
    rows = await _expired_rows(engine)
    assert len(rows) == 1 and rows[0]["client"] == "192.0.2.7"
    assert '"at": "mfa_verify"' in str(rows[0]["detail"])
    assert '"factor_checked": false' in str(rows[0]["detail"])
    assert await engine.store.list_audit(action="auth.mfa_verified") == []


async def test_verify_mfa_asks_the_deadline_again_after_a_good_code(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the second ask, after the code is verified, is dropped.

    The deadline passes during the verify itself, as it can during a recovery-code walk. The code
    was right, and still nothing may mark the factor, zero the counter or re-key the session."""
    service = await _service(engine)
    t1 = 1_000_000.0 + totp.DEFAULT_PERIOD
    user_id, secret, tok = await _reset_with_a_factor(service, monkeypatch, 1_000_000.0)
    real_verify = service._verify_second_factor

    async def _slow_verify(*args: object, **kwargs: object) -> bool:
        ok = await real_verify(*args, **kwargs)  # type: ignore[arg-type]
        await _lapse(engine, service, user_id)
        return ok

    monkeypatch.setattr(service, "_verify_second_factor", _slow_verify)
    pin_totp_clock(monkeypatch, t1)
    elevation = await service.verify_mfa(tok, totp.totp(secret, now=t1))
    assert elevation.session_lost and not elevation.ok
    await _assert_not_elevated(engine, user_id, tok)
    rows = await _expired_rows(engine)
    assert len(rows) == 1 and '"factor_checked": true' in str(rows[0]["detail"])


async def test_a_session_resolves_up_to_its_deadline_and_not_after(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the session-level ask is dropped.

    The control half: before the deadline the must-change session resolves and is left alone. The
    boundary itself is pinned by the next test."""
    service = await _service(engine)
    user_id, _secret, tok = await _reset_with_a_factor(service, monkeypatch, 1_000_000.0)
    before = await service.identity_for_token(tok)
    assert before is not None and before.must_change_password
    assert await _expired_rows(engine) == []
    await _lapse(engine, service, user_id)
    assert await service.identity_for_token(tok, activity=False) is None
    session = await engine.store.get_session(hash_token(tok))
    assert session is not None and session.revoked_at is not None
    assert len(await _expired_rows(engine)) == 1


async def test_the_deadline_test_is_strictly_after_like_the_sign_in_gate(engine: Engine) -> None:
    """RED when: ``_credential_lapsed`` reads the deadline as inclusive, or ignores the flag.

    The sign-in gate compares ``now > deadline``, so the credential still works AT the instant the
    administrator was told. A session check that disagreed would end a session the gate admits."""
    service = await _service(engine)
    user_id = await _add(service, "vic", Role.VIEWER)
    chosen = await service.store.get_user(user_id)
    assert chosen is not None and not chosen.must_change_password
    await service.admin_reset_password(user_id, actor="test")
    user = await service.store.get_user(user_id)
    assert user is not None and user.must_change_password
    deadline = service.initial_credential_deadline(user.password_changed_at)
    assert deadline is not None
    assert service._credential_lapsed(user, deadline) is False
    assert service._credential_lapsed(user, deadline + 0.001) is True
    # A password the holder chose has no deadline to pass.
    assert service._credential_lapsed(chosen, deadline + 0.001) is False


async def test_no_ceremony_rekeys_a_session_whose_temporary_password_lapsed(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``_elevated_hash`` re-keys a lapsed session.

    The enrol-first leg (ADR 0197 Amendment A): a must-change account with no factor confirms an
    authenticator. Called on the service directly, as a request does that passed its gate before
    the deadline; confirming hashes the recovery codes, which takes long enough for the deadline to
    pass. A factor bound then would outlive the administrator's next reset, which keeps factors."""
    service = await _service(engine)
    user_id = await _add(service, "vic", Role.VIEWER)
    temp = (await service.admin_reset_password(user_id, actor="test")).password
    outcome = await service.login("vic", temp)
    assert outcome.ok and outcome.token is not None and outcome.must_change_password
    identity = await service.identity_for_token(outcome.token)
    assert identity is not None
    t0 = 1_000_000.0
    pin_totp_clock(monkeypatch, t0)
    enrollment = await service.begin_mfa_enrollment(identity)
    await _lapse(engine, service, user_id)
    elevation = await service.confirm_mfa_enrollment(
        identity, totp.totp(enrollment.secret, now=t0), token=outcome.token, client="192.0.2.8"
    )
    assert elevation.session_lost and not elevation.ok and elevation.recovery_codes == ()
    user = await engine.store.get_user(user_id)
    assert user is not None and not user.totp_enabled, "a lapsed session turned MFA on"
    session = await engine.store.get_session(hash_token(outcome.token))
    assert session is not None and session.revoked_at is not None
    rows = await _expired_rows(engine)
    assert len(rows) == 1 and '"at": "mfa_enroll_confirm"' in str(rows[0]["detail"])
    assert rows[0]["client"] == "192.0.2.8"


async def test_a_passkey_assertion_that_straddles_the_deadline_marks_nothing(
    engine: Engine,
) -> None:
    """RED when: ``finish_webauthn_assertion`` drops its deadline ask before its writes.

    The passkey leg of /ui/mfa. Called on the service directly, as a request does that passed its
    gate before the deadline. The assertion is good, and still nothing marks the factor, records
    the sign-in or re-keys the session."""
    pytest.importorskip("webauthn")
    from webauthn.helpers import base64url_to_bytes

    from tests._soft_webauthn import SoftAuthenticator

    rp, origin = "t", "http://t"
    service = await _service(
        engine,
        AuthSettings(
            require_mfa=False, mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False
        ),
    )
    user_id = await _add(service, "vic", Role.VIEWER)
    setup = await service.login("vic", PW)
    assert setup.ok and setup.token is not None
    identity = await service.identity_for_token(setup.token)
    assert identity is not None
    soft = SoftAuthenticator(rp_id=rp, origin=origin)
    options = json.loads(
        await service.begin_webauthn_registration(
            identity, token=setup.token, rp_id=rp, rp_name="MessageFoundry"
        )
    )
    enrolled = await service.finish_webauthn_registration(
        identity,
        soft.create_response(base64url_to_bytes(options["challenge"]), transports=["usb"]),
        label="key",
        token=setup.token,
        rp_id=rp,
        origin=origin,
    )
    assert enrolled.ok
    temp = (await service.admin_reset_password(user_id, actor="test")).password
    out = await service.login("vic", temp)
    assert out.ok and out.token is not None and out.must_change_password and out.mfa_required
    challenge = await service.begin_webauthn_assertion(out.token, rp_id=rp)
    assert challenge is not None
    response = soft.get_response(base64url_to_bytes(json.loads(challenge)["challenge"]))
    await _lapse(engine, service, user_id)
    elevation = await service.finish_webauthn_assertion(
        out.token, response, rp_id=rp, origin=origin
    )
    assert elevation.session_lost and not elevation.ok
    session = await engine.store.get_session(hash_token(out.token))
    assert session is not None and session.revoked_at is not None
    assert session.mfa_verified_at is None
    assert await engine.store.list_audit(action="auth.webauthn_verified") == []
    rows = await _expired_rows(engine)
    assert len(rows) == 1 and '"at": "webauthn_assert"' in str(rows[0]["detail"])


async def test_racing_presentations_of_a_lapsed_session_write_one_row(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``_end_lapsed_session`` audits without knowing it ended the row.

    Parallel requests from one browser after the deadline (a page, its nav poll, the socket) each
    find the session unrevoked. The atomic revoke lets exactly one of them write the row."""
    service = await _service(engine)
    user_id, _secret, tok = await _reset_with_a_factor(service, monkeypatch, 1_000_000.0)
    await _lapse(engine, service, user_id)
    results = await asyncio.gather(
        *(service.identity_for_token(tok, activity=False) for _ in range(4))
    )
    assert results == [None, None, None, None]
    assert len(await _expired_rows(engine)) == 1
