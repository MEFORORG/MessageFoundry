# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Step-up re-verification on highly sensitive operations (WP-L3-16, ASVS 7.5.3).

A session must have re-proved its credential — at login or via ``POST /me/reauth`` — within
``[auth].step_up_max_age_seconds`` before it may perform a sensitive admin / replay / config flow.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest

from messagefoundry.api import create_app
from messagefoundry.auth import Role, totp
from messagefoundry.auth.identity import ALL_CHANNELS
from messagefoundry.auth.ldap import AdPrincipal, DirectoryAnswer, DirectoryBind
from messagefoundry.auth.service import AuthService
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from tests._admin_account import create_local_user_chosen

PW = "a-strong-test-passphrase"  # ≥15, no app/vendor terms — satisfies the ASVS policy (WP-3)
NEW_USER = {
    "username": "newbie",
    "roles": ["viewer"],
    "email": "newbie@example.org",
}


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "stepup.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def _service(engine: Engine, settings: AuthSettings | None = None) -> AuthService:
    # Step-up-recency tests, not MFA tests: pin require_mfa=False so the admin's step-up path isn't
    # first blocked by the BACKLOG #187 secure default (require_mfa now ON for the Administrator role).
    # Tests that DO exercise require_mfa pass it explicitly.
    service = AuthService(
        engine.store,
        settings
        or AuthSettings(
            mfa_verify_min_elapsed_seconds=0, admin_write_min_interval_seconds=0, require_mfa=False
        ),
    )
    await service.initialize()
    return service


def _client(engine: Engine, service: AuthService) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=create_app(engine, auth=service))
    return httpx.AsyncClient(transport=transport, base_url="http://t")


async def _add_admin(service: AuthService, username: str) -> None:
    user_id = await create_local_user_chosen(
        service,
        username=username,
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.ADMINISTRATOR.value],
        actor="test",
    )
    # BACKLOG #1152: an unset channel scope now DENIES. Grant the estate explicitly so this
    # fixture still stands for an operator who has been provisioned; the channel axis itself
    # is exercised in tests/test_channel_rbac.py.
    await service.set_channel_scope(user_id, [ALL_CHANNELS], actor="test")
    user = await service.store.get_user(user_id)
    assert user is not None and user.password_hash is not None
    # Admin-created accounts force first-login rotation (WP-L3-12); clear it for a usable test login.
    await service.store.set_password(
        user_id,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )


async def _login(
    c: httpx.AsyncClient, username: str, password: str = PW, provider: str = "local"
) -> str:
    r = await c.post(
        "/auth/login", json={"username": username, "password": password, "provider": provider}
    )
    assert r.status_code == 200, r.text
    return str(r.json()["token"])


async def _ad_login(service: AuthService, principal: AdPrincipal) -> str:
    """Mint an AD session without an AD PASSWORD LOGIN, which is retired (BACKLOG #1137).

    Both tests below are about the step-up RE-BIND, not about how the session was obtained, so they
    take the shared tail Kerberos and OIDC end at. The re-bind itself still uses the directory
    password -- that pathway survived the retirement deliberately, and these tests are its witness.
    """
    out = await service._complete_ad_login(principal, None, mfa_verified=True)
    assert out.ok and out.token is not None, out.error
    return out.token


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _make_stale(service: AuthService, token: str) -> None:
    """Simulate the step-up window having elapsed by back-dating the session's reauth_at."""
    await service.store.mark_session_reauthed(hash_token(token), now=0.0)


# --- API enforcement ---------------------------------------------------------
async def test_fresh_login_may_perform_sensitive_op(engine: Engine) -> None:
    service = await _service(engine)
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        # The login itself is the first verification, so a sensitive op right after is within window.
        r = await c.post("/users", headers=_auth(token), json=NEW_USER)
        assert r.status_code == 201, r.text


async def test_stale_session_blocked_then_reauth_refreshes(engine: Engine) -> None:
    service = await _service(engine)
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        await _make_stale(service, token)
        blocked = await c.post("/users", headers=_auth(token), json=NEW_USER)
        assert blocked.status_code == 403
        assert blocked.headers.get("X-Step-Up-Required") == "1"
        # A non-sensitive route is unaffected by a stale step-up window.
        assert (await c.get("/auth/me", headers=_auth(token))).status_code == 200
        # Wrong password does NOT refresh the window.
        bad = await c.post(
            "/me/reauth", headers=_auth(token), json={"password": "not-the-password"}
        )
        assert bad.status_code == 403
        assert (await c.post("/users", headers=_auth(token), json=NEW_USER)).status_code == 403
        # Correct password refreshes it; the sensitive op now succeeds.
        ok = await c.post("/me/reauth", headers=_auth(token), json={"password": PW})
        assert ok.status_code == 200
        token = _rotated(ok, token)
        assert (await c.post("/users", headers=_auth(token), json=NEW_USER)).status_code == 201


async def test_app_replay_route_is_also_step_up_gated(engine: Engine) -> None:
    service = await _service(engine)
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        await _make_stale(service, token)
        # The message doesn't exist, but step-up fires first → 403, not 404.
        blocked = await c.post("/messages/nonexistent/replay", headers=_auth(token))
        assert blocked.status_code == 403
        token = _rotated(
            await c.post("/me/reauth", headers=_auth(token), json={"password": PW}), token
        )
        # Past the gate now: a missing message is a normal 404 (anything but the step-up 403).
        passed = await c.post("/messages/nonexistent/replay", headers=_auth(token))
        assert passed.status_code != 403


async def test_ad_user_reauth_uses_a_live_rebind(engine: Engine) -> None:
    principal = AdPrincipal(
        username="jdoe",
        display_name="J Doe",
        email=None,
        dn="CN=jdoe,DC=x",
        groups=frozenset({"cn=mf-admins,dc=x"}),
        directory_object_id="75920276-799f-51a3-9e67-4e4b9c43fd0c",
    )

    class _FakeLdap:
        def authenticate(self, username: str, password: str, **_: object) -> DirectoryBind:
            found = principal if (username == "jdoe" and password == "ad-pw") else None
            return DirectoryBind(DirectoryAnswer.FOUND, found)

        def resolve_principal(self, username: str, **_: object) -> AdPrincipal | None:
            return principal if username == "jdoe" else None

    settings = AuthSettings(
        admin_write_min_interval_seconds=0,
        ad_enabled=True,
        ad_server="ldaps://x",
        ad_user_search_base="DC=x",
        ad_bind_dn="CN=svc,DC=x",
        ad_bind_password="x",
    )
    service = AuthService(engine.store, settings, ldap=_FakeLdap())  # type: ignore[arg-type]
    await service.initialize()
    await service.set_ad_group_map([("CN=MF-Admins,DC=x", Role.ADMINISTRATOR.value)], actor="admin")
    async with _client(engine, service) as c:
        token = await _ad_login(service, principal)
        await _make_stale(service, token)
        assert (await c.post("/users", headers=_auth(token), json=NEW_USER)).status_code == 403
        # Wrong AD password fails the live re-bind.
        assert (
            await c.post("/me/reauth", headers=_auth(token), json={"password": "wrong"})
        ).status_code == 403
        # Correct AD password re-binds and refreshes the window.
        rebind = await c.post("/me/reauth", headers=_auth(token), json={"password": "ad-pw"})
        assert rebind.status_code == 200
        token = _rotated(rebind, token)
        assert (await c.post("/users", headers=_auth(token), json=NEW_USER)).status_code == 201


# --- service / store unit ----------------------------------------------------
async def test_has_recent_step_up_tracks_the_window(engine: Engine) -> None:
    # require_mfa=False: this test pins the step-up RECENCY window, not the MFA gate (BACKLOG #187
    # secure default now ON — an explicit AuthSettings bypasses the helper's opt-out, so set it here).
    service = await _service(engine, AuthSettings(step_up_max_age_seconds=300, require_mfa=False))
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
    th = hash_token(token)
    assert await service.has_recent_step_up(token) is True  # login stamped reauth_at
    assert await service.has_recent_step_up(None) is False
    assert await service.has_recent_step_up("not-a-real-token") is False
    await service.store.mark_session_reauthed(th, now=0.0)  # back-date past the window
    assert await service.has_recent_step_up(token) is False
    await service.store.mark_session_reauthed(th)  # now
    assert await service.has_recent_step_up(token) is True


# --- ADR 0077: action-bound step-up for the durable-takeover routes ----------
def _rotated(response: httpx.Response, token: str) -> str:
    """The bearer to use AFTER an elevation call (ASVS 7.2.4).

    A successful elevation re-keys the session and returns the new token in the body, so every later
    request must carry it. A refusal rotates nothing and the incoming token is handed back."""
    if response.status_code != 200:
        return token
    fresh = response.json().get("token")
    assert isinstance(fresh, str) and fresh, "an elevation route returned no rotated token"
    return fresh


async def _reauth(
    c: httpx.AsyncClient, token: str, *, purpose: str | None = None, password: str = PW
) -> tuple[httpx.Response, str]:
    """Returns ``(response, the token to use next)`` -- see :func:`_rotated`."""
    body: dict[str, str] = {"password": password}
    if purpose is not None:
        body["purpose"] = purpose
    r = await c.post("/me/reauth", headers=_auth(token), json=body)
    return r, _rotated(r, token)


async def test_login_window_does_not_unlock_factor_binding(engine: Engine) -> None:
    """AC-1: a session INSIDE the login-seeded window is 403'd on the factor-binding routes until a
    fresh per-action reauth — login seeds the session window but NOT a per-action grant (ADR 0077)."""
    service = await _service(engine)
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        # Fresh login: the session window is fresh (a broad admin op would pass), but the factor-binding
        # routes now demand a proof bound to THEIR action, which login never mints.
        assert (await c.post("/users", headers=_auth(token), json=NEW_USER)).status_code == 201
        for path, body, action in [
            ("/me/mfa/enroll", None, "mfa_enroll"),
            ("/me/mfa/confirm", {"code": "000000"}, "mfa_confirm"),
        ]:
            r = await c.post(path, headers=_auth(token), json=body)
            assert r.status_code == 403, (path, r.text)
            assert r.headers.get("X-Step-Up-Required") == "1"
            assert r.headers.get("X-Step-Up-Action") == action  # the 403 names the action to reauth
        # A per-action reauth for enroll unlocks exactly enroll (the staged secret is returned).
        r, token = await _reauth(c, token, purpose="mfa_enroll")
        assert r.status_code == 200
        enrolled = await c.post("/me/mfa/enroll", headers=_auth(token))
        assert enrolled.status_code == 200 and enrolled.json()["secret"]


async def test_action_grant_is_single_use_and_bound(engine: Engine) -> None:
    """AC-2: a fresh reauth grants EXACTLY the bound action, once. A second sensitive action re-prompts,
    and a grant for one action never unlocks another."""
    service = await _service(engine)
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        # One reauth → one enroll.
        r, token = await _reauth(c, token, purpose="mfa_enroll")
        assert r.status_code == 200
        assert (await c.post("/me/mfa/enroll", headers=_auth(token))).status_code == 200
        # Single-use: the grant was consumed, so a second enroll re-prompts.
        again = await c.post("/me/mfa/enroll", headers=_auth(token))
        assert again.status_code == 403 and again.headers.get("X-Step-Up-Action") == "mfa_enroll"
        # Bound: an enroll grant does NOT unlock confirm (a different action).
        r2, token = await _reauth(c, token, purpose="mfa_enroll")
        assert r2.status_code == 200
        confirm = await c.post("/me/mfa/confirm", headers=_auth(token), json={"code": "000000"})
        assert (
            confirm.status_code == 403 and confirm.headers.get("X-Step-Up-Action") == "mfa_confirm"
        )


async def test_admin_user_update_is_action_bound(engine: Engine) -> None:
    """AC-9 (7.5.1): PATCH /users/{id} needs a fresh single-use grant bound to admin_user_update, not
    the shared login window; the grant is consumed once, so a second PATCH re-prompts."""
    service = await _service(engine)
    await _add_admin(service, "boss")
    target_id = await create_local_user_chosen(
        service,
        username="target",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.VIEWER.value],
        actor="test",
    )
    # BACKLOG #1152: an unset channel scope now DENIES. Grant the estate explicitly so this
    # fixture still stands for an operator who has been provisioned; the channel axis itself
    # is exercised in tests/test_channel_rbac.py.
    await service.set_channel_scope(target_id, [ALL_CHANNELS], actor="test")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        body = {"display_name": "Renamed"}
        # Inside the login window: 403 naming the action to reauth (login seeds no per-action grant).
        blocked = await c.patch(f"/users/{target_id}", headers=_auth(token), json=body)
        assert blocked.status_code == 403
        assert blocked.headers.get("X-Step-Up-Required") == "1"
        assert blocked.headers.get("X-Step-Up-Action") == "admin_user_update"
        # A per-action reauth unlocks exactly one PATCH (single-use).
        r, token = await _reauth(c, token, purpose="admin_user_update")
        assert r.status_code == 200
        ok = await c.patch(f"/users/{target_id}", headers=_auth(token), json=body)
        assert ok.status_code == 200, ok.text
        # Consumed → a second PATCH re-prompts for the same action.
        again = await c.patch(f"/users/{target_id}", headers=_auth(token), json=body)
        assert again.status_code == 403
        assert again.headers.get("X-Step-Up-Action") == "admin_user_update"


async def test_admin_user_update_opt_out_uses_window(engine: Engine) -> None:
    # With require_action_step_up=False the PATCH falls back to the session window (fresh login unlocks).
    service = await _service(engine, AuthSettings(require_action_step_up=False, require_mfa=False))
    await _add_admin(service, "boss")
    target_id = await create_local_user_chosen(
        service,
        username="target",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.VIEWER.value],
        actor="test",
    )
    # BACKLOG #1152: an unset channel scope now DENIES. Grant the estate explicitly so this
    # fixture still stands for an operator who has been provisioned; the channel axis itself
    # is exercised in tests/test_channel_rbac.py.
    await service.set_channel_scope(target_id, [ALL_CHANNELS], actor="test")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        r = await c.patch(f"/users/{target_id}", headers=_auth(token), json={"display_name": "X"})
        assert r.status_code == 200, r.text


async def test_login_and_verify_mfa_never_grant_an_action(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AC-3: neither login nor verify_mfa mints a per-action grant — only a step-up does."""

    from _totp_clock import pin_totp_clock

    service = await _service(engine)
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        identity = await service.identity_for_token(token)
        assert identity is not None
        # Login stamped the session window but no action grant.
        assert await service.has_recent_step_up(token) is True
        assert await service.has_action_step_up(token, "mfa_enroll") is False
        # Enroll + confirm TOTP (drives the service directly, past the HTTP step-up). Pin the TOTP clock
        # so the later verify_mfa can use a strictly-later step than enrollment consumes (BACKLOG #1021).
        t0 = 1_000_000.0
        pin_totp_clock(monkeypatch, t0)
        enroll = await service.begin_mfa_enrollment(identity)
        await service.confirm_mfa_enrollment(
            identity, totp.totp(enroll.secret, now=t0), token=token
        )
        # A fresh MFA-required login, then verify_mfa: it seeds the session window but NOT an action grant.
        t1 = t0 + totp.DEFAULT_PERIOD
        pin_totp_clock(monkeypatch, t1)
        token2 = (await service.login("boss", PW)).token
        assert token2 is not None
        verified = await service.verify_mfa(token2, totp.totp(enroll.secret, now=t1))
        assert verified.ok is True and verified.token is not None
        token2 = verified.token  # re-keyed by the verify (ASVS 7.2.4)
        assert await service.has_recent_step_up(token2) is True  # verify_mfa re-anchored the window
        assert await service.has_action_step_up(token2, "mfa_disable") is False  # but no grant
        # Only reauth(purpose=…) mints one — and it is single-use. The grant is minted against the
        # ROTATED hash (ASVS 7.2.4), so the check has to run on the token reauth handed back.
        granted = await service.reauth(identity, PW, token=token2, purpose="mfa_disable")
        assert granted.ok is True and granted.token is not None
        token2 = granted.token
        assert await service.has_action_step_up(token2, "mfa_disable") is True  # consumes it
        assert await service.has_action_step_up(token2, "mfa_disable") is False  # gone


async def test_opt_out_restores_session_window(engine: Engine) -> None:
    """AC-4: with [auth].require_action_step_up=False the legacy session-window step-up returns, so a
    fresh login can enroll without a per-action reauth."""
    # require_mfa=False: this test pins the session-window step-up opt-out, not the MFA gate (an
    # explicit AuthSettings bypasses the helper's BACKLOG #187 opt-out, so set it here too).
    service = await _service(engine, AuthSettings(require_action_step_up=False, require_mfa=False))
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        # Legacy behaviour: the login-seeded window satisfies the enroll step-up (no per-action reauth).
        enrolled = await c.post("/me/mfa/enroll", headers=_auth(token))
        assert enrolled.status_code == 200, enrolled.text
        # And a stale window still blocks it (the session-window gate is intact), unlocked by a plain
        # reauth carrying no purpose.
        await _make_stale(service, token)
        assert (await c.post("/me/mfa/enroll", headers=_auth(token))).status_code == 403
        r, token = await _reauth(c, token)
        assert r.status_code == 200
        assert (await c.post("/me/mfa/enroll", headers=_auth(token))).status_code == 200


@pytest.mark.parametrize("action_step_up", [False, True], ids=["opted-out", "enforced"])
async def test_opt_out_lets_a_login_seeded_window_terminate_a_session(
    engine: Engine, action_step_up: bool
) -> None:
    """Under ``[auth].require_action_step_up = false`` the terminate gate falls back to the session
    window, and a local sign-in that owes no further factor opens that window unless the
    first-seen address check withholds it (the ``step_up_max_age_seconds`` row of
    docs/CONFIGURATION.md says when, and that a combined sign-in, or a check that fails open, opens
    it anyway). Here the second sign-in comes from an address already seen, so it ends another
    session with no re-proof. The ``require_action_step_up`` row of docs/CONFIGURATION.md states
    this, and docs/SECURITY.md points there from "a login-seeded window does not unlock a
    terminate"; this pins it. The ``enforced`` arm is the contrast on the same account and
    settings: there the same fresh sign-in is refused and told to bind a proof to the action."""
    service = await _service(
        engine, AuthSettings(require_action_step_up=action_step_up, require_mfa=False)
    )
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        first = await _login(c, "boss")
        second = await _login(c, "boss")
        # CONTROL: from a stale window the terminate is refused, so a 200 below is the window.
        await _make_stale(service, first)
        stale = await c.delete(f"/me/sessions/{hash_token(second)}", headers=_auth(first))
        assert stale.status_code == 403
        assert stale.headers.get("X-Step-Up-Required") == "1"
        assert (await c.get("/auth/me", headers=_auth(second))).status_code == 200
        fresh = await c.delete(f"/me/sessions/{hash_token(first)}", headers=_auth(second))
        if action_step_up:
            assert fresh.status_code == 403
            assert fresh.headers.get("X-Step-Up-Action") == "session_terminate"
            assert (await c.get("/auth/me", headers=_auth(first))).status_code == 200
        else:
            # The fresh sign-in's window alone ends the other session, with no re-proof.
            assert fresh.status_code == 200, fresh.text
            assert (await c.get("/auth/me", headers=_auth(first))).status_code == 401


async def test_mfa_pending_and_ad_do_not_deadlock(engine: Engine) -> None:
    """AC-5: an MFA-pending session (required-but-unenrolled admin) can still reach enrollment — the
    factor-binding routes are password-only (no MFA gate), so a per-action reauth unlocks them without
    a second factor the session can't yet produce."""
    service = await _service(engine, AuthSettings(require_mfa=True))
    # A require_mfa admin who has not enrolled: login leaves the session MFA-pending.
    await _add_admin(service, "boss")
    async with _client(engine, service) as c:
        token = await _login(c, "boss")
        # Enroll is gated on the per-action step-up, NOT the MFA gate — so the 403 asks for a step-up,
        # never an (unsatisfiable) MFA code.
        blocked = await c.post("/me/mfa/enroll", headers=_auth(token))
        assert blocked.status_code == 403
        assert blocked.headers.get("X-Step-Up-Required") == "1"
        assert blocked.headers.get("X-MFA-Required") is None  # no MFA deadlock
        # The password-only per-action reauth unlocks enrollment for the MFA-pending session.
        r, token = await _reauth(c, token, purpose="mfa_enroll")
        assert r.status_code == 200
        assert (await c.post("/me/mfa/enroll", headers=_auth(token))).status_code == 200


async def test_ad_reauth_mints_action_grant_via_live_rebind(engine: Engine) -> None:
    """AC-5 (AD arm): an AD account's per-action reauth rides the live directory re-bind and still mints
    the single-use grant (no deadlock, no password-hash path)."""
    principal = AdPrincipal(
        username="jdoe",
        display_name="J Doe",
        email=None,
        dn="CN=jdoe,DC=x",
        groups=frozenset({"cn=mf-admins,dc=x"}),
        directory_object_id="75920276-799f-51a3-9e67-4e4b9c43fd0c",
    )

    class _FakeLdap:
        def authenticate(self, username: str, password: str, **_: object) -> DirectoryBind:
            found = principal if (username == "jdoe" and password == "ad-pw") else None
            return DirectoryBind(DirectoryAnswer.FOUND, found)

        def resolve_principal(self, username: str, **_: object) -> AdPrincipal | None:
            return principal if username == "jdoe" else None

    settings = AuthSettings(
        ad_enabled=True,
        ad_server="ldaps://x",
        ad_user_search_base="DC=x",
        ad_bind_dn="CN=svc,DC=x",
        ad_bind_password="x",
    )
    service = AuthService(engine.store, settings, ldap=_FakeLdap())  # type: ignore[arg-type]
    await service.initialize()
    await service.set_ad_group_map([("CN=MF-Admins,DC=x", Role.ADMINISTRATOR.value)], actor="admin")
    token = await _ad_login(service, principal)
    identity = await service.identity_for_token(token)
    assert identity is not None
    # Wrong AD password: the live re-bind fails and mints nothing.
    assert (await service.reauth(identity, "wrong", token=token, purpose="mfa_disable")).ok is False
    assert await service.has_action_step_up(token, "mfa_disable") is False
    # Correct AD password: the re-bind succeeds and the single-use grant is minted.
    rebound = await service.reauth(identity, "ad-pw", token=token, purpose="mfa_disable")
    assert rebound.ok is True and rebound.token is not None
    token = rebound.token
    assert await service.has_action_step_up(token, "mfa_disable") is True


async def test_create_session_stamps_reauth_at(engine: Engine) -> None:
    service = await _service(engine)
    uid = await create_local_user_chosen(
        service,
        username="u",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.VIEWER.value],
        actor="t",
    )
    # BACKLOG #1152: an unset channel scope now DENIES. Grant the estate explicitly so this
    # fixture still stands for an operator who has been provisioned; the channel axis itself
    # is exercised in tests/test_channel_rbac.py.
    await service.set_channel_scope(uid, [ALL_CHANNELS], actor="test")
    await engine.store.create_session(
        token_hash="deadbeef", user_id=uid, expires_at=2e12, client="t"
    )
    session = await engine.store.get_session("deadbeef")
    assert session is not None and session.reauth_at is not None  # stamped at creation
    await engine.store.mark_session_reauthed("deadbeef", now=123.0)
    refreshed = await engine.store.get_session("deadbeef")
    assert refreshed is not None and refreshed.reauth_at == 123.0
