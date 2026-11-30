# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The federated step-up leg through the real console routes (BACKLOG #296, ADR 0142 Amendment B).

A session the federated login minted steps up at the IdP, never by a password. These tests sign a
browser in through ``/ui/oidc/start`` and ``/ui/oidc/callback``, then drive ``/ui/reauth``,
``POST /ui/reauth/oidc`` and the callback's step-up branch, asserting on the SERVER record.

The session cookie is SameSite=Strict and the IdP's redirect back is a cross-site navigation, so a
real browser withholds it on the callback. Each callback here drops it first, which is what makes
the step-up able to fail if the engine looked for the session anywhere but the staged flow.
"""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

import httpx
import pytest
from _ui_clients import (
    HOSTILE_IDP_URL,
    assert_idp_hop,
    create_local_user_chosen,
    idp_url,
    issue_continuation,
)
from _ui_clients import SAME_ORIGIN as _SAME
from _webui_support import PW

from messagefoundry.api import create_app
from messagefoundry.auth.ldap import AdPrincipal, DirectoryAnswer, DirectoryBind
from messagefoundry.auth.oidc import FederatedPrincipal
from messagefoundry.auth.service import AUTHORITY_SEAL_FAILED_ACTION, AuthService
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings, EgressSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.crypto import generate_key, make_cipher
from messagefoundry.store.store import MessageStore
from messagefoundry_webconsole._auth import continuation_issued
from messagefoundry_webconsole.routes.oidc import _step_up_return_key

_SUB = "S-1-5-21-fed"
_NEXT = "/ui/config/reload"
_CROSS_SITE_NAV = {
    "Sec-Fetch-Site": "cross-site",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Dest": "document",
}
_PRINCIPAL = AdPrincipal(
    username="jdoe",
    display_name="J Doe",
    email="j@x",
    dn="CN=jdoe,DC=x",
    groups=frozenset({"cn=mf-admins,dc=x"}),
    directory_object_id="guid-jdoe",
)


class _FakeLdap:
    """No AD exists in any test infra. ``binds`` proves no password reached the directory."""

    def __init__(self) -> None:
        self.binds: list[str] = []

    def authenticate(self, username: str, password: str, **_: object) -> DirectoryBind:
        self.binds.append(username)
        if username != "jdoe":
            return DirectoryBind(DirectoryAnswer.NOT_FOUND)
        return DirectoryBind(DirectoryAnswer.FOUND, _PRINCIPAL)

    def resolve_principal(
        self, username: str, *, object_id: str | None = None
    ) -> AdPrincipal | None:
        return _PRINCIPAL if username == "jdoe" else None


def _settings(*, require_mfa: bool = False, **over: object) -> AuthSettings:
    return AuthSettings(  # type: ignore[arg-type]
        **over,
        oidc_callback_min_elapsed_seconds=0,
        require_mfa=require_mfa,
        ad_enabled=True,
        ad_server="ldaps://x",
        ad_user_search_base="DC=x",
        ad_bind_dn="CN=svc,DC=x",
        ad_bind_password="x",
        ad_domain="corp.example",
        oidc_enabled=True,
        oidc_issuer="https://idp.example",
        oidc_client_id="mefor-console",
        oidc_client_secret="shhh",
        oidc_authorization_endpoint="https://idp.example/authorize",
        oidc_token_endpoint="https://idp.example/token",
        oidc_jwks_uri="https://idp.example/jwks",
        oidc_allowed_endpoints=["idp.example"],
    )


async def _service(
    engine: Engine, ldap: _FakeLdap, *, require_mfa: bool = False, **over: object
) -> AuthService:
    service = AuthService(  # type: ignore[arg-type]
        engine.store, _settings(require_mfa=require_mfa, **over), ldap=ldap
    )
    await service.initialize()
    await service.set_ad_group_map([("cn=mf-admins,dc=x", "administrator")], actor="admin")
    user_id = uuid4().hex
    await service.store.create_user(
        user_id=user_id,
        username="jdoe",
        auth_provider="ad",
        directory_object_id="guid-jdoe",
        password_generated=False,
        audits=(),
    )
    await service.bind_federated_subject(
        user_id, _SUB, expected_issuer=None, expected_subject=None, actor="admin"
    )
    return service


def _client(engine: Engine, service: AuthService) -> httpx.AsyncClient:
    app = create_app(engine, auth=service, serve_ui=True, public_origin="https://ops.example")
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


def _idp_answers(
    service: AuthService, monkeypatch: pytest.MonkeyPatch, *, subject: str = _SUB
) -> None:
    """Replace the IdP round trip at the one seam the service calls. Everything after it is real."""

    def _exchange(*_a: object, **_k: object) -> FederatedPrincipal:
        now = time.time()
        return FederatedPrincipal(
            username="jdoe",
            subject=subject,
            issuer="https://idp.example",
            amr=("pwd", "mfa"),
            acr=None,
            expires_at=now + 600,
            auth_time=now,  # a fresh IdP sign-in: after the flow was staged
        )

    monkeypatch.setattr(service, "_exchange_and_validate", _exchange)


async def _callback(c: httpx.AsyncClient, location: str) -> httpx.Response:
    state = dict(parse_qsl(urlsplit(location).query))["state"]
    c.cookies.delete("mf_session")  # SameSite=Strict: withheld on the IdP's cross-site return
    return await c.get(
        "/ui/oidc/callback",
        params={"code": "authcode", "state": state},
        headers=_CROSS_SITE_NAV,
        follow_redirects=False,
    )


async def _federated_sign_in(
    service: AuthService, c: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> str:
    _idp_answers(service, monkeypatch)
    start = await c.post("/ui/oidc/start", headers=_SAME, follow_redirects=False)
    r = await _callback(c, idp_url(start))
    assert r.status_code == 200, r.headers
    token = c.cookies.get("mf_session")
    assert token and await service.session_steps_up_at_idp(token)
    return token


async def _start_step_up(c: httpx.AsyncClient) -> httpx.Response:
    return await c.post(
        "/ui/reauth/oidc", data={"next": _NEXT}, headers=_SAME, follow_redirects=False
    )


async def test_the_reauth_page_for_an_oidc_session_has_no_password_field(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        await _federated_sign_in(service, c, monkeypatch)
        r = await c.get("/ui/reauth", params={"next": _NEXT}, follow_redirects=False)
        assert r.status_code == 200
        assert 'action="/ui/reauth/oidc"' in r.text
        assert 'name="password"' not in r.text, "an OIDC session was offered a password step-up"


async def test_an_idp_mfa_session_with_no_engine_factor_is_not_sent_to_enroll(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the enroll-first bounce runs before the IdP branch. Under the shipped default,
    require_mfa is on, and an OIDC session minted with the IdP's MFA claim has met its factor
    without enrolling one in the engine, so it must reach the IdP leg, not the enrollment page."""
    service = await _service(engine, _FakeLdap(), require_mfa=True)
    async with _client(engine, service) as c:
        token = await _federated_sign_in(service, c, monkeypatch)
        assert await service.mfa_satisfied(token)
        r = await c.get("/ui/reauth", params={"next": _NEXT}, follow_redirects=False)
        assert r.status_code == 200, r.headers
        assert 'action="/ui/reauth/oidc"' in r.text


async def test_a_password_post_for_an_oidc_session_is_sent_to_the_idp_leg(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: POST /ui/reauth re-binds a password for an OIDC session. The directory would
    accept it, so a redirect here is the refusal and not a wrong password."""
    ldap = _FakeLdap()
    service = await _service(engine, ldap)
    async with _client(engine, service) as c:
        token = await _federated_sign_in(service, c, monkeypatch)
        r = await c.post(
            "/ui/reauth",
            data={"next": _NEXT, "password": "accepted-by-the-directory"},
            headers=_SAME,
            follow_redirects=False,
        )
        assert r.status_code == 303 and r.headers["location"].startswith("/ui/reauth?next=")
        assert ldap.binds == []
        assert not await service.has_recent_step_up(token)


async def test_the_json_reauth_names_the_idp_leg_for_an_oidc_session(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    ldap = _FakeLdap()
    service = await _service(engine, ldap)
    async with _client(engine, service) as c:
        token = await _federated_sign_in(service, c, monkeypatch)
        r = await c.post(
            "/me/reauth",
            json={"password": "accepted-by-the-directory"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 403 and "/ui/reauth" in r.json()["detail"]
        assert ldap.binds == []


async def test_a_code_at_the_mfa_gate_for_a_satisfied_oidc_session_opens_nothing(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2142, ADR 0142 Amendment F: an OIDC session that already met its factor owes no
    code, and a code opens no window for it. POST /ui/mfa sends it to /ui, as the GET does for any
    satisfied session, with nothing rotated and no window opened."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        token = await _federated_sign_in(service, c, monkeypatch)
        identity = await service.identity_for_token(token, activity=False)
        assert identity is not None and await service.mfa_satisfied(token)
        staged_cell = await service.store.set_totp_secret(
            identity.user_id, secret="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        )
        assert await service.store.enable_totp(
            identity.user_id, expected_secret_cell=staged_cell, recovery_code_hashes=[]
        )
        r = await c.post("/ui/mfa", data={"code": "000000"}, headers=_SAME, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/ui", r.headers
        assert c.cookies.get("mf_session") == token, "nothing rotated, so the cookie must not move"
        assert await service.identity_for_token(token, activity=False) is not None
        assert not await service.has_recent_step_up(token)


async def test_a_fresh_idp_sign_in_steps_the_session_up(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        old = await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _NEXT)  # what the step-up gate's refusal of the click records
        start = await _start_step_up(c)
        query = dict(parse_qsl(urlsplit(idp_url(start)).query))
        assert query["max_age"] == "0" and query["prompt"] == "login"

        r = await _callback(c, idp_url(start))

        assert r.status_code == 200, r.text
        assert f'action="{_NEXT}"' in r.text  # the auto-retry of the action the operator started
        assert "data-autosubmit" in r.text and "Reload the engine configuration" in r.text
        new = c.cookies.get("mf_session")
        assert new and new != old
        assert await service.identity_for_token(old) is None
        assert await service.has_recent_step_up(new)
        assert await service.session_steps_up_at_idp(new), "rotation lost the mechanism"


async def test_the_step_up_start_answers_with_a_navigating_page_not_a_303(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: ``POST /ui/reauth/oidc`` answers with a 303 to the IdP. The /ui CSP's
    ``form-action 'self'`` is checked again on a redirect that follows a form POST, so Chromium
    blocks a 303 to the IdP's origin and every IdP step-up stops at the console. The hop must carry
    the very URL the engine staged, escaped, under an unchanged CSP."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        await _federated_sign_in(service, c, monkeypatch)

        async def staged(*_a: object, **_kw: object) -> tuple[str, str]:
            return "flow-hop", HOSTILE_IDP_URL

        monkeypatch.setattr(service, "begin_oidc_step_up", staged)
        r = await _start_step_up(c)
    assert_idp_hop(r, HOSTILE_IDP_URL)
    assert "mf_oidc_flow=flow-hop" in r.headers.get("set-cookie", "")
    assert 'action="/ui/logout"' in r.text  # a live session, so its sign-out stays (ASVS 7.4.4)


async def test_a_signed_in_browser_keeps_sign_out_on_the_sign_in_pages(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the no-session interstitial test in test_webui_oidc.py, and RED when: a
    browser that holds a live session starts a federated sign-in (it hands that session over,
    ASVS 7.2.4) and the IdP hop drops its Sign-out. Both the "leaving this site" page and the hop
    are reached with a session here, so both carry Sign-out and the watchdog (ASVS 7.4.4, 14.3.1)."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        await _federated_sign_in(service, c, monkeypatch)
        leaving = await c.get("/ui/oidc/start", follow_redirects=False)
        hop = await c.post("/ui/oidc/start", headers=_SAME, follow_redirects=False)
    assert leaving.status_code == 200 and "leaving" in leaving.text.lower(), leaving.text
    assert idp_url(hop)
    # A live session is not a terminated one, so its cache is kept (ASVS 14.3.1).
    assert "clear-site-data" not in leaving.headers
    for page in (leaving, hop):
        assert 'action="/ui/logout"' in page.text
        assert "data-mf-session-watchdog" in page.text


_EXPIRY_HOURS = 72


async def _lapsed_local_sessions(service: AuthService, engine: Engine) -> tuple[str, str]:
    """Two sessions of a local account whose admin-issued temporary credential lapsed, its
    deadline backdated to a minute before now: the one a test presents, and one for its control."""
    user_id = await create_local_user_chosen(
        service,
        username="ivan",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    tokens = []
    for _ in range(2):
        outcome = await service.login("ivan", PW, client="127.0.0.1")
        assert outcome.ok and outcome.token
        tokens.append(outcome.token)
    await engine.store._db.execute(
        "UPDATE users SET password_changed_at=? WHERE id=?",
        (time.time() - _EXPIRY_HOURS * 3600 - 60, user_id),
    )
    await engine.store._db.commit()
    return tokens[0], tokens[1]


async def _ended(engine: Engine, token: str) -> bool:
    row = await engine.store.get_session(hash_token(token))
    assert row is not None
    return row.revoked_at is not None


async def _lapse_rows(engine: Engine) -> list[tuple[object, object, dict[str, object]]]:
    """Each ``auth.temp_password_expired`` row as its actor, client and detail, newest first."""
    import json

    return [
        (row["actor"], row["client"], json.loads(str(row["detail"] or "{}")))
        for row in await engine.store.list_audit(action="auth.temp_password_expired")
    ]


async def _assert_a_gate_ends_the_control(
    service: AuthService, engine: Engine, control: str
) -> None:
    """Positive control: the session really is one a gate ends, with an ``at=session`` row."""
    assert await service.identity_for_token(control, activity=False) is None
    assert await _ended(engine, control)
    assert [d["at"] for _, _, d in await _lapse_rows(engine)][0] == "session"


async def test_cancelling_at_the_interstitial_ends_no_lapsed_session(
    engine: Engine,
) -> None:
    """RED when: showing the "leaving this site" page ends the session the browser presents. A
    browser whose temporary credential lapsed and that cancels there has ended nothing, and a
    display decision must not end it either (BACKLOG #3749 records what each end writes)."""
    service = await _service(engine, _FakeLdap(), initial_password_expiry_hours=_EXPIRY_HOURS)
    presented, control = await _lapsed_local_sessions(service, engine)
    async with _client(engine, service) as c:
        c.cookies.set("mf_session", presented)
        leaving = await c.get("/ui/oidc/start", follow_redirects=False)
    assert leaving.status_code == 200 and "leaving" in leaving.text.lower(), leaving.text
    # A lapsed session is shown as no session: no watchdog, whose probe would end it.
    assert "data-mf-session-watchdog" not in leaving.text
    assert not await _ended(engine, presented)
    assert await _lapse_rows(engine) == []
    await _assert_a_gate_ends_the_control(service, engine, control)


async def test_a_sign_in_start_leaves_a_lapsed_prior_session_for_the_callback(
    engine: Engine,
) -> None:
    """RED when: ``POST /ui/oidc/start`` ends the lapsed session it hands over (ASVS 7.2.4). That
    session is the callback's to end, with the client and ``at=superseded``; ended here, the row
    says ``at=session`` with no client, and an abandoned IdP trip ends it too."""
    service = await _service(engine, _FakeLdap(), initial_password_expiry_hours=_EXPIRY_HOURS)
    presented, control = await _lapsed_local_sessions(service, engine)
    async with _client(engine, service) as c:
        c.cookies.set("mf_session", presented)
        hop = await c.post("/ui/oidc/start", headers=_SAME, follow_redirects=False)
    assert idp_url(hop)
    assert 'action="/ui/logout"' not in hop.text
    assert not await _ended(engine, presented)
    assert await _lapse_rows(engine) == []
    await _assert_a_gate_ends_the_control(service, engine, control)


async def test_the_callback_records_a_lapsed_prior_session_as_superseded(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: a federated sign-in from a browser holding a lapsed session loses the row the
    supersession writes for it: ``auth.temp_password_expired`` with ``at=superseded``, the
    client and the session reference (BACKLOG #3749). The control is the session itself, live
    until the callback ends it."""
    service = await _service(engine, _FakeLdap(), initial_password_expiry_hours=_EXPIRY_HOURS)
    presented, _control = await _lapsed_local_sessions(service, engine)
    async with _client(engine, service) as c:
        c.cookies.set("mf_session", presented)
        assert (await c.get("/ui/oidc/start", follow_redirects=False)).status_code == 200
        assert not await _ended(engine, presented)  # control: still live after the interstitial
        await _federated_sign_in(service, c, monkeypatch)
    assert await _ended(engine, presented)
    assert await _lapse_rows(engine) == [
        (
            "ivan",
            "127.0.0.1",
            {
                "provider": "local",
                "expiry_hours": _EXPIRY_HOURS,
                "at": "superseded",
                "session": hash_token(presented)[:12],
            },
        )
    ]


@pytest.fixture
async def keyed_engine(tmp_path: Path) -> AsyncIterator[Engine]:
    """An engine on a keyed store, so each session row carries an integrity seal."""
    store = await MessageStore.open(
        tmp_path / "oidc_session_seal.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    engine = Engine(
        store, poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    try:
        yield engine
    finally:
        await engine.stop()


async def _seal_failures(engine: Engine, token: str) -> int:
    """The ``AUTHORITY_SEAL_FAILED_ACTION`` rows that name ``token``'s session."""
    ref = hash_token(token)[:12]
    rows = await engine.store.list_audit(action=AUTHORITY_SEAL_FAILED_ACTION, limit=10_000)
    return sum(1 for row in rows if f'"session": "{ref}"' in str(row["detail"]))


async def test_both_start_legs_end_and_report_a_session_row_that_fails_its_seal(
    keyed_engine: Engine,
) -> None:
    """RED when: the start legs' display read leaves a session row that fails its integrity seal
    unended and unreported. Before the start legs read the session themselves, the interstitial
    carried the session watchdog, whose probe ended and reported such a row through
    ``identity_for_token``; the read that replaced the probe must not do less. The control is an
    intact session of the same account, which neither leg ends. A lapsed temporary credential, by
    contrast, is left for the callback: see the lapsed-session tests above (BACKLOG #3749)."""
    engine = keyed_engine
    service = await _service(engine, _FakeLdap())
    await create_local_user_chosen(
        service,
        username="ivan",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    tokens = []
    for _ in range(3):
        outcome = await service.login("ivan", PW, client="127.0.0.1")
        assert outcome.ok and outcome.token
        tokens.append(outcome.token)
    at_get, at_post, intact = tokens
    for token in (at_get, at_post):
        # A sealed field altered outside the store, so the row's seal no longer verifies.
        await engine.store._db.execute(
            "UPDATE sessions SET client=? WHERE token_hash=?", ("192.0.2.8", hash_token(token))
        )
    await engine.store._db.commit()
    async with _client(engine, service) as c:
        c.cookies.set("mf_session", at_get)
        leaving = await c.get("/ui/oidc/start", follow_redirects=False)
        c.cookies.set("mf_session", at_post)
        hop = await c.post("/ui/oidc/start", headers=_SAME, follow_redirects=False)
    assert leaving.status_code == 200 and "leaving" in leaving.text.lower(), leaving.text
    assert "data-mf-session-watchdog" not in leaving.text
    assert "clear-site-data" in leaving.headers
    assert idp_url(hop)
    assert 'action="/ui/logout"' not in hop.text
    for token in (at_get, at_post):
        assert await _ended(engine, token)
        assert await _seal_failures(engine, token) == 1
    assert not await _ended(engine, intact)
    assert await _seal_failures(engine, intact) == 0
    assert await service.identity_for_token(intact, activity=False) is not None


async def _local_sessions(service: AuthService, count: int) -> list[str]:
    """``count`` sessions of one local account, ``ivan``."""
    await create_local_user_chosen(
        service,
        username="ivan",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    tokens = []
    for _ in range(count):
        outcome = await service.login("ivan", PW, client="127.0.0.1")
        assert outcome.ok and outcome.token
        tokens.append(outcome.token)
    return tokens


async def _at_the_interstitial(engine: Engine, service: AuthService, token: str) -> httpx.Response:
    async with _client(engine, service) as c:
        c.cookies.set("mf_session", token)
        leaving = await c.get("/ui/oidc/start", follow_redirects=False)
    assert leaving.status_code == 200 and "leaving" in leaving.text.lower(), leaving.text
    assert "data-mf-session-watchdog" not in leaving.text
    assert "clear-site-data" in leaving.headers
    return leaving


async def test_the_interstitial_ends_and_reports_a_session_a_revoke_staled(
    engine: Engine,
) -> None:
    """RED when: the interstitial's display read leaves a session whose account epoch moved past
    it unended or unreported. ``identity_for_token`` ends and reports such a row as one that fails
    its seal (BACKLOG #2592), and so did the watchdog's probe the read replaced. The control is a
    second session of the same account, sealed after the epoch moved, which the read leaves live."""
    service = await _service(engine, _FakeLdap())
    (presented,) = await _local_sessions(service, 1)
    await engine.store._db.execute(
        "UPDATE users SET session_epoch=session_epoch+1 WHERE username=?", ("ivan",)
    )
    await engine.store._db.commit()
    outcome = await service.login("ivan", PW, client="127.0.0.1")
    assert outcome.ok and outcome.token
    control = outcome.token
    await _at_the_interstitial(engine, service, presented)
    assert await _ended(engine, presented)
    assert await _seal_failures(engine, presented) == 1
    assert not await _ended(engine, control)
    assert await service.session_shows_signed_in(control)
    assert await _seal_failures(engine, control) == 0


@pytest.mark.parametrize("column", ["expires_at", "last_used_at"])
async def test_the_interstitial_ends_a_session_past_its_expiry_or_idle_window(
    engine: Engine, column: str
) -> None:
    """RED when: the interstitial's display read leaves a session past its absolute expiry or its
    idle window unended. ``identity_for_token`` revokes it, and so did the watchdog's probe the
    read replaced. It is no integrity failure, so nothing is reported. The control is a second
    session of the same account, still inside both, which the read leaves live."""
    service = await _service(engine, _FakeLdap())
    presented, control = await _local_sessions(service, 2)
    past = time.time() - service.session_idle_seconds - 60
    statement = {
        "expires_at": "UPDATE sessions SET expires_at=? WHERE token_hash=?",
        "last_used_at": "UPDATE sessions SET last_used_at=? WHERE token_hash=?",
    }[column]
    await engine.store._db.execute(statement, (past, hash_token(presented)))
    await engine.store._db.commit()
    await _at_the_interstitial(engine, service, presented)
    assert await _ended(engine, presented)
    assert await _seal_failures(engine, presented) == 0
    assert not await _ended(engine, control)
    assert await service.session_shows_signed_in(control)


async def test_an_unissued_next_steps_up_at_the_idp_and_continues_to_nothing(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #2764 on the federated leg: a ``next`` no step-up gate issued to this session
    still re-proves at the IdP, but the flow is staged for the console, so the callback lands there
    with no auto-submit."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        await _federated_sign_in(service, c, monkeypatch)
        page = await c.get("/ui/reauth", params={"next": _NEXT}, follow_redirects=False)
        assert page.status_code == 200 and "nothing will run" in page.text
        start = await _start_step_up(c)

        r = await _callback(c, idp_url(start))

        assert r.status_code == 200, r.text
        assert "data-autosubmit" not in r.text
        assert f'action="{_NEXT}"' not in r.text
        new = c.cookies.get("mf_session")
        assert new and await service.has_recent_step_up(new)


async def test_a_different_idp_account_is_refused_and_changes_nothing(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        token = await _federated_sign_in(service, c, monkeypatch)
        start = await _start_step_up(c)
        _idp_answers(service, monkeypatch, subject="S-1-5-21-someone-else")

        r = await _callback(c, idp_url(start))

        assert r.status_code == 403
        assert "different account" in r.text
        assert 'name="password"' not in r.text
        assert await service.identity_for_token(token) is not None
        assert not await service.has_recent_step_up(token)


async def test_a_forged_callback_does_not_cancel_the_step_up_in_flight(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: a callback without the flow's own state consumes the flow or clears its cookie.
    The flow cookie is SameSite=Lax, so any page can send the browser to the callback."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        await _federated_sign_in(service, c, monkeypatch)
        start = await _start_step_up(c)
        session = c.cookies.get("mf_session")
        c.cookies.delete("mf_session")
        forged = await c.get(
            "/ui/oidc/callback",
            params={"error": "access_denied", "state": "forged"},
            headers=_CROSS_SITE_NAV,
            follow_redirects=False,
        )
        assert forged.status_code == 403
        assert session is not None
        c.cookies.set("mf_session", session)
        real = await _callback(c, idp_url(start))
        assert real.status_code == 200, real.text
        new = c.cookies.get("mf_session")
        assert new and await service.has_recent_step_up(new)


async def test_a_cancel_at_the_idp_returns_to_the_step_up_page(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        token = await _federated_sign_in(service, c, monkeypatch)
        start = await _start_step_up(c)
        state = dict(parse_qsl(urlsplit(idp_url(start)).query))["state"]
        c.cookies.delete("mf_session")
        r = await c.get(
            "/ui/oidc/callback",
            params={"error": "access_denied", "state": state},
            headers=_CROSS_SITE_NAV,
            follow_redirects=False,
        )
        assert r.status_code == 403
        assert 'action="/ui/reauth/oidc"' in r.text
        assert "did not complete the confirmation" in r.text  # BACKLOG #3221: a step-up word
        assert await service.identity_for_token(token) is not None


def _flow_id(c: httpx.AsyncClient) -> str:
    """The flow cookie's value, under whichever of its prefixed names this origin uses."""
    value = next((v for k, v in c.cookies.items() if k.endswith("mf_oidc_flow")), None)
    assert value is not None, "the browser holds no flow cookie"
    return value


def _drain_sign_in_window(service: AuthService) -> None:
    """Spend the sign-in window's GLOBAL budget from many addresses, as a flood would. The sign-in
    before it already spent some, so the loop stops at the first refusal."""
    for i in range(_settings().login_rate_limit_global):
        if not service.allow_login_attempt(f"203.0.113.{i}"):
            break
    assert not service.allow_login_attempt("127.0.0.1"), "fixture: the window is not spent"


def _forbid_sign_in_charge(service: AuthService, monkeypatch: pytest.MonkeyPatch) -> None:
    """Make any charge of the sign-in window during the callback fail the test."""

    def _charged(_client: str | None) -> bool:
        raise AssertionError("a step-up return charged the sign-in window")

    monkeypatch.setattr(service, "allow_login_attempt", _charged)


def _ceremony_budget_left(service: AuthService, key: str) -> bool:
    """Whether the ceremony limiter would admit ``key``, read WITHOUT recording an attempt."""
    limiter = service._reauth_limiter
    assert limiter is not None
    return limiter.would_allow(key)


async def test_a_spent_sign_in_window_does_not_refuse_an_idp_step_up_return(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3374. RED when: the callback charges the sign-in window before it tells a step-up
    return from a sign-in. A flood that spends that window's global budget then refuses every IdP
    step-up return, while a password step-up, on the per-actor budget, keeps working."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        old = await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _NEXT)
        start = await _start_step_up(c)
        _drain_sign_in_window(service)
        _forbid_sign_in_charge(service, monkeypatch)

        r = await _callback(c, idp_url(start))

        assert r.status_code == 200, r.text
        assert f'action="{_NEXT}"' in r.text
        new = c.cookies.get("mf_session")
        assert new and new != old
        assert await service.has_recent_step_up(new)


async def test_an_idp_step_up_return_is_still_rate_limited_per_actor(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3374. RED when: the step-up return draws no budget at all once it left the sign-in
    window. It draws a per-user key of the ceremony limiter, and a spent key refuses it with a 429
    that writes no audit row and consumes nothing. That key is the return's own, so the user's
    other ceremonies keep their budget. The retry refills the key by moving the limiter's clock
    past the window, so the limiter stays in place for it (vault BACKLOG #3913, finding 4)."""
    clock = [time.monotonic()]
    monkeypatch.setattr(
        "messagefoundry.auth.ratelimit.time", SimpleNamespace(monotonic=lambda: clock[0])
    )
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        token = await _federated_sign_in(service, c, monkeypatch)
        identity = await service.identity_for_token(token)
        assert identity is not None
        issue_continuation(c, _NEXT)
        start = await _start_step_up(c)
        flow_id = _flow_id(c)
        return_key = _step_up_return_key(identity.user_id)
        for _ in range(_settings().login_rate_limit_per_ip):
            assert service.allow_reauth_attempt(return_key), "fixture: refused before the cap"
        assert not _ceremony_budget_left(service, return_key), "fixture: budget not spent"
        assert _ceremony_budget_left(service, identity.user_id)
        _forbid_sign_in_charge(service, monkeypatch)
        rows_before = await service.store.count_audit(limit=None)

        r = await _callback(c, idp_url(start))

        assert r.status_code == 429, r.text
        assert "Too many attempts" in r.text
        assert "Reload the engine configuration" in r.text  # the action the operator started from
        assert 'action="/ui/reauth/oidc"' in r.text and 'name="password"' not in r.text
        assert "retry-after" not in r.headers
        assert await service.store.count_audit(limit=None) == rows_before
        assert await service.identity_for_token(token) is not None
        assert not await service.has_recent_step_up(token)
        assert _ceremony_budget_left(service, identity.user_id), "the user's own key was spent"
        # Nothing was consumed: the flow and its cookie wait for a retry of the real return.
        staged = service.oidc_step_up_flow(flow_id)
        assert staged is not None and staged.user_id == identity.user_id
        assert _flow_id(c) == flow_id
        clock[0] += _settings().login_rate_limit_window_seconds + 1  # the key refilled
        assert service._reauth_limiter is not None, "the retry must meet the limiter, not skip it"
        assert _ceremony_budget_left(service, return_key)
        retry = await _callback(c, idp_url(start))
        assert retry.status_code == 200, retry.text
        new = c.cookies.get("mf_session")
        assert new and await service.has_recent_step_up(new)


@pytest.mark.parametrize("flow_id", [b"not-a-live-flow", b"caf\xe9"])
async def test_a_return_naming_no_live_step_up_flow_still_draws_the_sign_in_window(
    engine: Engine, flow_id: bytes
) -> None:
    """BACKLOG #3374. RED when: a forged flow cookie reaches the ceremony budget, or a cookie the
    flow cache cannot key raises before any limiter. The callback reads the flow before it charges
    anything, so a non-ASCII id once answered an unthrottled 500 here."""
    service = await _service(engine, _FakeLdap())
    _drain_sign_in_window(service)
    names = (b"mf_oidc_flow", b"__Secure-mf_oidc_flow", b"__Host-mf_oidc_flow")
    cookie = b"; ".join(name + b"=" + flow_id for name in names)
    async with _client(engine, service) as c:
        r = await c.get(
            "/ui/oidc/callback",
            params={"code": "authcode", "state": "s"},
            headers=[
                (b"cookie", cookie),
                *((k.encode(), v.encode()) for k, v in _CROSS_SITE_NAV.items()),
            ],
            follow_redirects=False,
        )
    assert r.status_code == 303, r.text
    assert r.headers["location"] == "/ui/login?e=rate_limited"


def _drain_step_up_return_audit_budget(service: AuthService) -> None:
    """Spend the step-up return audit budget's all-callers BACKSTOP across many users, as K
    accounts' forged returns would. Past it each of those users has also spent its first row."""
    per_user = _settings().login_rate_limit_per_ip
    for i in range(_settings().login_rate_limit_global // per_user + 1):
        for _ in range(per_user):
            service.allow_step_up_return_audit(
                f"another-user-{i}", client="198.51.100.200", reason="state_mismatch"
            )
    backstop = service._step_up_return_audit_backstop
    assert backstop is not None and not backstop.would_allow("<all>"), "fixture: not spent"


def _drain_own_step_up_return_audit_budget(service: AuthService, user_id: str) -> None:
    """Spend ``user_id``'s own step-up return audit budget, leaving the backstop far from spent."""
    for _ in range(_settings().login_rate_limit_per_ip):
        assert service.allow_step_up_return_audit(
            user_id, client="198.51.100.201", reason="state_mismatch"
        ), "fixture: refused before the user's budget was spent"
    assert not service.allow_step_up_return_audit(
        user_id, client="198.51.100.201", reason="state_mismatch"
    ), "fixture: not spent"


async def _fetch_return(c: httpx.AsyncClient, location: str) -> httpx.Response:
    """The IdP's return replayed as a same-origin script's fetch rather than a navigation. The
    fetch-metadata middleware refuses a cross-site one before the route, with no row."""
    state = dict(parse_qsl(urlsplit(location).query))["state"]
    c.cookies.delete("mf_session")
    return await c.get(
        "/ui/oidc/callback",
        params={"code": "authcode", "state": state},
        headers={"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"},
        follow_redirects=False,
    )


@pytest.mark.parametrize("spent", ["none", "own", "others"])
async def test_a_non_navigation_step_up_return_writes_its_row_within_the_audit_budget(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, spent: str
) -> None:
    """BACKLOG #3965. RED when: the step-up return's ``non_navigation_fetch`` row is not bounded
    per user, or other users spending the all-callers backstop stop this user's row. Within the
    user's budget the row is written. With the user's own budget spent it is not. With the
    backstop spent by other users the user's first row is still written, and a second is stopped
    and pages. The refusal is otherwise the same: a 303 that consumes nothing and keeps the
    cookie."""
    caplog.set_level(logging.WARNING, logger="messagefoundry_webconsole")
    service = await _service(engine, _FakeLdap())
    pages: list[str] = []
    service._step_up_return_audit_alert = pages.append
    async with _client(engine, service) as c:
        identity = await service.identity_for_token(
            await _federated_sign_in(service, c, monkeypatch), activity=False
        )
        assert identity is not None
        start = await _start_step_up(c)
        flow_id = _flow_id(c)
        if spent == "own":
            _drain_own_step_up_return_audit_budget(service, identity.user_id)
        elif spent == "others":
            _drain_step_up_return_audit_budget(service)
            pages.clear()  # the drain itself paged; only the return's own calls count below
            service._step_up_return_audit_paged_at.clear()
        rows_before = await service.store.count_audit(limit=None, action="auth.login_failed")

        r = await _fetch_return(c, idp_url(start))

        assert r.status_code == 303 and r.headers["location"] == "/ui/login?e=oidc_failed"
        rows = await service.store.count_audit(limit=None, action="auth.login_failed")
        assert rows - rows_before == (0 if spent == "own" else 1)
        # Past the budget the refusal still leaves a trace: the line, in place of the row.
        logged = "refused (non_navigation_fetch)" in caplog.text
        assert logged is (spent == "own"), caplog.text
        # A row the per-account floor wrote pages nothing.
        assert pages == [], pages
        if spent == "others":
            # The second is stopped: no row, the line, and the backstop pages with its action.
            again = await _fetch_return(c, idp_url(start))
            assert again.status_code == 303
            after = await service.store.count_audit(limit=None, action="auth.login_failed")
            assert after == rows
            assert "refused (non_navigation_fetch)" in caplog.text
            assert pages == ["auth.login_failed"], pages
        # The row was charged under the staged user, the key the service's state_mismatch draws.
        limiter = service._step_up_return_audit_limiter
        assert limiter is not None
        assert f"user:{identity.user_id}" in limiter._hits
        assert service.oidc_step_up_flow(flow_id) is not None and _flow_id(c) == flow_id


async def test_the_budget_spent_warning_escapes_the_client_address(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5090. RED when: the console's budget-spent WARNING logs the client address raw, as
    the service's twin does not. caplog's handler has no scrub filter, so a raw CR LF here is what a
    handler without that filter would write: a second, forged log line."""
    from messagefoundry_webconsole.routes import oidc as oidc_routes

    caplog.set_level(logging.WARNING, logger="messagefoundry_webconsole")
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        identity = await service.identity_for_token(
            await _federated_sign_in(service, c, monkeypatch), activity=False
        )
        assert identity is not None
        start = await _start_step_up(c)
        _drain_own_step_up_return_audit_budget(service, identity.user_id)
        monkeypatch.setattr(oidc_routes, "client_ip", lambda _r: "10.0.0.9\r\nFORGED line")

        r = await _fetch_return(c, idp_url(start))

        assert r.status_code == 303
        (line,) = [m for m in caplog.messages if "refused (non_navigation_fetch)" in m]
        assert "10.0.0.9\\r\\nFORGED line" in line, line
        assert "\r" not in line and "\n" not in line, line


def _client_log_census(source: str) -> tuple[int, list[int]]:
    """``(client-bearing log arguments, lines that log one unscrubbed)`` for ``_log.*`` calls in
    ``source``. Every argument is read, the format string and the keywords included, so an f-string
    naming ``client`` counts too. A copy of the address under another name is not followed."""
    import ast

    bearing = 0
    unscrubbed: list[int] = []
    for call in ast.walk(ast.parse(source)):
        if not (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "_log"
        ):
            continue
        for arg in [*call.args, *(kw.value for kw in call.keywords)]:
            if not any(isinstance(n, ast.Name) and n.id == "client" for n in ast.walk(arg)):
                continue
            bearing += 1
            if not (
                isinstance(arg, ast.Call)
                and isinstance(arg.func, ast.Name)
                and arg.func.id == "scrub_log_argument"
            ):
                unscrubbed.append(call.lineno)
    return bearing, unscrubbed


def test_every_client_bearing_log_line_in_the_oidc_routes_is_scrubbed() -> None:
    """BACKLOG #5090. RED when: a log call in the console's OIDC routes passes the client address
    without ``scrub_log_argument``. The test above drives one of these lines; this covers the rest,
    which a flood or a full flow cache reaches."""
    from messagefoundry_webconsole.routes import oidc as oidc_routes

    bearing, unscrubbed = _client_log_census(Path(oidc_routes.__file__).read_text(encoding="utf-8"))
    assert not unscrubbed, f"lines that log the client unscrubbed: {unscrubbed}"
    assert bearing >= 6, bearing  # the control: the walk found the lines it exists to check


def test_the_client_log_census_flags_an_unscrubbed_line() -> None:
    """The negative control for the census above: a raw argument, an f-string and a keyword each
    fail it, and a scrubbed argument and a line with no client do not."""
    source = "\n".join(
        [
            '_log.warning("raw %s", client)',
            '_log.warning(f"fstring {client}")',
            '_log.warning("kw %(c)s", extra=client)',
            '_log.warning("ok %s", scrub_log_argument(client or "?"))',
            '_log.warning("no client here %s", other)',
        ]
    )
    assert _client_log_census(source) == (4, [1, 2, 3])


async def test_spent_audit_and_sign_in_budgets_do_not_refuse_an_idp_step_up_return(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3965. RED when: the step-up return audit budget gates the RETURN rather than its
    row. A flood across many users that spends its all-callers backstop, and the sign-in window, must
    still not refuse an operator's real IdP step-up return."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        old = await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _NEXT)
        start = await _start_step_up(c)
        _drain_sign_in_window(service)
        _drain_step_up_return_audit_budget(service)
        _forbid_sign_in_charge(service, monkeypatch)

        r = await _callback(c, idp_url(start))

        assert r.status_code == 200, r.text
        new = c.cookies.get("mf_session")
        assert new and new != old and await service.has_recent_step_up(new)


# --- vault BACKLOG #3241, added items 7 and 9: an action-bound unlock page on the federated leg ---

_UNLOCK = "/ui/connections/purge-confirm"


async def _start_unlock_step_up(c: httpx.AsyncClient) -> httpx.Response:
    return await c.post(
        "/ui/reauth/oidc", data={"next": _UNLOCK}, headers=_SAME, follow_redirects=False
    )


async def test_a_refused_idp_step_up_gives_the_unlock_issue_back_for_the_retry(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 7: the refusal page offers a retry, and the retry must still continue to the unlock
    page and mint its grant. The start leg holds the issue for its flow, the refusal puts it back,
    and the retry's success drops it. RED when: the refusal strands the issue, so the retry lands on
    the console instead of the page, or the held issue is still readable while the flow is out."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        session = await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _UNLOCK)
        start = await _start_unlock_step_up(c)
        assert not continuation_issued(session, _UNLOCK)  # held for the flow, not in the table
        state = dict(parse_qsl(urlsplit(idp_url(start)).query))["state"]
        c.cookies.delete("mf_session")
        refused = await c.get(
            "/ui/oidc/callback",
            params={"error": "access_denied", "state": state},
            headers=_CROSS_SITE_NAV,
            follow_redirects=False,
        )
        assert refused.status_code == 403
        c.cookies.set("mf_session", session)
        assert continuation_issued(session, _UNLOCK)  # given back for the retry

        retry = await _start_unlock_step_up(c)
        landed = await _callback(c, idp_url(retry))

        assert landed.status_code == 200, landed.text
        assert _UNLOCK in landed.text  # the landing continues to the page
        new = c.cookies.get("mf_session")
        assert new and new != session
        assert not continuation_issued(new, _UNLOCK)  # one issue, one grant
        page = await c.get(_UNLOCK, headers=_SAME, follow_redirects=False)
        assert page.status_code == 200, page.headers


@pytest.mark.parametrize("rate_limited", [False, True], ids=["refused", "rate-limited"])
@pytest.mark.parametrize("lapsed", [True, False], ids=["issue-lapsed", "issue-live"])
async def test_the_refusal_page_says_whether_its_retry_continues(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, lapsed: bool, rate_limited: bool
) -> None:
    """Vault BACKLOG #8161 item 34. A refused return gives the held issue back only while it has
    not lapsed, so the page must say nothing will run once it has, and that the request expired
    rather than that the session never started it. A rate-limited return consumes nothing, so the
    flow still holds the issue, and the page asks it. RED when: the page reads only whether the
    target is an unlock page, and promises a continuation the retry will not make. The live issue
    is the control: the page names the action without the warning."""
    from messagefoundry_webconsole import _auth

    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        session = await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _UNLOCK)
        start = await _start_unlock_step_up(c)
        if lapsed:
            flow_id = _auth._FLOW_CLAIM_IDS[_auth.hash_token(session)][_UNLOCK]
            held = _auth._FLOW_CLAIMS[flow_id]
            assert held._entry is not None
            held._entry = _auth._Entry(0.0, held._entry.unlock)  # its deadline has passed
        c.cookies.delete("mf_session")
        if rate_limited:
            monkeypatch.setattr(service, "allow_reauth_attempt", lambda *_a, **_k: False)
            refused = await _callback(c, idp_url(start))
            assert refused.status_code == 429, refused.text
        else:
            state = dict(parse_qsl(urlsplit(idp_url(start)).query))["state"]
            refused = await c.get(
                "/ui/oidc/callback",
                params={"error": "access_denied", "state": state},
                headers=_CROSS_SITE_NAV,
                follow_redirects=False,
            )
            assert refused.status_code == 403
            assert continuation_issued(session, _UNLOCK) is not lapsed
        # A lapsed issue cannot mint on either return, so the page says nothing will run. A
        # rate-limited return consumed nothing, so it makes no claim that the request is closed.
        assert ("nothing will run" in refused.text) is lapsed
        assert ("is no longer open" in refused.text) is (lapsed and not rate_limited)
        if not rate_limited:
            assert "not started by an action" not in refused.text


@pytest.mark.parametrize("target", [_UNLOCK, _NEXT], ids=["bound-unlock", "auto-retry"])
@pytest.mark.parametrize("how", ["state-mismatch", "rate-limited"])
async def test_a_return_that_consumed_nothing_makes_no_closure_claim(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, target: str, how: str
) -> None:
    """Vault BACKLOG #8161 item 34. A refused return that consumed nothing leaves the original flow
    staged, and its real return may still mint, so the page must not say the request is no longer
    open. The bound unlock page's held issue is lapsed here, so neither its retry nor the original
    return can mint, and the page must still say nothing will run. RED when: a forged or
    rate-limited return says the request is closed, or a lapsed issue's page promises the action."""
    from messagefoundry.auth.tokens import hash_token
    from messagefoundry_webconsole import _auth

    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        session = await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, target)
        start = await (_start_unlock_step_up(c) if target == _UNLOCK else _start_step_up(c))
        if target == _UNLOCK:
            flow_id = _auth._FLOW_CLAIM_IDS[hash_token(session)][_UNLOCK]
            held = _auth._FLOW_CLAIMS[flow_id]
            assert held._entry is not None
            held._entry = _auth._Entry(0.0, held._entry.unlock)  # its deadline has passed
        c.cookies.delete("mf_session")
        if how == "rate-limited":
            monkeypatch.setattr(service, "allow_reauth_attempt", lambda *_a, **_k: False)
            refused = await _callback(c, idp_url(start))
            assert refused.status_code == 429, refused.text
        else:
            refused = await c.get(
                "/ui/oidc/callback",
                params={"error": "access_denied", "state": "forged"},
                headers=_CROSS_SITE_NAV,
                follow_redirects=False,
            )
            assert refused.status_code == 403, refused.text
        assert "is no longer open" not in refused.text
        if target == _UNLOCK:
            assert "nothing will run" in refused.text


@pytest.mark.parametrize("issued_again", [True, False], ids=["issued-again", "spent"])
async def test_an_auto_retry_refusal_page_says_whether_its_retry_runs_the_action(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, issued_again: bool
) -> None:
    """Vault BACKLOG #8161 item 34, an auto-retry target. The start leg spent the issue it staged,
    but a gate may issue the action again meanwhile, and the retry's start then takes that issue
    and runs the action. RED when: the page says nothing will run while the retry would run it.
    CONTROL: with the issue spent, the page says the request is no longer open."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _NEXT)
        start = await _start_step_up(c)
        if issued_again:
            issue_continuation(c, _NEXT)  # another click on the action, refused by its gate
        state = dict(parse_qsl(urlsplit(idp_url(start)).query))["state"]
        session = c.cookies.get("mf_session")
        c.cookies.delete("mf_session")
        refused = await c.get(
            "/ui/oidc/callback",
            params={"error": "access_denied", "state": state},
            headers=_CROSS_SITE_NAV,
            follow_redirects=False,
        )
        assert refused.status_code == 403, refused.text
        assert session is not None and continuation_issued(session, _NEXT) is issued_again
        assert ("nothing will run" in refused.text) is not issued_again
        assert ("is no longer open" in refused.text) is not issued_again


async def test_the_refusal_page_reads_an_issue_another_reauth_gave_back(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #8161 item 34, the claim gone. A second start takes the issue from the first
    flow and, refused, gives it back to the session's table. The first flow's refused return then
    finds no claim of its own, but its retry would take the table's issue and continue, so the page
    must not say nothing will run. RED when: a refusal with no claim reads as no session."""
    from messagefoundry_webconsole.routes import oidc as oidc_routes

    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        session = await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _UNLOCK)
        first = await _start_unlock_step_up(c)
        first_flow = _flow_id(c)
        budget = [False]
        monkeypatch.setattr(oidc_routes, "allow_reauth_attempt", lambda *_a: budget[0])
        assert (await _start_unlock_step_up(c)).status_code == 429
        budget[0] = True
        assert continuation_issued(session, _UNLOCK)  # the issue is back in the table
        assert _flow_id(c) == first_flow  # the refused start staged nothing
        state = dict(parse_qsl(urlsplit(idp_url(first)).query))["state"]
        c.cookies.delete("mf_session")
        refused = await c.get(
            "/ui/oidc/callback",
            params={"error": "access_denied", "state": state},
            headers=_CROSS_SITE_NAV,
            follow_redirects=False,
        )
        assert refused.status_code == 403, refused.text
        assert "nothing will run" not in refused.text


async def test_a_retry_after_an_abandoned_idp_prompt_still_continues(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 7, the flow that never comes back. The operator leaves the IdP prompt, so no callback
    resolves the flow that holds the issue, and starts again. The new start takes the issue back
    from the abandoned flow, so the retry still lands on the unlock page. RED when: the abandoned
    flow keeps the issue and the retry continues to nothing."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _UNLOCK)
        abandoned = await _start_unlock_step_up(c)
        assert idp_url(abandoned)  # a flow was staged, not a refusal page
        retry = await _start_unlock_step_up(c)

        landed = await _callback(c, idp_url(retry))

        assert landed.status_code == 200, landed.text
        assert _UNLOCK in landed.text


async def test_two_idp_starts_racing_one_unlock_issue_mint_one_grant(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 9 on the federated leg. A second start for the same page takes the issue from the first
    flow, so only the second flow can mint; its flow cookie also replaces the first's in this
    browser, so the first return is refused here. RED when: both returns land on the unlock page."""
    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _UNLOCK)
        session = c.cookies.get("mf_session")
        first = await _start_unlock_step_up(c)
        second = await _start_unlock_step_up(c)

        stale = await _callback(c, idp_url(first))
        assert stale.status_code != 200 or _UNLOCK not in stale.text
        assert session is not None
        c.cookies.set("mf_session", session)
        landed = await _callback(c, idp_url(second))

        assert landed.status_code == 200, landed.text
        assert _UNLOCK in landed.text
        # The stale return consumed nothing, so the second flow still held its issue and minted.
        page = await c.get(_UNLOCK, headers=_SAME, follow_redirects=False)
        assert page.status_code == 200, page.headers


async def test_a_second_start_refused_after_its_take_leaves_the_first_flow_minting_nothing(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One issue mints at most one grant. The second start takes the issue from the first flow's
    held claim and is then refused (here by the per-actor budget), so it gives the issue back to
    the session's table while the first flow is still staged. The first flow's return must then
    mint nothing, because its flow no longer holds the issue: otherwise the table entry and the
    flow would each mint a grant from one issue. RED when: the first flow's return still mints the
    bound grant. The first test in this group is the control: a flow that kept its issue mints."""
    from messagefoundry_webconsole._auth import lookup_ui_action
    from messagefoundry_webconsole.routes import oidc as oidc_routes

    service = await _service(engine, _FakeLdap())
    async with _client(engine, service) as c:
        session = await _federated_sign_in(service, c, monkeypatch)
        issue_continuation(c, _UNLOCK)
        first = await _start_unlock_step_up(c)
        budget = [False]
        monkeypatch.setattr(oidc_routes, "allow_reauth_attempt", lambda *_a: budget[0])
        refused = await _start_unlock_step_up(c)
        assert refused.status_code == 429
        budget[0] = True
        assert continuation_issued(session, _UNLOCK)  # the issue is back in the table

        landed = await _callback(c, idp_url(first))

        assert landed.status_code == 200, landed.text
        new = c.cookies.get("mf_session")
        assert new and new != session
        action = lookup_ui_action(_UNLOCK)
        assert action is not None and action.action is not None
        assert not await service.holds_action_step_up(new, action.action)
