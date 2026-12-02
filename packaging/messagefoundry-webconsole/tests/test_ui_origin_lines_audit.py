# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Disagreeing ``Origin`` lines on the sign-in and re-authentication legs keep their audit row.

Vault BACKLOG #3782 made ``assert_same_origin`` refuse a request whose ``Origin`` lines disagree.
Before it, the check read the first line, so a request whose first line was the console's own origin
went on, and the leg wrote its row: ``auth.login_failed`` for a wrong password, ``auth.reauth`` for a
wrong step-up, ``auth.webauthn_failed`` for a failed passkey step-up, ``auth.mfa_denied`` for a
pending session's refused write. These legs now run as they
did, then refuse with the disagreeing-lines 403, so the row is still written. A first line that was
refused on its own is refused before anything, with no row, as before: each test's control.

Each test names the mutation that must turn it RED.
"""

from __future__ import annotations

import json

import httpx
import pytest
from _ui_clients import PW, SAME_ORIGIN, held_totp_code, provision
from _webui_support import _client, _service
from fastapi import FastAPI

import messagefoundry_webconsole._auth as ui_auth
from messagefoundry.api import create_app
from messagefoundry.auth import Role
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings
from messagefoundry.pipeline import Engine
from messagefoundry_webconsole._security import UiFetchMetadataMiddleware

_OWN = "http://t"
_FOREIGN = "https://evil.example"
_REFUSAL = "conflicting Origin lines rejected"
_REVOKE_OTHERS = "/ui/account/sessions/revoke-others"


def _origins(own_first: bool) -> list[tuple[str, str]]:
    """Two disagreeing ``Origin`` lines, the console's own first or the foreign one first, and no
    ``Sec-Fetch-Site``, so the ``Origin`` decides."""
    lines = (_OWN, _FOREIGN) if own_first else (_FOREIGN, _OWN)
    return [("Origin", line) for line in lines]


async def _actions(engine: Engine, action: str) -> int:
    return len(await engine.store.list_audit(action=action, limit=500))


@pytest.mark.parametrize("own_first", [True, False])
async def test_a_wrong_password_with_disagreeing_origin_lines_is_audited_then_refused(
    engine: Engine, own_first: bool
) -> None:
    """RED when: ``POST /ui/login`` refuses disagreeing ``Origin`` lines before the sign-in, so the
    ``auth.login_failed`` row a wrong password earned before vault BACKLOG #3782 is lost; or when
    it lets the request through."""
    service = await _service(engine)
    await provision(service, "op", [Role.OPERATOR.value])
    async with _client(engine, service) as c:
        r = await c.post(
            "/ui/login",
            data={"username": "op", "password": "not-the-password-at-all"},
            headers=_origins(own_first),
        )
    assert r.status_code == 403 and _REFUSAL in r.text, (r.status_code, r.text)
    assert await _actions(engine, "auth.login_failed") == (1 if own_first else 0)


async def test_a_right_password_with_disagreeing_origin_lines_is_refused_and_its_session_ended(
    engine: Engine,
) -> None:
    """RED when: a sign-in carrying disagreeing ``Origin`` lines hands the browser a session, or
    leaves the session it minted live, or loses the sign-in's own audit row.

    The sign-in runs as it did before vault BACKLOG #3782, so its row is written; the session it
    minted is ended at once and no cookie is set."""
    service = await _service(engine)
    user_id = await provision(service, "op", [Role.OPERATOR.value])
    async with _client(engine, service) as c:
        r = await c.post(
            "/ui/login", data={"username": "op", "password": PW}, headers=_origins(True)
        )
        assert r.status_code == 403 and _REFUSAL in r.text, (r.status_code, r.text)
        assert "set-cookie" not in r.headers
    assert await _actions(engine, "auth.login_success") == 1
    # The control: the minted session existed, and nothing of it is live now.
    assert await service.list_sessions(user_id) == []


async def test_a_right_step_up_password_with_disagreeing_origin_lines_ends_the_session(
    engine: Engine,
) -> None:
    """RED when: a correct step-up carrying disagreeing ``Origin`` lines leaves the session it
    re-keyed live, so a refused request keeps an elevated session nobody was handed, or loses the
    step-up's own ``auth.reauth`` row.

    Control: before the refused step-up the account holds exactly one live session."""
    service = await _service(engine)
    user_id = await provision(service, "op", [Role.OPERATOR.value])
    async with _client(engine, service) as c:
        r = await c.post("/ui/login", data={"username": "op", "password": PW})
        assert r.status_code == 303, r.text
        await c.post(_REVOKE_OTHERS, headers=SAME_ORIGIN)
        assert len(await service.list_sessions(user_id)) == 1
        before = await _actions(engine, "auth.reauth")
        r = await c.post(
            "/ui/reauth",
            data={"next": _REVOKE_OTHERS, "password": PW},
            headers=_origins(True),
        )
    assert r.status_code == 403 and _REFUSAL in r.text, (r.status_code, r.text)
    # The re-keyed session is ended, and so is the browser's copy of the retired one.
    assert "clear-site-data" in r.headers
    rows = await engine.store.list_audit(action="auth.reauth", limit=500)
    assert len(rows) - before == 1
    assert json.loads(rows[0]["detail"] or "{}").get("ok") is True, rows[0]
    assert await service.list_sessions(user_id) == []


def test_the_sign_in_legs_judge_the_headers_the_middleware_walks_in_its_order() -> None:
    """RED when: the sign-in legs' list of fetch-metadata headers, or its order, drifts from the
    middleware's, so the two name different headers in the 403 for one request."""
    walked = tuple(n.decode() for n in UiFetchMetadataMiddleware._FETCH_METADATA)
    assert walked == ui_auth._FETCH_METADATA_HEADERS


@pytest.mark.parametrize("own_first", [True, False])
async def test_a_wrong_step_up_password_with_disagreeing_origin_lines_is_audited_then_refused(
    engine: Engine, own_first: bool
) -> None:
    """RED when: ``POST /ui/reauth`` refuses disagreeing ``Origin`` lines before the ceremony, so
    the ``auth.reauth`` row a wrong password earned before vault BACKLOG #3782 is lost; or when it
    lets the request through."""
    service = await _service(engine)
    user_id = await provision(service, "op", [Role.OPERATOR.value])
    async with _client(engine, service) as c:
        r = await c.post("/ui/login", data={"username": "op", "password": PW})
        assert r.status_code == 303, r.text
        refused = await c.post(_REVOKE_OTHERS, headers=SAME_ORIGIN)
        assert refused.headers["location"] == f"/ui/reauth?next={_REVOKE_OTHERS}"
        before = await _actions(engine, "auth.reauth")
        r = await c.post(
            "/ui/reauth",
            data={"next": _REVOKE_OTHERS, "password": "not-the-password-at-all"},
            headers=_origins(own_first),
        )
    assert r.status_code == 403 and _REFUSAL in r.text, (r.status_code, r.text)
    assert await _actions(engine, "auth.reauth") - before == (1 if own_first else 0)
    # A step-up that re-keyed nothing leaves the session it was proving as it was.
    assert "clear-site-data" not in r.headers
    assert len(await service.list_sessions(user_id)) == 1


@pytest.mark.parametrize("own_first", [True, False])
async def test_a_failed_passkey_step_up_with_disagreeing_origin_lines_is_audited_then_refused(
    engine: Engine, own_first: bool
) -> None:
    """RED when: ``POST /ui/reauth/webauthn`` refuses disagreeing ``Origin`` lines before the
    ceremony, so the row a failed assertion earned before vault BACKLOG #3782 is lost; or when it
    lets the request through."""
    service = await _service(engine)
    await provision(service, "op", [Role.OPERATOR.value])
    async with _client(engine, service) as c:
        r = await c.post("/ui/login", data={"username": "op", "password": PW})
        assert r.status_code == 303, r.text
        before = await _actions(engine, "auth.webauthn_failed")
        r = await c.post(
            "/ui/reauth/webauthn",
            json={"response": {"id": "x"}},
            headers=_origins(own_first),
        )
    assert r.status_code == 403 and _REFUSAL in r.text, (r.status_code, r.text)
    assert await _actions(engine, "auth.webauthn_failed") - before == (1 if own_first else 0)


async def _pending_app(engine: Engine) -> FastAPI:
    """The console app, holding a TOTP-enrolled account ``op``. Signed in with its password only,
    its session is pending."""
    service = AuthService(
        engine.store,
        AuthSettings(
            admin_write_min_interval_seconds=0,
            mfa_verify_min_elapsed_seconds=0,
            login_rate_limit_enabled=False,
        ),
    )
    await service.initialize()
    await provision(service, "op", [Role.OPERATOR.value])
    identity = await service.identity_for_user_id(
        (await service.store.get_user_by_username("op")).id  # type: ignore[union-attr]
    )
    assert identity is not None
    outcome = await service.login("op", PW)
    assert outcome.ok and outcome.token is not None
    enrollment = await service.begin_mfa_enrollment(identity)
    with held_totp_code(enrollment.secret) as code:
        assert (await service.confirm_mfa_enrollment(identity, code, token=outcome.token)).ok
    return create_app(engine, auth=service, serve_ui=True, webauthn_rp_from_request=True)


@pytest.mark.parametrize("own_first", [True, False])
async def test_a_pending_sessions_refused_write_with_disagreeing_origin_lines_is_audited(
    engine: Engine, own_first: bool
) -> None:
    """RED when: ``require_ui``'s pending-factor refusal refuses disagreeing ``Origin`` lines before
    the route's own pending refusal, so the ``auth.mfa_denied`` row it earned before vault BACKLOG
    #3782 is lost; or when the request is let through."""
    app = await _pending_app(engine)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        r = await c.post("/ui/login", data={"username": "op", "password": PW})
        assert r.headers["location"] == "/ui/mfa", r.text
        before = await _actions(engine, "auth.mfa_denied")
        r = await c.post(
            "/ui/account/password",
            data={
                "current_password": PW,
                "new_password": "another-strong-test-passphrase",
                "new_password2": "another-strong-test-passphrase-x",
            },
            headers=_origins(own_first),
        )
    assert r.status_code == 403 and _REFUSAL in r.text, (r.status_code, r.text)
    assert await _actions(engine, "auth.mfa_denied") - before == (1 if own_first else 0)
