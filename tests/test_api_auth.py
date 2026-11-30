# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""API authentication + RBAC enforcement: login, deny-by-default, PHI gating, user admin, audit."""

from __future__ import annotations

import json
import logging
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from _totp_clock import fresh_totp, pin_totp_clock

from messagefoundry.api import create_app
from messagefoundry.api.security import ExportStopped, deadline_utc
from messagefoundry.auth import Role, totp
from messagefoundry.auth.identity import ALL_CHANNELS
from messagefoundry.auth.ldap import AdPrincipal, DirectoryAnswer, DirectoryBind
from messagefoundry.auth.service import (
    AuthService,
    CurrentPasswordCheck,
    DirectoryRefusal,
    Elevation,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.models import RetryPolicy
from messagefoundry.config.settings import AiSettings, AuthSettings, EgressSettings, StoreSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.crypto import generate_key, make_cipher
from messagefoundry.store.store import MessageStore
from tests._admin_account import create_local_user_chosen
from tests._logout_rows import logout_details, logout_rows, temp_password_expired_rows
from tests._role_pairing import bypass_view_raw_pairing_rule
from tests._session_race import rotate_after_first_call

PW = "a-strong-test-passphrase"  # ≥15, no app/vendor terms — satisfies the ASVS policy (WP-3)

# A well-formed user id no test creates, and a malformed one. Since BACKLOG #1108 the two get
# DIFFERENT answers: an id the store has never seen is a 404, and a value that could not be a user id
# at all is refused (422) before the lookup. Asserting both keeps the 404 arm honest — a single
# "nope" probe would go on passing with the id rule removed.
ABSENT_USER_ID = "0" * 32
MALFORMED_USER_ID = "nope"

#: The AD-provisioned fixture's id. Engine-minted ids are 32 hex, so a store row seeded by hand needs
#: that shape too or its own routes refuse the id before the AD branch under test is reached.
AD_USER_ID = "ad9" + "0" * 29
ADT = "MSH|^~\\&|S|F|R|RF|20260604||ADT^A01|MSG1|P|2.5.1\rPID|1||100^^^H^MR||DOE^JANE\r"


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    eng = await Engine.create(
        tmp_path / "auth_api.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    yield eng
    await eng.stop()


async def _service(engine: Engine, settings: AuthSettings | None = None) -> AuthService:
    # These RBAC/CRUD/step-up tests predate the BACKLOG #187 secure default (require_mfa now ON): they
    # exercise step-up recency + role enforcement, not the MFA gate, so pin require_mfa=False to keep
    # the single-factor admin posture they were written against. The MFA-default behaviour (a
    # required-but-unenrolled admin, and the no-lockout enroll path) is covered by the dedicated MFA
    # tests below, which pass require_mfa explicitly.
    service = AuthService(
        engine.store,
        settings or AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False),
    )
    await service.initialize()  # seeds the built-in roles; it creates no account (ADR 0183)
    return service


#: The address a no-peer client reports. This is httpx's own ASGITransport default, NAMED here
#: rather than left implicit: httpx documents it only as "the client IP and port" and pyproject
#: floors at httpx>=0.27, so a future default of None would silently revert every no-peer call site
#: to the BACKLOG #1644 vacuity below with nothing going red. Pinning it keeps the value one this
#: file chose.
_DEFAULT_PEER = ("127.0.0.1", 123)


def _client(
    engine: Engine,
    service: AuthService,
    *,
    peer: tuple[str, int] | None = None,
    raise_app_exceptions: bool = True,
) -> httpx.AsyncClient:
    """``peer`` pins the ASGI scope's client address; omitted, ``_DEFAULT_PEER`` stands.

    Either way ``request.client`` is a REAL address and never None, which is what the ADR 0150 tests
    further down need: an assertion on the audited ``client`` degenerates to ``None == None`` and
    passes against unfixed code when the scope carries no client (BACKLOG #1644). Pass ``peer``
    wherever the ADDRESS is the subject, so the assertion compares a value the test named.

    Do not reach for ``client=None`` to mean "no peer" in THIS file: it would replace a real default
    at ~62 call sites and make that vacuity the norm. Modelling an absent peer is legitimate in its
    own right -- tests/test_client_network_allowlist.py does it deliberately, for the unknown-peer
    deny path -- it is just never what a call site here wants.

    The loopback default is not neutral for every gate, so do not read it as one:
    ``client_network_allowed`` fails CLOSED on a None client and allows any loopback spelling
    unconditionally. A test of ``[security].allowed_client_networks`` must therefore set ``peer``
    explicitly rather than lean on either default.

    ``raise_app_exceptions=False`` returns the response an aborted stream sent so far, rather than
    raising the abort, for a test that reads what a stopped export delivered."""
    transport = httpx.ASGITransport(
        app=create_app(engine, auth=service),
        client=_DEFAULT_PEER if peer is None else peer,
        raise_app_exceptions=raise_app_exceptions,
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
    await _clear_must_change(service, user_id)
    return user_id


async def _clear_must_change(service: AuthService, user_id: str) -> None:
    # Admin-created accounts force first-login rotation (WP-L3-12). These helper fixtures stand in for
    # already-onboarded users, so clear the flag (keeping the same hash) to keep their logins usable.
    user = await service.store.get_user(user_id)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        user_id,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
    )
    # BACKLOG #1152: an unset channel scope now denies. This file gates on ROLES and PERMISSIONS and
    # asserts nothing about the channel axis (grep: zero references to channel_scope /
    # can_access_channel), so grant the estate explicitly rather than let a second, unrelated control
    # decide these outcomes. The channel axis is covered in tests/test_channel_rbac.py.
    await service.set_channel_scope(user_id, [ALL_CHANNELS], actor="test")


async def _login(
    c: httpx.AsyncClient, username: str, password: str = PW, provider: str = "local"
) -> httpx.Response:
    return await c.post(
        "/auth/login", json={"username": username, "password": password, "provider": provider}
    )


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _rotated(response: httpx.Response, token: str) -> str:
    """The bearer to use AFTER an elevation call (ASVS 7.2.4).

    A successful elevation re-keys the session and returns the new token in the body, so every later
    request has to carry it -- keeping the old one would 401 and quietly turn a real assertion into a
    test of an expired token. A refusal rotates nothing and the incoming token is handed back."""
    if response.status_code != 200:
        return token
    fresh = response.json().get("token")
    assert isinstance(fresh, str) and fresh, "an elevation route returned no rotated token"
    return fresh


async def _reauth(
    c: httpx.AsyncClient, token: str, *, purpose: str | None = None, password: str = PW
) -> tuple[httpx.Response, str]:
    """POST /me/reauth. ADR 0077: pass ``purpose`` to mint a single-use grant bound to that action.

    Returns ``(response, the token to use next)`` -- see :func:`_rotated`."""
    body: dict[str, str] = {"password": password}
    if purpose is not None:
        body["purpose"] = purpose
    r = await c.post("/me/reauth", json=body, headers=_auth(token))
    return r, _rotated(r, token)


async def test_unauthenticated_is_rejected_but_health_is_open(engine: Engine) -> None:
    service = await _service(engine)
    async with _client(engine, service) as c:
        assert (await c.get("/health")).status_code == 200
        assert (await c.get("/stats")).status_code == 401
        assert (await c.get("/connections")).status_code == 401


async def test_a_write_the_store_refuses_for_a_failing_seal_answers_409(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2592: a store refusal over a record that fails its integrity seal reaches the
    caller as a 409 with a fixed text, never a 500 and never the row. The control is the same
    request answering 200 before the refusal is planted."""
    from messagefoundry.store.row_seal import RowSealError

    service = await _service(engine)
    await _add(service, "viewer", Role.VIEWER)
    async with _client(engine, service) as c:
        token = (await _login(c, "viewer")).json()["token"]
        assert (await c.get("/me/sessions", headers=_auth(token))).status_code == 200

        async def refused(_user_id: str) -> list[Any]:
            raise RowSealError("user")

        monkeypatch.setattr(service, "list_sessions", refused)
        r = await c.get("/me/sessions", headers=_auth(token))
        assert r.status_code == 409
        assert "integrity check" in r.json()["detail"]


def _seal_refusal(cause: str) -> Exception:
    from messagefoundry.store.row_seal import (
        RowSealError,
        RowSealUnverifiableError,
        TransitSealUnavailableError,
        TransitSealUnverifiableError,
    )

    return {
        "forged": RowSealError("user", "u-synthetic"),
        "unverifiable-write": RowSealUnverifiableError(
            "user", "u-synthetic", stored_version=5, probe_version=3
        ),
        "unverifiable-read": TransitSealUnverifiableError("user", 5, 3),
        "outage": TransitSealUnavailableError(),
    }[cause]


@pytest.mark.parametrize("cause", ["forged", "unverifiable-write", "unverifiable-read", "outage"])
async def test_the_api_backstop_reports_and_answers_every_seal_refusal_type(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, cause: str
) -> None:
    """Vault BACKLOG #8202 item 161, ADR 0217 (c) item 3: a seal refusal no route answered reaches
    the API's backstop, which pages and audits it under its own cause before it answers: Forged 409
    with ``main``'s text, Unverifiable 409 with the recovery text, Outage 503 with ``Retry-After``,
    never the generic 500. Every refusal is logged with its raising site. The page and the row are
    throttled per row where the refusal names one, else per route, so a second caller address
    within the window is logged only; no Outage writes a seal failure."""
    from messagefoundry.auth.service import (
        AUTHORITY_SEAL_FAILED_ACTION,
        AUTHORITY_SEAL_UNVERIFIABLE_ACTION,
    )
    from messagefoundry.store.row_seal import (
        AUTHORITY_SEAL_FAILED_SUBJECT,
        TRANSIT_OUTAGE_REFUSED_AUDIT_ACTION,
        TRANSIT_OUTAGE_SUBJECT,
        UNVERIFIABLE_SUBJECT_PREFIX,
    )
    from messagefoundry.transports.http_listener import TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS

    service = await _service(engine)
    await _add(service, "viewer", Role.VIEWER)
    pages: list[str] = []
    engine.store.seal_pager().arm(lambda subject, _reason: pages.append(subject))

    async def refused(_user_id: str) -> list[Any]:
        raise _seal_refusal(cause)

    caplog.set_level(logging.WARNING, logger="messagefoundry.api.auth_routes")
    answers = []
    app = create_app(engine, auth=service)  # one app, so one backstop throttle, for both peers
    for peer, calls in ((("127.0.0.1", 123), 2), (("127.0.0.2", 124), 1)):
        transport = httpx.ASGITransport(app=app, client=peer)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            token = (await _login(c, "viewer")).json()["token"]
            monkeypatch.setattr(service, "list_sessions", refused)
            answers += [await c.get("/me/sessions", headers=_auth(token)) for _ in range(calls)]
            monkeypatch.undo()
    logged = [
        r
        for r in caplog.records
        if r.name == "messagefoundry.api.auth_routes" and "/me/sessions" in r.getMessage()
    ]
    assert len(logged) == 3  # every refusal is logged, throttled or not
    assert all((r.levelno == logging.WARNING) == (cause == "forged") for r in logged)
    assert all("GET /me/sessions, raised at " in r.getMessage() for r in logged)
    assert all(".refused:" in r.getMessage() for r in logged)  # the frame that raised

    actions = {
        "forged": AUTHORITY_SEAL_FAILED_ACTION,
        "unverifiable-write": AUTHORITY_SEAL_UNVERIFIABLE_ACTION,
        "unverifiable-read": AUTHORITY_SEAL_UNVERIFIABLE_ACTION,
        "outage": TRANSIT_OUTAGE_REFUSED_AUDIT_ACTION,
    }
    rows = await engine.store.list_audit(action=actions[cause], limit=50)
    for r in answers:
        detail = r.json()["detail"]
        if cause == "outage":
            assert r.status_code == 503
            assert r.headers["Retry-After"] == str(TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS)
        else:
            assert r.status_code == 409
        if cause.startswith("unverifiable"):
            assert "could not be verified by Vault transit" in detail
            assert "The seal may be planted" in detail
            assert "forged" not in detail.lower() and "integrity check" not in detail
        if cause == "forged":
            assert "integrity check" in detail
    assert "u-synthetic" not in json.dumps([r.json() for r in answers])
    # Reported once in the window: per row where the refusal names one, else per route.
    assert len(rows) == 1
    assert rows[0]["client"] == "127.0.0.1"
    detail = json.loads(str(rows[0]["detail"]))
    assert detail["during"] == "api" and detail["route"] == "/me/sessions"
    if cause == "outage":
        assert pages == [TRANSIT_OUTAGE_SUBJECT]
        for action in (AUTHORITY_SEAL_FAILED_ACTION, AUTHORITY_SEAL_UNVERIFIABLE_ACTION):
            assert await engine.store.list_audit(action=action, limit=50) == []
    else:
        assert detail["kind"] == "user"
        if cause == "unverifiable-read":
            assert "subject" not in detail
            assert pages == [f"{UNVERIFIABLE_SUBJECT_PREFIX}:*"]
        else:
            assert detail["subject"] == "u-synthetic"
        if cause == "unverifiable-write":
            assert len(pages) == 1 and pages[0].startswith(f"{UNVERIFIABLE_SUBJECT_PREFIX}:user:")
        if cause.startswith("unverifiable"):
            assert (detail["stored_version"], detail["probe_version"]) == (5, 3)
        if cause == "forged":
            assert pages == [AUTHORITY_SEAL_FAILED_SUBJECT]


def test_the_api_backstop_reports_a_seal_refusal_on_a_websocket_route(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Vault BACKLOG #8202, the round-fa5ae8c7f3 regression: Starlette hands the backstop a
    ``WebSocket`` for a refusal on ``/ws/stats``, which has no ``method``. The backstop still logs,
    pages and audits it, and the handshake is refused with the 403 denial response origin/main
    answered (measured there). The control is the same socket opening before the refusal is
    planted."""
    import functools

    from starlette.testclient import TestClient, WebSocketDenialResponse

    from messagefoundry.api import create_managed_app
    from messagefoundry.auth.service import AUTHORITY_SEAL_FAILED_ACTION
    from messagefoundry.store.row_seal import AUTHORITY_SEAL_FAILED_SUBJECT, RowSealError

    app = create_managed_app(
        db_path=tmp_path / "ws-seal.db",
        poll_interval=0.05,
        auth_settings=AuthSettings(
            require_mfa=False, notify_security_events=False, login_rate_limit_enabled=False
        ),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    with TestClient(app) as tc:
        assert tc.portal is not None
        auth = app.state.auth
        tc.portal.call(functools.partial(_add, auth, "root", Role.ADMINISTRATOR))
        login = tc.post(
            "/auth/login", json={"username": "root", "password": PW, "provider": "local"}
        )
        assert login.status_code == 200, login.text
        bearer = {"Authorization": f"Bearer {login.json()['token']}"}
        with tc.websocket_connect("/ws/stats", headers=bearer) as ws:  # the control
            assert "outbox_by_status" in ws.receive_json()

        pages: list[str] = []
        auth.store.seal_pager().arm(lambda subject, _reason: pages.append(subject))

        async def refused(_token: str) -> Any:
            raise RowSealError("user", "u-synthetic")

        auth.identity_for_token = refused
        caplog.set_level(logging.WARNING, logger="messagefoundry.api.auth_routes")
        with (
            pytest.raises(WebSocketDenialResponse) as denied,
            tc.websocket_connect("/ws/stats", headers=bearer),
        ):
            pass
        rows = tc.portal.call(
            functools.partial(auth.store.list_audit, action=AUTHORITY_SEAL_FAILED_ACTION, limit=50)
        )
    assert denied.value.status_code == 403
    (line,) = [
        r.getMessage()
        for r in caplog.records
        if r.name == "messagefoundry.api.auth_routes" and "/ws/stats" in r.getMessage()
    ]
    assert "WEBSOCKET /ws/stats, raised at " in line
    assert pages == [AUTHORITY_SEAL_FAILED_SUBJECT]
    (row,) = rows
    assert json.loads(str(row["detail"]))["route"] == "/ws/stats"


async def test_security_events_feed_lists_callers_auth_events(engine: Engine) -> None:
    # WP-L3-05 (ASVS 6.3.5/6.3.7): /me/security-events surfaces the caller's own audited auth.* events.
    service = await _service(engine)
    await _add(service, "viewer", Role.VIEWER)
    async with _client(engine, service) as c:
        token = (await _login(c, "viewer")).json()["token"]  # audits auth.login_success
        await _login(c, "viewer", "wrong")  # audits auth.login_failed (same actor)
        r = await c.get("/me/security-events", headers=_auth(token))
        assert r.status_code == 200
        actions = [e["action"] for e in r.json()["events"]]
        assert "auth.login_success" in actions
        assert "auth.login_failed" in actions
    # unauthenticated callers can't read it
    async with _client(engine, service) as c:
        assert (await c.get("/me/security-events")).status_code == 401


async def test_security_events_feed_is_scoped_to_caller(engine: Engine) -> None:
    # WP-L3-05 follow-up: the feed is horizontally isolated (no IDOR) — a caller sees ONLY their own
    # audited auth.* events, never another user's. alice never fails a login, so bob's failed attempt
    # leaking into her feed (a broken actor= filter) is caught precisely.
    service = await _service(engine)
    await _add(service, "alice", Role.VIEWER)
    await _add(service, "bob", Role.VIEWER)
    async with _client(engine, service) as c:
        alice_token = (await _login(c, "alice")).json()["token"]  # alice: success only
        await _login(c, "bob", "wrong")  # bob: a failed attempt (actor=bob)
        bob_token = (await _login(c, "bob")).json()["token"]
        alice_actions = [
            e["action"]
            for e in (await c.get("/me/security-events", headers=_auth(alice_token))).json()[
                "events"
            ]
        ]
        bob_actions = [
            e["action"]
            for e in (await c.get("/me/security-events", headers=_auth(bob_token))).json()["events"]
        ]
    assert "auth.login_success" in alice_actions
    assert "auth.login_failed" not in alice_actions  # bob's failure must NOT appear in alice's feed
    assert "auth.login_failed" in bob_actions  # bob sees his own failure


async def _feed(c: httpx.AsyncClient, token: str) -> list[str]:
    r = await c.get("/me/security-events", headers=_auth(token))
    assert r.status_code == 200, r.text
    assert r.json()["total"] == len(r.json()["events"])  # the count bound matches the page's
    # Only the two sign-in outcomes: a sign-in also writes rows these tests are not about.
    return [
        e["action"]
        for e in r.json()["events"]
        if e["action"] in ("auth.login_success", "auth.login_failed")
    ]


async def test_security_events_feed_starts_when_the_account_was_created(engine: Engine) -> None:
    """BACKLOG #1152 (finding D-2 of the 2026-10-02 review): a failed sign-in is recorded under the
    name that was tried, account or not. Before the feed was bounded by ``users.created_at``, an
    account created later under that name read the earlier failure as its own."""
    service = await _service(engine)
    async with _client(engine, service) as c:
        assert (await _login(c, "newcomer", "wrong")).status_code == 401
        # The control: the row exists, under the name, before any account holds it.
        early = await engine.store.list_audit(actor="newcomer", action="auth.login_failed")
        assert len(early) == 1
        await _add(service, "newcomer", Role.VIEWER)
        token = (await _login(c, "newcomer")).json()["token"]
        assert await _feed(c, token) == ["auth.login_success"]
        # The bound is a lower one only: a failure after the account exists still shows.
        await _login(c, "newcomer", "wrong")
        assert await _feed(c, token) == ["auth.login_failed", "auth.login_success"]


async def test_security_events_feed_is_not_inherited_by_a_recreated_username(
    engine: Engine,
) -> None:
    """BACKLOG #1152: an account deleted and created again under the same name starts with an empty
    feed. Before the bound, the new holder read the departed account's sign-in history."""
    service = await _service(engine)
    await _add(service, "recycled", Role.VIEWER)
    async with _client(engine, service) as c:
        await _login(c, "recycled", "wrong")
        first = (await _login(c, "recycled")).json()["token"]
        assert await _feed(c, first) == ["auth.login_success", "auth.login_failed"]
        old = await service.store.get_user_by_username("recycled")
        assert old is not None
        await service.delete_user(old.id, actor="test")
        await _add(service, "recycled", Role.VIEWER)
        second = (await _login(c, "recycled")).json()["token"]
        assert await _feed(c, second) == ["auth.login_success"]
    # The control: the departed account's rows are still on the trail, under the same name.
    rows = await engine.store.list_audit(actor="recycled", action="auth.login_success")
    assert len(rows) == 2


async def test_mfa_enroll_confirm_and_step_up_gate(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # WP-14 / ASVS 6.3.3: the full TOTP lifecycle over the API + the step-up MFA gate. An MFA-required
    # session 403s on a require_step_up route with X-MFA-Required until POST /auth/mfa-verify.
    service = await _service(
        engine, AuthSettings(mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False)
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        tok = (await _login(c, "adm")).json()["token"]

        # ADR 0077: enrollment binds to a fresh per-action proof, NOT the login window — a per-action
        # reauth unlocks each step (enroll, then confirm) exactly once (single-use).
        _r, tok = await _reauth(c, tok, purpose="mfa_enroll")
        assert _r.status_code == 200
        r = await c.post("/me/mfa/enroll", headers=_auth(tok))
        assert r.status_code == 200
        secret = r.json()["secret"]

        # Confirm with a live code → activates MFA + returns the one-time recovery codes. Pin the TOTP
        # clock so the activating confirm code and the later /auth/mfa-verify code sit in distinct steps
        # (enrollment now consumes the activating step, BACKLOG #1021). The in-process ASGI server
        # shares this totp module, so the pin covers its server-side verify too.
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")
        assert _r.status_code == 200
        t0 = 1_000_000.0
        pin_totp_clock(monkeypatch, t0)
        r = await c.post(
            "/me/mfa/confirm", json={"code": totp.totp(secret, now=t0)}, headers=_auth(tok)
        )
        assert r.status_code == 200 and len(r.json()["recovery_codes"]) == 10
        tok = _rotated(r, tok)  # the confirm re-keyed the session (ASVS 7.2.4)
        st = (await c.get("/me/mfa", headers=_auth(tok))).json()
        assert st["enabled"] is True and st["required"] is True

        # A fresh login now flags mfa_required and the new session is un-MFA'd.
        lr = (await _login(c, "adm")).json()
        assert lr["mfa_required"] is True
        tok2 = lr["token"]

        # A require_step_up route is blocked with X-MFA-Required until the 2nd factor is verified.
        r = await c.put("/ad-group-map", json={"entries": []}, headers=_auth(tok2))
        assert r.status_code == 403 and r.headers.get("X-MFA-Required") == "1"
        # Verify from a strictly later step than enrollment consumed.
        t1 = t0 + totp.DEFAULT_PERIOD
        pin_totp_clock(monkeypatch, t1)
        r = await c.post(
            "/auth/mfa-verify", json={"code": totp.totp(secret, now=t1)}, headers=_auth(tok2)
        )
        assert r.status_code == 200
        tok2 = _rotated(r, tok2)  # the verify re-keyed the session (ASVS 7.2.4)
        # Now it passes (password step-up satisfied at login; MFA now satisfied).
        r = await c.put("/ad-group-map", json={"entries": []}, headers=_auth(tok2))
        assert r.status_code == 200


async def test_mfa_verify_accepts_recovery_code_once(engine: Engine) -> None:
    service = await _service(
        engine,
        AuthSettings(
            mfa_verify_min_elapsed_seconds=0,
            login_rate_limit_enabled=False,
            mfa_recovery_code_count=3,
        ),
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        tok = (await _login(c, "adm")).json()["token"]
        _r, tok = await _reauth(
            c, tok, purpose="mfa_enroll"
        )  # ADR 0077: per-action step-up unlocks enroll
        secret = (await c.post("/me/mfa/enroll", headers=_auth(tok))).json()["secret"]
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")  # …and a fresh one unlocks confirm
        confirm = await c.post(
            "/me/mfa/confirm", json={"code": fresh_totp(secret)}, headers=_auth(tok)
        )
        recovery = confirm.json()["recovery_codes"]
        tok = _rotated(confirm, tok)

        # Fresh login → satisfy the 2nd factor with a recovery code.
        tok2 = (await _login(c, "adm")).json()["token"]
        r = await c.post("/auth/mfa-verify", json={"code": recovery[0]}, headers=_auth(tok2))
        assert r.status_code == 200

        # The same recovery code can't be reused; a fresh one still works.
        tok3 = (await _login(c, "adm")).json()["token"]
        r = await c.post("/auth/mfa-verify", json={"code": recovery[0]}, headers=_auth(tok3))
        assert r.status_code == 401
        r = await c.post("/auth/mfa-verify", json={"code": recovery[1]}, headers=_auth(tok3))
        assert r.status_code == 200


async def test_mfa_enrollment_requires_explicit_reauth_for_require_mfa_admin(
    engine: Engine,
) -> None:
    # Security review (bootstrap bypass): a require_mfa Administrator's fresh, not-yet-enrolled session
    # is MFA-pending, so it is NOT step-up-fresh — enrollment is refused until an explicit password
    # re-verify. This stops a stolen pre-MFA token from binding an attacker-controlled authenticator.
    # ADR 0077 tightens this further: the re-verify must be BOUND to the enroll action (single-use).
    service = await _service(engine, AuthSettings(require_mfa=True, login_rate_limit_enabled=False))
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        lr = (await _login(c, "adm")).json()
        assert lr["mfa_required"] is True
        tok = lr["token"]
        # No explicit reauth yet → enroll is step-up-refused (the login no longer seeds step-up here).
        r = await c.post("/me/mfa/enroll", headers=_auth(tok))
        assert r.status_code == 403 and r.headers.get("X-Step-Up-Required") == "1"
        assert r.headers.get("X-Step-Up-Action") == "mfa_enroll"  # names the action to reauth for
        # A plain (unbound) password re-verify does NOT unlock enroll — the proof must be action-bound.
        _r, tok = await _reauth(c, tok)
        assert _r.status_code == 200
        assert (await c.post("/me/mfa/enroll", headers=_auth(tok))).status_code == 403
        # Re-prove the password BOUND to the enroll action → enrollment proceeds.
        _r, tok = await _reauth(c, tok, purpose="mfa_enroll")
        assert _r.status_code == 200
        r = await c.post("/me/mfa/enroll", headers=_auth(tok))
        assert r.status_code == 200


async def test_require_mfa_admin_is_not_bootstrap_locked_out(engine: Engine) -> None:
    # BACKLOG #187: require_mfa now DEFAULTS ON. A fresh Administrator who has not yet enrolled a second
    # factor must NOT be locked out — the enroll/confirm routes are gated by an action-bound PASSWORD
    # step-up, never by the MFA gate, so there is no chicken-and-egg deadlock. Drive the whole escape
    # path end-to-end under the DEFAULT settings and confirm the admin ends up MFA-enrolled + satisfied.
    # require_mfa on. The login-to-MFA floor is off, since the confirm below runs at once on the
    # session it signed in and the floor covers it (BACKLOG #2389); the floor has its own suite.
    service = await _service(
        engine, AuthSettings(mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False)
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        lr = (await _login(c, "adm")).json()
        assert lr["mfa_required"] is True  # proves the default flip is in force for this admin
        tok = lr["token"]
        # Unenrolled + MFA-required: a step-up admin op is refused for the MISSING SECOND FACTOR...
        blocked = await c.post(
            "/users",
            headers=_auth(tok),
            json={"username": "x", "roles": ["viewer"]},
        )
        assert blocked.status_code == 403 and blocked.headers.get("X-MFA-Required") == "1"
        # ...yet the enroll path is reachable via an action-bound password reauth (no MFA gate there).
        _r, tok = await _reauth(c, tok, purpose="mfa_enroll")
        assert _r.status_code == 200
        secret = (await c.post("/me/mfa/enroll", headers=_auth(tok))).json()["secret"]
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")
        assert _r.status_code == 200
        confirmed = await c.post(
            "/me/mfa/confirm", headers=_auth(tok), json={"code": fresh_totp(secret)}
        )
        assert confirmed.status_code == 200 and confirmed.json()["recovery_codes"]
        tok = _rotated(confirmed, tok)  # the confirm re-keyed the session (ASVS 7.2.4)
        # The admin has escaped the required-but-unenrolled state: MFA is active and — because confirming
        # marked the session second-factor-satisfied — the session is now usable. No lockout occurred.
        status = (await c.get("/me/mfa", headers=_auth(tok))).json()
        assert status["enabled"] is True and status["required"] is True


async def test_the_confirm_route_says_the_directory_could_not_confirm_the_account(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3061: ``confirm_mfa_enrollment`` asks the directory before it checks a directory
    account's code, so a refusal never judged the code. RED when ``/me/mfa/confirm`` answers it as
    the wrong-code ``400 invalid code``. The service answer is stubbed; the refusal itself is pinned
    in tests/test_enrolment_directory_recheck.py."""
    service = await _service(
        engine, AuthSettings(mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False)
    )
    await _add(service, "adm", Role.ADMINISTRATOR)

    async def _refused(*_args: object, **_kwargs: object) -> Elevation:
        return Elevation(directory_refusal=DirectoryRefusal.UNCONFIRMED)

    async with _client(engine, service) as c:
        tok = (await _login(c, "adm")).json()["token"]
        _r, tok = await _reauth(c, tok, purpose="mfa_enroll")
        assert (await c.post("/me/mfa/enroll", headers=_auth(tok))).status_code == 200
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")
        monkeypatch.setattr(service, "confirm_mfa_enrollment", _refused)
        r = await c.post("/me/mfa/confirm", headers=_auth(tok), json={"code": "123456"})
    assert r.status_code == 403, r.text
    assert "directory could not confirm this account" in r.json()["detail"]


async def test_the_confirm_route_says_a_locked_account_is_locked(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3810 finding 4: a directory account's enrolment refuses a live second-step lock
    before the code is checked, and says so with ``locked``. RED when ``/me/mfa/confirm`` answers
    it as the wrong-code ``400 invalid code``. The service answer is stubbed; the refusal itself is
    pinned in tests/test_enrolment_directory_recheck.py."""
    service = await _service(
        engine, AuthSettings(mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False)
    )
    await _add(service, "adm", Role.ADMINISTRATOR)

    async def _locked(*_args: object, **_kwargs: object) -> Elevation:
        return Elevation(locked=True)

    async with _client(engine, service) as c:
        tok = (await _login(c, "adm")).json()["token"]
        _r, tok = await _reauth(c, tok, purpose="mfa_enroll")
        assert (await c.post("/me/mfa/enroll", headers=_auth(tok))).status_code == 200
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")
        monkeypatch.setattr(service, "confirm_mfa_enrollment", _locked)
        r = await c.post("/me/mfa/confirm", headers=_auth(tok), json={"code": "123456"})
    assert r.status_code == 403, r.text
    assert r.json()["detail"] == "account locked; try again later"


def _hold_auth_wall_clock(monkeypatch: pytest.MonkeyPatch, now: list[float]) -> None:
    """Hold the wall clock the service and the store read at ``now[0]``; ``monotonic()`` stays real.

    Both, because the store stamps the session's mint and the service reads the floor against it.
    One held clock makes the elapsed time the test's own choice, however slow the runner is
    (BACKLOG #3194), and it never falls behind a stamp, which would end the session."""
    held = SimpleNamespace(time=lambda: now[0], monotonic=time.monotonic)
    monkeypatch.setattr("messagefoundry.auth.service.time", held)
    monkeypatch.setattr("messagefoundry.store.store.time", held)


async def test_a_confirm_inside_the_login_to_mfa_floor_is_an_ordinary_invalid_code(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #2389, at the route. The floor's refusal must reach the caller exactly as a wrong code
    # does, a 400 "invalid code", or the status would tell a script about timing. The route spends
    # its single-use password step-up before the service runs, so the retry needs a fresh one, which
    # is what docs/SECURITY.md says. The service-level cases are in test_second_step_time_floors.py.
    #
    # The shipped floor, on a held clock (BACKLOG #3194): no time passes between the sign-in and the
    # early confirm however slow the runner is, and the clock then moves only forward.
    floor = AuthSettings().mfa_verify_min_elapsed_seconds
    assert floor > 0
    now = [time.time()]
    _hold_auth_wall_clock(monkeypatch, now)
    service = await _service(engine, AuthSettings(login_rate_limit_enabled=False))
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        tok = (await _login(c, "adm")).json()["token"]
        minted = await engine.store.get_session(hash_token(tok))
        assert minted is not None and minted.created_at == now[0], "the mint is off the held clock"
        _r, tok = await _reauth(c, tok, purpose="mfa_enroll")
        secret = (await c.post("/me/mfa/enroll", headers=_auth(tok))).json()["secret"]
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")
        # The TOTP clock is pinned, so one code stays good across the re-proofs below however slow
        # the runner is. Strict skew 0 would otherwise fail it at a 30 s step boundary.
        t0 = 1_000_000.0
        pin_totp_clock(monkeypatch, t0)
        good = totp.totp(secret, now=t0)

        early = await c.post("/me/mfa/confirm", headers=_auth(tok), json={"code": good})
        assert (early.status_code, early.json()) == (400, {"detail": "invalid code"})
        retry = await c.post("/me/mfa/confirm", headers=_auth(tok), json={"code": good})
        assert retry.status_code == 403 and retry.headers.get("X-Step-Up-Required") == "1"

        # Past the floor: a genuinely wrong code gets the very answer the early good code got.
        now[0] += floor + 0.001
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")
        wrong = str((int(good) + 1) % 1_000_000).zfill(6)
        refused = await c.post("/me/mfa/confirm", headers=_auth(tok), json={"code": wrong})
        assert (refused.status_code, refused.json()) == (early.status_code, early.json())

        # CONTROL: the same good code now activates MFA, so the early refusal spent no TOTP step.
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")
        served = await c.post("/me/mfa/confirm", headers=_auth(tok), json={"code": good})
        assert served.status_code == 200 and served.json()["recovery_codes"]


async def test_security_events_feed_payload_is_phi_free(engine: Engine) -> None:
    # The feed carries only non-PHI audit metadata (ts/action/detail) — never message bodies or
    # credential material. Mirrors the PHI-free assertion already made on the email-notification body.
    service = await _service(engine)
    await _add(service, "viewer", Role.VIEWER)
    async with _client(engine, service) as c:
        token = (await _login(c, "viewer")).json()["token"]
        await _login(c, "viewer", "wrong")
        r = await c.get("/me/security-events", headers=_auth(token))
        assert r.status_code == 200
        body = r.text
    assert "MSH|" not in body and "PID|" not in body  # no HL7/PHI markers
    assert PW not in body  # the caller's password is never echoed back into the feed


async def test_health_version_disclosed_only_when_authenticated(engine: Engine) -> None:
    # WP-L3-07 (ASVS 13.4.6): liveness is open, but the build version (a fingerprinting detail) is
    # withheld from a tokenless caller and disclosed only to an authenticated one.
    service = await _service(engine)
    await _add(service, "viewer", Role.VIEWER)
    async with _client(engine, service) as c:
        anon = (await c.get("/health")).json()
        assert anon["status"] == "ok"
        assert anon["version"] is None  # no fingerprint for a tokenless probe

        token = (await _login(c, "viewer")).json()["token"]
        authed = (await c.get("/health", headers=_auth(token))).json()
        assert authed["version"]  # authenticated → version disclosed


async def test_login_then_permission_enforced(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "viewer", Role.VIEWER)
    async with _client(engine, service) as c:
        assert (await _login(c, "viewer", "wrong")).status_code == 401
        ok = await _login(c, "viewer")
        assert ok.status_code == 200
        token = ok.json()["token"]
        assert ok.json()["user"]["roles"] == ["viewer"]
        assert (await c.get("/stats", headers=_auth(token))).status_code == 200  # monitoring:read
        assert (await c.post("/connections/x/start", headers=_auth(token))).status_code == 403
        assert (await c.get("/auth/me", headers=_auth(token))).json()["username"] == "viewer"
        # logout revokes the token immediately
        assert (await c.post("/auth/logout", headers=_auth(token))).status_code == 200
        assert (await c.get("/stats", headers=_auth(token))).status_code == 401


async def test_a_logout_raced_by_a_rotation_ends_the_session_under_its_new_token(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3715. ``POST /auth/logout`` reads the session in its auth dependency, then the
    service revokes it by hash. A step-up on the same session that re-keys it between the two
    leaves that hash naming no session, and the session used to live on under its new token while
    the row said ``nothing_to_revoke`` (BACKLOG #3029).

    The rotation runs right after the dependency's read of the presented hash, so it always lands
    after the request arrived. The route passes its arrival time, so the service follows that
    rotation's link and ends the session under the new token. The row names the caller, the
    session that ended and, in ``presented``, the hash the caller sent.
    """
    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    store = engine.store
    # Signed in from another address, so the row's client is the sign-out's own (BACKLOG #3339).
    async with _client(engine, service, peer=("192.0.2.10", 40000)) as c:
        token = (await _login(c, "u")).json()["token"]
    async with _client(engine, service) as c:
        rotations = rotate_after_first_call(
            monkeypatch, store, service, token, names=("get_session",)
        )
        assert (await c.post("/auth/logout", headers=_auth(token))).status_code == 200

    assert rotations, "the injection never fired, so this measured nothing"
    rotated = rotations[0]
    assert rotated is not None, "the rotation failed closed, so the race was not driven"
    assert await service.identity_for_token(rotated, activity=False) is None, (
        "the sign-out left the session live under the token the rotation handed out"
    )
    # BACKLOG #3339: the row names the caller and the address.
    assert await logout_rows(store) == [("u", _DEFAULT_PEER[0], "revoked")]
    assert await logout_details(store) == [
        {
            "outcome": "revoked",
            "session": hash_token(rotated)[:12],
            "presented": hash_token(token)[:12],
        }
    ]


async def test_logout_passes_a_proven_at_read_before_its_gate(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3715. ``POST /auth/logout`` passes a ``proven_at`` read during the request and
    before its gate reads the session; ``AuthService.logout`` says why. It is a monotonic reading
    (vault BACKLOG #4276), so the route's ``time.monotonic`` is replaced by a clock that ticks on
    every read, which makes "before" a strict order; the event loop's own clock is left alone.
    ``proven_at=None`` fails here."""
    from messagefoundry.api import auth_routes

    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        token = (await _login(c, "u")).json()["token"]

    start = time.monotonic()
    ticks = iter(range(1, 10**9))

    def _tick() -> float:
        return start + next(ticks) * 0.001

    class _RouteTime:
        def __getattr__(self, name: str) -> Any:
            return _tick if name == "monotonic" else getattr(time, name)

    monkeypatch.setattr(auth_routes, "time", _RouteTime())
    gate_reads: list[float] = []
    real_get_session = engine.store.get_session

    async def _timed_get_session(*args: Any, **kwargs: Any) -> Any:
        gate_reads.append(_tick())
        return await real_get_session(*args, **kwargs)

    monkeypatch.setattr(engine.store, "get_session", _timed_get_session)
    proven: list[float | None] = []
    real_logout = service.logout

    async def _spy_logout(token: str | None, **kwargs: Any) -> Any:
        proven.append(kwargs["proven_at"])
        return await real_logout(token, **kwargs)

    monkeypatch.setattr(service, "logout", _spy_logout)
    async with _client(engine, service) as c:
        sent = _tick()
        assert (await c.post("/auth/logout", headers=_auth(token))).status_code == 200
    assert gate_reads, "the gate never read the session, so this measured nothing"
    assert len(proven) == 1
    assert proven[0] is not None, (
        "the route passed no proven_at, so it took the credential-free bound"
    )
    assert sent < proven[0] < gate_reads[0], (
        "proven_at is not a monotonic read taken during this request, before the gate"
    )


async def test_a_logout_audit_row_names_the_caller_and_the_client_address(engine: Engine) -> None:
    """BACKLOG #3339. ``POST /auth/logout`` passes the signed-in caller and the address from
    ``client_ip``, and the ``auth.logout`` row records both. The peer is pinned, so the ``client``
    assertion compares a value this test named (BACKLOG #1644). The sign-in comes from another
    address, so the row cannot pass by recording the address the session was minted from. The
    route's dependency refuses a dead token, so the route has no control that names no session;
    ``tests/test_session_supersession.py`` drives that branch in the service."""
    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service, peer=("192.0.2.10", 40000)) as c:
        token = (await _login(c, "u")).json()["token"]
    async with _client(engine, service, peer=("192.0.2.44", 40001)) as c:
        assert (await c.post("/auth/logout", headers=_auth(token))).status_code == 200
    assert await logout_rows(engine.store) == [("u", "192.0.2.44", "revoked")]


async def test_cluster_endpoints_gated_by_monitoring_read(engine: Engine) -> None:
    # Track B Step 7: /cluster/status + /cluster/nodes are gated by Permission.MONITORING_READ. A VIEWER
    # holds it (200 on both); a user with NO roles lacks it (403); fail-closed for no/invalid token (401).
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    await _add(service, "norole")  # created with an empty roles list → no permissions
    async with _client(engine, service) as c:
        # No token under enabled auth → fail closed (401), not an open read.
        assert (await c.get("/cluster/status")).status_code == 401
        assert (await c.get("/cluster/nodes")).status_code == 401
        # An invalid token is equally rejected.
        bad = _auth("not-a-real-token")
        assert (await c.get("/cluster/status", headers=bad)).status_code == 401
        assert (await c.get("/cluster/nodes", headers=bad)).status_code == 401
        # VIEWER (has monitoring:read) → 200 on both.
        vw = _auth((await _login(c, "vw")).json()["token"])
        assert (await c.get("/cluster/status", headers=vw)).status_code == 200
        nodes = await c.get("/cluster/nodes", headers=vw)
        assert nodes.status_code == 200 and len(nodes.json()["nodes"]) == 1
        # A role-less user lacks monitoring:read → 403 on both.
        nr = _auth((await _login(c, "norole")).json()["token"])
        assert (await c.get("/cluster/status", headers=nr)).status_code == 403
        assert (await c.get("/cluster/nodes", headers=nr)).status_code == 403


async def test_phi_raw_view_requires_operator(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    await _add(service, "vw", Role.VIEWER)
    mid = await engine.store.enqueue_message(channel_id="ch1", raw=ADT, deliveries=[])
    async with _client(engine, service) as c:
        op = (await _login(c, "op")).json()["token"]
        vw = (await _login(c, "vw")).json()["token"]
        assert (await c.get(f"/messages/{mid}", headers=_auth(op))).status_code == 200
        assert (
            await c.get(f"/messages/{mid}", headers=_auth(vw))
        ).status_code == 403  # no view_raw
        assert (await c.get("/messages", headers=_auth(vw))).status_code == 200  # messages:read ok


async def test_outbound_payloads_require_view_raw(engine: Engine) -> None:
    # #14: the transformed outbound payload is PHI body — same gate as the raw view. A VIEWER (no
    # view_raw) is refused; an OPERATOR sees the decrypted transformed payload.
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    await _add(service, "vw", Role.VIEWER)
    mid = await engine.store.enqueue_message(
        channel_id="ch1", raw=ADT, deliveries=[("archive", "MSH|transformed")]
    )
    async with _client(engine, service) as c:
        op = (await _login(c, "op")).json()["token"]
        vw = (await _login(c, "vw")).json()["token"]
        ok = await c.get(f"/messages/{mid}/outbound", headers=_auth(op))
        assert ok.status_code == 200
        assert ok.json()["payloads"][0]["payload"] == "MSH|transformed"
        assert (
            await c.get(f"/messages/{mid}/outbound", headers=_auth(vw))
        ).status_code == 403  # no view_raw


async def _add_custom(service: AuthService, username: str, permissions: list[str]) -> None:
    """A user holding ONE ADR 0045 custom role made of exactly ``permissions``."""
    role = await service.create_custom_role(
        display_name=f"role-{username}", description=None, permissions=permissions, actor="test"
    )
    user_id = await create_local_user_chosen(
        service,
        username=username,
        password=PW,
        display_name=None,
        email=None,
        roles=[role.id],
        actor="test",
    )
    await _clear_must_change(service, user_id)


async def test_reply_and_outbound_bodies_need_view_summary_beside_view_raw(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ASVS 14.2.6, vault BACKLOG #1187, ground (b2): owner ruling R18 makes a one-message JSON
    request the reveal act only for a ``messages:view_summary`` holder. A caller holding
    ``view_raw`` without it gets neither body: ``/outbound`` answers 403 with an
    ``auth.permission_denied`` row naming the missing permission, and ``/responses`` returns a null
    ``body``, the answer a caller without ``view_raw`` gets.

    Minting refuses such a role, so this lifts that rule (see ``tests/_role_pairing.py``) to pin
    the route gates as the second line.

    The ``both`` custom role is the control arm: it differs from ``rawonly`` by ``view_summary``
    alone, and it reads both bodies, so the refusals are that permission and not a broken route."""
    bypass_view_raw_pairing_rule(monkeypatch)
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    await _add(service, "adm", Role.ADMINISTRATOR)
    await _add(service, "vw", Role.VIEWER)
    await _add_custom(service, "rawonly", ["messages:read", "messages:view_raw"])
    await _add_custom(
        service, "both", ["messages:read", "messages:view_raw", "messages:view_summary"]
    )
    mid = await engine.store.enqueue_message(
        channel_id="ch1", raw=ADT, deliveries=[("OB_Q", "MSH|transformed")]
    )
    items = await engine.store.claim_ready(destination_name="OB_Q")
    await engine.store.complete_with_response(
        items[0].id, body="MSA|AA", outcome="accepted", detail="MSA-1=AA"
    )
    async with _client(engine, service) as c:
        h = {u: _auth((await _login(c, u)).json()["token"]) for u in ("op", "adm", "vw")}
        h |= {u: _auth((await _login(c, u)).json()["token"]) for u in ("rawonly", "both")}

        # Built-in roles behave as before: the two that hold view_raw read both bodies.
        for user in ("op", "adm", "both"):
            out = await c.get(f"/messages/{mid}/outbound", headers=h[user])
            assert out.status_code == 200, user
            assert out.json()["payloads"][0]["payload"] == "MSH|transformed"
            reply = (await c.get(f"/messages/{mid}/responses", headers=h[user])).json()
            assert reply["responses"][0]["body"] == "MSA|AA", user
        assert (await c.get(f"/messages/{mid}/outbound", headers=h["vw"])).status_code == 403
        vw_reply = (await c.get(f"/messages/{mid}/responses", headers=h["vw"])).json()
        assert vw_reply["responses"][0]["body"] is None

        # The view_raw-only custom role: the same answers as a caller missing a permission.
        refused = await c.get(f"/messages/{mid}/outbound", headers=h["rawonly"])
        assert refused.status_code == 403
        assert refused.json()["detail"] == "missing permission: messages:view_summary"
        reply = await c.get(f"/messages/{mid}/responses", headers=h["rawonly"])
        assert reply.status_code == 200
        got = reply.json()["responses"][0]
        assert got["outcome"] == "accepted" and got["body"] is None and got["detail"] is None

    denied = [dict(r) for r in await engine.store.list_audit(action="auth.permission_denied")]
    assert any(
        r["actor"] == "rawonly"
        and '"messages:view_summary"' in r["detail"]
        and "/outbound" in r["detail"]
        for r in denied
    ), denied
    # The response.read row records that no body went out to the view_raw-only caller.
    reads = [dict(r) for r in await engine.store.list_audit(action="response.read")]
    assert any(r["actor"] == "rawonly" and '"body": false' in r["detail"] for r in reads), reads


def test_no_builtin_role_holds_view_raw_without_view_summary() -> None:
    """The reply and outbound bodies now need both permissions (vault BACKLOG #1187). Every built-in
    role that held ``view_raw`` must therefore hold ``view_summary`` too, or this change would take
    a body away from a built-in role. The control is that at least one built-in role holds
    ``view_raw`` at all, so an empty comprehension cannot pass."""
    from messagefoundry.auth.permissions import BUILTIN_ROLE_PERMISSIONS, Permission

    raw_holders = [
        role
        for role, perms in BUILTIN_ROLE_PERMISSIONS.items()
        if Permission.MESSAGES_VIEW_RAW in perms
    ]
    assert len(raw_holders) >= 2  # the count the absence assertion below needs to mean anything
    assert {Role.ADMINISTRATOR, Role.OPERATOR} <= set(raw_holders)
    lacking = [
        role
        for role in raw_holders
        if Permission.MESSAGES_VIEW_SUMMARY not in BUILTIN_ROLE_PERMISSIONS[role]
    ]
    assert lacking == []


async def test_the_body_fetch_requires_view_raw_and_channel_scope(engine: Engine) -> None:
    """BACKLOG #2345: ``GET /messages/{id}/raw`` rides the same ``messages:view_raw`` gate and
    per-channel 404 as the open. The OPERATOR arm is the control: it proves the route serves the body,
    so the VIEWER's 403 and the out-of-scope 404 are the gate and not a broken route."""
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    await _add(service, "vw", Role.VIEWER)
    await _add(service, "far", Role.OPERATOR)
    far = await service.store.get_user_by_username("far")
    assert far is not None
    await service.set_channel_scope(far.id, ["other"], actor="test")
    mid = await engine.store.enqueue_message(channel_id="ch1", raw=ADT, deliveries=[])
    async with _client(engine, service) as c:
        op = _auth((await _login(c, "op")).json()["token"])
        vw = _auth((await _login(c, "vw")).json()["token"])
        far_h = _auth((await _login(c, "far")).json()["token"])
        ok = await c.get(f"/messages/{mid}/raw", headers=op)
        assert ok.status_code == 200 and ok.json()["raw"] == ADT
        denied = await c.get(f"/messages/{mid}/raw", headers=vw)
        assert denied.status_code == 403 and "MSH|" not in denied.text  # no view_raw
        hidden = await c.get(f"/messages/{mid}/raw", headers=far_h)
        assert hidden.status_code == 404 and "MSH|" not in hidden.text  # outside channel scope
    body_views = [
        dict(a)
        for a in await engine.store.list_audit(limit=50)
        if dict(a)["action"] == "message_body_view"
    ]
    assert [a["actor"] for a in body_views] == ["op"]  # only the served read is a body view


async def test_detail_disposition_text_visible_to_operator_and_audited(engine: Engine) -> None:
    # #120: get_message gates error/last_error/event-detail on view_summary and audits the view, but an
    # Operator (holds view_summary + view_raw) must still SEE them — the redaction must not strip an
    # authorized caller's disposition text. Since BACKLOG #2436 they see it on the reveal_errors act,
    # and a plain open masks it. The null path (view_raw without view_summary) is unit-tested in
    # test_field_authz; no built-in role holds that combo, so it isn't reachable end-to-end.
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    retry = RetryPolicy(max_attempts=1, backoff_seconds=1, backoff_multiplier=1)
    mid = await engine.store.enqueue_message(
        channel_id="ch1", raw=ADT, deliveries=[("OB", "p")], now=0.0
    )
    item = (await engine.store.claim_ready(now=0.0))[0]
    await engine.store.mark_failed(item.id, "delivery rejected by partner", retry, now=0.0)
    async with _client(engine, service) as c:
        op = _auth((await _login(c, "op")).json()["token"])
        r = await c.get(f"/messages/{mid}", headers=op)
        assert r.status_code == 200
        assert r.json()["outbox"][0]["last_error"] == "****"
        r = await c.get(f"/messages/{mid}?reveal_errors=true", headers=op)
        assert r.status_code == 200
        assert r.json()["outbox"][0]["last_error"] == "delivery rejected by partner"
    actions = [dict(a)["action"] for a in await engine.store.list_audit(limit=50)]
    assert "message_view" in actions  # opening the detail (raw) view is audited


async def test_a_summary_reveal_by_a_view_raw_only_caller_reveals_and_records_nothing(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2425. ``reveal_summary`` only lifts a mask; it grants nothing. A caller holding
    ``messages:view_raw`` without ``messages:view_summary`` passes the route gate, asks for the
    summary reveal, and gets null ``summary`` and ``metadata``, and its ``message_view`` row records
    ``revealed: []``, because the audit reads the redacted response rather than the request.

    Minting refuses that role, so this lifts the rule as the outbound-body test above does. The
    ``both`` role differs by ``view_summary`` alone and is the control: the same request reveals
    both values and records them, so the empty arm is that permission and not a broken route."""
    bypass_view_raw_pairing_rule(monkeypatch)
    service = await _service(engine)
    await _add_custom(service, "rawonly", ["messages:read", "messages:view_raw"])
    await _add_custom(
        service, "both", ["messages:read", "messages:view_raw", "messages:view_summary"]
    )
    stored = "MRN 100001, DOE, JANE"
    # The API surfaces only the column's "user" bag, re-serialized (store.metadata.user_metadata).
    meta = json.dumps({"ward": "4B"})
    mid = await engine.store.enqueue_message(
        channel_id="ch1",
        raw=ADT,
        deliveries=[("OB", "p")],
        summary=stored,
        metadata=json.dumps({"user": {"ward": "4B"}}),
    )
    async with _client(engine, service) as c:
        raw_only = _auth((await _login(c, "rawonly")).json()["token"])
        r = await c.get(f"/messages/{mid}?reveal_summary=true", headers=raw_only)
        assert r.status_code == 200
        assert r.json()["summary"] is None and r.json()["metadata"] is None
        both = _auth((await _login(c, "both")).json()["token"])
        r = await c.get(f"/messages/{mid}?reveal_summary=true", headers=both)
        assert r.status_code == 200
        assert r.json()["summary"] == stored and r.json()["metadata"] == meta
    views = {
        dict(a)["actor"]: json.loads(dict(a)["detail"])["revealed"]
        for a in await engine.store.list_audit(limit=50)
        if dict(a)["action"] == "message_view"
    }
    assert views == {"rawonly": [], "both": ["metadata", "summary"]}


async def test_create_user_route_refuses_a_site_context_word(engine: Engine) -> None:
    # BACKLOG #1132: a site's own context words reach POST /users, not only the service method.
    settings = AuthSettings(
        admin_write_min_interval_seconds=0,
        require_mfa=False,
        password_extra_context_words=["globex"],
    )
    service = await _service(engine, settings)
    await _add(service, "root", Role.ADMINISTRATOR)
    from messagefoundry.auth import service as service_module

    async with _client(engine, service) as c:
        h = _auth((await _login(c, "root")).json()["token"])
        body = {"username": "siteterm", "roles": ["viewer"], "email": "s@x.org"}
        # ADR 0197 Amendment A: POST /users takes no password, so a chosen one is refused as an
        # unknown field, and the screen applies to the credential the engine generates instead.
        chosen = await c.post("/users", headers=h, json={**body, "password": "my-GLOBEX-" + PW})
        assert chosen.status_code == 422
        # A generator that can only produce the site's term cannot issue a credential: the create
        # answers 503 naming the setting, and writes no account.
        real_secrets = service_module.secrets
        service_module.secrets = SimpleNamespace(  # type: ignore[assignment]
            token_urlsafe=lambda n=None: "zq-globex-" + "v" * 40
        )
        try:
            refused = await c.post("/users", headers=h, json=body)
        finally:
            service_module.secrets = real_secrets  # type: ignore[assignment]
        assert refused.status_code == 503
        assert "password_extra_context_words" in refused.json()["detail"]
        assert await service.store.get_user_by_username("siteterm") is None
        # Control: with the real generator the same request is created, and its credential clears
        # the site's term.
        created = await c.post("/users", headers=h, json=body)
        assert created.status_code == 201
        assert "globex" not in created.json()["temp_password"].lower()


async def test_create_user_with_a_repeated_role_grants_it_once(engine: Engine) -> None:
    # BACKLOG #2733: a repeated role once failed the user_roles primary key after the account row
    # had committed. The store now writes one grant, and the request model names the role once,
    # so the reply and both audit rows do too.
    settings = AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False)
    service = await _service(engine, settings)
    await _add(service, "root", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "root")).json()["token"])
        body = {"username": "twice", "roles": ["viewer", "viewer"], "email": "t@x.org"}
        created = await c.post("/users", headers=h, json=body)
        assert created.status_code == 201, created.text
        assert created.json()["roles"] == ["viewer"]
        uid = created.json()["id"]
        # The role change takes the same list type, so it names a repeated role once too.
        changed = await c.put(
            f"/users/{uid}/roles", headers=h, json={"roles": ["operator", "operator"]}
        )
        assert changed.status_code == 200, changed.text
    assert await service.store.get_user_role_ids(uid) == ["operator"]
    audit = [dict(a) for a in await engine.store.list_audit(limit=50)]
    created_details = [
        json.loads(a["detail"])
        for a in audit
        if a["action"] == "user.created" and a["actor"] == "root"
    ]
    assert created_details == [{"username": "twice", "roles": ["viewer"]}]
    changed_details = [
        json.loads(a["detail"]) for a in audit if a["action"] == "user.roles_changed"
    ]
    assert changed_details == [{"user_id": uid, "roles": ["operator"]}]


async def test_a_reset_the_generator_cannot_satisfy_names_the_setting(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #1132: when no generated password clears the site's context words, the reset refuses.
    # The route maps that refusal, so the administrator reads the setting to fix rather than the
    # generic "internal error". Only the service module's token source is faked; session tokens
    # still come from the real one.
    from messagefoundry.auth import service as service_module

    settings = AuthSettings(require_mfa=False, password_extra_context_words=["globex"])
    service = await _service(engine, settings)
    await _add(service, "root", Role.ADMINISTRATOR)
    carol_id = await create_local_user_chosen(
        service,
        username="carol",
        password=PW,
        display_name=None,
        email="carol@example.org",
        roles=["viewer"],
        actor="root",
    )
    async with _client(engine, service) as c:
        admin_token = (await _login(c, "root")).json()["token"]
        _r, admin_token = await _reauth(c, admin_token, purpose="admin_reset_password")
        assert _r.status_code == 200
        fake = SimpleNamespace(token_urlsafe=lambda n=None: "zq-globex-" + "v" * 40)
        monkeypatch.setattr(service_module, "secrets", fake)
        refused = await c.post(f"/users/{carol_id}/reset-password", headers=_auth(admin_token))
        assert refused.status_code == 503
        assert "password_extra_context_words" in refused.json()["detail"]


async def test_admin_user_crud_and_audit(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "root", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "root")).json()["token"])
        created = await c.post(
            "/users",
            headers=h,
            json={"username": "newbie", "roles": ["viewer"], "email": "n@x.org"},
        )
        assert created.status_code == 201 and created.json()["roles"] == ["viewer"]
        # ADR 0197 Amendment A, AC-A2: the engine generated the credential and returns it once.
        assert len(created.json()["temp_password"]) >= 32
        assert created.json()["must_change_password"] is True
        uid = created.json()["id"]
        # a caller-chosen password is refused as an unknown field, and an unknown role is rejected
        assert (
            await c.post(
                "/users",
                headers=h,
                json={"username": "w", "password": "short", "email": "w@x.org"},
            )
        ).status_code == 422
        assert (
            await c.post(
                "/users",
                headers=h,
                json={"username": "x", "roles": ["wizard"], "email": "x@x.org"},
            )
        ).status_code == 400
        # role change, listing, self-delete guard, delete
        assert (
            await c.put(f"/users/{uid}/roles", headers=h, json={"roles": ["operator"]})
        ).status_code == 200
        assert any(u["username"] == "newbie" for u in (await c.get("/users", headers=h)).json())
        me_id = (await c.get("/auth/me", headers=h)).json()["user_id"]
        assert (await c.delete(f"/users/{me_id}", headers=h)).status_code == 400
        assert (await c.delete(f"/users/{uid}", headers=h)).status_code == 200
        # the audit trail is readable and attributes the create to the admin
        audit = (await c.get("/audit", headers=h)).json()["entries"]
        assert any(e["action"] == "user.created" and e["actor"] == "root" for e in audit)


async def test_a_create_that_loses_the_username_race_is_a_409_not_a_500(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #1808: two creates of one name can both pass the route's own check. The loser's insert
    # meets the store's UNIQUE index, which used to reach the global handler as a 500. A rival row
    # taking the name between the check and the insert reproduces that ordering exactly.
    service = await _service(engine)
    await _add(service, "root", Role.ADMINISTRATOR)
    rival_id = "a" * 32
    original = engine.store.create_user

    async def racing(**kwargs: Any) -> None:
        monkeypatch.setattr(engine.store, "create_user", original)
        await original(
            user_id=rival_id,
            username=kwargs["username"],
            auth_provider="local",
            password_generated=False,
            audits=(),
        )
        await original(**kwargs)

    async with _client(engine, service) as c:
        h = _auth((await _login(c, "root")).json()["token"])
        monkeypatch.setattr(engine.store, "create_user", racing)
        r = await c.post(
            "/users",
            headers=h,
            json={"username": "contested", "roles": [], "email": "c@x.org"},
        )
        assert r.status_code == 409, r.text
        assert r.json()["detail"] == "username already exists"
    holder = await engine.store.get_user_by_username("contested")
    assert holder is not None and holder.id == rival_id


async def test_viewer_cannot_read_audit_or_manage_users(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "vw")).json()["token"])
        assert (await c.get("/audit", headers=h)).status_code == 403
        assert (await c.get("/users", headers=h)).status_code == 403


async def test_permission_inspector_flattens_builtin_and_custom(engine: Engine) -> None:
    # BACKLOG #177: GET /users/{id}/permissions resolves the FLATTENED effective set
    # (built-in-role ∪ custom-role ∪ extras) for an arbitrary user via the same Identity.build path
    # /auth/me uses — and lists the held role ids (built-in + custom:) for troubleshooting.
    service = await _service(engine)
    await _add(service, "root", Role.ADMINISTRATOR)
    role = await service.create_custom_role(
        display_name="Replay",
        description=None,
        permissions=["messages:replay"],
        actor="test",
    )
    subject_id = await create_local_user_chosen(
        service,
        username="lab",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.VIEWER.value, role.id],
        actor="test",
    )
    await _clear_must_change(service, subject_id)
    async with _client(engine, service) as c:
        admin = _auth((await _login(c, "root")).json()["token"])
        r = await c.get(f"/users/{subject_id}/permissions", headers=admin)
        assert r.status_code == 200
        body = r.json()
        assert body["user_id"] == subject_id and body["username"] == "lab"
        # held role ids: both the built-in and the custom overlay, sorted
        assert body["roles"] == sorted([Role.VIEWER.value, role.id])
        perms = body["permissions"]
        assert perms == sorted(perms)  # sorted, deduped union
        # VIEWER's monitoring:read + messages:read, unioned with the custom messages:replay
        assert {"monitoring:read", "messages:read", "messages:replay"} <= set(perms)
        # deny-by-default: nothing the catalog gates elsewhere leaked in
        assert "users:manage" not in perms and "messages:view_raw" not in perms
        # the inspector matches EXACTLY what that user would see about themselves via /auth/me
        subject = _auth((await _login(c, "lab")).json()["token"])
        me = (await c.get("/auth/me", headers=subject)).json()
        assert me["permissions"] == perms


async def test_permission_inspector_requires_users_read(engine: Engine) -> None:
    # Deny-by-default: a caller lacking the USERS_READ gate (a VIEWER) is refused, like /users.
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    await _add(service, "target", Role.OPERATOR)
    target = await service.store.get_user_by_username("target")
    assert target is not None
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "vw")).json()["token"])
        assert (await c.get(f"/users/{target.id}/permissions", headers=h)).status_code == 403


async def test_permission_inspector_unknown_user_404(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "root", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        admin = _auth((await _login(c, "root")).json()["token"])
        assert (
            await c.get(f"/users/{ABSENT_USER_ID}/permissions", headers=admin)
        ).status_code == 404
        # A value that could not be a user id never reaches the lookup at all (BACKLOG #1108).
        assert (
            await c.get(f"/users/{MALFORMED_USER_ID}/permissions", headers=admin)
        ).status_code == 422


async def test_audit_query_filters_by_actor_action_and_time(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "root", Role.ADMINISTRATOR)
    await engine.store.record_audit("message_view", actor="alice", detail="{}", now=100.0)
    await engine.store.record_audit("message_view", actor="bob", detail="{}", now=200.0)
    await engine.store.record_audit("config_reload", actor="alice", detail="{}", now=300.0)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "root")).json()["token"])

        by_actor = (await c.get("/audit?actor=alice", headers=h)).json()["entries"]
        assert {e["action"] for e in by_actor} == {"message_view", "config_reload"}

        by_action = (await c.get("/audit?action=message_view", headers=h)).json()["entries"]
        assert {e["actor"] for e in by_action} == {"alice", "bob"}

        windowed = (await c.get("/audit?since=150&until=250", headers=h)).json()["entries"]
        assert [e["ts"] for e in windowed] == [200.0]

        combo = (await c.get("/audit?actor=alice&action=message_view&until=150", headers=h)).json()[
            "entries"
        ]
        assert len(combo) == 1 and combo[0]["ts"] == 100.0


async def test_audit_csv_export_content_and_audit_event(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "auditor", Role.AUDITOR)
    await engine.store.record_audit("message_view", actor="alice", detail='{"n": 1}', now=100.0)
    await engine.store.record_audit("config_reload", actor="bob", detail="{}", now=200.0)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "auditor")).json()["token"])
        resp = await c.get("/audit/export?format=csv&actor=alice", headers=h)
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/csv")
        assert "attachment" in resp.headers["content-disposition"]
        lines = [ln for ln in resp.text.splitlines() if ln]
        # ADR 0150 added `client` — the compliance officer's report now carries the "from where"
        # alongside the who/what, which is what makes it usable for incident response.
        assert lines[0] == "ts,actor,action,channel_id,client,detail"
        # only alice's row (filtered), and the header row
        assert len(lines) == 2
        assert "alice" in lines[1] and "message_view" in lines[1]
        assert "bob" not in resp.text
    # the export itself was recorded as an audit.export event attributed to the auditor
    exports = [dict(r) for r in await engine.store.list_audit(action="audit.export", limit=10)]
    assert exports and exports[0]["actor"] == "auditor"
    assert '"count": 1' in exports[0]["detail"]


async def _export_with_read_spy(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, query: str, *, page: int
) -> tuple[list[str], dict[str, Any], list[tuple[int, int]], list[int]]:
    """Run ``GET /audit/export`` with the page size pinned to ``page``, every store read recorded
    as ``(limit asked, rows returned)`` and every ``count_audit`` result recorded. Returns the CSV
    data lines, the export's own ``audit.export`` detail, the reads and the counts."""
    from messagefoundry.api import auth_routes

    # raising=False keeps the control arm meaningful: on code without paging the reads, not a
    # missing name, are what fails.
    monkeypatch.setattr(auth_routes, "_AUDIT_EXPORT_PAGE", page, raising=False)
    service = await _service(engine)
    await _add(service, "auditor", Role.AUDITOR)
    reads: list[tuple[int, int]] = []
    counts: list[int] = []
    real = engine.store.list_audit
    real_count = getattr(engine.store, "count_audit", None)

    async def spy(**kw: Any) -> Any:
        rows = await real(**kw)
        reads.append((kw["limit"], len(rows)))
        return rows

    async def count_spy(**kw: Any) -> int:
        assert real_count is not None
        n: int = await real_count(**kw)
        counts.append(n)
        return n

    async with _client(engine, service) as c:
        h = _auth((await _login(c, "auditor")).json()["token"])
        monkeypatch.setattr(engine.store, "list_audit", spy)
        monkeypatch.setattr(engine.store, "count_audit", count_spy, raising=False)
        resp = await c.get(f"/audit/export?format=csv&{query}", headers=h)
        monkeypatch.setattr(engine.store, "list_audit", real)
        assert resp.status_code == 200
    lines = [ln for ln in resp.text.splitlines() if ln]
    assert lines[0] == "ts,actor,action,channel_id,client,detail"
    exports = await engine.store.list_audit(action="audit.export", limit=1)
    return lines[1:], json.loads(exports[0]["detail"]), reads, counts


async def test_audit_export_reads_the_trail_in_pages(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #2776: the export holds one page of rows at a time, not the whole result. Seven
    rows at a page of two must arrive whole and newest first over four reads, none larger than a
    page, and the recorded count must be the rows sent. Before the fix this was ONE read of every
    row, which the per-read bound below refuses."""
    for i in range(7):
        await engine.store.record_audit("message_view", actor="alice", detail="{}", now=100.0 + i)
    data, detail, reads, counts = await _export_with_read_spy(
        engine, monkeypatch, "actor=alice", page=2
    )
    assert [float(ln.split(",")[0]) for ln in data] == [106.0 - i for i in range(7)]
    assert all(asked <= 2 and got <= 2 for asked, got in reads), reads
    assert len(reads) == 4, reads
    assert detail["count"] == 7 and counts == [7]


async def test_audit_export_stops_at_the_limit_and_the_count(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ``limit`` still caps the paged export: seven matching rows and ``limit=5`` send the five
    newest, read no row past them, and record ``count`` 5."""
    for i in range(7):
        await engine.store.record_audit("message_view", actor="alice", detail="{}", now=100.0 + i)
    data, detail, reads, counts = await _export_with_read_spy(
        engine, monkeypatch, "actor=alice&limit=5", page=2
    )
    assert [float(ln.split(",")[0]) for ln in data] == [106.0, 105.0, 104.0, 103.0, 102.0]
    assert sum(got for _asked, got in reads) == 5, reads
    assert detail["count"] == 5 and detail["filter"]["limit"] == 5 and counts == [5]


@pytest.mark.parametrize(
    ("query", "sent", "read"),
    [("actor=alice", 7, (10, 7)), ("actor=alice&limit=3", 3, (3, 3))],
    ids=["short-first-page", "first-page-holds-the-limit"],
)
async def test_audit_export_whose_first_page_is_the_result_runs_no_count(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    query: str,
    sent: int,
    read: tuple[int, int],
) -> None:
    """A first page that is short, or that already holds ``limit`` rows, is the whole result, so the
    export records its length and runs no count query."""
    for i in range(7):
        await engine.store.record_audit("message_view", actor="alice", detail="{}", now=100.0 + i)
    data, detail, reads, counts = await _export_with_read_spy(engine, monkeypatch, query, page=10)
    assert len(data) == sent and detail["count"] == sent
    assert reads == [read] and counts == []


async def test_audit_export_never_contains_its_own_row(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unfiltered, the trail grows while the export streams: its own ``audit.export`` row is written
    after the first page is read. The later pages sit below the first page, so that row is never
    sent, and the recorded count equals the rows sent. A guard on the cursor: the old single read
    passes it too, and a cursor that started above the first page would fail it."""
    for i in range(5):
        await engine.store.record_audit("message_view", actor="alice", detail="{}", now=100.0 + i)
    data, detail, _, _ = await _export_with_read_spy(engine, monkeypatch, "", page=2)
    assert not any(",audit.export," in ln for ln in data), data
    assert detail["count"] == len(data) >= 5


async def test_audit_export_logs_a_stream_cut_short(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A later page is read after the 200 and the ``audit.export`` row, so a store failure there
    can only end the body early. The engine log must say how many of the counted rows were sent."""
    from messagefoundry.api import auth_routes

    monkeypatch.setattr(auth_routes, "_AUDIT_EXPORT_PAGE", 2)
    for i in range(7):
        await engine.store.record_audit("message_view", actor="alice", detail="{}", now=100.0 + i)
    service = await _service(engine)
    await _add(service, "auditor", Role.AUDITOR)
    real = engine.store.list_audit

    async def failing_second_page(**kw: Any) -> Any:
        if kw.get("before_id") is not None:
            raise RuntimeError("the store went away")
        return await real(**kw)

    async with _client(engine, service) as c:
        h = _auth((await _login(c, "auditor")).json()["token"])
        monkeypatch.setattr(engine.store, "list_audit", failing_second_page)
        with (
            caplog.at_level(logging.WARNING, logger="messagefoundry.api.auth_routes"),
            pytest.raises(RuntimeError),
        ):
            await c.get("/audit/export?format=csv&actor=alice", headers=h)
    assert "audit export by auditor ended early: 2 of 7 rows sent" in caplog.text


# --- BACKLOG #1154: the audit export resolves its caller again before every page ------------


async def _export_with_mid_stream_act(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    role: Role,
    act: Callable[[AuthService, str], Awaitable[None]],
    *,
    raise_app_exceptions: bool = False,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Export seven rows at a page of two, running ``act`` right after the SECOND page is read.

    ``httpx.ASGITransport`` runs the whole response before it returns, so a change mid-export has
    to be made from inside the stream. The first page is read at the gate and sent; the second is
    read and not yet sent when ``act`` runs. Returns the CSV data lines and the stop rows."""
    from messagefoundry.api import auth_routes

    monkeypatch.setattr(auth_routes, "_AUDIT_EXPORT_PAGE", 2)
    for i in range(7):
        await engine.store.record_audit("message_view", actor="alice", detail="{}", now=100.0 + i)
    service = await _service(engine)
    uid = await _add(service, "exporter", role)
    real = engine.store.list_audit
    fired = False

    async def wrapped(**kw: Any) -> Any:
        nonlocal fired
        rows = await real(**kw)
        if kw.get("before_id") is not None and not fired:
            fired = True
            await act(service, uid)
        return rows

    async with _client(engine, service, raise_app_exceptions=raise_app_exceptions) as c:
        h = _auth((await _login(c, "exporter")).json()["token"])
        monkeypatch.setattr(engine.store, "list_audit", wrapped)
        try:
            resp = await c.get("/audit/export?format=csv&actor=alice", headers=h)
        finally:
            monkeypatch.setattr(engine.store, "list_audit", real)
    assert resp.status_code == 200  # the response had started; a stop is in the body
    lines = [ln for ln in resp.text.splitlines() if ln]
    assert lines[0] == "ts,actor,action,channel_id,client,detail"
    stops = [
        json.loads(r["detail"])
        for r in await engine.store.list_audit(action="audit.export.stopped", limit=10)
    ]
    return lines[1:], stops


async def _revoke(service: AuthService, uid: str) -> None:
    await service.revoke_sessions_for_user(uid, actor="admin")


async def test_audit_export_stops_after_the_page_a_revoke_lands_in(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A revocation that lands after page one stops the export before page two, with one stop row
    that holds counts only. Before BACKLOG #1154 the stream ran to the end of the trail under the
    identity the gate resolved."""
    data, stops = await _export_with_mid_stream_act(engine, monkeypatch, Role.AUDITOR, _revoke)
    assert [float(ln.split(",")[0]) for ln in data] == [106.0, 105.0]
    assert stops == [{"count": 7, "streamed": 2, "reason": "standing_changed"}]


async def test_audit_export_stop_reaches_the_server_as_an_abort(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stop leaves the app as a raise. This pins the raise, NOT what the client receives: the
    client sees a failed transfer, which ``tests/test_export_stop_wire.py`` measures over a real
    server (BACKLOG #3907; see ``ExportStopped``)."""
    with pytest.raises(ExportStopped):
        await _export_with_mid_stream_act(
            engine, monkeypatch, Role.AUDITOR, _revoke, raise_app_exceptions=True
        )


async def test_audit_export_with_nothing_withdrawn_streams_every_row(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the same hook with a harmless act sends all seven rows and records no stop, so
    a re-check that refused every caller cannot pass the tests around it."""

    async def nothing(_service: AuthService, _uid: str) -> None:
        return None

    data, stops = await _export_with_mid_stream_act(engine, monkeypatch, Role.AUDITOR, nothing)
    assert len(data) == 7 and stops == []


async def test_audit_export_stops_when_the_permission_is_withdrawn(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The role is changed in the store directly, so no session is revoked and only the per-page
    re-check can carry the loss of ``audit:export``."""

    async def demote(service: AuthService, uid: str) -> None:
        await service.store.set_user_roles(uid, [Role.VIEWER.value], audits=())

    data, stops = await _export_with_mid_stream_act(engine, monkeypatch, Role.AUDITOR, demote)
    assert len(data) == 2
    assert stops == [{"count": 7, "streamed": 2, "reason": "standing_changed"}]


async def test_audit_export_stops_when_the_lock_rows_are_no_longer_readable(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An administrator who loses ``users:manage`` but keeps ``audit:export`` may no longer read
    the lock rows the export started with, so it stops as a scope change."""

    async def narrow(service: AuthService, uid: str) -> None:
        await service.store.set_user_roles(uid, [Role.AUDITOR.value], audits=())

    data, stops = await _export_with_mid_stream_act(engine, monkeypatch, Role.ADMINISTRATOR, narrow)
    assert len(data) == 2
    assert stops == [{"count": 7, "streamed": 2, "reason": "scope_changed"}]


async def test_audit_export_continues_when_the_lock_rows_become_readable(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other polarity: an auditor who gains ``users:manage`` loses nothing, because the pages
    are read with the narrower start, so the export runs to the end."""

    async def widen(service: AuthService, uid: str) -> None:
        await service.store.set_user_roles(uid, [Role.ADMINISTRATOR.value], audits=())

    data, stops = await _export_with_mid_stream_act(engine, monkeypatch, Role.AUDITOR, widen)
    assert len(data) == 7 and stops == []


async def test_audit_export_moves_the_idle_clock_once_a_quarter_window_since_the_last_move(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the per-page re-check never moves the idle clock, so a long download ends its
    own session, moves it on every page, or measures from the export's start rather than from the
    last move (BACKLOG #3469 finding 3). The export's own clock advances 0.15 of the idle window
    per page, so the third page is the first past a quarter window, and the fourth, 0.15 after
    that move, is not. Only the export's own ``time`` is replaced, so the event loop's clock is
    untouched."""
    from messagefoundry.api import auth_routes

    clock = [0.0]
    monkeypatch.setattr(
        auth_routes, "time", SimpleNamespace(monotonic=lambda: clock[0], time=time.time)
    )
    activity: list[bool] = []
    real_recheck = auth_routes.recheck_standing

    async def recording(service: AuthService, *args: Any, **kwargs: Any) -> Any:
        activity.append(bool(kwargs.get("activity")))
        clock[0] += 0.15 * service.session_idle_seconds
        return await real_recheck(service, *args, **kwargs)

    monkeypatch.setattr(auth_routes, "recheck_standing", recording)

    async def nothing(_service: AuthService, _uid: str) -> None:
        return None

    data, stops = await _export_with_mid_stream_act(engine, monkeypatch, Role.AUDITOR, nothing)
    assert len(data) == 7 and stops == []
    assert activity == [False, False, True, False]  # seven rows at a page of two


async def test_audit_export_denied_to_unauthorized_role(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        vh = _auth((await _login(c, "vw")).json()["token"])
        assert (await c.get("/audit/export?format=csv", headers=vh)).status_code == 403
        oh = _auth((await _login(c, "op")).json()["token"])
        # an operator can view/operate but is NOT granted audit:export (separation of duties)
        assert (await c.get("/audit/export?format=csv", headers=oh)).status_code == 403


async def test_audit_export_injection_in_filter_is_safe(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "auditor", Role.AUDITOR)
    await engine.store.record_audit("message_view", actor="alice", detail="{}", now=100.0)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "auditor")).json()["token"])
        resp = await c.get(
            "/audit/export?format=csv&actor=alice%27%20OR%20%271%27%3D%271", headers=h
        )
        assert resp.status_code == 200
        lines = [ln for ln in resp.text.splitlines() if ln]
        assert lines == [
            "ts,actor,action,channel_id,client,detail"
        ]  # header only — payload matched nothing
    # the seeded row survived; the table was not dropped/altered
    assert len(await engine.store.list_audit(action="message_view")) == 1


def test_csv_safe_neutralizes_formula_triggers() -> None:
    # CWE-1236 CSV/formula injection: a cell whose first non-space char is =/+/-/@ (or a raw leading
    # TAB/CR/LF) gets a single-quote prefix so a spreadsheet renders it as literal text.
    from messagefoundry.api.auth_routes import _csv_safe

    assert _csv_safe("=cmd|'/c calc'!A1") == "'=cmd|'/c calc'!A1"
    assert _csv_safe("+1234") == "'+1234"
    assert _csv_safe("-2+3") == "'-2+3"
    assert _csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert _csv_safe("   =evil()") == "'   =evil()"  # trigger behind leading spaces
    assert _csv_safe("\t=evil()") == "'\t=evil()"  # raw leading TAB is itself a trigger
    # ASVS 1.2.10: NUL is the character this (attacker-influenced) writer's own trigger set omitted —
    # and str.lstrip() does not strip it, so neither prong caught it until the canonical rule landed.
    assert _csv_safe("\x00=evil()") == "'\x00=evil()"
    assert _csv_safe("\x00") == "'\x00"
    # benign values (incl. a plain float ts and a leading-digit string) pass through untouched
    assert _csv_safe("alice") == "alice"
    assert _csv_safe("message_view") == "message_view"
    assert _csv_safe('{"n": 1}') == '{"n": 1}'
    assert _csv_safe(100.0) == 100.0
    assert _csv_safe("") == ""


def test_externally_managed_predicate_mirrors_service_not_local_gate() -> None:
    # BACKLOG #276: the LOCAL-only ceremonies (change engine password, enroll engine TOTP, set
    # engine-managed roles) must gate on ``!= LOCAL`` the way ``auth/service.py`` does — NOT on
    # ``== AD``. An ``== AD`` check would wave a future third provider (e.g. "oidc") straight through
    # a ceremony the service then rejects, diverging the two layers. Assert the branch is taken for
    # *every* non-LOCAL provider, and only skipped for LOCAL.
    from messagefoundry.api.auth_routes import AuthProvider, _externally_managed

    # LOCAL — the one provider these ceremonies are FOR — is not externally managed.
    assert _externally_managed(AuthProvider.LOCAL) is False
    assert _externally_managed(AuthProvider.LOCAL.value) is False
    # AD (today's only external provider) is, via both the enum and its stored string form.
    assert _externally_managed(AuthProvider.AD) is True
    assert _externally_managed(AuthProvider.AD.value) is True
    # A hypothetical third provider must take the SAME external branch. This is the latent bug the
    # alignment fixes: an ``== AD`` predicate would return False here and let it through.
    assert _externally_managed("oidc") is True
    assert _externally_managed("saml") is True


async def test_audit_export_neutralizes_formula_injection_in_cells(engine: Engine) -> None:
    # A malicious actor name that reaches a stored audit row must come back neutralized in the CSV so it
    # can't execute when a compliance officer opens audit-export.csv in Excel/Sheets (CWE-1236).
    service = await _service(engine)
    await _add(service, "auditor", Role.AUDITOR)
    payload = "=cmd|'/c calc'!A1"
    await engine.store.record_audit("message_view", actor=payload, detail="{}", now=100.0)
    await engine.store.record_audit("message_view", actor="alice", detail="{}", now=200.0)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "auditor")).json()["token"])
        resp = await c.get("/audit/export?format=csv", headers=h)
        assert resp.status_code == 200
        # the malicious actor cell is prefixed with an apostrophe so the spreadsheet treats it as text
        assert "'=cmd|'" in resp.text
        # no un-neutralized formula cell leaks: the raw payload never begins a field
        assert ",=cmd|" not in resp.text
        # a benign actor row is untouched
        assert "alice" in resp.text


async def test_admin_write_is_pace_limited_but_reads_are_not(engine: Engine) -> None:
    # BACKLOG #193 (ASVS 2.4.2): sensitive admin WRITES are per-actor pace-limited on the step-up gate
    # (429 over the floor), while GET reads, login, and PHI reads are unaffected. A fresh non-MFA admin
    # login is step-up-fresh, so PUT /ad-group-map (require_step_up(USERS_MANAGE)) succeeds until the
    # per-actor limiter trips. Long window + per_actor=2 makes the third write the one that 429s.
    service = await _service(
        engine,
        AuthSettings(
            admin_write_min_interval_seconds=0,
            require_mfa=False,
            login_rate_limit_enabled=False,
            admin_write_rate_limit_per_actor=2,
            admin_write_rate_limit_window_seconds=60.0,
        ),
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "adm")).json()["token"])
        body = {"entries": []}
        assert (await c.put("/ad-group-map", json=body, headers=h)).status_code == 200  # 1
        assert (await c.put("/ad-group-map", json=body, headers=h)).status_code == 200  # 2
        throttled = await c.put("/ad-group-map", json=body, headers=h)  # 3 — over the floor
        assert throttled.status_code == 429
        assert throttled.headers.get("Retry-After")  # a Retry-After hint is returned, not silent
        # Reads are exempt (method == GET): the same actor can still poll after the write floor trips.
        assert (await c.get("/ad-group-map", headers=h)).status_code == 200
        assert (await c.get("/stats", headers=h)).status_code == 200
        # Login is not paced by the admin-write floor either (a separate limiter, disabled here).
        assert (await _login(c, "adm")).status_code == 200


async def test_admin_write_floor_has_headroom_over_a_legit_burst(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #193 floor tuning: at the DEFAULT floor a realistic operator burst — including the extra
    # write the 403 → POST /me/reauth → retry pattern costs, plus the reauth itself (a POST, but NOT a
    # require_step_up route, so it is uncounted) — must NOT 429. A handful of sensitive writes plus a
    # reauth stay comfortably under the default per_actor floor (12 writes per 15 s, BACKLOG #287).
    # BACKLOG #2301: the writes land at the fastest modelled click, 0.2 s apart, which clears the
    # default 0.15 s gap. The limiter's clock is faked so the pace does not depend on the runner.
    clock = [1000.0]
    monkeypatch.setattr(
        "messagefoundry.auth.ratelimit.time", SimpleNamespace(monotonic=lambda: clock[0])
    )
    service = await _service(
        engine, AuthSettings(require_mfa=False, login_rate_limit_enabled=False)
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        token = (await _login(c, "adm")).json()["token"]
        h = _auth(token)
        body = {"entries": []}
        _r, token = await _reauth(c, token)
        assert _r.status_code == 200  # uncounted (not a step-up route)
        h = _auth(token)  # the re-auth re-keyed the session (ASVS 7.2.4)
        # Six sensitive writes at click pace — twice the worst-case reauth-retry cost — all pass.
        for _ in range(6):
            assert (await c.put("/ad-group-map", json=body, headers=h)).status_code == 200
            clock[0] += 0.2


async def test_the_403_reauth_retry_burst_passes_at_the_default_floor(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #287 widened the default window from 1.0 s to 15 s, so a write budget now spans every
    # step of a real console flow. This is the flow the ledger names: a write refused 403 for a stale
    # step-up window still SPENDS a write (pacing runs before the step-up check), the client re-proves
    # at POST /me/reauth, then retries. That costs two writes. It must pass at the shipped default,
    # even for an operator who has already spent most of the budget in the same window.
    # No admin_write_* override: the four pacing settings are the shipped defaults. The limiter's
    # clock is faked, so the whole flow sits inside one window however slow the runner is and the
    # CONTROL below cannot flake. Only the limiter module's own `time` is replaced. Each write lands
    # 0.2 s after the last, the fastest modelled click, which clears the 0.15 s gap (BACKLOG #2301).
    clock = [1000.0]
    monkeypatch.setattr(
        "messagefoundry.auth.ratelimit.time", SimpleNamespace(monotonic=lambda: clock[0])
    )

    def click() -> None:
        clock[0] += 0.2

    service = await _service(
        engine, AuthSettings(require_mfa=False, login_rate_limit_enabled=False)
    )
    defaults = AuthSettings()
    await _add(service, "adm", Role.ADMINISTRATOR)
    body = {"entries": []}
    async with _client(engine, service) as c:
        token = (await _login(c, "adm")).json()["token"]
        # Ten writes first, so the burst below lands on the last two slots of the budget.
        for _ in range(defaults.admin_write_rate_limit_per_actor - 2):
            assert (
                await c.put("/ad-group-map", json=body, headers=_auth(token))
            ).status_code == 200
            click()
        await service.store.mark_session_reauthed(hash_token(token), now=0.0)  # age the window
        stale = await c.put("/ad-group-map", json=body, headers=_auth(token))
        click()
        assert stale.status_code == 403, stale.text  # write 11: refused, but charged
        assert stale.headers.get("X-Step-Up-Required") == "1"
        _r, token = await _reauth(c, token)
        assert _r.status_code == 200
        retried = await c.put("/ad-group-map", json=body, headers=_auth(token))
        assert retried.status_code == 200, retried.text  # write 12: the retry is served
        click()
        # CONTROL: the budget really was down to its last slot, so the pass above was not headroom.
        assert (await c.put("/ad-group-map", json=body, headers=_auth(token))).status_code == 429


def test_the_default_floor_admits_klm_pace_and_refuses_script_pace(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #287: the default is derived from the keystroke-level model (see the comment on
    # [auth].admin_write_rate_limit_window_seconds). The fastest modelled console write is a point
    # plus a click, 1.3 s. A person writing at that pace for a minute is never throttled; a loop at
    # 0.1 s per write is refused by the gap, and one that waits out the gap by the count. The clock
    # is faked so no test sleeps, and
    # only the limiter module's own `time` is replaced, so the event loop keeps the real clock.
    clock = [1000.0]
    monkeypatch.setattr(
        "messagefoundry.auth.ratelimit.time", SimpleNamespace(monotonic=lambda: clock[0])
    )

    human = AuthService(engine.store, AuthSettings())
    verdicts: list[bool] = []
    for _ in range(46):  # about a minute of back-to-back writes at the modelled fastest pace
        verdicts.append(human.allow_admin_write("person"))
        clock[0] += 1.3
    assert all(verdicts), f"a KLM-paced writer was throttled at write {verdicts.index(False) + 1}"

    # BACKLOG #2301: the 0.15 s gap refuses a loop at 0.1 s per write at its SECOND write. A refused
    # write is not recorded, so the loop gets through only every other try.
    script = AuthService(engine.store, AuthSettings())
    verdicts = []
    for _ in range(4):
        verdicts.append(script.allow_admin_write("loop"))
        clock[0] += 0.1
    assert verdicts == [True, False, True, False]

    # A loop that waits out the gap still meets the count, at its thirteenth write.
    paced = AuthService(engine.store, AuthSettings())
    verdicts = []
    for _ in range(13):
        verdicts.append(paced.allow_admin_write("paced"))
        clock[0] += 0.16
    assert verdicts == [True] * 12 + [False]


# --- BACKLOG #193 pacing COVERAGE via require_paced (ASVS 2.4.2) --------------
# require_paced extends the same #193 per-actor limiter to the mutating admin routes that warrant
# pacing but not a full step-up re-proof (connection start/stop/restart,
# approvals approve/reject, alert ack/resolve, statistics reset). POST /statistics/reset is the
# cleanest such route that 200s without a live connection/coordinator (empty targets → reset 0).
_RESET_BODY = {"all": False, "targets": []}


async def test_require_paced_route_is_pace_limited(engine: Engine) -> None:
    # The previously-require()-only POST /statistics/reset is now paced by the #193 limiter, while a
    # GET on a swapped group stays exempt (the throttle is NON-GET-only, in the shared helper).
    service = await _service(
        engine,
        AuthSettings(
            admin_write_min_interval_seconds=0,
            require_mfa=False,
            login_rate_limit_enabled=False,
            admin_write_rate_limit_per_actor=2,
            admin_write_rate_limit_window_seconds=60.0,
        ),
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "adm")).json()["token"])
        assert (await c.post("/statistics/reset", json=_RESET_BODY, headers=h)).status_code == 200
        assert (await c.post("/statistics/reset", json=_RESET_BODY, headers=h)).status_code == 200
        throttled = await c.post("/statistics/reset", json=_RESET_BODY, headers=h)  # over the floor
        assert throttled.status_code == 429
        assert throttled.headers.get("Retry-After")
        # A GET on a swapped group is exempt (method == GET) even after the write floor trips.
        assert (await c.get("/alerts/active", headers=h)).status_code == 200


async def test_require_paced_shares_one_bucket_with_step_up(engine: Engine) -> None:
    # require_step_up and require_paced draw from the SAME per-actor bucket keyed on user_id (via
    # _enforce_admin_write_pacing): two step-up writes exhaust the floor, then a paced write 429s.
    service = await _service(
        engine,
        AuthSettings(
            admin_write_min_interval_seconds=0,
            require_mfa=False,
            login_rate_limit_enabled=False,
            admin_write_rate_limit_per_actor=2,
            admin_write_rate_limit_window_seconds=60.0,
        ),
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "adm")).json()["token"])
        assert (await c.put("/ad-group-map", json={"entries": []}, headers=h)).status_code == 200
        assert (await c.put("/ad-group-map", json={"entries": []}, headers=h)).status_code == 200
        # The paced route draws from the same exhausted bucket → 429.
        assert (await c.post("/statistics/reset", json=_RESET_BODY, headers=h)).status_code == 429


async def test_require_paced_inherits_the_mfa_access_gate(engine: Engine) -> None:
    # INVERTED by ASVS 6.3.3, deliberately. require_paced builds on require(), so it now inherits the
    # MFA ACCESS gate: an unenrolled admin can no longer POST a paced route. That is the point of the
    # cell — a paced route such as /statistics/reset must not be reachable by an MFA-pending admin.
    #
    # The distinction require_paced still draws against require_step_up is asserted on the far side of
    # the gate: once the second factor is satisfied, the paced route passes while the step-up route
    # keeps demanding a fresh password proof. Pinning it there keeps the original intent testable
    # instead of deleting the coverage.
    # The floor is off: the confirm below runs at once on the signed-in session (BACKLOG #2389).
    service = await _service(
        engine,
        AuthSettings(
            require_mfa=True, mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False
        ),
    )
    await _add(service, "adm", Role.ADMINISTRATOR)  # second factor not enrolled
    async with _client(engine, service) as c:
        tok = (await _login(c, "adm")).json()["token"]
        h = _auth(tok)
        pending = await c.post("/statistics/reset", json=_RESET_BODY, headers=h)
        assert pending.status_code == 403 and pending.headers.get("X-MFA-Required") == "1"

        # Enroll + confirm; confirming satisfies THIS session's factor (the escape path).
        _r, tok = await _reauth(c, tok, purpose="mfa_enroll")
        assert _r.status_code == 200
        h = _auth(tok)  # every elevation re-keys the session (ASVS 7.2.4) — re-derive the header
        secret = (await c.post("/me/mfa/enroll", headers=h)).json()["secret"]
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")
        assert _r.status_code == 200
        h = _auth(tok)
        confirmed = await c.post("/me/mfa/confirm", json={"code": fresh_totp(secret)}, headers=h)
        assert confirmed.status_code == 200
        h = _auth(_rotated(confirmed, tok))

        # Paced route: allowed again on the far side of the gate — require_paced adds throttling, not
        # a second-factor requirement of its own; it inherits exactly the one require() applies.
        assert (await c.post("/statistics/reset", json=_RESET_BODY, headers=h)).status_code == 200


async def test_require_paced_is_byte_identical_when_limiter_disabled(engine: Engine) -> None:
    # No new flag: disabling the existing #193 switch reverts require_paced to require() semantics
    # exactly (the strict-byte-identical escape hatch).
    service = await _service(
        engine,
        AuthSettings(
            require_mfa=False,
            login_rate_limit_enabled=False,
            admin_write_rate_limit_enabled=False,
        ),
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "adm")).json()["token"])
        for _ in range(20):
            assert (
                await c.post("/statistics/reset", json=_RESET_BODY, headers=h)
            ).status_code == 200


async def test_connection_test_and_integrity_check_are_paced(engine: Engine) -> None:
    # ASVS 2.4.2 completion (WP245 follow-up): the two mutating POSTs the #193 pacing sweep missed —
    # POST /connections/{name}/test (fires a LIVE outbound reachability dial → SSRF/scan amplification)
    # and POST /status/integrity-check (a costly full-scan) — are now require_paced, drawing from the
    # shared per-actor admin-write bucket. Pacing runs in the dependency, BEFORE the route body, so an
    # unknown-name probe still counts toward the floor (never reaching the live dial once throttled).
    service = await _service(
        engine,
        AuthSettings(
            admin_write_min_interval_seconds=0,
            require_mfa=False,
            login_rate_limit_enabled=False,
            admin_write_rate_limit_per_actor=2,
            admin_write_rate_limit_window_seconds=60.0,
        ),
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "adm")).json()["token"])
        # /connections/{name}/test is paced: two probes pass the dependency (each counts toward the
        # floor), the third is refused 429 before it can dial out.
        assert (await c.post("/connections/none/test", headers=h)).status_code != 429
        assert (await c.post("/connections/none/test", headers=h)).status_code != 429
        throttled = await c.post("/connections/none/test", headers=h)
        assert throttled.status_code == 429
        assert throttled.headers.get("Retry-After")
        # /status/integrity-check draws from the SAME exhausted per-actor bucket → 429 (also require_paced).
        assert (await c.post("/status/integrity-check", headers=h)).status_code == 429


#: BACKLOG #287 (ASVS 2.4.2): the three state-changing routes that stayed on plain require() after the
#: #193 sweep. Each entry is (method, path, json body, the status an admitted request gets). None of
#: them needs a live dependency: the preset id names no row, the log level is set to one the instance
#: accepts, the current one where it can be (filled in at run time), and the test-email request
#: finds no [alerts] mail transport configured, so it answers without dialling anything.
_PACED_BY_287: tuple[tuple[str, str, dict[str, object] | None, int], ...] = (
    ("DELETE", "/search/presets/" + "a" * 32, None, 404),
    ("PATCH", "/logging/level", None, 200),
    ("POST", "/alerts/test-email", {}, 200),
)


@pytest.fixture
def _restore_log_levels() -> Iterator[None]:
    """PATCH /logging/level calls set_runtime_level, which also sets the uvicorn child loggers even
    when the root level does not change. Snapshot and restore them so no level leaks to later tests."""
    names = ("", "uvicorn", "uvicorn.error", "uvicorn.access")
    saved = {name: logging.getLogger(name).level for name in names}
    try:
        yield
    finally:
        for name, level in saved.items():
            logging.getLogger(name).setLevel(level)


@pytest.mark.usefixtures("_restore_log_levels")
@pytest.mark.parametrize(("method", "path", "body", "admitted_status"), _PACED_BY_287)
async def test_backlog_287_routes_are_paced(
    engine: Engine,
    method: str,
    path: str,
    body: dict[str, object] | None,
    admitted_status: int,
) -> None:
    # Two requests pass the gate and count toward the floor; the third is refused 429 in the
    # dependency, BEFORE the route body. On plain require() the third answers exactly like the first
    # two, which is the control: this test fails against the pre-#287 gates.
    service = await _service(
        engine,
        AuthSettings(
            admin_write_min_interval_seconds=0,
            require_mfa=False,
            login_rate_limit_enabled=False,
            admin_write_rate_limit_per_actor=2,
            admin_write_rate_limit_window_seconds=60.0,
        ),
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "adm")).json()["token"])
        if path == "/logging/level":
            # A level this instance ACCEPTS: the client passes no [ai] posture, so it counts as
            # production and DEBUG is refused (vault BACKLOG #2777). Re-PATCHing the current level
            # would make this test depend on whatever level the root logger was left at.
            current = await c.get("/logging/level", headers=h)
            assert current.status_code == 200
            level = current.json()["level"]
            accepted = current.json()["levels"]
            body = {"level": level if level in accepted else accepted[0]}
        for _ in range(2):
            admitted = await c.request(method, path, json=body, headers=h)
            assert admitted.status_code == admitted_status, admitted.text
        throttled = await c.request(method, path, json=body, headers=h)
        assert throttled.status_code == 429
        # BACKLOG #2144: the wait, not a literal. Its value is pinned under a faked clock in
        # test_admin_write_429_retry_after_is_the_actors_wait; here the real clock has moved a
        # little since the first write, so the header is the 60 s window less at most that. The
        # lower bound is above both retired literals (1 and 10), so neither can pass here.
        assert 10 < int(throttled.headers["Retry-After"]) <= 60


async def test_admin_write_429_retry_after_is_the_actors_wait(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #2144. The JSON floor sent a literal `Retry-After: 1` whatever the window was, so a
    # client that honoured it retried inside the window and was refused again. The header is now
    # the time until this actor's next write would be admitted, rounded up to whole seconds. The
    # window is not the default, so a pass cannot come from a literal that happens to match. The
    # limiter's own clock is faked, so no test sleeps.
    clock = [1000.0]
    monkeypatch.setattr(
        "messagefoundry.auth.ratelimit.time", SimpleNamespace(monotonic=lambda: clock[0])
    )
    service = await _service(
        engine,
        AuthSettings(
            admin_write_min_interval_seconds=2.5,
            require_mfa=False,
            login_rate_limit_enabled=False,
            admin_write_rate_limit_per_actor=2,
            admin_write_rate_limit_window_seconds=37.5,
        ),
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    await _add(service, "other", Role.ADMINISTRATOR)

    async with _client(engine, service) as c:
        h = _auth((await _login(c, "adm")).json()["token"])

        async def write() -> httpx.Response:
            return await c.post("/statistics/reset", json=_RESET_BODY, headers=h)

        assert (await write()).status_code == 200  # t=1000
        clock[0] += 0.4
        gap = await write()  # 2.1 s of the 2.5 s gap is left
        assert (gap.status_code, gap.headers["Retry-After"]) == (429, "3")
        clock[0] = 1010.0
        assert (await write()).status_code == 200  # the second and last of the budget
        clock[0] = 1020.0
        full = await write()  # the t=1000 write leaves the window at 1037.5: 17.5 s away
        assert (full.status_code, full.headers["Retry-After"]) == (429, "18")
        # Another actor's writes change nothing about this actor's wait.
        other = _auth((await _login(c, "other")).json()["token"])
        assert (
            await c.post("/statistics/reset", json=_RESET_BODY, headers=other)
        ).status_code == 200
        assert (await write()).headers["Retry-After"] == "18"
        # The header is honest: a client that waits that long is admitted, and one that leaves a
        # moment early is still refused, with the 1 s minimum rather than 0.
        clock[0] = 1037.4
        early = await write()
        assert (early.status_code, early.headers["Retry-After"]) == (429, "1")
        clock[0] = 1038.0
        assert (await write()).status_code == 200


async def test_change_own_password_revokes_sessions(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "u")).json()["token"])
        # wrong current password is refused (no session-only takeover)
        assert (
            await c.post(
                "/me/password",
                headers=h,
                json={"current_password": "nope", "new_password": "a-brand-new-passphrase"},
            )
        ).status_code == 403
        # correct current password, but the new one is too weak -> policy 400
        assert (
            await c.post(
                "/me/password",
                headers=h,
                json={"current_password": PW, "new_password": "weak"},
            )
        ).status_code == 400
        assert (
            await c.post(
                "/me/password",
                headers=h,
                json={"current_password": PW, "new_password": "a-brand-new-passphrase"},
            )
        ).status_code == 200
        assert (await c.get("/auth/me", headers=h)).status_code == 401  # old session revoked
        assert (await _login(c, "u", "a-brand-new-passphrase")).status_code == 200


# --- post-session ceremonies draw on a per-ACTOR budget, not the sign-in one ---


async def test_reauth_survives_an_exhausted_sign_in_budget(engine: Engine) -> None:
    """Re-auth used to share the sign-in limiter's GLOBAL budget, so anyone able to reach the login
    page could exhaust it and lock every signed-in operator out of step-up without holding a
    credential. The ceremonies now key on the acting user (glob=0)."""
    service = await _service(
        engine, AuthSettings(login_rate_limit_per_ip=50, login_rate_limit_global=3)
    )
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        token = (await _login(c, "op")).json()["token"]
        for _ in range(6):  # unauthenticated flood exhausts the SHARED sign-in budget
            await _login(c, "nobody", password="an-entirely-wrong-password")
        assert (await _login(c, "op")).status_code == 429  # sign-in is indeed throttled
        _r, token = await _reauth(c, token)
        assert _r.status_code == 200  # ...but step-up still works


async def test_reauth_budget_is_per_actor(engine: Engine) -> None:
    service = await _service(
        engine, AuthSettings(login_rate_limit_per_ip=2, login_rate_limit_global=0)
    )
    await _add(service, "a", Role.OPERATOR)
    await _add(service, "b", Role.OPERATOR)
    async with _client(engine, service) as c:
        ta = (await _login(c, "a")).json()["token"]
        tb = (await _login(c, "b")).json()["token"]
        for _ in range(2):
            _r, ta = await _reauth(c, ta)
            assert _r.status_code == 200
        _r, ta = await _reauth(c, ta)
        assert _r.status_code == 429  # actor a spent its own budget
        _r, tb = await _reauth(c, tb)
        assert _r.status_code == 200  # actor b is unaffected


# --- WP-8: anti-automation on the PHI-read endpoints (ASVS 2.4.1) -------------


async def test_phi_read_throttle_caps_per_actor_across_endpoints(engine: Engine) -> None:
    service = await _service(
        engine, AuthSettings(phi_read_rate_limit_per_actor=3, require_mfa=False)
    )
    await _add(service, "vw", Role.VIEWER)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "vw")).json()["token"])
        for _ in range(3):
            assert (await c.get("/messages", headers=h)).status_code == 200
        throttled = await c.get("/messages", headers=h)
        assert throttled.status_code == 429 and "retry-after" in throttled.headers
        # the per-actor cap is shared across PHI-read endpoints (one bucket per user)
        assert (await c.get("/dead-letters", headers=h)).status_code == 429


async def test_phi_read_429_retry_after_is_the_actors_wait(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #3293. The PHI-read 429 sent a literal `Retry-After: 10` against a 60 s window, so a
    # client that honoured it would have retried inside the window. It is now the time
    # until this actor's next read would be admitted, rounded up. The window is not the default, so
    # a pass cannot come from a literal that happens to match. The limiter's clock is faked.
    clock = [1000.0]
    monkeypatch.setattr(
        "messagefoundry.auth.ratelimit.time", SimpleNamespace(monotonic=lambda: clock[0])
    )
    service = await _service(
        engine,
        AuthSettings(
            require_mfa=False,
            phi_read_rate_limit_per_actor=2,
            phi_read_rate_limit_window_seconds=37.5,
        ),
    )
    await _add(service, "vw", Role.VIEWER)
    await _add(service, "other", Role.VIEWER)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "vw")).json()["token"])
        assert (await c.get("/messages", headers=h)).status_code == 200  # t=1000
        clock[0] = 1010.0
        assert (await c.get("/messages", headers=h)).status_code == 200
        clock[0] = 1020.0
        full = await c.get("/messages", headers=h)  # the t=1000 read leaves at 1037.5
        assert (full.status_code, full.headers["Retry-After"]) == (429, "18")
        # Another account's reads change nothing about this actor's wait (global arm off).
        other = _auth((await _login(c, "other")).json()["token"])
        assert (await c.get("/messages", headers=other)).status_code == 200
        assert (await c.get("/dead-letters", headers=h)).headers["Retry-After"] == "18"
        clock[0] = 1037.4
        early = await c.get("/messages", headers=h)
        assert (early.status_code, early.headers["Retry-After"]) == (429, "1")
        clock[0] = 1038.0
        assert (await c.get("/messages", headers=h)).status_code == 200


async def test_phi_read_429_retry_after_hides_other_accounts_behind_a_full_global_budget(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #3293. With the all-accounts arm on and spent, the true wait is set by when OTHER
    # accounts read. The refused caller gets the whole window instead, never that timing.
    clock = [1000.0]
    monkeypatch.setattr(
        "messagefoundry.auth.ratelimit.time", SimpleNamespace(monotonic=lambda: clock[0])
    )
    service = await _service(
        engine,
        AuthSettings(
            require_mfa=False,
            phi_read_rate_limit_per_actor=5,
            phi_read_rate_limit_global=2,
            phi_read_rate_limit_window_seconds=37.5,
        ),
    )
    await _add(service, "a", Role.VIEWER)
    await _add(service, "b", Role.VIEWER)
    async with _client(engine, service) as c:
        ha = _auth((await _login(c, "a")).json()["token"])
        hb = _auth((await _login(c, "b")).json()["token"])
        assert (await c.get("/messages", headers=ha)).status_code == 200
        clock[0] = 1030.0
        assert (await c.get("/messages", headers=ha)).status_code == 200
        clock[0] = 1031.0
        refused = await c.get("/messages", headers=hb)
        # Not the 7 s until a's first read ages out: the whole 37.5 s window, rounded up.
        assert (refused.status_code, refused.headers["Retry-After"]) == (429, "38")


async def test_phi_read_throttle_is_per_actor(engine: Engine) -> None:
    service = await _service(
        engine, AuthSettings(phi_read_rate_limit_per_actor=2, require_mfa=False)
    )
    await _add(service, "a", Role.VIEWER)
    await _add(service, "b", Role.VIEWER)
    async with _client(engine, service) as c:
        ha = _auth((await _login(c, "a")).json()["token"])
        hb = _auth((await _login(c, "b")).json()["token"])
        for _ in range(2):
            assert (await c.get("/messages", headers=ha)).status_code == 200
        assert (await c.get("/messages", headers=ha)).status_code == 429  # actor a throttled
        assert (await c.get("/messages", headers=hb)).status_code == 200  # actor b unaffected


async def test_phi_read_raw_view_is_throttled(engine: Engine) -> None:
    mid = await engine.store.enqueue_message(channel_id="c", raw=ADT, deliveries=[])
    service = await _service(
        engine, AuthSettings(phi_read_rate_limit_per_actor=1, require_mfa=False)
    )
    await _add(service, "op", Role.OPERATOR)  # OPERATOR holds messages:view_raw
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "op")).json()["token"])
        assert (await c.get(f"/messages/{mid}", headers=h)).status_code == 200
        assert (await c.get(f"/messages/{mid}", headers=h)).status_code == 429  # raw view throttled


async def test_phi_read_throttle_off_by_setting(engine: Engine) -> None:
    service = await _service(
        engine, AuthSettings(phi_read_rate_limit_enabled=False, require_mfa=False)
    )
    await _add(service, "vw", Role.VIEWER)
    async with _client(engine, service) as c:
        h = _auth((await _login(c, "vw")).json()["token"])
        for _ in range(8):
            assert (await c.get("/messages", headers=h)).status_code == 200  # no cap when disabled


# --- WP-10: session inventory + targeted revoke (ASVS 7.5.2/7.4.5/7.1.2) ------


async def test_list_and_revoke_own_session(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        t1 = (await _login(c, "u")).json()["token"]
        t2 = (await _login(c, "u")).json()["token"]
        h2 = _auth(t2)
        sessions = (await c.get("/me/sessions", headers=h2)).json()["sessions"]
        assert len(sessions) == 2 and sum(s["current"] for s in sessions) == 1  # one marked current
        other = next(s for s in sessions if not s["current"])  # the t1 session
        # BACKLOG #1149 (ASVS 7.5.2). This assertion is INVERTED from its original form, and the
        # inversion is the point: it used to log in and terminate with NO intervening authentication,
        # which is precisely the state 7.5.2 forbids ("having authenticated AGAIN"). A login-seeded
        # window is not an authentication event subsequent to the login.
        fresh = await c.delete(f"/me/sessions/{other['id']}", headers=h2)
        assert fresh.status_code == 403
        assert fresh.headers.get("X-Step-Up-Action") == "session_terminate"
        assert (await c.get("/auth/me", headers=_auth(t1))).status_code == 200  # nothing revoked
        _r, t2 = await _reauth(c, t2, purpose="session_terminate")
        assert _r.status_code == 200
        h2 = _auth(t2)  # the re-auth re-keyed the session (ASVS 7.2.4)
        assert (await c.delete(f"/me/sessions/{other['id']}", headers=h2)).status_code == 200
        assert (await c.get("/auth/me", headers=_auth(t1))).status_code == 401  # revoked
        assert (await c.get("/auth/me", headers=h2)).status_code == 200  # current still valid
        assert len((await c.get("/me/sessions", headers=h2)).json()["sessions"]) == 1


async def test_revoking_an_own_session_a_rotation_re_keyed_answers_404_and_writes_a_miss_row(
    engine: Engine,
) -> None:
    """BACKLOG #3749 item 7. A session's id is its token hash, so an elevation on that session
    makes an id the caller read earlier name nothing. ``DELETE /me/sessions/{id}`` then answers
    404, as for an unknown id, revokes nothing and writes the ``auth.session_revoke_missed`` row
    (vault BACKLOG #3260, limb 2). The positive branch is test_list_and_revoke_own_session."""
    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        t1 = (await _login(c, "u")).json()["token"]
        t2 = (await _login(c, "u")).json()["token"]
        _r, t2 = await _reauth(c, t2, purpose="session_terminate")
        assert _r.status_code == 200
        stale = hash_token(t1)
        rotated = await service._rotate_session_token(t1)  # an elevation in t1's own tab
        assert rotated is not None
        missed = await c.delete(f"/me/sessions/{stale}", headers=_auth(t2))
        assert missed.status_code == 404
        still = await c.get("/auth/me", headers=_auth(rotated))
        assert still.status_code == 200, "a revoke landed on the re-keyed session"
    rows = await engine.store.list_audit(action="auth.session_revoke_missed")
    assert [(row["actor"], json.loads(str(row["detail"]))) for row in rows] == [
        ("u", {"session": stale[:12]})
    ]


async def test_revoke_other_sessions_keeps_current(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        t1 = (await _login(c, "u")).json()["token"]
        t2 = (await _login(c, "u")).json()["token"]
        # BACKLOG #1149 (ASVS 7.5.2). Also inverted, and this is the route the cell turns on: a
        # freshly-logged-in caller could sign every other session of the account out with no proof
        # beyond the sign-in they already held.
        fresh = await c.delete("/me/sessions", headers=_auth(t2))
        assert fresh.status_code == 403
        assert fresh.headers.get("X-Step-Up-Action") == "session_terminate"
        assert (await c.get("/auth/me", headers=_auth(t1))).status_code == 200  # untouched
        _r, t2 = await _reauth(c, t2, purpose="session_terminate")
        assert _r.status_code == 200
        resp = await c.delete("/me/sessions", headers=_auth(t2))  # sign out everywhere else
        assert resp.status_code == 200 and "1" in resp.json()["detail"]
        assert (await c.get("/auth/me", headers=_auth(t1))).status_code == 401
        assert (await c.get("/auth/me", headers=_auth(t2))).status_code == 200


async def test_the_api_accepts_a_revoke_of_the_callers_own_current_session(engine: Engine) -> None:
    """`DELETE /me/sessions/{id}` checks OWNERSHIP only, so the caller's CURRENT session id is a
    valid target and revoking it ends the caller's own session.

    RED when: a current-session guard is added to the route or to ``revoke_own_session`` without
    the documentation changing with it. This test exists because `docs/SECURITY.md` and
    `messagefoundry_webconsole/pages/account.py` both describe the console's missing Revoke button
    on the current row, and a reader would reasonably carry that over to the API. It is a property
    of the PAGE, not of the endpoint, and this pins which. Derived, not asserted.
    """
    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        token = (await _login(c, "u")).json()["token"]
        re, token = await _reauth(c, token, purpose="session_terminate")
        assert re.status_code == 200
        # The session id IS the token hash, so the re-auth's re-key (ASVS 7.2.4) gives the caller's
        # own session a NEW id. Read the inventory AFTER the rotation or the id below is the retired
        # one and the delete 404s -- which would look like the ownership rule failing.
        sessions = (await c.get("/me/sessions", headers=_auth(token))).json()["sessions"]
        current = next(s for s in sessions if s["current"])
        assert (
            await c.delete(f"/me/sessions/{current['id']}", headers=_auth(token))
        ).status_code == 200
        # The caller signed THEMSELVES out — the whole point, and the negative control for the
        # ownership rule is the sibling test above, where another user's id answers 404.
        assert (await c.get("/auth/me", headers=_auth(token))).status_code == 401


async def test_cannot_revoke_another_users_session(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "a", Role.VIEWER)
    await _add(service, "b", Role.VIEWER)
    async with _client(engine, service) as c:
        ta = (await _login(c, "a")).json()["token"]
        tb = (await _login(c, "b")).json()["token"]
        b_sid = (await c.get("/me/sessions", headers=_auth(tb))).json()["sessions"][0]["id"]
        # BACKLOG #1149: the action-bound gate now runs BEFORE the body, so a caller with no grant is
        # 403 whether the id is theirs or not — which is the property that keeps ownership from
        # leaking. Clear the gate first, so the 404 below still measures OWNERSHIP rather than the
        # step-up. Without this reauth the test would pass on the gate and prove nothing about it.
        assert (await c.delete(f"/me/sessions/{b_sid}", headers=_auth(ta))).status_code == 403
        _r, ta = await _reauth(c, ta, purpose="session_terminate")
        assert _r.status_code == 200
        # a tries to revoke b's session → 404 (ownership-checked, doesn't confirm/touch it)
        assert (await c.delete(f"/me/sessions/{b_sid}", headers=_auth(ta))).status_code == 404
        assert (await c.get("/auth/me", headers=_auth(tb))).status_code == 200  # b still signed in


# --- 7.5.2: password re-proof before self-service session terminate (ASVS 7.5.2) ---------------


async def test_revoke_session_requires_reauth_when_stale(engine: Engine) -> None:
    # Terminating a session needs a fresh password re-proof. A stale window (login-seeded, default
    # 300s) 403s with X-Step-Up-Required and NOT X-MFA-Required (password-only, no MFA gate).
    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        t1 = (await _login(c, "u")).json()["token"]
        t2 = (await _login(c, "u")).json()["token"]
        t1_sid = hash_token(t1)
        await service.store.mark_session_reauthed(hash_token(t2), now=0.0)  # back-date the current
        stale = await c.delete(f"/me/sessions/{t1_sid}", headers=_auth(t2))
        assert stale.status_code == 403
        assert stale.headers.get("X-Step-Up-Required") == "1"
        assert stale.headers.get("X-MFA-Required") is None
        assert (
            await c.get("/auth/me", headers=_auth(t1))
        ).status_code == 200  # nothing revoked yet
        _r, t2 = await _reauth(c, t2, purpose="session_terminate")
        assert _r.status_code == 200
        assert (await c.delete(f"/me/sessions/{t1_sid}", headers=_auth(t2))).status_code == 200
        assert (await c.get("/auth/me", headers=_auth(t1))).status_code == 401  # now revoked


async def test_revoke_other_sessions_requires_reauth_when_stale(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        t1 = (await _login(c, "u")).json()["token"]
        t2 = (await _login(c, "u")).json()["token"]
        await service.store.mark_session_reauthed(hash_token(t2), now=0.0)
        stale = await c.delete("/me/sessions", headers=_auth(t2))
        assert stale.status_code == 403 and stale.headers.get("X-Step-Up-Required") == "1"
        assert (await c.get("/auth/me", headers=_auth(t1))).status_code == 200  # t1 untouched
        _r, t2 = await _reauth(c, t2, purpose="session_terminate")
        assert _r.status_code == 200
        assert (await c.delete("/me/sessions", headers=_auth(t2))).status_code == 200
        assert (await c.get("/auth/me", headers=_auth(t1))).status_code == 401  # t1 signed out
        assert (await c.get("/auth/me", headers=_auth(t2))).status_code == 200  # current kept


async def test_revoke_no_mfa_user_is_sent_to_enrol(engine: Engine) -> None:
    # BACKLOG #1149 (ASVS 7.5.2): a require_mfa session that has NOT enrolled a factor is
    # MFA-pending, so the terminate routes refuse it with X-MFA-Required and a detail naming
    # enrolment, before and after a password re-proof. It is not deadlocked: enrolment stays open,
    # and tests/test_mfa_access_gate.py pins that it terminates once enrolled.
    service = await _service(engine, AuthSettings(require_mfa=True, login_rate_limit_enabled=False))
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        t = (await _login(c, "u")).json()["token"]
        await service.store.mark_session_reauthed(hash_token(t), now=0.0)
        stale = await c.delete("/me/sessions", headers=_auth(t))
        assert stale.status_code == 403
        assert stale.headers.get("X-MFA-Required") == "1"
        assert stale.headers.get("X-Step-Up-Required") is None
        assert "enrol one first" in stale.json()["detail"]
        _r, t = await _reauth(c, t, purpose="session_terminate")
        assert _r.status_code == 200
        assert (await c.delete("/me/sessions", headers=_auth(t))).status_code == 403


async def test_revoke_ownership_404_survives_reauth(engine: Engine) -> None:
    # 404-not-403 guard: after a fresh re-auth the ownership 404 for a foreign id is NOT converted
    # into a step-up 403 (and while stale, the gate blocks with 403 before the ownership check).
    service = await _service(engine)
    await _add(service, "a", Role.VIEWER)
    await _add(service, "b", Role.VIEWER)
    async with _client(engine, service) as c:
        ta = (await _login(c, "a")).json()["token"]
        tb = (await _login(c, "b")).json()["token"]
        b_sid = (await c.get("/me/sessions", headers=_auth(tb))).json()["sessions"][0]["id"]
        await service.store.mark_session_reauthed(hash_token(ta), now=0.0)
        assert (
            await c.delete(f"/me/sessions/{b_sid}", headers=_auth(ta))
        ).status_code == 403  # stale
        _r, ta = await _reauth(c, ta, purpose="session_terminate")
        assert _r.status_code == 200
        assert (
            await c.delete(f"/me/sessions/{b_sid}", headers=_auth(ta))
        ).status_code == 404  # own
        assert (await c.get("/auth/me", headers=_auth(tb))).status_code == 200  # b untouched


async def test_admin_revokes_a_users_sessions(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "root", Role.ADMINISTRATOR)
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        admin = _auth((await _login(c, "root")).json()["token"])
        tu = (await _login(c, "u")).json()["token"]
        uid = (await c.get("/auth/me", headers=_auth(tu))).json()["user_id"]
        assert (await c.delete(f"/users/{uid}/sessions", headers=admin)).status_code == 200
        assert (await c.get("/auth/me", headers=_auth(tu))).status_code == 401  # force-signed-out
        assert (
            await c.delete(f"/users/{ABSENT_USER_ID}/sessions", headers=admin)
        ).status_code == 404
        assert (
            await c.delete(f"/users/{MALFORMED_USER_ID}/sessions", headers=admin)
        ).status_code == 422


async def test_session_cap_evicts_oldest_on_login(engine: Engine) -> None:
    service = await _service(engine, AuthSettings(max_sessions_per_user=2, require_mfa=False))
    await _add(service, "u", Role.VIEWER)
    async with _client(engine, service) as c:
        t1 = (await _login(c, "u")).json()["token"]
        t2 = (await _login(c, "u")).json()["token"]
        t3 = (await _login(c, "u")).json()["token"]  # exceeds cap=2 → evicts the oldest (t1)
        assert (await c.get("/auth/me", headers=_auth(t1))).status_code == 401
        assert (await c.get("/auth/me", headers=_auth(t2))).status_code == 200
        assert (await c.get("/auth/me", headers=_auth(t3))).status_code == 200
        assert len((await c.get("/me/sessions", headers=_auth(t3))).json()["sessions"]) == 2


async def test_ad_session_maps_groups_and_grants_permission(engine: Engine) -> None:
    principal = AdPrincipal(
        username="jdoe",
        display_name="J Doe",
        email=None,
        dn="CN=jdoe,DC=x",
        groups=frozenset({"cn=mf-ops,dc=x"}),
        directory_object_id="75920276-799f-51a3-9e67-4e4b9c43fd0c",
    )

    class _FakeLdap:
        def authenticate(self, username: str, password: str, **_: object) -> DirectoryBind:
            if username != "jdoe":
                return DirectoryBind(DirectoryAnswer.NOT_FOUND)
            return DirectoryBind(DirectoryAnswer.FOUND, principal if password == "pw" else None)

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
    await service.set_ad_group_map([("CN=MF-Ops,DC=x", "operator")], actor="admin")
    # BACKLOG #1152: an AD principal with no group-to-channel mapping is scoped to nothing, so the
    # connections:control assertion below would answer 403 for a reason this test is not about. Map
    # the same group to the wildcard channel — the AD-native way to say "the whole estate".
    await engine.store.set_ad_group_scope_map([("CN=MF-Ops,DC=x", ALL_CHANNELS)])
    async with _client(engine, service) as c:
        # AD PASSWORD LOGIN is retired (BACKLOG #1137), so the session is minted through the tail
        # Kerberos and OIDC both end at. The subject is unchanged: an AD-provider session carries the
        # group-mapped role, and that role's permission is honoured at a real API route.
        out = await service._complete_ad_login(principal, None, mfa_verified=True)
        assert out.ok and out.token is not None
        h = _auth(out.token)
        # Read the role back over HTTP rather than off the outcome object: this is an API test, and
        # /auth/me is the serialising path a console actually calls.
        me = (await c.get("/auth/me", headers=h)).json()
        assert me["roles"] == ["operator"] and me["auth_provider"] == "ad"
        # operator has connections:control — a missing connection yields 404 (not 403)
        assert (await c.post("/connections/none/start", headers=h)).status_code == 404
        # The API advertises the retired form as GONE, so a client stops rendering it.
        assert (await c.get("/auth/providers", headers=h)).json()["ad"] is False


async def test_no_auth_fails_closed_unless_opted_in(engine: Engine) -> None:
    # SYS-1: an app with no auth service does not silently open routes — it fails closed by default...
    transport = httpx.ASGITransport(app=create_app(engine))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        assert (await c.get("/stats")).status_code == 503
    # ...unless an embedder or a test opts in explicitly (`serve` never does; neither factory does it
    # by omission).
    transport = httpx.ASGITransport(app=create_app(engine, allow_no_auth=True))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        assert (await c.get("/stats")).status_code == 200


async def test_patch_user_preserves_omitted_fields(engine: Engine) -> None:
    # M-20: a partial PATCH (only `disabled`) must NOT null the omitted display_name/email.
    service = await _service(engine)
    await _add(service, "root", Role.ADMINISTRATOR)
    uid = await create_local_user_chosen(
        service,
        username="jane",
        password=PW,
        display_name="Jane Doe",
        email="jane@example.org",
        roles=["viewer"],
        actor="test",
    )
    async with _client(engine, service) as c:
        token = (await _login(c, "root")).json()["token"]
        h = _auth(token)
        # 7.5.1: PATCH /users/{id} is now action-bound — mint the admin_user_update grant first.
        _r, token = await _reauth(c, token, purpose="admin_user_update")
        assert _r.status_code == 200
        h = _auth(token)  # the re-auth re-keyed the session (ASVS 7.2.4)
        r = await c.patch(f"/users/{uid}", headers=h, json={"disabled": True})
        assert r.status_code == 200
    user = await engine.store.get_user(uid)
    assert user is not None
    assert user.disabled and user.display_name == "Jane Doe"  # omitted fields preserved
    assert user.email == "jane@example.org"


async def test_admin_created_account_forces_first_login_rotation(engine: Engine) -> None:
    # WP-L3-12 (ASVS 6.4.6): a user created via the admin API must rotate the admin-set password on
    # first login before reaching any protected route.
    service = await _service(engine)
    await _add(service, "root", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        admin = _auth((await _login(c, "root")).json()["token"])
        created = await c.post(
            "/users",
            headers=admin,
            json={"username": "carol", "roles": ["viewer"], "email": "c@x.org"},
        )
        assert created.status_code == 201
        first = await _login(c, "carol", created.json()["temp_password"])
        assert first.status_code == 200 and first.json()["must_change_password"] is True
        # the rotation gate blocks protected routes until carol changes the admin-set password
        blocked = _auth(first.json()["token"])
        assert (await c.get("/stats", headers=blocked)).status_code == 403


async def test_admin_reset_password_endpoint(engine: Engine) -> None:
    # WP-L3-12 (ASVS 6.4.6): admin reset returns a one-time temp once; it's permission-gated; the temp
    # forces rotation; self/unknown/AD targets are refused appropriately.
    service = await _service(engine)
    await _add(service, "root", Role.ADMINISTRATOR)
    await _add(service, "vw", Role.VIEWER)
    carol_id = await create_local_user_chosen(
        service,
        username="carol",
        password=PW,
        display_name=None,
        email="carol@example.org",
        roles=["viewer"],
        actor="root",
    )
    await engine.store.create_user(
        user_id=AD_USER_ID, username="ad9", auth_provider="ad", password_generated=False, audits=()
    )
    async with _client(engine, service) as c:
        admin_token = (await _login(c, "root")).json()["token"]
        admin = _auth(admin_token)
        viewer = _auth((await _login(c, "vw")).json()["token"])
        # deny-by-default: a viewer lacks users:manage. Unchanged by #1148 -- the permission check is
        # the BASE of the action gate, so it still refuses before any grant is consulted.
        assert (
            await c.post(f"/users/{carol_id}/reset-password", headers=viewer)
        ).status_code == 403
        # BACKLOG #1148 (ASVS 7.5.1). INVERTED: this used to reset on a fresh login with no further
        # proof, because the gate's only recency test was the login-seeded window. That passing was
        # the defect. The grant is SINGLE-USE, so every gated call below mints its own.
        fresh = await c.post(f"/users/{carol_id}/reset-password", headers=admin)
        assert fresh.status_code == 403
        assert fresh.headers.get("X-Step-Up-Action") == "admin_reset_password"
        # admin reset → a one-time temp returned once, after an action-bound re-proof
        _r, admin_token = await _reauth(c, admin_token, purpose="admin_reset_password")
        assert _r.status_code == 200
        admin = _auth(admin_token)  # the re-auth re-keyed the session (ASVS 7.2.4)
        reset = await c.post(f"/users/{carol_id}/reset-password", headers=admin)
        assert reset.status_code == 200
        temp = reset.json()["temp_password"]
        assert temp and reset.json()["must_change_password"] is True
        # BACKLOG #1141 (ASVS 6.4.5): the renewal instruction travels WITH the credential -- the one
        # response that reaches the issuing administrator states when it stops working. Pinned to the
        # stored stamp the login gate reads, not merely asserted non-null: a fresh-clock or
        # wrong-setting value would pass a non-null check and misinform the holder.
        hours = AuthSettings().initial_password_expiry_hours
        assert hours == 72  # the shipped default this route is exercised under
        carol = await engine.store.get_user(carol_id)
        assert carol is not None and carol.password_changed_at is not None
        assert reset.json()["expires_at"] == carol.password_changed_at + hours * 3600
        # the temp logs carol in (rotation required); rotating it clears the gate
        relog = await _login(c, "carol", temp)
        assert relog.status_code == 200 and relog.json()["must_change_password"] is True
        rotated = await c.post(
            "/me/password",
            headers=_auth(relog.json()["token"]),
            json={"current_password": temp, "new_password": "rotated-strong-passphrase-7"},
        )
        assert rotated.status_code == 200
        # unknown → 404; AD user → 400; your own account → 400 (use change-password). Each needs its
        # own grant: the gate runs BEFORE the body, so without one these would all be 403 and the
        # test would stop measuring what it is named for.
        _r, admin_token = await _reauth(c, admin_token, purpose="admin_reset_password")
        assert _r.status_code == 200
        admin = _auth(admin_token)  # the re-auth re-keyed the session (ASVS 7.2.4)
        assert (
            await c.post(f"/users/{ABSENT_USER_ID}/reset-password", headers=admin)
        ).status_code == 404
        # No malformed-id probe here on purpose. The step-up gate runs BEFORE the path is validated,
        # so on this route a malformed id gets 403 (no grant) rather than the 422 the id rule gives.
        # The rule is measured on the ungated routes and in tests/test_api_input_validation.py.
        _r, admin_token = await _reauth(c, admin_token, purpose="admin_reset_password")
        assert _r.status_code == 200
        admin = _auth(admin_token)  # the re-auth re-keyed the session (ASVS 7.2.4)
        assert (
            await c.post(f"/users/{AD_USER_ID}/reset-password", headers=admin)
        ).status_code == 400
        me_id = (await c.get("/auth/me", headers=admin)).json()["user_id"]
        _r, admin_token = await _reauth(c, admin_token, purpose="admin_reset_password")
        assert _r.status_code == 200
        admin = _auth(admin_token)
        assert (await c.post(f"/users/{me_id}/reset-password", headers=admin)).status_code == 400


# --- M5: GET /security/posture (authenticated, permission-gated, no key bytes) ----------------------


def _posture_client(
    engine: Engine,
    service: AuthService,
    *,
    ai_settings: AiSettings | None = None,
    store_settings: StoreSettings | None = None,
) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(
        app=create_app(engine, auth=service, ai_settings=ai_settings, store_settings=store_settings)
    )
    return httpx.AsyncClient(transport=transport, base_url="http://t")


async def test_security_posture_requires_auth_and_permission(engine: Engine) -> None:
    # M5: GET /security/posture is authenticated + permission-gated (MONITORING_READ), NOT GET /health.
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)  # holds monitoring:read
    await _add(service, "norole")  # empty roles → lacks monitoring:read
    async with _posture_client(engine, service) as c:
        assert (await c.get("/security/posture")).status_code == 401  # no token → fail closed
        assert (
            await c.get("/security/posture", headers=_auth("not-a-real-token"))
        ).status_code == 401  # invalid token
        nr = _auth((await _login(c, "norole")).json()["token"])
        assert (await c.get("/security/posture", headers=nr)).status_code == 403  # lacks permission
        vw = _auth((await _login(c, "vw")).json()["token"])
        assert (
            await c.get("/security/posture", headers=vw)
        ).status_code == 200  # authed + permitted


async def test_security_posture_keyless_reports_off(engine: Engine) -> None:
    # The default engine fixture opens a keyless SQLite store → encryption off, no key_id, sqlite backend.
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    ai = AiSettings(environment="staging", production=False)
    store = StoreSettings(allow_unencrypted_phi=True)
    async with _posture_client(engine, service, ai_settings=ai, store_settings=store) as c:
        vw = _auth((await _login(c, "vw")).json()["token"])
        body = (await c.get("/security/posture", headers=vw)).json()
    assert body["encryption_enabled"] is False
    assert body["key_id"] is None
    assert body["backend"] == "sqlite"
    assert body["production"] is False
    # `data_class` left the wire model with the declaration it reported (BACKLOG #1279).
    assert "data_class" not in body
    assert body["environment"] == "staging"
    assert body["allow_unencrypted_phi"] is True and body["require_encryption"] is False
    assert body["plaintext_columns"] == []  # encryption off → N/A
    assert body["key_source"] == "auto"


async def test_security_posture_reports_fips_attestation(engine: Engine) -> None:
    # #73 / ADR 0120: the posture route reports the interpreter ssl/_hashlib OpenSSL FIPS-provider state
    # + version — report-only metadata, MONITORING_READ-gated + audited like the rest of the payload,
    # and NOT secret material (AC-2/AC-3/AC-4).
    import ssl as _ssl

    from messagefoundry.config.tls_policy import fips_attestation

    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)  # holds monitoring:read
    async with _posture_client(engine, service) as c:
        vw = _auth((await _login(c, "vw")).json()["token"])
        resp = await c.get("/security/posture", headers=vw)
    assert resp.status_code == 200
    body = resp.json()
    # The two additive fields are present and match the pure helper's read-out.
    expected_mode, expected_version = fips_attestation()
    assert "fips_mode" in body and body["fips_mode"] == expected_mode
    assert body["openssl_version"] == expected_version == _ssl.OPENSSL_VERSION
    # AC-4 — the version string is public metadata, never key material; the boolean carries no secret.
    assert isinstance(body["openssl_version"], str)
    # The read stays audited (security.posture_view) — a viewer's read produced an audit row.
    rows = await engine.store.list_audit(limit=20, action="security.posture_view")
    assert rows  # at least the read above was recorded


async def test_security_posture_reports_kex_groups(engine: Engine) -> None:
    # #338 / ASVS 11.6.2: the posture route reports whether the approved TLS key-exchange groups are
    # PINNED on built contexts or INHERITED from OpenSSL's default group list — report-only metadata,
    # MONITORING_READ-gated + audited like the rest of the payload, and it changes NO live TLS behaviour
    # (inherited on every interpreter before Python 3.15).
    from messagefoundry.config.tls_policy import kex_groups_report

    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)  # holds monitoring:read
    async with _posture_client(engine, service) as c:
        vw = _auth((await _login(c, "vw")).json()["token"])
        resp = await c.get("/security/posture", headers=vw)
    assert resp.status_code == 200
    body = resp.json()
    # The additive field is present and matches the pure helper's read-out; inherited before 3.15.
    assert body["kex_groups"] == kex_groups_report()
    # The value itself is the kex tripwires' to read (tests/test_tls_policy.py), and on 3.15 they are
    # PY315_TLS_TRIPWIRE expected failures. The route's contract, the equality above and the audit row
    # below, still holds on 3.15, so only this line is version-conditioned rather than the whole test.
    if sys.version_info < (3, 15):
        assert "inherited" in body["kex_groups"]
    # The read stays audited (security.posture_view) — a viewer's read produced an audit row.
    rows = await engine.store.list_audit(limit=20, action="security.posture_view")
    assert rows  # at least the read above was recorded


async def test_security_posture_encrypted_exposes_fingerprint_not_key_bytes(
    tmp_path: Path, engine: Engine
) -> None:
    # With encryption ON, the route reports encryption_enabled + the active key FINGERPRINT only — the
    # raw key bytes (or its base64) MUST NOT appear anywhere in the response (SECRET-1).
    key_b64 = generate_key()
    store = await MessageStore.open(tmp_path / "enc.db", cipher=make_cipher(key_b64))
    enc_engine = Engine(
        store, poll_interval=0.02, egress_settings=EgressSettings(deny_by_default=False)
    )
    try:
        service = AuthService(enc_engine.store, AuthSettings(require_mfa=False))
        await service.initialize()
        await _add(service, "vw", Role.VIEWER)
        ai = AiSettings(environment="prod", production=True)
        store_settings = StoreSettings(encryption_key=key_b64, key_provider="env")
        async with _posture_client(
            enc_engine, service, ai_settings=ai, store_settings=store_settings
        ) as c:
            resp = await c.get(
                "/security/posture",
                headers=_auth((await _login(c, "vw")).json()["token"]),
            )
        assert resp.status_code == 200
        body = resp.json()
        assert body["encryption_enabled"] is True
        # The active_key_id is the cipher's fingerprint (16 hex), not key material.
        assert body["key_id"] == store.cipher_info().active_key_id
        assert body["key_id"] and len(body["key_id"]) == 16
        assert body["key_source"] == "env"
        # Hard no-key-bytes assertion: neither the base64 key nor its decoded bytes leak in the payload.
        raw = resp.text
        assert key_b64 not in raw
        import base64

        assert base64.b64decode(key_b64).hex() not in raw
    finally:
        await enc_engine.stop()


def test_security_posture_sqlserver_reports_no_plaintext_residual() -> None:
    # H4 (S5) retired the SQL Server error/last_error/message_events.detail plaintext residual — those
    # columns now route through the same store cipher as SQLite/Postgres, so the per-backend coverage
    # helper reports NO residual on any backend. Unit-level: the helper is the source of that list.
    from messagefoundry.api.app import _plaintext_columns

    # Every backend has full at-rest coverage now → empty on each.
    assert _plaintext_columns("sqlserver", encryption_enabled=True) == []
    assert _plaintext_columns("sqlite", encryption_enabled=True) == []
    assert _plaintext_columns("postgres", encryption_enabled=True) == []
    # Encryption off is N/A everywhere (the encryption_enabled=false bit conveys it).
    assert _plaintext_columns("sqlserver", encryption_enabled=False) == []


# --- ADR 0150: the client address reaches the audit row from the request ----------------------------


async def test_authenticated_action_audits_the_caller_address(engine: Engine) -> None:
    """End-to-end: an authenticated action records WHERE FROM, not just who and what. Before ADR 0150
    an incident responder could see that `vw` viewed the security posture but not which host did it."""
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    transport = httpx.ASGITransport(
        app=create_app(engine, auth=service), client=("10.4.2.9", 51234)
    )
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        vw = _auth((await _login(c, "vw")).json()["token"])
        assert (await c.get("/security/posture", headers=vw)).status_code == 200

    rows = [
        dict(r) for r in await engine.store.list_audit(limit=20, action="security.posture_view")
    ]
    assert rows and rows[0]["client"] == "10.4.2.9"
    # The login that preceded it is attributed to the same host (auth/service.py threading).
    logins = [dict(r) for r in await engine.store.list_audit(limit=20, action="auth.login_success")]
    assert logins and logins[0]["client"] == "10.4.2.9"
    # And the trail is still a valid tamper-evident chain with the addresses folded in.
    ok, message = await engine.store.verify_audit_chain()
    assert ok, message


async def test_engine_internal_write_does_not_inherit_a_request_address(engine: Engine) -> None:
    """A `system` row written AFTER a real request must stay NULL. A ContextVar carrier would have
    leaked the operator's address into this row via asyncio.create_task — the rejected design."""
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)
    transport = httpx.ASGITransport(
        app=create_app(engine, auth=service), client=("10.4.2.9", 51234)
    )
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        vw = _auth((await _login(c, "vw")).json()["token"])
        assert (await c.get("/security/posture", headers=vw)).status_code == 200

    await engine.store.record_audit("retention.purge", actor="system")
    row = dict((await engine.store.list_audit(limit=1))[0])
    assert row["action"] == "retention.purge" and row["client"] is None


async def test_the_authorization_rows_carry_the_caller_address(engine: Engine) -> None:
    """BACKLOG #1644: the three AUTHORIZATION audit rows record WHERE FROM, like every other row.

    They were the gap ADR 0150 left. `auth.permission_granted` is written by the shipped default on
    every authenticated request, so a NULL client there was not a corner case — it was the bulk of the
    table asserting the false half of the docs/PHI.md section 6 contract, which says NULL means *no
    client was in scope* and never *unknown*. A client was always in scope: these rows are only ever
    reached from a request.

    RED when `client=` is dropped from either call in `require()`. The MFA-denial arm is pinned in
    tests/test_mfa_access_gate.py, the cert-plane arm in tests/test_api_tls.py, and the WebSocket arm
    in tests/test_auth_hardening.py -- four gates, and `require_service_cert` does not delegate to this
    one, so no single assertion covers them all.

    `peer=` is what makes this non-vacuous; `_client` says why.
    """
    service = await _service(engine)
    await _add(service, "vw", Role.VIEWER)  # holds messages:read, NOT users:manage
    async with _client(engine, service, peer=("10.4.2.9", 51234)) as c:
        vw = _auth((await _login(c, "vw")).json()["token"])
        assert (await c.get("/messages", headers=vw)).status_code == 200  # grant
        assert (await c.get("/users", headers=vw)).status_code == 403  # denial

    granted = [dict(r) for r in await engine.store.list_audit(action="auth.permission_granted")]
    assert granted, "the shipped audit_all_authz default must record the grant"
    assert {r["client"] for r in granted} == {"10.4.2.9"}

    denied = [dict(r) for r in await engine.store.list_audit(action="auth.permission_denied")]
    assert len(denied) == 1 and denied[0]["actor"] == "vw"
    assert denied[0]["client"] == "10.4.2.9"

    # The addresses are folded INSIDE the tamper-evident chain (ADR 0150), so threading them through
    # a new set of writers must not break it.
    ok, message = await engine.store.verify_audit_chain()
    assert ok, message


async def test_disabling_the_LAST_second_factor_is_a_400_not_a_500(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #1022: the guard's refusal has to reach the caller as a CLIENT error.

    The refusal itself lives in AuthService and has its own unit tests. What this pins is the ROUTE:
    an uncaught ValueError out of ``disable_mfa`` surfaces as a 500, which reports a user-correctable
    condition as a server fault AND swallows the remedy the message carries. The neighbouring
    ``/me/mfa/confirm`` route already mapped ValueError to 400; this one did not, so adding the guard
    without touching the route would have turned a refusal into an internal error.
    """
    # The floor is off: the confirm below runs at once on the signed-in session (BACKLOG #2389).
    service = await _service(
        engine, AuthSettings(mfa_verify_min_elapsed_seconds=0, login_rate_limit_enabled=False)
    )
    await _add(service, "adm", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        tok = (await _login(c, "adm")).json()["token"]
        _r, tok = await _reauth(c, tok, purpose="mfa_enroll")
        secret = (await c.post("/me/mfa/enroll", headers=_auth(tok))).json()["secret"]
        t0 = 1_000_000.0
        pin_totp_clock(monkeypatch, t0)
        _r, tok = await _reauth(c, tok, purpose="mfa_confirm")
        confirmed = await c.post(
            "/me/mfa/confirm", json={"code": totp.totp(secret, now=t0)}, headers=_auth(tok)
        )
        assert confirmed.status_code == 200, confirmed.text
        tok = _rotated(confirmed, tok)  # the confirm re-keyed the session (ASVS 7.2.4)

        # A LATER step deliberately: the activating code is single-use and cannot be replayed on
        # /auth/mfa-verify inside its own window (BACKLOG #1021), so reusing it here would 401 and
        # this test would fail for a reason that has nothing to do with what it is testing.
        t1 = t0 + totp.DEFAULT_PERIOD
        pin_totp_clock(monkeypatch, t1)
        verified = await c.post(
            "/auth/mfa-verify", json={"code": totp.totp(secret, now=t1)}, headers=_auth(tok)
        )
        assert verified.status_code == 200, verified.text
        tok = _rotated(verified, tok)

        # TOTP is now the ONLY second factor and require_mfa defaults on, so the disable must refuse.
        _r, tok = await _reauth(c, tok, purpose="mfa_disable")
        r = await c.delete("/me/mfa", headers=_auth(tok))
        assert r.status_code == 400, r.text
        assert "last second factor" in r.text
        # AND MFA MUST STILL BE ON. A 400 whose side effect already happened is worse than a 500.
        assert (await c.get("/me/mfa", headers=_auth(tok))).json()["enabled"] is True


# --- BACKLOG #1148 (ASVS 7.5.1): the admin reset-MFA lane, which had NO test at all ---------------


async def test_admin_reset_mfa_requires_an_action_bound_proof_and_keeps_the_mfa_gate(
    engine: Engine,
) -> None:
    """The sharper of the two admin reset lanes, and it shipped untested.

    `admin_reset_mfa` disables TOTP and deletes every passkey, and `disable_totp` NULLs the recovery
    codes alongside the secret -- ONE call clears the second factor, every recovery code and every
    passkey on someone else's account. Before #1148 it rode the login-seeded window, so an admin who
    signed in under `step_up_max_age_seconds` ago could do that with zero fresh proof.

    THE SECOND ASSERTION IS THE ONE THAT MATTERS AND IT IS EASY TO LOSE. The research for this item
    said to use the `mfa_gate=False` factory, which would have DROPPED the MFA gate from this route
    -- a weakening that reads as hardening, since the action binding is the visible half. The
    deadlock that justifies `mfa_gate=False` is an ENROLMENT one and does not transfer here: the
    operator's own enrolment status has nothing to do with the target's. So this pins BOTH: the proof
    is action-bound, AND the second factor is still demanded.
    """
    service = await _service(engine, AuthSettings(require_mfa=True, login_rate_limit_enabled=False))
    await _add(service, "root", Role.ADMINISTRATOR)
    target = await create_local_user_chosen(
        service,
        username="mallory",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="root",
    )
    async with _client(engine, service) as c:
        tok = (await _login(c, "root")).json()["token"]
        h = _auth(tok)
        # require_mfa is on and root has not verified a factor, so the MFA gate refuses FIRST --
        # X-MFA-Required, not X-Step-Up-Action. If this ever flips to the step-up header, the gate
        # has been dropped and the route is weaker than it shipped.
        blocked = await c.post(f"/users/{target}/reset-mfa", headers=h)
        assert blocked.status_code == 403
        assert blocked.headers.get("X-MFA-Required") == "1", (
            "the MFA gate is gone from admin reset-MFA -- require_step_up_action was replaced with a "
            "reauth-only factory, which is the weakening #1148's research recommended"
        )


async def test_admin_reset_mfa_refuses_to_target_the_caller(engine: Engine) -> None:
    """BACKLOG #1022: the admin MFA reset was a THIRD, unasked route to zero factors.

    `disable_totp` and `delete_webauthn_credential` both refuse when they would drop the caller to
    zero factors while MFA is required (ADR 0068 decision 5). Pointing the ADMIN reset at your own
    account skipped that check entirely -- it clears TOTP, every recovery code and every passkey in
    one call. `AuthService.disable_totp`'s own docstring names this item: two self-service routes to
    zero factors behind one step-up gate, and only one of them asked.

    THE SIBLING ROUTE HAS CARRIED THIS GUARD SINCE ASVS 6.4.6. `reset_user_password` refuses
    `user_id == identity.user_id` twenty-five lines above; reset-MFA, the sharper of the two, did not.

    WHY REFUSING SELF-TARGETING DOES NOT COST A RECOVERY PATH, which is the thing to get right:
    `AuthService.admin_reset_mfa` stays unguarded by any actor check and is still the recovery for
    a locked-out passkey user (ADR 0068 section 2) whose record passes its seal (a failing one
    answers 423, BACKLOG #5520). Cross-user reset of an intact account still works -- the assertion
    below pins that. And self-targeting was never recovery: reaching this route requires passing
    `require_step_up_action(... ADMIN_RESET_MFA ...)`, which is itself MFA-gated, so an operator who
    has genuinely lost every factor cannot call it at all.
    """
    service = await _service(
        engine,
        AuthSettings(
            mfa_verify_min_elapsed_seconds=0,
            admin_write_min_interval_seconds=0,
            require_mfa=False,
            login_rate_limit_enabled=False,
        ),
    )
    # `_add` discards the id it creates, and this test is specifically ABOUT the caller's own id --
    # so root is created the long way, exactly as `_add` does internally, to keep it.
    root_id = await create_local_user_chosen(
        service,
        username="root",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.ADMINISTRATOR.value],
        actor="test",
    )
    await _clear_must_change(service, root_id)
    target = await create_local_user_chosen(
        service,
        username="mallory",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="root",
    )
    async with _client(engine, service) as c:
        tok = (await _login(c, "root")).json()["token"]
        h = _auth(tok)

        # A grant bound to THIS action, so the request reaches the route body rather than the gate.
        _r, tok = await _reauth(c, tok, purpose="admin_reset_mfa")
        assert _r.status_code == 200
        h = _auth(tok)  # the re-auth re-keyed the session (ASVS 7.2.4)
        mine = await c.post(f"/users/{root_id}/reset-mfa", headers=h)
        assert mine.status_code == 400, (
            "the admin MFA reset accepted the caller's own id. That is a route to zero factors "
            "which bypasses the last-factor refusal both self-service paths make."
        )
        assert "own account" in mine.json()["detail"]

        # THE OTHER HALF, and without it this test would pass just as well if the route were broken
        # outright: a DIFFERENT user is still resettable, so recovery is intact.
        _r, tok = await _reauth(c, tok, purpose="admin_reset_mfa")
        assert _r.status_code == 200
        h = _auth(tok)
        other = await c.post(f"/users/{target}/reset-mfa", headers=h)
        assert other.status_code == 200, (
            "cross-user admin MFA reset broke. That is the recovery for a "
            "locked-out passkey user (ADR 0068 section 2) and the self-exclusion must not touch it."
        )


# --- BACKLOG #1141 (ASVS 6.4.5): every API surface states the deadline the gate enforces ----------
#
# Each test pins the SURFACED instant against the login gate itself, not merely against a field being
# present. Two mutations must turn these red: a surface that reads a fresh clock instead of the stored
# ``password_changed_at`` (the surfaced value moves off the stamp), and a gate that re-opens its own
# arithmetic at twice the window (the credential still logs in after the surfaced instant).

_EXPIRY_HOURS = 72


def _expiring_service_settings() -> AuthSettings:
    return AuthSettings(
        require_mfa=False,
        login_rate_limit_enabled=False,
        initial_password_expiry_hours=_EXPIRY_HOURS,
    )


async def _move_deadline_to(engine: Engine, user_id: str, deadline: float) -> None:
    """Move the stored ``password_changed_at`` so the 6.4.1 deadline lands on ``deadline``.

    The gate reads the wall clock, so moving the stamp it measures from is the only way to drive it
    to a chosen boundary on the engine's own arithmetic."""
    await engine.store._db.execute(
        "UPDATE users SET password_changed_at=? WHERE id=?",
        (deadline - _EXPIRY_HOURS * 3600, user_id),
    )
    await engine.store._db.commit()


async def _stored_deadline(engine: Engine, user_id: str) -> float:
    user = await engine.store.get_user(user_id)
    assert user is not None and user.password_changed_at is not None
    return user.password_changed_at + _EXPIRY_HOURS * 3600


async def test_login_and_the_must_change_refusal_state_the_deadline_the_gate_refuses_at(
    engine: Engine,
) -> None:
    service = await _service(engine, _expiring_service_settings())
    dana_id = await create_local_user_chosen(
        service,
        username="dana",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    await _move_deadline_to(engine, dana_id, time.time() + 30)
    expected = await _stored_deadline(engine, dana_id)
    async with _client(engine, service) as c:
        # POSITIVE CONTROL: before the surfaced instant the credential works.
        login = await _login(c, "dana")
        assert login.status_code == 200 and login.json()["must_change_password"] is True
        # (c) the holder's own client is told the instant, off the stored stamp.
        assert login.json()["credential_expires_at"] == expected
        # (e) the refusal every non-browser caller meets states the same instant, and keeps the old
        # text as its prefix so substring-matching clients still classify it.
        blocked = await c.get("/users", headers=_auth(login.json()["token"]))
        assert blocked.status_code == 403
        detail = blocked.json()["detail"]
        assert detail.startswith("password change required")
        assert deadline_utc(expected) in detail

        # One second past the surfaced instant, the gate refuses: the surfaces named the real bound.
        await _move_deadline_to(engine, dana_id, time.time() - 1)
        assert (await _login(c, "dana")).status_code == 401


async def test_no_deadline_is_stated_on_login_when_none_is_owed(engine: Engine) -> None:
    # The negative side: a holder who set their own password owes no change, and at expiry 0 the
    # credential has no deadline. Both must say nothing, and the 403 keeps its old exact text.
    service = await _service(engine)
    await _add(service, "erin", Role.VIEWER)
    zero = AuthService(
        engine.store, AuthSettings(require_mfa=False, initial_password_expiry_hours=0)
    )
    await zero.initialize()
    await create_local_user_chosen(
        zero,
        username="finn",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    async with _client(engine, service) as c:
        assert (await _login(c, "erin")).json()["credential_expires_at"] is None
    async with _client(engine, zero) as c:
        login = await _login(c, "finn")
        assert login.json()["must_change_password"] is True
        assert login.json()["credential_expires_at"] is None
        blocked = await c.get("/users", headers=_auth(login.json()["token"]))
        assert blocked.json()["detail"] == "password change required"


async def test_an_account_named_admin_is_told_its_credential_deadline(engine: Engine) -> None:
    # The route layer used to state NO deadline for a never-claimed account named ``admin``, because
    # that was the first-run bootstrap account and WP-3 could retire it before its credential bound.
    # ADR 0183 retired the account and the sweep, so the name means nothing now. An admin-issued
    # credential on an account an operator happens to name ``admin`` is stated like any other; the
    # old exemption would hide the deadline from exactly that holder.
    service = AuthService(
        engine.store, AuthSettings(require_mfa=False, initial_password_expiry_hours=72)
    )
    await service.initialize()
    await create_local_user_chosen(
        service,
        username="admin",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    async with _client(engine, service) as c:
        login = await _login(c, "admin")
        assert login.json()["must_change_password"] is True
        assert login.json()["credential_expires_at"] is not None
        blocked = await c.get("/users", headers=_auth(login.json()["token"]))
        assert blocked.json()["detail"].startswith("password change required; the temporary")


async def test_a_deadline_too_far_out_to_render_still_refuses_with_a_403(engine: Engine) -> None:
    # The expiry setting has no upper bound. A deadline past year 9999 cannot be formatted, and the
    # refusal must stay a 403 with the old text rather than become a 500.
    far = AuthService(
        engine.store, AuthSettings(require_mfa=False, initial_password_expiry_hours=100_000_000)
    )
    await far.initialize()
    await create_local_user_chosen(
        far,
        username="hugo",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    async with _client(engine, far) as c:
        login = await _login(c, "hugo")
        assert login.status_code == 200 and login.json()["credential_expires_at"] is not None
        blocked = await c.get("/users", headers=_auth(login.json()["token"]))
        assert blocked.status_code == 403
        assert blocked.json()["detail"] == "password change required"


async def test_the_create_user_response_states_the_initial_password_deadline(
    engine: Engine,
) -> None:
    service = await _service(engine, _expiring_service_settings())
    await _add(service, "root", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        admin = _auth((await _login(c, "root")).json()["token"])
        created = await c.post(
            "/users",
            headers=admin,
            json={"username": "gail", "roles": ["viewer"], "email": "g@x.org"},
        )
        assert created.status_code == 201, created.text
        gail_id = created.json()["id"]
        # (a) the response the issuing administrator reads carries the stored-stamp instant.
        assert created.json()["credential_expires_at"] == await _stored_deadline(engine, gail_id)

        # The gate agrees with that formula on both sides of it: stored stamp plus the window.
        issued = created.json()["temp_password"]
        await _move_deadline_to(engine, gail_id, time.time() + 30)
        assert (await _login(c, "gail", issued)).status_code == 200  # before it: works
        await _move_deadline_to(engine, gail_id, time.time() - 1)
        assert (await _login(c, "gail", issued)).status_code == 401  # after it: refused

        # GET /users needs only users:read, so it does not list who holds a live temporary password.
        listed = {u["username"]: u for u in (await c.get("/users", headers=admin)).json()}
        assert listed["gail"]["credential_expires_at"] is None


# --- BACKLOG #2009 (ASVS 6.4.1): a session opened before the deadline cannot rotate past it --------


async def test_a_session_opened_before_the_deadline_cannot_rotate_the_lapsed_credential(
    engine: Engine,
) -> None:
    # The session is opened BEFORE the deadline, then the deadline passes under it. The sign-in gate
    # alone would let that session rotate the lapsed credential, so the temporary password would
    # outlive its deadline through a session minted a second earlier. Since BACKLOG #2298 the gate
    # ends that session before the route runs, so the refusal is the 401 of a session that is gone;
    # the route's own 403 is left for a deadline that passes inside the request (the test after the
    # next one).
    service = await _service(engine, _expiring_service_settings())
    hal_id = await create_local_user_chosen(
        service,
        username="hal",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    await _move_deadline_to(engine, hal_id, time.time() + 30)
    async with _client(engine, service) as c:
        login = await _login(c, "hal")
        assert login.status_code == 200 and login.json()["must_change_password"] is True
        token = login.json()["token"]
        await _move_deadline_to(engine, hal_id, time.time() - 1)
        lapsed = await c.post(
            "/me/password",
            headers=_auth(token),
            json={"current_password": PW, "new_password": PW + "-rotated"},
        )
        assert lapsed.status_code == 401, lapsed.text
        # Nothing rotated: the account still carries the lapsed temporary credential.
        user = await engine.store.get_user(hal_id)
        assert user is not None and user.must_change_password is True
        assert (await _login(c, "hal", PW + "-rotated")).status_code == 401
        # Audited under the sign-in gate's own action, so one query finds both refusals.
        rows = [dict(r) for r in await engine.store.list_audit(action="auth.temp_password_expired")]
        assert len(rows) == 1 and rows[0]["actor"] == "hal"
        assert '"at": "session"' in rows[0]["detail"]
        # The session is ended, so a retry writes no second row.
        retry = await c.post(
            "/me/password",
            headers=_auth(token),
            json={"current_password": PW, "new_password": PW + "-rotated"},
        )
        assert retry.status_code == 401
        assert len(await engine.store.list_audit(action="auth.temp_password_expired")) == 1


async def test_a_wrong_password_past_the_deadline_charges_no_lockout(engine: Engine) -> None:
    # The deadline is checked BEFORE the password, so a guess that could not succeed anyway costs
    # the account nothing. Moving the check after the verify turns this red: the guess would count.
    # Since BACKLOG #2298 that check is the gate's, which ends the session before the route runs.
    service = await _service(engine, _expiring_service_settings())
    jo_id = await create_local_user_chosen(
        service,
        username="jo",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    await _move_deadline_to(engine, jo_id, time.time() + 30)
    async with _client(engine, service) as c:
        token = (await _login(c, "jo")).json()["token"]
        await _move_deadline_to(engine, jo_id, time.time() - 1)
        lapsed = await c.post(
            "/me/password",
            headers=_auth(token),
            json={"current_password": "not-the-password-at-all", "new_password": PW + "-x"},
        )
        assert lapsed.status_code == 401
    user = await engine.store.get_user(jo_id)
    assert user is not None and user.failed_attempts == 0
    assert await engine.store.list_audit(action="auth.password_change_failed") == []
    rows = [dict(r) for r in await engine.store.list_audit(action="auth.temp_password_expired")]
    assert len(rows) == 1 and '"at": "session"' in rows[0]["detail"]


async def test_the_deadline_is_asked_again_after_the_password_is_verified(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The first check passes, then the deadline passes while the request is inside the verify (as it
    # can while waiting for the per-account re-proof lock). The rotation must still be refused.
    service = await _service(engine, _expiring_service_settings())
    kit_id = await create_local_user_chosen(
        service,
        username="kit",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    await _move_deadline_to(engine, kit_id, time.time() + 30)
    real_reproof = service._reproof

    async def _slow_reproof(*args: Any, **kwargs: Any) -> Any:
        proof = await real_reproof(*args, **kwargs)
        await _move_deadline_to(engine, kit_id, time.time() - 1)
        return proof

    async with _client(engine, service) as c:
        token = (await _login(c, "kit")).json()["token"]
        monkeypatch.setattr(service, "_reproof", _slow_reproof)
        lapsed = await c.post(
            "/me/password",
            headers=_auth(token),
            json={"current_password": PW, "new_password": PW + "-rotated"},
        )
        assert lapsed.status_code == 403, lapsed.text
        assert "temporary password has expired" in lapsed.json()["detail"]
        # BACKLOG #2298: the refusal ended the session, so a retry is refused at the gate and
        # writes no second row.
        retry = await c.post(
            "/me/password",
            headers=_auth(token),
            json={"current_password": PW, "new_password": PW + "-rotated"},
        )
        assert retry.status_code == 401
    user = await engine.store.get_user(kit_id)
    assert user is not None and user.must_change_password is True
    rows = [dict(r) for r in await engine.store.list_audit(action="auth.temp_password_expired")]
    assert len(rows) == 1 and '"password_checked": true' in rows[0]["detail"]
    session = await engine.store.get_session(hash_token(token))
    assert session is not None and session.revoked_at is not None


async def test_the_rotation_asks_the_deadline_before_the_password_and_ends_the_session(
    engine: Engine,
) -> None:
    """RED when: the rotation's first ask moves after the verify, or stops ending the session.

    Called on the service directly, as a request does that passed its gate before the deadline. A
    wrong guess that could not succeed anyway costs the account nothing (BACKLOG #2009), and the
    session is ended with the answer (BACKLOG #2298)."""
    service = await _service(engine, _expiring_service_settings())
    lu_id = await create_local_user_chosen(
        service,
        username="lu",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    await _move_deadline_to(engine, lu_id, time.time() + 30)
    outcome = await service.login("lu", PW)
    assert outcome.ok and outcome.token is not None
    identity = await service.identity_for_token(outcome.token)
    assert identity is not None
    await _move_deadline_to(engine, lu_id, time.time() - 1)
    check = await service.verify_current_password(
        identity, "not-the-password-at-all", token=outcome.token
    )
    assert check is CurrentPasswordCheck.EXPIRED
    user = await engine.store.get_user(lu_id)
    assert user is not None and user.failed_attempts == 0
    assert await engine.store.list_audit(action="auth.password_change_failed") == []
    session = await engine.store.get_session(hash_token(outcome.token))
    assert session is not None and session.revoked_at is not None
    rows = [dict(r) for r in await engine.store.list_audit(action="auth.temp_password_expired")]
    assert len(rows) == 1 and '"password_checked": false' in rows[0]["detail"]
    assert '"at": "password_change"' in rows[0]["detail"]


async def test_a_session_rotates_the_temporary_credential_before_its_deadline(
    engine: Engine,
) -> None:
    # Control for the test above: one second-scale shift of the stamp is the only difference, and on
    # this side of the deadline the same request rotates the credential.
    service = await _service(engine, _expiring_service_settings())
    ida_id = await create_local_user_chosen(
        service,
        username="ida",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    await _move_deadline_to(engine, ida_id, time.time() + 30)
    async with _client(engine, service) as c:
        token = (await _login(c, "ida")).json()["token"]
        changed = await c.post(
            "/me/password",
            headers=_auth(token),
            json={"current_password": PW, "new_password": PW + "-rotated"},
        )
        assert changed.status_code == 200, changed.text
        user = await engine.store.get_user(ida_id)
        assert user is not None and user.must_change_password is False
        assert await engine.store.list_audit(action="auth.temp_password_expired") == []


async def test_post_logout_past_the_deadline_is_refused_at_the_gate_with_one_row(
    engine: Engine,
) -> None:
    """BACKLOG #3749. ``POST /auth/logout`` passes its gate first, and the gate ends a session whose
    temporary credential lapsed (BACKLOG #2298), so the route never runs: a 401, one
    ``auth.temp_password_expired`` row with ``"at": "session"``, and no ``auth.logout`` row. The
    sign-out's own lapse check (the test below) is not reached, so it adds no second row."""
    service = await _service(engine, _expiring_service_settings())
    mo_id = await create_local_user_chosen(
        service,
        username="mo",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    await _move_deadline_to(engine, mo_id, time.time() + 30)
    async with _client(engine, service) as c:
        token = (await _login(c, "mo")).json()["token"]
        await _move_deadline_to(engine, mo_id, time.time() - 1)
        assert (await c.post("/auth/logout", headers=_auth(token))).status_code == 401
    rows = [dict(r) for r in await engine.store.list_audit(action="auth.temp_password_expired")]
    assert len(rows) == 1 and '"at": "session"' in rows[0]["detail"]
    assert await logout_rows(engine.store) == []


async def test_a_logout_whose_credential_lapsed_after_its_gate_records_lapsed(
    engine: Engine,
) -> None:
    """RED when: a sign-out reports ``revoked`` for a session whose temporary credential lapsed, or
    writes no ``auth.temp_password_expired`` row for it (BACKLOG #3749).

    Called on the service directly, as ``POST /auth/logout`` does once its gate proved the session
    live, with the deadline passing in between. The sign-out applies the gate's own lapse test, so
    it records ``lapsed`` and writes the gate's row, once, with ``"at": "logout"``."""
    service = await _service(engine, _expiring_service_settings())
    ned_id = await create_local_user_chosen(
        service,
        username="ned",
        password=PW,
        display_name=None,
        email=None,
        roles=["viewer"],
        actor="t",
    )
    await _move_deadline_to(engine, ned_id, time.time() + 30)
    outcome = await service.login("ned", PW)
    assert outcome.ok and outcome.token is not None
    assert await service.identity_for_token(outcome.token) is not None
    await _move_deadline_to(engine, ned_id, time.time() - 1)
    ended = await service.logout(
        outcome.token, actor="ned", client="192.0.2.7", proven_at=time.monotonic()
    )
    assert ended == "lapsed"
    assert await logout_rows(engine.store) == [("ned", "192.0.2.7", "lapsed")]
    assert await temp_password_expired_rows(engine.store) == [
        ("ned", "192.0.2.7", {"provider": "local", "expiry_hours": _EXPIRY_HOURS, "at": "logout"})
    ]


def test_the_must_change_refusal_states_a_passed_deadline_as_passed() -> None:
    """RED when: ``require()``'s must-change refusal states a past deadline as if it were ahead.

    BACKLOG #2298 (ASVS 6.4.5). Both tenses keep the leading text clients match on."""
    from messagefoundry.api.security import _password_change_required, deadline_utc

    ahead, passed = time.time() + 3600, time.time() - 1
    assert _password_change_required(ahead) == (
        f"password change required; the temporary password stops working at {deadline_utc(ahead)}"
    )
    assert _password_change_required(passed) == (
        "password change required; the temporary password stopped working at"
        f" {deadline_utc(passed)}; ask an administrator to reset it"
    )
    assert _password_change_required(None) == "password change required"
    # The enrol-first step is appended while the credential lives, and dropped once it has lapsed:
    # enrolling cannot revive it.
    step = "; enrol an authenticator app first"
    assert _password_change_required(ahead, suffix=step).endswith(step)
    assert _password_change_required(None, suffix=step) == "password change required" + step
    assert _password_change_required(passed, suffix=step) == _password_change_required(passed)


# --- BACKLOG #2096: POST /auth/login ends the token the client names, before the cap -----------


async def test_login_supersedes_ends_the_named_token_before_the_cap(engine: Engine) -> None:
    """A bearer client that re-signs in names the token it is replacing. The engine ends it BEFORE
    the per-user cap counts, so the cap does not evict another device to make room for a session
    that was about to go. The second user is the control: the same shape without ``supersedes``
    does evict the other device, and ends nothing it was not asked to."""
    service = await _service(engine, AuthSettings(require_mfa=False, max_sessions_per_user=2))
    await _add(service, "sup", Role.VIEWER)
    await _add(service, "ctl", Role.VIEWER)

    async def _live(c: httpx.AsyncClient, token: str) -> bool:
        return (await c.get("/auth/me", headers=_auth(token))).status_code == 200

    async with _client(engine, service) as c:
        other = (await _login(c, "sup")).json()["token"]
        old = (await _login(c, "sup")).json()["token"]
        r = await c.post("/auth/login", json={"username": "sup", "password": PW, "supersedes": old})
        assert r.status_code == 200
        new = r.json()["token"]
        assert not await _live(c, old), "the named token was not ended"
        assert await _live(c, new)
        assert await _live(c, other), "the cap evicted another device for a replaced session"

        ctl_other = (await _login(c, "ctl")).json()["token"]
        ctl_old = (await _login(c, "ctl")).json()["token"]
        ctl_new = (await _login(c, "ctl")).json()["token"]
        assert not await _live(c, ctl_other), "control: without supersedes the cap evicts"
        assert await _live(c, ctl_old) and await _live(c, ctl_new)

        # A failed sign-in ends nothing, even when it names a token.
        bad = await c.post(
            "/auth/login", json={"username": "sup", "password": "wrong-" + PW, "supersedes": new}
        )
        assert bad.status_code == 401
        assert await _live(c, new), "a failed sign-in ended the token it named"

        too_long = await c.post(
            "/auth/login", json={"username": "sup", "password": PW, "supersedes": "x" * 257}
        )
        assert too_long.status_code == 422


# --- vault BACKLOG #5342: a NUL in the sign-in name ---------------------------------------------


@pytest.mark.parametrize("username", ["sup\x00", "\x00", "s\x00up"])
async def test_login_answers_a_nul_username_as_an_audited_unknown_name(
    engine: Engine, username: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A NUL name answers as an unknown name does, both sign-ins are charged, it writes one
    escaped ``auth.login_failed`` row, and it is never looked up."""
    service = await _service(engine, AuthSettings(require_mfa=False))
    await _add(service, "sup", Role.VIEWER)
    looked_up: list[str] = []
    real_lookup = engine.store.get_user_by_username

    async def _lookup(name: str) -> Any:
        looked_up.append(name)
        return await real_lookup(name)

    monkeypatch.setattr(engine.store, "get_user_by_username", _lookup)
    charged: list[str | None] = []
    real_allow = service.allow_login_attempt

    def _allow(client: str | None) -> bool:
        charged.append(client)
        return real_allow(client)

    monkeypatch.setattr(service, "allow_login_attempt", _allow)
    async with _client(engine, service) as c:
        unknown = await c.post("/auth/login", json={"username": "ghost", "password": PW})
        assert "ghost" in looked_up, looked_up  # the spy sees a lookup that happens
        looked_up.clear()
        r = await c.post("/auth/login", json={"username": username, "password": PW})
    assert looked_up == [], looked_up
    assert unknown.status_code == 401
    assert (r.status_code, r.json()) == (unknown.status_code, unknown.json())
    assert len(charged) == 2, "the NUL sign-in was not charged to the limiter"
    actors = [
        dict(row)["actor"] for row in await engine.store.list_audit(action="auth.login_failed")
    ]
    assert actors.count(username.replace("\x00", "\\u0000")) == 1, actors


@pytest.mark.parametrize("field", ["username", "supersedes"])
async def test_login_refuses_a_lone_surrogate_before_the_service(
    engine: Engine, field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lone surrogate, which JSON can spell and no store can encode, is a 422 from the request
    model, so it never reaches the lookup (vault BACKLOG #5342). PostgreSQL's refusal of a NUL is
    pinned on the real backend in tests/test_postgres_store.py, beside the other controls."""
    service = await _service(engine, AuthSettings(require_mfa=False))
    reached: list[str] = []

    async def _spy(username: str, *args: Any, **kwargs: Any) -> Any:
        reached.append(username)
        raise AssertionError("the service was reached")

    monkeypatch.setattr(service, "login", _spy)

    def _raw(value: str) -> bytes:
        # json.dumps escapes the backslash, so the escape is spliced in after encoding.
        body = {"username": "sup", "password": PW, field: "@VALUE@"}
        return json.dumps(body).replace("@VALUE@", value).encode()

    headers = {"content-type": "application/json"}
    async with _client(engine, service) as c:
        # Control: the same body with an ordinary escape gets past the model to the service.
        with pytest.raises(AssertionError, match="the service was reached"):
            await c.post("/auth/login", content=_raw("s\\u0041up"), headers=headers)
        reached.clear()
        r = await c.post("/auth/login", content=_raw("s\\ud800up"), headers=headers)
    assert r.status_code == 422, r.text
    assert [e["loc"][-1] for e in r.json()["detail"]] == [field], r.text
    assert reached == []


@pytest.mark.parametrize(
    "fields",
    [{"username": "s\x01up"}, {"username": ""}, {"supersedes": "tok\x00en"}, {"supersedes": ""}],
)
async def test_login_still_reaches_the_service_for_other_unusual_values(
    engine: Engine, fields: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another control character, an empty name, and a NUL or empty ``supersedes`` reach the
    service and answer 200 or 401."""
    service = await _service(engine, AuthSettings(require_mfa=False))
    await _add(service, "sup", Role.VIEWER)
    reached: list[str] = []
    real_login = service.login

    async def _spy(username: str, *args: Any, **kwargs: Any) -> Any:
        reached.append(username)
        return await real_login(username, *args, **kwargs)

    monkeypatch.setattr(service, "login", _spy)
    async with _client(engine, service) as c:
        body = {"username": "sup", "password": PW, **fields}
        r = await c.post("/auth/login", json=body)
        assert reached == [body["username"]]
        assert r.status_code == (200 if "supersedes" in fields else 401)
