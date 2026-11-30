# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Signed-in /ui browser clients for the console suite, and the seeding each needs.

A sibling helper module rather than fixtures in ``conftest.py`` (the pattern ``_soft_webauthn.py``
already uses here): these are plain functions a test composes, not state pytest should inject.

They exist because two input-validation modules -- ``test_ui_input_substitution.py`` and
``test_ui_input_rules.py`` -- need the same six steps to reach a /ui route at all: an auth service,
an ASGI client over the mounted console, a provisioned local user with an explicit channel scope, a
cookie login, and for the JSON-parity tests a bearer token. Two copies drift, and the copy that
drifts silently is ``_provision``, whose BACKLOG #1152 channel-scope grant is the difference between
a test that measures input validation and one that measures an RBAC denial.
"""

from __future__ import annotations

import asyncio
import html
import re
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from starlette.datastructures import Headers
from starlette.responses import RedirectResponse
from starlette.types import Message, Receive, Scope, Send

from messagefoundry.api import create_app
from messagefoundry.auth import totp
from messagefoundry.auth.identity import ALL_CHANNELS
from messagefoundry.auth.ldap import AdPrincipal, DirectoryAnswer, DirectoryProbe
from messagefoundry.auth.passwords import hash_password
from messagefoundry.auth.service import AuthService, EnrolmentCodeIssueRefused
from messagefoundry.config.settings import AuthSettings
from messagefoundry.pipeline import Engine
from messagefoundry_webconsole._auth import UI_CSP
from messagefoundry_webconsole._security import UiFetchMetadataMiddleware, build_ui_csp

#: >=15 characters, no app or vendor terms -- satisfies the ASVS password policy (WP-3).
PW = "a-strong-test-passphrase"  # >=15, no app/vendor terms: satisfies the ASVS policy (WP-3)

#: Set ``extensions={HEADERLESS_UI_REQUEST: True}`` on one request to send it as a program would,
#: with no fetch metadata at all. ``conftest.py`` otherwise gives a state-changing /ui request the
#: ``Sec-Fetch-Site`` a browser sends; the refusal tests need the request left alone.
HEADERLESS_UI_REQUEST = "mf_headerless_ui_request"

#: A synthetic ADT^A01, the one message these suites seed. Never real PHI (CLAUDE.md section 9).
ADT = "MSH|^~\\&|S|F|R|RF|20260604||ADT^A01|MSG1|P|2.5.1\rPID|1||100^^^H^MR||DOE^JANE\r"

#: The same-origin header the console's CSRF guard requires on a /ui POST.
SAME_ORIGIN = {"Sec-Fetch-Site": "same-origin"}

_IDP_HOP_REFRESH = re.compile(r'<meta http-equiv="refresh" content="0;url=([^"]*)">')
_IDP_HOP_LINK = re.compile(r'<a href="([^"]*)">Continue</a>')


def idp_url(resp: httpx.Response) -> str:
    """The URL a federated START leg sends the browser to, read from its navigating page.

    ``POST /ui/oidc/start`` and ``POST /ui/reauth/oidc`` answer 200 with ``pages.idp_handoff``,
    never a 303, because the console's ``form-action 'self'`` would block a redirect to the IdP.
    Fails unless the response is that page and its refresh and its fallback link name one URL.
    """
    assert resp.status_code == 200, (resp.status_code, resp.headers.get("location"))
    assert "location" not in resp.headers
    refresh = _IDP_HOP_REFRESH.findall(resp.text)
    link = _IDP_HOP_LINK.findall(resp.text)
    assert len(refresh) == 1 and len(link) == 1, resp.text
    url = html.unescape(refresh[0])
    assert html.unescape(link[0]) == url
    return url


#: An authorization URL standing in for the one the engine builds, with characters the old 303's
#: Location percent-quoted (a double quote, angle brackets, a backslash) and characters it left
#: alone that the hop's markup must still escape (an ampersand, a single quote).
HOSTILE_IDP_URL = "https://idp.example/authorize?client_id=c&state=a\"b<c>'d&p=e\\f&x=1"

_NONCE_IN_CSP = re.compile(r"'nonce-([A-Za-z0-9_-]+)'")


def assert_idp_hop(resp: httpx.Response, url: str) -> None:
    """``resp`` is a start leg's navigating page to the very target the old 303 sent for ``url``
    (Starlette's ``RedirectResponse`` Location), escaped where it sits in the markup, under the
    console's own /ui CSP, unchanged: ``build_ui_csp`` where a nonce is bound, else the static
    ``UI_CSP``. Both carry ``form-action 'self'`` and name no IdP origin."""
    old_location = RedirectResponse(url, status_code=303).headers["location"]
    assert idp_url(resp) == old_location
    escaped = html.escape(old_location, quote=True)
    assert resp.text.count(escaped) == 2, resp.text  # the refresh and the fallback link
    policies = resp.headers.get_list("content-security-policy")
    assert len(policies) == 1, policies
    nonce = _NONCE_IN_CSP.search(policies[0])
    assert policies[0] == (build_ui_csp(nonce.group(1)) if nonce else UI_CSP)


def origin_check_request(
    method: str, headers: Mapping[str, str] | Sequence[tuple[str, str]], **state: Any
) -> Any:
    """The fewest request attributes ``_auth.assert_same_origin`` reads, for driving it directly.

    ``headers`` is a mapping, or ``(name, value)`` pairs where one name may repeat, as on the wire.
    ``state`` overrides the app-state posture, which defaults to the ``Host`` fallback: no public
    origin and no proxy in front of a loopback bind.
    """
    pairs = headers.items() if isinstance(headers, Mapping) else headers
    raw = [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in pairs]
    posture = {"public_origin": None, "loopback": False, "webauthn_rp_from_request": True}
    return SimpleNamespace(
        method=method,
        headers=Headers(raw=raw),
        app=SimpleNamespace(state=SimpleNamespace(**{**posture, **state})),
    )


async def fetch_metadata_answer(
    method: str, headers: Sequence[tuple[str, str]], path: str = "/ui/login"
) -> tuple[int, bytes]:
    """Put one request through ``UiFetchMetadataMiddleware`` alone, in front of an app that
    answers 200 with the body ``inner``, and return the status and body that came back.

    ``headers`` are ``(name, value)`` pairs, so one name may repeat, as on the wire."""

    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"inner"})

    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    sent: list[Message] = []

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers],
    }
    await UiFetchMetadataMiddleware(inner)(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return int(status), body


async def auth_service(engine: Engine) -> AuthService:
    """An initialized auth service with MFA off.

    ``require_mfa=False`` because these suites exercise input validation and their fixtures never
    enroll an authenticator; an MFA gate would refuse before any input was read.
    """
    service = AuthService(
        engine.store, AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False)
    )
    await service.initialize()
    return service


def ui_client(engine: Engine, service: AuthService, **app_kwargs: Any) -> httpx.AsyncClient:
    """An ASGI client over the engine app with the console mounted -- the real ``mount_ui`` path.
    ``app_kwargs`` reach ``create_app``, for a test that needs, say, an uploads store."""
    transport = httpx.ASGITransport(
        app=create_app(engine, auth=service, serve_ui=True, **app_kwargs)
    )
    return httpx.AsyncClient(transport=transport, base_url="http://t")


class PresentDirectory:
    """A directory that confirms ``principal`` as present and enabled, whatever name is asked.
    Since BACKLOG #3061 the two enrolment legs ask the directory about a directory account first,
    and with none wired they refuse, so a test that enrols one wires this. Synthetic data only."""

    def __init__(self, principal: AdPrincipal) -> None:
        self.principal = principal

    def probe_principal(self, username: str, *, object_id: str | None = None) -> DirectoryProbe:
        return DirectoryProbe(DirectoryAnswer.FOUND, self.principal)


async def provision(service: AuthService, username: str, roles: list[str]) -> str:
    """Create a local user who can actually sign in, and return its id.

    Two steps beyond ``create_local_user`` and both are load-bearing. BACKLOG #1152 made an UNSET
    channel scope deny, so the estate is granted explicitly or every route 403s on scope rather than
    reaching the input under test. And the must-change-password flag is cleared, or the first
    request redirects to the password-change page instead of the route.
    """
    user_id = await create_local_user_chosen(
        service,
        username=username,
        password=PW,
        display_name=None,
        email=None,
        roles=roles,
        actor="test",
    )
    await service.set_channel_scope(user_id, [ALL_CHANNELS], actor="test")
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


async def cookie_login(client: httpx.AsyncClient, username: str) -> None:
    """Sign in over /ui/login, leaving the session cookie on ``client``.

    200 or 303 both mean signed in: the console 303s to the dashboard and renders 200 in the cases
    where it lands somewhere else, and which one is not what these suites are measuring.
    """
    r = await client.post("/ui/login", data={"username": username, "password": PW})
    assert r.status_code in (200, 303), f"login for {username!r} returned {r.status_code}"


async def bearer(client: httpx.AsyncClient, username: str) -> dict[str, str]:
    """A native bearer header, so a test can ask the JSON twin the SAME question.

    The /ui cookie is confined to /ui and is rejected on the JSON API, so it cannot stand in for
    this -- which is the whole reason a parity test pays for a second login.
    """
    token = (await client.post("/auth/login", json={"username": username, "password": PW})).json()[
        "token"
    ]
    return {"Authorization": f"Bearer {token}"}


async def seed_message(engine: Engine, raw: str = ADT, control_id: str = "MSG1") -> str:
    """One delivered-shaped message in the store, so a filter has something to include or exclude.
    ``raw`` and ``control_id`` default to the synthetic ``ADT``; pass another body to seed it."""
    return await engine.store.enqueue_message(
        channel_id="ch1",
        raw=raw,
        deliveries=[("archive", raw)],
        control_id=control_id,
        message_type="ADT^A01",
        source_type="file",
    )


async def create_local_user_chosen(service: AuthService, *, password: str, **kwargs: Any) -> str:
    """Create a local account through ``create_local_user``, then give it ``password``.

    NAMED WITHOUT "password" ON PURPOSE (CodeQL alert 229, BACKLOG #1131). CodeQL's clear-text-
    logging rule treats the return of any call whose NAME matches its password heuristic as a
    password. This returns a user id, and under the old name ``create_local_user_with_password`` that
    id reached ``log.exception`` in ``approvals.py`` and was flagged as a logged password. The same
    fix as alert 227 (PR 1761): keep "password", "passphrase", "secret", "token", "account" and
    "cert" out of the name.

    ADR 0197 Amendment A made the engine generate every created account's credential, so
    ``create_local_user`` takes no password. Tests written before it need an account whose password
    they know, in the state they were written against: must-change, holder-chosen
    (``password_generated`` unset, so lockable), unclaimed. This writes that state over the
    generated one. The amendment's own tests call ``create_local_user`` directly. Returns the id.
    """
    created = await service.create_local_user(**kwargs)
    await service.store.set_password(
        created.user_id,
        password_hash=await asyncio.to_thread(hash_password, password),
        must_change_password=True,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )
    return created.user_id


def issue_continuation(client: httpx.AsyncClient, next_path: str) -> None:
    """Record ``next_path`` as a continuation the console issued to ``client``'s session.

    Stands in for the step-up gate's 303, which records it (vault BACKLOG #2764): ``/ui/reauth``
    auto-submits only an issued continuation. For a test whose subject is what the continuation
    DOES, not how it was issued; the issuing itself is driven end to end in the ``test_webui_*.py`` files."""
    from messagefoundry_webconsole._auth import _ISSUED_CONTINUATIONS

    token = client.cookies.get("mf_session")
    assert token, "issue_continuation needs a signed-in client"
    _ISSUED_CONTINUATIONS.issue(token, next_path)


async def mint_bound_proof(client: httpx.AsyncClient, next_path: str) -> None:
    """Re-authenticate toward ``next_path`` so ``/ui/reauth`` mints the action-bound grant that
    continuation's registration names (vault BACKLOG #2625). The continuation is issued first, as
    the step-up gate's refusal would issue it, so an auto-retry target takes the grant as well as an
    unlock page does. For a test whose subject is what the action does, not the proof it takes."""
    issue_continuation(client, next_path)
    r = await client.post(
        "/ui/reauth", data={"next": next_path, "password": PW}, headers=SAME_ORIGIN
    )
    assert r.status_code in (200, 303), f"re-auth toward {next_path!r} returned {r.status_code}"


@contextmanager
def held_totp_code(secret: str, *, steps_ahead: int = 0) -> Iterator[str]:
    """A live TOTP code for ``secret``, with the ``totp`` clock held at the instant it was made.

    For a test that hands a code it generated straight to the service, such as an enrolment
    confirm. The service checks it against ``totp``'s own clock, under the default skew of 0 steps,
    so a 30 s step boundary that falls between generating the code and checking it refuses a
    correct code. That is right for the product and wrong for a fixture. Merge-queue run
    37562580245 (2026-10-07) shows it: ``auth.mfa_enroll_started`` at 1791340619.998,
    ``auth.mfa_failed`` with ``phase=enroll`` at 1791340620.000, and 1791340620 is a multiple of 30.

    The clock is held only inside the ``with`` block, and only on the ``totp`` module, so every
    other clock stays real. A clock the caller has already pinned is read and held as it is, and
    restored afterwards. ``steps_ahead`` holds the clock that many time steps later, for a code the
    replay guard has not yet seen at a step an earlier code in the test consumed."""
    instant = totp.wall_clock() + steps_ahead * totp.DEFAULT_PERIOD
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(totp, "time", SimpleNamespace(time=lambda: instant))
        yield totp.totp(secret, now=instant)


def hold_auth_wall_clock(monkeypatch: pytest.MonkeyPatch, now: list[float]) -> None:
    """Hold the auth service's and the store's ``time.time()`` at ``now[0]``; ``monotonic()``
    stays real.

    Both, because the store stamps a session's mint and the service reads the login-to-MFA floor
    against it (BACKLOG #3194). One held clock makes the elapsed time the test's own choice however
    slow the runner is. Move ``now[0]`` only forward: a clock behind a session's own stamps ends
    the session."""
    held = SimpleNamespace(time=lambda: now[0], monotonic=time.monotonic)
    monkeypatch.setattr("messagefoundry.auth.service.time", held)
    monkeypatch.setattr("messagefoundry.store.store.time", held)


async def enrolment_code_for(service: AuthService, user_id: str) -> str | None:
    """ADR 0207: a fresh enrolment code for a directory account's first factor, issued as the host
    command issues one, or ``None`` where none is issued (a local account, a disabled one, or one
    that already holds a factor). The engine mints it; nothing here is a real credential."""
    try:
        issued = await service.issue_enrolment_code(
            user_id, actor="test-host", issuer_id=None, via="host"
        )
    except EnrolmentCodeIssueRefused:
        return None
    return issued.code
