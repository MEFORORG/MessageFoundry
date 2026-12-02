# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The /ui MFA gate must audit its refusals, as the JSON plane's gate already does.

BACKLOG #1197, ASVS 16.3.2. ``AuthService.audit_mfa_denied`` states the reason in its own docstring:
the MFA gate sits ABOVE the permission loop, so ``audit_permission_denied`` never fires for a refusal
there. Without a row of its own, a stolen password-only cookie could walk the whole authenticated
``/ui`` surface and leave the trail completely silent.

The engine's HTTP and WebSocket gates both call it. ``require_ui`` did not, so on a first deployment
the silence would sit on the plane a human actually uses.

Each test names the mutation that must turn it RED.
"""

from __future__ import annotations

import ast
from collections.abc import Awaitable, Callable
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest
from _ui_clients import create_local_user_chosen, held_totp_code
from fastapi import Request, WebSocket

import messagefoundry_webconsole._auth as ui_auth
from messagefoundry.api import create_app
from messagefoundry.api.security import client_ip
from messagefoundry.auth import Role
from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings
from messagefoundry.pipeline import Engine

PW = "a-strong-test-passphrase"  # >=15, no app/vendor terms -- satisfies the ASVS policy (WP-3)

#: The audit action the engine's own gates write. The console must write the SAME one: a
#: console-specific action name would satisfy a "something was logged" test while leaving any query
#: written against the engine's vocabulary blind to the console's refusals.
_ACTION = "auth.mfa_denied"


async def _service(engine: Engine, **kw: object) -> AuthService:
    service = AuthService(engine.store, AuthSettings(login_rate_limit_enabled=False, **kw))  # type: ignore[arg-type]
    await service.initialize()
    return service


#: httpx's own ASGITransport default peer, named rather than left implicit so no call site here can
#: fall to a None client (tests/test_api_auth.py ``_client`` states why, BACKLOG #1644).
_DEFAULT_PEER = ("127.0.0.1", 123)

#: A named, non-loopback peer (TEST-NET-2) for the tests whose subject is the audited ADDRESS.
_PEER = ("198.51.100.23", 40123)


def _client(
    engine: Engine, service: AuthService, *, peer: tuple[str, int] = _DEFAULT_PEER
) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(
        app=create_app(engine, auth=service, serve_ui=True), client=peer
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
    user = await service.store.get_user(user_id)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        user_id,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
    )
    return user_id


async def _login(c: httpx.AsyncClient, username: str = "op") -> httpx.Response:
    return await c.post("/ui/login", data={"username": username, "password": PW})


async def _mfa_denials(engine: Engine) -> list[dict[str, object]]:
    return [r for r in await engine.store.list_audit(limit=200) if r["action"] == _ACTION]


async def test_a_confined_navigation_writes_an_mfa_denial_row(engine: Engine) -> None:
    """RED when: the audit_mfa_denied call is removed from require_ui.

    THE CONTROL IS THE FIRST ASSERTION, and it is not decoration. This suite's other MFA tests would
    all still pass against a console that logged nothing, so a bare "there is a row" check here could
    only fail for reasons unrelated to the gate. Asserting the trail is EMPTY before the navigation
    means the row that appears afterwards was written by the refusal and not by the login that
    preceded it.
    """
    service = await _service(engine, require_mfa=True)
    await _add(service, "op", Role.OPERATOR)

    async with _client(engine, service) as c:
        assert (await _login(c)).status_code == 303

        assert await _mfa_denials(engine) == [], (
            "the login itself wrote an mfa_denied row, so a row found after the navigation below "
            "would prove nothing about the gate"
        )

        r = await c.get("/ui/messages")
        assert r.status_code == 303 and r.headers["location"] == "/ui/mfa"

    rows = await _mfa_denials(engine)
    assert len(rows) == 1, f"expected exactly one {_ACTION} row for one refusal, got {len(rows)}"
    assert rows[0]["actor"] == "op"
    assert "/ui/messages" in str(rows[0]["detail"]), (
        "the row must name the path that was refused, or it cannot tell an investigator what a "
        f"stolen cookie reached. detail={rows[0]['detail']!r}"
    )


async def test_each_refused_navigation_is_recorded_separately(engine: Engine) -> None:
    """RED when: the audit is hoisted somewhere it fires once per session.

    An enumeration attempt is a SEQUENCE of refusals. One row for the first and silence after it
    would hide exactly the walk this audit exists to make visible.
    """
    service = await _service(engine, require_mfa=True)
    await _add(service, "op", Role.OPERATOR)

    async with _client(engine, service) as c:
        await _login(c)
        for path in ("/ui/messages", "/ui/connections", "/ui/audit"):
            assert (await c.get(path)).status_code == 303

    paths = [str(r["detail"]) for r in await _mfa_denials(engine)]
    assert len(paths) == 3, f"expected one row per refused navigation, got {len(paths)}: {paths}"
    assert any("/ui/connections" in p for p in paths)


async def test_the_confinement_page_itself_is_not_audited_as_a_denial(engine: Engine) -> None:
    """RED when: the audit is moved above the allow_mfa_pending check.

    ``/ui/mfa`` is where a pending session is SUPPOSED to go. Recording its own arrival as a refusal
    would bury the real denials under a row per page load, which is the flood cost this cell's
    all-decisions clause is traded against -- and it would be a false positive besides.
    """
    service = await _service(engine, require_mfa=True)
    await _add(service, "op", Role.OPERATOR)

    async with _client(engine, service) as c:
        await _login(c)
        before = len(await _mfa_denials(engine))
        await c.get("/ui/mfa")

    assert len(await _mfa_denials(engine)) == before, (
        "the confinement page audited itself as a denial; a pending session reaching /ui/mfa is the "
        "intended outcome, not a refusal"
    )


async def test_a_satisfied_session_writes_no_denial(engine: Engine) -> None:
    """RED when: the gate audits unconditionally rather than on the refusal branch.

    A control on the predicate, not on the plumbing: an audit call placed outside the ``if`` would
    satisfy every test above while recording a denial for every request the console ever serves.
    """
    # require_mfa defaults to True, so this must be set explicitly -- an omitted kwarg leaves
    # the session PENDING and the test passes for the wrong reason.
    service = await _service(engine, require_mfa=False)
    await _add(service, "op", Role.OPERATOR)

    async with _client(engine, service) as c:
        assert (await _login(c)).status_code == 303
        await c.get("/ui/messages")

    assert await _mfa_denials(engine) == [], (
        "a session with no MFA requirement was recorded as MFA-denied"
    )


@pytest.mark.parametrize("path", ["/ui/messages", "/ui/audit"])
async def test_the_console_uses_the_engines_own_action_name(engine: Engine, path: str) -> None:
    """RED when: the console writes a console-specific action name.

    A distinct name passes a "was anything logged" test and is invisible to every query written
    against the engine's vocabulary, which is the vocabulary an investigator would use.
    """
    service = await _service(engine, require_mfa=True)
    await _add(service, "op", Role.OPERATOR)

    async with _client(engine, service) as c:
        await _login(c)
        await c.get(path)

    actions = {str(r["action"]) for r in await engine.store.list_audit(limit=200)}
    assert _ACTION in actions, f"no {_ACTION} row; the console wrote {sorted(actions)}"


# --- the client address (ADR 0150, BACKLOG #1644) ----------------------------------------------------
#
# A NULL client on an audit row asserts "no client was in scope" (docs/PHI.md section 6), and these
# rows are only ever written FROM a request. The engine's gates stamp the address since PR 1303; the
# two below pin the console's HTTP gate. Its WebSocket twin is pinned in test_webui_ws.py.


async def test_the_mfa_denial_row_carries_the_client_address(engine: Engine) -> None:
    """RED when: ``client=`` is dropped from require_ui's ``audit_mfa_denied`` call."""
    service = await _service(engine, require_mfa=True)
    await _add(service, "op", Role.OPERATOR)

    async with _client(engine, service, peer=_PEER) as c:
        assert (await _login(c)).status_code == 303
        r = await c.get("/ui/messages")
        assert r.status_code == 303 and r.headers["location"] == "/ui/mfa"

    rows = await _mfa_denials(engine)
    assert len(rows) == 1, f"expected exactly one {_ACTION} row for one refusal, got {len(rows)}"
    assert rows[0]["client"] == _PEER[0], rows[0]["client"]


async def test_a_permission_denial_row_carries_the_client_address(engine: Engine) -> None:
    """RED when: ``client=`` is dropped from require_ui's ``audit_permission_denied`` call.

    A VIEWER holds no ``users:read``, and ``/ui/users`` is a plain ``require_ui`` route, so the
    permission loop is what refuses. ``require_mfa=False`` keeps the MFA gate from refusing first.
    """
    service = await _service(engine, require_mfa=False)
    await _add(service, "vw", Role.VIEWER)

    async with _client(engine, service, peer=_PEER) as c:
        assert (await _login(c, "vw")).status_code == 303
        assert (await c.get("/ui/users")).status_code == 403

    rows = [
        r
        for r in await engine.store.list_audit(limit=200)
        if r["action"] == "auth.permission_denied"
    ]
    assert len(rows) == 1, f"expected one auth.permission_denied row, got {len(rows)}"
    assert rows[0]["actor"] == "vw"
    assert rows[0]["client"] == _PEER[0], rows[0]["client"]


# --- the step-up factories --------------------------------------------------------------------------
#
# Every test above drives a plain require_ui route. require_ui_step_up and require_ui_step_up_action
# built their base with allow_mfa_pending=True, which switched the audited gate OFF and refused with a
# bare redirect of their own, so none of the tests above could see the silence on those routes.

#: Sent on every request so assert_same_origin passes. A cross-site 403 would land before the gate
#: this file is about, and prove nothing about it.
_SAME_ORIGIN = {"Sec-Fetch-Site": "same-origin"}


@pytest.mark.parametrize(
    ("method", "path", "role", "location"),
    [
        pytest.param(
            "GET",
            "/ui/messages/search",
            Role.OPERATOR,
            "/ui/reauth?next=/ui/messages/search",
            id="step_up-get",
        ),
        pytest.param(
            "POST",
            "/ui/cluster/stepdown",
            Role.ADMINISTRATOR,
            "/ui/reauth?next=/ui/cluster/stepdown-confirm",
            id="step_up-post-with-reauth_next",
        ),
        pytest.param(
            "POST",
            "/ui/account/mfa/disable",
            Role.OPERATOR,
            "/ui/reauth?next=/ui/account/mfa/disable",
            id="step_up_action",
        ),
        # BACKLOG #1700. The fourth factory shape: a step-up POST with NO reauth_next, so the
        # continuation is the action's own path. The single-connection queue purge is the case that
        # sent someone looking -- nothing drove either leg of ITS gate, and the two guards that did
        # cover it (the /ui route map's gate-NAME check against docs/SECURITY.md and
        # test_ui_gate_divergences_are_exactly_the_reviewed_set, both in
        # tests/test_security_doc_drift.py) are STATIC. Measured before this row existed: swapping
        # the route to require_ui_reauth_only -- MFA gate OFF, password window kept -- and updating
        # the one doc row ran GREEN across the whole console suite, all 42 doc-drift tests and the 6
        # golden-surface tests. OB_X need not exist: this gate refuses above the handler.
        # Vault BACKLOG #2764 then gave the purge a reauth_next (its confirm page), because it is no
        # longer a registered continuation, so the purge row now pins that remap and replay-all is
        # the shape with no reauth_next.
        pytest.param(
            "POST",
            "/ui/connections/OB_X/purge/all",
            Role.OPERATOR,
            "/ui/reauth?next=/ui/connections/purge-confirm",
            id="step_up-post-purge",
        ),
        pytest.param(
            "POST",
            "/ui/dead-letters/replay-all",
            Role.OPERATOR,
            "/ui/reauth?next=/ui/dead-letters/replay-all",
            id="step_up-post-no-reauth_next",
        ),
        # BACKLOG #3401: the conditional factory of the four group-wide saves.
        pytest.param(
            "POST",
            "/ui/ad-groups/map",
            Role.ADMINISTRATOR,
            "/ui/reauth?next=/ui/ad-groups",
            id="step_up_when_own_sessions_end",
        ),
    ],
)
async def test_a_step_up_route_refusal_writes_an_mfa_denial_row(
    engine: Engine, method: str, path: str, role: Role, location: str
) -> None:
    """RED when: a step-up factory refuses a pending session without the audited gate.

    BOTH halves are asserted, because each guards a different mistake. The row is the defect. The
    Location is what ``allow_mfa_pending`` was added to protect: a fix that restored the row by
    sending the browser to ``/ui/mfa``, or by answering a bare 403, would pass a row-only test while
    losing the continuation the operator clicked. One case per factory shape: a step-up GET, a step-up
    POST whose continuation ``reauth_next`` remaps, the action-bound factory, and a step-up POST with
    no ``reauth_next`` (the continuation is its own path).
    """
    service = await _service(engine, require_mfa=True)
    await _add(service, "op", role)

    async with _client(engine, service) as c:
        assert (await _login(c)).status_code == 303
        assert await _mfa_denials(engine) == [], (
            "the login itself wrote an mfa_denied row, so a row found below would prove nothing"
        )

        r = await c.request(method, path, headers=_SAME_ORIGIN)
        assert r.status_code == 303, f"expected the reauth redirect, got {r.status_code}"
        assert r.headers["location"] == location, (
            "the refusal lost its continuation, which is the behaviour allow_mfa_pending existed for"
        )

    rows = await _mfa_denials(engine)
    assert len(rows) == 1, f"expected exactly one {_ACTION} row for one refusal, got {len(rows)}"
    assert rows[0]["actor"] == "op"
    assert path in str(rows[0]["detail"]), f"the row must name the refused path: {rows[0]!r}"


#: A connection name that puts its path past GET /ui/reauth's cap on ``next``.
_LONG_NAME = "N" * 600

#: A connection name of 150 CJK characters (U+4E2D), inside the cap on ``next`` unencoded.
_CJK_NAME = "中" * 150


@pytest.mark.parametrize(
    ("method", "path", "next_"),
    [
        # The control: a plain id comes back to its own action.
        pytest.param(
            "POST", "/ui/dead-letters/AB/replay", "/ui/dead-letters/AB/replay", id="plain"
        ),
        # The defect. The id is "A%2FB", sent as "A%252FB". request.url.path kept the decoded "%",
        # so the re-auth sent the browser to "A%2FB", which the server decoded again, into the
        # replay of connection A's destination B.
        pytest.param(
            "POST",
            "/ui/dead-letters/A%252FB/replay",
            "/ui/dead-letters/A%252FB/replay",
            id="encoded-percent",
        ),
        # An encoded "?" stays in its id. Also green before the fix: Starlette 1.10's request.url
        # re-encodes a decoded "?". Kept so a change of reader cannot cut the path there.
        pytest.param(
            "POST",
            "/ui/dead-letters/A%3FB/replay",
            "/ui/dead-letters/A%3FB/replay",
            id="encoded-question",
        ),
        # An encoded "/" is a separator once decoded, and the route matched on the decoded path,
        # so the continuation names the action that actually ran: destination B of connection A.
        pytest.param(
            "POST",
            "/ui/dead-letters/A%2FB/replay",
            "/ui/dead-letters/A/B/replay",
            id="encoded-slash",
        ),
        # An encoded letter names the page it was routed to. The path as sent, "/ui/users/%6eew",
        # would match the user-settings entry, which binds a grant, rather than the create form.
        pytest.param("GET", "/ui/users/%6eew", "/ui/users/new", id="encoded-letter"),
        # A non-ASCII id is not percent-encoded before the cap on next. Encoded, each U+4E2D takes
        # 9 characters, so 150 of them put the path past the cap and onto the account page.
        pytest.param(
            "POST",
            f"/ui/dead-letters/{_CJK_NAME}/replay",
            f"/ui/dead-letters/{_CJK_NAME}/replay",
            id="non-ascii",
        ),
        # A ".." segment, which the browser would remove before following the 303, and a path past
        # the cap on next, which GET /ui/reauth would answer with a 422: both land on the account page.
        pytest.param(
            "POST", "/ui/dead-letters/%2e%2e/replay", ui_auth.ACCOUNT_REAUTH_LANDING, id="dot-dot"
        ),
        # ".." inside a segment: the registry refuses any "..", so /ui/reauth would bounce it to
        # /ui with no re-auth form.
        pytest.param(
            "POST", "/ui/dead-letters/a..b/replay", ui_auth.ACCOUNT_REAUTH_LANDING, id="inner-dots"
        ),
        pytest.param(
            "POST",
            f"/ui/dead-letters/{_LONG_NAME}/replay",
            ui_auth.ACCOUNT_REAUTH_LANDING,
            id="over-the-cap",
        ),
    ],
)
async def test_a_step_up_default_continuation_names_the_routed_path(
    engine: Engine, method: str, path: str, next_: str
) -> None:
    """RED when: a step-up factory with no ``reauth_next`` builds its continuation so that it
    decodes to another path than the one the request was routed on (vault BACKLOG #3771)."""
    service = await _service(engine, require_mfa=True)
    await _add(service, "op", Role.ADMINISTRATOR)

    async with _client(engine, service) as c:
        assert (await _login(c)).status_code == 303
        r = await c.request(method, path, headers=_SAME_ORIGIN)
        assert r.status_code == 303, f"expected the reauth redirect, got {r.status_code}"
        assert r.headers["location"] == "/ui/reauth?next=" + quote(next_, safe="/")


async def test_a_pending_session_cannot_learn_which_step_up_permissions_it_holds(
    engine: Engine,
) -> None:
    """RED when: a step-up factory checks permissions before the MFA gate.

    ``require_ui`` states the rule in its own comment: a pending session must not learn whether it
    holds a permission. With the gate switched off in the base, a password-only cookie got a 403 from
    an admin form its user lacks and a redirect from one it holds, which is a free map of the victim's
    authority. The JSON twin refuses both the same way, before its permission loop runs.
    """
    service = await _service(engine, require_mfa=True)
    await _add(service, "op", Role.OPERATOR)  # holds no users:manage

    async with _client(engine, service) as c:
        await _login(c)
        r = await c.get("/ui/users/new")
        assert r.status_code == 303, f"a pending session saw {r.status_code}, not the MFA refusal"
        assert r.headers["location"] == "/ui/reauth?next=/ui/users/new"

    actions = [str(row["action"]) for row in await engine.store.list_audit(limit=200)]
    assert actions.count(_ACTION) == 1, f"expected one {_ACTION} row, the store holds {actions}"
    assert "auth.permission_denied" not in actions, (
        "the permission loop ran for a pending session, so its result reached the caller"
    )


@pytest.mark.parametrize(
    ("require_mfa", "charged"),
    [pytest.param(True, False, id="pending"), pytest.param(False, True, id="control-satisfied")],
)
async def test_a_pending_session_spends_no_admin_write_budget_on_a_step_up_route(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, require_mfa: bool, charged: bool
) -> None:
    """RED when: the admin-write charge runs before the MFA gate on a step-up route.

    The budget is per actor. A password-only cookie that could spend it could throttle the real
    operator's writes without ever passing the second factor; the JSON twin charges only after its
    MFA gate. The satisfied case is the control: it proves the spy is wired, so the pending case's
    empty list means "not charged" and not "not observed".
    """
    service = await _service(engine, require_mfa=require_mfa)
    await _add(service, "op", Role.OPERATOR)
    calls: list[str] = []
    real = service.allow_admin_write

    def spy(user_id: str) -> bool:
        calls.append(user_id)
        return real(user_id)

    async with _client(engine, service) as c:
        await _login(c)
        monkeypatch.setattr(
            service, "allow_admin_write", spy
        )  # after login, so only the route counts
        r = await c.post("/ui/account/mfa/disable", headers=_SAME_ORIGIN)
        assert r.status_code == 303

    assert bool(calls) is charged, f"allow_admin_write calls: {calls}"


async def test_a_stale_step_up_proof_is_not_recorded_as_an_mfa_denial(engine: Engine) -> None:
    """RED when: the audit is placed on a step-up factory's freshness branch.

    A satisfied session with no fresh action-bound proof is refused too, and to the same page. That
    refusal is an ordinary step-up, not a second-factor denial, and recording it as one would put a
    false MFA row on every sensitive action an operator takes.
    """
    service = await _service(engine, require_mfa=False)
    await _add(service, "op", Role.OPERATOR)

    async with _client(engine, service) as c:
        await _login(c)
        r = await c.post("/ui/account/mfa/disable", headers=_SAME_ORIGIN)
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/disable"

    assert await _mfa_denials(engine) == [], "a step-up refusal was recorded as an MFA denial"


# --- one extractor for every console client read (BACKLOG #2088) ------------------------------------
#
# ``client_ip`` is the extractor the engine designates for "the client address", and its docstring
# forbids a second one, so the audit trail and the new-IP risk signal cannot disagree. This block
# covers _auth.py, which is BACKLOG #2088's scope. The reads outside it, including the ones that
# write the login and reauth anchors, went through ``client_ip`` under BACKLOG #2289, and
# ``tests/test_client_ip_single_extractor.py`` in the engine suite fails on a new raw read, for the
# shapes its docstring lists and the packages its ``_SCANNED`` names. Today ``client_ip`` reads the
# same ``scope["client"]`` an inline ``request.client.host`` reads, because uvicorn's
# ProxyHeadersMiddleware is the single X-Forwarded-For trust point. So an inline read records the
# right address TODAY, and a test that checks only the address cannot tell it from ``client_ip``. The
# spy below can: it makes ``client_ip`` answer something no transport reports. The two refusals it
# pins are require_ui's must-change redirect and its ``pending_refusal`` arm.

#: What the spied ``client_ip`` answers (TEST-NET-1). A row carrying it was written through the
#: shared extractor; a row carrying the transport peer was read some other way.
_VIA_CLIENT_IP = "192.0.2.201"

#: A form that cannot rotate the password (the two new ones differ), so a request that got past the
#: refusal still could not sign the session out.
_NO_ROTATION = {
    "current_password": PW,
    "new_password": "another-strong-test-passphrase",
    "new_password2": "another-strong-test-passphrase-x",
}


async def _enroll_totp(service: AuthService, username: str = "op") -> None:
    """Activate TOTP on a throwaway service session, so the browser's own session stays PENDING.

    A local twin of ``test_ui_mfa_gate._enroll_totp``: a session that ran the ceremony is marked
    satisfied, and the refusals below need one that is not.
    """
    user = await service.store.get_user_by_username(username)
    assert user is not None
    identity = await service.identity_for_user_id(user.id)
    assert identity is not None
    outcome = await service.login(username, PW)
    assert outcome.ok and outcome.token is not None
    enrollment = await service.begin_mfa_enrollment(identity)
    with held_totp_code(enrollment.secret) as code:  # no step boundary between code and check
        confirmed = await service.confirm_mfa_enrollment(identity, code, token=outcome.token)
    assert confirmed.ok  # `.ok`: an Elevation is a frozen dataclass and always truthy


async def _must_change_denial(c: httpx.AsyncClient, service: AuthService) -> None:
    """Sign in on an admin-reset password, so the session is must-change AND owes its factor, then
    navigate. ``require_ui``'s must-change branch refuses it to /ui/mfa (BACKLOG #1954)."""
    user = await service.store.get_user_by_username("op")
    assert user is not None
    temp = (await service.admin_reset_password(user.id, actor="test")).password
    r = await c.post("/ui/login", data={"username": "op", "password": temp})
    assert r.status_code == 303 and r.headers["location"] == "/ui/mfa"
    r = await c.get("/ui/messages")
    assert r.status_code == 303 and r.headers["location"] == "/ui/mfa", r.text


async def _pending_refusal_denial(
    c: httpx.AsyncClient, _svc: AuthService, *, path: str, location: str
) -> None:
    """Sign in with the password only, then POST a route whose ``pending_refusal`` refuses it."""
    assert (await _login(c)).headers["location"] == "/ui/mfa"
    r = await c.post(path, data=_NO_ROTATION, headers=_SAME_ORIGIN)
    assert r.status_code == 303 and r.headers["location"] == location, r.text


#: ``(drive the refusal, the path its row must name)``. The pending-refusal cases are two callers of
#: ``require_ui``'s ``pending_refusal`` arm: the password page and a reauth-only action lane.
_OLDER_REFUSALS = (
    pytest.param(_must_change_denial, "/ui/messages", id="must-change-to-mfa"),
    pytest.param(
        partial(_pending_refusal_denial, path="/ui/account/password", location="/ui/mfa"),
        "/ui/account/password",
        id="pending-refusal-password",
    ),
    pytest.param(
        partial(
            _pending_refusal_denial,
            path="/ui/account/mfa/enroll",
            location="/ui/reauth?next=/ui/account/mfa/enroll",
        ),
        "/ui/account/mfa/enroll",
        id="pending-refusal-reauth-only-action",
    ),
)


@pytest.mark.parametrize(("refuse", "path"), _OLDER_REFUSALS)
async def test_the_older_mfa_denial_rows_read_the_client_through_client_ip(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    refuse: Callable[[httpx.AsyncClient, AuthService], Awaitable[None]],
    path: str,
) -> None:
    """RED when: either older ``audit_mfa_denied`` call in require_ui drops ``client=``, or reads the
    address inline instead of through client_ip. No test pinned these two before BACKLOG #2088.

    An address check alone cannot see the inline read: both reads return the same peer today. With
    ``client_ip`` answering a value no transport reports, only a row written through it carries it.
    """
    # The floor is off: _enroll_totp confirms at once on the session it signed in, which the
    # login-to-MFA floor covers (BACKLOG #2389).
    service = await _service(engine, require_mfa=True, mfa_verify_min_elapsed_seconds=0)
    await _add(service, "op", Role.OPERATOR)
    await _enroll_totp(service)

    def spy(conn: Request | WebSocket) -> str | None:
        # Answers the marker only for the request that came from the peer, so a call site that
        # passed some other connection object would not carry it.
        return _VIA_CLIENT_IP if client_ip(conn) == _PEER[0] else None

    monkeypatch.setattr(ui_auth, "client_ip", spy)

    async with _client(engine, service, peer=_PEER) as c:
        await refuse(c, service)

    rows = await _mfa_denials(engine)
    assert len(rows) == 1, f"expected exactly one {_ACTION} row for one refusal, got {len(rows)}"
    assert path in str(rows[0]["detail"]), rows[0]
    assert rows[0]["client"] == _VIA_CLIENT_IP, (
        f"the row carries {rows[0]['client']!r}, so this refusal read the client address without "
        "client_ip, the one extractor the audit trail and the new-IP signal must share"
    )


#: The browser's address as a reverse proxy forwards it (TEST-NET-3).
_FORWARDED = "203.0.113.77"


@pytest.mark.parametrize(
    ("trusted", "expected"),
    [
        pytest.param([_PEER[0]], _FORWARDED, id="trusted-proxy"),
        pytest.param([], _PEER[0], id="control-untrusted-peer"),
    ],
)
async def test_a_denial_behind_a_trusted_proxy_records_the_forwarded_client(
    engine: Engine, trusted: list[str], expected: str
) -> None:
    """RED when: the must-change refusal's row stops following uvicorn's X-Forwarded-For rewrite.

    uvicorn's ProxyHeadersMiddleware is the one trust point: it rewrites ``scope["client"]`` from
    X-Forwarded-For only when the socket peer is in ``[api].trusted_proxies``. Behind a declared
    proxy the row must name the browser, not the proxy. The untrusted arm is the control: the same
    header from an undeclared peer is ignored, so the row names the peer.

    Green on origin/main as well: an inline read and ``client_ip`` both read the rewritten scope, so
    this cannot tell them apart (the spy test above does). It builds the middleware by hand, so it
    does not check that ``__main__`` passes ``[api].trusted_proxies`` to uvicorn either.
    """
    from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

    # The floor is off, as in the test above (BACKLOG #2389).
    service = await _service(engine, require_mfa=True, mfa_verify_min_elapsed_seconds=0)
    await _add(service, "op", Role.OPERATOR)
    await _enroll_totp(service)
    # Any, as in tests/test_client_network_allowlist.py: uvicorn's typed ASGI signatures and
    # FastAPI's and httpx's do not unify, though all three are the same ASGI callable at runtime.
    inner: Any = create_app(engine, auth=service, serve_ui=True)
    app: Any = ProxyHeadersMiddleware(inner, trusted)
    transport = httpx.ASGITransport(app=app, client=_PEER)
    headers = {"X-Forwarded-For": _FORWARDED}

    async with httpx.AsyncClient(transport=transport, base_url="http://t", headers=headers) as c:
        await _must_change_denial(c, service)

    rows = await _mfa_denials(engine)
    assert len(rows) == 1, f"expected exactly one {_ACTION} row for one refusal, got {len(rows)}"
    assert rows[0]["client"] == expected, rows[0]["client"]


# The static half covers the client reads in _auth.py, including the new-IP signal's, which no request
# test can separate from client_ip. It sees the literal ``<x>.client.host`` chain and the listed calls
# only; an aliased read, or a route outside _auth.py, is out of its reach here and is the engine
# suite's ``test_client_ip_single_extractor`` to catch (BACKLOG #2289). It reads the SOURCE tree,
# never the imported module: a venv can hold a frozen copy of the console package, and the guard must
# judge the file under review. The spy test above patches the imported module, so run the suite with
# the checkout first on the path.

_AUTH_SOURCE = Path(__file__).resolve().parents[3] / "messagefoundry_webconsole" / "_auth.py"

#: The calls that take a client address. The audit calls take it as ``client=``, and
#: ``flag_new_client_ip`` as its second positional argument.
_AUDIT_CALLS = ("audit_mfa_denied", "audit_permission_denied", "audit_permission_granted")


def _is_client_ip_call(node: ast.expr | None) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "client_ip"
    )


def _client_read_offences(tree: ast.AST) -> tuple[list[str], int]:
    """``(offences, sites checked)``: each inline ``.client.host`` read, and each client-taking call
    whose address is not a direct ``client_ip(...)`` call.

    A local walk rather than ``tests/_ast_sites``: this package has its own test root and does not
    import the engine suite's helpers."""
    offences: list[str] = []
    checked = 0
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "host"
            and isinstance(node.value, ast.Attribute)
            and node.value.attr == "client"
        ):
            offences.append(f"line {node.lineno}: inline {ast.unparse(node)}")
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        name = node.func.attr
        if name in _AUDIT_CALLS:
            checked += 1
            client = next((kw.value for kw in node.keywords if kw.arg == "client"), None)
            if not _is_client_ip_call(client):
                offences.append(f"line {node.lineno}: {name} client is not client_ip(...)")
        elif name == "flag_new_client_ip":
            checked += 1
            address = node.args[1] if len(node.args) > 1 else None
            if not _is_client_ip_call(address):
                offences.append(f"line {node.lineno}: {name} address is not client_ip(...)")
    return offences, checked


def test_every_client_read_in_the_console_gates_goes_through_client_ip() -> None:
    """RED when: any gate in _auth.py reads ``.client.host`` inline, or hands an audit row or the
    new-IP signal an address that is not ``client_ip(...)`` (BACKLOG #2088).

    ``require_ui`` read the address two ways, and four step-up factories fed the new-IP signal an
    inline read while their JSON twins pass ``client_ip``. The site count is the control: a walk that
    found no calls would report no offences for the wrong reason. Its floor moved from 11 to 9, the
    live count, when five step-up factories stopped asking the new-IP signal themselves and
    ``require_ui`` asked it once for them (BACKLOG #5646): five calls gone, one added.
    """
    offences, checked = _client_read_offences(ast.parse(_AUTH_SOURCE.read_text(encoding="utf-8")))
    assert offences == [], offences
    assert checked >= 9, f"only {checked} client-taking calls found in {_AUTH_SOURCE}"


@pytest.mark.parametrize(
    ("source", "offending"),
    [
        pytest.param("c = request.client.host if request.client else None", True, id="inline"),
        pytest.param("await a.audit_mfa_denied(i, p, client=client)", True, id="audit-name"),
        pytest.param("await a.audit_mfa_denied(i, p)", True, id="audit-missing"),
        pytest.param("await a.flag_new_client_ip(t, ip, path=p)", True, id="signal-name"),
        pytest.param("await a.audit_mfa_denied(i, p, client=client_ip(r))", False, id="audit-ok"),
        pytest.param("await a.flag_new_client_ip(t, client_ip(r), path=p)", False, id="signal-ok"),
    ],
)
def test_the_client_read_guard_discriminates(source: str, offending: bool) -> None:
    """The guard's own control: each planted shape it exists to catch reads as an offence, and the
    two correct shapes do not."""
    offences, _ = _client_read_offences(ast.parse(f"async def f():\n    {source}\n"))
    assert bool(offences) is offending, offences
