# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ASVS 7.4.4 — a visible, one-click sign-out on EVERY authenticated /ui page.

The full chrome (``_default_nav``) always rendered one. Five authenticated pages dropped the nav for
focus/confinement and so rendered none: the step-up re-auth form, reauth-continue, the forced
must-change-password page, passkey enrolment, and the federated (OIDC) landing hop. They now render
``minimal_nav()`` — wordmark + the same POST /ui/logout form.

Three layers, because pinning the five fixed pages cannot catch a SIXTH bare page written later:

* per-builder render assertions on all five, plus the inverse on the two pages that must STAY bare
  (they are unauthenticated, so a sign-out control there would be meaningless);
* a static **builder enumeration** over ``messagefoundry_webconsole/pages/*.py`` — ``page()`` is
  defined once, imported unaliased by every pages module and called nowhere else, so asserting that
  every ``page(...)`` call passing ``nav=`` either passes ``minimal_nav()`` or belongs to the
  unauthenticated allow-list is a COMPLETE guard; and
* an end-to-end confinement test: a must-change-password account, which every other ``/ui`` route
  303s back to the change-password page, can now see and use Sign out.
"""

from __future__ import annotations

import ast
import logging
import time
from pathlib import Path

import httpx
import pytest
from _ui_clients import create_local_user_chosen

import messagefoundry_webconsole
from messagefoundry.api import create_app
from messagefoundry.auth import Role
from messagefoundry.auth.service import _LOGOUT_LINEAGE_SECONDS, AuthService
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings
from messagefoundry.pipeline import Engine
from messagefoundry.store.store import MessageStore
from messagefoundry_webconsole import pages
from messagefoundry_webconsole._html import minimal_nav
from tests._logout_rows import (
    logout_details,
    logout_rows,
    temp_password_expired_rows,
)
from tests._session_rotation_contract import age_sqlite_session_links

PW = "a-strong-test-passphrase"  # >=15, no app/vendor terms — satisfies the ASVS policy (WP-3)

LOGOUT_FORM = 'action="/ui/logout"'

#: The logger :meth:`AuthService.logout` writes its fail-soft ERROR lines to.
_SERVICE_LOGGER = "messagefoundry.auth.service"

#: The pages/*.py builders allowed to suppress the nav entirely: both are reached WITHOUT a session.
UNAUTHENTICATED_BARE_BUILDERS = frozenset({"login", "sso_challenge"})

#: The builders that may be served with or without a session, and so pass ``minimal_nav(session=)``
#: with what their route found: Sign-out and the session watchdog only with a live session. Any other
#: builder that passes ``session=`` is an offender: it could drop Sign-out from an authenticated page.
SESSION_OPTIONAL_BUILDERS = frozenset({"idp_handoff", "leaving_site"})

_PAGES_DIR = Path(messagefoundry_webconsole.__file__).parent / "pages"


# --- the five authenticated pages that were bare --------------------------------------------------


def test_reauth_page_renders_sign_out() -> None:
    assert LOGOUT_FORM in pages.reauth(
        "/ui/messages/1/replay", label="Replay a message", continues=True, mfa_needed=False
    )


def test_reauth_continue_page_renders_sign_out() -> None:
    assert LOGOUT_FORM in pages.reauth_continue("/ui/messages/1/replay", "Replay a message")


def test_forced_password_page_renders_sign_out() -> None:
    """The severe case: require_ui 303s a must_change_password session back here from every other
    /ui route, so without this the operator had no reachable sign-out at all."""
    assert LOGOUT_FORM in pages.password_page(forced=True)


def test_normal_password_page_still_carries_the_full_nav() -> None:
    """The non-confined branch of the same builder is untouched — it keeps the full chrome (and its
    'My account' back-link), so the edit landed on the ``forced`` branch only."""
    normal = pages.password_page(forced=False)
    assert LOGOUT_FORM in normal
    assert 'href="/ui/account"' in normal
    assert "navstatus" in normal  # full chrome => the live status glyphs are present


def test_webauthn_enroll_page_renders_sign_out() -> None:
    assert LOGOUT_FORM in pages.webauthn_enroll_page("{}")


def test_oidc_landing_page_renders_sign_out() -> None:
    """The federated landing hop is authenticated: GET /ui/oidc/callback returns this document AND
    sets the session cookie on that same response, so the browser is signed in as of this page."""
    landing = pages.oidc_landing()
    assert LOGOUT_FORM in landing
    assert 'http-equiv="refresh"' in landing  # the hop itself is unchanged


def test_minimal_nav_omits_the_permission_gated_status_poll() -> None:
    """minimal_nav carries NO ``data-mf-nav-status`` container: that hook makes app.js poll
    GET /ui/nav-status (~15s), which needs monitoring:read — on a reauth / must-change / passkey page
    that poll would 303-loop to the login or change-password page."""
    for markup in (
        pages.reauth("/ui/x", label="Do x", continues=True, mfa_needed=False),
        pages.reauth_continue("/ui/x", "Do x"),
        pages.password_page(forced=True),
        pages.webauthn_enroll_page("{}"),
        pages.oidc_landing(),
    ):
        assert "data-mf-nav-status" not in markup
        assert "navmenu" not in markup  # no nav groups either — confinement intent preserved


# --- the inverse: the unauthenticated pages must STAY bare ----------------------------------------


def test_unauthenticated_pages_render_no_sign_out() -> None:
    assert LOGOUT_FORM not in pages.login()
    assert LOGOUT_FORM not in pages.sso_challenge()


def _leaving(*, session: bool) -> str:
    return pages.leaving_site(
        destination_host="idp.example", continue_action="/ui/oidc/start", session=session
    )


def test_session_optional_pages_sign_out_only_with_a_session() -> None:
    """The OIDC "leaving this site" page and the IdP hop can be served without a session. Then the
    session watchdog's first probe would send the browser to the login page before the operator
    could continue, so without a session they carry neither the watchdog nor a Sign-out with
    nothing to sign out of. With one they keep both (ASVS 7.4.4, 14.3.1)."""
    url = "https://idp.example/authorize?state=s"
    for without, with_ in (
        (pages.idp_handoff(url, session=False), pages.idp_handoff(url, session=True)),
        (_leaving(session=False), _leaving(session=True)),
        (str(minimal_nav(session=False)), str(minimal_nav())),
    ):
        assert "data-mf-session-watchdog" not in without
        assert LOGOUT_FORM not in without
        assert "data-mf-session-watchdog" in with_
        assert LOGOUT_FORM in with_


# --- builder enumeration: a NEW bare authenticated page fails here --------------------------------


def _page_calls_with_nav(tree: ast.AST) -> list[tuple[str, ast.Call]]:
    """Every ``page(...)`` call passing an explicit ``nav=``, paired with the top-level builder it
    sits in. Module-level calls are attributed to ``"<module>"`` so they cannot slip through."""
    found: list[tuple[str, ast.Call]] = []
    assert isinstance(tree, ast.Module)
    for top in tree.body:
        owner = top.name if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)) else "<module>"
        for node in ast.walk(top):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "page"
                and any(kw.arg == "nav" for kw in node.keywords)
            ):
                found.append((owner, node))
    return found


def _is_minimal_nav_call(node: ast.expr, owner: str) -> bool:
    """``minimal_nav()``, or ``minimal_nav(session=...)`` in a builder that may be served either way."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "minimal_nav"
        and (not node.keywords or owner in SESSION_OPTIONAL_BUILDERS)
    )


def test_every_nav_suppressing_page_builder_is_accounted_for() -> None:
    """A page builder may only suppress the shared chrome by passing ``nav=minimal_nav()`` (which
    still renders Sign out) unless it is one of the two UNAUTHENTICATED entry pages. Only a builder
    in ``SESSION_OPTIONAL_BUILDERS`` may pass ``minimal_nav(session=...)``, whose result
    ``test_session_optional_pages_sign_out_only_with_a_session`` pins. Writing a new
    ``nav=Markup("")`` page fails here — which pinning the five fixed pages could never do."""
    offenders: list[str] = []
    seen_builders: set[str] = set()
    for path in sorted(_PAGES_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for owner, call in _page_calls_with_nav(tree):
            seen_builders.add(owner)
            nav = next(kw.value for kw in call.keywords if kw.arg == "nav")
            if _is_minimal_nav_call(nav, owner) or owner in UNAUTHENTICATED_BARE_BUILDERS:
                continue
            offenders.append(f"{path.name}:{call.lineno} in {owner}()")
    # The walk must still be finding the known sites — a silently-empty walk would "pass" forever.
    assert seen_builders >= {
        "login",
        "sso_challenge",
        "oidc_landing",
        "idp_handoff",
        "leaving_site",
        "reauth",
        "reauth_continue",
        "password_page",
        "webauthn_enroll_page",
    }, seen_builders
    assert not offenders, (
        "these page builders suppress the shared chrome without rendering a sign-out control; "
        f"pass nav=minimal_nav() instead (ASVS 7.4.4): {offenders}"
    )


# --- end-to-end: the confined must-change session can actually sign out ---------------------------


#: Non-loopback peers, pinned so an assertion on the audited ``client`` compares a value this file
#: chose rather than a transport default. The sign-in comes from a different address than the
#: sign-out, so the row cannot pass by recording the address the session was minted from.
LOGIN_PEER = ("198.51.100.10", 40000)
PEER_ADDRESS = "198.51.100.23"


async def _service(engine: Engine) -> AuthService:
    service = AuthService(engine.store, AuthSettings())
    await service.initialize()
    return service


async def test_must_change_session_can_see_and_use_sign_out(engine: Engine) -> None:
    """A must_change_password account is confined to /ui/account/password. The page now renders the
    Sign-out form, and POST /ui/logout — which has no Depends gate precisely so this works — really
    revokes the session."""
    # require_mfa off: under it a no-factor account enrols before it rotates (ADR 0197 Amendment
    # A) and lands on /ui/account instead. The rotate-first confinement is what this test is about.
    service = AuthService(engine.store, AuthSettings(require_mfa=False))
    await service.initialize()
    await create_local_user_chosen(
        service,
        username="rotate",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.OPERATOR.value],
        actor="test",
    )
    app = create_app(engine, auth=service, serve_ui=True)
    transport = httpx.ASGITransport(app=app, client=LOGIN_PEER)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        login = await c.post("/ui/login", data={"username": "rotate", "password": PW})
        assert login.status_code == 303
        assert login.headers["location"] == "/ui/account/password"
        # every other /ui route bounces back here — the confinement the affordance had to survive
        assert (await c.get("/ui")).status_code == 303
        confined = await c.get("/ui/account/password")
        assert confined.status_code == 200
        assert LOGOUT_FORM in confined.text
        # BACKLOG #3339: the same session signs out from another address.
        elsewhere = httpx.ASGITransport(app=app, client=(PEER_ADDRESS, 51234))
        async with httpx.AsyncClient(transport=elsewhere, base_url="http://t") as away:
            away.cookies.set("mf_session", str(c.cookies.get("mf_session")))
            out = await away.post("/ui/logout")
        assert out.status_code == 303
        # the session is really gone: the change-password page now bounces to login
        assert (await c.get("/ui/account/password")).status_code in (302, 303, 401)
    # BACKLOG #3029: the route passes no actor, so the auth.logout row names the owner of the
    # session it ended rather than carrying a NULL actor. BACKLOG #3339: it also records the
    # address the sign-out came from.
    assert await logout_rows(engine.store) == [("rotate", PEER_ADDRESS, "revoked")]


async def test_ui_logout_with_a_cookie_naming_no_session_still_records_the_address(
    engine: Engine,
) -> None:
    """BACKLOG #3339, the control. A cookie that names no session ends nothing, so the row has no
    owner to name and says ``nothing_to_revoke``; the client address is still recorded. Read beside
    the test above, it shows the actor there comes from the session, not from the request.

    One such row is within the bound on these rows (BACKLOG #4735); the engine suite's
    ``tests/test_session_supersession.py`` floods past it, and docs/SECURITY.md states it."""
    service = await _service(engine)
    out = await _sign_out_with(engine, service, "a-token-that-names-no-session")
    assert out.status_code == 303
    assert await logout_rows(engine.store) == [(None, PEER_ADDRESS, "nothing_to_revoke")]


async def _signed_in_operator(engine: Engine) -> tuple[AuthService, str]:
    """A service with one operator, and a console session cookie for it, minted by a direct
    ``login`` call that names no client address."""
    service = AuthService(engine.store, AuthSettings(require_mfa=False))
    await service.initialize()
    user_id = await create_local_user_chosen(
        service,
        username="op",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.OPERATOR.value],
        actor="test",
    )
    user = await engine.store.get_user(user_id)
    assert user is not None and user.password_hash is not None
    await engine.store.set_password(
        user_id,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )
    outcome = await service.login("op", PW)
    assert outcome.ok and outcome.token is not None
    return service, outcome.token


async def _sign_out_with(engine: Engine, service: AuthService, cookie: str) -> httpx.Response:
    transport = httpx.ASGITransport(
        app=create_app(engine, auth=service, serve_ui=True), client=(PEER_ADDRESS, 51234)
    )
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        c.cookies.set("mf_session", cookie)
        return await c.post("/ui/logout")


async def test_ui_logout_with_a_cookie_an_elevation_just_retired_ends_its_successor(
    engine: Engine,
) -> None:
    """BACKLOG #3715, #3749 item 3. An elevation in another tab re-keys the session while this
    tab's sign-out is in flight, so the cookie it sends names no session. Within 5 seconds of
    the elevation the sign-out follows the link, ends the session under its new token, and the
    row names the owner, where it used to keep a NULL actor and leave the session live. The link
    is aged 1 second on the store's clock, the one the window is measured on (vault BACKLOG
    #4276), so it sits 4 seconds inside the bound less the time the sign-out request takes before
    its store call; real time, unlike the frozen clock this used, so the margin is kept wide."""
    service, old = await _signed_in_operator(engine)
    successor = await service._rotate_session_token(old)
    assert successor is not None, "the rotation failed closed, so the race was not driven"
    await age_sqlite_session_links(engine.store, _LOGOUT_LINEAGE_SECONDS - 4.0)
    out = await _sign_out_with(engine, service, old)
    assert out.status_code == 303
    assert await service.identity_for_token(successor, activity=False) is None
    assert await logout_rows(engine.store) == [("op", PEER_ADDRESS, "revoked")]
    assert await logout_details(engine.store) == [
        {
            "outcome": "revoked",
            "session": hash_token(successor)[:12],
            "presented": hash_token(old)[:12],
        }
    ]


async def test_ui_logout_with_a_cookie_retired_past_the_window_ends_nothing(
    engine: Engine,
) -> None:
    """The control for the test above, one second past the 5-second window. This route carries no
    credential, so a retired cookie leads nowhere after that: nothing is revoked, the row says
    ``nothing_to_revoke`` and has no owner to name. The link is aged on the store's clock, the one
    the window is measured on (vault BACKLOG #4276); patching ``time`` would not age it."""
    service, old = await _signed_in_operator(engine)
    successor = await service._rotate_session_token(old)
    assert successor is not None
    await age_sqlite_session_links(engine.store, _LOGOUT_LINEAGE_SECONDS + 1.0)
    out = await _sign_out_with(engine, service, old)
    assert out.status_code == 303
    assert await service.identity_for_token(successor, activity=False) is not None
    assert await logout_rows(engine.store) == [(None, PEER_ADDRESS, "nothing_to_revoke")]


async def test_ui_logout_clears_the_cookie_when_the_row_fails_after_the_revoke(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3884 item 1. Once the session ended, a refused ``auth.logout`` row used to raise
    through the route, which answered 500 and never cleared the cookie or sent Clear-Site-Data.
    The sign-out has happened, so the route must still finish it."""
    service, token = await _signed_in_operator(engine)
    real_record = engine.store.record_audit

    async def _refuse_logout_row(action: str, **kwargs: object) -> None:
        if action == "auth.logout":
            raise OSError("the audit store refused the row")
        await real_record(action, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(engine.store, "record_audit", _refuse_logout_row)
    caplog.clear()  # only the sign-out's own lines are asserted below
    with caplog.at_level(logging.ERROR, logger=_SERVICE_LOGGER):
        out = await _sign_out_with(engine, service, token)
    _assert_signed_out(out)
    assert await service.identity_for_token(token, activity=False) is None
    assert _error_lines(caplog) == [
        f"a sign-out ended session {hash_token(token)[:12]}, but its auth.logout row failed"
    ]


def _assert_signed_out(out: httpx.Response) -> None:
    """The route finished the sign-out: it redirected, sent Clear-Site-Data and expired the cookie."""
    assert out.status_code == 303
    assert "clear-site-data" in out.headers
    assert any(
        "mf_session=" in header and "max-age=0" in header.lower()
        for header in out.headers.get_list("set-cookie")
    ), out.headers.get_list("set-cookie")


def _error_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.name == _SERVICE_LOGGER and r.levelno == logging.ERROR
    ]


async def test_ui_logout_clears_the_cookie_when_the_owner_lookup_fails(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3884 item 1, the owner-lookup branch. The session ended, then reading its owner
    failed: the route still finishes the sign-out, the row is written with no actor, and the ERROR
    line names the session."""
    service, token = await _signed_in_operator(engine)

    async def _refuse_owner(user_id: str) -> object:
        raise OSError("the user store refused the read")

    # Scoped to the sign-out, so a session left live fails the check below on its own terms
    # rather than on this planted fault.
    caplog.clear()  # only the sign-out's own lines are asserted below
    with monkeypatch.context() as patch, caplog.at_level(logging.ERROR, logger=_SERVICE_LOGGER):
        patch.setattr(engine.store, "get_user", _refuse_owner)
        out = await _sign_out_with(engine, service, token)
    _assert_signed_out(out)
    assert await service.identity_for_token(token, activity=False) is None
    assert await logout_rows(engine.store) == [(None, PEER_ADDRESS, "revoked")]
    session = hash_token(token)[:12]
    assert _error_lines(caplog) == [
        f"a sign-out ended session {session}, but its owner could not be read; its auth.logout "
        "row names no actor and any temporary credential it holds is not checked for a lapse"
    ]


async def test_ui_logout_clears_the_cookie_when_a_row_for_nothing_ended_fails(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3884 item 1, the ``nothing_to_revoke`` branch. The cookie names no session, and
    the row recording that is refused: the route still finishes the sign-out and logs an ERROR
    line. No session ended, so the line has none to name."""
    service = await _service(engine)
    real_record = engine.store.record_audit

    async def _refuse_logout_row(action: str, **kwargs: object) -> None:
        if action == "auth.logout":
            raise OSError("the audit store refused the row")
        await real_record(action, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(engine.store, "record_audit", _refuse_logout_row)
    caplog.clear()  # only the sign-out's own lines are asserted below
    with caplog.at_level(logging.ERROR, logger=_SERVICE_LOGGER):
        out = await _sign_out_with(engine, service, "a-token-that-names-no-session")
    _assert_signed_out(out)
    assert await logout_rows(engine.store) == []
    assert _error_lines(caplog) == [
        "a sign-out that ended nothing could not write its auth.logout row"
    ]


#: The temporary-credential lifetime the tests below configure, in hours.
_EXPIRY_HOURS = 72


async def _temporary_credential_session(engine: Engine) -> tuple[AuthService, str, str]:
    """A service whose temporary credentials last ``_EXPIRY_HOURS``, an operator holding one,
    and a session that operator opened before the deadline. Returns the service, the account id
    and the session token; the deadline is still 30 seconds ahead."""
    service = AuthService(
        engine.store, AuthSettings(require_mfa=False, initial_password_expiry_hours=_EXPIRY_HOURS)
    )
    await service.initialize()
    user_id = await create_local_user_chosen(
        service,
        username="temp",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.OPERATOR.value],
        actor="test",
    )
    await _move_deadline_to(engine, user_id, time.time() + 30)
    outcome = await service.login("temp", PW)
    assert outcome.ok and outcome.token is not None
    return service, user_id, outcome.token


async def _move_deadline_to(engine: Engine, user_id: str, deadline: float) -> None:
    """Move the stored ``password_changed_at`` so the temporary credential's deadline lands on
    ``deadline``: the gate reads the wall clock, so the stamp is what a test can move."""
    store = engine.store
    assert isinstance(store, MessageStore)  # a SQLite-specific reach-in
    await store._db.execute(
        "UPDATE users SET password_changed_at=? WHERE id=?",
        (deadline - _EXPIRY_HOURS * 3600, user_id),
    )
    await store._db.commit()


async def test_ui_logout_after_the_temporary_credential_lapsed_records_lapsed(
    engine: Engine,
) -> None:
    """BACKLOG #3749. The session was opened with an admin-issued temporary credential before its
    deadline, and the deadline has since passed. Every gate ends such a session as lapsed and
    audits ``auth.temp_password_expired`` (BACKLOG #2298). ``/ui/logout`` has no gate, so the
    sign-out applies the same rule itself: its row says ``lapsed``, not ``revoked``, and it writes
    exactly one ``auth.temp_password_expired`` row, with the fields the gate's row carries and an
    ``at`` naming this leg."""
    service, user_id, token = await _temporary_credential_session(engine)
    await _move_deadline_to(engine, user_id, time.time() - 1)
    out = await _sign_out_with(engine, service, token)
    _assert_signed_out(out)
    session = await engine.store.get_session(hash_token(token))
    assert session is not None and session.revoked_at is not None
    assert await logout_rows(engine.store) == [("temp", PEER_ADDRESS, "lapsed")]
    assert await temp_password_expired_rows(engine.store) == [
        ("temp", PEER_ADDRESS, {"provider": "local", "expiry_hours": _EXPIRY_HOURS, "at": "logout"})
    ]


async def test_ui_logout_before_the_temporary_credential_lapsed_records_revoked(
    engine: Engine,
) -> None:
    """The control for the test above: the deadline is still ahead, so the same sign-out ends a
    live session, says ``revoked``, and writes no ``auth.temp_password_expired`` row."""
    service, _, token = await _temporary_credential_session(engine)
    out = await _sign_out_with(engine, service, token)
    _assert_signed_out(out)
    assert await logout_rows(engine.store) == [("temp", PEER_ADDRESS, "revoked")]
    assert await temp_password_expired_rows(engine.store) == []


async def test_ui_logout_of_an_idle_session_with_a_lapsed_credential_writes_no_lapse_row(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the sign-out judges the temporary credential of a session that was already over.
    The gate asks the session's own clock checks first and ends an idle session without the lapse
    row, so the sign-out does too: ``lapsed``, and no ``auth.temp_password_expired`` row."""
    service, _, token = await _temporary_credential_session(engine)
    later = time.time() + service.session_idle_seconds + 60
    monkeypatch.setattr(time, "time", lambda: later)
    out = await _sign_out_with(engine, service, token)
    _assert_signed_out(out)
    assert await logout_rows(engine.store) == [("temp", PEER_ADDRESS, "lapsed")]
    assert await temp_password_expired_rows(engine.store) == []


async def test_ui_logout_of_a_disabled_account_writes_no_lapse_row(engine: Engine) -> None:
    """RED when: the sign-out audits a disabled account's session as a lapsed temporary credential.
    The gate refuses a disabled account for that reason and writes no lapse row, so the sign-out
    writes none either."""
    service, user_id, token = await _temporary_credential_session(engine)
    await _move_deadline_to(engine, user_id, time.time() - 1)
    await engine.store.set_user_disabled(user_id, disabled=True)
    out = await _sign_out_with(engine, service, token)
    _assert_signed_out(out)
    assert await logout_rows(engine.store) == [("temp", PEER_ADDRESS, "revoked")]
    assert await temp_password_expired_rows(engine.store) == []


async def test_ui_logout_counts_a_deadline_that_passes_while_the_revoke_waits(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the sign-out judges the temporary credential at the clock read taken before the
    revoke. The deadline passes while the revoke runs, as it can while the revoke waits on the
    store, and the gate would judge it at its own later read, so the sign-out records ``lapsed``
    and writes the lapse row."""
    service, user_id, token = await _temporary_credential_session(engine)
    start = time.time()
    clock = [start]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    real_supersede = engine.store.supersede_session

    async def _slow_supersede(*args: object, **kwargs: object) -> object:
        ended = await real_supersede(*args, **kwargs)  # type: ignore[arg-type]
        clock[0] = start + 31  # the deadline was 30 seconds ahead
        return ended

    monkeypatch.setattr(engine.store, "supersede_session", _slow_supersede)
    out = await _sign_out_with(engine, service, token)
    _assert_signed_out(out)
    assert await logout_rows(engine.store) == [("temp", PEER_ADDRESS, "lapsed")]
    assert len(await temp_password_expired_rows(engine.store)) == 1


async def test_ui_logout_clears_the_cookie_when_the_lapse_row_fails(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #3749, #3884 item 1. A refused ``auth.temp_password_expired`` row is logged, not
    raised: the route still finishes the sign-out, and the ``auth.logout`` row still says
    ``lapsed``."""
    service, user_id, token = await _temporary_credential_session(engine)
    await _move_deadline_to(engine, user_id, time.time() - 1)
    real_record = engine.store.record_audit

    async def _refuse_lapse_row(action: str, **kwargs: object) -> None:
        if action == "auth.temp_password_expired":
            raise OSError("the audit store refused the row")
        await real_record(action, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(engine.store, "record_audit", _refuse_lapse_row)
    caplog.clear()  # only the sign-out's own lines are asserted below
    with caplog.at_level(logging.ERROR, logger=_SERVICE_LOGGER):
        out = await _sign_out_with(engine, service, token)
    _assert_signed_out(out)
    assert await logout_rows(engine.store) == [("temp", PEER_ADDRESS, "lapsed")]
    assert _error_lines(caplog) == [
        f"a sign-out ended session {hash_token(token)[:12]}, whose temporary credential had "
        "lapsed, but its auth.temp_password_expired row failed"
    ]
