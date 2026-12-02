# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Cookie-based auth for the /ui ops dashboard, CONFINED to /ui (ADR 0065 §3).

``require_ui(*perms, phi=...)`` mirrors ``api.security.require`` / ``require_phi_read`` but reads the
``mf_session`` HttpOnly cookie **instead of** the ``Authorization`` header. It is used **only** by /ui
HTML routes. The shared ``bearer_token()`` stays header-only, so a JSON API route presented with only
the cookie still 401s (the hard boundary the security review flagged, test-enforced): the cookie is not
a JSON-API credential and SameSite is never the sole CSRF defense for the JSON API.
"""

from __future__ import annotations

import asyncio
import functools
import os
import re
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from http.cookies import CookieError, SimpleCookie
from types import MappingProxyType
from urllib.parse import quote, urlsplit

from fastapi import HTTPException, Request, Response, WebSocket, status
from fastapi.responses import PlainTextResponse, RedirectResponse

from messagefoundry.api.auth_models import LoginRequest
from messagefoundry.api.security import (
    RepeatedCredentialError,
    client_ip,
    enforce_phi_read_hop,
    get_auth,
    mark_route_gate,
    record_repeated_credential,
    record_ws_gate,
)
from messagefoundry.auth import Identity, Permission
from messagefoundry.auth.service import (
    STEP_UP_ACTION_MFA_ENROLL,
    STEP_UP_ACTION_SESSION_TERMINATE,
    AuthService,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.auth.webauthn import configured_rp_id

__all__ = [
    "BROWSER_HARDENING_OPT_OUT_ENV",
    "CLEAR_SITE_DATA_HEADER",
    "CLEAR_SITE_DATA_VALUE",
    "COOKIE_NAME",
    "FLOW_COOKIE_NAME",
    "HOST_COOKIE_NAME",
    "HOST_FLOW_COOKIE_NAME",
    "SECURE_COOKIE_NAME",
    "SECURE_FLOW_COOKIE_NAME",
    "UI_CSP",
    "UiWriteAction",
    "allow_reauth_attempt",
    "assert_not_cross_site",
    "assert_same_origin",
    "authorize_ui_ws",
    "browser_hardening_enabled",
    "clear_oidc_flow_cookie",
    "ENROL_FIRST_PAGE",
    "ENROL_FIRST_UI_ROUTES",
    "clear_session_cookie",
    "confined_before_its_factor",
    "ContinuationClaim",
    "claim_continuation",
    "continues_after_reauth",
    "continuation_issued",
    "hold_claim_for_flow",
    "settle_flow_claim",
    "take_flow_claim",
    "effective_https",
    "is_safe_ui_action",
    "is_unlock_action",
    "login_redirect_response",
    "lookup_ui_action",
    "must_change_target",
    "must_enrol_first",
    "oidc_flow_cookie_name",
    "reauth_landing",
    "ONE_LINE_HEADERS",
    "conflicting_lines_refusal",
    "request_header_line",
    "SIGN_IN_MODE_AUDIT_ROUTES",
    "CONFLICTING_LINES_AUDIT_REASON",
    "deferred_origin_conflict",
    "FLAGGED_LINES_SCOPE_KEY",
    "flagged_lines_refusal",
    "refuse_flagged_lines",
    "origin_conflict_refused_after",
    "refuse_deferred_origin_conflict",
    "sign_in_fetch_mode",
    "register_ui_action",
    "rekey_continuations",
    "rotation_comes_first",
    "require_ui",
    "require_ui_reauth_only",
    "require_ui_reauth_only_action",
    "require_ui_step_up",
    "require_ui_step_up_action",
    "require_ui_step_up_when_own_sessions_end",
    "security_headers_context",
    "session_cookie_name",
    "session_token",
    "superseded_session_token",
    "set_oidc_flow_cookie",
    "set_session_cookie",
    "spend_ui_action_step_up",
    "ui_action_proof_held",
    "ActionSpend",
    "RepeatRefused",
    "proof_spent_for",
    "settle_ui_action_step_up",
]

COOKIE_NAME = "mf_session"

#: The ``__Host-`` prefixed session cookie name, used ONLY in an effective-https context (ADR 0065
#: §hardening / BACKLOG #192, ASVS 3.4.3). A browser REJECTS a ``__Host-`` cookie unless it is Secure +
#: Path=/ + carries no Domain — all three hold here — so the prefix is a browser-enforced binding of the
#: session to THIS exact host over TLS. Over cleartext loopback the plain :data:`COOKIE_NAME` is kept
#: (byte-identity): ``__Host-`` can never be set without Secure, which cleartext cannot carry.
HOST_COOKIE_NAME = "__Host-mf_session"

#: The ``__Secure-`` prefixed session cookie name — the name used when the org opt-out withholds
#: ``__Host-`` but the context is still effective-https (BACKLOG #1117, ASVS 3.3.1).
#:
#: **It constrains strictly LESS than** :data:`HOST_COOKIE_NAME`, and that is the whole point of it.
#: ``__Secure-`` requires only the Secure attribute; ``__Host-`` additionally requires ``Path=/`` and
#: no ``Domain``. So it survives the one realistic failure the opt-out exists for — a legacy proxy
#: that rewrites Path or adds a Domain — while still refusing to be set over a non-secure origin.
#: Choosing the middle rung rather than no prefix keeps the second limb of the pinned verb met on
#: every startable arm: a cookie that is not ``__Host-`` must be ``__Secure-``.
SECURE_COOKIE_NAME = "__Secure-mf_session"

#: Org opt-out for the #192 /ui browser hardening. DEFAULT is hardening ON (secure-by-default); set this
#: env truthy to REVERT the /ui surface to the pre-#192 posture — the engine's static self-CSP, and no
#: per-response nonce / COOP / CSP-reporting. Transport security is never downgraded: Secure still
#: follows the scheme, and since BACKLOG #1117 the cookie NAME falls back to :data:`SECURE_COOKIE_NAME`
#: rather than all the way to the bare name. The escape hatch for a legacy proxy/browser that cannot
#: tolerate ``__Host-``/nonce-CSP, per the secure-by-default-with-explicit-opt-out rule.
#:
#: **What this hatch is FOR was an open question and is now decided** (owner delegated the call to the
#: Builder, 2026-09-06; BACKLOG #1117). It reads, in this file's own words, as the hatch for a browser
#: or proxy that cannot tolerate ``__Host-`` — it does not say "no prefix", and nothing else in the tree
#: did either. So it withholds ``__Host-`` and nothing more.
BROWSER_HARDENING_OPT_OUT_ENV = "MEFOR_WEBCONSOLE_DISABLE_BROWSER_HARDENING"


def browser_hardening_enabled() -> bool:
    """Whether the #192 /ui browser hardening is active (default ``True``). Disabled only by an explicit
    truthy :data:`BROWSER_HARDENING_OPT_OUT_ENV`."""
    return os.environ.get(BROWSER_HARDENING_OPT_OUT_ENV, "").strip().lower() not in (
        "1",
        "true",
        "yes",
        "on",
    )


def effective_https(app_state: object, scheme: str) -> bool:
    """Whether this connection is an EFFECTIVE-https context — the single signal the cookie name +
    Secure flag + the /ui security-header hardening all key on (ADR 0065 §hardening / #192).

    Mirrors the engine's ``api.app._cookie_secure`` decision READ-ONLY: the per-request/handshake scheme
    is https/wss, OR the operator declared the browser-facing scheme https via
    ``app.state.exposure_protected`` (set once in ``create_app`` — the proxy-TLS case where a request
    that omits ``X-Forwarded-Proto`` would otherwise read as cleartext). Reads only the public
    ``app.state`` attribute the engine already exposes; imports no engine module.
    """
    return scheme in ("https", "wss") or bool(getattr(app_state, "exposure_protected", False))


def security_headers_context(app_state: object, scheme: str) -> bool:
    """Whether this connection may receive the http-SAFE /ui browser-security headers — the nonce CSP,
    COOP, CORP and Reporting-Endpoints bundle (ADR 0143). True in an :func:`effective_https` context OR
    over a **loopback secure-context** (``http://127.0.0.1`` — a W3C *potentially-trustworthy* origin,
    signalled read-only by ``app.state.loopback``).

    Deliberately BROADER than :func:`effective_https`, which still SOLELY gates the session cookie's
    Secure flag + ``__Host-`` prefix. Splitting the two lets the header hardening engage over cleartext
    loopback (a trustworthy origin where a conformant browser honours these headers) while the cookie
    stays the plain ``mf_session``. HSTS is unaffected: ``api.header_floor.hsts_notable`` decides it,
    and it is off on the loopback DEFAULT (an IP-literal host and a minted self-signed chain), though a
    ``localhost`` host under an operator-supplied chain does get it. Reads only the public ``app.state`` attribute the
    engine exposes; imports no engine module (a graceful default keeps it compatible with an older
    engine that predates the ``loopback`` seam).

    **The plain-cookie half no longer rests on the browser fact it used to cite** (BACKLOG #1117). This
    docstring said a browser REJECTS a Secure / ``__Host-`` cookie over http, which is true off-loopback
    and FALSE on the origin the sentence was written to justify: measured 2026-09-06 against Chrome
    148.0.7778.280, an ``http://127.0.0.1`` origin STORED and returned ``__Host-``, ``__Secure-`` and a
    bare-Secure cookie alike, with a domain-mismatch control dropped in the same run. That is what a
    *potentially-trustworthy* origin means for cookies. The split stands on two other grounds instead:
    Safari and Firefox are unmeasured, and since ADR 0172 no ``messagefoundry serve`` posture reaches
    this branch at all (BACKLOG #2055 refused the trusted-proxy arm that still did), so widening it
    would trade a measured-inert behaviour for an unmeasured one.
    """
    return effective_https(app_state, scheme) or bool(getattr(app_state, "loopback", False))


def session_cookie_name(conn: Request | WebSocket) -> str:
    """The session cookie name for this connection. The ONE resolver every set/clear/read site threads
    through, so the name a response writes and the name a later request reads always agree.

    THREE rungs, and the middle one is why this is not a boolean (BACKLOG #1117, ASVS 3.3.1):

    * effective-https, hardening on  -> :data:`HOST_COOKIE_NAME`, the strongest binding.
    * effective-https, org opt-out   -> :data:`SECURE_COOKIE_NAME`. The opt-out withholds ``__Host-``,
      NOT every prefix, so the verb's "if not ``__Host-`` then ``__Secure-``" limb still holds. Secure
      is already set on this arm, which is exactly what ``__Secure-`` requires.
    * not effective-https            -> :data:`COOKIE_NAME`. A prefixed name cannot be set without
      Secure, and Secure follows the scheme, so there is no prefix available here at all. Since
      ADR 0172 no ``messagefoundry serve`` posture reaches this rung. The last one that did, a
      trusted proxy forwarding ``http`` with no terminator declared, is refused at load (#2055).

    The rungs are ordered by what the BROWSER enforces, not by preference: each one drops exactly the
    constraint the layer below it cannot satisfy."""
    if not effective_https(conn.app.state, conn.url.scheme):
        return COOKIE_NAME
    return HOST_COOKIE_NAME if browser_hardening_enabled() else SECURE_COOKIE_NAME


#: The 400 detail for a request carrying more than one copy of the session cookie (BACKLOG #2454).
#: A fixed string: it names the rule, never a value.
REPEATED_SESSION_COOKIE_DETAIL = "more than one session cookie"


def session_cookie_copies(conn: Request | WebSocket) -> int:
    """How many copies of this connection's session cookie the request carries, over every
    ``Cookie`` header line (BACKLOG #2454, the cookie half).

    Starlette's ``conn.cookies`` keeps only the LAST copy of a name, so it cannot see a repeat; this
    reads the raw lines instead. A chunk is counted exactly when Starlette's own ``cookie_parser``
    would file it under the name: it holds an ``=``, and the text before the first one, stripped,
    is the name.

    A browser holding this engine's cookie sends one copy: the engine sets it with ``Path=/`` and no
    ``Domain``. Two copies mean another writer set a second one, such as a sibling host writing the
    ``__Secure-`` or plain name for a parent domain, or a crafted client. RFC 6265 section 5.4 says
    a server should not rely on the order of such copies, so neither is chosen. The cost is that a
    browser holding a planted copy is refused until it drops it. The ``__Host-`` name, the shipped
    default, cannot be planted from another host."""
    name = session_cookie_name(conn)
    return sum(
        1
        for line in conn.headers.getlist("cookie")
        for chunk in line.split(";")
        if "=" in chunk and chunk.split("=", 1)[0].strip() == name
    )


def session_token(conn: Request | WebSocket) -> str | None:
    """Read the session token from whichever cookie name applies to this connection's scheme.

    Raises 400 when the request carries the cookie more than once (BACKLOG #2454), as the engine's
    ``RepeatedCredentialError``, whose handler logs and audits it. A WebSocket caller checks
    :func:`session_cookie_copies` first, because a raise there is not an answer."""
    if session_cookie_copies(conn) > 1:
        raise RepeatedCredentialError("session_cookie", REPEATED_SESSION_COOKIE_DETAIL)
    return conn.cookies.get(session_cookie_name(conn))


def _max_length(model: type[LoginRequest], name: str) -> int:
    """The ``max_length`` the field ``name`` of ``model`` declares, so this module keeps no second
    copy of a bound the JSON route's model already holds."""
    for item in model.model_fields[name].metadata:
        bound = getattr(item, "max_length", None)
        if isinstance(bound, int):
            return bound
    # An ImportError, so the engine's guarded import names a console that cannot pair with it.
    raise ImportError(f"{model.__name__}.{name} declares no max_length")


#: The longest session token a browser sign-in passes on as the one it replaces: the bound
#: ``LoginRequest.supersedes`` puts on the JSON route's (BACKLOG #5397 added item 2).
_SUPERSEDES_MAX = _max_length(LoginRequest, "supersedes")


def superseded_session_token(request: Request) -> str | None:
    """The session token a sign-in from this browser replaces (ASVS 7.2.4), for the
    ``supersedes`` argument of a sign-in: the session cookie, or ``None`` when there is none or it
    is longer than ``LoginRequest.supersedes`` allows (BACKLOG #5397 added item 2).

    No session token is that long, so a longer cookie names no session, and passing it on would
    only make the engine hash an unbounded value to end nothing. It is dropped rather than refused,
    unlike the JSON route, whose model refuses the whole request: the browser's cookie is not the
    operator's input, so a long one must not block a sign-in. Raises as :func:`session_token` does
    for a repeated cookie."""
    token = session_token(request)
    if token is None or len(token) > _SUPERSEDES_MAX:
        return None
    return token


async def has_live_session(request: Request, auth: AuthService | None) -> bool:
    """Whether this request carries a session that still authenticates, for a page that may be
    served either way to decide whether it carries the session watchdog (``minimal_nav(session=)``).

    Asked through ``AuthService.session_shows_signed_in``, whose docstring says which refused
    sessions it ends. A cookie that no longer authenticates is no session: the probe would 303 on
    it and the watchdog would send the browser to the login page.
    """
    token = session_token(request)
    if not token or auth is None:
        return False
    return await auth.session_shows_signed_in(token)


# Strict, self-only CSP for the /ui surface — no 'unsafe-eval'/'unsafe-inline' (ADR 0065 §5). The only
# script is the first-party /ui/static/app.js (no inline script, no on* handlers), so 'self' suffices.
# Everything (script/style/font/img) is served from /ui/static, same origin.
UI_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "form-action 'self'; object-src 'none'"
)

# Sec-Fetch-Site values that mean the request did NOT originate from our own origin — rejected on
# state-changing /ui POSTs (M2). "same-site" (a sibling subdomain) is rejected too: /ui is strictly
# same-origin. "same-origin" and "none" (a user-initiated navigation) are allowed.
_CROSS_ORIGIN_FETCH = frozenset({"cross-site", "same-site"})
#: The ``Sec-Fetch-Site`` values a /ui WRITE is accepted with (:func:`assert_same_origin`): the
#: browser calls the request same-origin, or user-initiated (``none``). A GET is not held to this.
_SAME_ORIGIN_FETCH = frozenset({"same-origin", "none"})
#: The four ``Sec-Fetch-Site`` values the Fetch Metadata standard defines. On any method only these
#: settle :func:`assert_same_origin`. Any other non-empty value is refused on a write and counts as
#: absent on a GET (B291-R1). Not hashed into the UI seam: the walk follows functions only.
_KNOWN_FETCH_SITE = _CROSS_ORIGIN_FETCH | _SAME_ORIGIN_FETCH


#: ASVS 14.3.1 — the header that ends a session's browser-visible life, sent by the emitters below.
#: Not every landing after a termination carries it. There are at least four emitters:
#: :func:`clear_session_cookie` (a route that deletes the cookie — sign-out, and the password
#: change that revokes every session), :func:`_login_redirect` / :func:`login_redirect_response`
#: (every SERVER-driven expiry, revoke or disable redirect), the login RENDER in
#: :mod:`.routes.core` (a post-termination landing reached by bookmark or Back, recognised by its
#: outcome code or by a session cookie that no longer authenticates), and the OIDC "leaving this
#: site" interstitial in :mod:`.routes.oidc` (a session cookie that no longer authenticates). In
#: :func:`clear_session_cookie`, cookie deletion and this header are fused in one helper; the login
#: render and the interstitial send the header without deleting the cookie.
#: ``"cache"`` ONLY: ``"cookies"`` is already covered by the explicit cookie deletion (and would clear
#: the in-flight OIDC flow cookie), and ``"storage"`` would wipe the deliberately-persistent, PHI-free
#: ``mfcols:v2`` column preferences (14.3.3), which are not session state. Defense-in-depth against
#: Back/bfcache resurrection of a terminated session's rendered PHI page.
CLEAR_SITE_DATA_HEADER = "Clear-Site-Data"
CLEAR_SITE_DATA_VALUE = '"cache"'

#: Where ``require_ui`` sends a session that owes a notification address (BACKLOG #1139).
NOTIFY_ADDRESS_PAGE = "/ui/account/notify-address"


def _login_redirect(note: str = "") -> HTTPException:
    """A 303 redirect (as an exception, to short-circuit a dependency) to the /ui login page.

    Carries :data:`CLEAR_SITE_DATA_HEADER` on the REDIRECT ITSELF (ASVS 14.3.1). Every SERVER-driven
    session termination lands here — idle timeout, absolute timeout, revoke ("sign out everywhere
    else"), admin disable, AD-reconcile revoke — and those are exactly the paths the residual names.
    Attaching it to the 303 rather than only to the landing page means the header cannot depend on
    which login URL the browser is sent to, or on the client watchdog having run at all (with
    JavaScript blocked it never does).
    """
    location = "/ui/login" + (f"?e={note}" if note else "")
    return HTTPException(
        status.HTTP_303_SEE_OTHER,
        headers={"Location": location, CLEAR_SITE_DATA_HEADER: CLEAR_SITE_DATA_VALUE},
    )


def login_redirect_response(note: str = "expired") -> RedirectResponse:
    """The RESPONSE form of :func:`_login_redirect`, for a ROUTE that discovers the session is gone
    (rather than a dependency, which raises). Same 14.3.1 header, same default outcome code, so the
    two paths cannot drift apart."""
    resp = RedirectResponse("/ui/login" + (f"?e={note}" if note else ""), status_code=303)
    resp.headers[CLEAR_SITE_DATA_HEADER] = CLEAR_SITE_DATA_VALUE
    return resp


def _mfa_redirect() -> HTTPException:
    """A 303 to the /ui second-factor page (ASVS 6.3.3), the cookie-plane twin of the JSON gate's
    403 + ``X-MFA-Required``.

    Deliberately NOT :func:`_login_redirect`: the session is ALIVE and merely half-proven, so it must
    not carry ``Clear-Site-Data`` — that header marks a TERMINATED session (14.3.1), and firing it
    here would wipe the cache on an ordinary sign-in step and mislabel the state in the login page's
    ``?e=`` code."""
    return HTTPException(status.HTTP_303_SEE_OTHER, headers={"Location": "/ui/mfa"})


async def rotation_comes_first(
    auth: AuthService, must_change: bool, token: str | None, *, request: Request | None = None
) -> bool:
    """Whether a session is confined to the password page (L4b) right now.

    A must-change session with no factor, or with its factor proven, can only rotate, unless its
    account must enrol a factor with a way past first, TOTP or a discoverable passkey (ADR 0197
    Amendment A, :func:`_enrols_first`). One that still
    owes a factor it has enrolled proves it first, since the password page refuses it until then
    (``AuthService.password_change_owes_factor``, BACKLOG #1954); an administrator reset is at least
    one shipped way in, because it keeps factors. Where the routing is a redirect,
    :func:`must_change_target` asks the same question.

    Fails closed on an unknown state (BACKLOG #1974): see :func:`_owes_known_factor`."""
    return (
        must_change
        and not await _owes_known_factor(auth, token)
        and not await _enrols_first(auth, token, request)
    )


async def confined_before_its_factor(
    auth: AuthService, must_change: bool, token: str | None
) -> bool:
    """Whether a must-change session owes no factor it has enrolled. That is the old
    :func:`rotation_comes_first` question, before ADR 0197 Amendment A added the enrol-first case,
    and it is still the right one for a ceremony that proves an EXISTING factor: such a session has
    none to prove, whether it rotates next or enrols next."""
    return must_change and not await _owes_known_factor(auth, token)


#: The ASGI scope key :func:`must_enrol_first` keeps its per-request answers under.
_MUST_ENROL_MEMO = "messagefoundry.must_enrol_first"


async def must_enrol_first(auth: AuthService, identity: Identity, request: Request | None) -> bool:
    """``AuthService.must_enrol_before_rotating``, asked at most once per request for an account
    (BACKLOG #3937 item 5). Each ask reads the account, opens its TOTP cell and digests its
    passkey set, and one confined request can reach several gates that ask it: ``require_ui``,
    :func:`must_change_target`, a route's own check. Nothing between them in one request changes
    a factor before the last of them asks, so the first answer is kept in the request's scope,
    under a private key rather than on ``request.state``, whose attributes the seam discovery reads
    as engine-provided state. A caller with no request asks the service."""
    if request is None:
        return await auth.must_enrol_before_rotating(identity)
    memo: dict[str, bool] = request.scope.setdefault(_MUST_ENROL_MEMO, {})
    if identity.user_id not in memo:
        memo[identity.user_id] = await auth.must_enrol_before_rotating(identity)
    return memo[identity.user_id]


async def _enrols_first(
    auth: AuthService, token: str | None, request: Request | None = None
) -> bool:
    """Whether the session's account must enrol a factor with a way past the sign-in lock before it
    may rotate (ADR 0197 Amendment A, AC-A3). The JSON plane's ``_ENROL_FIRST_ROUTES`` twin. False for
    a token that no longer resolves, so an unknown state stays confined to the password page, where
    the service refuses the rotation anyway. ``activity=False``: this probe is not user activity."""
    identity = await auth.identity_for_token(token, activity=False)
    return identity is not None and await must_enrol_first(auth, identity, request)


async def _owes_known_factor(auth: AuthService, token: str | None) -> bool:
    """Whether the session owes a factor it has enrolled, and still EXISTS to prove it.

    ``password_change_owes_factor`` answers True for a missing session or user too (its own
    docstring). Read as "owes a factor", that unknown state would release a must-change session
    from the confinement, so a True counts only while the token still resolves to an identity
    (BACKLOG #1974). Session and user rows are never restored once gone, so a token that resolves
    after the check resolved during it. ``activity=False``: this probe is not user activity."""
    if not await auth.password_change_owes_factor(token):
        return False
    return await auth.identity_for_token(token, activity=False) is not None


async def must_change_target(
    auth: AuthService, token: str | None, *, request: Request | None = None
) -> str:
    """Where a must-change session is sent: the factor page while it owes an enrolled factor, then
    the enrolment page while its account must enrol a factor with a way past first (ADR 0197
    Amendment A), otherwise
    the password page. It asks what :func:`rotation_comes_first` asks, so an unknown
    state is confined on both paths and never audited as an MFA refusal."""
    if await _owes_known_factor(auth, token):
        return "/ui/mfa"
    if await _enrols_first(auth, token, request):
        return ENROL_FIRST_PAGE
    return "/ui/account/password"


#: Where a session that must enrol before it rotates is sent (ADR 0197 Amendment A): the account
#: page, which offers the TOTP and passkey enrolments, with the notice that says why.
ENROL_FIRST_PAGE = "/ui/account?m=enroll_first"

#: The /ui routes a must-change session that must enrol first may reach (ADR 0197 Amendment A):
#: the account page, the TOTP enrolment ceremony and, from wave 2, the passkey registration, which
#: the JSON plane has no route for. ``/ui/reauth`` makes the same decision by hand. Session
#: termination is NOT here, matching the JSON plane. Keyed on (METHOD, path) as the JSON twin is,
#: so a later handler on one of these paths is not opened too.
ENROL_FIRST_UI_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/ui/account"),
        ("POST", "/ui/account/mfa/enroll"),
        ("GET", "/ui/account/mfa/confirm"),
        ("POST", "/ui/account/mfa/verify"),
        # ADR 0197 Amendment A, wave 2: a discoverable passkey is a way past the sign-in lock, so
        # it may be the first factor, and its registration is open to such a session too. Both legs
        # keep their own step-up gate; the finish refuses a passkey its client reports is not
        # discoverable.
        ("POST", "/ui/account/webauthn/enroll"),
        ("POST", "/ui/account/webauthn/verify"),
    }
)


#: A route's own refusal of an MFA-pending session, for a route that passes ``allow_mfa_pending``.
#: Returns the exception to raise, or None to let the session through. See :func:`require_ui`.
PendingRefusal = Callable[[Request, AuthService, Identity], Awaitable[HTTPException | None]]


def require_ui(
    *permissions: Permission,
    phi: bool = False,
    allow_must_change: bool = False,
    allow_mfa_pending: bool = False,
    allow_missing_notify_email: bool = False,
    activity: bool = True,
    mfa_refusal: Callable[[Request], HTTPException] | None = None,
    pending_refusal: PendingRefusal | None = None,
    new_address_check: bool = True,
    step_up_new_address: Callable[[Request], str | None] | None = None,
) -> Callable[[Request], Awaitable[Identity]]:
    """Authenticate a /ui request from the session cookie and assert ``permissions``.

    **A PHI read (``phi=True``) or a write (any non-GET) from a host the session has not verified
    from is sent to ``/ui/reauth``** (vault BACKLOG #2620), the cookie twin of the refusal
    ``require_phi_read`` and ``require_paced`` give. A PHI page continues back to itself, query
    included, so each is registered as a query-tolerant unlock continuation beside its route; a
    write lands on ``/ui`` afterwards (``/ui/account`` for a session without ``monitoring:read``),
    because a write's body cannot be carried through the re-auth. :func:`_new_address_continuation`
    decides. A re-auth from the new address re-anchors the session. The check runs once, before
    both budgets. A must-change session is not asked: ``/ui/reauth`` sends it back to its
    confinement page, so a refusal would loop. The step-up factories pass
    ``new_address_check=False`` and ``step_up_new_address`` instead: the same question, asked on
    every request their route serves, GET included, and continuing to what that callable returns
    (``None`` meaning this request's own path). It is asked at the same place, so their refusal
    also comes before both budgets (BACKLOG #5646). Asked in the factory after this base had
    returned, a refused write had already spent the actor's admin-write budget, so a replayed cookie
    from a new address could throttle the real operator's writes.

    ``mfa_refusal`` changes only WHERE the ASVS 6.3.3 gate sends a pending session, never WHETHER it
    refuses or records the refusal. The step-up factories pass it so a pending session lands on
    ``/ui/reauth`` carrying the action it clicked, while the gate, its audit row and its place above
    the permission loop stay as they are for every other route. ``allow_mfa_pending`` is the opposite
    switch: it turns the gate OFF, and the row with it, so it belongs only on a route a pending session
    must reach (enrollment, the confinement page, the account pages).

    ``pending_refusal`` is for a route that passes ``allow_mfa_pending`` for an account with NO factor
    and must still refuse some pending sessions, at least one on an account that HAS a factor. It
    runs where the 6.3.3 gate
    runs, so the refusal comes before the permission loop and before either budget is charged
    (BACKLOG #1973). Checked later, the refused request had already spent the user's admin-write
    budget, so a password holder could throttle the real user by being refused in a loop. On a
    non-GET the same-origin check runs first. A refusal is audited here as ``auth.mfa_denied``, so
    the hook must not write that row itself. It may have other effects: the reauth-only action
    hook records the new-IP signal, which can write ``auth.new_address_reverify_required``.

    ``phi=True`` also applies the ADR 0092 serve-hop refusal (``enforce_phi_read_hop``) and the same
    per-actor anti-automation throttle as ``require_phi_read`` (the /ui PHI views call the JSON
    handlers directly, which skips their own ``Depends`` gate, so this dependency must re-apply the
    equivalent permission + hop refusal + throttle — otherwise a cookie session could read PHI it
    lacks the permission/quota for, over a hop the JSON plane refuses to emit it on).
    Unauthenticated/expired → 303 to the login page; forbidden → 403; refused hop → 403; throttled →
    429.

    A ``must_change_password`` account is 303'd to the browser change-password page (L4b) from every
    /ui route — ``allow_must_change=True`` is set ONLY by that page's own GET/POST (so the rotation
    can actually happen; anything else would loop). While it still owes a factor it has enrolled,
    it goes to ``/ui/mfa`` instead (``must_change_target``, BACKLOG #1954).

    An account with no notification address, on an instance that sends security notices, is 303'd
    to ``/ui/account/notify-address`` (BACKLOG #1139, ``Identity.must_set_notify_email``). Only that
    page passes ``allow_missing_notify_email=True``. A route that passes ``allow_mfa_pending`` is
    exempt as well: those are the enrolment, confinement and account pages, the ways out of the two
    gates that run first.

    ``activity=False`` (ASVS 14.3.1) validates the session WITHOUT refreshing its idle clock — the
    same contract the engine's /ws/stats keepalive uses. Set it on the console's **timer-driven
    background refreshes**, which no human initiates: the nav status/health poll, the live connections
    fragment and the live flow fragment, plus the session-status probe the client watchdog runs. With
    those polling on the default nav — i.e. on every PHI page — an abandoned tab otherwise slid
    ``last_used_at`` forever and the idle deadline could never fire, so the automatic-logoff control
    was defeated exactly where it matters most. Leave it True for anything an operator actually
    clicks (navigation, the log tail/level controls, export): those ARE user activity.
    """

    async def dependency(request: Request) -> Identity:
        auth = get_auth(request)
        if auth is None:
            # The browser UI always needs a real session — no allow_no_auth shortcut here.
            raise _login_redirect()
        token = session_token(request)
        identity = await auth.identity_for_token(token, activity=activity)
        if identity is None:
            # A cookie that no longer authenticates IS a post-termination landing (idle/absolute
            # expiry, revoke, admin disable), so name it: the login page then explains itself
            # instead of appearing as an unexplained form, and its render carries Clear-Site-Data
            # too (14.3.1). A visitor with NO cookie never had a session — plain form, no code.
            raise _login_redirect("expired" if token else "")
        # ADR 0197 Amendment A: a must-change session that must enrol first may reach the TOTP
        # enrolment path (ENROL_FIRST_UI_ROUTES), the console twin of the JSON plane's
        # _ENROL_FIRST_ROUTES, and nothing else.
        if (
            identity.must_change_password
            and not allow_must_change
            and not (
                (request.method, request.url.path) in ENROL_FIRST_UI_ROUTES
                and await must_enrol_first(auth, identity, request)
            )
        ):
            # A flagged account can go nowhere but the change-password page (L4b) until it rotates,
            # the factor page first when it still owes an enrolled factor (BACKLOG #1954), or the
            # enrolment page first when it must enrol before rotating (ADR 0197 Amendment A). Only
            # the factor-page redirect is audited as an MFA refusal: an account that must enrol owes
            # no factor it has, so sending it to enrol refuses nothing it could prove.
            target = await must_change_target(auth, token, request=request)
            if target == "/ui/mfa":
                # The MFA refusal in all but name, so it is audited like the one below (#1197), with
                # the client read through the same extractor (BACKLOG #2088).
                await auth.audit_mfa_denied(identity, request.url.path, client=client_ip(request))
                refuse_flagged_lines(request)
            raise HTTPException(status.HTTP_303_SEE_OTHER, headers={"Location": target})
        # ASVS 6.3.3, the cookie mirror of the JSON gate. Ordering matches require(): must_change
        # above, permissions below — a pending session must not learn whether it holds a permission.
        if not allow_mfa_pending and not await auth.mfa_satisfied(token):
            # BACKLOG #1197, ASVS 16.3.2: audit the refusal, exactly as the engine's own gates do
            # (api/security.py, both the HTTP and the WebSocket path). The reasoning in
            # AuthService.audit_mfa_denied is why: this gate sits ABOVE the permission loop, so
            # audit_permission_denied never fires for a refusal here, and without a row of its own a
            # stolen password-only cookie could walk the whole authenticated /ui surface and leave
            # the trail silent. The console is the surface a human actually uses, so the silence
            # would be on the more-travelled plane, not the lesser one.
            #
            # BEFORE the raise, not after: _mfa_redirect returns an exception, and raising first
            # would skip the row. Awaited rather than fired-and-forgotten so a store failure
            # surfaces instead of dropping the record. The client goes on the row (ADR 0150, BACKLOG
            # #1644) through the one shared extractor, so an investigator has a host to follow.
            await auth.audit_mfa_denied(identity, request.url.path, client=client_ip(request))
            # Disagreeing lines the middleware flagged are refused after the row main wrote for
            # them (Lander hold on PR 3569), as at each auth.mfa_denied row here.
            refuse_flagged_lines(request)
            raise _mfa_redirect() if mfa_refusal is None else mfa_refusal(request)
        if pending_refusal is not None:
            # BACKLOG #1973: the route's own pending refusal, placed as the gate above is and for the
            # same reasons: above the permission loop and above both charges. Provenance first on a
            # write, as at the charge below, so a cross-site page can neither probe nor write rows.
            # Disagreeing Origin lines are refused after the row the request earned before vault
            # BACKLOG #3782, judged on the first line as it then was.
            if request.method != "GET":
                assert_same_origin(request, after_audit=True)
            refused = await pending_refusal(request, auth, identity)
            if refused is not None:
                # Audited like the gate above, before the raise and with the same client.
                await auth.audit_mfa_denied(identity, request.url.path, client=client_ip(request))
                refuse_flagged_lines(request)
                refuse_deferred_origin_conflict(request)
                raise refused
            # A request the hook did not refuse keeps any deferred refusal for the write check
            # below, which raises it after the new-address row main wrote (PR 3569 review).
        # BACKLOG #1139 (ASVS 6.3.7), the cookie mirror of the JSON gate: below the factor gate, so a
        # password-only cookie proves its factor before it chooses where notices go, and above the
        # permission loop for the same oracle reason.
        if (
            identity.must_set_notify_email
            and not allow_missing_notify_email
            and not allow_mfa_pending
        ):
            raise HTTPException(
                status.HTTP_303_SEE_OTHER, headers={"Location": NOTIFY_ADDRESS_PAGE}
            )
        for permission in permissions:
            if not identity.has(permission):
                await auth.audit_permission_denied(
                    identity, permission, request.url.path, client=client_ip(request)
                )
                raise HTTPException(status.HTTP_403_FORBIDDEN, "forbidden")
        if phi:
            # BACKLOG #1738, the same shape as the #287 block below. The console reaches the PHI
            # handlers IN-PROCESS, so their own `Depends(require_phi_read(...))` -- where
            # `enforce_phi_read_hop` is folded in -- never runs for a /ui request, and this arm
            # re-applied the permission and the throttle but not the ADR 0092 serve-hop refusal.
            #
            # TWO ORDERING DECISIONS, both load-bearing, both stated in full in docs/SECURITY.md
            # under the /ui console plane. Below the identity work, unlike the JSON plane: refusing
            # first would answer an unauthenticated GET with a 403 naming this instance's serve-hop
            # posture, where a browser has to get its login redirect instead. Above the budget: a
            # read that will not be served must not spend the actor's PHI-read quota.
            enforce_phi_read_hop(request)
        write = request.method != "GET"
        if write:
            # PROVENANCE BEFORE SPEND, and the order is the security property. The routes call
            # assert_same_origin inline, which runs AFTER this dependency -- so charging first would
            # let an attacker's page spend a victim's budget using the victim's SameSite cookie, and
            # throttle their console from off-origin. Re-asserting here is idempotent (the inline
            # call still stands) and makes a cross-site write cost the attacker nothing.
            # Disagreeing lines whose first line this accepts are refused just below, after the
            # new-address row the request earned before vault BACKLOG #3782 (PR 3569 hold).
            assert_same_origin(request, after_audit=True)
        # Vault BACKLOG #2620: require_phi_read's and require_paced's new-address refusal on this
        # plane, asked once for a PHI read or a write. After provenance, so a cross-site page cannot
        # make the engine write an audit row or send a notice; before both charges below, so a
        # refused request spends nothing. The plain branch skips a must-change session: /ui/reauth
        # sends it back to its confinement page, so a refusal would loop. Such a session reaches
        # that branch only on the password page, whose JSON twin /me/password is neither paced nor
        # asked. The step-up branch asks it, as the factories always did; a must-change session
        # reaches it only on an enrol-first route (ENROL_FIRST_UI_ROUTES).
        try:
            if step_up_new_address is not None:
                # A step-up factory's own question (BACKLOG #5646): on every request, with no
                # must-change skip, as each factory asked it before it moved here. The continuation
                # is worked out only for a refusal.
                if await auth.flag_new_client_ip(
                    session_token(request), client_ip(request), path=request.url.path
                ):
                    raise _reauth_redirect(request, step_up_new_address(request))
            elif new_address_check and not identity.must_change_password and (phi or write):
                await _refuse_from_new_address(
                    auth,
                    request,
                    next_path=_new_address_continuation(request, landing=reauth_landing(identity)),
                )
        except HTTPException:
            # A refusal above wrote its new-address row first; the deferred 403 replaces it.
            refuse_deferred_origin_conflict(request)
            raise
        refuse_deferred_origin_conflict(request)
        if phi and not auth.allow_phi_read(identity.user_id):
            # BACKLOG #3293: the actor's own wait, the same value the JSON PHI-read gate sends.
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "too many requests; please slow down",
                headers={"Retry-After": str(auth.phi_read_retry_after(identity.user_id))},
            )
        # BACKLOG #287: the console reaches the handlers IN-PROCESS -- it holds no HTTP client -- so
        # a /ui write never passes through the engine's `_enforce_admin_write_pacing`. Without this
        # the product's only pacing floor was absent on the one surface a human actually uses. Same
        # NON-GET rule as the engine: a GET must stay free because the console's nav polls on a timer,
        # and charging those would throttle an idle operator. This is a separate budget from the PHI
        # one above by design -- that quota measures PHI reads, and administration must not spend it.
        if not write:
            return identity
        # Its own `if`, not `write and ...`: tests/test_security_doc_rate_limits.py reads this exact
        # test line to plant its mutations. It reads the Retry-After line below the same way.
        if not auth.allow_admin_write(identity.user_id):
            # BACKLOG #2144: the actor's own wait, the same value the JSON floor sends.
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "too many requests; please slow down",
                headers={"Retry-After": str(auth.admin_write_retry_after(identity.user_id))},
            )
        return identity

    return mark_route_gate(dependency)


def allow_reauth_attempt(auth: AuthService, identity: Identity) -> bool:
    """Per-ACTOR budget for the POST-session credential ceremonies (re-auth, password change, MFA
    enrolment confirm), replacing the shared unauthenticated sign-in budget those used to draw on —
    which let anyone able to reach the login page lock every signed-in operator out of step-up.

    It used to fall back to the sign-in budget through ``getattr`` on an engine without this method.
    The console pins one engine seam digest, so no such engine mounts it, and the fallback was
    unreachable; BACKLOG #3293 removed it."""
    return auth.allow_reauth_attempt(identity.user_id)


def proxied_loopback_host(app_state: object) -> bool:
    """Whether config puts a reverse proxy in front of a loopback bind, so the request ``Host`` is
    client-settable and not our origin (BACKLOG #2217). On loopback only such a proxy turns
    ``webauthn_rp_from_request`` off (``config.settings.request_host_is_browser_origin``). Both
    attributes already cross ``ENGINE_UI_SEAM``, so the seam does not move; through it the console
    cannot tell a proxied off-loopback bind from a direct one."""
    return bool(getattr(app_state, "loopback", False)) and not getattr(
        app_state, "webauthn_rp_from_request", False
    )


def _origin_matches(app_state: object, origin: str, host: str | None) -> bool:
    """Whether the browser ``Origin`` is our own origin (ADR 0065 off-loopback defaults).

    When ``[api].public_origin`` is configured it is **authoritative** (exact, normalized match).
    Otherwise compare the ``Origin`` host[:port] to the request ``Host``, except where
    :func:`proxied_loopback_host` holds: there this FAILS CLOSED (BACKLOG #2217). A direct browser off
    loopback sends its own Host, so that fallback stays (serve only warns, ADR 0068 section 8).
    """
    public_origin: str | None = getattr(app_state, "public_origin", None)
    if public_origin:
        # Scheme + host are case-INSENSITIVE (RFC 6454 §4 / RFC 3986 §3.2.2). Canonicalize the incoming
        # Origin the same way the validator canonicalizes public_origin (lowercased), so a case variant
        # is treated as the same origin — fail-closed either way, but this avoids rejecting a legit
        # browser (browsers lowercase the host) or a mixed-case configured public_origin.
        parts = urlsplit(origin)
        return f"{parts.scheme.lower()}://{parts.netloc.lower()}" == public_origin
    if proxied_loopback_host(app_state):
        return False
    return host is not None and urlsplit(origin).netloc.lower() == host.lower()


#: The request headers a browser sends at most once that :func:`request_header_line` reads, by
#: wire name (ASGI lower-case), each with the name its refusal gives (vault BACKLOG #3316 item 2
#: for ``Sec-Fetch-Site``, #3782 for the rest). :class:`._security.UiFetchMetadataMiddleware` walks
#: the four ``Sec-Fetch-*`` headers whole and refuses disagreeing lines with the same text. It does
#: not walk ``Origin``: :func:`assert_same_origin` reads its lines itself, with the same
#: :func:`_header_lines_disagree` and refusal text, and the WebSocket gates
#: (:func:`authorize_ui_ws`, the engine's own) read it by their own rule, which refuses any repeat.
ONE_LINE_HEADERS: Mapping[str, str] = MappingProxyType(
    {
        "sec-fetch-site": "Sec-Fetch-Site",
        "sec-fetch-mode": "Sec-Fetch-Mode",
        "sec-fetch-dest": "Sec-Fetch-Dest",
        "sec-fetch-user": "Sec-Fetch-User",
        "origin": "Origin",
    }
)


def _header_lines_disagree(values: Sequence[str]) -> bool:
    """Whether one header's lines carry more than one value.

    The one statement of "disagree", used by :func:`request_header_line` and by
    :class:`._security.UiFetchMetadataMiddleware`, so the two cannot drift apart on it. Values are
    compared exactly as received: no trimming, no case folding, and a comma-joined value folded
    into one line by an intermediary is one value, judged by the rules for any other value.
    """
    return len(set(values)) > 1


def conflicting_lines_refusal(name: str) -> str:
    """The 403 text for a request whose ``name`` lines disagree; ``name`` is a header name, in
    any case, normally a key of :data:`ONE_LINE_HEADERS`. The route and the middleware give the
    same text. Another name is spelled in lower case, so a refusal never fails on its own text."""
    key = name.lower()
    return f"conflicting {ONE_LINE_HEADERS.get(key, key)} lines rejected"


def request_header_line(request: Request, name: str) -> str | None:
    """The request's one value of the header ``name``, or ``None`` when it carries no such line.

    ``name`` is a key of :data:`ONE_LINE_HEADERS`. A browser sets each of these once. Lines that
    all carry one value are that value. Lines that carry DIFFERENT values are refused with a 403
    rather than judged on one of them: ``headers.get`` reads the first line and the middleware
    walks them all, so judging one line let two checks rule on different values of one request
    (vault BACKLOG #3782, after #3316 item 2). The middleware refuses the same requests for its
    four ``Sec-Fetch-*`` headers, except the ones it passed before #3782: it passes those to a
    sign-in leg, which :func:`sign_in_fetch_mode` refuses there after the leg's audit, or flags
    them for any other route (:data:`FLAGGED_LINES_SCOPE_KEY`).
    """
    values = request.headers.getlist(name)
    if _header_lines_disagree(values):
        raise HTTPException(status.HTTP_403_FORBIDDEN, conflicting_lines_refusal(name))
    return values[0] if values else None


#: The sign-in legs that read the request's fetch metadata themselves, behind their rate limiter,
#: as ``(method, path)``. ``GET /ui/oidc/start`` is one when its interstitial is skipped, because
#: it then runs the POST leg; when the page is shown, the GET refuses disagreeing lines without an
#: audit, as it wrote none before. The fetch-metadata middleware passes these a request whose
#: ``Sec-Fetch-Mode``, ``Sec-Fetch-Dest`` or ``Sec-Fetch-User`` lines disagree, and whose
#: ``Sec-Fetch-Site`` lines do not, where it passed that request before vault BACKLOG #3782,
#: judged on the last line of each header as it then was. At :func:`sign_in_fetch_mode` the leg
#: writes an audit row and then refuses it with a 403: the ``non_navigation_fetch`` row when the
#: first ``Sec-Fetch-Mode`` line is not ``navigate``, as before, and otherwise a row with the
#: reason :data:`CONFLICTING_LINES_AUDIT_REASON`, where before the leg went on to write its own
#: outcome row. A leg that answers before that read answers as it did before #3782; at least an
#: unavailable provider, the limiter and the Kerberos challenge do.
SIGN_IN_MODE_AUDIT_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/ui/sso"),
        ("GET", "/ui/oidc/start"),
        ("POST", "/ui/oidc/start"),
        ("GET", "/ui/oidc/callback"),
    }
)


#: The four ``Sec-Fetch-*`` keys of :data:`ONE_LINE_HEADERS`, in its order, which is the order
#: :class:`._security.UiFetchMetadataMiddleware` judges them in and so the header a refusal names.
_FETCH_METADATA_HEADERS: tuple[str, ...] = tuple(h for h in ONE_LINE_HEADERS if h != "origin")


#: The closed-set audit reason a sign-in leg writes for a request it refuses for disagreeing lines
#: of one header, when the request earns no ``non_navigation_fetch`` row (vault BACKLOG #3782).
CONFLICTING_LINES_AUDIT_REASON = "conflicting_header_lines"


def sign_in_fetch_mode(request: Request) -> tuple[str | None, HTTPException | None]:
    """A sign-in leg's fetch-metadata read: the first ``Sec-Fetch-Mode`` line, and the 403 to raise
    when the lines of any one ``Sec-Fetch-*`` header disagree, else ``None``.

    The first line is what the leg's ``non_navigation_fetch`` audit is decided on, as before vault
    BACKLOG #3782, when the route read that line alone. A leg that gets a refusal here writes its
    audit row first, behind its limiter: that ``non_navigation_fetch`` row when the first line is
    not ``navigate``, else a row with the reason :data:`CONFLICTING_LINES_AUDIT_REASON`, and then
    raises the refusal, with the text :func:`request_header_line` gives for the first header, in
    the middleware's order, whose lines disagree."""
    refusal = None
    for name in _FETCH_METADATA_HEADERS:
        if _header_lines_disagree(request.headers.getlist(name)):
            refusal = HTTPException(status.HTTP_403_FORBIDDEN, conflicting_lines_refusal(name))
            break
    modes = request.headers.getlist("sec-fetch-mode")
    return (modes[0] if modes else None), refusal


def _sec_fetch_site(request: Request) -> str | None:
    """The request's one ``Sec-Fetch-Site`` value, by :func:`request_header_line`."""
    return request_header_line(request, "sec-fetch-site")


def assert_not_cross_site(request: Request) -> None:
    """Reject a request the BROWSER ITSELF labels cross-site — the ``Sec-Fetch-Site`` half of
    :func:`assert_same_origin`, and nothing else (ASVS 3.5.1).

    Deliberately NARROWER than :func:`assert_same_origin`: it consults only ``Sec-Fetch-Site`` and
    never falls back to comparing ``Origin`` against our own origin. That fallback is right for a
    document-initiated form POST, where an absent ``Sec-Fetch-Site`` means an OLD browser and the
    ``Origin`` is authoritative — but it is WRONG for a browser-agent delivery such as a CSP violation
    report, which is sent out-of-band by the user agent's reporting agent rather than by the document:
    those carry no ``Sec-Fetch-*`` at all and may carry ``Origin: null``, which the ``Origin``
    comparison would reject, silently killing every violation report (including the 3.7.5 enforcement
    canary's). So the check keeps exactly the property that matters for such a sink — a report a
    FOREIGN site's CSP aimed at us is refused instead of amplifying our log — and lets conforming
    same-origin and agent-initiated delivery through.

    Lines that disagree are refused too, by :func:`_sec_fetch_site`.
    """
    if _sec_fetch_site(request) in _CROSS_ORIGIN_FETCH:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "cross-site request rejected")


def assert_same_origin(request: Request, *, after_audit: bool = False) -> None:
    """Reject a cross-site state-changing /ui request — CSRF defense-in-depth (M2, ADR 0065 §M2).

    The **primary** CSRF defense is the SameSite=Strict session cookie: a cross-site POST carries no
    ``mf_session`` cookie, so ``require_ui`` already fails it (303 to login) before any action runs.
    This adds an explicit origin check on top, whose exact rule is the table below. In outline:
    modern browsers send ``Sec-Fetch-Site`` on every request
    (reject ``cross-site``/``same-site``); for older clients that omit it, fall back to comparing the
    ``Origin`` to our own origin (``[api].public_origin`` when set, else the request ``Host``, except
    behind a proxy in front of a loopback bind, where nothing matches). A same-origin form POST (the
    only way the /ui buttons submit) passes both. Token-free — so it needs no crypto import (avoids
    the ASVS 11.1.3 inventory gate).

    It needs **no session**, which is why it is also the first statement of the UNAUTHENTICATED
    state-changing POSTs (ASVS 3.5.1), at least these: ``POST /ui/login/passkey`` (the passkey
    sign-in's begin leg, ADR 0197 Amendment A) and ``POST /ui/login``, where SameSite=Strict supplies nothing
    because no session cookie exists yet, and ``POST /ui/logout``, which has no ``Depends`` gate at all
    (by design — a must-change-confined session must be able to revoke itself, ASVS 7.4.4) and so has
    no other request-provenance control.

    **THE RULE, stated once.** This table is the one statement of what the check does with the
    method and ONE line of each header. Other documents say the one fact they need and point here.
    ``test_ui_origin_guard.py`` reads the table out of this docstring and drives the function over
    every row, on the ``Host``-fallback posture only (no public origin, no proxy). A change to the
    table or to these branches that leaves the other behind fails there for that posture.

    What the table does not state, so it is not read as covering it:

    * "matches" means :func:`_origin_matches` accepts the ``Origin``. What that function compares
      is its own subject (a configured public origin, the ``Host`` fallback, the proxied-loopback
      refusal) and is not restated or re-tested by the table.
    * More than one ``Sec-Fetch-Site`` line. Lines that all carry one value are that value. Lines
      that carry different values are refused with a 403 on every method, by
      :func:`_sec_fetch_site`, and :class:`._security.UiFetchMetadataMiddleware` refuses the same
      requests. ``test_ui_origin_guard.py`` drives both.
    * More than one ``Origin`` line, where ``Origin`` is read (any row whose ``Sec-Fetch-Site`` is
      not one of the four named values). Lines that all carry one value are that value. Lines
      that carry different values are refused with a 403 (vault BACKLOG #3782). With
      ``after_audit`` set, and only when the first line alone would be accepted, as it was before
      #3782, that 403 is not raised here: it is kept for the leg to raise after the audit row the
      request earned before #3782 (:func:`refuse_deferred_origin_conflict`,
      :func:`origin_conflict_refused_after`). At least ``POST /ui/login``, ``POST /ui/mfa``, the
      re-authentication POSTs (``/ui/reauth``, ``/ui/reauth/webauthn``, ``/ui/reauth/oidc``),
      ``POST /ui/oidc/start`` and the skipped-interstitial GET that runs it, and ``require_ui``'s
      pending-factor refusal and write check pass it; the write check raises it after the
      new-address row.
    * ``Sec-Fetch-Mode``, ``Sec-Fetch-Dest`` or ``Sec-Fetch-User`` lines that disagree, which
      :class:`._security.UiFetchMetadataMiddleware` flagged (:data:`FLAGGED_LINES_SCOPE_KEY`)
      rather than refused, because it passed the request before vault BACKLOG #3782. Once the
      table accepts the request, their 403 is raised here, or with ``after_audit`` set kept as the
      ``Origin`` one is, so the same legs raise it after their audit row.
    * Values are compared as this function receives them. "any other value" is any non-empty value
      outside the four named, so another letter case or padding is another value HERE; an HTTP
      server may trim padding before the request arrives.

    A refusal is a 403. "write" is any method but GET, to match ``require_ui``, so ``HEAD`` and
    ``OPTIONS`` are writes here and get the write rows.

    ======  =======================  ===============  =======
    Method  Sec-Fetch-Site           Origin           Verdict
    ======  =======================  ===============  =======
    write   absent                   absent or empty  refuse
    write   absent                   matches          accept
    write   absent                   does not match   refuse
    write   empty                    absent or empty  refuse
    write   empty                    matches          accept
    write   empty                    does not match   refuse
    write   cross-site or same-site  any              refuse
    write   same-origin or none      any              accept
    write   any other value          any              refuse
    GET     absent                   absent or empty  accept
    GET     absent                   matches          accept
    GET     absent                   does not match   refuse
    GET     empty                    absent or empty  accept
    GET     empty                    matches          accept
    GET     empty                    does not match   refuse
    GET     cross-site or same-site  any              refuse
    GET     same-origin or none      any              accept
    GET     any other value          absent or empty  accept
    GET     any other value          matches          accept
    GET     any other value          does not match   refuse
    ======  =======================  ===============  =======

    The write rows fail closed where the request names no provenance this code recognises
    (BACKLOG #1116, #1124). Before that change a write was refused only for ``cross-site``,
    ``same-site`` or a non-matching ``Origin`` with no ``Sec-Fetch-Site`` line; every other write
    row passed, on the reasoning that a browser attaches one of the two headers to every cross-site
    POST. That is an assumption about the browser, and nothing told the operator when it did not
    hold. No shipped first-party client posts to ``/ui`` without a browser.

    **A GET is settled by ``Sec-Fetch-Site`` only for the four named values.** An empty line, or
    any other value, names no provenance this code recognises, so it counts as absent and the
    ``Origin`` decides: a GET carrying one beside a foreign ``Origin`` is refused. That covers an
    intermediary that folds two lines into one comma-joined value, which is an "other value".
    B291-R1 of the vault file ``OWNER-RULINGS-2026-10-17-BATCH291.md`` ruled this (vault BACKLOG
    #3316). Before it, any present line settled a GET, and ``Origin`` was never read.

    **A GET that carries neither header is accepted, and must stay so.** At least one GET reaches
    this check: ``GET /ui/oidc/start`` when its interstitial is skipped, a sign-in navigation.
    Owner rulings R4 and R4b of 2026-09-28 hold that a sign-in GET is never blocked for missing
    fetch metadata.
    """
    _assert_same_origin_lines(request, after_audit=after_audit)
    # Disagreeing Sec-Fetch-Mode, -Dest or -User lines the middleware flagged rather than refused,
    # because it passed them before vault BACKLOG #3782: refused here, once the lines above accept
    # the request, or kept for the leg to raise after its row (Lander hold on PR 3569).
    flagged = flagged_lines_refusal(request)
    if flagged is None:
        return
    if not after_audit:
        raise flagged
    if deferred_origin_conflict(request) is None:
        setattr(request.state, _DEFERRED_ORIGIN_CONFLICT, flagged)


def _assert_same_origin_lines(request: Request, *, after_audit: bool) -> None:
    """:func:`assert_same_origin`'s verdict on the ``Sec-Fetch-Site`` and ``Origin`` lines."""
    # "GET" and nothing wider, to match require_ui's own definition of a write.
    write = request.method != "GET"
    site = _sec_fetch_site(request)
    # Only the four named values decide the request, so Origin is never read; on any method.
    if site in _KNOWN_FETCH_SITE:
        # assert_not_cross_site's test, on the value already read.
        if site in _CROSS_ORIGIN_FETCH:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "cross-site request rejected")
        return
    # Any other non-empty value (an unknown token, another case, padding, a folded list) is not a
    # browser naming this request same-origin, so a write fails closed on it. On a GET it counts as
    # absent and Origin decides (B291-R1), as an EMPTY line does on every method.
    if write and site:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "unrecognised Sec-Fetch-Site value rejected")
    origins = request.headers.getlist("origin")
    # The verdict on the first line, the one this read took before vault BACKLOG #3782.
    refusal = _origin_refusal(request, origins[0] if origins else None, write)
    if _header_lines_disagree(origins):
        conflict = HTTPException(status.HTTP_403_FORBIDDEN, conflicting_lines_refusal("origin"))
        if refusal is not None or not after_audit:
            raise conflict
        setattr(request.state, _DEFERRED_ORIGIN_CONFLICT, conflict)
        return
    if refusal is not None:
        raise refusal


def _origin_refusal(request: Request, origin: str | None, write: bool) -> HTTPException | None:
    """The 403 :func:`assert_same_origin` gives on one ``Origin`` line, or ``None`` to accept."""
    if not origin:
        if write:
            return HTTPException(
                status.HTTP_403_FORBIDDEN, "request carries neither Sec-Fetch-Site nor Origin"
            )
        return None
    if not _origin_matches(request.app.state, origin, request.headers.get("host")):
        return HTTPException(status.HTTP_403_FORBIDDEN, "cross-origin request rejected")
    return None


#: The ``request.state`` attribute :func:`assert_same_origin` keeps a deferred ``Origin`` refusal in.
_DEFERRED_ORIGIN_CONFLICT = "mf_deferred_origin_conflict"


def deferred_origin_conflict(request: Request) -> HTTPException | None:
    """The disagreeing-lines 403 that ``assert_same_origin(request, after_audit=True)`` deferred
    for this request, for its ``Origin`` lines or the fetch-metadata lines the middleware
    flagged, or ``None``."""
    found = getattr(request.state, _DEFERRED_ORIGIN_CONFLICT, None)
    return found if isinstance(found, HTTPException) else None


def refuse_deferred_origin_conflict(request: Request) -> None:
    """Raise the refusal :func:`deferred_origin_conflict` names, if there is one."""
    conflict = deferred_origin_conflict(request)
    if conflict is not None:
        raise conflict


#: The ASGI scope key :class:`._security.UiFetchMetadataMiddleware` sets, to the refusal's text, on
#: a request whose ``Sec-Fetch-Mode``, ``Sec-Fetch-Dest`` or ``Sec-Fetch-User`` lines disagree and
#: which it passed before vault BACKLOG #3782, judging the last line of each. Such a request goes on
#: to its route, which refuses it after the audit row it wrote before #3782
#: (:func:`assert_same_origin`, ``require_ui`` after each ``auth.mfa_denied`` row,
#: :func:`origin_conflict_refused_after`); the middleware answers any it was not refused with the
#: same 403 (Lander hold on PR 3569).
FLAGGED_LINES_SCOPE_KEY = "messagefoundry.conflicting_fetch_metadata"


def flagged_lines_refusal(request: Request) -> HTTPException | None:
    """The 403 for the disagreeing lines the middleware flagged on this request, or ``None``."""
    detail = request.scope.get(FLAGGED_LINES_SCOPE_KEY)
    return HTTPException(status.HTTP_403_FORBIDDEN, detail) if isinstance(detail, str) else None


def refuse_flagged_lines(request: Request) -> None:
    """Raise the refusal :func:`flagged_lines_refusal` names, if there is one."""
    flagged = flagged_lines_refusal(request)
    if flagged is not None:
        raise flagged


def origin_conflict_refused_after(
    handler: Callable[[Request], Awaitable[Response]],
) -> Callable[[Request], Awaitable[Response]]:
    """Wrap a leg that calls ``assert_same_origin(request, after_audit=True)``: the leg runs as it
    did before vault BACKLOG #3782, writing whatever audit row it wrote then, and a deferred
    disagreeing-lines refusal (``Origin``, or the fetch-metadata lines the middleware flagged)
    then replaces whatever it answered. A refusal the leg raises itself propagates as it is; for
    flagged fetch-metadata lines the middleware then replaces any but a 403 with its own. Apply it below ``public_route``; every caller that passes
    ``after_audit`` outside ``require_ui`` carries it, so an exit that forgets to raise the
    deferred refusal still ends in it.

    **A session the leg handed over is ended before the refusal.** A correct sign-in mints a new
    one, and a correct step-up re-keys the browser's session, retiring the token it presented.
    Neither may outlive a refused request, so a session token the answer would have set, other than
    the one the request presented, is signed out. A refused sign-in leaves the session the browser
    already held as it was. Where the token the browser presented is no longer live, because the
    step-up re-keyed it, the refusal also deletes the cookie and sends ``Clear-Site-Data``, as
    :func:`clear_session_cookie` does for every ended session, so a refused re-authentication
    ends the session it was proving."""

    @functools.wraps(handler)
    async def leg(request: Request) -> Response:
        response = await handler(request)
        conflict = deferred_origin_conflict(request) or flagged_lines_refusal(request)
        if conflict is None:
            return response
        auth = get_auth(request)
        handed = _session_cookie_set_by(response, session_cookie_name(request))
        if auth is None or not handed:
            raise conflict
        # The presented token is read only where it can be without session_token's 400 for a
        # repeated cookie, so that raise can never leave the handed session live (PR 3569 hold).
        presented = session_token(request) if session_cookie_copies(request) <= 1 else None
        if handed == presented:
            raise conflict
        await auth.logout(handed, client=client_ip(request), proven_at=None)
        if presented and await auth.identity_for_token(presented) is None:
            refused = PlainTextResponse(str(conflict.detail), status_code=conflict.status_code)
            clear_session_cookie(refused, request)
            return refused
        raise conflict

    return leg


def _session_cookie_set_by(response: Response, name: str) -> str | None:
    """The last non-empty value ``response`` sets the cookie ``name`` to, or ``None``."""
    found: str | None = None
    for header in response.headers.getlist("set-cookie"):
        jar: SimpleCookie = SimpleCookie()
        try:
            jar.load(header)
        except CookieError:
            continue
        morsel = jar.get(name)
        if morsel is not None:
            found = morsel.value or None
    return found


@dataclass(frozen=True, slots=True)
class UiWriteAction:
    """One registered state-changing /ui action (ADR 0065 §multi-session-build): the anchored path
    pattern it is served at, the RBAC permission it needs, whether it requires a fresh step-up, and how
    the step-up re-auth flow hands control back to it after a successful re-verification.

    Exactly one continuation style applies:

    * ``auto_retry`` — a URL-complete, **body-less POST** the re-auth flow may **re-POST** (auto-submit)
      once the window is fresh (replay, config-reload). The re-POST carries no body, so every
      parameter must live in the PATH.
    * ``unlock`` — a **GET form page** (L4a admin forms) the re-auth flow may **303-GET-redirect** to
      after step-up, so the form re-opens inside a fresh window and the operator submits the body-carrying
      POST (incl. a create-user password) in a single request that never crosses ``/ui/reauth``. This is
      the stateless confirm-after-step-up primitive: no body — and no password — is ever preserved across
      the redirect.

    The two are mutually exclusive (``__post_init__`` enforces it): a GET page must never be auto-POSTed,
    and a POST action must never be GET-redirected to.
    """

    path_re: re.Pattern[str]
    # None = a self-scoped account action (L4b): any authenticated session may continue it after
    # re-auth — there is no RBAC permission beyond holding a valid (re-verified) session. The field is
    # descriptive either way: enforcement lives in each route's require_ui* dependency, and the
    # continuation gates (is_safe_ui_action / is_unlock_action) match on pattern + flags only.
    permission: Permission | None
    step_up: bool = True
    auto_retry: bool = True
    unlock: bool = False
    # 7.5.1 (ADR 0077): the single-use step-up ACTION grant string /ui/reauth mints for this
    # continuation (None = mint nothing = a pure session-window refresh, today's default). Set on the
    # browser factor-binding lanes so their /ui/reauth re-proof mints exactly that action's grant.
    action: str | None = None
    # Vault BACKLOG #2764: what the operator is confirming, in words, rendered on the re-auth page
    # ("Confirm it's you to: <label>") and on the continuation. A page that says only "this action"
    # cannot be checked by the person typing the password, so a registration without one is refused.
    label: str = field(kw_only=True)

    def __post_init__(self) -> None:
        # Guard against a mis-registration that would let the re-auth flow POST-auto-submit a GET form
        # page (or GET-redirect to a state-changing POST): the continuation branch keys off these flags.
        if self.auto_retry and self.unlock:
            raise ValueError("a /ui action cannot be both auto_retry (POST) and unlock (GET)")
        if not self.label.strip():
            raise ValueError("a /ui action needs a label naming it on the re-auth page")

    @property
    def binds_unlock_grant(self) -> bool:
        """Whether this is an unlock page whose re-auth mints an action grant (owner ruling
        2026-10-13, #3241 R3): the one place the predicate is spelled (vault BACKLOG #3241, added
        item 6)."""
        return self.unlock and self.action is not None

    @property
    def continues_only_when_issued(self) -> bool:
        """Whether a re-auth continues to this action only when a gate issued it to the session: an
        auto-retry action (vault BACKLOG #2764) or an unlock page that binds a grant. A window-only
        unlock page always continues; it has no grant to pre-arm."""
        return not self.unlock or self.binds_unlock_grant


# The write-action registry — the extensible replacement for the former single ``_SAFE_UI_ACTION_RE``
# literal. A write-page lane registers its action (co-located with its route, or here) instead of editing
# a central allow-list, so parallel lanes never collide. This is also the ONLY source of truth for which
# actions the step-up re-auth flow may hand control back to (see ``is_safe_ui_action``): the gate that
# stops the re-auth becoming an open POST/redirect gadget.
_UI_WRITE_ACTIONS: list[UiWriteAction] = []


def register_ui_action(
    pattern: str,
    permission: Permission | None,
    *,
    step_up: bool = True,
    auto_retry: bool = True,
    unlock: bool = False,
    action: str | None = None,
    label: str,
) -> UiWriteAction:
    """Register a state-changing /ui action into the write-action registry. Idempotent by ``pattern``.

    ``label`` is REQUIRED: the operator-facing name of the action, rendered on ``/ui/reauth`` as
    "Confirm it's you to: <label>" (vault BACKLOG #2764). Write it as an imperative an operator would
    recognise ("Replay all dead letters"), never a path.

    ``pattern`` MUST be a fully-anchored regex for the exact path (e.g. ``r"^/ui/alerts/[^/?#]+/ack$"``).
    ``auto_retry`` entries are the only paths the step-up re-auth may **re-POST** — keep it ``True`` only
    for body-less actions whose params all live in the PATH. ``unlock`` entries are **GET form pages** the
    re-auth may **303-GET-redirect** to after step-up (the confirm-after-step-up primitive for
    body-carrying admin forms); register those as ``auto_retry=False, unlock=True`` (the two are mutually
    exclusive — :class:`UiWriteAction` rejects both).
    """
    entry = UiWriteAction(
        re.compile(pattern), permission, step_up, auto_retry, unlock, action, label=label
    )
    if not any(a.path_re.pattern == entry.path_re.pattern for a in _UI_WRITE_ACTIONS):
        _UI_WRITE_ACTIONS.append(entry)
    return entry


# Phase-0 replay actions (migrated verbatim from the former _SAFE_UI_ACTION_RE): a single message, all
# dead deliveries for one channel, or the dead deliveries for one (channel, destination). All params are
# in the PATH (opaque ids / channel + destination names, each a single slash/query/fragment-free
# segment), so the body-less auto-retry re-POST carries everything it needs.
register_ui_action(
    r"^/ui/messages/[^/?#]+/replay$", Permission.MESSAGES_REPLAY, label="Replay a message"
)
register_ui_action(
    r"^/ui/dead-letters/[^/?#]+(/[^/?#]+)?/replay$",
    Permission.MESSAGES_REPLAY,
    label="Replay the dead letters of one connection",
)
# L6b (#75 parity): replay ALL dead deliveries across EVERY channel — a body-less step-up POST, so
# the /ui/reauth flow may auto-retry it. The literal `replay-all` segment is NOT matched by the
# per-channel pattern above (it has no `/replay` suffix), so it needs its own allow-list entry.
register_ui_action(
    r"^/ui/dead-letters/replay-all$", Permission.MESSAGES_REPLAY, label="Replay all dead letters"
)

#: Where ``/ui/reauth`` sends an operator whose WRITE was refused for a new address (vault BACKLOG
#: #2620). A write's body cannot ride the re-auth, and most of these writes are not registered
#: continuations, so the re-auth lands on the dashboard and the operator clicks again. Registered as
#: an unlock page so ``/ui/reauth`` accepts it; ``/ui`` serves GET only, so this is no POST gadget.
WRITE_REAUTH_LANDING = "/ui"
register_ui_action(
    r"^/ui$", None, auto_retry=False, unlock=True, label="Continue to the console dashboard"
)
#: The landing for a session without ``monitoring:read``, which ``/ui`` would refuse: a custom role
#: may hold a write permission without it (ADR 0045). Every signed-in session may load this page.
ACCOUNT_REAUTH_LANDING = "/ui/account"
register_ui_action(
    r"^/ui/account$", None, auto_retry=False, unlock=True, label="Continue to your account page"
)
#: The cap on ``next`` that ``GET /ui/reauth`` reads as its ``max_length``. A longer continuation
#: would be answered 422 there, with no re-auth form.
_REAUTH_NEXT_MAX = 512


def _new_address_continuation(request: Request, *, landing: str) -> str:
    """The ``next`` for a request refused for a new address (vault BACKLOG #2620).

    A GET comes back to itself, query included, so a filtered or deferred list does not return as
    a broader read than the operator asked for. A write, or a GET whose whole target ``/ui/reauth``
    would not take (not a registered unlock page, or past :data:`_REAUTH_NEXT_MAX`), goes to
    ``landing``. A query is never dropped to make a target fit.

    The path is the one the browser sent, still percent-encoded (vault BACKLOG #3052 item 8). Built
    from the decoded path, an encoded ``?`` inside a segment became a query on the way back. A
    path the browser would rewrite before it follows the 303 goes to ``landing`` instead, so it
    cannot pass the registry as one page and arrive at another: an encoded ``/``, ``.`` or ``\\``,
    a literal ``\\``, a ``.`` or ``..`` segment once decoded, or a byte outside ASCII. A query with
    a byte outside ASCII goes to ``landing`` too: :func:`_reauth_redirect` quotes the target as
    UTF-8, so a raw byte would come back as different bytes."""
    if request.method == "GET":
        decoded: str = request.scope["path"]
        raw = request.scope.get("raw_path")
        # No raw path from the server: re-encode the decoded one, so a decoded "?" stays in its
        # segment rather than cutting the path where request.url would.
        path = raw.decode("latin-1") if isinstance(raw, bytes) else quote(decoded, safe="/")
        query = request.scope.get("query_string", b"").decode("latin-1")
        if (
            not path.isascii()
            or not query.isascii()
            or any(token in path.lower() for token in ("%2f", "%2e", "%5c", "\\"))
            or any(segment in (".", "..") for segment in decoded.split("/"))
        ):
            return landing
        target = path + (f"?{query}" if query else "")
        if len(target) <= _REAUTH_NEXT_MAX and is_unlock_action(target):
            return target
    return landing


#: The characters :func:`_routed_path` leaves unencoded beside ``quote``'s own unreserved set: the
#: separator, and RFC 3986's ``pchar`` sub-delimiters, ``:`` and ``@``. ``%`` is not among them.
_PATH_SEGMENT_SAFE = "/!$&'()*+,;=:@"


def _routed_path(request: Request) -> str | None:
    """This request's own path, as a continuation (vault BACKLOG #3771): the decoded
    ``scope["path"]``, percent-encoded once, or ``None`` when no continuation can name it.

    Built so the path ``/ui/reauth`` looks up in the registry, and later sends the browser back to,
    decodes to exactly the path this request was routed on. ``request.url.path`` does not:
    Starlette 1.10, the locked version, re-encodes a decoded ``?``, ``#`` and ``\\``, earlier
    releases may not, and no release re-encodes a decoded ``%``, so an id sent as ``a%252Fb``
    came back as ``a%2Fb`` and was decoded a second time, into ``a/b``. Nor does the
    path the browser sent: an encoded letter, such as ``/ui/users/%6eew``, matches another
    registry entry than the ``/ui/users/new`` it was routed to. ``scope["path"]`` carries any ASGI
    ``root_path``, which routing strips, as ``request.url.path`` did; under a root path no
    registry pattern matches it either way.

    ``None`` for a path holding ``..`` anywhere, which the registry refuses whole, or a ``.``
    segment, which the browser would remove before it follows the 303, and for a path past
    :data:`_REAUTH_NEXT_MAX`, which ``GET /ui/reauth`` would answer with a 422.

    Encoded as little as that takes: what RFC 3986 lets a path segment carry as itself, the
    sub-delimiters, ``:`` and ``@`` included, stays as it is, as ``request.url.path`` left it, so a
    role id such as ``custom:x`` keeps the continuation it had."""
    decoded: str = request.scope["path"]
    if ".." in decoded or "." in decoded.split("/"):
        return None
    path = "".join(ch if not ch.isascii() else quote(ch, safe=_PATH_SEGMENT_SAFE) for ch in decoded)
    return path if len(path) <= _REAUTH_NEXT_MAX else None


def is_safe_ui_action(next_path: str | None) -> bool:
    """Whether ``next_path`` is a same-origin /ui action the re-auth flow may auto-retry.

    Rejects any ``..`` outright: a segment like ``CH/..`` is normalized by the browser before the POST, so
    it must never be treated as a valid retry target (defense-in-depth over the anchored patterns). Then
    scans the write-action registry for an ``auto_retry`` entry whose anchored pattern fully matches — so a
    write-page lane extends the allow-list by *registering* its action, never by editing this function.
    """
    if not next_path or ".." in next_path:
        return False
    return any(
        action.auto_retry and action.path_re.fullmatch(next_path) for action in _UI_WRITE_ACTIONS
    )


def lookup_ui_action(next_path: str | None) -> UiWriteAction | None:
    """The registered continuation action ``next_path`` resolves to (auto_retry OR unlock), or None.

    Used by the /ui/reauth flow to read an action's metadata — notably ``step_up``: a ``step_up=False``
    continuation is password-only (require_ui_reauth_only, e.g. MFA enrollment), so a required-but-
    unenrolled session can complete it; a ``step_up=True`` continuation needs the full step-up (MFA
    leg), which such a session can NEVER satisfy — the flow sends it to enroll instead of looping. Same
    ``..`` guard as the boolean gates.
    """
    if not next_path or ".." in next_path:
        return None
    for action in _UI_WRITE_ACTIONS:
        if (action.auto_retry or action.unlock) and action.path_re.fullmatch(next_path):
            return action
    return None


def is_unlock_action(next_path: str | None) -> bool:
    """Whether ``next_path`` is a registered /ui **GET form page** the re-auth may 303-GET-redirect to.

    The GET analogue of :func:`is_safe_ui_action`: it gates the confirm-after-step-up primitive so the
    re-auth flow can only redirect back to a form page a lane explicitly registered (``unlock=True``),
    never to an arbitrary URL. Same ``..`` rejection (a normalized ``/..`` segment is never a valid
    target) and same append-only registry as the only source of truth — a lane opts a form page in by
    *registering* it, not by editing this function.

    A PATTERN ENDING ``(\\?[^#]*)?`` IS QUERY-TOLERANT and the promise above is correspondingly
    weaker for it: an arbitrary same-site query on that one path reaches the re-auth. Such a lane has
    to be, because its action's parameters ride the query and ``_reauth_redirect`` puts the whole
    continuation into ``next``. A pattern may instead admit a NAMED query and nothing else, as the
    layered search's does: ``?presets=`` followed by one to eight preset ids (``routes/search.py``,
    BACKLOG #5646), which its route bounds the same way in its handler. The golden file named
    below is the live set of both kinds. Every other pattern forbids ``?``
    by construction via ``[^/?#]+``. The path prefix is still anchored, the ``..`` rejection above
    still applies first, and each such route's own bounds, its ``Query`` declarations or its
    handler's checks, reject anything the pattern admits — so the widening is bounded to a query
    string on the pages that opted in.

    DELIBERATELY NOT A COUNT. This paragraph read "ONE REGISTERED PATTERN", then "TWO", each time
    edited by hand in three files at once; the shape is what a reader needs, and a number in prose is
    wrong on the next instance. ``tests/golden/ui_write_actions.txt`` is where the live set is
    pinned, and it is machine-checked.
    """
    if not next_path or ".." in next_path:
        return False
    return any(
        action.unlock and action.path_re.fullmatch(next_path) for action in _UI_WRITE_ACTIONS
    )


def reauth_landing(identity: Identity) -> str:
    """Where ``/ui/reauth`` sends an operator when there is nothing it may continue to: ``/ui``, or
    ``/ui/account`` for a session without ``monitoring:read``, which ``/ui`` would refuse."""
    return (
        WRITE_REAUTH_LANDING if identity.has(Permission.MONITORING_READ) else ACCOUNT_REAUTH_LANDING
    )


#: How long an issued continuation stays consumable, in seconds (vault BACKLOG #2764). Long enough
#: to type a password and a code, or to complete the identity provider's prompt; short because an
#: entry that lapses costs only the auto-submit: the re-auth ends on a page saying nothing ran.
REAUTH_CONTINUATION_TTL_SECONDS = 300.0
#: Bounds on the issued-continuation table. A session holds at most this many entries OF EACH KIND,
#: auto-retry actions and action-bound unlock pages (its oldest of that kind is dropped), so a
#: session that keeps getting refused cannot crowd out anyone else's, and a run of unlock pages
#: cannot evict a pending auto-retry issue (vault BACKLOG #3241, added item 8). The table holds at
#: most this many sessions (the least recently issued is dropped). Each drop is fail-safe for the
#: same reason a lapse is: it costs the auto-submit, or the unlock page's grant, and nothing else.
_REAUTH_CONTINUATIONS_PER_SESSION = 8
_REAUTH_CONTINUATION_SESSIONS_MAX = 4096


@dataclass(frozen=True)
class _Entry:
    """One issued continuation: when it lapses, and whether it is an unlock page (the other kind is
    an auto-retry action). The kind keeps each kind under its own per-session cap."""

    deadline: float
    unlock: bool


class _IssuedContinuations:
    """The continuations this process issued, each bound to ONE session (#2764): ``auto_retry``
    actions, and since owner ruling 2026-10-13 (#3241 R3) ``unlock`` pages that bind an action too,
    because the re-auth toward such a page mints its grant only when the page was issued. A
    window-only unlock page is never recorded: it always continues.

    ``/ui/reauth`` used to auto-submit whichever registered action its ``next`` named, and nothing
    recorded that the server had asked for it, so a typed, bookmarked or clicked link to
    ``/ui/reauth?next=<a destructive action>`` turned a routine re-auth into that action. Now a
    step-up gate that refuses a request records the continuation it hands out
    (:func:`_reauth_redirect`), and a re-auth continues only with an entry recorded for the session
    presenting it, TAKING it right before the re-proof's await (:func:`claim_continuation`), so two
    re-auths racing one entry cannot both mint its grant (vault BACKLOG #3241, added item 9). A
    re-auth that fails puts its entry back.

    Keyed by ``hash_token(session token)`` and then ``next``, so the raw token is never held and a
    second session cannot consume another's entry. The console routes that rotate a session's token
    call :meth:`rekey`; a rotation this table did not see (the federated step-up callback, which
    never holds the old token) strands the session's other entries, which costs their auto-submit
    and nothing else. Process-local, bounded and TTL'd on the monotonic clock, with the same
    per-process caveat as the engine's single-use step-up grants.

    Sessions are ordered least recently issued or re-keyed first, which is the order eviction
    drops them in. A re-key moves a session to the back with its deadlines unchanged, so that order
    is NOT deadline order, and pruning walks every session rather than stopping at the first live
    one. That walk is bounded by the session cap and reads every entry of every session, at most
    twice the per-session cap each.

    A rotation is also remembered, old hash to new, for the continuation's TTL, so an entry a
    re-auth took before its await and gives back after it (:meth:`put_back`) follows a rotation
    another tab of the same session made during that await, rather than landing under a dead hash.
    """

    def __init__(self) -> None:
        self._sessions: OrderedDict[str, OrderedDict[str, _Entry]] = OrderedDict()
        self._rotated: OrderedDict[str, tuple[str, float]] = OrderedDict()

    def _prune(self, now: float) -> None:
        """Drop every session whose every entry lapsed, and every lapsed rotation."""
        lapsed = [
            h
            for h, entries in self._sessions.items()
            if max(e.deadline for e in entries.values()) <= now
        ]
        for session_hash in lapsed:
            del self._sessions[session_hash]
        for old in [h for h, (_new, until) in self._rotated.items() if until <= now]:
            del self._rotated[old]

    def _put(self, session_hash: str, next_path: str, entry: _Entry) -> None:
        """Record ``entry`` at the back of the session's entries, under both caps. Past the
        per-kind cap the entries of that kind that lapse soonest are dropped, so a put-back entry,
        which keeps its older deadline, cannot evict one issued after it."""
        self._prune(time.monotonic())
        entries = self._sessions.pop(session_hash, None) or OrderedDict()
        entries.pop(next_path, None)  # re-issuing refreshes the entry and moves it to the back
        entries[next_path] = entry
        # Stable, so entries with equal deadlines keep issue order, oldest first.
        same_kind = sorted(
            (path for path, e in entries.items() if e.unlock == entry.unlock),
            key=lambda path: entries[path].deadline,
        )
        for path in same_kind[: max(0, len(same_kind) - _REAUTH_CONTINUATIONS_PER_SESSION)]:
            del entries[path]
        self._sessions[session_hash] = entries
        while len(self._sessions) > _REAUTH_CONTINUATION_SESSIONS_MAX:
            self._sessions.popitem(last=False)

    def current_hash(self, session_hash: str) -> str:
        """The hash ``session_hash`` was last rotated to within the continuation's TTL, or itself.
        Bounded hops, so a cycle cannot spin."""
        now = time.monotonic()
        for _ in range(_REAUTH_CONTINUATIONS_PER_SESSION):
            moved = self._rotated.get(session_hash)
            if moved is None or moved[1] <= now:
                break
            session_hash = moved[0]
        return session_hash

    def issue(self, token: str, next_path: str, *, unlock: bool | None = None) -> None:
        """Record ``next_path`` for this session. ``unlock`` is the entry's kind, read from the
        registry when not given, by the rule :func:`_issue_continuation` passes it by (an
        unregistered path counts as an auto-retry action)."""
        if unlock is None:
            action = lookup_ui_action(next_path)
            unlock = action is not None and action.binds_unlock_grant
        entry = _Entry(time.monotonic() + REAUTH_CONTINUATION_TTL_SECONDS, unlock)
        self._put(hash_token(token), next_path, entry)

    def issued(self, token: str | None, next_path: str) -> bool:
        """Whether a live entry exists for this session and ``next_path``. Does not consume it."""
        entries = self._sessions.get(hash_token(token)) if token else None
        entry = entries.get(next_path) if entries else None
        return entry is not None and entry.deadline > time.monotonic()

    def take(self, token: str | None, next_path: str) -> _Entry | None:
        """Pop the entry for this session and ``next_path``: the entry if it was live, else None."""
        if not token:
            return None
        session_hash = hash_token(token)
        entries = self._sessions.get(session_hash)
        if entries is None:
            return None
        entry = entries.pop(next_path, None)
        if not entries:
            del self._sessions[session_hash]
        return entry if entry is not None and entry.deadline > time.monotonic() else None

    def put_back(self, session_hash: str, next_path: str, entry: _Entry) -> None:
        """Return an entry :meth:`take` handed out, its deadline unchanged, unless it lapsed or the
        gate issued ``next_path`` again meanwhile: the fresher issue stands. Under the session's
        current hash, so a rotation during the re-auth's await does not strand it."""
        session_hash = self.current_hash(session_hash)
        entries = self._sessions.get(session_hash)
        current = entries.get(next_path) if entries is not None else None
        if entry.deadline > time.monotonic() and (
            current is None or current.deadline < entry.deadline
        ):
            self._put(session_hash, next_path, entry)

    def rekey(self, old_token: str | None, new_token: str | None) -> None:
        """Carry this session's entries across a token rotation, deadlines unchanged, and remember
        the rotation for the continuation's TTL (see :meth:`put_back`)."""
        if not old_token or not new_token or old_token == new_token:
            return
        old_hash, new_hash = hash_token(old_token), hash_token(new_token)
        self._rotated.pop(old_hash, None)
        self._rotated[old_hash] = (new_hash, time.monotonic() + REAUTH_CONTINUATION_TTL_SECONDS)
        while len(self._rotated) > _REAUTH_CONTINUATION_SESSIONS_MAX:
            self._rotated.popitem(last=False)
        entries = self._sessions.pop(old_hash, None)
        if entries:
            self._sessions[new_hash] = entries


_ISSUED_CONTINUATIONS = _IssuedContinuations()


def continuation_issued(token: str | None, next_path: str) -> bool:
    """Whether :func:`_reauth_redirect` issued ``next_path`` to this session and it is still live."""
    return _ISSUED_CONTINUATIONS.issued(token, next_path)


def continues_after_reauth(action: UiWriteAction, token: str | None, next_path: str) -> bool:
    """Whether a re-auth for ``next_path`` would continue to it, and so mint the grant its action
    names: when a gate issued it to this session, for an ``auto_retry`` action (vault BACKLOG #2764)
    and for an ``unlock`` page that binds an action alike (owner ruling 2026-10-13, #3241 R3). A
    crafted ``/ui/reauth?next=<that page>`` therefore mints nothing bound. An unlock page that binds
    no action (a window-only form) still always continues: there is no grant to pre-arm, and the
    re-auth only sends the browser back to it. A READ, for rendering; a re-auth that mints takes the
    entry with :func:`claim_continuation`, which also takes an issue a federated start holds for a
    flow that never came back, so this read counts that issue too. Ask it of the CURRENT token; a
    ceremony rotates."""
    if not action.continues_only_when_issued:
        return True
    if not token:
        return False
    return continuation_issued(token, next_path) or _flow_claim_held(hash_token(token), next_path)


@dataclass
class ContinuationClaim:
    """What :func:`claim_continuation` took for one re-auth: whether it continues, and the entry it
    holds, which :meth:`restore` puts back for a re-auth that ended without minting."""

    continues: bool
    _session_hash: str | None = None
    _next_path: str = ""
    _entry: _Entry | None = None
    #: Callbacks of the flow holding this claim that are between :func:`take_flow_claim` and
    #: :func:`settle_flow_claim`. While any is, no other re-auth may take the entry.
    _returns: int = 0

    @property
    def holds_entry(self) -> bool:
        """Whether this claim took an entry that :meth:`restore` would give back."""
        return self._entry is not None

    def deadline(self) -> float:
        """When the held entry lapses; ``0.0`` once nothing is held."""
        return 0.0 if self._entry is None else self._entry.deadline

    def restore(self) -> None:
        """Give the taken entry back to its session, once, its deadline unchanged. Call it on every
        exit that minted no grant, so a wrong password or a refused IdP prompt does not strand the
        continuation the gate issued."""
        entry, self._entry = self._entry, None
        if entry is not None and self._session_hash is not None:  # both set together
            _ISSUED_CONTINUATIONS.put_back(self._session_hash, self._next_path, entry)


def claim_continuation(
    action: UiWriteAction, token: str | None, next_path: str
) -> ContinuationClaim:
    """Take the continuation a re-auth for ``next_path`` may mint toward, right BEFORE the
    re-proof's await (vault BACKLOG #3241, added item 9). It answers as :func:`continues_after_reauth`
    does, and pops the entry in the same synchronous step, so of two re-auths racing one issue (two
    tabs, or a password and a federated start) only the first continues and mints the grant; the
    other mints nothing. A window-only unlock page takes nothing and always continues."""
    if not action.continues_only_when_issued:
        return ContinuationClaim(continues=True)
    entry = _ISSUED_CONTINUATIONS.take(token, next_path)
    if entry is None and token:
        # A federated start may still hold this issue for a flow that never came back (an
        # abandoned IdP prompt, a refused or mismatched return that consumed nothing): a new
        # re-auth takes it from there, so the retry such a page offers still continues, but only
        # while the issue has not lapsed (ADR 0065, Change of 2026-11-05).
        entry = _take_flow_claim(hash_token(token), next_path)
    if entry is None or token is None:
        return ContinuationClaim(continues=False)
    return ContinuationClaim(True, hash_token(token), next_path, entry)


#: The claims a federated step-up start leg holds for its staged flow, by flow id (vault BACKLOG
#: #3241, added items 7 and 9). The callback carries no session cookie, so the claim waits here
#: until the flow resolves: a refusal puts the entry back, so the retry the refusal page offers
#: continues only while the entry has not lapsed, and a success drops it. Bounded like the issued table; an entry for a flow that
#: never returns lapses with the continuation's TTL, which costs only that continuation.
_FLOW_CLAIMS: OrderedDict[str, ContinuationClaim] = OrderedDict()
#: The same claims by session hash and then ``next``, to their flow id: at most one per pair, since a
#: new re-auth for the pair takes the held one first. Dict probes only, so a lookup neither walks
#: :data:`_FLOW_CLAIMS` nor compares one session's hash against another's (the ASVS 11.2.4 reading
#: :class:`messagefoundry.auth.webauthn.ChallengeCache.put` records for its probes holds here too).
_FLOW_CLAIM_IDS: dict[str, dict[str, str]] = {}


def _drop_flow_claim(flow_id: str) -> ContinuationClaim | None:
    """Remove the claim held for ``flow_id`` from both indexes, and return it."""
    claim = _FLOW_CLAIMS.pop(flow_id, None)
    if claim is not None and claim._session_hash is not None:
        paths = _FLOW_CLAIM_IDS.get(claim._session_hash)
        if paths is not None and paths.get(claim._next_path) == flow_id:
            del paths[claim._next_path]
            if not paths:
                del _FLOW_CLAIM_IDS[claim._session_hash]
    return claim


def _flow_claim_held(session_hash: str, next_path: str) -> bool:
    """Whether a held flow claim keeps a live entry for this session and ``next_path``."""
    flow_id = _FLOW_CLAIM_IDS.get(session_hash, {}).get(next_path)
    claim = _FLOW_CLAIMS.get(flow_id) if flow_id is not None else None
    return claim is not None and claim.deadline() > time.monotonic()


def _take_flow_claim(session_hash: str, next_path: str) -> _Entry | None:
    """Take back the live entry a held flow claim keeps for this session and ``next_path``."""
    flow_id = _FLOW_CLAIM_IDS.get(session_hash, {}).get(next_path)
    claim = _FLOW_CLAIMS.get(flow_id) if flow_id is not None else None
    if flow_id is None or claim is None or claim._returns:
        return None  # nothing held, or the flow's own return is in progress and may mint from it
    _drop_flow_claim(flow_id)
    entry, claim._entry = claim._entry, None
    return entry if entry is not None and entry.deadline > time.monotonic() else None


def hold_claim_for_flow(flow_id: str, claim: ContinuationClaim) -> None:
    """Keep ``claim`` until the federated step-up flow ``flow_id`` resolves."""
    if not claim.holds_entry or claim._session_hash is None:
        return
    now = time.monotonic()
    for fid in [f for f, c in _FLOW_CLAIMS.items() if c.deadline() <= now]:
        _drop_flow_claim(fid)
    _FLOW_CLAIMS[flow_id] = claim
    _FLOW_CLAIM_IDS.setdefault(claim._session_hash, {})[claim._next_path] = flow_id
    while len(_FLOW_CLAIMS) > _REAUTH_CONTINUATION_SESSIONS_MAX:
        _drop_flow_claim(next(iter(_FLOW_CLAIMS)))


def take_flow_claim(flow_id: str, return_to: str) -> tuple[ContinuationClaim | None, bool]:
    """Mark the claim held for ``flow_id`` as in its callback, and say whether the flow may mint
    the grant its staged continuation names. Call it before the callback's first await. The claim
    stays where it is, so a callback that consumes nothing (a forged ``state``) neither strands it
    nor hides it from the flow's real return, but no other re-auth may take it until
    :func:`settle_flow_claim` runs.

    A flow toward an action-bound unlock page mints only while it still holds its issue. Another
    re-auth for the page takes the issue from the flow first (:func:`claim_continuation`), and from
    then on that re-auth, or the table it gives the issue back to, holds the only right to mint from
    it. So one issue mints at most one grant, whatever the cookie jar holds. A held issue that has
    lapsed mints nothing either, whether or not a later start pruned it, so the answer does not
    depend on other sessions' traffic. Any other flow mints as it was staged."""
    claim = _FLOW_CLAIMS.get(flow_id)
    if claim is not None:
        claim._returns += 1
    action = lookup_ui_action(return_to)
    bound = action is not None and action.binds_unlock_grant
    return claim, not bound or (claim is not None and claim.deadline() > time.monotonic())


def settle_flow_claim(
    flow_id: str, claim: ContinuationClaim | None, *, consumed: bool | None, minted: bool
) -> None:
    """End the callback :func:`take_flow_claim` marked. A return that consumed nothing leaves the
    flow, and its claim, for the IdP's real return. A consumed flow that minted nothing puts the
    issue back, unless it lapsed, for the retry the refusal page offers; one that minted drops it. ``consumed=None``
    is a callback that raised, which may have minted, so the issue is dropped and not put back."""
    if claim is None:
        return
    claim._returns -= 1
    if consumed is False:
        return
    if _FLOW_CLAIMS.get(flow_id) is claim:
        _drop_flow_claim(flow_id)
    if consumed and not minted:
        claim.restore()


def rekey_continuations(old_token: str | None, new_token: str | None) -> None:
    """Move this session's issued continuations, and the claims its federated starts hold, onto its
    rotated token, so a held claim stays reachable from the rotated session."""
    _ISSUED_CONTINUATIONS.rekey(old_token, new_token)
    if not old_token or not new_token or old_token == new_token:
        return
    old_hash, new_hash = hash_token(old_token), hash_token(new_token)
    paths = _FLOW_CLAIM_IDS.pop(old_hash, None)
    if not paths:
        return
    for flow_id in paths.values():
        claim = _FLOW_CLAIMS.get(flow_id)
        if claim is not None:
            claim._session_hash = new_hash
    _FLOW_CLAIM_IDS.setdefault(new_hash, {}).update(paths)


def _request_is_same_origin(request: Request) -> bool:
    """:func:`assert_same_origin` as a predicate."""
    try:
        assert_same_origin(request)
    except HTTPException:
        return False
    return True


def _issue_continuation(request: Request, next_path: str) -> None:
    """Record ``next_path`` as a continuation this session may continue to after its re-auth.

    Only for a request with a session that passes the origin check, and then:

    * an ``auto_retry`` target only when the refused request was itself a POST. That ties the record
      to an action the operator actually submitted from this console: a GET is what a link produces,
      and a same-site POST from a sibling host carries the SameSite=Strict cookie but fails the
      origin check (the MFA-pending refusal fires before ``require_ui`` asserts provenance, so it is
      checked here).
    * an ``unlock`` page on either method (owner ruling 2026-10-13, #3241 R3). Opening the page is a
      GET, and a gate refusing it is what issues it; the re-auth toward it then mints its grant. A
      cross-site link carries no SameSite=Strict cookie, and the origin check refuses a cross-site or
      same-site GET. A GET with ``Sec-Fetch-Site: none`` issues nothing either: that is a typed URL,
      a bookmark, or a link opened from outside the browser, such as one in an email, and a crafted
      link of that kind must not pre-arm a grant. The page asks again, and the re-auth from the
      console's own navigation then issues it. A client that sends no ``Sec-Fetch-Site`` at all, or
      a value the origin check does not recognise, is judged by its ``Origin``, as
      :func:`assert_same_origin`'s table says, and a top-level GET carries no ``Origin`` either,
      which that check accepts. So on a browser without Fetch Metadata, a link opened from outside
      the browser still issues the page; this rule does not close that case. A window-only unlock
      page (one that binds no action) is never issued: it always continues, so an entry would only
      fill the per-session cap and evict a pending ``auto_retry`` issue."""
    token = session_token(request)
    action = lookup_ui_action(next_path)
    if (
        token
        # GET /ui/reauth answers 422 past its cap, so a longer entry could never be consumed.
        and len(next_path) <= _REAUTH_NEXT_MAX
        and (
            (request.method == "POST" and is_safe_ui_action(next_path))
            or (
                action is not None
                and action.binds_unlock_grant
                and not (
                    request.method == "GET" and request.headers.get("sec-fetch-site") == "none"
                )
            )
        )
        and _request_is_same_origin(request)
    ):
        _ISSUED_CONTINUATIONS.issue(
            token, next_path, unlock=action is not None and action.binds_unlock_grant
        )


def _reauth_redirect(request: Request, next_path: str | None = None) -> HTTPException:
    """303 a browser to the /ui re-auth page, remembering the action to continue with.

    ``next_path`` (when given) overrides the default of this request's own path — used by body-carrying
    POST actions to point the re-auth at their **unlock form page** instead of the POST path (which is
    deliberately not a registered continuation). Either way the value is only ever *acted on* after
    ``/ui/reauth`` re-validates it against the write-action registry, so a bad override fails closed.

    The continuation is also RECORDED against this session (vault BACKLOG #2764, and for an unlock
    page owner ruling 2026-10-13, #3241 R3; see :func:`_issue_continuation`). ``/ui/reauth``
    auto-submits, or mints an unlock page's grant, only for a recorded one. The ``next`` in the URL
    stays what it was, so the record, not the URL, is what authorises it.

    The default is :func:`_routed_path` (vault BACKLOG #3771): the path this request was routed on,
    encoded once, so the continuation names that route and no other. Where it is ``None`` the
    re-auth continues to :data:`ACCOUNT_REAUTH_LANDING`, which every signed-in session may load:
    this function does not know the identity :func:`reauth_landing` reads.
    """
    target = next_path if next_path is not None else _routed_path(request) or ACCOUNT_REAUTH_LANDING
    _issue_continuation(request, target)
    nxt = quote(target, safe="/")
    return HTTPException(status.HTTP_303_SEE_OTHER, headers={"Location": f"/ui/reauth?next={nxt}"})


async def ui_action_proof_held(request: Request, action: str) -> bool:
    """Whether a submit to a gate bound to ``action`` would pass that gate's proof check now,
    WITHOUT spending anything: the session holds the live grant, or the org opted out and the
    window is fresh. ``True`` with no auth service, as the gates are no-ops then.

    For a page that would render a form for a body-carrying POST, so it can offer the re-auth
    before the operator types rather than drop what they typed (BACKLOG #5931). Decides only what
    renders: the gate still spends the proof. Its new-client-IP refusal is not run here, because it
    records the address, so a submit from a new address can still be sent to re-auth."""
    auth = get_auth(request)
    return auth is None or await _ui_action_step_up_ok(
        auth, session_token(request), action, spend=False
    )


async def _refuse_from_new_address(
    auth: AuthService, request: Request, *, next_path: str | None
) -> None:
    """Send the browser to ``/ui/reauth`` when this request comes from a host its session has not
    verified from (vault BACKLOG #2620). The cookie twin of ``api.security``'s refusal of the same
    name; :func:`require_ui` says which requests ask. ``next_path`` is as for
    :func:`_reauth_redirect`. Records the signal (``auth.new_address_reverify_required`` and a notice on a
    first sighting) through ``flag_new_client_ip``, as the step-up factories' question in
    :func:`require_ui` does."""
    if await auth.flag_new_client_ip(
        session_token(request), client_ip(request), path=request.url.path
    ):
        raise _reauth_redirect(request, next_path)


def _step_up_continuation(
    reauth_next: Callable[[Request], str] | None,
) -> Callable[[Request], str | None]:
    """The one continuation each step-up factory builds; every ``/ui/reauth`` refusal the factory
    raises or hands :func:`require_ui` carries it. ``None`` means the request's own path, as
    :func:`_reauth_redirect` reads it, or the account page where no continuation can name that
    path."""

    def continuation(request: Request) -> str | None:
        return reauth_next(request) if reauth_next is not None else None

    return continuation


def _reauth_refusal(
    continuation: Callable[[Request], str | None],
) -> Callable[[Request], HTTPException]:
    """The ``mfa_refusal`` a step-up factory hands :func:`require_ui`: the same 303 to ``/ui/reauth``
    its own freshness check sends, carrying the factory's :func:`_step_up_continuation`. The gate
    that raises it is still ``require_ui``'s, so the refusal is audited and runs above the
    permission loop."""

    def refuse(request: Request) -> HTTPException:
        return _reauth_redirect(request, continuation(request))

    return refuse


def require_ui_step_up(
    *permissions: Permission,
    phi: bool = False,
    reauth_next: Callable[[Request], str] | None = None,
) -> Callable[[Request], Awaitable[Identity]]:
    """Authenticate a /ui request, assert ``permissions``, AND require a fresh step-up — the cookie-world
    analogue of ``api.security.require_step_up`` for sensitive /ui actions (replay).

    The /ui action routes call the JSON handlers directly, which SKIPS the handler's own
    ``require_step_up`` gate — so this dependency re-applies the exact same checks (MFA satisfied +
    recent password step-up + new-client-IP contextual risk) that ``require_step_up`` does. The only
    difference is the *response*: instead of a 403 with ``X-MFA-Required``/``X-Step-Up-Required`` (which
    a browser can't act on), it **redirects** to the /ui re-auth page carrying ``next=<this action>`` so
    the browser can re-authenticate and auto-retry (``/ui/account`` instead, where
    :func:`_reauth_redirect` cannot name the action).

    ``reauth_next`` overrides *which* continuation the re-auth page is pointed at. A **body-carrying**
    POST (create-user, set-roles) cannot be auto-retried (the re-POST would carry no body) and its POST
    path is deliberately not a registered continuation — so it maps the redirect to its **unlock form
    page** (e.g. ``POST /ui/users`` → ``/ui/users/new``): after re-verification the browser is GET-
    redirected to the form, which re-opens inside a fresh window for a clean re-submit. The mapped value
    gets no trust: ``/ui/reauth`` still validates it against the write-action registry (fail-closed).

    ``phi=True`` forwards to :func:`require_ui`'s ``phi`` arm, so a step-up route that PUTS PHI ON THE
    WIRE also takes the ADR 0092 serve-hop refusal (``enforce_phi_read_hop``) and charges the per-actor
    anti-automation budget (``allow_phi_read``; 429 + ``Retry-After`` when exhausted) — the same two
    controls the plain ``require_ui(..., phi=True)`` browse routes and the JSON ``require_phi_read``
    routes take. Forwarding is why the edit pair below is covered without a call site of its own
    (BACKLOG #1738). It defaults **False** because most routes riding this
    factory are admin writes (user/role management, replay, purge, config reload) that emit no message
    body: charging a PHI budget there would throttle administration on a quota that measures PHI reads.
    The charge runs in the DEPENDENCY, i.e. on EVERY request the route serves, BEFORE the body. So set
    it only when the route's own response carries PHI *and* the handler it calls does NOT already pace
    the budget itself — otherwise the two charges stack. The rule splits by handler:

    * Handlers whose pacing lives ONLY in their ``require_phi_read`` Depends — e.g. ``get_message`` —
      do NOT charge when a /ui route calls them DIRECTLY (that Depends is skipped on a direct call), so
      the gate ``phi=`` is the route's single charge. ``GET /ui/messages/{id}/edit`` and
      ``POST /ui/messages/{id}/edit-resend`` set it for exactly this reason (BACKLOG #324).
    * Handlers that call ``enforce_phi_read_pacing`` in their OWN body — ``search_messages``,
      ``export_messages``, ``layered_search``, ``browse_uploaded_file`` (``require_step_up`` paces
      NON-GET only, so these step-up GETs pace themselves) — are ALREADY charged whenever a route
      reaches them, so a gate ``phi=`` would spend the SAME per-actor bucket twice. A route that always
      reaches such a handler (``GET /ui/uploaded-logs/file/{file_id}``) therefore passes NO ``phi=``. A
      route that reaches one only on its criteria path and otherwise short-circuits to a render
      (``GET /ui/messages/search``, ``GET /ui/messages/search/layered``) also passes NO ``phi=``:
      instead it charges ``enforce_phi_read_pacing`` INLINE on the short-circuit branch only (BACKLOG
      #1025), so the render is budgeted without double-charging the real-search path.

    To know which routes charge the budget today, read the gates AND the handler bodies, not this
    docstring.

    ORDERING, deliberate (gate ``phi=`` routes, i.e. the edit pair): the budget is charged inside
    ``base``, i.e. BEFORE the step-up freshness check below — so a request that check refuses has
    already spent a token. That is the fail-safe direction (an attacker cannot probe the route for free
    by letting the window go stale) and is immaterial at the shipped 120-reads/60s default. A PENDING
    session is not charged: ``base``'s MFA gate refuses it before the budget is touched, as the JSON
    plane's gate does. (An INLINE charge, as the two search routes use, runs after the dependency
    instead, so a stale-window request there redirects before charging — harmless, since a redirect
    emits no PHI.)
    """
    # mfa_refusal, NOT allow_mfa_pending. The base's own 6.3.3 gate refuses a pending session, and
    # the hook only moves where it lands: /ui/reauth carrying the next= continuation, so the operator
    # returns to the action they clicked instead of /ui. This factory used to pass
    # allow_mfa_pending=True and refuse below, under a comment reading "Same refusal, better
    # destination". It was not the same refusal: that flag also switched off the audit row, the gate's
    # place above the permission loop, and its place before the admin-write and PHI charges. The JSON
    # twin, require_step_up, keeps all three. Only the destination was ever meant to change.
    continuation = _step_up_continuation(reauth_next)
    base = require_ui(
        *permissions,
        phi=phi,
        mfa_refusal=_reauth_refusal(continuation),
        new_address_check=False,
        # The new-client-IP refusal, asked in the base so it comes before both budgets (#5646).
        step_up_new_address=continuation,
    )

    async def dependency(request: Request) -> Identity:
        # cookie auth + MFA gate + permission (+ must-change gate) + the new-client-IP refusal
        identity = await base(request)
        auth = get_auth(request)
        if auth is None:  # pragma: no cover - base already handled this
            raise _login_redirect()
        token = session_token(request)
        # Unreachable while the base gate stands, as in require_step_up. Kept so this factory never
        # loses its second-factor check if the base is changed; the audited refusal is the one above.
        if not await auth.mfa_satisfied(token):
            raise _reauth_redirect(request, continuation(request))
        # Password step-up window: a stale window forces re-auth.
        if not await auth.has_recent_step_up(token):
            raise _reauth_redirect(request, continuation(request))
        return identity

    return mark_route_gate(dependency)


def require_ui_reauth_only(
    *permissions: Permission,
    reauth_next: Callable[[Request], str] | None = None,
) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require_ui_step_up` but with **only** the password step-up — **not** the MFA gate;
    the cookie-world analogue of ``api.security.require_reauth_only``.

    Used by the browser MFA *enrollment* routes (L4b): a user enrolling their first second factor (or
    a ``require_mfa`` account that has not enrolled yet) cannot satisfy an MFA gate, so
    ``require_ui_step_up`` there would deadlock. Re-proving the password still defends a stolen cookie
    session from silently enrolling an attacker-controlled authenticator (WP-14). Same contextual
    new-client-IP layer; a stale window 303s to /ui/reauth (which only asks for a TOTP code when one
    is actually enrolled).
    """
    # allow_mfa_pending: a genuine exemption, not a re-route. These gate the ENROLLMENT path, and
    # an un-enrolled user can never satisfy a gate standing in front of the route that enrolls them.
    continuation = _step_up_continuation(reauth_next)
    base = require_ui(
        *permissions,
        allow_mfa_pending=True,
        new_address_check=False,
        step_up_new_address=continuation,
    )

    async def dependency(request: Request) -> Identity:
        # cookie auth + permission (+ must-change gate) + the new-client-IP refusal
        identity = await base(request)
        auth = get_auth(request)
        if auth is None:  # pragma: no cover - base already handled this
            raise _login_redirect()
        token = session_token(request)
        if not await auth.has_recent_step_up(token):
            raise _reauth_redirect(request, continuation(request))
        return identity

    return mark_route_gate(dependency)


async def _ui_action_step_up_ok(
    auth: AuthService, token: str | None, action: str, *, spend: bool = True
) -> bool:
    """The /ui step-up decision for a per-action lane (ADR 0077), mirroring
    ``api.security._action_step_up_ok``: when action-binding is enforced (default) a fresh single-use
    grant BOUND to ``action`` (consumed here, or only checked with ``spend=False``, vault BACKLOG
    #2625); when the org opted out
    (``[auth].require_action_step_up = false``) the legacy session-window recency. Uses only PUBLIC
    ``AuthService`` members, so no cross-package private import is needed.

    The factor-binding refusal below sits ABOVE that fork, so no knob reaches it (ASVS 6.3.3; the
    bypass it closes is the ADR 0077 amendment of 2026-09-14). Closing it only on the JSON twin
    would have left the surface a human actually uses open."""
    if await auth.factor_binding_is_blocked(token, action):
        return False
    if auth.action_step_up_required:
        if spend:
            return await auth.has_action_step_up(token, action)
        return await auth.holds_action_step_up(token, action)
    return await auth.has_recent_step_up(token)


def require_ui_step_up_action(
    action: str,
    *permissions: Permission,
    phi: bool = False,
    reauth_next: Callable[[Request], str] | None = None,
    spend: bool = True,
    repeat: Callable[[Request], Awaitable[bool]] | None = None,
) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require_ui_step_up`, but the step-up must be a fresh proof **bound to** ``action``
    (single-use, ADR 0077 / ASVS 7.5.1), not the shared session window. Keeps the MFA gate — used for
    the durable-takeover browser factor ops (**disable-MFA**, **webauthn-delete**) and, since vault
    BACKLOG #2625, the injection and bulk lanes (resend, edit-resend, upload resend, purge, reload).
    Falls back to the session window under ``[auth].require_action_step_up = false``. ``new_ip`` is
    checked FIRST so a forced new-IP step-up short-circuits and leaves the single-use grant
    UNCONSUMED (mirrors ``api.security.require_step_up_action``).

    ``phi`` forwards to :func:`require_ui` exactly as :func:`require_ui_step_up`'s does.

    ``spend=False`` asks only that the grant is HELD, and leaves it for a later request to spend.
    It is for a page that opens an action without performing it, so the operator proves who they
    are before doing work a re-auth would throw away. The route that performs the action must
    still spend it, either through its own gate or through :func:`spend_ui_action_step_up`.

    ``repeat`` answers whether the request repeats one this session spent its proof on, still
    running or kept, or one the store already holds (vault BACKLOG #2625). It does not wait. A
    repeat passes the gate without a proof, and the route's :func:`spend_ui_action_step_up` then
    waits for the first request and decides: ride on it, answer with its refusal, or spend a proof.
    Only with ``spend=False``, so nothing acts here; and only while action binding is on, with the
    factor-binding refusal still applied first. Under the org opt-out the session window is checked
    as on any other request. Without it, a double-click spent the proof on the first submit and
    sent the second to re-authenticate, onto a confirm page with a fresh key. :class:`_SpentForKey`
    says which repeats ride, and why one proof still lets at most one request commit."""
    if repeat is not None and spend:
        raise ValueError("repeat needs spend=False: the route must spend the proof itself")
    # mfa_refusal, NOT allow_mfa_pending: the base's gate refuses and audits a pending session, and
    # the hook only points it at /ui/reauth with the continuation. See require_ui_step_up for why.
    continuation = _step_up_continuation(reauth_next)
    base = require_ui(
        *permissions,
        phi=phi,
        mfa_refusal=_reauth_refusal(continuation),
        new_address_check=False,
        # new_ip first, in the base: before both budgets (#5646) and before the proof is spent.
        step_up_new_address=continuation,
    )

    async def dependency(request: Request) -> Identity:
        # cookie auth + MFA gate + permission (+ must-change gate) + the new-client-IP refusal
        identity = await base(request)
        auth = get_auth(request)
        if auth is None:  # pragma: no cover - base already handled this
            raise _login_redirect()
        token = session_token(request)
        # Unreachable while the base gate stands; kept for the reason require_ui_step_up gives.
        if not await auth.mfa_satisfied(token):
            raise _reauth_redirect(request, continuation(request))
        if await _ui_action_step_up_ok(auth, token, action, spend=spend):
            return identity
        # Asked only once the proof is missing, and after it rather than before: a second POST in
        # flight can find the proof gone because the first just spent it, and the first's spend is
        # what marks this one as its repeat. The route decides what the repeat does (see above).
        # The factor-binding refusal still applies first.
        if (
            repeat is not None
            and auth.action_step_up_required
            and not await auth.factor_binding_is_blocked(token, action)
            and await repeat(request)
        ):
            return identity
        raise _reauth_redirect(request, continuation(request))

    return mark_route_gate(dependency)


def require_ui_step_up_when_own_sessions_end(
    action: str,
    *permissions: Permission,
    ended: Callable[[Request, AuthService], Awaitable[frozenset[str]]],
    reauth_next: Callable[[Request], str] | None = None,
) -> Callable[[Request], Awaitable[Identity]]:
    """:func:`require_ui_step_up`, but the step-up is the single-use proof bound to ``action``
    when the request would end the caller's own sessions. The cookie twin of the JSON plane's
    ``proof_in_route`` gate plus ``_prove_group_save`` in ``api.auth_routes`` (BACKLOG #3401,
    ASVS 7.5.2).

    ``ended`` names the accounts whose sessions the request ends. It is read from the engine's
    stored accounts, never from the caller's identity, and the save's revoke ends it. A
    caller it names spends the grant, through :func:`_ui_action_step_up_ok`, so the factor-binding
    refusal and the org opt-out apply as on every action-bound lane. Every other caller keeps the
    session window. ``new_ip`` is checked first, so a forced re-auth leaves the grant unspent.

    It decides in the gate, before the body is read, because the answer never needs the body:
    the accounts an AD map save ends do not depend on the entries saved, and a custom
    role's holders are named by its path. The set is kept for the route
    (:func:`gate_ended_sessions`), which hands it to the save, so the revoke ends the set this
    gate read (BACKLOG #5505). The route then lands a caller whose session the save ended on the
    sign-in page."""
    # mfa_refusal, NOT allow_mfa_pending, for the reason require_ui_step_up gives.
    continuation = _step_up_continuation(reauth_next)
    base = require_ui(
        *permissions,
        mfa_refusal=_reauth_refusal(continuation),
        new_address_check=False,
        # new_ip first, in the base: before both budgets (#5646) and before the proof is spent.
        step_up_new_address=continuation,
    )

    async def dependency(request: Request) -> Identity:
        # cookie auth + MFA gate + permission (+ must-change gate) + the new-client-IP refusal
        identity = await base(request)
        auth = get_auth(request)
        if auth is None:  # pragma: no cover - base already handled this
            raise _login_redirect()
        token = session_token(request)
        # Unreachable while the base gate stands; kept for the reason require_ui_step_up gives.
        if not await auth.mfa_satisfied(token):
            raise _reauth_redirect(request, continuation(request))
        named = await ended(request, auth)
        request.scope[_GATE_ENDED_SESSIONS] = named
        if identity.user_id in named:
            ok = await _ui_action_step_up_ok(auth, token, action)
        else:
            ok = await auth.has_recent_step_up(token)
        if not ok:
            raise _reauth_redirect(request, continuation(request))
        return identity

    return mark_route_gate(dependency)


#: The request-scope key :func:`require_ui_step_up_when_own_sessions_end` keeps its set under.
_GATE_ENDED_SESSIONS = "messagefoundry.gate_ended_sessions"


def gate_ended_sessions(request: Request) -> frozenset[str]:
    """The account ids :func:`require_ui_step_up_when_own_sessions_end` read for this request,
    whose sessions the save it gated ends (BACKLOG #5505). Raises :class:`KeyError` on a request
    that gate did not run on."""
    named: frozenset[str] = request.scope[_GATE_ENDED_SESSIONS]
    return named


#: How long a kept spend record outlives the request that made it. Not a security window: a
#: record is kept only for a request the handler did not refuse, and the proof it spent still lets
#: at most one request commit (see :class:`_SpentForKey`). It just lets a quick repeat skip the
#: prompt.
_SPENT_FOR_KEY_TTL_SECONDS = 300.0
#: Bound on the spend records held at once. Fail-safe: a dropped record makes its repeat ask again.
_SPENT_FOR_KEY_MAX = 4096
#: How long a repeat waits for the request it repeats, the engine's default request timeout. The
#: console's own bound, because it may be mounted where no request timeout runs. Fail-safe: a
#: repeat that gives up is sent to re-auth, and never takes over the running request's record.
_SPENT_FOR_KEY_WAIT_SECONDS = 120.0


class RepeatRefused(Exception):
    """Raised by :func:`spend_ui_action_step_up` for a repeat that waited on the request it repeats,
    when the handler refused that request. The route answers with ``refusal``, the first request's
    own refusal, so the repeat queues nothing and shows what the first one would have shown."""

    def __init__(self, refusal: HTTPException) -> None:
        super().__init__(refusal.status_code)
        self.refusal = refusal


@dataclass(eq=False)
class ActionSpend:
    """One request's spend of an action-bound proof. Opaque to callers:
    :func:`spend_ui_action_step_up` returns it, and :func:`settle_ui_action_step_up` closes it."""

    entry: tuple[str, str, str]
    #: No expiry while the request runs; set when it settles without a refusal.
    deadline: float = float("inf")
    settled: asyncio.Event = field(default_factory=asyncio.Event)
    #: ``None`` while the request runs; ``True`` once it settled without a refusal.
    kept: bool | None = None
    #: The handler's refusal, for a repeat that was waiting on this request.
    refusal: HTTPException | None = None


class _SpentForKey:
    """Which requests a session spent an action-bound proof on (vault BACKLOG #2625). The caller
    names each request from everything it carries: the idempotency key, what the key acts on, and
    the rest of the request (the source, or the edited body), so only an identical request, a
    double-click, is a repeat. In memory, so a second POST in flight beside the first finds the
    spend before the first one's write commits.

    A record is made just before the proof is spent, and a repeat that finds one still running
    WAITS for it to settle. If the handler refused it, the repeat is answered with that same
    refusal and the record is dropped, so the next submit asks for a proof again; a refusal of any
    request riding on a record drops it too. A request that ends any other way keeps its record:
    an error, or a cancel by a timeout or a disconnect, may come after the store committed, and a
    repeat must then reach the store's duplicate check rather than a re-auth. If the store had not
    committed, each repeat in the record's lifetime runs the handler on the proof that request
    spent, and the idempotency key lets at most one of them commit. Keyed by the session's token
    hash; bounded and TTL'd."""

    def __init__(self) -> None:
        self._entries: OrderedDict[tuple[str, str, str], ActionSpend] = OrderedDict()

    def live(self, token: str, action: str, name: str) -> ActionSpend | None:
        """The record for ``name``, still running or kept and unexpired, or ``None``."""
        spend = self._entries.get((hash_token(token), action, name))
        if spend is None or (spend.kept is not None and spend.deadline <= time.monotonic()):
            return None
        return spend

    def claim(self, token: str, action: str, name: str) -> ActionSpend:
        """A new running record for ``name``. Called only when :meth:`live` found none."""
        now = time.monotonic()
        spend = ActionSpend((hash_token(token), action, name))
        self._entries.pop(spend.entry, None)
        self._entries[spend.entry] = spend
        # Kept records sit in settle order with one TTL, so the expired ones are at the front. A
        # running record has no expiry and stops the sweep; the size bound still applies.
        while self._entries and next(iter(self._entries.values())).deadline <= now:
            self._entries.popitem(last=False)
        while len(self._entries) > _SPENT_FOR_KEY_MAX:
            # The oldest settled record first, so a request still running keeps its record.
            victim = next((k for k, v in self._entries.items() if v.kept is not None), None)
            del self._entries[victim if victim is not None else next(iter(self._entries))]
        return spend

    def settle(
        self, spend: ActionSpend, *, refused: bool, refusal: HTTPException | None = None
    ) -> None:
        if refused and self._entries.get(spend.entry) is spend:
            del self._entries[spend.entry]
        if spend.kept is not None:  # settled already; only a refusal's drop above still applies
            return
        spend.kept = not refused
        if refused and refusal is not None:
            # A copy without the traceback, which would hold the route's frame (an edited body
            # among its locals) for as long as the record lives.
            spend.refusal = HTTPException(refusal.status_code, refusal.detail, refusal.headers)
        else:
            spend.deadline = time.monotonic() + _SPENT_FOR_KEY_TTL_SECONDS
            if self._entries.get(spend.entry) is spend:
                self._entries.move_to_end(spend.entry)
        spend.settled.set()

    async def await_settled(self, spend: ActionSpend) -> bool:
        """Wait for a running request to settle; ``False`` if it did not within the bound."""
        try:
            await asyncio.wait_for(spend.settled.wait(), _SPENT_FOR_KEY_WAIT_SECONDS)
        except TimeoutError:
            return False
        return True


_SPENT_FOR_KEY = _SpentForKey()


def proof_spent_for(request: Request, action: str, name: str) -> bool:
    """Whether this session spent its ``action`` proof on the request named ``name``, and that
    request is still running or settled without a refusal. Does not wait: a gate uses it to let a
    repeat reach its route, where :func:`spend_ui_action_step_up` waits and decides."""
    token = session_token(request)
    if not token:
        return False
    return _SPENT_FOR_KEY.live(token, action, name) is not None


def settle_ui_action_step_up(
    spend: ActionSpend | None, *, refused: bool, refusal: HTTPException | None = None
) -> None:
    """Close out what :func:`spend_ui_action_step_up` returned. ``refused=True``, with the
    handler's ``refusal``, drops the record, so the next submit asks for a proof again, and answers
    any repeat waiting on it with that refusal. ``refused=False`` keeps it, so a quick repeat rides
    on it. A route settles a refusal in its ``except`` and settles again in ``finally``; only the
    first verdict counts. No-op for ``None``."""
    if spend is not None:
        _SPENT_FOR_KEY.settle(spend, refused=refused, refusal=refusal)


async def _rider_still_allowed(
    auth: AuthService, token: str, action: str, identity: Identity | None
) -> bool:
    """Re-check, after a wait, what the gate checked before it: the session is live, it resolves
    to the same identity (roles, permissions and channel scope unchanged), its second factor is
    satisfied, and no factor-binding block has been raised since."""
    fresh = await auth.identity_for_token(token, activity=False)
    return (
        fresh is not None
        and (identity is None or fresh == identity)
        and await auth.mfa_satisfied(token)
        and not await auth.factor_binding_is_blocked(token, action)
    )


async def spend_ui_action_step_up(
    request: Request,
    action: str,
    *,
    reauth_next: Callable[[Request], str],
    key: str | None = None,
    identity: Identity | None = None,
) -> ActionSpend | None:
    """Spend the grant a ``spend=False`` gate let through, just before the action runs (vault
    BACKLOG #2625). A route takes this split when it checks its own input first: a refusal of that
    input then costs the operator no proof. Sends the browser to ``/ui/reauth`` when the grant is
    gone, for instance spent by a second tab. ``reauth_next`` is the gate's own, so both refusals
    land on one page. No-op with no auth service, as the gate is, and under the org opt-out,
    where there is no grant and the gate has already checked the window on this request.

    With ``key``, the name of the request (see :class:`_SpentForKey`), a repeat of a request
    already running waits for it. It rides on one that settled without a refusal, and raises
    :class:`RepeatRefused` for one the handler refused. Returns what the caller must settle with
    :func:`settle_ui_action_step_up`, in a ``finally`` so every way out settles it: this request's
    own spend, or the record it rides on. ``None`` with no ``key`` and under the opt-out. A caller
    passing ``key`` must catch :class:`RepeatRefused`. ``identity`` is the one the gate resolved; a
    repeat that waited goes to re-auth unless its session still resolves to it."""
    auth = get_auth(request)
    if auth is None or not auth.action_step_up_required:
        return None
    token = session_token(request)
    if key is None or not token:
        if not await _ui_action_step_up_ok(auth, token, action):
            raise _reauth_redirect(request, reauth_next(request))
        return None
    while (current := _SPENT_FOR_KEY.live(token, action, key)) is not None:
        if current.kept is None:
            settled = await _SPENT_FOR_KEY.await_settled(current)
            if not settled or not await _rider_still_allowed(auth, token, action, identity):
                raise _reauth_redirect(request, reauth_next(request))
            if not current.kept:
                if current.refusal is not None:
                    raise RepeatRefused(current.refusal)
                continue  # its own spend failed; look again, and spend a proof if none is left
        return current  # rides on a request the handler did not refuse
    # Claimed BEFORE the spend, with no await between the look above and here, so a second POST
    # arriving while this one spends waits for it rather than racing it for the one proof.
    spend = _SPENT_FOR_KEY.claim(token, action, key)
    try:
        ok = await _ui_action_step_up_ok(auth, token, action)
    except BaseException:
        _SPENT_FOR_KEY.settle(spend, refused=True)
        raise
    if not ok:
        _SPENT_FOR_KEY.settle(spend, refused=True)
        raise _reauth_redirect(request, reauth_next(request))
    return spend


#: The reauth-only actions that end sessions, the one place a pending session with no factor is
#: refused on this gate and so sent to enrol (BACKLOG #1149). The other reauth-only actions bind a
#: factor, and an account with no factor may take them.
_SESSION_ENDING_UI_ACTIONS = frozenset({STEP_UP_ACTION_SESSION_TERMINATE})


def require_ui_reauth_only_action(
    action: str,
    *permissions: Permission,
    reauth_next: Callable[[Request], str] | None = None,
    before_spend: Callable[[Request], Awaitable[bool]] | None = None,
) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require_ui_reauth_only` (password-only, **no MFA gate** so a required-but-unenrolled
    session can still enroll its first factor), but the step-up must be a fresh proof **bound to**
    ``action`` (single-use, ADR 0077 / ASVS 7.5.1). Used by the browser factor-binding enroll lanes
    and the session-terminate lanes. Falls back to the session window under
    ``[auth].require_action_step_up = false``. Same ``new_ip``-first short-circuit so a forced
    new-IP step-up leaves the single-use grant UNCONSUMED.

    ``before_spend`` runs after the base and the new-IP check, just before the proof is spent, and
    only while action binding is on. ``True`` sends the request to the same re-auth as a missing
    proof, with the proof left unspent. It is for a route whose request can be known useless before
    the spend, such as the TOTP verify post with no code (BACKLOG #5931), so the operator's proof is
    not spent on it. Under the org opt-out there is no proof to keep, so it is not asked."""
    continuation = _step_up_continuation(reauth_next)

    async def refuse_pending(
        request: Request, auth: AuthService, _identity: Identity
    ) -> HTTPException | None:
        # A pending session on an account that HAS a factor (see _PENDING_REFUSED_ACTIONS), or on a
        # session-ending action any pending session (BACKLOG #1149). Run by
        # the base, so it is refused before the admin-write charge (BACKLOG #1973), and audited there
        # like require_ui's own MFA refusal and like the JSON twin; /ui/reauth then asks for the
        # code before the password.
        token = session_token(request)
        if not await auth.factor_binding_is_blocked(token, action):
            return None
        # The JSON twin's rule: a refused request still records the new-IP signal. Only on this
        # branch, because a request let through records it once, later in the base.
        await auth.flag_new_client_ip(token, client_ip(request), path=request.url.path)
        # BACKLOG #1149: a session-ending action is refused to a pending session on an account with
        # NO factor too. It has nothing to give /ui/reauth, which would mint it nothing, so it is
        # sent to enrol. The mfa_enroll refusal is True exactly when the account holds a factor (and
        # on an unknown session), the JSON plane's _pending_holds_no_factor reading.
        if action in _SESSION_ENDING_UI_ACTIONS and not await auth.factor_binding_is_blocked(
            token, STEP_UP_ACTION_MFA_ENROLL
        ):
            return HTTPException(status.HTTP_303_SEE_OTHER, headers={"Location": ENROL_FIRST_PAGE})
        return _reauth_redirect(request, continuation(request))

    # allow_mfa_pending: a genuine exemption, not a re-route. It serves an account with NO factor,
    # which can never satisfy a gate standing in front of the route that enrolls it. An account
    # that HAS a factor is refused by refuse_pending (#1951), and so is any pending session on a
    # session-ending action (#1149), inside the base so that the refusal spends no budget (#1973).
    base = require_ui(
        *permissions,
        allow_mfa_pending=True,
        pending_refusal=refuse_pending,
        new_address_check=False,
        # new_ip first, in the base: before the admin-write charge (#5646) and the proof's spend.
        step_up_new_address=continuation,
    )

    async def dependency(request: Request) -> Identity:
        # cookie auth + permission (+ must-change gate) + the pending refusal above + the
        # new-client-IP refusal
        identity = await base(request)
        auth = get_auth(request)
        if auth is None:  # pragma: no cover - base already handled this
            raise _login_redirect()
        token = session_token(request)
        # _ui_action_step_up_ok repeats the factor-binding check, so the refusal still holds if the
        # base ever loses its pending_refusal (refuse_pending above).
        if (
            before_spend is not None
            and auth.action_step_up_required
            and await before_spend(request)
        ) or not await _ui_action_step_up_ok(auth, token, action):
            raise _reauth_redirect(request, continuation(request))
        return identity

    return mark_route_gate(dependency)


async def authorize_ui_ws(
    websocket: WebSocket, *permissions: Permission
) -> tuple[Identity | None, str | None]:
    """Authorize a **same-origin browser** WebSocket handshake via the ``mf_session`` cookie.

    Browsers cannot set the ``Authorization`` header on a WebSocket handshake (and the ``?token=`` query
    fallback was removed for ASVS), so the browser's only header-free credential is the cookie the
    handshake carries. Returns ``(identity, token)`` for an authorized same-origin browser, else
    ``(None, None)`` — the caller then falls back to the native (header) ``authorize_ws`` path.

    **CSWSH defense (two independent layers):** (1) the handshake ``Origin`` must be our own origin, by
    :func:`_origin_matches` — a cross-site page's WS is rejected here, and so is every browser handshake
    behind a proxy in front of a loopback bind with no ``[api].public_origin`` (BACKLOG #2217); (2)
    ``mf_session`` is ``SameSite=Strict``, so a cross-site-initiated handshake carries **no** cookie
    at all. A native client sends no ``Origin``, so
    this returns ``(None, None)`` and does not interfere with the header path.
    """
    origins = websocket.headers.getlist("origin")
    if not origins:
        # Native client (no Origin): not this gate's handshake, so it records nothing and leaves
        # the header path's answer standing.
        return None, None
    # Vault BACKLOG #2955: the handshake is this gate's to judge from here. Not admitted until the
    # end below, so a refusal clears an earlier answer.
    record_ws_gate(websocket, admitted=False)
    if len(origins) > 1 or not origins[0].strip():
        # BACKLOG #5789: a blank Origin, or more than one, is refused, as the header path's check
        # refuses it. Judging the first copy alone would let this gate and a reader of another copy
        # disagree about which origin the handshake came from.
        return None, None
    origin = origins[0]
    if not _origin_matches(websocket.app.state, origin, websocket.headers.get("host")):
        return None, None  # cross-origin browser handshake (CSWSH) — reject
    if session_cookie_copies(websocket) > 1:
        # BACKLOG #2454: a repeated session cookie authenticates nothing, and the refusal is logged
        # and audited here, since a handshake has no exception handler. The caller falls back to
        # the header path, whose Origin check refuses a browser handshake.
        await record_repeated_credential(websocket, "session_cookie")
        return None, None
    token = session_token(websocket)
    if not token:
        return None, None
    auth: AuthService | None = getattr(websocket.app.state, "auth", None)
    if auth is None:
        return None, None
    # activity=False (ASVS 14.3.1): app.js now re-opens this socket on a TIMER after a drop, and a
    # timer is not user activity. The page load that opened the first socket already counted.
    identity = await auth.identity_for_token(token, activity=False)
    if identity is None or identity.must_change_password:
        return None, None
    # ASVS 6.3.3, mirroring authorize_ws on the header path: an MFA-pending session does not stream.
    # No exempt set — every /ui socket is a data feed, none is part of the enroll/verify escape path.
    if not await auth.mfa_satisfied(token):
        # ASVS 16.3.2 / BACKLOG #1197 — audited for the SAME reason ``audit_mfa_denied`` exists on the
        # engine's gates: this refusal sits ABOVE the permission loop, so the denial call down there
        # cannot reach it, and nothing downstream records it either (the caller falls back to the
        # engine's ``authorize_ws``, which never sees a browser handshake — header-only token, and its
        # Origin check refuses every browser Origin against the shipped empty allowlist). Without this
        # a stolen password-only cookie could probe the socket and leave the chain silent.
        #
        # The rate is bounded by the client, not by a knob: ``static/app.js`` opens ``/ws/stats`` once
        # per page load and re-opens it at most WS_RECONNECT_LIMIT (3) times, refilling that budget
        # only after a socket stayed up, which a refused handshake never does. So at most four rows
        # per page load stand behind this line. An MFA-pending session cannot load that page anyway
        # (``require_ui`` diverts it to enroll), which leaves the direct handshake — the attacker case
        # this row exists to catch.
        #
        # Same shape as ``require_ui`` above and ``api/security.py``: the PATH, never the full URL,
        # because the query string is where an operator's search terms live. The client rides along
        # through the same shared extractor (ADR 0150, BACKLOG #1644).
        await auth.audit_mfa_denied(identity, websocket.url.path, client=client_ip(websocket))
        return None, None
    # BACKLOG #1139: an account that owes a notification address does not stream. BELOW the factor
    # check, as in ``require_ui``, so a password-only probe still leaves its ``auth.mfa_denied`` row.
    if identity.must_set_notify_email:
        return None, None
    for permission in permissions:
        if not identity.has(permission):
            # ASVS 16.3.2 / BACKLOG #1197 — a failed authorization attempt has to leave a record, and
            # this gate needs its OWN call because nothing downstream can write one. The caller falls
            # back to the engine's ``authorize_ws``, which cannot reach a browser handshake at all:
            # it reads the token from the Authorization header only, and its Origin check refuses
            # every browser Origin against the shipped empty allowlist before its permission loop
            # runs. No setting reaches here either — ``[diagnostics].audit_all_authz`` governs the
            # engine's gates, not the console's. Same call shape as ``require_ui`` above and
            # ``api/security.py``: the row carries the permission and the PATH, never the full URL,
            # because the query string is where an operator's search terms live.
            await auth.audit_permission_denied(
                identity, permission, websocket.url.path, client=client_ip(websocket)
            )
            return None, None
    # Vault BACKLOG #2955: the engine refuses to accept an in-body socket no gate admitted.
    record_ws_gate(websocket, admitted=True)
    return identity, token


def set_session_cookie(response: Response, token: str, *, request: Request) -> None:
    """Set the confined session cookie: HttpOnly + SameSite=Strict, Path=/, and — in an effective-https
    context (and unless the org opt-out is set) — the ``__Host-`` prefixed name (ADR 0065 §hardening /
    #192, ASVS 3.4.3). Secure is ALWAYS set when the effective scheme is https, even under the opt-out
    (transport security is never downgraded). Over cleartext loopback this is byte-identical to the
    pre-#192 cookie (``mf_session``, no Secure). Path=/ (not /ui) so the same-origin ``/ws/stats``
    WebSocket handshake at the root carries it (M2). Only this package's own code reads the cookie:
    its ``/ui`` gates and routes, and ``authorize_ui_ws`` on that handshake. The JSON API deps never
    read it.
    """
    # BACKLOG #1118: the NAME comes from the shared resolver, not a second copy of its expression.
    # `secure` stays its own `effective_https` call because the two are DIFFERENT conjuncts -- see
    # `clear_session_cookie` for why #1117 forbids inferring one from the other.
    secure = effective_https(request.app.state, request.url.scheme)
    response.set_cookie(
        session_cookie_name(request),
        token,
        httponly=True,
        samesite="strict",
        secure=secure,
        path="/",
    )


def clear_session_cookie(response: Response, request: Request) -> None:
    """End this browser's session: delete the session cookie AND stamp
    :data:`CLEAR_SITE_DATA_HEADER` (ASVS 14.3.1). Pairs with a server-side revoke.

    Deletes whichever name this scheme uses (:func:`session_cookie_name`), carrying **the same guards
    :func:`set_session_cookie` wrote**: Secure keyed on :func:`effective_https`, plus HttpOnly and
    SameSite=Strict. A ``__Host-`` cookie is only writable — expiry included — over a Secure
    connection, so keying the deletion the same way is also what makes the expiry land.

    **Why the deletion reads ``effective_https`` and not the resolved name (BACKLOG #1117).** The two
    are different conjuncts: the set keys Secure on ``effective_https`` alone and the NAME on
    ``effective_https AND browser_hardening_enabled()``. Inferring Secure from the name therefore lost
    it whenever the two disagreed — with the org opt-out set over https, this took the unprefixed
    branch into Starlette's ``delete_cookie`` defaults (``secure=False, httponly=False,
    samesite="lax"``) and revoked a Secure + HttpOnly + Strict cookie with a bare one. One expression,
    no branch, so the two sites cannot drift apart again by an edit to either.

    The header is set HERE rather than beside each call site because deleting the session cookie IS
    the browser-visible end of a session: fusing them makes the 14.3.1 control structurally
    un-forgettable. It was previously two lines a route had to remember to write together, and
    ``POST /ui/account/password`` — which revokes EVERY session for the user, the termination an
    operator reaches for after a suspected compromise — wrote only one of them, so Back/bfcache could
    resurrect the rendered PHI page across a full revoke. Both current callers (sign-out, password
    change) are terminations; a future caller that deletes the cookie without ending the session would
    be the anomaly and must justify itself, not the other way round.
    """
    response.delete_cookie(
        session_cookie_name(request),
        path="/",
        secure=effective_https(request.app.state, request.url.scheme),
        httponly=True,
        samesite="strict",
    )
    response.headers[CLEAR_SITE_DATA_HEADER] = CLEAR_SITE_DATA_VALUE


# --- ADR 0142: the OIDC flow cookie (browser binding for the federated login) ------

#: The federated-flow cookie. Carries only an opaque flow id — never a token, never the PKCE verifier
#: (those stay server-side in the service's ``FlowCache``, keyed on ``sha256(flow_id)``).
FLOW_COOKIE_NAME = "mf_oidc_flow"

#: The ``__Host-`` twin, used on the same effective-https terms as :data:`HOST_COOKIE_NAME`.
HOST_FLOW_COOKIE_NAME = "__Host-mf_oidc_flow"

#: The ``__Secure-`` twin, used on the same opt-out terms as :data:`SECURE_COOKIE_NAME` (BACKLOG
#: #1117). The flow cookie is graded by ASVS 3.3.1 exactly as the session cookie is, and the two must
#: not answer the same posture differently.
SECURE_FLOW_COOKIE_NAME = "__Secure-mf_oidc_flow"


def oidc_flow_cookie_name(conn: Request | WebSocket) -> str:
    """The flow-cookie name for this connection — the ONE resolver the set/read/clear sites share, so
    the name the start leg writes and the name the callback reads can never disagree.

    Mirrors :func:`session_cookie_name` rung for rung, including the ``__Secure-`` middle rung under
    the org opt-out. A browser silently DROPS a prefixed cookie that is not Secure, and
    ``[api].public_origin`` legitimately permits an http:// origin, so on a cleartext origin the plain
    name is used. Without that bottom rung the callback would find no cookie and audit
    ``flow_binding_missing`` forever on every dev deployment, with nothing pointing at the cause.
    """
    if not effective_https(conn.app.state, conn.url.scheme):
        return FLOW_COOKIE_NAME
    return HOST_FLOW_COOKIE_NAME if browser_hardening_enabled() else SECURE_FLOW_COOKIE_NAME


def set_oidc_flow_cookie(
    response: Response, flow_id: str, *, request: Request, max_age: int
) -> None:
    """Stage the federated flow id in the browser (ADR 0142 browser-binding, AC-7).

    ``SameSite=Lax``, deliberately NOT the session cookie's ``Strict``: Lax IS sent on a top-level
    cross-site GET, which is exactly what the IdP's redirect back to ``/ui/oidc/callback`` is. A Strict
    flow cookie would be withheld on that return and every federated login would fail
    ``flow_binding_missing``. The session cookie's Strict is untouched — this is a separate, short-lived
    cookie carrying no authority of its own.

    ``max_age`` bounds it to the server-side flow TTL so an abandoned login does not leave a cookie
    behind indefinitely.
    """
    # BACKLOG #1118: the NAME comes from the shared resolver -- see `set_session_cookie` for why
    # `secure` is still computed separately rather than inferred from it.
    secure = effective_https(request.app.state, request.url.scheme)
    response.set_cookie(
        oidc_flow_cookie_name(request),
        flow_id,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )


def clear_oidc_flow_cookie(response: Response, request: Request) -> None:
    """Delete the flow cookie. Called on EVERY terminal callback response, success or failure: the
    server-side flow is single-use, so a surviving cookie would make the next callback present a flow
    id that no longer resolves — a confusing ``flow_binding_missing`` on an otherwise clean retry.

    Carries the same guards :func:`set_oidc_flow_cookie` wrote, keyed on the same
    :func:`effective_https` call — see :func:`clear_session_cookie` for why the resolved NAME is the
    wrong thing to infer Secure from (BACKLOG #1117). ``SameSite=Lax`` mirrors the set for the same
    reason the set has it: the IdP's redirect back is a top-level cross-site GET.
    """
    response.delete_cookie(
        oidc_flow_cookie_name(request),
        path="/",
        secure=effective_https(request.app.state, request.url.scheme),
        httponly=True,
        samesite="lax",
    )


# --- ADR 0197 Amendment A, wave 2: the passkey sign-in cookie ---------------------------

#: The passkey sign-in cookie (ADR 0197 Amendment A, option N-G). Carries only the opaque handle
#: ``AuthService.begin_passkey_sign_in`` minted, which names a staged challenge and never an account.
PASSKEY_SIGN_IN_COOKIE_NAME = "mf_passkey_signin"

#: The ``__Host-`` and ``__Secure-`` twins, on the same terms as the session and flow cookies.
HOST_PASSKEY_SIGN_IN_COOKIE_NAME = "__Host-mf_passkey_signin"
SECURE_PASSKEY_SIGN_IN_COOKIE_NAME = "__Secure-mf_passkey_signin"


def passkey_sign_in_cookie_name(conn: Request | WebSocket) -> str:
    """The passkey sign-in cookie's name for this connection: the one resolver the begin leg, the
    sign-in and the clear share. Mirrors :func:`oidc_flow_cookie_name` rung for rung."""
    if not effective_https(conn.app.state, conn.url.scheme):
        return PASSKEY_SIGN_IN_COOKIE_NAME
    if browser_hardening_enabled():
        return HOST_PASSKEY_SIGN_IN_COOKIE_NAME
    return SECURE_PASSKEY_SIGN_IN_COOKIE_NAME


def set_passkey_sign_in_cookie(
    response: Response, handle: str, *, request: Request, max_age: int
) -> None:
    """Stage the passkey sign-in handle in the browser, HttpOnly and ``SameSite=Strict``: the begin
    fetch and the sign-in POST are both same-origin, so nothing cross-site ever needs it. ``max_age``
    bounds it to the challenge's own lifetime."""
    response.set_cookie(
        passkey_sign_in_cookie_name(request),
        handle,
        max_age=max_age,
        httponly=True,
        samesite="strict",
        secure=effective_https(request.app.state, request.url.scheme),
        path="/",
    )


def clear_passkey_sign_in_cookie(response: Response, request: Request) -> None:
    """Delete the passkey sign-in cookie, on every sign-in that carried one: the engine pops the
    challenge on any outcome, so a surviving handle would only name a spent challenge. Carries the
    guards the set wrote, keyed on :func:`effective_https` (BACKLOG #1117)."""
    response.delete_cookie(
        passkey_sign_in_cookie_name(request),
        path="/",
        secure=effective_https(request.app.state, request.url.scheme),
        httponly=True,
        samesite="strict",
    )


# --- L5a: WebAuthn RP identity (ADR 0068 §7) --------------------------------------

#: Legible fail-closed copy, shared by every affected surface (account page, enroll flow, reauth
#: page) so the operator sees ONE consistent message + recovery path — never a redirect loop.
WEBAUTHN_RP_MISSING_NOTICE = (
    "Passkeys are unavailable: [security].web_console_public_address is not set — "
    "contact your administrator."
)
WEBAUTHN_EXTRA_MISSING_NOTICE = (
    "Passkeys are unavailable on this install (the [webauthn] extra is not installed) — "
    "contact your administrator."
)
WEBAUTHN_RP_CHANGED_NOTICE = (
    "Your passkeys were enrolled under a different origin and are unusable here — contact your "
    "administrator to reset your MFA so you can re-enroll."
)
#: BACKLOG #6886: the account's passkeys under this origin are stored in a form that cannot be read.
#: A holder with another working factor needs no reset, and one without may not need one either: a
#: discoverable passkey whose stored id cannot be read still signs in through the combined sign-in,
#: which names no credential, so the notice sends the holder there before it sends them to a reset.
WEBAUTHN_UNREADABLE_NOTICE = (
    "Your passkeys could not be read and are unusable here. Sign in with another factor and "
    'remove the unreadable passkey. If you have no other factor, try "Sign in with password and '
    'passkey" on the sign-in page, which may still accept it; only if that fails too, contact '
    "your administrator to reset your MFA."
)


def webauthn_rp(request: Request) -> tuple[str, str] | None:
    """The WebAuthn RP identity for this deployment: ``(rp_id, expected_origin)`` or ``None``.

    ``[api].public_origin`` is AUTHORITATIVE when set (it is already the validated, normalized
    origin the /ui CSRF + CSWSH checks match against — never a second origin knob). Unset, the
    request URL is used ONLY when ``create_app`` marked request-derivation safe (loopback bind
    with no reverse proxy declared or trusted, ``ApiSettings.webauthn_rp_from_request``, BACKLOG
    #2116 — so, as far as config can say, the browser connected directly and the request Host
    is what it actually used; a proxy named nowhere in config is undetectable here). Anywhere else this returns ``None`` and ceremonies
    FAIL CLOSED: behind a declared or trusted proxy the Host header is client-forwardable, and anchoring the
    rp_id to it would defeat exactly the phishing resistance WebAuthn exists to add (the red-team
    CRITICAL repair — keyed on the proxy declaration, never the bind host alone).
    """
    public_origin = getattr(request.app.state, "public_origin", None)
    if public_origin:
        # The same host the engine's factor-drop gates count a passkey under (BACKLOG #3937).
        host = configured_rp_id(public_origin)
        return (host, public_origin) if host else None
    if getattr(request.app.state, "webauthn_rp_from_request", False):
        host = request.url.hostname
        if not host:
            return None
        return (host, f"{request.url.scheme}://{request.url.netloc}")
    return None
