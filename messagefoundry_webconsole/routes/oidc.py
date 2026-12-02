# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""W4-5 (ADR 0142): the browser federated-login legs — OIDC authorization-code + PKCE, default-OFF.

The sign-in legs, all unauthenticated, modelled closely on ``routes/sso.py``. ``POST
/ui/reauth/oidc``, the authenticated step-up leg, is registered here too and is not one of
them:

* ``GET /ui/oidc/start`` renders the ASVS 3.7.3 "you are leaving this site" interstitial and stages
  **nothing** — when the IdP is inside ``[security].organization_domains`` it delegates straight to
  the POST leg instead.
* ``POST /ui/oidc/start`` mints a server-side flow, drops an opaque flow id in a short-lived
  ``__Host-`` cookie, and sends the browser to the IdP with a 200 page that navigates, never a
  303 (see :func:`pages.idp_handoff`).
* ``GET /ui/oidc/callback`` re-binds cookie + ``state``, redeems the code, and lands the session.

**Registration is self-gating.** ``register`` returns before declaring any of its routes unless
``[auth].oidc_enabled`` is set, so with federation off none of its paths is in the route table
at all and ``tests/golden/ui_routes.txt`` is unchanged — that unchanged golden IS the AC-1 proof.

Two deliberate departures a reviewer will want to check rather than "fix":

* **No same-origin assertion on the CALLBACK leg**, and that carve-out is specific to it.
  ``assert_same_origin`` rejects any request whose ``Sec-Fetch-Site`` is ``cross-site`` or
  ``same-site``, and the IdP's redirect back here is *legitimately* one of them: a top-level
  navigation that is cross-site unless the IdP is on the console's own site, where it is same-site
  and the /ui fetch-metadata middleware demands ``Sec-Fetch-User: ?1`` of it
  (``docs/BROWSER-SUPPORT.md``, federated sign-in). Adding it there would 403
  every real federated login while every hermetic test still passed (test clients send no
  ``Sec-Fetch`` headers). ``routes/sso.py`` does not call it either.
  ⛔ **The START legs are the opposite case and DO assert it** (ASVS 3.5.1). They are reached from our
  own login page or our own interstitial form — never legitimately cross-site. Without the assertion
  the 3.7.3 GET/POST split merely MOVES the drive-by sign-in hole from the GET to the POST: a
  cross-site ``<form method=post>`` is still ``Sec-Fetch-Mode: navigate``, so the navigate check does
  not stop it. The first version of that split shipped without the assertion and its commit message
  claimed otherwise; this is the correction. A bookmarked or typed navigation is unaffected —
  ``Sec-Fetch-Site: none`` is not cross-site. A POST carrying NEITHER ``Sec-Fetch-Site`` NOR
  ``Origin`` is refused (BACKLOG #1116, #1124; it used to raise nothing). The GET that runs the
  POST leg directly when the interstitial is skipped is NOT refused for that: a browser sends no
  ``Origin`` on a GET navigation, and owner rulings R4 and R4b of 2026-09-28 hold that a sign-in
  GET is never blocked for missing fetch metadata. That navigation still refuses ``cross-site``
  and ``same-site``. What ``assert_same_origin`` does with ``Origin`` on a GET is stated once, in
  :func:`.._auth.assert_same_origin`.
* **The callback returns 200 + a meta refresh, never a 303.** See :func:`pages.oidc_landing`.

Ordering rule inherited from ``sso.py``: **every audit-writing branch sits behind the rate limiter,
except at least the session read on the interstitial GET, which can end a refused session and
report it** (see ``AuthService.session_shows_signed_in``). The sign-in POST's session read runs
after its limiter.
Both legs are unauthenticated, so an attacker looping them would otherwise be an unbounded
audit_log-write amplifier. The availability and rate-limit rejects therefore write no audit row.
The callback picks its limiter from the flow its cookie names (BACKLOG #3374): see
``ui_oidc_callback``.
"""

from __future__ import annotations

import logging
from urllib.parse import parse_qsl, quote

from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse

from messagefoundry.api._ui_seam import UiDeps
from messagefoundry.api.security import (
    alert_directory_administrator_granted,
    client_ip,
    get_auth,
    public_route,
)
from messagefoundry.auth.oidc import FlowCacheFullError, FlowError
from messagefoundry.auth.service import AuthService, LoginOutcome, OidcStepUp, OidcStepUpFlow
from messagefoundry.controlchars import scrub_log_argument

from .. import pages
from .._auth import (
    CLEAR_SITE_DATA_HEADER,
    CLEAR_SITE_DATA_VALUE,
    CONFLICTING_LINES_AUDIT_REASON,
    allow_reauth_attempt,
    assert_same_origin,
    claim_continuation,
    clear_oidc_flow_cookie,
    deferred_origin_conflict,
    has_live_session,
    hold_claim_for_flow,
    is_unlock_action,
    login_redirect_response,
    lookup_ui_action,
    must_change_target,
    oidc_flow_cookie_name,
    origin_conflict_refused_after,
    reauth_landing,
    refuse_deferred_origin_conflict,
    session_token,
    set_oidc_flow_cookie,
    set_session_cookie,
    settle_flow_claim,
    sign_in_fetch_mode,
    superseded_session_token,
    take_flow_claim,
)
from .._external import display_host, is_allowlisted, is_external, is_idn_disguised

_log = logging.getLogger(__name__)


def _label(next_path: str) -> str:
    """The registered label for an already-validated continuation (vault BACKLOG #2764). Every
    caller passes a path ``lookup_ui_action`` accepted; the fallback exists only so a future caller
    that does not still names something rather than raising."""
    action = lookup_ui_action(next_path)
    return action.label if action is not None else "Continue to the console"


def reauth_idp_response(
    deps: UiDeps,
    auth: AuthService,
    next_path: str,
    *,
    continues: bool,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    """The step-up page for a session the federated login minted (BACKLOG #296).

    Shared by ``GET /ui/reauth`` and this module's step-up legs, so the page an operator lands on
    after a refused IdP round trip is the same page they started from. ``next_path`` must already be
    a registered /ui action. The destination host comes from CONFIG, never from the request.
    ``continues`` says whether the action will run after the confirmation, and the page names the
    action either way (vault BACKLOG #2764).
    """
    available = deps.oidc_enabled and auth.oidc_enabled
    return HTMLResponse(
        pages.reauth_idp(
            next_path,
            label=_label(next_path),
            continues=continues,
            destination_host=deps.oidc_authorization_host or None,
            available=available,
            error=error,
        ),
        status_code=status_code,
    )


def _step_up_target(return_to: str) -> str:
    """The staged continuation, re-validated although the start leg validated it before staging
    it, else the console."""
    return return_to if lookup_ui_action(return_to) is not None else "/ui"


#: The refusal text of a spent ceremony budget, on the step-up start and on its return.
_TOO_MANY_ATTEMPTS = "Too many attempts. Wait a moment."


def _step_up_return_key(user_id: str) -> str:
    """The ceremony-limiter key an IdP step-up's RETURN is charged under (BACKLOG #3374).

    Its own key per user, apart from the one ``POST /ui/reauth/oidc`` and the other ceremonies
    charge, for two reasons. One step-up then spends one attempt of the user's ceremony budget,
    not two. And the flow cookie is SameSite=Lax, so a foreign page can send a browser holding a
    live step-up flow to the callback: on this key those navigations can refuse that user's IdP
    returns, never their other ceremonies. The limiter is ``glob=0``, so no other key shares it.
    """
    return f"oidc-step-up-return:{user_id}"


def _step_up_refusal(
    deps: UiDeps, auth: AuthService, return_to: str, *, error: str | None, status_code: int
) -> HTMLResponse:
    """The step-up page a refused IdP return renders. It offers the IdP leg again and never a
    password field.

    An auto-retry target was staged only because it was issued, and the start leg spent that issue
    (#2764), so a fresh flow started from this page continues only to an unlock target; the page
    says so. (After a state mismatch the original flow is still staged and its real return would
    still continue -- the conservative wording errs toward "nothing will run".) An action-bound
    unlock page arrives here as return_to only when the start leg found it issued. That leg holds
    the issue for its flow, and the callback gives it back to the session when the flow ends
    refused (owner ruling 2026-10-13, #3241 R3; vault BACKLOG #3241, added items 7 and 9), so the
    retry this page offers continues to it only while the issue has not lapsed. Once it has, the
    put-back drops it and the retry continues to nothing, though this page still names the action
    as one that runs.
    """
    next_ = _step_up_target(return_to)
    return reauth_idp_response(
        deps, auth, next_, continues=is_unlock_action(next_), error=error, status_code=status_code
    )


def _step_up_landing(
    request: Request, deps: UiDeps, auth: AuthService, outcome: OidcStepUp
) -> Response:
    """The callback's answer for a STEP-UP flow (BACKLOG #296).

    Every branch is a document served from this origin, never a 303 onward, for the reason
    :func:`pages.oidc_landing` gives: the session cookie is SameSite=Strict, and a redirect issued
    in answer to the IdP's cross-site navigation would reach the next page without it.
    """
    if outcome.elevation.session_lost:
        resp: Response = login_redirect_response()
        clear_oidc_flow_cookie(resp, request)
        return resp
    token = outcome.elevation.token
    if token is None:
        resp = _step_up_refusal(deps, auth, outcome.return_to, error=outcome.error, status_code=403)
        if outcome.flow_consumed:
            # The refusal ended the flow, so its cookie goes too. One that consumed nothing (a
            # state mismatch) skips this: the flow waits for the real IdP return, which needs the
            # cookie (BACKLOG #3198).
            clear_oidc_flow_cookie(resp, request)
        return resp
    next_ = _step_up_target(outcome.return_to)
    if next_ == "/ui" or is_unlock_action(next_):
        # A GET admin form (or nothing to continue to): open it in the fresh step-up window.
        resp = HTMLResponse(pages.oidc_landing(next_), status_code=200)
    else:
        # A body-less POST action: re-submit it from a same-origin form, as POST /ui/reauth does.
        # The start leg staged an auto-retry target only when the console had issued it to this
        # session, and spent that issue as it staged it (vault BACKLOG #2764). The flow is single-use
        # and bound to the session and to this browser's flow cookie, so it carries the binding here,
        # where the SameSite=Strict session cookie never arrives.
        resp = HTMLResponse(pages.reauth_continue(next_, _label(next_)), status_code=200)
    set_session_cookie(resp, token, request=request)
    clear_oidc_flow_cookie(resp, request)
    return resp


#: Service-side reject reasons mapped to the login page's allow-listed short codes. Anything not in
#: here collapses to ``oidc_failed`` — an unrecognised slug must never become a reflected error code.
#:
#: ``disabled`` and ``locked`` (BACKLOG #1637 / #1638) are ABSENT ON PURPOSE — do not "complete" this
#: map. Both slugs describe the state of an account the visitor has not authenticated as, so a
#: distinct code on the login page would confirm to an unauthenticated caller that the account exists
#: and say which of the two states it is in. The collapse to ``oidc_failed`` is the control. The
#: operator still gets the precise reason on the audit row: ``auth.login_failed`` for ``disabled``,
#: ``auth.directory_login_locked`` for ``locked`` (BACKLOG #3726).
_REASON_TO_CODE = {
    "state_unknown": "flow_binding_missing",
    "state_mismatch": "flow_binding_missing",
    "mfa_claim_missing": "sso_mfa_required",
    # BACKLOG #1143 (ADR 0184 AC-4). The IdP identity is bound to no account, so the login is refused
    # until an administrator binds it. A distinct code is safe here, unlike ``disabled`` and
    # ``locked``, and the reason differs by path, so it is stated per path:
    #   - FIRST CONTACT is decided before any account or directory entry is read, so the code says
    #     nothing about either. The visitor has proved control of this IdP identity and nothing more.
    #   - MID-LOGIN (``federated_subject_unbound``, and ``federated_subject_not_bound`` from
    #     ``_complete_ad_login``) is decided AFTER the bound row was selected and its disabled and
    #     locked checks passed. So the code does reveal that the account existed, was enabled, and was
    #     bound to this identity until moments ago. The only visitor who can reach it is the holder of
    #     that very identity, who knew all three already.
    # Without the code the visitor is told to "sign in with a password instead", which is no help on
    # a site where every account is federated.
    "federated_subject_not_bound": "oidc_not_linked",
    "federated_subject_unbound": "oidc_not_linked",
    # BACKLOG #5624: the bound account was deleted mid-login. Reached by the same visitor as the
    # mid-login case above, so it keeps the code that refusal had before it was named.
    "account_deleted": "oidc_not_linked",
}


def _fail(request: Request, code: str, *, keep_flow: bool = False) -> Response:
    """A callback failure: 303 to the login page AND, unless ``keep_flow``, clear the single-use
    flow cookie. ``keep_flow`` is for a refusal that consumed nothing (BACKLOG #3198)."""
    resp = RedirectResponse(f"/ui/login?e={code}", status_code=303)
    if not keep_flow:
        clear_oidc_flow_cookie(resp, request)
    return resp


#: The characters Starlette's ``RedirectResponse`` leaves unquoted in a Location. The hop quotes its
#: target the same way, so it navigates to exactly what the start legs' old 303 sent.
_LOCATION_SAFE = ":/%#?=@[]!$&'()*+,;"


def _idp_hop(
    request: Request, auth: AuthService, flow_id: str, authorization_url: str, *, session: bool
) -> Response:
    """A start leg's answer once its flow is staged: the flow cookie, on a 200 page that navigates
    to the IdP. Never a 303: the start legs are form POSTs, and the /ui CSP's
    ``form-action 'self'`` blocks a redirect to the IdP's origin (see :func:`pages.idp_handoff`).
    ``session`` is whether the request carries a live session, which picks the page's chrome."""
    target = quote(authorization_url, safe=_LOCATION_SAFE)
    resp = HTMLResponse(pages.idp_handoff(target, session=session), status_code=200)
    set_oidc_flow_cookie(resp, flow_id, request=request, max_age=auth.oidc_flow_ttl_seconds)
    return resp


def register(app: FastAPI, deps: UiDeps) -> None:
    """Register the federated-login legs — ONLY when ``[auth].oidc_enabled`` is set.

    The gate reads ``deps.oidc_enabled`` (static CONFIG), not ``oidc_available`` (the advisory,
    non-sticky runtime health flag): the route table is fixed at app construction, and gating it on a
    value that changes when an IdP blips would make the surface appear and disappear across restarts.

    It also must NOT read ``app.state.auth``. Under ``messagefoundry serve`` the app is built by
    ``create_managed_app``, which attaches the AuthService inside the **lifespan** — long after
    ``mount_ui`` has fixed the route table — so an ``app.state.auth`` gate registers nothing in
    production while passing every test that constructs the app with ``auth=`` directly.
    """
    if not deps.oidc_enabled:
        return

    # The IdP as a URL, built once from CONFIG: the predicate judges it and the page shows its host,
    # so the two cannot disagree (vault BACKLOG #2790). The engine passes an IPv6 host without its
    # brackets, and ``https://fd00::10/`` would read as host ``fd00`` with a port.
    idp_host = deps.oidc_authorization_host
    idp_url = f"https://[{idp_host}]/" if ":" in idp_host else f"https://{idp_host}/"

    def _interstitial_needed() -> bool:
        """Does the configured IdP sit outside the organization (ASVS 3.7.3)?

        Decided ENTIRELY from configuration — never from request input. The destination shown to the
        operator, and the decision to show it at all, both come from ``deps``; a version of this that
        took the URL from the request would make the interstitial an open redirect, which is strictly
        worse than not having one.
        """
        if not deps.external_link_interstitial:
            return False
        if not idp_host:
            # Unknown destination is not a reason to skip the warning.
            return True
        if is_allowlisted(idp_url, deps.external_link_allowlist):
            return False
        return is_external(idp_url, deps.organization_domains)

    @app.get("/ui/oidc/start")
    @public_route("the federated sign-in start; a session does not exist yet")
    async def ui_oidc_interstitial(request: Request) -> Response:
        """ASVS 3.7.3: interpose "you are leaving this site", with a cancel, before the IdP hop.

        **No flow is staged here.** The old GET minted a PKCE flow and redirected in one step; the
        flow now starts only when the operator confirms. Two things fall out of that: the bounded
        flow cache cannot be drained by anyone who can cause a GET (it REJECTS when full, so that was
        a login-DoS lever), and the confirm step is a POST behind the console's same-origin check —
        which also closes the standing hole where any external page could start a federated sign-in
        just by linking here.

        When the IdP is INSIDE ``organization_domains`` this page is skipped and the POST leg runs
        directly, because ASVS asks about destinations outside the application's CONTROL and an
        operator's own AD FS is not one.
        """
        auth = get_auth(request)
        if auth is None or not auth.oidc_enabled:
            return RedirectResponse("/ui/login?e=oidc_unavailable", status_code=303)
        if not _interstitial_needed():
            return await ui_oidc_start(request)
        # The middleware passes this GET disagreeing Sec-Fetch-* lines for the skipped page's
        # audit above; the page itself writes none, so it only refuses them (BACKLOG #3782).
        _mode, conflicting = sign_in_fetch_mode(request)
        if conflicting is not None:
            raise conflicting
        live = await has_live_session(request, auth)
        # The host SHOWN is the one the predicate judged, read as a browser reads the URL, so a
        # configured string that only looks internal is shown as where it goes (vault BACKLOG #2790).
        resp = HTMLResponse(
            pages.leaving_site(
                destination_host=display_host(idp_url) if idp_host else "(not configured)",
                continue_action="/ui/oidc/start",
                idn_disguised=is_idn_disguised(idp_url),
                cancel_href="/ui/login",
                purpose="Continuing will take you to your organization's sign-in provider.",
                # Without a live session the page carries no watchdog, which would otherwise send
                # the browser to the login page before Continue could be clicked.
                session=live,
            ),
            status_code=200,
        )
        if not live and session_token(request):
            # ASVS 14.3.1, as on the login page: a cookie that no longer authenticates is a
            # terminated session, so its cached pages are dropped here.
            resp.headers[CLEAR_SITE_DATA_HEADER] = CLEAR_SITE_DATA_VALUE
        return resp

    @app.post("/ui/oidc/start")
    @public_route("the federated sign-in start; a session does not exist yet")
    @origin_conflict_refused_after
    async def ui_oidc_start(request: Request) -> Response:
        """Confirmed: mint the flow and hand the browser to the IdP.

        **WARNING: The rate-limit branch below must stay INSIDE this decorated handler.**
        ``tests/test_security_doc_rate_limits.py`` reads the console's throttle shapes by walking the
        AST of *decorated* route functions and looking for an ``allow_login_attempt`` branch. Hoisting
        this body into a plain helper — which the first draft of the 3.7.3 split did — leaves the
        limiter working and makes the gate blind to it, so the documented per-route breach shape
        silently stops being checked. A control the checker cannot see is the failure mode this
        codebase keeps rediscovering; the duplication of one ``await`` in the GET leg is cheaper.
        """
        # ⛔ ASVS 3.5.1 — FIRST STATEMENT, and it must stay first. This is a document-initiated form
        # POST from our own interstitial, so unlike the callback leg it is NEVER legitimately
        # cross-site and the module docstring's "no same-origin assertion on either leg" carve-out
        # does NOT extend here.
        #
        # Without it the 3.7.3 split MOVES the drive-by sign-in hole from GET to POST rather than
        # closing it: a cross-site <form method=post> is still `Sec-Fetch-Mode: navigate`, so the
        # navigate check below waves it through and a foreign page can still mint a flow and bounce
        # the operator to the IdP. The first version of this change shipped without it and its commit
        # message claimed the opposite — corrected here.
        #
        # Ordering note: this precedes the rate limiter deliberately, and does not violate the
        # module's "every audit-writing branch sits behind the limiter" rule — it raises 403 and
        # writes NO audit row, so it cannot be used as an audit-log amplifier. Disagreeing Origin
        # lines whose first line it accepts are refused below instead, after the limiter and an
        # audit row (BACKLOG #3782), and with no row at the two exits before that.
        assert_same_origin(request, after_audit=True)
        auth = get_auth(request)
        if auth is None or not auth.oidc_enabled:
            # Disabled: redirect WITHOUT auditing — the sso.py anti-flood carve-out. Note this reads
            # oidc_enabled, not oidc_available: AC-8 requires recovery without an engine restart, so
            # the start leg ALWAYS attempts and a degraded IdP is discovered per-request.
            refuse_deferred_origin_conflict(request)
            return RedirectResponse("/ui/login?e=oidc_unavailable", status_code=303)
        client = client_ip(request)
        if not auth.allow_login_attempt(client):
            # A _log.warning, never an audit — parity with sso.py, so exhaustion writes zero DB rows.
            _log.warning(
                "federated sign-in rate limit exceeded for %s",
                scrub_log_argument(client or "<unknown>"),
            )
            refuse_deferred_origin_conflict(request)
            return RedirectResponse("/ui/login?e=rate_limited", status_code=303)
        # Disagreeing fetch-metadata or Origin lines are refused, after an audit row (BACKLOG
        # #3782): the one their first line earns, or one naming the disagreement where that line
        # would have gone on to the IdP.
        mode, conflicting = sign_in_fetch_mode(request)
        conflicting = conflicting or deferred_origin_conflict(request)
        non_navigation = mode is not None and mode != "navigate"
        if non_navigation:
            # A non-navigation fetch of a login leg is drive-by probing. Audited (behind the limiter).
            await auth.audit_oidc_reject("non_navigation_fetch", client=client)
        if conflicting is not None:
            if not non_navigation:
                await auth.audit_oidc_reject(CONFLICTING_LINES_AUDIT_REASON, client=client)
            raise conflicting
        if non_navigation:
            return RedirectResponse("/ui/login?e=oidc_failed", status_code=303)
        public_origin = getattr(request.app.state, "public_origin", None)
        if not public_origin:
            # The redirect_uri is derived from public_origin, never from the Host header — a
            # client-forwardable Host would let an attacker steer where the IdP sends the code.
            _log.warning(
                "federated sign-in unavailable: [security].web_console_public_address is not set"
            )
            return RedirectResponse("/ui/login?e=oidc_unavailable", status_code=303)
        # Asked before the flow is staged: a store fault here must not leave a staged flow that no
        # cookie names holding a flow-cache slot until its TTL ends. A browser may start a sign-in
        # while it holds a session it is about to replace, and then the hop keeps its Sign-out.
        live = await has_live_session(request, auth)
        try:
            # ASVS 7.2.4: hand over the session this browser holds NOW; the engine stages its hash
            # and ends it only once the IdP proof succeeds. Why here and not at the callback: see
            # PendingFlow.prior_session_hash. Bounded, as /ui/login bounds it and the engine does
            # again (BACKLOG #5397 added item 2).
            flow_id, authorization_url = await auth.begin_oidc_login(
                client=client,
                public_origin=public_origin,
                prior_session=superseded_session_token(request),
            )
        except FlowCacheFullError:
            # The bounded flow cache REJECTS rather than evicts (evict-oldest would make a start-leg
            # flood a login DoS). That is a flood signal, so it is logged, not audited per request.
            _log.warning(
                "federated flow cache is full; refusing new sign-in for %s",
                scrub_log_argument(client or "?"),
            )
            return RedirectResponse("/ui/login?e=rate_limited", status_code=303)
        except FlowError:
            await auth.audit_oidc_reject("start_failed", client=client)
            return RedirectResponse("/ui/login?e=oidc_failed", status_code=303)
        return _idp_hop(request, auth, flow_id, authorization_url, session=live)

    @app.post("/ui/reauth/oidc")
    @public_route("the federated re-authentication a step-up gate sends the browser to")
    @origin_conflict_refused_after
    async def ui_reauth_oidc(request: Request) -> Response:
        """The federated step-up leg's START (BACKLOG #296, ADR 0142 Amendment B).

        An OIDC session's ``/ui/reauth`` page posts here. This stages a STEP-UP flow bound to the
        session and sends the browser to the IdP with ``max_age=0`` and ``prompt=login``, through
        the same navigating page as the sign-in start, never a 303. The IdP
        returns to the same ``/ui/oidc/callback``, which tells the two kinds of flow apart.

        Authenticated, unlike the sign-in legs, so it draws on the per-ACTOR ceremony budget that
        ``POST /ui/reauth`` uses rather than the sign-in budget. The same-origin assertion is first
        for the reason the sign-in start leg gives (ASVS 3.5.1): a foreign page must not be able to
        bounce a signed-in operator to the IdP.

        Disagreeing header lines whose first line that check accepts are refused after the
        session lookup and the confinement exits, as they ran before vault BACKLOG #3782, and
        before a continuation is claimed or a flow staged (PR 3569 hold).
        """
        assert_same_origin(request, after_audit=True)
        auth = get_auth(request)
        token = session_token(request)
        identity = await auth.identity_for_token(token) if auth is not None else None
        if auth is None or not token or identity is None:
            return login_redirect_response()  # the session ended; nothing to step up
        if identity.must_change_password:
            # Mirror require_ui's confinement (L4b), as both /ui/reauth handlers do.
            return RedirectResponse(await must_change_target(auth, token), status_code=303)
        form = dict(parse_qsl((await request.body()).decode("utf-8", "replace")))
        next_ = form.get("next", "")
        action = lookup_ui_action(next_)
        if action is None:
            # Never an arbitrary URL (anti open-redirect), exactly as GET /ui/reauth refuses one.
            return RedirectResponse("/ui", status_code=303)
        refuse_deferred_origin_conflict(request)
        # Vault BACKLOG #2764: an auto-retry action is staged as the flow's continuation only when
        # a step-up gate issued it to this session. Anything else still re-proves at the IdP, and
        # returns to the console with nothing run and no grant minted for the named action.
        # Vault BACKLOG #3241, added item 9: TAKEN now, before the await below, so a second start (or
        # a password re-auth) racing this one for the same issue mints nothing. Every exit that
        # stages no flow puts it back; a staged flow holds it until its callback resolves.
        claim = claim_continuation(action, token, next_)
        continues = claim.continues
        return_to = next_ if continues else reauth_landing(identity)
        client = client_ip(request)
        if not allow_reauth_attempt(auth, identity):  # per-ACTOR, not the sign-in budget
            claim.restore()
            return reauth_idp_response(
                deps,
                auth,
                next_,
                continues=continues,
                error=_TOO_MANY_ATTEMPTS,
                status_code=429,
            )
        public_origin = getattr(request.app.state, "public_origin", None)
        if not public_origin:
            # The redirect_uri comes from public_origin, never from the Host header.
            claim.restore()
            return reauth_idp_response(
                deps,
                auth,
                next_,
                continues=continues,
                error="Federated sign-in is unavailable: the console's public address is not set.",
                status_code=503,
            )
        try:
            flow_id, authorization_url = await auth.begin_oidc_step_up(
                token,
                return_to=return_to,
                purpose=action.action if continues else None,
                client=client,
                public_origin=public_origin,
            )
        except FlowCacheFullError:
            claim.restore()
            _log.warning(
                "federated flow cache is full; refusing step-up for %s",
                scrub_log_argument(client or "?"),
            )
            return reauth_idp_response(
                deps,
                auth,
                next_,
                continues=continues,
                error="Too many sign-ins in progress. Try again shortly.",
                status_code=429,
            )
        except FlowError:
            # Federation off, or a session the federated login did not mint. Neither falls back to
            # a password: GET /ui/reauth is where a non-OIDC session gets its own form.
            claim.restore()
            return RedirectResponse("/ui", status_code=303)
        except BaseException:
            claim.restore()
            raise
        # From here the single-use flow is the binding; the callback cannot read this session's
        # cookie. An auto-retry action's issue stays spent. An unlock page's issue is held for the
        # flow (owner ruling 2026-10-13, #3241 R3; vault BACKLOG #3241, added items 7 and 9): the
        # callback puts it back when the flow ends refused, so the retry the refusal page offers
        # continues only while the issue has not lapsed, and drops it on a success, so one issue
        # mints one grant.
        if action.unlock:
            hold_claim_for_flow(flow_id, claim)
        return _idp_hop(request, auth, flow_id, authorization_url, session=True)

    @app.get("/ui/oidc/callback")
    @public_route("the federated sign-in return; a session does not exist yet")
    async def ui_oidc_callback(
        request: Request,
        code: str | None = Query(None, max_length=4096),
        state: str | None = Query(None, max_length=512),
        error: str | None = Query(None, max_length=64),
    ) -> Response:
        # `error_description` is deliberately NOT accepted: it is free-form IdP/attacker text, and the
        # bounded lengths above let FastAPI reject an oversized query string before any handler runs.
        auth = get_auth(request)
        if auth is None or not auth.oidc_enabled:
            return RedirectResponse("/ui/login?e=oidc_unavailable", status_code=303)
        client = client_ip(request)
        flow_id = request.cookies.get(oidc_flow_cookie_name(request))
        # BACKLOG #3374: a STEP-UP return draws the per-ACTOR ceremony limiter, under the key
        # _step_up_return_key gives the user the flow names (see oidc_step_up_flow), so a flood on
        # the sign-in surface cannot refuse it. Every other caller, a forged or expired cookie
        # included, still draws the sign-in window.
        staged: OidcStepUpFlow | None = auth.oidc_step_up_flow(flow_id) if flow_id else None
        if staged is not None:
            if not auth.allow_reauth_attempt(_step_up_return_key(staged.user_id)):
                # A _log.warning, never an audit, as on the sign-in branch below. The flow consumed
                # nothing: a reload of this return retries it once the budget refills, if the IdP's
                # code still redeems, and the page's own button starts a fresh flow.
                _log.warning(
                    "federated step-up return rate limit exceeded for %s",
                    scrub_log_argument(client or "<unknown>"),
                )
                return _step_up_refusal(
                    deps, auth, staged.return_to, error=_TOO_MANY_ATTEMPTS, status_code=429
                )
        elif not auth.allow_login_attempt(client):
            # The limiter runs on BOTH legs (ADR 0142): the callback is equally unauthenticated.
            _log.warning(
                "federated callback rate limit exceeded for %s",
                scrub_log_argument(client or "<unknown>"),
            )
            return RedirectResponse("/ui/login?e=rate_limited", status_code=303)
        # Disagreeing lines are refused, after an audit row (BACKLOG #3782): the one their first
        # line earns, or one naming the disagreement where that line would have gone on.
        mode, conflicting = sign_in_fetch_mode(request)
        non_navigation = mode is not None and mode != "navigate"
        if non_navigation or conflicting is not None:
            reason = "non_navigation_fetch" if non_navigation else CONFLICTING_LINES_AUDIT_REASON
            # On a step-up return the row also draws that return's audit budget, kept per user
            # with a backstop across all users (BACKLOG #3965). Over it the refusal is the same and
            # is logged, not audited. A sign-in return was already charged to the sign-in window.
            # A disagreement row draws the budget a non-navigation row does: both are this
            # route's drive-by refusals, and both are auth.login_failed rows.
            if staged is None or auth.allow_step_up_return_audit(
                staged.user_id, client=client, reason="non_navigation_fetch"
            ):
                await auth.audit_oidc_reject(reason, client=client)
            else:
                _log.warning(
                    "federated step-up return refused (%s) for %s; its audit budget is spent, so "
                    "no row is written",
                    reason,
                    scrub_log_argument(client or "<unknown>"),
                )
        if conflicting is not None:
            raise conflicting
        if non_navigation:
            # Consumed nothing, so the cookie stays for the real IdP return (BACKLOG #3198).
            return _fail(request, "oidc_failed", keep_flow=True)
        # NOTE: no assert_same_origin here. Sec-Fetch-Site on this leg is legitimately "cross-site",
        # or "same-site" when the IdP is on the console's site; the middleware then demands
        # Sec-Fetch-User: ?1 (docs/BROWSER-SUPPORT.md, federated sign-in).

        if not flow_id:
            # AC-7: without the browser-binding cookie the request is refused even when state and
            # code are otherwise valid — server-side `state` alone would let whoever presents a valid
            # (state, code) pair have the session minted into THEIR browser.
            await auth.audit_oidc_reject("flow_binding_missing", client=client)
            return _fail(request, "flow_binding_missing")
        if staged is not None:
            # BACKLOG #296: the IdP is returning from a STEP-UP of a live session, not a sign-in.
            # The service pops the flow and re-checks its kind, so this branch only picks the leg.
            # Vault BACKLOG #3241, added items 7 and 9: the issue the start leg held for this flow
            # is pinned to it before the await, and a flow whose issue another re-auth took mints
            # no grant, so one issue mints at most one. An exception in the await loses the issue,
            # which costs only that continuation.
            claim, mint_grant = take_flow_claim(flow_id, staged.return_to)
            try:
                step_up = await (
                    auth.abandon_oidc_step_up(
                        flow_id,
                        # Checked before the flow is consumed, so a forged error= cannot cancel it.
                        state=state,
                        reason="idp_error" if error is not None else "malformed_callback",
                        client=client,
                    )
                    if error is not None or not code or not state
                    else auth.complete_oidc_step_up(
                        flow_id=flow_id,
                        state=state,
                        code=code,
                        client=client,
                        public_origin=getattr(request.app.state, "public_origin", "") or "",
                        mint_grant=mint_grant,
                    )
                )
            except BaseException:
                settle_flow_claim(flow_id, claim, consumed=None, minted=False)
                raise
            settle_flow_claim(
                flow_id,
                claim,
                consumed=step_up.flow_consumed,
                minted=step_up.elevation.token is not None,
            )
            return _step_up_landing(request, deps, auth, step_up)
        if error is not None or not code or not state:
            # The IdP reported a failure, or the callback is malformed. The service checks
            # `state` before it ends the flow (BACKLOG #3198), so a forged `error=` cannot cancel
            # a sign-in in flight. It audits a fixed slug, never the IdP's own string.
            consumed = await auth.abandon_oidc_login(
                flow_id,
                state=state,
                reason="idp_error" if error is not None else "malformed_callback",
                client=client,
            )
            return _fail(request, "oidc_failed", keep_flow=not consumed)

        # Typed so the seam discovery sees LoginOutcome, whose `flow_consumed` this route reads.
        outcome: LoginOutcome = await auth.complete_oidc_login(
            flow_id=flow_id,
            state=state,
            code=code,
            client=client,
            public_origin=getattr(request.app.state, "public_origin", "") or "",
        )
        alert_directory_administrator_granted(
            request.app.state, outcome, via="directory_sign_in_oidc"
        )
        if not outcome.ok or outcome.token is None:
            # complete_oidc_login already audited the closed-set reason; map it to an allow-listed
            # short code, defaulting to the generic one so an unrecognised slug is never reflected.
            return _fail(
                request,
                _REASON_TO_CODE.get(outcome.reason or "", "oidc_failed"),
                keep_flow=not outcome.flow_consumed,
            )
        resp = HTMLResponse(pages.oidc_landing(), status_code=200)
        set_session_cookie(resp, outcome.token, request=request)
        clear_oidc_flow_cookie(resp, request)
        return resp
