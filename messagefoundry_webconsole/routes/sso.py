# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""L5c (ADR 0068 §9): the browser Kerberos SSO challenge route — RFC 4559, Kerberos-only single-leg."""

from __future__ import annotations

import base64
import binascii
import logging

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse

from messagefoundry.api._ui_seam import UiDeps
from messagefoundry.api.security import (
    alert_directory_administrator_granted,
    authorization_header,
    client_ip,
    get_auth,
    public_route,
)

from .. import pages
from .._auth import (
    CONFLICTING_LINES_AUDIT_REASON,
    set_session_cookie,
    sign_in_fetch_mode,
    superseded_session_token,
)

_log = logging.getLogger(__name__)


def register(app: FastAPI, deps: UiDeps) -> None:
    """L5c (ADR 0068 §9): the browser Kerberos SSO challenge route — RFC 4559,
    Kerberos-only SINGLE-LEG, off by default ([auth].kerberos_enabled, experimental)."""

    @app.get("/ui/sso")
    @public_route("Kerberos sign-in itself; a session does not exist yet")
    async def ui_sso(request: Request) -> Response:
        auth = get_auth(request)
        if auth is None or not auth.kerberos_available:
            # Disabled/degraded: redirect WITHOUT auditing (review carve-out, ADR 0068 §9).
            # There is no rate limiter in front of this branch, so auditing a token-bearing
            # attempt here would be an unbounded unauthenticated DB-write amplifier — the
            # exact anti-flood invariant the JSON rate-limit path preserves. The attempt is
            # a no-op (SSO is off); its visibility is the operator-facing serve-time state.
            return RedirectResponse("/ui/login?e=sso_unavailable", status_code=303)
        header = authorization_header(request)  # 400 on a repeated header (BACKLOG #2454)
        if not header.startswith("Negotiate "):
            # The RFC 4559 challenge leg — deliberately NOT rate-limited: every
            # unauthenticated SSO navigation produces one 401 before the browser attaches
            # its token; throttling it would self-lock normal traffic (ADR 0068 §9). The
            # HTML body keeps a browser without SSO configured from dead-ending.
            return HTMLResponse(
                pages.sso_challenge(),
                status_code=401,
                headers={"WWW-Authenticate": "Negotiate"},
            )
        # Token-bearing leg. The rate limiter runs FIRST (review fix, ADR 0068 §9): it
        # bounds EVERY downstream audit write to the limiter's rate, so an attacker looping
        # token requests can't amplify into unbounded audit_log growth. The rate-limit
        # reject itself is a _log.warning (NOT an audit) — parity with the JSON
        # _rate_limited path's anti-flood posture — so exhaustion writes zero DB rows.
        client = client_ip(request)
        if not auth.allow_login_attempt(client):
            _log.warning("SSO rate limit exceeded for %s", client or "<unknown>")
            return RedirectResponse("/ui/login?e=rate_limited", status_code=303)
        # Cross-site hygiene — an audited SSO reject (AUTH-K-AUDIT), now behind the limiter
        # so the audit is bounded: a non-navigation fetch is drive-by ambient-auth probing.
        # A cross-site TOP-LEVEL navigation is allowed (intranet links keep working; the
        # residual harm of a forced navigation is self-login only — server-minted token, no
        # fixation, ADR 0068 §9 threat model).
        # Disagreeing lines are refused, after an audit row (BACKLOG #3782): the one their first
        # line earns, or one naming the disagreement where that line would have signed in.
        mode, conflicting = sign_in_fetch_mode(request)
        non_navigation = mode is not None and mode != "navigate"
        if non_navigation:
            await auth.audit_kerberos_reject("non_navigation_fetch", client=client)
        if conflicting is not None:
            if not non_navigation:
                await auth.audit_kerberos_reject(CONFLICTING_LINES_AUDIT_REASON, client=client)
            raise conflicting
        if non_navigation:
            return RedirectResponse("/ui/login?e=sso_failed", status_code=303)
        try:
            token_bytes = base64.b64decode(header[len("Negotiate ") :], validate=True)
        except (binascii.Error, ValueError):
            await auth.audit_kerberos_reject("malformed_token", client=client)
            return RedirectResponse("/ui/login?e=sso_failed", status_code=303)
        # NO STEP-UP WINDOW AT BIRTH: the SSO proof is AMBIENT, so the first window-gated action
        # asks for a step-up at /ui/reauth (a live directory re-bind), unless the holder has already
        # proved a TOTP or recovery code at /ui/mfa, which stamps the window. An action-bound route
        # still asks while [auth].require_action_step_up is on, as docs/SECURITY.md's step-up
        # section records. This
        # route used to pass seed_reauth=False itself while POST /auth/negotiate took the seeding
        # default; the engine now decides it for every directory login and takes no such argument
        # (BACKLOG #1144, step 5). ONE session per navigation into this route (the resync side
        # effect fires here, never per page).
        #
        # ASVS 7.2.4: ``supersedes`` ends the session this browser presented, as /ui/login does, once
        # the ticket is accepted. RESIDUAL: a cross-site link into this route (an intranet portal)
        # withholds the Strict cookie, so there is nothing to read and nothing is ended -- yet the
        # Set-Cookie below still replaces that cookie, leaving the prior session valid until it
        # expires. Only a same-site hop in front of this leg could close that, as the federated
        # leg's start page does for OIDC. A same-site navigation, such as the login page's own link,
        # carries the cookie and is covered.
        outcome = await auth.authenticate_kerberos(
            token_bytes,
            client=client,
            # Bounded, as /ui/login bounds it and the engine does again (BACKLOG #5397 added item 2).
            supersedes=superseded_session_token(request),
        )
        alert_directory_administrator_granted(
            request.app.state, outcome, via="directory_sign_in_sso"
        )
        if not outcome.ok or outcome.token is None:
            # authenticate_kerberos audited the reject. NEVER a second 401 — no challenge
            # loops (Kerberos-only single-leg is a hard line; an NTLM NegTokenInit from an
            # IP-hosted/SPN-less URL, an expired ticket, or an unknown principal all land
            # here). The single-leg helper deliberately discards the acceptor's out_token —
            # no mutual-auth response header (SECURITY.md's "no mutual authentication"; ADR
            # 0068 §9 records this as the current posture).
            return RedirectResponse("/ui/login?e=sso_failed", status_code=303)
        resp = RedirectResponse("/ui", status_code=303)
        set_session_cookie(resp, outcome.token, request=request)
        return resp
