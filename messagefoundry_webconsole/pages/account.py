# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Auth/session/account page builders for the /ui ops dashboard (ADR 0065): sign-in, step-up
re-auth, and the L4b self-service account pages (change password, TOTP MFA lifecycle).

The account pages carry the normal chrome. A page that drops the full nav for focus/confinement
renders ``nav=minimal_nav()``: the wordmark plus, by default, the same one-click POST Sign-out form
(ASVS 7.4.4) and the session watchdog. ``minimal_nav`` does not read the request. A page that may be served
either way, at least the OIDC "leaving this site" page and the IdP hop, passes
``minimal_nav(session=...)`` with what its route found, because the watchdog on a page with no
session sends the browser to the login page. The sign-in entry pages, at least sign-in and the
Windows-SSO challenge, are bare, ``nav=Markup("")``. Every dynamic value is placed through the
escaping element builders in :mod:`.._html`. Secrets are handled once: a password is only ever an
``<input type=password>`` (never echoed back), and the TOTP secret / recovery codes render exactly
once on their dedicated pages.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from messagefoundry.api.auth_models import CurrentUser, MfaStatusResponse

from .._html import Markup, el, minimal_nav, page, register_nav, wordmark
from ._common import _deadline_passed, _deadline_stamp

__all__ = [
    "account_page",
    "idp_handoff",
    "leaving_site",
    "login",
    "oidc_landing",
    "mfa_confirm_page",
    "mfa_enroll_page",
    "mfa_gate",
    "mfa_recovery_page",
    "notify_address_page",
    "password_page",
    "reauth",
    "reauth_continue",
    "reauth_nothing_ran",
    "reauth_open_first",
    "reauth_idp",
    "sessions_page",
    "sso_challenge",
    "webauthn_enroll_page",
]


def _when(ts: object) -> str:
    if not isinstance(ts, (int, float)):
        return "—"
    return datetime.fromtimestamp(float(ts), UTC).strftime("%Y-%m-%d %H:%MZ")


def login(
    error: str | None = None,
    *,
    sso_enabled: bool = False,
    oidc_enabled: bool = False,
    passkey_enabled: bool = False,
) -> Markup:
    """The sign-in form. Same-origin POST to /ui/login (form-action 'self').

    ``passkey_enabled`` adds the combined passkey sign-in (ADR 0197 Amendment A, wave 2): a button
    that runs the usernameless ceremony and submits the form with the assertion beside the
    password. Shown to every caller, so its presence says nothing about an account.

    Local credentials only. The AD provider selector was removed with the simple-bind login pathway
    it drove (BACKLOG #1137); ``sso_enabled`` / ``oidc_enabled`` are the surviving directory routes
    and render their own affordances."""
    notes = {
        "must_change": "Password change required — sign in to rotate it.",
        "bad": "Invalid credentials.",
        "loggedout": "Signed out.",
        # ASVS 14.3.1 — the client session watchdog's landing code: it blanks the page and navigates
        # here when the server has ended the session (or can no longer confirm it), so the operator
        # gets a reason instead of an unexplained login form.
        "expired": "Your session ended — sign in again.",
        "pwchanged": "Password changed — sign in with the new password.",
        # BACKLOG #3401: an AD map or custom-role save that reached the caller's own account ended
        # its sessions, this one included, so the change applies to the caller at once too.
        "own_sessions_ended": "Saved. The change ended your own sessions, so sign in again.",
        # L5c (ADR 0068 §9) — allow-listed SSO outcome codes, never reflected text.
        # No remedy is named beyond "another way": a directory account has no password form, and
        # one bound to a federated identity signs in through its identity provider.
        "sso_failed": "Windows SSO sign-in failed — sign in another way, or ask an administrator.",
        "sso_unavailable": "Windows SSO is not available on this server.",
        "rate_limited": "Too many attempts — wait a moment and try again.",
        # ADR 0142 — allow-listed FEDERATED outcome codes. The IdP's own `error` /
        # `error_description` are never reflected: they are attacker/IdP-controlled text, and echoing
        # them would put it in the URL, the referrer chain, and every proxy log.
        "oidc_failed": "Federated sign-in failed — sign in with a password instead.",
        "oidc_unavailable": "Federated sign-in is not available on this server.",
        "flow_binding_missing": (
            "Your sign-in session expired or did not return to this browser — start again."
        ),
        "sso_mfa_required": (
            "Your identity provider did not confirm multi-factor authentication for this sign-in."
        ),
        # BACKLOG #1143 (ADR 0184 AC-4): the IdP identity is not bound to an account yet.
        "oidc_not_linked": (
            "Your identity provider sign-in is not linked to an account yet."
            " Ask an administrator to link it."
        ),
    }
    banner = el("p", notes.get(error or "", ""), class_="banner") if error else Markup("")
    # NO PROVIDER SELECTOR. The directory simple-bind login pathway is retired (BACKLOG #1137,
    # owner ruling 2026-08-22) -- the engine refuses a directory password, so an "Active Directory"
    # option here could only ever produce a refusal. A sign-in form that cannot succeed is worse
    # than one that is absent: it tells the operator a route exists and then denies it.
    #
    # AD users sign in through Windows SSO or OIDC, which have their own affordances below and are
    # unaffected. The POST handler's provider allow-list is deliberately NOT narrowed in the same
    # change, so the ENGINE stays the single point that refuses -- two refusal points would drift.
    form = el(
        "form",
        el(
            "label",
            "Username",
            el("input", name="username", autofocus=True, autocomplete="username"),
        ),
        el(
            "label",
            "Password",
            el("input", name="password", type="password", autocomplete="current-password"),
        ),
        # ADR 0197 (BACKLOG #1131): the COMBINED sign-in. Shown to every caller on every sign-in, so
        # its presence says nothing about an account, and an owner whose sign-in is locked by someone
        # else's wrong passwords does not have to know to look for it. Optional: left blank, the
        # sign-in asks for the code on the next page as before.
        el(
            "label",
            "Authenticator code (optional)",
            el(
                "input",
                name="totp_code",
                autocomplete="one-time-code",
                inputmode="numeric",
                maxlength="6",
            ),
        ),
        el("button", "Sign in", type="submit"),
        *(
            (
                el("input", type="hidden", name="passkey_assertion", value=""),
                el(
                    "button",
                    "Sign in with password and passkey",
                    type="button",
                    data_mf_passkey_sign_in="/ui/login/passkey",
                ),
                el("p", "", class_="muted", data_mf_webauthn_status=""),
            )
            if passkey_enabled
            else ()
        ),
        method="post",
        action="/ui/login",
        class_="login",
    )
    sso = (
        el("p", el("a", "Sign in with Windows (SSO)", href="/ui/sso"), class_="muted")
        if sso_enabled
        else Markup("")
    )
    federated = (
        el("p", el("a", "Sign in with your organization", href="/ui/oidc/start"), class_="muted")
        if oidc_enabled
        else Markup("")
    )
    body = el("div", el("h1", wordmark(tm=True)), banner, form, sso, federated, class_="card")
    # A bare page (no nav) for the unauthenticated login screen.
    return page("Sign in", body, nav=Markup(""))


def oidc_landing(target: str = "/ui") -> Markup:
    """The same-site landing hop after a successful federated sign-in (ADR 0142).

    Returned as **200 HTML with a meta refresh**, deliberately NOT a 303. The session cookie is
    ``SameSite=Strict``; a 303 issued in response to the IdP's cross-site redirect would leave the
    browser's follow-up request to ``/ui`` still cross-site-initiated, so the Strict cookie would be
    withheld and the operator would land back on the login page despite a successful login. Bouncing
    through a document served from OUR origin makes the next navigation same-site, so the cookie is
    unambiguously sent.

    The navigation needs no JavaScript, so it asks for no ``script-src`` relaxation under the strict
    ``/ui`` CSP. The visible link is the fallback for a browser with meta refresh disabled.

    ``target`` is ``/ui`` after a sign-in. After a federated step-up (BACKLOG #296) it is the GET
    admin form the step-up unlocked, which the caller has ALREADY validated as a registered /ui
    action. This page never takes a URL from the request.
    """
    body = _hop_card("Signed in — continuing to the console…", target)
    return page("Signing in", body, nav=minimal_nav(), head_extra=_meta_refresh(target))


def _hop_card(message: str, target: str) -> Markup:
    """The body of a navigating hop: its message, and a visible link for a browser with meta
    refresh disabled."""
    return el(
        "div",
        el("h1", wordmark(tm=True)),
        el("p", message),
        el("p", el("a", "Continue", href=target), class_="muted"),
        class_="card",
    )


def _meta_refresh(target: str) -> Markup:
    """The ``<head>`` element of a navigating hop. ``el`` escapes the attribute, so a ``&`` or a
    quote in ``target`` cannot end it early."""
    return el("meta", **{"http-equiv": "refresh", "content": f"0;url={target}"})


def idp_handoff(authorization_url: str, *, session: bool) -> Markup:
    """The hop from a federated START leg to the IdP. ``POST /ui/oidc/start`` and
    ``POST /ui/reauth/oidc`` answer with it, and so does ``GET /ui/oidc/start`` when it skips its
    interstitial and runs the sign-in POST leg itself.

    Returned as **200 HTML with a meta refresh**, deliberately NOT a 303, for a reason unlike
    :func:`oidc_landing`'s. The two POST legs are form submissions, and the ``/ui`` CSP carries
    ``form-action 'self'``. Chromium checks ``form-action`` again on each redirect that follows a
    form submission, so a 303 to the IdP's origin is blocked and the browser never leaves the page
    (measured in headless Edge 157 against the real ``POST /ui/oidc/start``). A meta refresh is a
    navigation from this document, not a form submission, so ``form-action`` does not govern it,
    and the CSP needs no IdP origin. The GET that runs the POST leg gets the same page: a 303
    would work there, but one leg with one answer is simpler to hold.

    ``session`` is whether the request carries a live session, and goes to
    :func:`.._html.minimal_nav`. With one, as on the step-up leg, the page keeps its sign-out control
    (ASVS 7.4.4) and the watchdog. Without one, as on a first sign-in, it carries neither: the
    watchdog's first probe would send the browser to the login page, racing this page's own
    navigation to the IdP.

    ``authorization_url`` comes from the engine's flow state, built from configuration, never from
    the request.
    """
    body = _hop_card("Continuing to your organization's sign-in provider.", authorization_url)
    return page(
        "Signing in",
        body,
        nav=minimal_nav(session=session),
        head_extra=_meta_refresh(authorization_url),
    )


def leaving_site(
    *,
    destination_host: str,
    continue_action: str,
    idn_disguised: bool = False,
    cancel_href: str = "/ui/login",
    purpose: str = "",
    session: bool,
) -> Markup:
    """The ASVS 3.7.3 interstitial: you are leaving, here is where to, and you may cancel.

    **The destination URL is deliberately NOT a parameter of this page.** Only the host is passed, for
    display. The actual URL lives in server-side flow state and is looked up by the POST handler — if
    the page carried the target, the interstitial would itself be an open redirect, which is strictly
    worse than having no interstitial at all.

    **``destination_host`` must already be punycode/ASCII** (see ``_external.display_host``). Showing
    the decoded Unicode would show the operator a host that is not the one the browser resolves, which
    makes this page actively misleading rather than merely useless. ``idn_disguised`` surfaces the
    case where the two differ, because a homograph is invisible by construction and cannot be left to
    the reader to spot.

    Continue is a **form POST**, not a link. Two reasons: the POST target carries no URL so it cannot
    be pointed anywhere else, and it puts the navigation behind the console's existing same-origin /
    ``Sec-Fetch-Site`` check — which also closes the pre-existing hole where any external page could
    start a federated sign-in just by linking to the start leg.

    Continue and Cancel need no JavaScript, so the page asks for no ``script-src`` relaxation.
    """
    warn = (
        el(
            "p",
            el("strong", "This address uses non-ASCII characters."),
            " It is shown above in its encoded form, which is what your browser will actually look "
            "up. A name that looks familiar may not be the site you expect.",
            class_="warn",
        )
        if idn_disguised
        else Markup("")
    )
    reason = el("p", purpose, class_="muted") if purpose else Markup("")
    body = el(
        "div",
        el("h1", wordmark(tm=True)),
        el("p", el("strong", "You are leaving this site.")),
        reason,
        el("p", "You will be taken to:"),
        el("p", el("code", destination_host)),
        warn,
        el(
            "form",
            el("button", "Continue", type="submit"),
            method="post",
            action=continue_action,
            class_="login",
        ),
        el("p", el("a", "Cancel", href=cancel_href), class_="muted"),
        class_="card",
    )
    # ASVS 7.4.4: `nav=Markup("")` would suppress the shared chrome AND its sign-out control,
    # stranding a signed-in operator on a page with no way out. The first version of this page used
    # the bare Markup("") and was wrong. But this page is also served to a browser with no session,
    # the federated sign-in's first step, and there the session watchdog that minimal_nav carries
    # would send the browser to the login page before Continue could be clicked. So the route says
    # which: `session` is whether its request carries a live session.
    return page("Leaving this site", body, nav=minimal_nav(session=session))


def sso_challenge() -> Markup:
    """The HTML body of the RFC 4559 401 challenge (L5c, ADR 0068 §9): a browser configured for
    Windows SSO retries the request with its Negotiate token and never renders this; one that
    isn't gets a legible path back to the password form instead of a bare 401."""
    body = el(
        "div",
        el("h1", "Windows SSO"),
        el(
            "p",
            "Your browser did not present a Windows SSO token. SSO needs a domain-joined "
            "machine and this site allow-listed for integrated authentication.",
            class_="muted",
        ),
        el("p", el("a", "Sign in with a password instead", href="/ui/login"), class_="muted"),
        class_="card",
    )
    return page("Windows SSO", body, nav=Markup(""))


def _reauth_purpose(label: str, *, continues: bool, refused_return: bool = False) -> Markup:
    """What a step-up page says it is confirming (vault BACKLOG #2764).

    It names the action, so the operator typing the password can check it. When ``continues`` is
    False the page warns that the action will not run after the confirmation, rather than letting
    the operator believe it ran.

    ``refused_return`` marks the page a refused federated step-up renders toward an action, at its
    start or at its IdP return (vault BACKLOG #8161 item 34). There ``continues`` False is a
    reading the page cannot keep: a return of a flow holding the issue may still be in its callback
    and give the issue back, or a gate may issue the action again, and the retry then continues.
    So that page says neither where the request came from, nor whether it is still open, nor that
    nothing will run: only that the console may not continue, and to start the action again from
    the console if it does not."""
    named = el("p", "Confirm it's you to: ", el("strong", label), class_="muted")
    if continues:
        return named
    warning = el(
        "p",
        (
            "The console may not continue to this action after you confirm. If it doesn't, start"
            " it again from the console."
            if refused_return
            else "This confirmation was not started by an action in this session, so nothing will"
            " run after you confirm. You will return to the console and can start the action"
            " yourself."
        ),
        class_="banner",
    )
    return Markup(named + warning)  # both halves came from el(), so both are already escaped


def reauth(
    next_path: str,
    *,
    label: str,
    continues: bool,
    mfa_needed: bool,
    error: str | None = None,
    webauthn_options: str | None = None,
    webauthn_notice: str | None = None,
) -> Markup:
    """The step-up re-authentication form for a sensitive action (replay). POSTs to /ui/reauth.

    Shows a password field always, plus a TOTP field when the session's second factor isn't
    satisfied — and, additively (ADR 0068 decision 1(b)), a passkey button when the user has
    WebAuthn credentials: ``webauthn_options`` carries the staged assertion-options JSON in a
    ``data-*`` hook for app.js (``navigator.credentials.get`` → POST /ui/reauth/webauthn — the
    assertion satisfies the MFA leg; the password below still completes the step-up).
    ``webauthn_notice`` is the legible fail-closed copy (extra absent / public_origin unset) — a
    dead-end message, never a redirect loop. ``next_path`` (a validated /ui action) rides in a
    hidden field so a successful re-auth can auto-retry it -- when the console issued it to this
    session, which ``continues`` reports; ``label`` names the action (vault BACKLOG #2764).
    """
    banner = el("p", error, class_="banner") if error else Markup("")
    passkey: Markup
    if webauthn_options is not None:
        passkey = el(
            "div",
            el(
                "button",
                "Use passkey",
                type="button",
                data_mf_webauthn_get=webauthn_options,
            ),
            el("p", "", class_="muted", data_mf_webauthn_status=True),
            class_="ctl",
        )
    elif webauthn_notice:
        passkey = el("p", webauthn_notice, class_="muted")
    else:
        passkey = Markup("")
    fields: list[object] = [
        el(
            "label",
            "Password",
            el("input", name="password", type="password", autocomplete="current-password"),
        )
    ]
    if mfa_needed:
        fields.append(
            el(
                "label",
                "Authenticator code",
                el("input", name="code", inputmode="numeric", autocomplete="one-time-code"),
            )
        )
    form = el(
        "form",
        el("input", type="hidden", name="next", value=next_path),
        *fields,
        el("button", "Verify", type="submit"),
        method="post",
        action="/ui/reauth",
        class_="login",
    )
    body = el(
        "div",
        el("h1", "Confirm it's you"),
        _reauth_purpose(label, continues=continues),
        banner,
        passkey,
        form,
        class_="card",
    )
    return page("Confirm", body, nav=minimal_nav())


def reauth_idp(
    next_path: str,
    *,
    label: str,
    continues: bool,
    destination_host: str | None,
    available: bool = True,
    error: str | None = None,
    refused_return: bool = False,
) -> Markup:
    """The step-up page for a session the federated login minted (BACKLOG #296, ADR 0142 Amendment B).

    It has NO password field, and that is the control rather than a simplification: such a session
    steps up at the identity provider, never by a password. Continue is a same-origin form POST to
    ``/ui/reauth/oidc``, which stages the flow and sends the browser to the IdP with ``max_age=0``
    and ``prompt=login``. Like :func:`leaving_site`, the page names the destination HOST only and
    never carries the URL, so it cannot be pointed anywhere else (ASVS 3.7.3).

    ``available`` is False when federated sign-in is off in this engine's configuration. The page
    then says so and offers no form, because a password is still not an acceptable substitute.
    ``refused_return`` is :func:`_reauth_purpose`'s.
    """
    banner = el("p", error, class_="banner") if error else Markup("")
    where: Markup = Markup("")
    form: Markup = Markup("")
    if available:
        lead = el(
            "p",
            "You signed in through your organization's identity provider, so it confirms this"
            " action too. It will ask you to sign in again.",
            class_="muted",
        )
        if destination_host:
            where = el("p", "You will be taken to: ", el("code", destination_host), class_="muted")
        form = el(
            "form",
            el("input", type="hidden", name="next", value=next_path),
            el("button", "Continue to your sign-in provider", type="submit"),
            method="post",
            action="/ui/reauth/oidc",
            class_="login",
        )
    else:
        lead = el(
            "p",
            "You signed in through your organization's identity provider, and federated sign-in is"
            " not available right now. Sign out and sign in again to continue.",
            class_="muted",
        )
    body = el(
        "div",
        el("h1", "Confirm it's you"),
        _reauth_purpose(label, continues=continues, refused_return=refused_return),
        lead,
        banner,
        where,
        form,
        class_="card",
    )
    return page("Confirm", body, nav=minimal_nav())


def mfa_gate(
    *,
    totp_enrolled: bool,
    error: str | None = None,
    webauthn_options: str | None = None,
    webauthn_notice: str | None = None,
    credential_expires_at: float | None = None,
) -> Markup:
    """The ASVS 6.3.3 second-factor page a MFA-pending browser session is confined to. POSTs /ui/mfa.

    Distinct from :func:`reauth`, which confirms a *sensitive action* and therefore always asks for
    the password. This page completes SIGN-IN: the password was proven seconds ago, so asking for it
    again would be noise. Only the second factor is collected.

    Rendered on ``minimal_nav`` for the same reason the reauth page is — the app nav's status poll is
    gated, so a full nav here would fire a request the pending session is not allowed to make.

    Splits by factor exactly like :func:`reauth` (ADR 0068 decision 1(b)): the code field renders iff
    TOTP is enrolled, the passkey button iff WebAuthn is. A user with only a passkey never sees an
    unanswerable code box, and a user with only TOTP never sees a button they cannot use.

    BACKLOG #2009 (ASVS 6.4.5): the holder of an admin-issued credential who has a second factor
    lands HERE first, before :func:`password_page`. So this page states the same deadline, from the
    same ``credential_expires_at``. ``None`` states nothing: no temporary credential, or no deadline.
    A deadline already passed is stated as passed (BACKLOG #2298).
    """
    banner = el("p", error, class_="banner") if error else Markup("")
    when = None if credential_expires_at is None else _deadline_stamp(credential_expires_at)
    deadline: Markup
    if credential_expires_at is None or when is None:
        deadline = Markup("")
    elif _deadline_passed(credential_expires_at):
        deadline = el(
            "p",
            f"Your temporary password stopped working at {when}. Ask an administrator to reset it.",
            class_="muted",
        )
    else:
        deadline = el(
            "p",
            "After this step you must change your temporary password. "
            f"It stops working at {when}. After that, ask an administrator to reset it.",
            class_="muted",
        )
    passkey: Markup
    if webauthn_options is not None:
        passkey = el(
            "div",
            el(
                "button",
                "Use passkey",
                type="button",
                data_mf_webauthn_get=webauthn_options,
                # Tells app.js this assertion COMPLETES sign-in and should navigate, rather than
                # unlocking a password field as it does on the reauth page (where the password is
                # still owed). Without it a passkey-only user verifies and then sits on a dead page.
                data_mf_webauthn_done="/ui",
            ),
            el("p", "", class_="muted", data_mf_webauthn_status=True),
            class_="ctl",
        )
    elif webauthn_notice:
        passkey = el("p", webauthn_notice, class_="muted")
    else:
        passkey = Markup("")
    fields: list[object] = []
    if totp_enrolled:
        fields.append(
            el(
                "label",
                "Authenticator code",
                # No `value=`: never echo a submitted code back into the form. A TOTP or recovery
                # code is a bearer credential, and a re-render is exactly where one leaks.
                el("input", name="code", inputmode="numeric", autocomplete="one-time-code"),
            )
        )
        fields.append(el("button", "Verify", type="submit"))
    form = (
        el("form", *fields, method="post", action="/ui/mfa", class_="login")
        if fields
        else Markup("")
    )
    body = el(
        "div",
        el("h1", "Second factor required"),
        el(
            "p",
            "Your account requires a second factor. Confirm it to continue.",
            class_="muted",
        ),
        deadline,
        banner,
        passkey,
        form,
        class_="card",
    )
    return page("Second factor", body, nav=minimal_nav())


def reauth_nothing_ran(label: str, landing: str) -> Markup:
    """After a successful step-up whose action this session was NOT issued (vault BACKLOG #2764):
    the confirmation counted, the action did not run, and the page says so in as many words.

    A bare redirect to the console would read as the action done to an operator whose issued entry
    lapsed while they found their authenticator. ``landing`` is a fixed console page, never input.
    """
    body = el(
        "div",
        el("h1", "Verified"),
        el("p", "Nothing ran: ", el("strong", label), class_="muted"),
        el(
            "p",
            "Your sign-in is confirmed, but this action was not started from this session, or its"
            " confirmation expired. Start it again from the console if you meant to.",
        ),
        el("p", el("a", "Return to the console", href=landing)),
        class_="card",
    )
    return page("Verified", body, nav=minimal_nav())


def reauth_open_first(next_path: str, label: str) -> Markup:
    """``GET /ui/reauth`` toward an action-bound unlock page a re-auth here would not continue to
    (vault BACKLOG #3241, added item 2): a link to the page instead of a password form. That is at
    least a page this session was not issued, one whose issue lapsed, or one whose issue a
    federated return in its callback holds (vault BACKLOG #8161 item 36), so the page states no
    reason.

    A typed, bookmarked or emailed link to such a page arrives with ``Sec-Fetch-Site: none``, which
    issues nothing (owner ruling 2026-10-13, #3241 R3), so a password typed here would mint no
    grant and the page would ask again: two re-auths. Opening the page from this console page is a
    same-origin navigation, whose refusal issues it, so the operator re-authenticates once. Nothing
    has run and nothing is minted here. ``next_path`` has already been validated as a registered
    unlock page, never an arbitrary URL."""
    body = el(
        "div",
        el("h1", "Open this page from the console"),
        el("p", "Next: ", el("strong", label), class_="muted"),
        el("p", "Open it from here, then confirm it's you. Nothing has run."),
        el("p", el("a", f"Open: {label}", href=next_path, class_="btn-link")),
        class_="card",
    )
    return page("Confirm it's you", body, nav=minimal_nav())


def reauth_continue(next_path: str, label: str) -> Markup:
    """After a successful step-up, auto-POST the pending action (``next_path``) via app.js.

    ``next_path`` has already been validated as a registered auto-retry action AND as one the console
    issued to this session, consumed on the way here (vault BACKLOG #2764); ``label`` names it. If
    JavaScript is off, the user clicks Continue (graceful degradation); the POST is same-origin so the
    CSRF check passes.
    """
    form = el(
        "form",
        el("button", "Continue: ", label, type="submit"),
        method="post",
        action=next_path,
        data_autosubmit=True,
        class_="login",
    )
    body = el(
        "div",
        el("h1", "Verified"),
        el("p", "Continuing: ", el("strong", label), class_="muted"),
        form,
        class_="card",
    )
    return page("Verified", body, nav=minimal_nav())


# --- L4b: self-service account pages (change password + TOTP MFA lifecycle) ------------------------


def _revoke_others_form(label: str) -> Markup:
    """The one form that signs out every session but this one; the revoke keeps the current session
    only when it re-stamps it, and otherwise ends it too (docs/SECURITY.md, *Limits of the session
    sweep*)."""
    return el(
        "form",
        el("button", label, type="submit"),
        method="post",
        action="/ui/account/sessions/revoke-others",
        class_="ctl",
    )


def _session_offer(others: int) -> Markup:
    """The offer to end the caller's other sessions after a factor change (BACKLOG #1147, ASVS 7.4.3).

    ``others`` is how many sessions the revoke would end: every other session of the caller not yet
    signed out, one that has gone idle included (BACKLOG #3393), as read after the factor change.
    At least a sign-in, the reaper or another revoke before the click can still move it. The form
    posts to the same route as the sessions page's *Sign out everywhere else*, which keeps the
    current session only when the revoke re-stamps it. That route asks for a fresh re-proof, bound
    to the action, and then runs (ASVS 7.5.2). Declining is doing nothing: no session ends unless
    the caller asks."""
    if not others:
        return Markup("")  # nothing to end, as on the sessions page
    return el(
        "div",
        el("h2", "Your other sessions"),
        el(
            "p",
            f"You changed how you sign in. You have {others} other session(s) not yet signed "
            "out. If you made this change because a device or a code may be in the wrong hands, "
            "sign them out now. This session stays signed in.",
        ),
        _revoke_others_form(f"Sign out my other sessions ({others})"),
        el(
            "p",
            "You will be asked to prove it is you first. To keep them signed in, do nothing.",
            class_="muted",
        ),
        class_="card",
    )


def account_page(
    me: CurrentUser,
    mfa: MfaStatusResponse,
    *,
    notice: str | None = None,
    error: str | None = None,
    passkeys: Sequence[Mapping[str, object]] | None = None,
    webauthn_notice: str | None = None,
    session_offer: int | None = None,
    factor_owed: bool = False,
) -> Markup:
    """The signed-in user's account overview: identity, password rotation, and MFA posture/actions.

    ``passkeys`` (ADR 0068): plain row mappings built by the route (label / created_at /
    last_used_at / backed_up / usable / credential_id_hash) — this module never touches the store.
    ``webauthn_notice`` renders the fail-closed copy in place of the Add-a-passkey form (extra
    absent / public_origin unset). ``session_offer`` is the count of the caller's other sessions,
    given only on the one view a factor change earned (BACKLOG #1147); ``None`` or 0 renders none.
    ``factor_owed`` decides the "REQUIRES MFA" line, read only when TOTP is off: the account rule
    (``mfa.required``) OR this session (``not mfa_satisfied``) owes a factor. The route computes it
    because the session half is not in ``mfa`` (BACKLOG #3116)."""
    banner = el("p", error, class_="banner") if error else Markup("")
    note = el("p", notice, class_="muted") if notice else Markup("")
    offer = _session_offer(session_offer or 0)
    is_ad = me.auth_provider == "ad"
    ident = el(
        "div",
        el("h2", "Identity"),
        el("p", f"Signed in as {me.username} ({me.auth_provider})", class_="muted"),
        el("p", "Roles: " + (", ".join(me.roles) or "(none)"), class_="muted"),
        class_="card",
    )
    # Only the password card is directory-gated: an engine password is the one credential a directory
    # account does not have. The MFA and passkey cards are not (BACKLOG #1144) — hiding them would
    # strand the users the Kerberos leg's minimum-strength mint now confines.
    pw_section = (
        el("p", "AD passwords are managed in Active Directory.", class_="muted")
        if is_ad
        else el("p", el("a", "Change password", href="/ui/account/password"))
    )
    if mfa.enabled:
        status_line = el(
            "p",
            f"Enabled — {mfa.recovery_codes_remaining} recovery code(s) remaining.",
            class_="muted",
        )
        action = el(
            "form",
            el("button", "Disable MFA", type="submit"),
            method="post",
            action="/ui/account/mfa/disable",
            class_="ctl",
        )
    else:
        status_line = el(
            "p",
            "Not enrolled." + (" This account REQUIRES MFA — enroll now." if factor_owed else ""),
            class_="muted",
        )
        if mfa.enrolment_code_required and not mfa.webauthn_enrolled:
            # ADR 0207 section 8: the deliberate onboarding step, said where the person meets it.
            status_line = Markup(
                Markup(status_line) + el("p", ENROLMENT_CODE_NOTICE, class_="banner")
            )
        action = el(
            "form",
            el("button", "Enroll an authenticator", type="submit"),
            method="post",
            action="/ui/account/mfa/enroll",
            class_="ctl",
        )
    mfa_section = Markup(status_line + action)
    passkey_card = _passkey_card(mfa, passkeys or (), webauthn_notice)
    # Active-session management is self-service for EVERY account (local + AD), as MFA now is.
    sessions_card = el(
        "div",
        el("h2", "Active sessions"),
        el("p", el("a", "Manage active sessions", href="/ui/account/sessions")),
        class_="card",
    )
    return page(
        "My account",
        el("h1", "My account"),
        note,
        banner,
        offer,
        ident,
        el("div", el("h2", "Password"), pw_section, class_="card"),
        el("div", el("h2", "Multi-factor authentication"), mfa_section, class_="card"),
        passkey_card,
        sessions_card,
        active="account",
    )


def sessions_page(sessions: Sequence[Mapping[str, object]], *, notice: str | None = None) -> Markup:
    """The self-service active-session inventory (L6b — the desktop `console/sessions.py` twin):
    every live session for the caller with its own **Revoke**, plus **Sign out everywhere else**.

    ``sessions`` are plain row mappings built by the route (id / created_at / last_used_at /
    expires_at / client / current) — this module never touches the store.

    **Revoking one's OWN sessions is step-up gated** (ASVS 7.5.2, BACKLOG #1149): both terminate
    POSTs take ``require_ui_reauth_only_action(STEP_UP_ACTION_SESSION_TERMINATE)``, so, except
    under ``[auth].require_action_step_up = false`` (docs/CONFIGURATION.md, that row), the cookie
    alone does not carry them — ``/ui/reauth`` mints a single-use grant bound to that action and each
    terminate consumes one. It is the password-only family, but no pending session passes it: an
    operator who HAS a factor proves it first (BACKLOG #1951), and one with no factor under
    ``require_mfa`` is sent to enrol first (BACKLOG #1149).

    *This docstring previously said "no step-up", which stopped being true when that gate landed.
    A stale absence claim beside a control is worse than silence: it reads as a licence to remove
    the gate for consistency.*

    The current session shows no Revoke button (use the header Sign out to end it) so the list can't
    leave the user mid-request. That is a property of this PAGE — ``DELETE /me/sessions/{id}`` checks
    ownership only and would accept the caller's own current session id."""
    note = el("p", notice, class_="muted") if notice else Markup("")
    rows: list[Markup] = []
    others = 0
    for s in sessions:
        is_current = bool(s.get("current"))
        if not is_current:
            others += 1
        action: Markup = (
            el("span", "(this session)", class_="muted")
            if is_current
            else el(
                "form",
                el("button", "Revoke", type="submit"),
                method="post",
                action=f"/ui/account/sessions/{s.get('id', '')}/revoke",
                class_="ctl",
            )
        )
        rows.append(
            el(
                "tr",
                el("td", _when(s.get("created_at"))),
                el("td", _when(s.get("last_used_at"))),
                el("td", str(s.get("client") or "—")),
                el("td", action),
            )
        )
    table = el(
        "table",
        el("tr", el("th", "Signed in"), el("th", "Last used"), el("th", "Client"), el("th", "")),
        *rows,
    )
    sign_out_others = (
        _revoke_others_form(f"Sign out everywhere else ({others})") if others else Markup("")
    )
    body = el(
        "div",
        el("h1", "Active sessions"),
        note,
        el("p", el("a", "← Back to my account", href="/ui/account"), class_="muted"),
        el("div", table, sign_out_others, class_="card"),
    )
    # active= belongs on page() (highlights the "My account" nav) — not on the wrapper div.
    return page("Active sessions", body, active="account")


def _passkey_card(
    mfa: MfaStatusResponse,
    passkeys: Sequence[Mapping[str, object]],
    webauthn_notice: str | None,
) -> Markup:
    """The L5a passkeys card: enrolled-credential table (per-row delete), the Add form, and the
    posture caveats (ADR 0068 §6)."""
    rows: list[Markup] = []
    for cred in passkeys:
        flags: list[str] = []
        if cred.get("backed_up"):
            flags.append("synced")
        if not cred.get("usable", True):
            flags.append("unusable (origin changed)")
        remove = el(
            "form",
            el("button", "Remove", type="submit"),
            method="post",
            action=f"/ui/account/webauthn/{cred.get('credential_id_hash', '')}/delete",
            class_="ctl",
        )
        rows.append(
            el(
                "tr",
                el("td", str(cred.get("label", ""))),
                el("td", _when(cred.get("created_at"))),
                el("td", _when(cred.get("last_used_at"))),
                el("td", ", ".join(flags) or "—"),
                el("td", remove),
            )
        )
    table = (
        el(
            "table",
            el(
                "tr",
                el("th", "Label"),
                el("th", "Created"),
                el("th", "Last used"),
                el("th", "Notes"),
                el("th", ""),
            ),
            *rows,
        )
        if rows
        else el("p", "No passkeys enrolled.", class_="muted")
    )
    caveats: list[Markup] = []
    if webauthn_notice:
        add: Markup = el("p", webauthn_notice, class_="muted")
    else:
        add = el(
            "form",
            el("button", "Add a passkey", type="submit"),
            method="post",
            action="/ui/account/webauthn/enroll",
            class_="ctl",
        )
        caveats.append(
            el(
                "p",
                "Keep TOTP enrolled if you use the desktop console — passkeys work in the "
                "browser only. Changing [security].web_console_public_address invalidates "
                "enrolled passkeys.",
                class_="muted",
            )
        )
        if len(passkeys) == 1 and not mfa.enabled:
            # Recovery nudge (no recovery codes for passkeys by design — ADR 0068 decision 5).
            caveats.append(
                el(
                    "p",
                    "This is your only second factor: enroll a second passkey or TOTP so a "
                    "lost authenticator doesn't lock you out (recovery is admin-reset only).",
                    class_="muted",
                )
            )
    return el("div", el("h2", "Passkeys"), table, add, *caveats, class_="card")


def password_page(
    *,
    forced: bool = False,
    error: str | None = None,
    credential_expires_at: float | None = None,
) -> Markup:
    """The change-password form (current + new twice; nothing is ever echoed back).

    ``forced`` renders the bare must-change variant: the account is confined here until it rotates
    (every other /ui route 303s back), so the page explains why and drops the (useless) nav.

    BACKLOG #1141 (ASVS 6.4.5): the forced variant is the one surface the holder of an admin-issued
    credential always reaches, with no address, mail relay or alert set-up needed. So it states when
    that credential stops working. ``credential_expires_at`` is the instant the login gate refuses
    on; ``None`` states nothing, because then there is no deadline. A deadline already passed is
    stated as passed (BACKLOG #2298).
    """
    banner = el("p", error, class_="banner") if error else Markup("")
    forced_text = "Your password must be changed before you can continue."
    when = None if credential_expires_at is None else _deadline_stamp(credential_expires_at)
    if forced and credential_expires_at is not None and when is not None:
        if _deadline_passed(credential_expires_at):
            forced_text += (
                f" Your temporary password stopped working at {when}. "
                "Ask an administrator to reset it."
            )
        else:
            forced_text += (
                f" Your temporary password stops working at {when}. "
                "After that, ask an administrator to reset it."
            )
    intro = (
        el("p", forced_text, class_="muted")
        if forced
        else el("p", "Re-enter your current password, then choose a new one.", class_="muted")
    )
    form = el(
        "form",
        el(
            "label",
            "Current password",
            el(
                "input",
                name="current_password",
                type="password",
                autocomplete="current-password",
                autofocus=True,
            ),
        ),
        el(
            "label",
            "New password",
            el("input", name="new_password", type="password", autocomplete="new-password"),
        ),
        el(
            "label",
            "New password (again)",
            el("input", name="new_password2", type="password", autocomplete="new-password"),
        ),
        el("button", "Change password", type="submit"),
        method="post",
        action="/ui/account/password",
        class_="login",
    )
    body = el("div", el("h1", "Change password"), intro, banner, form, class_="card")
    if forced:
        return page("Change password", body, nav=minimal_nav())
    return page(
        "Change password",
        body,
        el("p", el("a", "← My account", href="/ui/account")),
        active="account",
    )


def notify_address_page(
    *,
    error: str | None = None,
    suggested: str | None = None,
    from_directory: bool = False,
) -> Markup:
    """The first-sign-in page that sets a missing notification address (BACKLOG #1139, ASVS 6.3.7).

    The account is confined here, as the forced password page confines, because it has no address
    for security notices while this instance sends them. So it drops the nav for ``minimal_nav``,
    which keeps Sign out. It only fills a missing address; an administrator changes one later.

    ``suggested`` is the account's profile ``email``, shown as the input's starting value. It is
    only a suggestion: nothing is written until the holder submits the form. The line under the
    input says where it came from, so the holder checks it rather than clicking through. It is tied
    to the input with ``aria-describedby`` so a screen reader announces it, and a pre-filled input
    is not autofocused, so a stray Enter cannot accept it unread. ``from_directory`` picks the
    wording, since only a directory account's profile address came from the directory's ``mail``.
    """
    banner = el("p", error, class_="banner") if error else Markup("")
    intro = el(
        "p",
        "Security notices about your account, such as a password change, are sent by email. "
        "Your account has no address for them yet. Set one before you continue.",
        class_="muted",
    )
    hint = Markup("")
    if suggested:
        source = (
            "the address your directory last gave for your account"
            if from_directory
            else "the address on your account record"
        )
        hint = el(
            "p",
            f"Suggested from {source}. Change it if it is not yours.",
            id="notify-address-hint",
            class_="muted",
        )
    form = el(
        "form",
        el(
            "label",
            "Email address",
            el(
                "input",
                name="email",
                type="email",
                autocomplete="email",
                # el() escapes attribute values, so a stored address cannot break out of value="".
                value=suggested or None,
                aria_describedby="notify-address-hint" if suggested else None,
                required=True,
                autofocus=not suggested,
            ),
        ),
        hint,
        el("button", "Save address", type="submit"),
        method="post",
        action="/ui/account/notify-address",
        class_="login",
    )
    body = el("div", el("h1", "Set your notification address"), intro, banner, form, class_="card")
    return page("Notification address", body, nav=minimal_nav())


#: ADR 0207 sections 4 and 8: what a directory user whose first factor needs an enrolment code is
#: told. It sends them to an Administrator through the site's identity check, and never invites a
#: request by mail or chat, which the same directory password may open.
ENROLMENT_CODE_NOTICE = (
    "This is a directory account, so adding its first authenticator needs a one-time enrolment "
    "code from an Administrator. Contact an Administrator in person or through your "
    "organization's identity check; do not ask for the code by mail or chat."
)


def enrolment_code_input(owed: bool = True) -> Markup:
    """The enrolment-code field a binding step's form carries when the session owes one (ADR
    0207), or nothing when it does not. Not a password field: the code is shown to the holder, and
    the browser must not offer to save it, so it is a plain text field with autocomplete off."""
    if not owed:
        return Markup("")
    return el(
        "label",
        "Enrolment code from your Administrator",
        el(
            "input",
            name="enrolment_code",
            autocomplete="off",
            spellcheck="false",
            maxlength="64",
            required=True,
        ),
    )


def _mfa_code_form(enrolment_code: bool, reauth_prompt: str | None) -> Markup:
    """The confirm-code form, or, with ``reauth_prompt``, a code-less Continue button in its place.

    The button stands in for the form while the session holds no confirm proof (BACKLOG #5931): a
    code posted then would be refused at the gate and lost. It posts to the same verify route with
    no code. Except under the require_action_step_up opt-out, the route's gate answers a code-less
    post with the re-auth before it spends the proof, which lands on the confirm form with the proof
    held, so a proof already held is not spent on it."""
    if reauth_prompt is not None:
        return el(
            "form",
            el("p", reauth_prompt),
            el("button", "Continue", type="submit"),
            method="post",
            action="/ui/account/mfa/verify",
            class_="ctl",
        )
    return el(
        "form",
        el(
            "label",
            "Code from your authenticator",
            el(
                "input",
                name="code",
                inputmode="numeric",
                autocomplete="one-time-code",
                autofocus=True,
            ),
        ),
        enrolment_code_input(enrolment_code),
        el("button", "Activate MFA", type="submit"),
        method="post",
        action="/ui/account/mfa/verify",
        class_="ctl",
    )


def mfa_enroll_page(
    secret: str,
    otpauth_uri: str,
    *,
    enrolment_code: bool = False,
    code_form: bool = True,
) -> Markup:
    """The staged-enrollment page: the TOTP secret + otpauth URI (shown once for authenticator entry)
    and, with ``code_form``, the confirm-code form. No QR image — the /ui surface is zero-dependency
    (ADR 0065), so the secret is entered manually or the URI pasted; the desktop console renders the
    QR. ``enrolment_code`` adds the ADR 0207 field, for a session that owes one. ``code_form=False``
    puts the Continue button to the confirm re-auth in the form's place (:func:`_mfa_code_form`);
    with ``enrolment_code`` the page states the notice either way, and the Continue says the
    confirm form will ask for the code, since the field cannot ride it (BACKLOG #5931 step 3)."""
    owed = " and your enrolment code" if enrolment_code else ""
    confirm = _mfa_code_form(
        enrolment_code,
        None
        if code_form
        else f"Next, confirm it's you, then enter a code from your authenticator{owed} to turn "
        "MFA on.",
    )
    notice = el("p", ENROLMENT_CODE_NOTICE, class_="muted") if enrolment_code else Markup("")
    lead = (
        "Add this secret to your authenticator app (manual entry), then prove a live code. "
        if code_form
        else "Add this secret to your authenticator app (manual entry) before you continue. "
    )
    body = el(
        "div",
        el("h1", "Enroll an authenticator"),
        el(
            "p",
            lead + "The secret is shown once and is not active until confirmed.",
            class_="muted",
        ),
        el("p", "Secret: ", el("code", secret)),
        el("p", "URI: ", el("code", otpauth_uri)),
        notice,
        confirm,
        el("p", el("a", "← My account", href="/ui/account")),
        class_="card",
    )
    return page("Enroll MFA", body, active="account")


def webauthn_enroll_page(options_json: str, *, enrolment_code: bool = False) -> Markup:
    """The passkey creation ceremony page (ADR 0068 §6): the staged creation-options JSON rides a
    ``data-*`` hook (never an inline script — CSP is 'self'-only); app.js runs
    ``navigator.credentials.create`` and POSTs the attestation + label to
    /ui/account/webauthn/verify. The no-JS fallback is a plain explanation (progressive
    enhancement — the TOTP path remains fully script-free). ``enrolment_code`` adds the ADR 0207
    field, which app.js sends in the same body."""
    body = el(
        "div",
        el("h1", "Add a passkey"),
        el(
            "p",
            "Name this passkey, then follow your browser's prompt.",
            class_="muted",
        ),
        el("p", ENROLMENT_CODE_NOTICE, class_="muted") if enrolment_code else Markup(""),
        el(
            "div",
            el("label", "Label", el("input", name="label", maxlength="100", value="")),
            enrolment_code_input(enrolment_code),
            el(
                "button",
                "Create passkey",
                type="button",
                data_mf_webauthn_create=options_json,
            ),
            el("p", "", class_="muted", data_mf_webauthn_status=True),
            class_="ctl",
        ),
        # BACKLOG #3810 finding 4: every refusal at finish comes after the authenticator made its
        # credential, so a failed enrolment can leave one behind, and not every failure means the
        # server did not store it (docs/SECURITY.md, "A refused registration can leave a passkey
        # on the authenticator"). So the account's list decides, never the failure; deleting a
        # registered passkey on a passkey-only account would need an administrator's MFA reset.
        el(
            "p",
            "If your browser or security key saved a passkey but adding it here then failed, "
            "check the Passkeys list on your account page first. A passkey listed there is "
            "registered: keep it on your browser or security key. Only a passkey your browser or "
            "security key shows that is not in that list is a leftover you may delete from your "
            "browser's or security key's passkey list. If you cannot tell which is which, keep it.",
            class_="muted",
        ),
        el(
            "noscript",
            el(
                "p",
                "Passkey enrollment needs JavaScript (the browser credential prompt). "
                "TOTP enrollment on the account page works without it.",
                class_="banner",
            ),
        ),
        el("p", el("a", "Back to my account", href="/ui/account"), class_="muted"),
        class_="card",
    )
    return page("Add a passkey", body, nav=minimal_nav())


def mfa_confirm_page(
    *,
    error: str | None = None,
    enrolment_code: bool = False,
    code_form: bool = True,
) -> Markup:
    """The standalone confirm-code form (the unlock re-entry point after a step-up re-auth): the
    secret is already staged server-side and in the user's authenticator, so it is NOT re-shown.
    ``enrolment_code`` adds the ADR 0207 field, for a session that owes one. ``code_form=False``
    puts the Continue button to a fresh re-auth in the form's place (:func:`_mfa_code_form`).
    Except under the require_action_step_up opt-out, the routes pass it whenever no confirm proof
    is held: for example after a refused code spent the proof, or on a visit that arrives without
    one (BACKLOG #5931). With ``enrolment_code`` the page states the notice beside the field, or,
    with the Continue, before the re-auth rather than first after it (step 3)."""
    banner = el("p", error, class_="banner") if error else Markup("")
    prompt = (
        "To try a code again, first confirm it's you again."
        if error
        else "To enter a code, first confirm it's you again."
    )
    form = _mfa_code_form(enrolment_code, None if code_form else prompt)
    notice = el("p", ENROLMENT_CODE_NOTICE, class_="muted") if enrolment_code else Markup("")
    body = el(
        "div",
        el("h1", "Confirm enrollment"),
        el(
            "p",
            "Enter a live code from the authenticator you just added to activate MFA.",
            class_="muted",
        ),
        banner,
        notice,
        form,
        el("p", el("a", "← My account", href="/ui/account")),
        class_="card",
    )
    return page("Confirm MFA", body, active="account")


def mfa_recovery_page(codes: Sequence[str], *, other_sessions: int) -> Markup:
    """The single-use recovery codes — shown ONCE, immediately after activation. Never re-fetchable.

    The confirm POST renders this page itself, so it also carries the offer to end the caller's
    ``other_sessions`` (BACKLOG #1147). The offer navigates away, so the page says to save the
    codes first."""
    items = [el("li", el("code", c)) for c in codes]
    codes_card = el(
        "div",
        el("h1", "MFA is active"),
        el(
            "p",
            "Save these single-use recovery codes somewhere safe NOW — they are shown once and "
            "each unlocks your account exactly once if the authenticator is lost.",
            class_="muted",
        ),
        el("ul", *items),
        el("p", el("a", "← My account", href="/ui/account")),
        class_="card",
    )
    save_first = (
        el(
            "p",
            "Save your recovery codes before you sign out your other sessions. "
            "This page is not shown again.",
            class_="muted",
        )
        if other_sessions
        else Markup("")
    )
    body = el("div", codes_card, save_first, _session_offer(other_sessions))
    return page("Recovery codes", body, active="account")


# Nav registration (append-at-tail). Co-located with the builders (ADR 0065 §multi-session-build).
register_nav("account", "/ui/account", "My account")
