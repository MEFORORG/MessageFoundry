# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""L4b/L5a/L6b self-service account surface: change-password, TOTP MFA lifecycle, WebAuthn passkeys, and session management."""

from __future__ import annotations

import itertools
import json
import logging
import time
from collections import OrderedDict

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import ValidationError

from messagefoundry.api._ui_seam import UiDeps
from messagefoundry.api.auth_models import (
    MfaConfirmRequest,
    NotifyEmailRequest,
    PasswordChangeRequest,
)
from messagefoundry.api.security import (
    client_ip,
    is_account_read_refusal,
    pending_credential_deadline_for,
)
from messagefoundry.auth import AuthProvider, Identity
from messagefoundry.auth import webauthn as webauthn_mod
from messagefoundry.auth.service import (
    STEP_UP_ACTION_MFA_CONFIRM,
    STEP_UP_ACTION_MFA_DISABLE,
    STEP_UP_ACTION_MFA_ENROLL,
    STEP_UP_ACTION_SESSION_TERMINATE,
    STEP_UP_ACTION_WEBAUTHN_DELETE,
    STEP_UP_ACTION_WEBAUTHN_ENROLL,
    AuthService,
    Elevation,
    EnrolmentCodeRefused,
    NotifyEmailAlreadySet,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.controlchars import scrub_log_argument
from messagefoundry.credential import constant_time_equal

from .. import pages
from .._auth import (
    ENROL_FIRST_PAGE,
    WEBAUTHN_EXTRA_MISSING_NOTICE,
    WEBAUTHN_RP_MISSING_NOTICE,
    allow_reauth_attempt,
    assert_same_origin,
    clear_session_cookie,
    login_redirect_response,
    must_enrol_first,
    register_ui_action,
    rekey_continuations,
    require_ui,
    require_ui_reauth_only,
    require_ui_reauth_only_action,
    require_ui_step_up_action,
    session_token,
    set_session_cookie,
    ui_action_proof_held,
    webauthn_rp,
)
from .._service import _service
from ._common import _form_pairs, _rate_limited
from .core import _CEREMONY_RETRY_AFTER, _CODE_FIELD, _form_fits, _refusal_error

_log = logging.getLogger(__name__)

# --- L4b: self-service account (change password + TOTP MFA lifecycle) -------
# Self-scoped actions: any authenticated session acts on ITS OWN credential, so the registry
# entries carry permission=None (enforcement is the require_ui* dependency on each route).
# MFA enroll/disable are body-less POSTs → auto_retry; the confirm-code POST is body-carrying,
# so its standalone GET form registers as the unlock re-entry point. The change-password POST
# is in NEITHER registry: it has no step-up gate (the current password in the body IS the
# proof), so no re-auth continuation ever needs to reach it.
# enroll + confirm are password-only (require_ui_reauth_only_action) — step_up=False so the /ui/reauth
# flow knows a required-but-unenrolled session CAN complete them (it is the enrollment path);
# disable needs the full step-up (require_ui_step_up_action), so it keeps step_up=True (default).
# 7.5.1 (ADR 0077): each factor lane now carries an action= tag, so /ui/reauth mints the matching
# single-use grant and each bind consumes exactly one fresh proof (closing the /ui window residual).
register_ui_action(
    r"^/ui/account/mfa/enroll$",
    None,
    step_up=False,
    action=STEP_UP_ACTION_MFA_ENROLL,
    label="Set up an authenticator app",
)
register_ui_action(
    r"^/ui/account/mfa/disable$",
    None,
    action=STEP_UP_ACTION_MFA_DISABLE,
    label="Turn off your authenticator app",
)
register_ui_action(
    r"^/ui/account/mfa/confirm$",
    None,
    step_up=False,
    auto_retry=False,
    unlock=True,
    action=STEP_UP_ACTION_MFA_CONFIRM,
    label="Confirm your authenticator app",
)


async def _confirm_proof_held(request: Request) -> bool:
    """Whether a code posted to ``/ui/account/mfa/verify`` now would reach the check (BACKLOG #5931).

    ADR 0077 binds enroll and confirm to two separate single-use proofs. The enroll proof is spent
    staging the secret, and the verify gate spends the confirm proof before it checks the code, so a
    code form rendered after either would post into the gate with no grant and the typed code would
    be lost. While this is False a page renders a code-less Continue button in the form's place.
    :func:`_no_code_posted` has the gate answer that post with the re-auth that lands the
    operator on the confirm form with the proof held. Peeks only; the gate still spends
    the proof."""
    return await ui_action_proof_held(request, STEP_UP_ACTION_MFA_CONFIRM)


def _posted_code(form: dict[str, str]) -> str:
    """The TOTP code a verify post carries. Stripped once, and that value is both the one measured
    and the one sent, as at /ui/login: a correct code with surrounding space still counts. The
    gate's empty-code hook and the route read the code through this one helper, so they cannot
    disagree on whether a post carries one."""
    return form.get("code", "").strip()


async def _no_code_posted(request: Request) -> bool:
    """The verify gate's ``before_spend`` hook: a post to ``/ui/account/mfa/verify`` with no code
    goes to the gate's re-auth with the confirm proof unspent (BACKLOG #5931).

    The Continue button posts no code. With the confirm grant already held (another tab, or Back),
    the gate would spend it and ``""`` would be checked, writing a false ``auth.mfa_failed`` row
    and drawing the attempt budget. When the gate asks this, and what it has already checked, is
    stated once, on :func:`require_ui_reauth_only_action`. The re-auth is still asked for when a
    grant was held, and mints a fresh grant over it. Starlette caches the body, so the route reads
    it again."""
    return not _posted_code(dict(await _form_pairs(request)))


# --- L5a: WebAuthn passkeys (ADR 0068, WP-14b) -------------------------------
# Self-scoped actions (permission=None — enforcement is each route's require_ui* dep).
# enroll is the TOTP-enroll twin: a body-less POST returning HTML, gated on the password-
# only re-proof (require_ui_reauth_only — WP-14: a stolen pre-MFA cookie must never bind
# an attacker's passkey) and registered step_up=False so the enroll_first anti-loop knows
# a required-but-unenrolled session CAN complete it. delete is the body-less path-param
# auto-retry shape behind the FULL step-up. The verify route is a body-carrying JSON POST
# — NEVER registered as a continuation (hard invariant); its require_ui_reauth_only maps a
# stale-window 303 to the REGISTERED enroll action (the #745 ui_mfa_verify precedent).
register_ui_action(
    r"^/ui/account/webauthn/enroll$",
    None,
    step_up=False,
    action=STEP_UP_ACTION_WEBAUTHN_ENROLL,
    label="Add a passkey",
)
register_ui_action(
    r"^/ui/account/webauthn/[^/?#]+/delete$",
    None,
    action=STEP_UP_ACTION_WEBAUTHN_DELETE,
    label="Remove a passkey",
)
# --- L6b: self-service session TERMINATE (ASVS 7.5.2) — password re-proof before revoke ---
# Both terminate POSTs are body-less (all params in the PATH), so they register as auto_retry
# continuations /ui/reauth may re-POST after a stale-window re-auth. step_up=False (password-
# only, mirrors require_ui_reauth_only). A pending session does not pass the gate, with a factor
# (#1951) or without one under require_mfa, which is sent to enrol (#1149); /ui/reauth sends it
# to enrol too, keyed on the action rather than on step_up. permission=None.
# The two patterns do not overlap: the per-session pattern requires two more segments after
# sessions/ (<id>/revoke), so /ui/account/sessions/revoke-others (one segment) matches only itself.
# BACKLOG #1149 (ASVS 7.5.2): both now carry an action= tag, the same treatment the factor lanes got
# for 7.5.1. Without it these were the LAST /ui write actions whose gate a login-seeded window
# satisfied, so the browser path -- the one a human actually uses -- stayed open after the JSON API
# was closed. /ui/reauth mints the matching single-use grant and each terminate consumes one,
# except under [auth].require_action_step_up = false (docs/CONFIGURATION.md, that row).
register_ui_action(
    r"^/ui/account/sessions/[^/?#]+/revoke$",
    None,
    step_up=False,
    action=STEP_UP_ACTION_SESSION_TERMINATE,
    label="Sign out one of your sessions",
)
register_ui_action(
    r"^/ui/account/sessions/revoke-others$",
    None,
    step_up=False,
    action=STEP_UP_ACTION_SESSION_TERMINATE,
    label="Sign out all your other sessions",
)

# --- BACKLOG #1147 (ASVS 7.4.3): offer to end the other sessions after an MFA settings change ---
#: How long the mark a factor change sets stays consumable, in seconds. The browser follows the
#: redirect at once, so this only has to outlast a slow page load.
_SESSION_OFFER_TTL_SECONDS = 300.0
#: The most sessions the table holds; the oldest mark is dropped first.
_SESSION_OFFER_SESSIONS_MAX = 4096


class _SessionOffers:
    """Sessions owed the offer to end their other sessions, after a factor change (BACKLOG #1147).

    The TOTP disable, passkey delete and passkey add lanes answer with a redirect or a JSON reply,
    and the browser then GETs ``/ui/account``. A ``?m=`` code renders whether or not anything
    changed, so the offer cannot hang off it. The success marks the session instead, and the next
    account page that session renders spends the mark (single use). It is spent only once that
    page has rendered, so a render that fails keeps it for the next load (BACKLOG #3393).

    Keyed by ``hash_token(session token)``, so the raw token is never held. Mark the token the
    browser will present next: after a rotation, that is the new one. Process-local, bounded and
    TTL'd, with the same per-process caveat as the issued re-auth continuations, and that caveat is
    ACCEPTED (BACKLOG #3393): at least a restart, a load another engine process answers, the TTL
    lapsing, eviction from the bounded table and a rotation the mark did not follow lose it, and a
    lost mark costs the offer and nothing else, since the sessions page still carries the same
    control and docs/SECURITY.md says so. It is kept apart from ``_IssuedContinuations`` in
    ``_auth.py`` on purpose, though the two are built alike: ``/ui/reauth`` auto-submits what that
    table holds, and a mark there would sit one lookup away from an action that runs."""

    def __init__(self) -> None:
        #: Each mark's deadline and its serial. The serial tells two marks apart: a monotonic
        #: clock can read the same value twice, as Windows' coarse one does.
        self._marks: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self._serial = itertools.count()

    def mark(self, token: str | None) -> None:
        if not token:
            return
        key = hash_token(token)
        self._marks.pop(key, None)  # a re-mark refreshes the deadline and moves to the back
        self._marks[key] = (time.monotonic() + _SESSION_OFFER_TTL_SECONDS, next(self._serial))
        while len(self._marks) > _SESSION_OFFER_SESSIONS_MAX:
            self._marks.popitem(last=False)

    def pending(self, token: str) -> int | None:
        """This session's live mark, as its serial, or None. Reads it and leaves it in place."""
        key = hash_token(token)
        entry = self._marks.get(key)
        if entry is None:
            return None
        if entry[0] <= time.monotonic():
            del self._marks[key]  # lapsed: nothing to offer, so drop it now
            return None
        return entry[1]

    def spend(self, token: str, serial: int) -> None:
        """Drop the mark :meth:`pending` returned, once the page that showed it has rendered. A mark
        set again meanwhile, by a factor change in another tab, has a new serial and is kept for
        that change's own page. Two loads at once can both show the offer; that is harmless."""
        key = hash_token(token)
        entry = self._marks.get(key)
        if entry is not None and entry[1] == serial:
            del self._marks[key]


_SESSION_OFFERS = _SessionOffers()


def register(app: FastAPI, deps: UiDeps) -> None:
    """L4b/L5a/L6b self-service account surface: change-password, TOTP MFA lifecycle, WebAuthn passkeys, and session management."""
    admin = deps.admin

    # Post-redirect notices (allow-listed codes only — never reflected text).
    _ACCOUNT_NOTICES = {
        "mfa_off": "MFA disabled.",
        "enroll_first": (
            "That action requires MFA — enroll an authenticator (TOTP app or passkey) to continue."
        ),
        "passkey_added": "Passkey added.",
        "passkey_removed": "Passkey removed.",
    }
    # ADR 0197 Amendment A: an account the requirement covers that holds no factor with a way past
    # the sign-in lock enrols one first: TOTP, or from wave 2 a passkey the browser stores as
    # discoverable. ``must_enrol_before_rotating`` is the rotation's courtesy check, asked first;
    # what the rotation itself refuses is ``AuthService.change_password``'s.
    _ENROL_TOTP_FIRST_NOTICE = (
        "That action requires MFA: enroll an authenticator app (TOTP) or a passkey to continue."
    )
    _ENROL_TOTP_ONLY_NOTICE = (
        "That action requires MFA: enroll an authenticator app (TOTP) to continue. A passkey "
        "counts here only once the server's public address is configured."
    )

    async def _account_notice(
        service: AuthService, identity: Identity, m: str | None, request: Request
    ) -> str | None:
        if m == "enroll_first" and await must_enrol_first(service, identity, request):
            # BACKLOG #3937: with no configured relying party a passkey does not discharge the
            # requirement, so the notice offers TOTP alone.
            if service.passkeys_count_as_way_past():
                return _ENROL_TOTP_FIRST_NOTICE
            return _ENROL_TOTP_ONLY_NOTICE
        return _ACCOUNT_NOTICES.get(m or "")

    async def _account_response(
        service: AuthService,
        identity: Identity,
        request: Request,
        *,
        notice: str | None = None,
        error: str | None = None,
        status_code: int = 200,
        session_offer: int | None = None,
    ) -> HTMLResponse:
        mfa = await admin.my_mfa(service=service, identity=identity, token=session_token(request))
        # L5a passkey rows (plain mappings — the pages module never touches the store); the
        # "usable" flag compares each credential's mint-time rp_id to the CURRENT RP identity
        # (an origin migration renders old credentials visibly unusable, ADR 0068 §7).
        rp = webauthn_rp(request)
        creds = await service.store.list_webauthn_credentials(identity.user_id)
        passkeys = [
            {
                "label": c.label,
                "created_at": c.created_at,
                "last_used_at": c.last_used_at,
                "backed_up": c.backed_up,
                "usable": rp is not None and c.rp_id == rp[0],
                "credential_id_hash": c.credential_id_hash,
            }
            for c in creds
        ]
        wa_notice: str | None = None
        if not service.webauthn_available():
            wa_notice = WEBAUTHN_EXTRA_MISSING_NOTICE
        elif rp is None:
            wa_notice = WEBAUTHN_RP_MISSING_NOTICE
        return HTMLResponse(
            pages.account_page(
                admin.current_user(identity),
                mfa,
                notice=notice,
                error=error,
                passkeys=passkeys,
                webauthn_notice=wa_notice,
                session_offer=session_offer,
                # Read only where the page uses it, the no-TOTP branch. The session half is
                # BACKLOG #3116; _enrol_before_step_up in routes/core.py says why.
                factor_owed=not mfa.enabled
                and (mfa.required or not await service.mfa_satisfied(session_token(request))),
            ),
            status_code=status_code,
        )

    @app.get("/ui/account", response_class=HTMLResponse)
    async def ui_account(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui(allow_mfa_pending=True)),
        m: str | None = Query(None, max_length=32),
    ) -> HTMLResponse:
        # BACKLOG #1147: only a marked session sees the offer; see _SessionOffers. The count is the
        # revoke's own (AuthService.count_other_sessions), and the mark is spent only after the page
        # rendered, so a failed render keeps the offer for the next load (BACKLOG #3393).
        token = session_token(request)
        serial = _SESSION_OFFERS.pending(token) if token else None
        offer = None
        if token and serial is not None:
            offer = await service.count_other_sessions(identity.user_id, hash_token(token))
            # None: the count failed, so this load shows no offer and keeps the mark for the next.
        response = await _account_response(
            service,
            identity,
            request,
            notice=await _account_notice(service, identity, m, request),
            session_offer=offer,
        )
        if token and serial is not None and offer is not None:
            _SESSION_OFFERS.spend(token, serial)
        return response

    async def _factor_first(
        request: Request, service: AuthService, _identity: Identity
    ) -> HTTPException | None:
        """The /ui twin of the JSON gate's refusal on ``POST /me/password`` (BACKLOG #1954).

        ``allow_mfa_pending`` on these two routes lets a pending session on an account with NO
        factor reach this check. A local one is pending only because the requirement covers it, so
        it is sent on to enrolment first (below) rather than rotating. A pending session on an
        account that HAS one goes to the factor page first.
        The JSON handler this page delegates to is reached in-process, past its ``Depends`` gate, so
        the check has to live on this plane too. ``require_ui`` runs it as its ``pending_refusal``,
        so the refusal is audited there and comes before the admin-write charge (BACKLOG #1973)."""
        # ADR 0197 Amendment A, AC-A3: an account the requirement covers that holds no factor with a
        # way past the sign-in lock enrols one BEFORE it may rotate. The service refuses the
        # rotation itself; this sends the holder to enrolment instead of to that error.
        if await must_enrol_first(service, _identity, request):
            # RAISED, not returned: require_ui audits a returned refusal as ``auth.mfa_denied``, and
            # an account that must enrol owes no factor it has, so this refuses nothing it could
            # prove. It is a redirect to the next step, not an MFA denial.
            raise HTTPException(status.HTTP_303_SEE_OTHER, headers={"Location": ENROL_FIRST_PAGE})
        if not await service.password_change_owes_factor(session_token(request)):
            return None
        return HTTPException(status.HTTP_303_SEE_OTHER, headers={"Location": "/ui/mfa"})

    _password_gate = require_ui(
        allow_must_change=True, allow_mfa_pending=True, pending_refusal=_factor_first
    )

    @app.get("/ui/account/password", response_class=HTMLResponse)
    async def ui_account_password_form(
        # identity BEFORE service: FastAPI resolves them in order, and require_ui's login redirect
        # must answer a disabled-auth app before _service's bare 503 does.
        identity: Identity = Depends(_password_gate),
        service: AuthService = Depends(_service),
    ) -> Response:
        # `forced` comes from the SERVER-side flag, never a query param (unspoofable).
        forced = identity.must_change_password
        return HTMLResponse(
            pages.password_page(
                forced=forced,
                credential_expires_at=(
                    await pending_credential_deadline_for(service, identity.user_id)
                    if forced
                    else None
                ),
            )
        )

    @app.post("/ui/account/password")
    async def ui_account_password(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(_password_gate),
    ) -> Response:
        assert_same_origin(request)
        # No throttle call here on purpose: this route DELEGATES to the JSON handler
        # (admin.change_password) below, which applies the per-actor ceremony budget and whose 429 is
        # re-raised intact. Charging here too would spend two tokens per submission.
        form = dict(await _form_pairs(request))
        forced = identity.must_change_password

        async def _retry(message: str, code: int = 400) -> HTMLResponse:
            # BACKLOG #1141: a rejected forced change re-renders with the deadline it was shown. Read
            # on the refusal path only, so a successful rotation costs no extra store read.
            deadline = (
                await pending_credential_deadline_for(service, identity.user_id) if forced else None
            )
            # Passwords are NEVER echoed back — the re-rendered form is always empty.
            return HTMLResponse(
                pages.password_page(forced=forced, error=message, credential_expires_at=deadline),
                status_code=code,
            )

        if form.get("new_password", "") != form.get("new_password2", ""):
            return await _retry("the new passwords do not match")
        try:
            body = PasswordChangeRequest(
                current_password=form.get("current_password", ""),
                new_password=form.get("new_password", ""),
            )
            await admin.change_password(
                body=body,
                request=request,
                service=service,
                identity=identity,
                # The cookie session a wrong current password is charged to (BACKLOG #1138).
                session=session_token(request),
            )
        except ValidationError:
            return await _retry("invalid input")
        except HTTPException as exc:
            if exc.status_code == status.HTTP_429_TOO_MANY_REQUESTS:
                raise  # rate-limited — keep the Retry-After semantics
            if exc.status_code == status.HTTP_401_UNAUTHORIZED:
                # The session is gone: this failure spent its re-proof budget (BACKLOG #1138), or
                # it was revoked by other means while the request waited.
                return login_redirect_response()
            return await _retry(str(exc.detail), exc.status_code)
        # Changed: the service revoked every session (incl. this cookie) — sign in again. This is the
        # WIDEST termination the console offers (every session for this user, the one an operator
        # reaches for after a suspected compromise), so it must drop the browser's cached PHI pages
        # like any other: ``clear_session_cookie`` emits Clear-Site-Data with the deletion (ASVS
        # 14.3.1), and ``pwchanged`` is an allow-listed Clear-Site-Data login code for the landing.
        resp = RedirectResponse("/ui/login?e=pwchanged", status_code=303)
        clear_session_cookie(resp, request)
        return resp

    async def _checked_profile_email(identity: Identity, service: AuthService) -> str | None:
        """The caller's profile ``email``, read through the JSON plane's checked account read
        (``AdminHandlers.checked_user``), never a store row nobody checked (BACKLOG #5559). When
        that read raises ``HTTPException`` or an exception ``is_account_read_refusal`` reads as a
        refusal, the form offers no suggestion and a WARNING names the account. Any other
        exception raises."""
        try:
            user = await admin.checked_user(service=service, user_id=identity.user_id)
        except HTTPException as exc:
            reason = f"answered {exc.status_code}"
        except Exception as exc:
            if not is_account_read_refusal(exc):
                raise
            reason = f"failed ({type(exc).__name__})"
        else:
            email: str | None = user.email
            return email
        _log.warning(
            "the notification address form for account %s offers no suggestion: its checked "
            "read %s",
            scrub_log_argument(identity.user_id),
            reason,
        )
        return None

    @app.get("/ui/account/notify-address", response_class=HTMLResponse)
    async def ui_notify_address_form(
        # identity BEFORE service, as on the password form: require_ui's redirects answer first.
        identity: Identity = Depends(require_ui(allow_missing_notify_email=True)),
        service: AuthService = Depends(_service),
    ) -> Response:
        """BACKLOG #1139 (ASVS 6.3.7): the page ``require_ui`` confines an addressless account to.

        Under the factor gate on purpose (no ``allow_mfa_pending``): a cookie that has proven only
        the password must not choose where the account's security notices go.

        The form starts with the account's profile ``email`` where it passes the submit's own
        checks. On a directory account that is the last ``mail`` the directory supplied. THIS GET
        SETS NOTHING ON THE ACCOUNT, though its checked read may report a record that fails its
        seal. The address reaches ``notify_email`` only when the holder submits it,
        through the POST below and ``fill_own_notify_email``, so a directory writer can shape the
        suggestion but cannot set the target."""
        if not identity.must_set_notify_email:
            return RedirectResponse("/ui/account", status_code=303)
        suggested = service.suggested_notify_email(await _checked_profile_email(identity, service))
        if suggested is not None:
            try:
                NotifyEmailRequest(email=suggested)  # the POST's length bound
            except ValidationError:
                suggested = None
        return HTMLResponse(
            pages.notify_address_page(
                suggested=suggested,
                from_directory=identity.auth_provider is AuthProvider.AD,
            )
        )

    @app.post("/ui/account/notify-address")
    async def ui_notify_address(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui(allow_missing_notify_email=True)),
    ) -> Response:
        assert_same_origin(request)
        form = dict(await _form_pairs(request))
        try:
            # The JSON route's own request model, so both planes refuse the same inputs.
            body = NotifyEmailRequest(email=form.get("email", ""))
        except ValidationError:
            return HTMLResponse(
                pages.notify_address_page(error="that address is too long"), status_code=400
            )
        try:
            await service.fill_own_notify_email(identity, body.email, client=client_ip(request))
        except NotifyEmailAlreadySet as exc:
            # Say so rather than redirect: a second tab that submitted a different address must not
            # read a quiet redirect as its address having been saved.
            return HTMLResponse(pages.notify_address_page(error=str(exc)), status_code=409)
        except ValueError:
            return HTMLResponse(
                pages.notify_address_page(
                    error="enter one email address, such as name@example.org"
                ),
                status_code=400,
            )
        return RedirectResponse("/ui", status_code=303)

    def _log_enrol_page_fault(identity: Identity, what: str, exc: Exception) -> None:
        """One line for a read an enroll or confirm page made without losing the page: a refusal
        (``is_account_read_refusal``) at WARNING, anything else, a Vault Transit outage included,
        at ERROR, each naming the exception's type alone."""
        level = logging.WARNING if is_account_read_refusal(exc) else logging.ERROR
        _log.log(
            level,
            "%s for account %s: its read failed (%s)",
            what,
            scrub_log_argument(identity.user_id),
            type(exc).__name__,
        )

    async def _enrolment_code_owed(
        service: AuthService, request: Request, identity: Identity, *, fail_soft: bool
    ) -> bool:
        """Whether the page should state that this session owes an ADR 0207 enrolment code.

        Without ``fail_soft`` a failed read raises, as it did: a confirm page's code form places
        the field from it. With it, no ``Exception`` from the read loses the page: that is the
        Continue in the form's place, where it only chooses the notice (BACKLOG #5931 step 3),
        and the enroll page, code form included, which holds a secret just staged and shown
        nowhere else. The failure is logged (:func:`_log_enrol_page_fault`) and the page states
        no notice and no field. The service still checks the code at the confirm: a code form
        posted without the field is refused there, and the confirm page that answers the refusal
        asks for the code."""
        try:
            return await service.enrolment_code_required(session_token(request), identity)
        except Exception as exc:
            # Broad on purpose under fail_soft: the docstring says why.
            if not fail_soft:
                raise
            _log_enrol_page_fault(
                identity, "the enrolment code notice and field were not shown", exc
            )
            return False

    @app.post("/ui/account/mfa/enroll")
    async def ui_mfa_enroll(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_reauth_only_action(STEP_UP_ACTION_MFA_ENROLL)),
    ) -> Response:
        assert_same_origin(request)
        try:
            enroll = await admin.enroll_mfa(service=service, identity=identity)
        except HTTPException as exc:
            # Unknown account / already enrolled — surface on the account page. A directory account
            # is accepted here (BACKLOG #1144), so this is not its refusal.
            return await _account_response(
                service, identity, request, error=str(exc.detail), status_code=400
            )
        # The staged secret renders ONCE; it is inert until confirmed. Under the default action
        # binding the enroll proof was just spent and no confirm proof is held, so the page carries
        # the Continue button to the confirm re-auth rather than the code form (BACKLOG #5931).
        # ADR 0207: the form carries the enrolment-code field when this session's first factor
        # owes one. With the Continue button in the form's place, the page says so instead, so the
        # operator learns before the confirm re-auth that its form will ask for the code (BACKLOG
        # #5931 step 3). The field itself cannot ride the Continue: that post carries no TOTP
        # code, so the gate sends it to the re-auth unread.
        # No ``Exception`` from either read loses the page that shows the staged secret. A failed
        # proof read answers as the confirm GET does with no proof held: the Continue, whose
        # re-auth makes every check again, or under the require_action_step_up opt-out, where the
        # Continue's empty post would be checked as a wrong code, the code form.
        try:
            code_form = await _confirm_proof_held(request)
        except Exception as exc:
            # Broad on purpose: the secret was staged and is shown nowhere else.
            code_form = not service.action_step_up_required
            _log_enrol_page_fault(
                identity,
                "the enroll page's confirm proof was not read"
                + ("" if code_form else "; it offered the Continue"),
                exc,
            )
        owed = await _enrolment_code_owed(service, request, identity, fail_soft=True)
        return HTMLResponse(
            pages.mfa_enroll_page(
                enroll.secret, enroll.otpauth_uri, enrolment_code=owed, code_form=code_form
            )
        )

    @app.get("/ui/account/mfa/confirm", response_class=HTMLResponse)
    async def ui_mfa_confirm_form(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_reauth_only()),
    ) -> HTMLResponse:
        # The unlock re-entry point: the secret is already staged server-side (and in the user's
        # authenticator), so it is never re-shown here. The window can be fresh while no confirm
        # proof is held, for example after Back from a refused code or an engine restart. A code
        # form would then post into the gate, which drops the code. So without the proof the page
        # offers the Continue to a fresh re-auth, as the enroll page does (BACKLOG #5931). Under the
        # require_action_step_up opt-out the page keeps main's code form: there the Continue's
        # empty post is not sent to the re-auth, so it would be checked as a wrong code.
        code_form = not service.action_step_up_required or await _confirm_proof_held(request)
        owed = await _enrolment_code_owed(service, request, identity, fail_soft=not code_form)
        return HTMLResponse(pages.mfa_confirm_page(enrolment_code=owed, code_form=code_form))

    @app.post("/ui/account/mfa/verify")
    async def ui_mfa_verify(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_reauth_only_action(
                STEP_UP_ACTION_MFA_CONFIRM,
                reauth_next=lambda _r: "/ui/account/mfa/confirm",
                # An empty code must not spend the grant.
                before_spend=_no_code_posted,
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        # The JSON confirm_mfa handler reads the HEADER bearer token (absent on a cookie request),
        # so this route drives the SERVICE directly with the cookie session token — the same
        # cookie-vs-header split ui_login/ui_reauth already handle. Semantics match the JSON
        # handler: rate-limited like login; wrong code changes nothing.
        client = client_ip(request)
        if not allow_reauth_attempt(service, identity):  # per-ACTOR, not the sign-in budget
            raise _rate_limited(request, "mfa-confirm")
        token = session_token(request)
        if not token:  # pragma: no cover - require_ui already authenticated this cookie
            return RedirectResponse("/ui/login", status_code=303)
        form = dict(await _form_pairs(request))
        code = _posted_code(form)
        enrolment_code = form.get("enrolment_code", "")
        try:
            # The JSON MfaConfirmRequest's bound, by length only: an oversized code is refused,
            # never cut, is never checked, and reads as a wrong code. The enrolment code goes on
            # uncut; the service bounds it where it reads it (BACKLOG #5399), so the refusals it
            # gives before that read still come first.
            if not _form_fits(request, MfaConfirmRequest, length_only=_CODE_FIELD, code=code):
                elevation = Elevation()
            else:
                elevation = await service.confirm_mfa_enrollment(
                    identity,
                    code,
                    token=token,
                    client=client,
                    enrolment_code=enrolment_code or None,
                )
        except EnrolmentCodeRefused as exc:
            # ADR 0207: the one reply, so the holder can retry; the refusal spent no TOTP step and
            # left the staged secret in place. The gate spent the confirm proof, though, so under
            # the default action binding the retry goes through a fresh re-auth (BACKLOG #5931).
            code_form = await _confirm_proof_held(request)
            return HTMLResponse(
                pages.mfa_confirm_page(error=str(exc), enrolment_code=True, code_form=code_form),
                status_code=400,
            )
        except ValueError as exc:
            if type(exc) is ValueError:
                # A fault, not a refusal (BACKLOG #8156 items 12, 15): the service raises its own
                # refusals as ValueError subclasses, so a bare one, such as aiosqlite's closed
                # connection, is not shown on the page with its driver text.
                raise
            # At least: unknown account, no enrollment staged, or a factor bound meanwhile
            # (BACKLOG #3014, #3061) — back to the account page.
            return await _account_response(
                service, identity, request, error=str(exc), status_code=400
            )
        if elevation.session_lost:
            # A correct code on a session revoked mid-enrolment: the rotation failed before MFA was
            # enabled, so MFA stays OFF (BACKLOG #1902) and no codes exist to show. This browser's
            # cookie is dead; land on login, and the operator enrols again from the account page.
            # The same answer when a reset or a second confirm beat this one to the enable
            # (BACKLOG #2224): this confirm turned nothing on and its session was ended. After a
            # second confirm TOTP is already on, so the operator signs in with it, not enrols.
            return login_redirect_response()
        if elevation.token is None:
            # A wrong code answers "Invalid code.". So does the login-to-MFA floor, on purpose,
            # though it refuses before the code is checked (BACKLOG #2389). Two other refusals also
            # check no code, and for them that answer would be false: the directory could not
            # vouch for a directory account (BACKLOG #3061), or a second-step lock, said in
            # /ui/reauth's words (BACKLOG #3810 finding 4).
            error = _refusal_error(elevation, "Invalid code.")
            # ADR 0207: keep the enrolment-code field when the session still owes one. Under the
            # default action binding the gate spent the confirm proof before the code was checked,
            # so the page offers the Continue button to a fresh re-auth instead of a form that would
            # drop the next code (BACKLOG #5931); the form renders under the opt-out.
            code_form = await _confirm_proof_held(request)
            owed = await _enrolment_code_owed(service, request, identity, fail_soft=not code_form)
            return HTMLResponse(
                pages.mfa_confirm_page(error=error, enrolment_code=owed, code_form=code_form),
                status_code=400,
            )
        # Activated: the recovery codes render ONCE — never re-fetchable. The confirm re-keyed the
        # session (ASVS 7.2.4), so this response must carry the new cookie or the operator is signed
        # out on the very page showing codes they have not written down yet.
        # BACKLOG #1147: the offer rides this response; accepting it acts as the new cookie below.
        # Its count is read after the confirm's own session-cap run, against the rotated token, and
        # answers 0 rather than raise, so a store fault cannot cost the codes (BACKLOG #3393).
        others = await service.count_other_sessions(identity.user_id, hash_token(elevation.token))
        resp = HTMLResponse(
            pages.mfa_recovery_page(list(elevation.recovery_codes), other_sessions=others or 0)
        )
        rekey_continuations(token, elevation.token)  # vault BACKLOG #2764
        set_session_cookie(resp, elevation.token, request=request)
        return resp

    @app.post("/ui/account/mfa/disable")
    async def ui_mfa_disable(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up_action(STEP_UP_ACTION_MFA_DISABLE)),
    ) -> Response:
        assert_same_origin(request)
        token = session_token(request)
        if not token:  # pragma: no cover - require_ui_step_up_action authenticated this cookie
            return RedirectResponse("/ui/login", status_code=303)
        try:
            # The offer is counted against this plane's token, the cookie session (BACKLOG #3393).
            disabled = await admin.disable_my_mfa(
                service=service, identity=identity, token=token, client=client_ip(request)
            )
        except HTTPException as exc:
            # #1022: the JSON handler refuses with a 400 when TOTP is the caller's LAST second factor
            # and MFA is still required. This route DELEGATES to it, so without this the refusal
            # reaches a browser form navigation as FastAPI's raw JSON body -- a bare {"detail": ...}
            # where every sibling refusal above renders the account page with the message. The
            # condition is the operator's to fix (enroll another factor first), so it has to arrive
            # somewhere they can act on it.
            if exc.status_code == status.HTTP_429_TOO_MANY_REQUESTS:
                raise  # rate-limited — keep the Retry-After semantics (the ui_reauth precedent)
            return await _account_response(
                service, identity, request, error=str(exc.detail), status_code=exc.status_code
            )
        # BACKLOG #1147: the handler answers 0 for a disable of TOTP that was never on, which changed
        # no factor, and for one with no other session to end; neither earns an offer. None (could
        # not count) marks, so the account page counts again.
        if disabled.other_sessions != 0:
            _SESSION_OFFERS.mark(token)
        return RedirectResponse("/ui/account?m=mfa_off", status_code=303)

    # --- L6b: self-service session management (#75 parity — desktop sessions.py twin) ---
    # LISTING one's OWN sessions is plain cookie-authenticated self-service (require_ui). TERMINATING
    # one (revoke one / revoke-others) additionally requires a fresh PASSWORD re-proof, except under
    # [auth].require_action_step_up = false (docs/CONFIGURATION.md, that row), and NOT the full MFA
    # step-up (require_ui_reauth_only_action — ASVS 7.5.2). No pending session
    # passes it: one with no factor under require_mfa is sent to enrol first. BACKLOG #1149
    # CORRECTED THE SENTENCE THAT STOOD HERE: it read "a fresh login seeds the step-up window, so an
    # immediate post-login revoke is unaffected", which was true of the code and was the defect --
    # 7.5.2 wants an authentication event AFTER the one that established the session. The proof is
    # now bound to the action and single-use, so an immediate post-login revoke 303s to
    # /ui/reauth?next=<this action> and auto-retries after re-verification (both terminate POSTs are
    # registered auto_retry, step_up=False, above). Under the opt-out above, _ui_action_step_up_ok
    # reads the session window instead, so a revoke with a live window goes through unless an
    # earlier refusal stops it. At least these run first, in this order: the must-change
    # confinement, the pending-session refusal (refuse_pending) and the new-client-IP refusal, all
    # in require_ui; _ui_action_step_up_ok then repeats the factor-binding check. The
    # handlers read the HEADER/cookie session token to identify the current session and drive the
    # SERVICE directly (the ui_mfa_verify pattern).
    _SESSION_NOTICES = {
        "revoked": "Session revoked.",
        "revoke_missed": (
            "Nothing was revoked: that session is no longer listed under the id this page showed. "
            "It may have ended, or it signed in again or re-verified and now has a new id. "
            "Check the list below and revoke it again if it is still there."
        ),
        "signed_out_others": "Signed out of your other sessions.",
    }

    @app.get("/ui/account/sessions", response_class=HTMLResponse)
    async def ui_account_sessions(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui()),
        m: str | None = Query(None, max_length=32),
    ) -> HTMLResponse:
        current = hash_token(session_token(request) or "")
        sessions = await service.list_sessions(identity.user_id)
        rows = [
            {
                "id": s.token_hash,
                "created_at": s.created_at,
                "last_used_at": s.last_used_at,
                "expires_at": s.expires_at,
                "client": s.client,
                # Constant-time (ASVS 11.2.4, BACKLOG #1167): both are session token hashes.
                "current": constant_time_equal(s.token_hash, current),
            }
            for s in sessions
        ]
        return HTMLResponse(pages.sessions_page(rows, notice=_SESSION_NOTICES.get(m or "")))

    @app.post("/ui/account/sessions/{session_id}/revoke")
    async def ui_revoke_session(
        session_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_reauth_only_action(STEP_UP_ACTION_SESSION_TERMINATE)
        ),
    ) -> Response:
        assert_same_origin(request)
        # Ownership-checked in the service; an unknown/foreign id revokes nothing and never confirms
        # another user's session id. Revoking the CURRENT session logs the caller out — the next
        # request finds no session and 303s to login.
        #
        # ASVS 7.2.4: the notice follows the RESULT. A session's id is its token hash, and rotation
        # changes the hash at every re-verification, so an id this page rendered can be dead by the
        # time the POST lands: the target may have completed MFA or a step-up on its own device in
        # between. Reporting "revoked" then would tell the operator a session had ended while it was
        # still live under its new id. An unknown id and a foreign id
        # read the same, so the notice discloses nothing the JSON twin's 404 does not. A miss writes
        # the same audit row the JSON twin's does, in the service (vault BACKLOG #3260, limb 2).
        revoked = await service.revoke_own_session(
            identity, session_id, actor=identity.username, client=client_ip(request)
        )
        outcome = "revoked" if revoked else "revoke_missed"
        return RedirectResponse(f"/ui/account/sessions?m={outcome}", status_code=303)

    @app.post("/ui/account/sessions/revoke-others")
    async def ui_revoke_other_sessions(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_reauth_only_action(STEP_UP_ACTION_SESSION_TERMINATE)
        ),
    ) -> Response:
        assert_same_origin(request)
        current = hash_token(session_token(request) or "")
        await service.revoke_other_sessions(identity, current, actor=identity.username)
        return RedirectResponse("/ui/account/sessions?m=signed_out_others", status_code=303)

    _RP_NAME = "MessageFoundry"

    @app.post("/ui/account/webauthn/enroll")
    async def ui_webauthn_enroll(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_reauth_only_action(STEP_UP_ACTION_WEBAUTHN_ENROLL)),
    ) -> Response:
        assert_same_origin(request)
        if not service.webauthn_available():
            return await _account_response(
                service,
                identity,
                request,
                error=WEBAUTHN_EXTRA_MISSING_NOTICE,
                status_code=400,
            )
        rp = webauthn_rp(request)
        if rp is None:
            # Fail closed, legibly (ADR 0068 §7): 409 + the shared notice on the account page.
            return await _account_response(
                service,
                identity,
                request,
                error=WEBAUTHN_RP_MISSING_NOTICE,
                status_code=409,
            )
        token = session_token(request)
        if not token:  # pragma: no cover - require_ui_reauth_only authenticated this cookie
            return RedirectResponse("/ui/login", status_code=303)
        try:
            options = await service.begin_webauthn_registration(
                identity, token=token, rp_id=rp[0], rp_name=_RP_NAME
            )
        except ValueError as exc:  # unknown account
            return await _account_response(
                service, identity, request, error=str(exc), status_code=400
            )
        except webauthn_mod.ChallengeCacheFullError as exc:
            return await _account_response(
                service, identity, request, error=str(exc), status_code=503
            )
        # The creation options render ONCE in a data-* hook (CSP: no inline script).
        return HTMLResponse(
            pages.webauthn_enroll_page(
                options, enrolment_code=await service.enrolment_code_required(token, identity)
            )
        )

    @app.post("/ui/account/webauthn/verify")
    async def ui_webauthn_verify(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_reauth_only(reauth_next=lambda _r: "/ui/account/webauthn/enroll")
        ),
    ) -> Response:
        assert_same_origin(request)
        rp = webauthn_rp(request)
        if rp is None:
            return JSONResponse({"ok": False, "error": "rp_unavailable"}, status_code=409)
        token = session_token(request)
        if not token:  # pragma: no cover - require_ui_reauth_only authenticated this cookie
            return JSONResponse({"ok": False, "error": "session expired"}, status_code=401)
        try:
            body = await request.json()
            response_json = json.dumps(body["response"])
            label = str(body.get("label", ""))
            # ADR 0207: the enrolment code a directory account's first factor needs, or None.
            raw_code = body.get("enrolment_code")
            enrolment_code = raw_code if isinstance(raw_code, str) and raw_code else None
        # RecursionError: a body nested too deep for json's stack (BACKLOG #5341), which uncaught
        # would answer 500. Its label cannot be read either, so it gets this unaudited malformed-body
        # answer like any other: the service's audited refusal needs a label the body does not yield.
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return JSONResponse({"ok": False, "error": "malformed request"}, status_code=400)
        # BACKLOG #3014: ui_mfa_verify's per-actor budget, charged only on a request that reaches
        # the ceremony, and after the gate's admin-write charge (that order is BACKLOG #2652's, left
        # alone). JSON, so the page's fetch can read `error`, with the ceremony routes' constant
        # Retry-After (BACKLOG #3690 item 5).
        #
        # Not drawn for a session the factor rule refuses (item 6, the #1973 rule), which the
        # service then answers without verifying anything. The rule fails closed on a dead session,
        # so that is skipped too. The service is told this read refused, and refuses on it rather
        # than on its own later read, so a state change between the two (the account's factor
        # deleted or reset) cannot let an uncharged request finish. Skipping the draw skips
        # _rate_limited's WARNING, so each such request writes one of its own: a log line, not an
        # audit row, for _rate_limited's reason (a flood must not grow the audit log). The service
        # still audits the refusal that ends a staged ceremony.
        client = client_ip(request)
        factor_refused = await service.factor_binding_is_blocked(
            token, STEP_UP_ACTION_WEBAUTHN_ENROLL
        )
        if factor_refused:
            _log.warning("factor-refused passkey-enroll attempt from client=%s", client)
        elif not allow_reauth_attempt(service, identity):
            exc = _rate_limited(request, "passkey-enroll")
            return JSONResponse(
                {"ok": False, "error": exc.detail},
                status_code=exc.status_code,
                headers={"Retry-After": _CEREMONY_RETRY_AFTER},
            )
        try:
            # BACKLOG #5399: the enrolment code goes on as submitted, never cut. The service bounds
            # it where it reads it, after every refusal that comes before that read, and refuses
            # an oversized one as a refused code, audited.
            elevation = await service.finish_webauthn_registration(
                identity,
                response_json,
                label=label,
                token=token,
                client=client,
                rp_id=rp[0],
                origin=rp[1],
                factor_refused=factor_refused,
                enrolment_code=enrolment_code,
            )
        except ValueError as exc:
            # Service-authored, safe messages only (expired ceremony / duplicate label or
            # credential / bad label / a factor owed first) — never reflected input.
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        if elevation.session_lost:
            return JSONResponse({"ok": False, "error": "session expired"}, status_code=401)
        if elevation.token is None:
            # BACKLOG #3061: a directory refusal checked no attestation, and
            # neither did a lock refusal (BACKLOG #3810 finding 4).
            error = _refusal_error(elevation, "passkey verification failed")
            return JSONResponse({"ok": False, "error": error}, status_code=400)
        # Enrolling a passkey marks the session MFA-satisfied, so it re-keys (ASVS 7.2.4). The page
        # follows `redirect` immediately, and that GET must carry the new cookie.
        resp = JSONResponse({"ok": True, "redirect": "/ui/account?m=passkey_added"})
        _SESSION_OFFERS.mark(elevation.token)  # BACKLOG #1147: the NEW token, the one it presents
        rekey_continuations(token, elevation.token)  # vault BACKLOG #2764
        set_session_cookie(resp, elevation.token, request=request)
        return resp

    @app.post("/ui/account/webauthn/{credential_id_hash}/delete")
    async def ui_webauthn_delete(
        credential_id_hash: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up_action(STEP_UP_ACTION_WEBAUTHN_DELETE)),
    ) -> Response:
        assert_same_origin(request)
        try:
            removed = await service.delete_webauthn_credential(
                identity, credential_id_hash, client=client_ip(request)
            )
        except ValueError as exc:  # last-required-factor refusal
            return await _account_response(
                service, identity, request, error=str(exc), status_code=400
            )
        if not removed:
            return await _account_response(
                service, identity, request, error="No such passkey.", status_code=404
            )
        _SESSION_OFFERS.mark(session_token(request))  # BACKLOG #1147
        return RedirectResponse("/ui/account?m=passkey_removed", status_code=303)
