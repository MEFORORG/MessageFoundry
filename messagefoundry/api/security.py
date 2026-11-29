# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""FastAPI authentication + authorization dependencies (deny-by-default).

``require(*permissions)`` is a dependency factory applied to every protected route. Once an
:class:`AuthService` is wired (the ``serve`` path) it enforces the bearer token plus the listed
permissions. When **no** AuthService is attached the behaviour is **fail-closed**: the route is
denied unless the app was explicitly built with ``allow_no_auth=True`` (the in-process embedding /
local-dev opt-in), in which case it returns a full-access *system* identity. This prevents an
``create_app(engine)`` that is accidentally served from silently granting unauthenticated full
access (SYS-1). ``authorize_ws`` is the WebSocket equivalent (it returns ``None`` instead of
raising, so the caller can close the socket cleanly).
"""

from __future__ import annotations

import logging
import time
import weakref
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Literal, get_args

from fastapi import (
    Depends,
    HTTPException,
    Request,
    Response,
    WebSocket,
    WebSocketException,
    status,
)
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute, RouteContext, iter_route_contexts
from pydantic import BaseModel
from starlette.requests import HTTPConnection
from starlette.routing import BaseRoute
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from messagefoundry.api.auth_models import (
    MUST_CHANGE_NEXT_ENROL_FACTOR,
    MUST_CHANGE_NEXT_HEADER,
    MUST_CHANGE_NEXT_ROTATE,
    MUST_CHANGE_NEXT_VERIFY_FACTOR,
    STEP_UP_REASON_HEADER,
    STEP_UP_REASON_NEW_ADDRESS,
    STEP_UP_REASON_REVERIFY,
    STEP_UP_REASON_VERIFY_FACTOR,
    STEP_UP_VIA_HEADER,
    STEP_UP_VIA_IDP,
    CredentialReply,
    StepUpStatusReply,
)
from messagefoundry.api.tls_client_cert import (
    MF_CLIENT_PEERCERT_STATE_KEY,
    parse_trusted_proxies,
    peer_is_trusted_proxy,
    peercert_from_ssl_object,
)
from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS
from messagefoundry.auth import AuthProvider, Identity, Permission, Role
from messagefoundry.auth.notifications import deadline_utc as deadline_utc  # re-export
from messagefoundry.auth.service import STEP_UP_ACTION_MFA_ENROLL, AuthService, LoginOutcome
from messagefoundry.config.tls_policy import HopDisposition
from messagefoundry.controlchars import scrub_log_argument

# Imported, not redefined: the cert->principal matchers live in the neutral package-root leaf, which
# the inbound connectors' `intake_auth` control (ADR 0154 D6) shares. Both planes key by issuer first
# (BACKLOG #2237 here, #2287 for the intake plane's intake_client_subjects).
from messagefoundry.credential import VERIFIED_ISSUER_KEY, client_cert_principal_under_issuer
from messagefoundry.pipeline.alerts import AlertSink, LoggingAlertSink
from messagefoundry.pipeline.cert_expiry import peer_cert_expiry
from messagefoundry.redaction import safe_exc
from messagefoundry.store.base import sealed_read_errors, store_call_errors
from messagefoundry.store.row_seal import TransitSealUnavailableError
from messagefoundry.store.store import UserRecord

log = logging.getLogger(__name__)

# ASVS 6.4.5: fallback sink so an API-side alert (a service caller's expiring cert, an Administrator
# grant) is still visible at WARNING on an install with no [alerts] notifier wired. Module-level (not
# per-request) — it is stateless.
_FALLBACK_ALERT_SINK: AlertSink = LoggingAlertSink()


def alert_sink_for(state: Any) -> AlertSink:
    """The running ``[alerts]`` notifier on ``app.state``, or the logging fallback when none is wired."""
    sink: AlertSink | None = getattr(state, "notifier", None)
    return sink if sink is not None else _FALLBACK_ALERT_SINK


#: ``granted_by`` on the ``administrator_granted`` alert raised when the directory, not an
#: administrator, grants Administrator: a directory sign-in (vault BACKLOG #2610) and the directory
#: reconciler (``via=directory_reconcile``). It is a fixed marker, styled like the ``<kerberos>``
#: audit actor. The new-username rule's ``<...>`` form covers it; which paths apply that rule, and
#: what the rule still admits, ``auth/usernames.py`` states. An account named so by a path that skips
#: the rule, or spelled to render the same, could read the same in this field; the alert's ``via``
#: names the route either way.
DIRECTORY_GRANTED_BY = "<directory>"


def alert_administrator_granted(state: Any, key: str, *, via: str, granted_by: str) -> None:
    """Raise the ``administrator_granted`` alert (BACKLOG #315; why, and the key grammar, are on
    ``AlertSink.administrator_granted``). Raised in the API, never from ``auth/`` (CLAUDE.md
    section 4). Best effort: the grant already happened and is audited."""
    try:
        alert_sink_for(state).administrator_granted(key, via=via, granted_by=granted_by)
    except Exception:  # noqa: BLE001 - a sink that breaks its never-raise contract must not 500 a
        # call whose write is already committed and audited.
        # Scrubbed for CodeQL py/log-injection (alert 264); scrub_log_argument says why. Over
        # ``repr``, as in ``LoggingAlertSink.administrator_granted``, so the line reads as before.
        log.exception(
            "the administrator_granted alert for %s failed to emit", scrub_log_argument(repr(key))
        )


def alert_directory_administrator_granted(state: Any, outcome: LoginOutcome, *, via: str) -> None:
    """Raise ``administrator_granted`` when a directory sign-in's role sync newly gave the account
    the Administrator role (vault BACKLOG #2610). Every route that completes a directory sign-in
    calls this with its ``outcome`` BEFORE it reads ``ok``, because a refused outcome can still
    carry a grant. ``via`` names the route. A sign-in that gained nothing, or gained only other
    roles, raises nothing."""
    gained = outcome.roles_gained
    if gained is not None and Role.ADMINISTRATOR.value in gained.roles:
        alert_administrator_granted(
            state, f"user:{gained.username}", via=via, granted_by=DIRECTORY_GRANTED_BY
        )


#: ``path`` reported for a handshake-observed cert: there is no PEM file on this arm (the operator can
#: list one via ``[api].tls_client_cert_files`` for the file-based arm). Not a path — a provenance label.
_HANDSHAKE_CERT_PATH = "(presented at mTLS handshake — no local file)"

# ADR 0083: cert-identity carries NO second factor / session / step-up, so it must never authorize a
# PHI-view route. require_service_cert refuses to gate any route that asks for one of these — a
# defense-in-depth guard so an operator can't wire a service cert onto the PHI surface (see the resolver).
_PHI_VIEW_PERMISSIONS: frozenset[Permission] = frozenset(
    {Permission.MESSAGES_VIEW_SUMMARY, Permission.MESSAGES_VIEW_RAW}
)

# Identity used when auth is explicitly disabled via allow_no_auth (embedding/dev): full access.
# allowed_channels=None is EXPLICIT and load-bearing: the field defaults to the empty set (deny)
# since BACKLOG #1152, and this identity exists precisely to stand in for "authorization is off",
# so it must carry the whole estate rather than inherit the deny-by-default an unprovisioned
# operator gets.
_SYSTEM_IDENTITY = Identity.build(
    user_id="system",
    username="system",
    auth_provider=AuthProvider.LOCAL,
    roles=list(Role),
    allowed_channels=None,
)

# While an account is flagged to rotate its password, only these self-service routes stay reachable.
# /auth/mfa-verify is here for an account that is must-change AND has a factor (admin_reset_password
# keeps factors): /me/password refuses its pending session until the factor is proven (BACKLOG
# #1954), so the factor step has to be reachable or the account can do neither. What it adds for
# every must-change session is that one ceremony: a call draws the sign-in rate budget and, on an
# account with TOTP, a wrong code counts toward the lockout, exactly as it would unconfined.
_MUST_CHANGE_EXEMPT_PATHS = frozenset(
    {"/auth/logout", "/auth/me", "/auth/mfa-verify", "/me/password"}
)

# ADR 0197 Amendment A (N-B2 part 4, AC-A3): the TOTP enrolment path a must-change session reaches
# while its account must enrol a factor with a way past the sign-in lock BEFORE it rotates. Under the
# shipped require_mfa that is every new account. The rotation ends every session, so rotating first
# would pass through "a chosen password, no factor, no session", which anyone who knows the username
# can lock. So the order is enrol, then rotate, and these paths are open to such a session only; for
# every other must-change session the set above stands. Passkey registration is absent because the
# JSON plane has no passkey routes; the console's twin (ENROL_FIRST_UI_ROUTES) admits it, since from
# wave 2 a discoverable passkey is a way past. Keyed
# on (METHOD, path) for the reason _MFA_EXEMPT_ROUTES gives: GET /me/mfa reads the factor status,
# and DELETE /me/mfa removes a factor, which a path-only entry would open too.
_ENROL_FIRST_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/me/reauth"),
        ("GET", "/me/mfa"),
        ("POST", "/me/mfa/enroll"),
        ("POST", "/me/mfa/confirm"),
    }
)

#: The suffix a must-change refusal carries while the account must enrol first, so a JSON client is
#: told the step it can take. Appended, never prefixed: clients match the refusal's leading text.
_ENROL_FIRST_SUFFIX = "; enrol an authenticator app first"
# The must-change refusal's detail suffix while the session owes a factor its account holds
# (BACKLOG #1954), so the detail names the step its MUST_CHANGE_NEXT_HEADER names.
_VERIFY_FACTOR_SUFFIX = "; verify your second factor first"

# ASVS 6.3.3: while a session's second factor is PENDING, only these self-service routes stay
# reachable. Keyed on (METHOD, path), NOT on path alone like the must-change set above: /me/mfa is
# GET (read your factor status — safe while pending) and DELETE (disable your factor — emphatically
# not), and a path-only entry would exempt both. The same trap applies to /me/sessions.
#
# /auth/mfa-verify is HOW a session becomes satisfied, so it must gate itself out; /me/password and
# /me/reauth are the binding deadlock carve-outs (a fresh account can be must_change AND mfa_pending
# in the same instant). /me/password is exempt only for an account with NO factor: see
# _PASSWORD_CHANGE_ROUTE below. Enrollment (POST /me/mfa/enroll, /confirm) is NOT listed
# because it rides require_reauth_only_action, which opts out via mfa_gate=False — an un-enrolled
# user could never satisfy a gate that stands in front of the only route that enrolls them.
#
# Deliberately NOT exempt: GET /me/sessions and GET /me/security-events. A pending session has proven
# ONE factor, which is exactly the attacker-holds-the-password case; handing it the victim's session
# inventory and client-IP history is reconnaissance. ASVS 7.5.2 self-service is a POST-authentication
# clause, and neither route is on any deadlock-escape path.
#
# Ending sessions is not open to a pending session either. An account that HAS a factor proves it
# first (BACKLOG #1951); one with NO factor that require_mfa covers enrols first, and the confirm
# that binds the factor satisfies the session (BACKLOG #1149). The terminate routes ride
# require_reauth_only_action, so AuthService._PENDING_REFUSED_ACTIONS is what refuses them.
# /me/password is limited for an account that has a factor (#1954).
_MFA_EXEMPT_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/auth/logout"),
        ("GET", "/auth/me"),
        ("POST", "/auth/mfa-verify"),
        ("POST", "/me/password"),
        ("POST", "/me/reauth"),
        ("GET", "/me/mfa"),
    }
)

# BACKLOG #1139 (ASVS 6.3.7): while an account has no notification address and a notice channel is
# wired (``Identity.must_set_notify_email``), only these routes stay reachable. Keyed on (METHOD,
# path) for the reason the MFA set above is. /me/notify-email is the way out. The rest are the ways
# out of the two gates that run first, so neither can deadlock behind this one.
#
# THE ``mfa_gate=False`` ROUTES ARE EXEMPT TOO, and they are not listed. Those are the reauth-only
# factories (TOTP enrolment and confirm, session termination). Enrolment is the escape an account
# under ``require_mfa`` with no factor needs; termination refuses such a pending session (BACKLOG
# #1149). Keying on the flag rather than on a copy of their paths is
# what keeps this plane and the console's (which exempts every ``allow_mfa_pending`` route) the same.
#
# /me/notify-email is deliberately NOT in the MFA set above. A session still owing its factor has
# proven only the password, and letting that caller choose where the account's notices go would hand
# a password thief the channel meant to warn the holder.
_NOTIFY_EMAIL_EXEMPT_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/auth/logout"),
        ("GET", "/auth/me"),
        ("POST", "/auth/mfa-verify"),
        ("POST", "/me/password"),
        ("POST", "/me/reauth"),
        ("GET", "/me/mfa"),
        ("POST", "/me/notify-email"),
    }
)

#: The 403 detail for a session confined by the set above. Clients match on it, so keep it stable.
NOTIFY_EMAIL_REQUIRED_DETAIL = (
    "notification address required; POST /me/notify-email to set one, then retry"
)

# The one exempt route above whose exemption serves an account with NO factor only. A pending
# session on a non-directory account that HAS one is refused here like anywhere else: a password change
# revokes every session, so without this a caller holding only the password could lock the real
# user out and sign them out everywhere (BACKLOG #1954, ASVS 6.3.3).
# AuthService.password_change_owes_factor decides it; the console's password page asks it too.
_PASSWORD_CHANGE_ROUTE = ("POST", "/me/password")

# BACKLOG #195a (ASVS 16.3.2): the permissions whose authorization GRANT is worth an audit row when the
# trail is NARROWED — the sensitive / state-changing / config / user-mgmt surface.
#
# THIS SET IS NO LONGER THE SHIPPED BEHAVIOUR. BACKLOG #1277 flipped `[diagnostics].audit_all_authz` to
# True, so on the default every grant is recorded and this set is consulted only when an operator sets
# the switch false. It used to be the shipped deviation from "audit every authorization decision", and
# its stated reason — console polling and the /ws/stats feed flooding the hash-chained audit log — named
# a surface that cannot reach here at all. The measurement that establishes that, and what the volume
# actually is, lives once at `config/settings.py` on the `audit_all_authz` field; do not restate it.
#
# The PHI-view grants (MESSAGES_VIEW_SUMMARY / _VIEW_RAW) are excluded under BOTH settings, because the
# PHI-access audit path already records those accesses (dedupe). The set is transport-agnostic so it
# holds identically for HTTP and the WebSocket; while it is in force, a further method != "GET" guard on
# HTTP drops a polled sensitive-permission READ (e.g. GET /approvals, which carries APPROVALS_APPROVE).
_GRANT_AUDIT_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.MESSAGES_REPLAY,
        Permission.MESSAGES_RESEND,
        Permission.MESSAGES_EDIT,
        Permission.MESSAGES_PURGE,
        Permission.CONNECTIONS_CONTROL,
        Permission.CONNECTIONS_TEST,
        Permission.DR_OPERATE,
        Permission.CLUSTER_CONTROL,  # ADR 0056: a planned failover moves the active-passive primary
        Permission.CONFIG_DEPLOY,
        Permission.CONFIG_VALIDATE,
        Permission.CODE_EDIT,
        Permission.SERVICE_CONFIGURE,
        Permission.USERS_MANAGE,
        Permission.APPROVALS_APPROVE,
        # Uploaded-logs writes (BACKLOG #125/#126): importing a PHI file at rest and destructively
        # deleting one are both state-changing. FILES_BROWSE is deliberately EXCLUDED (a PHI read with
        # its own upload.browse audit row + step-up, like the MESSAGES_VIEW_* grants above).
        Permission.FILES_UPLOAD,
        Permission.FILES_DELETE,
    }
)


#: The permissions whose grant a request on their own routes audits through another row rather
#: than the grant row: the PHI views through the PHI-access row, and FILES_BROWSE through its
#: ``upload.browse`` row. A gate-only check route for one writes the grant row instead
#: (:func:`record_check_grant`, ADR 0215 section 2), since it reads nothing those rows would name.
_CHECK_ROUTE_AUDITED_ELSEWHERE: frozenset[Permission] = _PHI_VIEW_PERMISSIONS | {
    Permission.FILES_BROWSE
}


def _grant_audit_permission(
    permissions: tuple[Permission, ...], *, audit_all: bool
) -> Permission | None:
    """The permission whose GRANT should be audited (BACKLOG #195a), or ``None`` when none qualifies.

    ``audit_all`` is REQUIRED rather than defaulted, and that is deliberate as of BACKLOG #1277. A
    default here would be a fifth place carrying a value for one posture, and it would be the one place
    nothing tests: both call sites pass the argument explicitly, so a stale ``= False`` could sit here
    indefinitely and silently hand the narrow, pre-#1277 trail to whatever calls this next.

    Under ``audit_all`` — ``[diagnostics].audit_all_authz``, which is the SHIPPED DEFAULT since BACKLOG
    #1277 — audit every route: the first permission that is **not** a PHI-view grant. With the switch
    off, only the sensitive ``_GRANT_AUDIT_PERMISSIONS`` set is audited (state-changing / config /
    user-mgmt). PHI-view grants (``MESSAGES_VIEW_SUMMARY`` / ``_VIEW_RAW``) stay excluded under BOTH
    settings because the PHI-access audit path already records those accesses (avoid double rows).

    Returning a single permission keeps the grant to ONE audit row per request even on a
    multi-permission route. That ceiling is what bounds the volume the flipped default adds, so it is a
    behavioural contract rather than an optimisation: a caller returning a list would multiply the
    trail by the route's permission count."""
    if audit_all:
        for permission in permissions:
            if permission not in _PHI_VIEW_PERMISSIONS:
                return permission
        return None
    for permission in permissions:
        if permission in _GRANT_AUDIT_PERMISSIONS:
            return permission
    return None


def get_auth(request: Request) -> AuthService | None:
    """The attached :class:`AuthService`, or ``None`` when auth is not configured."""
    auth: AuthService | None = getattr(request.app.state, "auth", None)
    return auth


def pending_credential_deadline(auth: AuthService, user: UserRecord | None) -> float | None:
    """The instant this account's admin-issued must-change credential stops working, or ``None``.

    BACKLOG #1141 (ASVS 6.4.5). Every route-layer surface that states the deadline of an unclaimed
    credential reads it HERE, so each one states the instant the login gate refuses on. The gate
    refuses when ``must_change_password`` is set and ``now`` is past
    :meth:`AuthService.initial_credential_deadline` of the STORED ``password_changed_at``. This
    mirrors both halves of that test and reads no clock of its own. ``None`` means the gate never
    refuses this credential on time: no such user, a password the holder chose, or
    ``[auth].initial_password_expiry_hours`` set to 0.

    No account is exempt by name. The first-run account named ``admin`` used to get ``None`` here,
    because the WP-3 sweep could retire it before this bound. ADR 0183 retired that account and its
    sweep, so an account an operator names ``admin`` is an ordinary account and gets its deadline.
    """
    if user is None or not user.must_change_password:
        return None
    return auth.initial_credential_deadline(user.password_changed_at)


async def pending_credential_deadline_for(auth: AuthService, user_id: str) -> float | None:
    """:func:`pending_credential_deadline` for an account named by id (one store read)."""
    return pending_credential_deadline(auth, await auth.store.get_user(user_id))


def initial_credential_window_hours(auth: AuthService) -> float | None:
    """How long a newly issued must-change credential lives, in hours, or ``None`` for no expiry.

    For text shown BEFORE the credential exists (the create-user form), when there is no stored stamp
    to anchor an instant to yet. It asks :meth:`AuthService.initial_credential_deadline` for the
    deadline of a credential stamped at the epoch, so the window comes from the same arithmetic the
    gate uses rather than from a second read of the setting.
    """
    deadline = auth.initial_credential_deadline(0.0)
    return None if deadline is None else deadline / 3600.0


def is_account_read_refusal(exc: BaseException) -> bool:
    """Whether ``exc``, raised by the checked account read the console makes through
    ``AdminHandlers.checked_user`` past the 404, 423 and 503 its handler answers, is a refusal
    rather than a defect (BACKLOG #5559 added items 6 and 10). A refusal is one of
    :func:`~messagefoundry.store.base.sealed_read_errors`, a refused store call or a record that
    cannot be decrypted, that is not one of :data:`~messagefoundry.audit_write.AUDIT_WRITE_DEFECTS`,
    which that function asks a caller to re-raise first. The one statement of that rule for the
    console, so its callers do not each pair the two sets, and the defect set is read on this side
    of the seam."""
    return isinstance(exc, sealed_read_errors()) and not isinstance(exc, AUDIT_WRITE_DEFECTS)


#: The 503 detail a route gives when it needs an auth service and none is attached. The gates give
#: it only when the app did not opt in to the open mode. The sign-in routes give it in the open
#: mode too: they have no service to sign in with. One text (vault BACKLOG #3216): those routes
#: used to say "not enabled", which named a switch that no longer exists.
AUTH_NOT_CONFIGURED = "authentication is not configured"


def open_mode(app_state: object) -> bool:
    """Whether this app runs in the open mode: no auth service attached, AND the opt-in flag set.

    The one spelling of the check (vault BACKLOG #3216). The request gates and the posture all ask
    here, so they cannot drift apart. Both halves are read every time: a service beside the flag
    still requires sign-in, and no service without the flag fails closed. A gate that has
    already found no service reads it once more here; that is the price of one spelling."""
    return getattr(app_state, "auth", None) is None and bool(
        getattr(app_state, "allow_no_auth", False)
    )


def _audit_all_authz(app_state: object) -> bool:
    """Whether to audit EVERY authorization grant, not just the sensitive set (ASVS 16.3.2 'all'
    verbosity, ``[diagnostics].audit_all_authz``, BACKLOG #244; ON by default since BACKLOG #1277).

    ``create_app`` always writes the attribute onto ``app.state``, and its own parameter defaults True,
    so every app built through the factory carries the shipped posture. The ``False`` fallback here
    covers only a hand-built ``app.state`` that never went through the factory — a test double or an
    embedder assembling state by hand. It stays False to PRESERVE THE PRIOR BEHAVIOUR of those callers:
    the narrow trail is what a hand-built state got before #1277, and nothing on such a state says its
    author wanted anything else. Both sides are pinned in ``tests/test_auth_hardening.py`` — this
    fallback for a hand-built state, and the wide shipped default through the factory.

    THAT IS A COMPATIBILITY ARGUMENT, NOT A SECURITY ONE, and it is weaker than the reason this
    docstring used to give. The old wording said a wider fallback would be "inventing a grant row for an
    app whose auth wiring is unknown". It would not be: every call site reads this only AFTER the
    permission check has passed — in :func:`require` the read sits below the permission loop, a derived
    gate's refusal row is written only after it (BACKLOG #1197), and :func:`authorize_ws` has the same
    shape — so a row written here would record a decision that really happened, and nothing would be
    invented. Revisit the argument rather than inherit it if this
    fallback is ever touched (BACKLOG #1421, cost 3)."""
    return bool(getattr(app_state, "audit_all_authz", False))


#: The 400 detail for a request carrying more than one ``Authorization`` header (BACKLOG #2454).
#: A fixed string: it names the rule, never a value.
REPEATED_AUTHORIZATION_DETAIL = "more than one Authorization header"


def sole_authorization(conn: HTTPConnection) -> str | None:
    """The request's one ``Authorization`` value, ``""`` when absent, ``None`` when it is repeated.

    Every read of ``Authorization`` on the engine and the web console goes through here
    (BACKLOG #2454, the mirror of #2051 at HTTP intake). Starlette's ``headers.get`` returns the
    FIRST of two same-named lines, while a front end may have checked the LAST, so the two would
    authenticate different credentials. A repeat is refused even when the values are identical,
    because a proxy may still split, merge or rewrite them. Takes either plane, as
    :func:`client_ip` does, so the WebSocket path cannot grow a second rule."""
    values = conn.headers.getlist("Authorization")
    if len(values) > 1:
        return None
    return values[0] if values else ""


class RepeatedCredentialError(HTTPException):
    """A 400 for a request carrying a credential more than once (BACKLOG #2454).

    ``credential`` names WHICH credential was repeated, as a fixed label (``authorization`` or
    ``session_cookie``), never its value. The exception handler ``add_auth_routes`` installs
    answers it with :func:`record_repeated_credential` and then the ordinary 400. It carries no
    ``WWW-Authenticate``: a 400 is not an authentication challenge."""

    def __init__(self, credential: str, detail: str) -> None:
        super().__init__(status.HTTP_400_BAD_REQUEST, detail)
        self.credential = credential


class ConfigWriteNotRecorded(HTTPException):
    """A 503 for a connection flag toggle the store did not confirm with its audit row (BACKLOG
    #2623). ``pipeline.engine.ConnectionFlagNotRecorded`` says what it leaves unknown.

    The connection flag handler raises it in place of a plain 503, so the console's flag route can
    name this refusal's fix by its TYPE rather than by its status (BACKLOG #3811). The JSON route
    answers other 503s, at least ``_get_engine``'s "engine not started" and
    ``RequestTimeoutMiddleware``'s deadline. Neither comes out of the console route's call to the
    handler: the first answers before that call, and the deadline cancels the route and answers the
    browser itself. So keying on the status held only because nothing in the handler itself raised
    another 503; a later change to the handler could. The HTTP answer is the
    ordinary 503 with ``detail``. Defined here because this is the leaf module the console imports,
    and the seam snapshot records what it imports from it."""

    def __init__(self, detail: str) -> None:
        super().__init__(status.HTTP_503_SERVICE_UNAVAILABLE, detail)


#: How much of the request path the repeated-credential line and row keep.
_REPEATED_PATH_MAX = 256


async def record_repeated_credential(conn: Request | WebSocket, credential: str) -> None:
    """Make a repeated-credential refusal visible, as #2051's intake refusal is (BACKLOG #2454).

    A WARNING line always, and an ``auth.repeated_credential`` audit row when an auth service is
    attached. Neither carries the header or cookie value: the line and the row name the credential
    by label, the path and the caller's address. The row is charged to its own limiter first
    (``AuthService.allow_repeated_credential_audit``), as #2051 charges its refusal to a budget,
    because this is an unauthenticated request and an uncharged row would let anyone grow
    ``audit_log`` without bound. That budget is NOT the sign-in one, so a flood of these refusals
    cannot refuse a sign-in. Over budget, the line is written and the row is not, which is how
    ``GET /ui/sso`` treats its own refusals. The audit write is fail-soft: a store fault cannot
    turn the 400 into a 500."""
    client = client_ip(conn)
    # Starlette has already percent-decoded the path, so it can hold a line break or run long.
    # Bounded for both sinks. The log line passes it, and the peer, through scrub_log_argument.
    path = conn.url.path[:_REPEATED_PATH_MAX]
    auth: AuthService | None = getattr(conn.app.state, "auth", None)
    audited = False
    if auth is not None and auth.allow_repeated_credential_audit(client):
        try:
            await auth.audit_repeated_credential(credential, path, client=client)
            audited = True
        except Exception as exc:  # noqa: BLE001 - fail-soft, as #2051's sink is
            log.warning("repeated-credential audit write failed: %s", safe_exc(exc))
    # Every request-derived value is scrubbed at the call site for CodeQL py/log-injection;
    # scrub_log_argument says why. The peer can come from X-Forwarded-For behind a trusted proxy.
    # The label is one of this module's fixed strings, and `audited` is a bool.
    log.warning(
        "API credential refused: repeated %s; peer=%s path=%s audited=%s",
        scrub_log_argument(credential),
        scrub_log_argument(client or "unknown"),
        scrub_log_argument(path),
        audited,
    )


def authorization_header(request: Request) -> str:
    """:func:`sole_authorization` for an HTTP route: a repeated header is refused with 400.

    400 and not 401, as #2051 answers at intake: the request is malformed, and no credential in it
    was compared. The header name is public here, so unlike #2051's configurable intake header the
    refusal tells a caller nothing it did not know. The raise is a :class:`RepeatedCredentialError`,
    which the handler logs, audits and charges (:func:`record_repeated_credential`)."""
    value = sole_authorization(request)
    if value is None:
        raise RepeatedCredentialError("authorization", REPEATED_AUTHORIZATION_DETAIL)
    return value


def bearer_token(request: Request) -> str | None:
    """Extract a ``Bearer`` token from the Authorization header, if present.

    Raises 400 when the header is repeated (:func:`authorization_header`)."""
    header = authorization_header(request)
    if header.startswith("Bearer "):
        return header[len("Bearer ") :].strip() or None
    return None


async def bearer_token_dependency(request: Request) -> str | None:
    """:func:`bearer_token` for use in ``Depends``, so FastAPI calls it on the event loop.

    FastAPI runs a plain ``def`` dependency on an AnyIO worker thread, and that pool is what ASVS
    15.4.4 asks us not to spend on work that never blocks (BACKLOG #2448, a #1195 follow-up).
    :func:`bearer_token` stays sync because engine code calls it directly in many places. Put this
    wrapper in ``Depends``, never the sync function: ``tests/test_thread_pool_fairness_baseline.py``
    fails when a route declares a sync dependency. The wrapper is safe only because the header read
    never blocks. A helper that does block needs a thread, and that test's allow-list says where."""
    return bearer_token(request)


def client_ip(conn: HTTPConnection) -> str | None:
    """The caller's client address: the one login records on the session as its anchor, on both
    the JSON auth routes and the console. Used by the WP-L3-13 new-client-IP risk signal so the
    comparison is apples-to-apples, and — since ADR 0150 — as the ``client`` recorded on audit rows.
    The per-IP rate limiters and the ``[security].allowed_client_networks`` gate read it too, at
    least. ``tests/test_client_ip_single_extractor.py`` fails on a new raw read of the client
    address, for the shapes its docstring lists (BACKLOG #2289). It is public
    (not ``_``-prefixed) precisely so audit callers REUSE this one extraction rather than growing a
    second, divergent notion of "the client address": two extractors would eventually disagree about
    proxy handling and the audit trail would contradict the risk signal.

    **Takes either plane, and that is what the no-second-extractor rule above requires here.**
    :func:`authorize_ws` audits the same three authorization outcomes :func:`require` does, over a
    :class:`WebSocket` rather than a :class:`Request`, so a WS-only extractor is exactly the second
    notion this docstring forbids. Widening costs nothing structural: ``scope`` is ONE attribute of
    starlette's ``HTTPConnection``, which both classes inherit unchanged and which carries
    ``scope["client"]`` on both planes, so this is the same read on both planes rather than two
    reads that agree today. The parameter is ``conn`` rather than
    ``request`` for the same reason, matching ``_auth.session_cookie_name``. It is typed as that base
    class so the raw-ASGI network gate, which holds a scope and no Request, can build
    one from that scope rather than read the scope a second way (BACKLOG #2289).

    Behind a declared trusted proxy this already resolves to the real client:
    uvicorn runs with ``forwarded_allow_ips`` built from ``settings.api.trusted_proxies`` (``__main__.py``,
    ``uvicorn_trusted_hosts``; defaults to ``[]`` = trust nothing), and an off-loopback proxied bind is gated to require it. The
    residual is the inherent limit that an in-process per-IP limiter cannot stop pure source-IP
    rotation by a directly-reachable attacker (SEC-024). The real brute-force bounds are the global
    ceiling and the per-account lockout, applied to both the password and the MFA factor.

    **It parses no forwarding header, ever, and must not start.** The
    ``[security].allowed_client_networks`` gate decides on this value (``api/client_networks.py``),
    so a header read here would let any caller spoof its way past that gate. uvicorn is the API's one
    ``X-Forwarded-For`` trust point (ADR 0151, D-1); the inbound HTTP listener's own, for its
    failed-attempt budget only, never reaches this value (BACKLOG #5525).

    It reads ``scope["client"][0]`` itself, the item the gate judged before BACKLOG #2289, rather
    than starlette's ``conn.client``: that builds ``Address(*scope["client"])`` and raises
    ``TypeError`` on any shape but a pair, which would turn the gate's 403 into a 500. So a tuple or
    list of any length is judged by its first item, and loopback in a four-item IPv6 tuple stays
    allowed. A first item that is not a ``str``, or a client that is not a tuple or list, answers
    ``None``, the "no address" the gate refuses with its 403. Before BACKLOG #2289 such a host
    reached the gate as-is."""
    peer = conn.scope.get("client")
    host = peer[0] if isinstance(peer, (tuple, list)) and peer else None
    return host if isinstance(host, str) else None


def _credential_lapsed(deadline: float | None, now: float) -> bool:
    """Whether a must-change refusal states the temporary credential as lapsed: a readable
    deadline strictly before ``now``, as the sign-in gate compares."""
    return deadline is not None and deadline_utc(deadline) is not None and now > deadline


def _password_change_required(
    deadline: float | None, *, suffix: str = "", now: float | None = None
) -> str:
    """The 403 detail for a must-change session, naming the credential's deadline when it has one.

    ``suffix`` names the next step the session can take (``_MUST_CHANGE_NEXT_SUFFIX``: the
    factor or the enrolment), appended.

    A deadline already passed is stated in the past tense with the one remedy left, and no
    ``suffix``: no step the session takes can revive the credential (BACKLOG #2298). The session
    check ends such a session before this runs, so it is reached only when the deadline passes
    between that check and this read. Strictly after, as the sign-in gate compares. ``now``
    defaults to the clock; a caller that also judges the lapse passes the instant it used."""
    when = None if deadline is None else deadline_utc(deadline)
    if when is None:
        return "password change required" + suffix
    if _credential_lapsed(deadline, time.time() if now is None else now):
        return (
            f"password change required; the temporary password stopped working at {when};"
            " ask an administrator to reset it"
        )
    return f"password change required; the temporary password stops working at {when}" + suffix


async def _password_change_next(auth: AuthService, token: str | None, *, enrol_first: bool) -> str:
    """The step a must-change session takes next: the one target its refusal's
    :data:`MUST_CHANGE_NEXT_HEADER` and its detail suffix (:data:`_MUST_CHANGE_NEXT_SUFFIX`) are
    both derived from, so the two cannot name different steps.

    ADR 0215 section 2, in the order the web console's ``must_change_target`` asks: a factor the
    session owes first (BACKLOG #1954), then enrolment (ADR 0197 Amendment A), otherwise the
    password change. The factor comes before enrolment because the enrolment routes refuse a
    session that owes a factor its account holds until it proves it (BACKLOG #1951). Asked on the
    refusal path only, so an admitted request pays nothing for it. It names where to go and decides
    nothing: the gate has already refused.

    ``password_change_owes_factor`` answers True for a session or user that no longer exists, so a
    True counts only while the token still resolves, the console's BACKLOG #1974 rule. A store
    fault on either read keeps the 403 rather than turning it into a 500, as :func:`_step_up_refusal`
    does for its wording read, and is taken as owing no factor; the enrolment and password
    answers then follow as for any other session."""
    try:
        owes_factor = await auth.password_change_owes_factor(token) and (
            await auth.identity_for_token(token, activity=False) is not None
        )
    except AUDIT_WRITE_DEFECTS:
        raise
    except store_call_errors() as exc:
        log.warning(
            "a must-change refusal could not read whether the session owes a factor (%s); it is"
            " answered as owing none",
            type(exc).__name__,
            exc_info=True,
        )
        owes_factor = False
    if owes_factor:
        return MUST_CHANGE_NEXT_VERIFY_FACTOR
    if enrol_first:
        return MUST_CHANGE_NEXT_ENROL_FACTOR
    return MUST_CHANGE_NEXT_ROTATE


#: The must-change refusal's detail suffix for each next step :func:`_password_change_next` names.
_MUST_CHANGE_NEXT_SUFFIX: dict[str, str] = {
    MUST_CHANGE_NEXT_VERIFY_FACTOR: _VERIFY_FACTOR_SUFFIX,
    MUST_CHANGE_NEXT_ENROL_FACTOR: _ENROL_FIRST_SUFFIX,
    MUST_CHANGE_NEXT_ROTATE: "",
}


# --- Answering before the request body is read (vault BACKLOG #2739) ---------------------------------
# FastAPI reads and decodes a declared request body BEFORE it solves a route's dependencies, and the
# sign-in check is a dependency. So a gated route that declared a body answered a caller with no
# session from the body parser (422, or 400) and not with the gate's refusal. The owner ruled on
# 2026-10-02 that the refusal comes first.
#
# The mechanism is ONE route class, :class:`AuthenticatedBeforeBodyRoute`, set on the app's router.
# No route opts in and no list names the routes. For a route that declares a body and carries a
# gate it runs, in the order FastAPI would run them, each dependency up to and including the gate
# that is marked as able to answer before the body, and only then lets FastAPI read the body. A
# dependency is marked in one of two ways: :func:`answers_before_body` for a guard that sits ahead
# of a gate, and :func:`_gate` for a ``require*()`` closure, whose step is its AUTHENTICATION step
# alone.
#
# THE GATE ITSELF IS UNCHANGED, AND NOTHING IS HANDED TO IT. After the body is read FastAPI runs the
# gate as the dependency it always was, and the gate resolves the caller again. So a session
# revoked while the body was arriving is refused, as it was before. Handing the gate the identity
# resolved before the body would save that second lookup, and was tried: it let a session revoked
# mid-upload through the routes the factor gate exempts. The second lookup is the price: it reads
# the session, its user and the user's roles, and only a signed-in request to a route with a body
# pays it.
#
# Everything else a gate does still runs once, after the body: must-change, the factor gate, the
# permission loop and its audit rows, pacing and step-up. So a signed-in caller the gate then
# refuses still gets the parser's answer first for a body that does not parse, as before.

#: The function attribute a dependency carries its :class:`BeforeBody` under.
_BEFORE_BODY_ATTR = "__before_body__"

_Gate = Callable[[Request], Awaitable[Identity]]
_Step = Callable[[Request], Awaitable[object]]


@dataclass(frozen=True, slots=True)
class BeforeBody:
    """What one dependency contributes to the check that runs before a request body is read."""

    #: Raises the dependency's own refusal, or returns. Its return value is not used.
    step: _Step
    #: True for a ``require*()`` gate. The early check runs nothing past the first one.
    authenticates: bool


def before_body_of(call: object) -> BeforeBody | None:
    """The :class:`BeforeBody` a dependency was marked with, or ``None`` when it carries none."""
    found = getattr(call, _BEFORE_BODY_ATTR, None)
    return found if isinstance(found, BeforeBody) else None


def answers_before_body[G: _Step](guard: G) -> G:
    """Mark a guard that sits AHEAD of a gate, so the early check runs it first, as FastAPI would.

    For a dependency that only reads ``app.state`` and either returns or raises, such as "no engine
    is attached". The early check calls it and FastAPI then calls it again, so it must have no side
    effect and must give the same answer both times. Without the mark an unauthenticated caller
    would get the gate's refusal where today it gets this guard's, which is a second answer for
    one request shape."""
    setattr(guard, _BEFORE_BODY_ATTR, BeforeBody(guard, authenticates=False))
    return guard


# --- Every route declares its authorization (vault BACKLOG #2604) -----------------------------------
# ``create_app`` installs :func:`refuse_undeclared_route` as an APP-LEVEL dependency, so it runs ahead of
# every route's own dependencies on every route registered on the app. It refuses a matched route
# unless the route DECLARES how it is authorized, in one of two ways:
#
# * a top-level dependency carrying the gate mark, which every ``require*()`` factory here and every
#   ``require_ui*()`` factory in the web console sets through :func:`mark_route_gate`; or
# * an endpoint marked :func:`public_route` with a reason, for the sign-in entry points and the other
#   routes that are anonymous by design. A WebSocket endpoint that authorizes inside its own body is
#   marked :func:`authorizes_in_body` instead, which an HTTP route may not use.
#
# A gate is recognised by its mark, never by its name. The route walk in
# ``scripts/security/route_gates.py`` reads the same mark, so a dependency that is merely NAMED like a
# gate reads as no gate at all, to both.
#
# WHAT IT DOES NOT COVER, at least:
#
# * A route inside a MOUNTED application. A mount carries no dependencies, so the refusal never runs
#   there. ``/ui/static`` is the only mount the engine serves, and a test pins that.
# * A Starlette ``Route`` added outside FastAPI's routing, which also has no dependencies. The only
#   ones are the interactive docs and the schema, which ``expose_docs`` turns on.
# * A gate nested inside another dependency, or added only by an ``include_router`` call. The check
#   reads a route's own top-level dependencies, so such a route is refused, which is the safe side.
#
# It does not check that a gate is correct, only that the route declared one. The mark is the
# declaration, and a factory that sets it takes on the duty to enforce.

#: The function attribute a gate dependency carries. Its value is ``True``.
_ROUTE_GATE_ATTR = "__route_gate__"
#: The function attribute an endpoint carries its :class:`RouteDeclaration` under.
_ROUTE_DECLARATION_ATTR = "__route_declaration__"

#: The ``detail`` of the refusal, so a caller and a test can tell it from a gate's own answer.
UNDECLARED_ROUTE_DETAIL = "this route declares no authorization"


@dataclass(frozen=True, slots=True)
class RouteDeclaration:
    """How an endpoint with no gate dependency is authorized, and why."""

    #: True for a route anonymous by design. False for a WebSocket endpoint that authorizes in its
    #: own body.
    public: bool
    #: Why. Never empty: a declaration with no reason is refused when it is made.
    reason: str


def mark_route_gate[G: Callable[..., Any]](gate: G) -> G:
    """Mark a gate dependency, so the route check and the route walk know it as one.

    Returns the SAME function object. Call it only from a factory whose dependency enforces
    authentication; the mark is what every route check trusts."""
    setattr(gate, _ROUTE_GATE_ATTR, True)
    return gate


def is_route_gate(call: object) -> bool:
    """True when ``call`` carries the gate mark :func:`mark_route_gate` sets."""
    return getattr(call, _ROUTE_GATE_ATTR, None) is True


def _declare[F: Callable[..., Any]](public: bool, reason: str) -> Callable[[F], F]:
    if not reason.strip():
        raise ValueError("a route declaration needs a reason")

    def mark(endpoint: F) -> F:
        setattr(endpoint, _ROUTE_DECLARATION_ATTR, RouteDeclaration(public, reason))
        return endpoint

    return mark


def public_route[F: Callable[..., Any]](reason: str) -> Callable[[F], F]:
    """Declare an endpoint anonymous by design. Apply it BELOW the route decorator."""
    return _declare(True, reason)


def authorizes_in_body[F: Callable[..., Any]](reason: str) -> Callable[[F], F]:
    """Declare a WebSocket endpoint that authorizes inside its own body. Refused on an HTTP route."""
    return _declare(False, reason)


def route_declaration_of(endpoint: object) -> RouteDeclaration | None:
    """The :class:`RouteDeclaration` an endpoint was marked with, or ``None``."""
    found = getattr(endpoint, _ROUTE_DECLARATION_ATTR, None)
    return found if isinstance(found, RouteDeclaration) else None


def _top_level_calls(route: object) -> list[object]:
    """The calls of ``route``'s top-level dependencies, the only ones the route check reads."""
    dependencies = getattr(getattr(route, "dependant", None), "dependencies", None) or ()
    return [dependency.call for dependency in dependencies]


def route_has_gate(route: object) -> bool:
    """True when one of ``route``'s top-level dependencies carries the gate mark."""
    return any(is_route_gate(call) for call in _top_level_calls(route))


def refusal_runs_on(route: object) -> bool:
    """True when :func:`refuse_undeclared_route` is among ``route``'s top-level dependencies, which
    is how ``create_app`` installs it on every route registered on the app."""
    return any(call is refuse_undeclared_route for call in _top_level_calls(route))


def route_is_declared(route: object, *, websocket: bool) -> bool:
    """True when ``route`` declares its authorization, as the module note above defines it."""
    if route_has_gate(route):
        return True
    declared = route_declaration_of(getattr(route, "endpoint", None))
    if declared is None:
        return False
    return declared.public or websocket


#: The route attribute that caches :func:`route_is_declared`. A route's dependencies and endpoint are
#: fixed once it is registered, so the answer is worked out on its first request only.
_DECLARED_CACHE_ATTR = "_mefor_route_declared"
#: The route attribute that holds a refused route's :class:`_RefusalTally`.
_REFUSALS_ATTR = "_mefor_route_refusals"

#: The shortest gap between two ERROR lines for one refused route (vault BACKLOG #2846). The first
#: refusal is always logged, and a burst costs one line a minute. Each line carries how many
#: refusals came since the previous one. Refusals after a burst's last line are held only in the
#: in-process tally (:func:`undeclared_route_refusals`). They reach the log only with the first
#: refusal of that route that comes at least this long after the last line; no timer flushes them.
#: That is deliberate (vault BACKLOG #2954): ``GET /security/posture`` reports the count, logged or
#: not, through :func:`undeclared_route_refusal_counts`, which says what that walk misses. The count
#: is not persisted, so a restart loses it, and with it the refusals no line reported.
REFUSAL_LOG_INTERVAL_SECONDS = 60.0


@dataclass(slots=True)
class _RefusalTally:
    """How often one route was refused, and how many of those no log line has reported yet."""

    total: int = 0
    unlogged: int = 0
    logged_at: float | None = None


#: The tally for a refusal with no matched route in its scope. FastAPI always sets one, so this is
#: a fallback that keeps such a refusal counted and throttled rather than logged every time.
_UNKNOWN_ROUTE_REFUSALS = _RefusalTally()


def undeclared_route_refusals(route: object) -> int:
    """How many requests :func:`refuse_undeclared_route` has refused on ``route`` in this process."""
    tally = getattr(route, _REFUSALS_ATTR, None)
    return tally.total if isinstance(tally, _RefusalTally) else 0


#: The key :func:`undeclared_route_refusal_counts` reports :data:`_UNKNOWN_ROUTE_REFUSALS` under. It
#: cannot be mistaken for a route, because every path template starts with ``/``.
UNKNOWN_ROUTE_KEY = "<unknown>"


def undeclared_route_refusal_counts(routes: Sequence[BaseRoute]) -> dict[str, int]:
    """How many requests :func:`refuse_undeclared_route` refused in this process, by path TEMPLATE.

    ``routes`` is an app's top-level route list. The key is a template, never a request's path, so
    no identifier a caller put in a URL is reported. Only counted routes appear, sorted by key, so
    an empty result means only that this walk found no count in this process.

    * FastAPI keeps a router added by ``include_router`` as one opaque entry, so the walk unpacks
      every include and keys a route by the template it is served under, prefix included.
    * An API route keeps its count on the route object itself. Served under several templates, by
      two includes or by an include and a direct registration, it holds one count, keyed by those
      templates joined with ``", "``. A router shared by two apps in one process shares its counts.
    * An included WebSocket keeps its count on the copy FastAPI rebuilds to serve it, one copy per
      include, so each include has its own count and key. FastAPI rebuilds the copies when the
      router's routes change, and a rebuilt copy starts at zero.
    * Routes that share a template but not an object, such as a GET and a POST, are summed.
    * :data:`UNKNOWN_ROUTE_KEY` reports a refusal whose scope named no route. FastAPI sets one on
      every route it matches, and an unmatched path never runs the refusal, so it is a fallback, not
      a count of unmatched paths. That tally is module-wide, shared by every app in this process.

    It does NOT walk, at least: a mounted application, which never runs this app's refusal and
    keeps any count of its own refusal on its own routes, which this walk does not report; and the
    low-priority routes FastAPI keeps apart, such as a frontend group, which the engine registers
    none of (``scripts/security/route_gates.py`` refuses one). The refusal's log line names a route
    by the same key (vault BACKLOG #2956)."""
    counts: Counter[str] = Counter()
    for holder, paths in _served_templates(routes).values():
        if total := undeclared_route_refusals(holder):
            counts[_refusal_key(holder, paths)] += total
    if _UNKNOWN_ROUTE_REFUSALS.total:
        counts[UNKNOWN_ROUTE_KEY] += _UNKNOWN_ROUTE_REFUSALS.total
    return dict(sorted(counts.items()))


def _holder_of(context: RouteContext) -> tuple[BaseRoute, str | None]:
    """``(holder, template)`` for one served route: the object a refusal's count lands on, and the
    path it is served under, prefix included. :func:`undeclared_route_refusal_counts` says which
    object that is for an API route and for an included WebSocket.

    The rebuilt copy is read from the context's effective-route record, never through
    ``RouteContext``'s attribute fallback. From FastAPI 0.143.1, a context whose record holds a
    rebuilt copy answers its properties and its fallback from that copy, which has no
    ``starlette_route``, so a read through the fallback finds none and would drop an included
    WebSocket's count. Both names are private to FastAPI and read with a ``None`` default, so a
    release that renamed one would under-report rather than fail ``GET /security/posture``;
    ``tests/test_route_deny_default.py`` reds on such a release."""
    rebuilt = getattr(getattr(context, "_route_context", None), "starlette_route", None)
    if isinstance(rebuilt, BaseRoute):
        return rebuilt, getattr(rebuilt, "path", None)
    return context.original_route, context.path


def _served_templates(routes: Sequence[BaseRoute]) -> dict[int, tuple[BaseRoute, set[str]]]:
    """``{id(holder): (holder, templates)}`` for every route ``routes`` serves, includes unpacked."""
    served: dict[int, tuple[BaseRoute, set[str]]] = {}
    for context in iter_route_contexts(routes):
        holder, path = _holder_of(context)
        _, paths = served.setdefault(id(holder), (holder, set()))
        if path:
            paths.add(path)
    return served


def _refusal_key(holder: object, paths: set[str]) -> str:
    """The key a refused route is reported and logged under: its templates, joined."""
    return ", ".join(sorted(paths)) or f"<{type(holder).__name__} with no path>"


def _logged_key(route: object, routes: Sequence[BaseRoute]) -> str:
    """The key :func:`undeclared_route_refusal_counts` reports ``route``'s count under, for the log.

    FastAPI hands the refusal an included API route as the router holds it, with no include prefix,
    so the templates are found by walking ``routes``. A route that walk does not reach is named by
    its own template, which lacks any prefix the walk would have added. That is at least a route
    under a ``Mount`` that carries the refusal itself: ``create_app`` installs the refusal on the
    app, and a mount's routes do not inherit it. The posture does not report such a route at all.
    The walk is a diagnostic, so a failure in it also names the route by its own template, rather
    than turn the refusal into an error."""
    if route is None:
        return UNKNOWN_ROUTE_KEY
    try:
        _, paths = _served_templates(routes).get(id(route), (route, set()))
    except (AttributeError, LookupError, TypeError, ValueError, RuntimeError):
        log.warning(
            "could not work out the posture key of a refused route; naming it by its own template",
            exc_info=True,
        )
        paths = set()
    own = getattr(route, "path", None)
    return _refusal_key(route, paths or ({own} if own else set()))


def _record_refusal(route: object, routes: Sequence[BaseRoute]) -> None:
    """Count one refusal of ``route``, and log it at ERROR at most once per interval.

    The line names the route's path TEMPLATE and the counts, never the request: no query string,
    header or body reaches the log. ``routes`` is the refusing app's top-level route list. The name
    is the key :func:`undeclared_route_refusal_counts` reports this count under, so the log and
    ``GET /security/posture`` name a refusal alike (vault BACKLOG #2956). It is worked out only when
    a line is written; :func:`_logged_key` says what it misses."""
    _count_and_log(
        _tally_on(route, _REFUSALS_ATTR, _UNKNOWN_ROUTE_REFUSALS),
        "refused route %s: it has no gate dependency and no public declaration",
        lambda: _logged_key(route, routes),
    )


def _tally_on(route: object, attr: str, fallback: _RefusalTally) -> _RefusalTally:
    """The :class:`_RefusalTally` ``route`` holds under ``attr``, made on first use; ``fallback``
    when there is no route."""
    if route is None:
        return fallback
    tally = getattr(route, attr, None)
    if not isinstance(tally, _RefusalTally):
        tally = _RefusalTally()
        setattr(route, attr, tally)
    return tally


def _count_and_log(tally: _RefusalTally, message: str, key: Callable[[], str]) -> None:
    """Count one refusal on ``tally``, and log ``message`` (one ``%s``, the route's ``key``) at
    ERROR at most once per :data:`REFUSAL_LOG_INTERVAL_SECONDS`, with the counts appended."""
    tally.total += 1
    tally.unlogged += 1
    now = time.monotonic()
    if tally.logged_at is not None and now - tally.logged_at < REFUSAL_LOG_INTERVAL_SECONDS:
        return
    log.error(
        message + " (%d refusals since the last log line, %d in all)",
        key(),
        tally.unlogged,
        tally.total,
    )
    tally.logged_at = now
    tally.unlogged = 0


async def refuse_undeclared_route(connection: HTTPConnection) -> None:
    """The app-level dependency: refuse a matched route that declares no authorization.

    An HTTP caller gets 403 with :data:`UNDECLARED_ROUTE_DETAIL`. A WebSocket is closed with policy
    violation (1008) before it is accepted. Either way the route is a defect in the code that
    registered it, so every refusal is counted, and an ERROR line is written at most once per
    :data:`REFUSAL_LOG_INTERVAL_SECONDS` for each route. That constant says what the log misses."""
    websocket = connection.scope.get("type") == "websocket"
    route = connection.scope.get("route")
    declared = getattr(route, _DECLARED_CACHE_ATTR, None)
    if declared is None:
        declared = route_is_declared(route, websocket=websocket)
        if route is not None:
            setattr(route, _DECLARED_CACHE_ATTR, declared)
    if declared:
        return
    _record_refusal(route, getattr(connection.scope.get("app"), "routes", None) or ())
    if websocket:
        raise WebSocketException(status.WS_1008_POLICY_VIOLATION)
    raise HTTPException(status.HTTP_403_FORBIDDEN, UNDECLARED_ROUTE_DETAIL)


# --- An in-body WebSocket is accepted only after a gate admitted it (vault BACKLOG #2955) -----------
# ``authorizes_in_body`` says a WebSocket endpoint runs its own gate before ``accept()``, and the
# route walk reads that gate as a call in the body. A call is not proof the body acts on it: a body
# that ignored a refusal, or never reached its gate, would still accept. So :func:`authorize_ws`,
# and the web console's ``authorize_ui_ws`` on a browser handshake, record on the handshake's scope
# whether they admitted the caller, through :func:`record_ws_gate`,
# and :class:`WebSocketAcceptGate` refuses ``websocket.accept``, and a denial response of any
# status, on a socket whose scope does not read admitted. When the latest recorded answer is a
# refusal, it refuses accept on every socket, whatever its route declares. A scope that records no
# answer still passes where the route declares its authorization some other way: a gate dependency,
# which ran before the body did, or a
# ``public_route`` mark. An undeclared socket the refusal reaches never gets this far, because
# :func:`refuse_undeclared_route` refuses it first; one outside the refusal, such as a socket in a
# mount, is refused here at accept instead unless a gate it calls records an admission.
#
# The LATEST gate's answer stands: a refusal clears an earlier admission, so a body that ignores a
# stricter gate's refusal after a laxer gate admitted the caller is still refused, and so is one
# whose route a gate dependency admitted first. That holds only for a gate that records: a gate
# that finds the handshake is not its own to judge records nothing, as the web console's cookie
# gate does for a native client, which sends no Origin. The record is a flag, not an identity: it
# does not say which permission the route needed. The route walk reads which permissions the body
# asks for, and refuses an endpoint body that calls ``record_ws_gate`` by that name.

#: The scope key a WebSocket gate sets to record its answer: ``True`` admitted, ``False`` refused.
_WS_GATE_ADMITTED_KEY = "mefor.ws_gate_admitted"
#: The route attribute that holds the :class:`_RefusalTally` of accepts :class:`WebSocketAcceptGate`
#: refused there. Apart from the undeclared-route tally, so neither count includes the other. Unlike
#: that tally, NOTHING reports it: ``GET /security/posture`` does not read it. Refusals after a
#: burst's last log line reach the log only as the count on the next line for that route.
_ACCEPT_REFUSALS_ATTR = "_mefor_accept_refusals"
#: The tally for a refused accept whose scope named no route.
_UNKNOWN_ROUTE_ACCEPT_REFUSALS = _RefusalTally()


def record_ws_gate(websocket: HTTPConnection, *, admitted: bool) -> None:
    """Record on ``websocket``'s scope whether a gate admitted its caller, replacing any earlier
    answer. Only a gate calls this; ``scripts/security/route_gates.py`` refuses an endpoint body
    that calls it by this name."""
    websocket.scope[_WS_GATE_ADMITTED_KEY] = admitted


def ws_accept_allowed(scope: Mapping[str, Any]) -> bool:
    """Whether :class:`WebSocketAcceptGate` lets this WebSocket scope's ``accept`` through."""
    answer = scope.get(_WS_GATE_ADMITTED_KEY)
    if answer is not None:
        # The latest recorded answer decides on every socket, a public or dependency-gated one
        # included.
        return answer is True
    route = scope.get("route")
    if route is not None:
        # As the HTTP rule reads it: a gate dependency or a public mark; an in-body mark is not
        # enough. A gate dependency that recorded nothing is trusted to have admitted the caller
        # once it returned. On such a route, a denial response sent for any dependency's raise
        # passes here too.
        return route_is_declared(route, websocket=False)
    # FastAPI's router sets no route for a plain Starlette WebSocket route: the endpoint's own public
    # mark, when the scope names one, is the only declaration left to read.
    declared = route_declaration_of(scope.get("endpoint"))
    return declared is not None and declared.public


def _record_refused_accept(scope: Scope) -> None:
    """Count and log a refused accept as :func:`_record_refusal` does, naming the route by the
    same key, a path template and never the request's path."""
    route = scope.get("route")
    routes = getattr(scope.get("app"), "routes", None) or ()
    _count_and_log(
        _tally_on(route, _ACCEPT_REFUSALS_ATTR, _UNKNOWN_ROUTE_ACCEPT_REFUSALS),
        "refused accept on WebSocket route %s: the latest recorded gate answer was a refusal, or"
        " none was recorded and the route has no gate dependency or public_route mark",
        lambda: _logged_key(route, routes),
    )


class WebSocketAcceptGate:
    """Refuse ``websocket.accept`` on a WebSocket whose latest recorded gate answer is a refusal, or
    with none and neither a gate dependency nor a ``public_route`` mark, as the note above says.

    Pure ASGI, wrapping ``send`` only. The refusal is a policy-violation close sent in place of the
    accept, or of a denial response of any status, so the handshake fails exactly as a gate's own
    pre-accept refusal does; the header floor outside turns it into a 403 where the server allows
    one. The handler then gets a
    :class:`WebSocketException`, which Starlette answers with a close this wrapper drops, because
    the socket is already closed. A refused denial response's body is dropped instead of raising.
    Every later message but a close raises the same exception."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "websocket":
            await self.app(scope, receive, send)
            return
        accepted = refused = False

        async def guarded_send(message: Message) -> None:
            nonlocal accepted, refused
            if accepted:
                await send(message)
                return
            kind = message.get("type")
            if refused:
                # The refusal already closed the socket: a close, or the rest of a refused denial
                # response, is dropped; anything else is refused again.
                if kind in ("websocket.close", "websocket.http.response.body"):
                    return
                raise WebSocketException(status.WS_1008_POLICY_VIOLATION)
            # A denial response is an HTTP answer the body chooses, its status, headers and body
            # alike, so it needs an admitted caller just as an accept does. Refused, it becomes the
            # same bodyless refusal a gate's own pre-accept close gets.
            if kind in ("websocket.accept", "websocket.http.response.start"):
                if not ws_accept_allowed(scope):
                    refused = True
                    # A refusal status after a gate's recorded refusal is that gate refusing, as it
                    # should. An accept, a denial no gate answered for, or a non-refusal status
                    # after a refusal is a body that did not act on its gate: a defect.
                    gate_refusing = (
                        kind == "websocket.http.response.start"
                        and scope.get(_WS_GATE_ADMITTED_KEY) is False
                        and int(message.get("status", 0)) >= 400
                    )
                    if not gate_refusing:
                        _record_refused_accept(scope)
                    await send({"type": "websocket.close", "code": status.WS_1008_POLICY_VIOLATION})
                    if kind == "websocket.accept":
                        raise WebSocketException(status.WS_1008_POLICY_VIOLATION)
                    # A denial response ends the handshake anyway, and Starlette cannot answer a
                    # raise from inside one; its body is dropped above.
                    return
                accepted = kind == "websocket.accept"
            await send(message)

        await self.app(scope, receive, guarded_send)


def _gate(dependency: _Gate, authenticate: _Step) -> _Gate:
    """Mark a ``require*()`` closure as a gate, with the step that authenticates its caller.

    Returns the SAME function object. The route-gate walk recognises a gate by the mark
    :func:`mark_route_gate` sets and reads its permissions from the closure cells (see
    :func:`require`); neither attribute changes those.

    A factory whose gate refuses AHEAD of its sign-in check must put that refusal in its step too,
    in the same order, as :func:`require_phi_read` does with the hop refusal."""
    setattr(dependency, _BEFORE_BODY_ATTR, BeforeBody(authenticate, authenticates=True))
    return mark_route_gate(dependency)


def steps_before_body(dependant: Dependant) -> tuple[tuple[Callable[..., Any], _Step], ...]:
    """``(dependency, step)`` for each marked dependency of a route, in the order FastAPI runs them,
    up to and including its first gate. Empty when the route has no gate: a route with none parses
    its body for a caller with no session by design (sign-in itself is one).

    :class:`AuthenticatedBeforeBodyRoute` lists what this does not find."""
    steps: list[tuple[Callable[..., Any], _Step]] = []
    for dependency in dependant.dependencies:
        call = dependency.call
        found = before_body_of(call)
        if call is None or found is None:
            continue
        steps.append((call, found.step))
        if found.authenticates:
            return tuple(steps)
    return ()


async def no_store_reply(response: Response) -> None:
    """Forbid caching a reply whose BODY carries a live credential (ASVS 7.2.4 delivery, 14.2.2).

    A session token, a staged TOTP seed, one-time recovery codes and an admin-issued temporary
    password all have to reach the client somehow, and the body is the only channel a bearer client
    has. So none of those replies may sit in a proxy or browser cache, where a later reader could
    lift a working credential out of one.

    No route declares this. :class:`AuthenticatedBeforeBodyRoute` adds it to every route whose
    response model is a ``CredentialReply`` (BACKLOG #2372), which before that each credential
    route had to name for itself. A refusal raises before the reply is built, and FastAPI drops the
    header with it, which is fine: a refusal carries no credential. The web console calls some of
    these handlers as plain functions, and its HTML replies under ``/ui`` are already ``no-store``
    by the security-header middleware."""
    response.headers["Cache-Control"] = "no-store"


def carries_credential(annotation: object, _seen: frozenset[int] = frozenset()) -> bool:
    """Whether a route's response model is, or contains, a ``CredentialReply`` (BACKLOG #2372).

    Walks type arguments and model fields, so ``list[X]``, ``X | None`` and a model with an ``X``
    field all count when ``X`` does."""
    if id(annotation) in _seen:
        return False
    seen = _seen | {id(annotation)}
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if issubclass(annotation, CredentialReply):
            return True
        return any(carries_credential(f.annotation, seen) for f in annotation.model_fields.values())
    return any(carries_credential(arg, seen) for arg in get_args(annotation))


def _stamp_no_store(
    handler: Callable[[Request], Coroutine[Any, Any, Response]],
) -> Callable[[Request], Coroutine[Any, Any, Response]]:
    """Serve whatever ``Response`` the route returns ``no-store``, including one the endpoint built
    itself, which skips the header :func:`no_store_reply` set on FastAPI's own reply."""

    async def stamped(request: Request) -> Response:
        response = await handler(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    # Set by hand rather than by ``functools.wraps``, which would also copy the name: a reader of
    # the handler sees the stamp, and ``inspect.unwrap`` finds the handler behind it.
    stamped.__wrapped__ = handler  # type: ignore[attr-defined]
    return stamped


class AuthenticatedBeforeBodyRoute(APIRoute):
    """Refuse a caller the gate would refuse for having no identity BEFORE the body is read.

    ``create_app`` sets this as the router's route class, so a route registered on the app itself
    is one unless it names another class (listed below), and a new gated route is covered with
    nothing to remember. Three kinds of
    route get FastAPI's own handler back unchanged: one that declares no body, where FastAPI
    already runs the gate before it reads anything; one with no gate; and one whose gate is not
    this module's (the web console's ``require_ui*``, whose routes declare no body).

    A body-taking route that declares no authorization is refused early too, with the answer
    :func:`refuse_undeclared_route` gives.

    WHAT IT DOES NOT COVER, at least. This list is the one place they are stated:

    * A route reached through ``include_router``. It is served by that router's route class,
      and FastAPI serves it from the include's own context. So a gate that the include call
      itself adds is not among the route's own dependencies, which is all this reads, and an
      override set on the app is not seen for it. The engine includes no router (vault BACKLOG
      #2739). ``tests/test_auth_before_body.py`` fails when an included route that takes a body is
      gated or undeclared and its body would be parsed before its refusal (#2956). An included
      router whose route class is this one does refuse early on the route's own gate. An
      undeclared route on it is not refused early unless the router carries
      ``refuse_undeclared_route`` itself, because the app-level refusal is not among the route's
      own dependencies. FastAPI then decodes the body first, so a JSON body it cannot decode gets
      at least 422 or 400 before the refusal; a body it decodes, or does not try to, gets the 403.
    * A route registered on the app with another route class, such as one added with
      ``route_class_override`` or appended to ``app.router.routes``. It is not this class.
    * A gate nested inside another dependency. Only a route's top-level dependencies are read,
      which is also all ``scripts/security/route_gates.py`` reads.
    * A dependency that sits ahead of the gate and carries no mark. The gate's refusal answers
      before it, so a caller with no identity never reaches it. ``refuse_undeclared_route`` is one
      on every route, and it never refuses a route that has a gate.

    The refusal is not a copy of the gate's. The step raises the same ``HTTPException`` from the
    same function the gate calls, and it travels through the same exception handlers and the same
    middleware, so the response is the one the gate gives a request whose body had no problem.

    A dependency a test or an embedder overrides through ``dependency_overrides`` is skipped here.
    The override decides in its place, where FastAPI runs it.

    IT ALSO SERVES EVERY CREDENTIAL REPLY ``no-store`` (BACKLOG #2372). A route whose response
    model is a :class:`~messagefoundry.api.auth_models.CredentialReply` gets
    :func:`no_store_reply` as a route dependency, so no route has to remember to declare it.
    A dependency sets the header on FastAPI's own reply only: FastAPI serves a ``Response`` the
    endpoint built itself as is. So the handler also stamps ``no-store`` on whatever ``Response``
    a route carrying the step returns. It reads the response model, so at least these escape it:
    a route added through ``include_router``, and a route with ``response_model=None`` whose
    endpoint hands back a credential anyway. A pydantic generic such as ``Page[X]`` does not
    escape: its parametrized class carries ``X`` in its fields, which :func:`carries_credential`
    walks. ``tests/test_credential_reply_no_store.py`` checks every route on the built app,
    including each endpoint's return annotation."""

    def __init__(self, path: str, endpoint: Callable[..., Any], **kwargs: Any) -> None:
        super().__init__(path, endpoint, **kwargs)
        if not carries_credential(self.response_model):
            return
        if any(d.dependency is no_store_reply for d in self.dependencies):
            return
        # Built again rather than patched: FastAPI derives the dependant, the flattened dependency
        # list and the handler from ``dependencies`` inside ``__init__``, so appending afterwards
        # would leave each of those without the step. ``self.response_model`` is only known after
        # the first build, because FastAPI may infer it from the endpoint's return annotation.
        kwargs["dependencies"] = [*(kwargs.get("dependencies") or ()), Depends(no_store_reply)]
        super().__init__(path, endpoint, **kwargs)

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()
        if any(d.call is no_store_reply for d in self.dependant.dependencies):
            handler = _stamp_no_store(handler)
        # ``body_field`` is the very condition FastAPI reads a body on before it solves
        # dependencies, so it is FastAPI's test and not a second opinion kept here.
        steps = steps_before_body(self.dependant) if self.body_field is not None else ()
        if (
            not steps
            and self.body_field is not None
            and refusal_runs_on(self)
            and not route_is_declared(self, websocket=False)
        ):
            # Vault BACKLOG #2604: a route that declares no authorization is refused before its
            # body is read too, so a malformed body cannot tell a caller that the route exists.
            steps = ((refuse_undeclared_route, refuse_undeclared_route),)
        if not steps:
            return handler
        provider = self.dependency_overrides_provider

        async def authenticate_then_read(request: Request) -> Response:
            overridden = getattr(provider, "dependency_overrides", None) or {}
            for call, step in steps:
                if call not in overridden:
                    await step(request)
            return await handler(request)

        return authenticate_then_read


async def _session_caller(
    request: Request, *, activity: bool = True
) -> tuple[AuthService | None, Identity]:
    """The authentication step of :func:`require`: the live service and the caller's identity.

    The service is ``None`` only on the ``allow_no_auth`` path, where the identity is the system
    one and none of the session checks apply. Raises the 503 or the 401 an unidentified caller
    gets. ``activity`` is :meth:`AuthService.identity_for_token`'s: False validates the session
    the same way and leaves its idle clock alone."""
    auth = get_auth(request)
    if auth is None:
        if open_mode(request.app.state):
            return None, _SYSTEM_IDENTITY
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, AUTH_NOT_CONFIGURED)
    identity = await auth.identity_for_token(bearer_token(request), activity=activity)
    if identity is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
    return auth, identity


async def _authenticate_session_before_body(request: Request) -> None:
    """The early-check step of :func:`require` and every gate built on :func:`_admit`: refuse, or
    return nothing.

    It counts as no activity. The gate that runs after the body is what moves the session's idle
    clock, so a request whose body then fails to parse leaves the clock where it was, which is
    what such a request did before this check existed."""
    await _session_caller(request, activity=False)


def require(
    *permissions: Permission, mfa_gate: bool = True
) -> Callable[[Request], Awaitable[Identity]]:
    """Build a dependency that authenticates the caller and asserts each of ``permissions``.

    ``mfa_gate=False`` suppresses the ASVS 6.3.3 second-factor ACCESS gate for routes an MFA-pending
    session must still reach, because an un-enrolled user cannot satisfy a gate standing in front of
    the one route that enrolls them. The ``*_reauth_only*`` factories pass the same flag to
    :func:`_admit`, which holds every check this gate makes (BACKLOG #1197).

    The returned closure is still built HERE, and named ``dependency`` inside ``require``: an earlier
    attempt built it in a private ``_require``, which renamed its ``__qualname__``, and the route-map
    drift guard derives a route's gate from exactly that (``_gate_of`` ignores any qualname not
    starting with ``require``). Every route then read as UNGATED. Delegating the closure's BODY to
    :func:`_admit` keeps the qualname, and ``permissions`` and ``mfa_gate`` stay closure cells."""

    async def dependency(request: Request) -> Identity:
        auth, identity = await _admit(request, permissions, mfa_gate=mfa_gate)
        if auth is not None:
            await _record_grant(request, auth, identity, permissions)
        return identity

    return _gate(dependency, _authenticate_session_before_body)


async def _admit(
    request: Request, permissions: tuple[Permission, ...], *, mfa_gate: bool
) -> tuple[AuthService | None, Identity]:
    """Every check :func:`require` makes, and every refusal row it writes, but not its grant row.

    The derived gates call this rather than :func:`require`'s dependency, so that a request one of
    their own checks then refuses leaves no grant row (BACKLOG #1197, ASVS 16.3.2). They record
    the decision through :func:`_recorded_decision` once their own checks have run. The service is
    ``None`` only on the ``allow_no_auth`` path, as :func:`_session_caller` says."""
    auth, identity = await _session_caller(request)
    if auth is None:
        return None, identity
    if identity.must_change_password and request.url.path not in _MUST_CHANGE_EXEMPT_PATHS:
        enrol_first = await auth.must_enrol_before_rotating(identity)
        if not (enrol_first and (request.method, request.url.path) in _ENROL_FIRST_ROUTES):
            # BACKLOG #1141 (ASVS 6.4.5): this refusal is the renewal instruction every
            # non-browser caller receives, so it states when the credential dies. The detail
            # stays a string that STARTS with the old text, because clients match on it as a
            # substring (``ide/src/engineStatusModel.ts`` ``classifyForbidden``).
            deadline = await pending_credential_deadline_for(auth, identity.user_id)
            # No next step once the temporary credential has lapsed: the detail then names an
            # administrator reset as the one remedy (BACKLOG #2298), and no step the session could
            # take would revive it. Otherwise ONE target gives both the header and the detail's
            # suffix, so they name the same step.
            now = time.time()
            next_step = (
                None
                if _credential_lapsed(deadline, now)
                else await _password_change_next(
                    auth, bearer_token(request), enrol_first=enrol_first
                )
            )
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                _password_change_required(
                    deadline,
                    suffix="" if next_step is None else _MUST_CHANGE_NEXT_SUFFIX[next_step],
                    now=now,
                ),
                headers=None if next_step is None else {MUST_CHANGE_NEXT_HEADER: next_step},
            )
    # ASVS 6.3.3 — MFA is an ACCESS gate, not only a step-up gate. Ordering is load-bearing in
    # BOTH directions. must_change stays FIRST: a fresh account (a new user) is
    # must_change AND mfa_pending with NO factor, so leading with MFA would point it at
    # /auth/mfa-verify with nothing to prove there — the brick. Under require_mfa it ENROLS
    # first, through _ENROL_FIRST_ROUTES above, and only then rotates (ADR 0197 Amendment A);
    # with the requirement off it rotates first, and /me/password lets it, because the factor
    # refusal below skips an account with no factor.
    # A must-change account that HAS a factor (an admin reset) is sent the other way: /me/password
    # refuses it with X-MFA-Required, and /auth/mfa-verify is must-change-exempt so it can answer
    # (BACKLOG #1954). And this stays ABOVE the permission loop: refusing below it would tell an
    # unverified caller whether it holds the permission, a free authorization oracle.
    route = (request.method, request.url.path)
    if mfa_gate and route not in _MFA_EXEMPT_ROUTES:
        pending = not await auth.mfa_satisfied(bearer_token(request))
    elif mfa_gate and route == _PASSWORD_CHANGE_ROUTE:
        pending = await auth.password_change_owes_factor(bearer_token(request))
    else:
        pending = False
    if pending:
        raise await _mfa_refusal(request, auth, identity)
    # BACKLOG #1139 (ASVS 6.3.7): an account with no notification address sets one first. BELOW
    # the factor gate, so a password-only session is sent to prove its factor before it can
    # choose where notices go. ABOVE the permission loop, for the oracle reason given there.
    if identity.must_set_notify_email and mfa_gate and route not in _NOTIFY_EMAIL_EXEMPT_ROUTES:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            NOTIFY_EMAIL_REQUIRED_DETAIL,
            headers={"X-Notify-Email-Required": "1"},
        )
    for permission in permissions:
        if not identity.has(permission):
            await auth.audit_permission_denied(
                identity, permission, request.url.path, client=client_ip(request)
            )
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, f"missing permission: {permission.value}"
            )
    return auth, identity


def _audited_permission(request: Request, permissions: tuple[Permission, ...]) -> Permission | None:
    """The permission a decision row for this request names, or ``None`` when it writes none.

    BACKLOG #195a (ASVS 16.3.2): the authorization GRANT row. Under [diagnostics].audit_all_authz
    — ON by default since BACKLOG #1277, threaded onto app.state — EVERY satisfied route is audited,
    GETs included, except the PHI-view grants that the PHI-access audit path already records. With
    the switch off, the method guard drops every GET (including the polled GET /approvals, which
    carries APPROVALS_APPROVE) and the permission set drops every read/monitoring grant, leaving
    only the sensitive/state-changing surface on a NON-GET request. :func:`_recorded_decision`
    says why a derived gate's refusal row reads it too."""
    audit_all = _audit_all_authz(request.app.state)
    if audit_all or request.method != "GET":
        return _grant_audit_permission(permissions, audit_all=audit_all)
    return None


async def _record_grant(
    request: Request, auth: AuthService, identity: Identity, permissions: tuple[Permission, ...]
) -> None:
    """Write the GRANT row for a request whose every check has passed."""
    audited = _audited_permission(request, permissions)
    if audited is not None:
        await auth.audit_permission_granted(
            identity, audited, request.url.path, client=client_ip(request)
        )


class _GateRefusal(HTTPException):
    """A refusal raised by a check a gate makes after its permission check, carrying the reason
    its ``auth.gate_refused`` row names (BACKLOG #1197).

    It is an :class:`HTTPException`, so FastAPI answers it, and every caller that catches one,
    exactly as before. ``reason`` is required, so a raise site cannot drop its row by leaving it
    out. :meth:`__reduce__` lets ``copy`` and ``pickle`` rebuild one, as they can a plain
    HTTPException."""

    def __init__(
        self,
        status_code: int,
        detail: str,
        *,
        reason: Literal["step_up", "throttled"],
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(status_code, detail, headers=headers)
        self.reason = reason

    def __reduce__(self) -> tuple[Any, ...]:
        return (_rebuild_gate_refusal, (self.status_code, self.detail, self.reason, self.headers))


def _rebuild_gate_refusal(
    status_code: int,
    detail: str,
    reason: Literal["step_up", "throttled"],
    headers: dict[str, str] | None,
) -> _GateRefusal:
    """Rebuild a :class:`_GateRefusal` for ``copy`` and ``pickle``, which pass arguments by position."""
    return _GateRefusal(status_code, detail, reason=reason, headers=headers)


@asynccontextmanager
async def _recorded_decision(
    request: Request, auth: AuthService, identity: Identity, permissions: tuple[Permission, ...]
) -> AsyncIterator[None]:
    """Record a derived gate's decision once its own checks, run inside this block, have decided.

    BACKLOG #1197 (ASVS 16.3.2). A derived gate runs :func:`_admit`, then checks of its own: pacing,
    the new-address question, a step-up. Each used to call :func:`require`'s dependency first, which
    had already written the grant row, so a request those checks refused kept a grant row and got no
    denial row. Now the grant row is written only when the block exits cleanly, and a refusal raised
    inside it writes ``auth.gate_refused`` instead, naming the permission the grant row would have
    named and why.

    A refusal row is written exactly where the grant row would have been, so a gate writes at most
    one decision row per request, and a gate that wrote no grant row writes no refusal row either.
    The audit chain has no drain (BACKLOG #1421); a refused route-body request writes at most two
    decision rows. For the step-up refusals of :func:`spend_step_up_action` and
    :func:`refuse_unless_step_up_window_live`, made in a route body after its gate admitted the
    request, see :func:`_record_route_refusal`. For the monitoring-read 429 a gate holds for its
    route body, with no grant row written, see :func:`raise_deferred_monitoring_refusal` and
    :func:`record_deferred_monitoring_refusal`. Other refusals a route body makes after its gate
    admitted the request write no ``auth.gate_refused`` row. The reason comes from the
    :class:`_GateRefusal` the check raised. Any other exception leaves the block with no decision
    row from it, which is right for the :func:`_mfa_refusal` 403: it wrote its own
    ``auth.mfa_denied`` row where it was raised. A failed refusal-row write raises in place of the
    refusal, so the request is still refused."""
    try:
        yield
    except _GateRefusal as refusal:
        await _record_gate_refusal(request, auth, identity, permissions, refusal)
        raise
    await _record_grant(request, auth, identity, permissions)


async def _record_gate_refusal(
    request: Request,
    auth: AuthService,
    identity: Identity,
    permissions: tuple[Permission, ...],
    refusal: _GateRefusal,
) -> None:
    """Write the ``auth.gate_refused`` row for ``refusal``, where a grant row would have been."""
    audited = _audited_permission(request, permissions)
    if audited is not None:
        await auth.audit_gate_refused(
            identity,
            audited,
            request.url.path,
            reason=refusal.reason,
            client=client_ip(request),
        )


@dataclass(frozen=True)
class _AdmittedDecision:
    """What a ``proof_in_route`` gate admitted, kept for the refusal row its route body may owe.
    :func:`require_monitoring_read` keeps one beside a 429 it holds for its route body."""

    auth: AuthService
    identity: Identity
    permissions: tuple[Permission, ...]


#: The ``request.state`` attribute a ``proof_in_route`` gate leaves its :class:`_AdmittedDecision` on.
_ADMITTED_DECISION_ATTR = "mefor_admitted_decision"


async def _record_route_refusal(request: Request, refusal: _GateRefusal) -> None:
    """Record a step-up refusal a route body makes after its ``proof_in_route`` gate admitted it.

    BACKLOG #1197 (ASVS 16.3.2), for the refusals of :func:`spend_step_up_action` and
    :func:`refuse_unless_step_up_window_live`. This is where the rule for their row is stated. It
    writes ``auth.gate_refused``, through the writer the gate's own refusals use, only where the
    admitting ``proof_in_route`` gate left its decision on ``request.state`` and
    :func:`_audited_permission` names a permission for the request, which is where that gate wrote
    its grant row. Where the gate wrote no grant row it writes none and logs nothing. With no
    admitting gate it logs a WARNING and writes none. The caller raises the refusal either way."""
    admitted = getattr(request.state, _ADMITTED_DECISION_ATTR, None)
    if not isinstance(admitted, _AdmittedDecision):
        log.warning(
            "a route-body step-up refusal has no admitting proof_in_route gate to record against:"
            " path=%s",
            scrub_log_argument(request.url.path),
        )
        return
    await _record_gate_refusal(
        request, admitted.auth, admitted.identity, admitted.permissions, refusal
    )


#: The step-up refusal's detail for a session whose step-up is a password or directory re-proof.
#: Clients and tests read it, so it stays byte-for-byte what it was before BACKLOG #2158.
_STEP_UP_DETAIL = "step-up re-verification required; POST /me/reauth then retry"
#: The same refusal for an ``oidc`` session. ``POST /me/reauth`` refuses such a session (BACKLOG
#: #296), so naming it would send the client to a second 403. This names the leg built for that
#: session, the web console's IdP step-up, much as ``POST /me/reauth``'s own refusal does. It
#: promises no JSON retry: that leg runs in a browser and re-keys the session it steps up, so a
#: bearer client cannot finish it (docs/SECURITY.md says which gates such a client can never
#: pass). It does not name ``POST /auth/mfa-verify``: a code there opens no window for such a
#: session (BACKLOG #2142, ADR 0142 Amendment F).
_IDP_STEP_UP_DETAIL = (
    "step-up re-verification required; this session steps up at the identity provider, in a"
    " browser, not with a password: repeat the action in the web console, which opens /ui/reauth"
    " for it"
)


async def _step_up_refusal(
    auth: AuthService,
    token: str | None,
    action: str | None = None,
    *,
    reason: str = STEP_UP_REASON_REVERIFY,
) -> _GateRefusal:
    """The 403 every JSON step-up gate raises, for the session that holds ``token``.

    One place for the step-up raise sites (BACKLOG #2158), at least the four ``require_step_up*``
    and ``require_reauth_only*`` factories and :func:`refuse_from_new_address`. It reads the
    session only on the refusal path, so a request that passes pays nothing for it. ``action`` adds
    ``X-Step-Up-Action`` for the per-action gates (ADR 0077). ``reason`` is the cause
    :data:`STEP_UP_REASON_HEADER` names (ADR 0215 section 2): :data:`STEP_UP_REASON_NEW_ADDRESS`
    when the session was last verified from another host, :data:`STEP_UP_REASON_VERIFY_FACTOR` for
    the factor-binding refusal, otherwise :data:`STEP_UP_REASON_REVERIFY`. The status and detail
    are the same whichever it names."""
    headers = {"X-Step-Up-Required": "1", STEP_UP_REASON_HEADER: reason}
    if action is not None:
        headers["X-Step-Up-Action"] = action
    try:
        via_idp = await auth.session_steps_up_at_idp(token)
    except AUDIT_WRITE_DEFECTS:
        raise
    except store_call_errors() as exc:
        # Vault BACKLOG #3145 item 6: the read only picks the wording, and the gate has already
        # refused, so a store fault keeps the 403 rather than becoming a 500. It answers with the
        # password wording; an oidc client's POST /me/reauth then asks again and is told the IdP.
        # With its traceback: ValueError and RuntimeError are also what a bug raises, and the log
        # line is the only place a fault and a defect can be told apart.
        log.warning(
            "a step-up refusal could not read the session's sign-in mechanism (%s); it answers"
            " with the password wording",
            type(exc).__name__,
            exc_info=True,
        )
        via_idp = False
    if via_idp:
        # Set to ``idp`` on an ``oidc`` session's step-up refusal, so a client can branch on a
        # header rather than parse the detail. Absent on every other refusal.
        headers[STEP_UP_VIA_HEADER] = STEP_UP_VIA_IDP
    detail = _IDP_STEP_UP_DETAIL if via_idp else _STEP_UP_DETAIL
    return _GateRefusal(status.HTTP_403_FORBIDDEN, detail, reason="step_up", headers=headers)


async def _mfa_refusal(request: Request, auth: AuthService, identity: Identity) -> HTTPException:
    """The 403 every JSON gate raises for a session whose second factor is still pending.

    Writes its ``auth.mfa_denied`` row first, whichever gate refuses (BACKLOG #1197). It is a
    plain :class:`HTTPException`, not a :class:`_GateRefusal`, so :func:`_recorded_decision` writes
    no second row for it.

    A pending session on an account that holds NO factor (``require_mfa`` covers it) has nothing to
    prove at ``/auth/mfa-verify``, so its detail names enrolment instead (BACKLOG #1149). The
    detail keeps the same leading text and the header stays, so a client that matches either
    still reads an MFA refusal."""
    await auth.audit_mfa_denied(identity, request.url.path, client=client_ip(request))
    return HTTPException(
        status.HTTP_403_FORBIDDEN,
        _MFA_ENROL_FIRST_DETAIL
        if await _pending_holds_no_factor(auth, bearer_token(request))
        else "multi-factor verification required; POST /auth/mfa-verify then retry",
        headers={"X-MFA-Required": "1"},
    )


#: The 403 detail for a pending session whose account holds no factor (BACKLOG #1149).
_MFA_ENROL_FIRST_DETAIL = (
    "multi-factor verification required; no second factor is enrolled, so enrol one first"
    " (POST /me/mfa/enroll, then POST /me/mfa/confirm, each behind its own step-up), then retry"
)


async def _pending_holds_no_factor(auth: AuthService, token: str | None) -> bool:
    """Whether a session already known to be MFA-pending is on an account with no factor.

    Asks the ``mfa_enroll`` factor-binding refusal, which is True for a pending session exactly
    when its account holds a factor, and fails closed (True) on a session or account it cannot
    find. So this returns True only for a found, pending session with no factor; the unknown case
    keeps the verify wording. A session satisfied between the gate's read and this one also reads
    True, a wording slip on a refusal already decided.

    The read only picks the wording, and the gate has already refused, so the faults caught here
    (the sealed-read set and ``TransitSealUnavailableError``) keep the 403 and its
    ``X-MFA-Required`` with the verify wording rather than becoming a 500, the rule
    :func:`_step_up_refusal`'s wording read follows for store faults (vault BACKLOG #3145 item 6).
    ``TransitSealUnverifiableError`` is not in the set."""
    faults: tuple[type[Exception], ...] = (*sealed_read_errors(), TransitSealUnavailableError)
    try:
        return not await auth.factor_binding_is_blocked(token, STEP_UP_ACTION_MFA_ENROLL)
    except AUDIT_WRITE_DEFECTS:
        raise
    except faults as exc:
        log.warning(
            "an MFA refusal could not read whether the account holds a factor (%s); it answers"
            " with the verify wording",
            type(exc).__name__,
            exc_info=True,
        )
        return False


async def refuse_from_new_address(request: Request) -> None:
    """Refuse a request whose session was last verified from another host (vault BACKLOG #2620).

    The step-up gates already asked this. The PHI reads and the paced writes did not, so on a
    first deployment a bearer token replayed from a second address would have read message bodies
    and started or stopped connections with no signal. Callers include at least
    :func:`require_phi_read`, :func:`require_paced`, :func:`step_up_status` and the HTTP reveal path
    in ``api/app.py`` (``_refuse_reveal_phi_read``, which ``_admit_reveal`` and ``GET /connections``
    reach). It gives them the step-up gates' refusal: 403 + ``X-Step-Up-Required: 1``, cleared by a
    ``POST /me/reauth`` from the new address, which re-anchors the session. An ``oidc`` session is
    sent to the IdP step-up instead (:func:`_step_up_refusal`). A first sighting writes
    ``auth.new_address_reverify_required`` and a notice, deduped and capped per session as
    :meth:`AuthService.flag_new_client_ip` says.

    It is NOT in :func:`require` or :func:`require_monitoring_read`, deliberately: those gates carry
    the JSON API's repeated monitoring reads, and a JSON client whose address changes behind a NAT
    pool, or behind a proxy not listed in ``[api].trusted_proxies``, would be refused on every one
    until a step-up. The web console's in-process reads go through ``require_ui`` and reach neither
    gate. A monitoring ``reveal`` read does ask, through ``_refuse_reveal_phi_read`` in
    ``api/app.py``.

    Costs one session read per request while ``[auth].admin_new_ip_step_up`` is on, and one more
    on a refusal, to pick its wording. The gate has
    already read the session through :func:`_admit`, but the identity it returns does not carry
    the anchor address. A no-op with no auth service."""
    auth = get_auth(request)
    if auth is None:
        return
    token = bearer_token(request)
    if await auth.flag_new_client_ip(token, client_ip(request), path=request.url.path):
        raise await _step_up_refusal(auth, token, reason=STEP_UP_REASON_NEW_ADDRESS)


def require_paced(*permissions: Permission) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require`, plus per-actor anti-automation PACING on the state-changing admin
    surface (BACKLOG #193, ASVS 2.4.2) — but WITHOUT the MFA / step-up window. For the mutating admin
    routes that warrant paced throttling yet not a full step-up re-proof, for example connection
    start/stop/restart and statistics reset. docs/SECURITY.md lists the set. A
    non-GET request from an actor over the per-actor rate is refused early with 429 + a Retry-After
    naming that actor's wait (logged, not silent) before the identity is returned. Reuses the SAME #193 limiter as
    :func:`require_step_up` via :func:`_enforce_admin_write_pacing`, so pacing coverage is uniform
    across both gates. The embedding/no-auth path is unaffected (no per-actor identity to key on).

    A request from a host the session has not verified from is refused with the step-up answer
    (:func:`refuse_from_new_address`, vault BACKLOG #2620). That runs BEFORE the pacing charge, so
    a refusal here spends none of the holder's write budget (the BACKLOG #1973 rule the console's
    gate states). The step-up gates still pace before they ask, so a refusal there does."""

    async def dependency(request: Request) -> Identity:
        auth, identity = await _admit(request, permissions, mfa_gate=True)
        if auth is not None:
            async with _recorded_decision(request, auth, identity, permissions):
                await refuse_from_new_address(request)
                _enforce_admin_write_pacing(request, auth, identity)
        return identity

    return _gate(dependency, _authenticate_session_before_body)


# --- mTLS client-cert → Identity resolver (#200, ADR 0083) -------------------------------------------
# Beside require(): resolve a VERIFIED client certificate's subject/SAN to a MessageFoundry Identity via
# the [api].tls_client_cert_identities allow-list, so a service-to-service caller can authenticate with a
# pinned mTLS cert instead of a bearer token. DENY-BY-DEFAULT: an unmapped/spoofed subject → no identity.
# This is ADDITIVE and does NOT touch require()/the bearer path — the cert-identity plane is admitted ONLY
# by require_service_cert (below), which is cert-only and PHI-fenced, so it can never bypass the session /
# step-up / MFA controls. Activated by the scope-populating shim in api/tls_client_cert (ADR 0083).


#: The fallback's verified read, kept per TLS connection, keyed on its ``ssl_object`` (BACKLOG #5788).
#: The read parses the leaf and checks its issuer, so making it on every request would repeat that
#: work on the event loop; the shim makes it once, at ``connection_made``. Weak keys, so an entry
#: goes when its connection does. Each entry carries the leaf's DER, and a request whose peer now
#: presents another leaf, as a renegotiation can, is read afresh. A read that found no certificate,
#: or no verified issuer, is not kept, so a fault the issuer lookup swallowed is retried.
_FALLBACK_PEERCERTS: weakref.WeakKeyDictionary[Any, tuple[bytes, Mapping[str, Any]]] = (
    weakref.WeakKeyDictionary()
)


def _fallback_peercert(ssl_object: Any) -> Mapping[str, Any] | None:
    """:func:`peercert_from_ssl_object`, read once per connection and leaf (BACKLOG #5788). An
    object that cannot take a weak reference, or whose leaf cannot be read, is read in full."""
    try:
        der = ssl_object.getpeercert(binary_form=True)
        cached = _FALLBACK_PEERCERTS.get(ssl_object)
    except (TypeError, ValueError):
        return peercert_from_ssl_object(ssl_object)
    if cached is not None and isinstance(der, bytes) and cached[0] == der:
        return cached[1]
    cert = peercert_from_ssl_object(ssl_object)
    if cert is not None and isinstance(der, bytes) and cert.get(VERIFIED_ISSUER_KEY):
        _FALLBACK_PEERCERTS[ssl_object] = (der, cert)
    return cert


def peer_cert_from_request(request: Request) -> Mapping[str, Any] | None:
    """Best-effort read of the verified peer certificate (``getpeercert()`` shape) for this request.

    ACTIVATED PATH (ADR 0083): the scope-populating shim (``api/tls_client_cert``) stashes the verified
    peer cert under ``scope['state'][MF_CLIENT_PEERCERT_STATE_KEY]`` at ``connection_made`` — read that
    first. Stock uvicorn (no shim) places neither that key nor a transport in the scope, so this returns
    ``None`` and the resolver stays deny-by-default; the fallback below also reads
    ``scope['transport'].get_extra_info('ssl_object').getpeercert()`` for a directly-TLS-extension-capable
    server. Either way an unmapped/spoofed subject resolves to no identity."""
    # Preferred: the in-process shim's per-connection state key (only ever set by us, never client-settable).
    state = request.scope.get("state")
    if isinstance(state, Mapping):
        stashed = state.get(MF_CLIENT_PEERCERT_STATE_KEY)
        if isinstance(stashed, Mapping) and stashed:
            return stashed
    # Fallback: a server/shim that puts the transport directly in scope['transport'].
    transport: Any = request.scope.get("transport")
    get_extra_info = getattr(transport, "get_extra_info", None)
    if get_extra_info is None:
        return None
    ssl_object = get_extra_info("ssl_object")
    if ssl_object is None:
        return None
    # Vault BACKLOG #5628: the shim's proxy rule holds here too. A declared proxy forwards other
    # callers, so its certificate names none of them.
    app = request.scope.get("app")
    proxies = getattr(getattr(app, "state", None), "trusted_proxies", ())
    if proxies:
        try:
            parsed = parse_trusted_proxies(proxies)
        except ValueError:
            return None  # a list that cannot be read: deny rather than fail the request
        if peer_is_trusted_proxy(transport, parsed):
            return None
    # The same read the shim makes, verified issuer included (BACKLOG #2237), once per connection.
    return _fallback_peercert(ssl_object)


def note_client_cert_expiry(request: Request, peercert: Mapping[str, Any], label: str) -> None:
    """Raise a ``cert_expiry`` alert when a **service caller's** verified client cert is expired or within
    ``[cert_monitor].warn_days`` (ASVS 6.4.5).

    The engine never holds these certs as files — it only ever *sees* them at the mTLS handshake — so this
    is the only place a caller's approaching expiry is observable in-flight. An operator who holds copies
    can additionally list them under ``[api].tls_client_cert_files`` for the periodic file monitor, which
    is what covers a caller that has stopped connecting altogether.

    Throttled per ``(label, notAfter)`` at the ``[cert_monitor].check_interval_seconds`` cadence — the
    same rate the file monitor would alert at — because this runs on a per-REQUEST path: without it a
    chatty caller would drive an ``alert_instance`` upsert per request (the durable alert-state write
    happens *before* the sink's own notification throttle). The key space is bounded by the operator's
    ``tls_client_cert_identities`` allow-list, so it cannot be grown by an unmapped caller.

    **Never raises** and never blocks: a monitoring signal must not be able to fail an authentication
    path, so every failure is swallowed and logged. Inert when ``[cert_monitor]`` is absent or
    ``warn_days`` is 0. Carries no key material and no PHI — a label, the ISO expiry and a day count."""
    try:
        state = request.app.state
        settings = getattr(state, "cert_monitor_settings", None)
        if settings is None or settings.warn_days <= 0:
            return  # monitor off / not wired (direct create_app path) — inert
        now = time.time()
        checked = peer_cert_expiry(peercert, now=now)
        if checked is None:
            return  # no parseable notAfter — nothing to say
        not_after_iso, days_remaining = checked
        if days_remaining > settings.warn_days:
            return  # comfortably valid
        # Re-alert throttle keyed on the cert's OWN identity: a renewed cert (new notAfter) alerts
        # immediately rather than inheriting the replaced cert's cooldown.
        seen: dict[tuple[str, str], float] | None = getattr(state, "client_cert_expiry_seen", None)
        if seen is None:
            seen = {}
            state.client_cert_expiry_seen = seen
        key = (label, not_after_iso)
        last = seen.get(key)
        if last is not None and now - last < settings.check_interval_seconds:
            return
        seen[key] = now
        alert_sink_for(state).cert_expiry(
            label,
            path=_HANDSHAKE_CERT_PATH,
            not_after=not_after_iso,
            days_remaining=days_remaining,
        )
    except Exception:
        # Deliberately broad: this is advisory monitoring hanging off an auth path. Anything unexpected
        # here must degrade to "no alert", never to a failed or delayed authentication.
        log.warning("client-cert expiry check failed for %r", label, exc_info=True)


async def resolve_client_cert_identity(request: Request) -> Identity | None:
    """Resolve the request's verified client cert to an :class:`Identity`, or ``None`` (#200, ADR 0002 §4 / ADR 0083).

    Reads the allow-list off ``app.state.tls_client_cert_identities`` and the attached
    :class:`AuthService`, extracts the peer cert (:func:`peer_cert_from_request`), maps its issuer and
    subject/SAN to an account id (:func:`client_cert_principal_under_issuer`), and resolves that id
    to an Identity. Returns ``None`` — DENY-BY-DEFAULT — when cert-identity is unconfigured, auth is
    disabled, no cert is presented, the issuer is not listed, the subject is unmapped/spoofed under its
    issuer, or the mapped account is unknown/disabled, or is a directory account the directory does
    not confirm on this request (BACKLOG #2316, :meth:`AuthService.identity_for_cert_user_id`)."""
    cert_map: Mapping[str, Mapping[str, str]] = (
        getattr(request.app.state, "tls_client_cert_identities", {}) or {}
    )
    if not cert_map:
        return None  # feature off (empty map) — byte-identical to no cert-identity
    auth = get_auth(request)
    if auth is None:
        return None
    peer_cert = peer_cert_from_request(request)
    # Only the names listed under the cert's OWN issuer are consulted (BACKLOG #2237): the same
    # subject issued by another CA in [api].tls_client_ca_file maps to nothing.
    user_id = client_cert_principal_under_issuer(peer_cert, cert_map)
    if user_id is None:
        return None  # unmapped / spoofed subject → deny-by-default
    # BACKLOG #2238: the map targets the users-row id, which a rename cannot move to another account.
    identity = await auth.identity_for_cert_user_id(user_id)
    # ASVS 6.4.5: the cert is verified, allow-listed AND resolved to a live account here, so its expiry
    # is worth reporting. The label is the account's username, as it was before the map held ids: an
    # id in an alert says nothing to the operator reading it. Resolved first so the label never names
    # an id the store does not hold. Advisory only: it never gates the resolution.
    if identity is not None and peer_cert is not None:
        note_client_cert_expiry(request, peer_cert, f"api-client:{identity.username}")
    return identity


def require_service_cert(*permissions: Permission) -> Callable[[Request], Awaitable[Identity]]:
    """Authorize a **non-interactive service-to-service** route by a VERIFIED mTLS client cert (ADR 0083).

    This is the ONLY sanctioned way to admit a cert-mapped principal, and it is deliberately fenced apart
    from the bearer/session path — a cert-identity carries full RBAC but **no second factor, no session,
    and no step-up**, so it must never flow through :func:`require` / :func:`require_step_up`:

    - **cert-only** — authenticates solely via :func:`resolve_client_cert_identity` (never a bearer
      token), so it can neither satisfy nor be satisfied by the interactive step-up / MFA controls. A
      caller with only a bearer token gets 401 here; a caller with only a cert gets 401 on any bearer
      route. The two identity planes never cross.
    - **deny-by-default** — no cert-identity map configured, no / spoofed / unmapped cert, or a disabled
      account all resolve to no identity → 401 (the caller never learns whether the subject exists).
    - **PHI-fenced** — refuses at construction to gate a PHI-view permission (:data:`_PHI_VIEW_PERMISSIONS`);
      a cert-identity must never authorize patient data because there is no step-up to gate it. A
      misconfiguration fails **loud** at app build, not silently at request time.

    None of :func:`require`'s session concerns (must-change, step-up, MFA, per-actor throttles) apply —
    they are meaningless for an attested service hop."""
    phi = _PHI_VIEW_PERMISSIONS.intersection(permissions)
    if phi:
        # Fail at route-definition (app construction), so a PHI-on-cert wiring can never reach production.
        raise ValueError(
            "require_service_cert must not gate PHI-view permissions "
            f"{sorted(p.value for p in phi)} — a cert-identity has no step-up/MFA and must never "
            "authorize PHI (ADR 0083)"
        )

    # The step below lives INSIDE this factory on purpose. tests/test_docs_security_pathways.py
    # pins that the primitive admitting a certificate identity is referenced from here alone, so
    # a second route cannot widen the plane unseen. A module-level helper would move that
    # reference out from under the pin.
    async def caller(request: Request) -> Identity:
        identity = await resolve_client_cert_identity(request)
        if identity is None:
            # No subject in the message (no cert / unmapped) — never echo the presented subject
            # (could be attacker-chosen); a generic 401 keeps the deny-by-default surface uniform.
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "client certificate not authorized")
        return identity

    async def dependency(request: Request) -> Identity:
        identity = await caller(request)
        # An identity implies a live AuthService — :func:`resolve_client_cert_identity` returns None
        # when auth is absent or disabled. Narrowed rather than asserted so a later refactor of that
        # resolver degrades to a missing audit row instead of a 500 on the request path.
        auth = get_auth(request)
        for permission in permissions:
            if not identity.has(permission):
                log.warning(
                    "service-cert authz denied: actor=%s path=%s missing=%s",
                    identity.username,
                    request.url.path,
                    permission.value,
                )
                if auth is not None:
                    # ASVS 16.3.2 / BACKLOG #1197 — the cert plane's failed authorization attempts have
                    # to reach the tamper-evident chain, not only the application log. Measured at HEAD
                    # before this call existed: a refused cert-identity wrote ZERO audit rows while
                    # :func:`require`'s denial wrote ``auth.permission_denied`` for the same principal on
                    # the same store in the same run.
                    #
                    # The GRANT side is deliberately NOT mirrored here, and that is a scope decision
                    # rather than an oversight: a grant row is per-request, and #1197's part (a)
                    # measured that the audit chain has no drain — ``[retention].audit_days`` is
                    # reserved and unenforced, ``[retention].max_db_mb`` ships at 0 — so widening the
                    # per-request trail waits on that drain. A denial is rare by construction and does
                    # not. Note the admission is not silent today either: the one shipped route on this
                    # gate, ``GET /service/identity``, writes its own ``service_cert_auth`` row in the
                    # ROUTE BODY. That covers authentication for that route only; a future route built
                    # on this factory inherits nothing, which is the gap the grant work would close.
                    #
                    # ``client`` (ADR 0150) is threaded HERE and not inherited: this factory is the
                    # one authorization gate that does NOT delegate to :func:`_admit`, the checks
                    # :func:`require` and its derived gates share — it authenticates through
                    # :func:`resolve_client_cert_identity` and runs its own permission loop — so
                    # "fix _admit() and the factories follow" is true of ``require_paced`` /
                    # ``require_step_up`` and false of this one. A check added to ``require``'s own
                    # dependency body, outside ``_admit``, reaches neither. A cert plane's
                    # peer address is the whole of what identifies the calling SERVICE host, since
                    # there is no session row to join back to.
                    await auth.audit_permission_denied(
                        identity, permission, request.url.path, client=client_ip(request)
                    )
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN, f"missing permission: {permission.value}"
                )
        return identity

    return _gate(dependency, caller)


def enforce_phi_read_hop(request: Request) -> None:
    """Refuse to emit PHI over an insecure API serve hop (#200 residual, ADR 0092 data-path guard).

    The serve-start exposed-gate already refuses a prod-PHI cleartext bind, but this is the RESPONSE-path
    defense-in-depth: :func:`create_app` derived the API serve-hop :class:`HopDisposition` once (keyed on
    the instance posture + whether the serve hop is loopback / operator certificate / proxy-terminated) and
    stashed it on ``app.state``. When it is :attr:`~HopDisposition.REFUSE` — a production-PHI instance
    whose serve hop is NOT proven secure — a PHI-read is refused with a PHI-free 403 rather than putting a
    body / summary on a hop not proven secure. ALLOW / WARN (the loopback-dev / non-prod-PHI / synthetic / TLS cases)
    return silently, so a legitimate lane is byte-identical. Unset (an app built before this seam) → ALLOW.

    Call it from the PHI-read routes (folded into :func:`require_phi_read`; the step-up search route calls
    it directly). It reads only ``app.state`` — no I/O, no PHI — so it is safe on every request."""
    disposition = getattr(request.app.state, "phi_read_hop_disposition", HopDisposition.ALLOW)
    if disposition is HopDisposition.REFUSE:
        from messagefoundry.api.tls import off_loopback_certificate_remedy

        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "PHI read refused: this production-PHI instance's API serve hop is not proven secure "
            "(no loopback bind, operator certificate, or declared TLS-terminating proxy), so PHI is not "
            "emitted over it (posture-keyed refusal, #200/ADR 0092). Bind the engine to loopback "
            f"([security].listen_address or serve --host), or {off_loopback_certificate_remedy()}. "
            "See docs/SECURITY.md, Enforcement model and API revocation gate.",
        )


def require_phi_read(*permissions: Permission) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require`, plus a **per-actor anti-automation throttle** for the PHI-read endpoints
    (`/messages`, `/messages/{id}`, `/dead-letters`) — bounds scripted PHI harvesting beyond the
    pagination + access-audit controls (ASVS 2.4.1). A throttled read is **logged** (not silent) and
    returns 429. No throttle on the embedding/no-auth path (there's no per-actor identity to key on).

    It also enforces the #200 API PHI-read DATA-PATH guard (:func:`enforce_phi_read_hop`) before any
    identity work, so a production-PHI instance serving over an insecure hop refuses to emit PHI.

    And it refuses a read from a host the session has not verified from, with the step-up answer
    (:func:`refuse_from_new_address`, vault BACKLOG #2620), before the budget is charged: a read
    that will not be served must not spend the holder's quota."""
    authenticate = _authenticate_session_before_body

    async def before_body(request: Request) -> None:
        # The hop refusal answers ahead of sign-in in the dependency below, so it does here too.
        enforce_phi_read_hop(request)
        await authenticate(request)

    async def dependency(request: Request) -> Identity:
        enforce_phi_read_hop(request)
        auth, identity = await _admit(request, permissions, mfa_gate=True)
        if auth is not None:
            async with _recorded_decision(request, auth, identity, permissions):
                await refuse_from_new_address(request)
                enforce_phi_read_pacing(request, identity)
        return identity

    return _gate(dependency, before_body)


def require_monitoring_read(
    *permissions: Permission,
    defer_when_query: str | None = None,
    defer_value_valid: Callable[[str], bool] | None = None,
) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require`, plus a **per-actor pace** on six ``monitoring:read`` GETs (vault BACKLOG
    #1191, ASVS 15.2.2). Five of them cost store or parse work per call: ``/graph/edges`` rebuilds
    the wiring graph, and ``/status``, ``/stats``, ``/metrics`` and ``/connections`` read aggregates
    whose cost grows with the store. ``/metrics/history`` copies an in-memory ring and reads no
    store; it was put in the set because the console's Flow and trends page reads it beside
    ``/graph/edges``. The console is not charged, though: it calls these handlers in process
    through ``require_ui`` (``messagefoundry_webconsole/_auth.py``), so this dependency never runs
    for it, and the pace on all six bounds JSON clients only. The six share one budget per
    account, per API process. docs/SECURITY.md,
    *Monitoring-read pacing*, says the default's basis.

    Charged at ADMISSION, before the route does its work. A throttled read is logged (not silent),
    answered 429 with a ``Retry-After`` (:func:`_charge_monitoring_read` says its value), and
    recorded as an ``auth.gate_refused`` row with reason ``throttled`` wherever
    :func:`_audited_permission` names one (on by default). It does not ask the new-address
    question: :func:`refuse_from_new_address` says why these reads stay outside it. No pace on the
    embedding/no-auth path (there is no per-actor identity to key on).

    ``defer_when_query`` names a query parameter that delays the REFUSAL, not the charge: when the
    request carries it, the gate still charges the budget at admission, but a 429 it would answer
    is held on the request, with no decision row yet, until the route body calls
    :func:`raise_deferred_monitoring_refusal` after its own checks. ``defer_value_valid``, when
    given, defers only a value that will pass the route's validation, so an invalid one is charged
    and refused here as any other read. A held 429 the route never raises, at least because one of
    its own checks refused the request first, writes no log line. Where a check refused it, that
    refusal answers the request, and the throttled row is written only where the route calls
    :func:`record_deferred_monitoring_refusal` for that refusal. ``GET /connections`` defers on
    ``reveal`` (vault BACKLOG #1191); docs/SECURITY.md, *Monitoring-read pacing*, says why."""

    async def dependency(request: Request) -> Identity:
        auth, identity = await _admit(request, permissions, mfa_gate=True)
        if auth is None:
            return identity
        deferred_value = (
            request.query_params.get(defer_when_query) if defer_when_query is not None else None
        )
        if deferred_value is not None and (
            defer_value_valid is None or defer_value_valid(deferred_value)
        ):
            refusal = _charge_monitoring_read(request, auth, identity)
            if refusal is None:
                await _record_grant(request, auth, identity, permissions)
            else:
                setattr(
                    request.state,
                    _DEFERRED_MONITORING_REFUSAL_ATTR,
                    _DeferredRefusal(_AdmittedDecision(auth, identity, permissions), refusal),
                )
            return identity
        async with _recorded_decision(request, auth, identity, permissions):
            enforce_monitoring_read_pacing(request, auth, identity)
        return identity

    return _gate(dependency, _authenticate_session_before_body)


@dataclass(frozen=True)
class _DeferredRefusal:
    """A refusal a gate decided at admission and left for its route body to raise."""

    decision: _AdmittedDecision
    refusal: _GateRefusal


#: The ``request.state`` attribute :func:`require_monitoring_read` leaves a held refusal on.
_DEFERRED_MONITORING_REFUSAL_ATTR = "mefor_deferred_monitoring_refusal"


async def raise_deferred_monitoring_refusal(request: Request) -> None:
    """Raise the monitoring-read 429 a :func:`require_monitoring_read` gate held for this request,
    logging it and writing its ``auth.gate_refused`` row (reason ``throttled``) where
    :func:`_audited_permission` names one, as the gate itself would have. The gate wrote no grant
    row for such a request.

    A no-op where nothing is held, at least: the budget had room, the no-auth path, a request
    without the deferring parameter, and the web console's in-process call, whose own request
    carries nothing held. A route that defers must call this on every path that does the paced
    work, or it serves a throttled caller. No runtime check enforces that. For ``GET /connections``
    a test in ``tests/test_monitoring_read_pacing.py`` pins the raise:
    ``test_an_out_of_scope_reveal_is_denied_and_audited_with_the_budget_spent``. Any other route
    that passes ``defer_when_query`` needs its own such test."""
    held = getattr(request.state, _DEFERRED_MONITORING_REFUSAL_ATTR, None)
    if not isinstance(held, _DeferredRefusal):
        return
    delattr(request.state, _DEFERRED_MONITORING_REFUSAL_ATTR)
    decision = held.decision
    _log_monitoring_throttle(request, decision.identity)
    await _record_gate_refusal(
        request, decision.auth, decision.identity, decision.permissions, held.refusal
    )
    raise held.refusal


async def record_deferred_monitoring_refusal(
    request: Request, answered: HTTPException, *, answered_reason: str | None = None
) -> None:
    """Write the ``auth.gate_refused`` row (reason ``throttled``) of a monitoring-read 429 a
    :func:`require_monitoring_read` gate held for this request, and drop the held refusal, without
    raising it or logging it. For a route body whose own refusal ``answered`` is about to
    propagate in place of the held 429 and may write no denial row of its own, at least the
    serve-hop refusal and a new-address refusal whose row was deduped.

    The row keeps the throttle fact and also records what the caller was answered:
    ``answered_status`` is ``answered``'s status, and ``answered_reason`` is ``answered_reason``
    where given, else the reason a :class:`_GateRefusal` carries, else null. It is written only
    where :func:`_audited_permission` names one, as on the gate's own refusals, so with
    ``[security].audit_all_authorization_decisions`` off no row is written for a GET. A failed
    write raises in place of ``answered``. A no-op where nothing is held."""
    held = getattr(request.state, _DEFERRED_MONITORING_REFUSAL_ATTR, None)
    if not isinstance(held, _DeferredRefusal):
        return
    delattr(request.state, _DEFERRED_MONITORING_REFUSAL_ATTR)
    decision = held.decision
    audited = _audited_permission(request, decision.permissions)
    if audited is None:
        return
    if answered_reason is None and isinstance(answered, _GateRefusal):
        answered_reason = answered.reason
    await decision.auth.audit_gate_refused(
        decision.identity,
        audited,
        request.url.path,
        reason=held.refusal.reason,
        client=client_ip(request),
        answered_status=answered.status_code,
        answered_reason=answered_reason,
    )


def _charge_monitoring_read(
    request: Request, auth: AuthService, identity: Identity
) -> _GateRefusal | None:
    """Charge the per-actor monitoring-read budget (vault BACKLOG #1191) and return the 429 to
    answer when it is spent, or None. Its caller logs the refusal when it raises it. Its
    Retry-After is the actor's own wait, in whole seconds, or the whole window while the
    all-accounts count is spent (:meth:`AuthService.monitoring_read_retry_after`)."""
    if auth.allow_monitoring_read(identity.user_id):
        return None
    return _GateRefusal(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "too many requests; please slow down",
        reason="throttled",
        headers={"Retry-After": str(auth.monitoring_read_retry_after(identity.user_id))},
    )


def _log_monitoring_throttle(request: Request, identity: Identity) -> None:
    """The WARNING line a raised monitoring-read 429 writes (logged, not silent)."""
    log.warning(
        "monitoring-read throttled (anti-automation): actor=%s path=%s",
        identity.username,
        request.url.path,
    )


def enforce_monitoring_read_pacing(request: Request, auth: AuthService, identity: Identity) -> None:
    """Charge the per-actor monitoring-read budget, logging and raising the 429 of
    :func:`_charge_monitoring_read` when it is spent."""
    refusal = _charge_monitoring_read(request, auth, identity)
    if refusal is not None:
        _log_monitoring_throttle(request, identity)
        raise refusal


def enforce_phi_read_pacing(request: Request, identity: Identity) -> None:
    """Charge the per-actor PHI-read budget (WP-8, ASVS 2.4.1), raising 429 when it is spent.

    Factored out of :func:`require_phi_read` so the bulk-PHI routes gated by :func:`require_step_up`
    can charge the SAME per-actor bucket. They need it explicitly: ``require_step_up`` paces via
    :func:`_enforce_admin_write_pacing`, which is **NON-GET only**, so a step-up *GET* that selects
    message bodies in bulk (``/messages/search``, ``/messages/export``, ``/search/layered``) would
    otherwise be admitted unpaced — a single authenticated actor could stream far more PHI per minute
    through export than the per-actor budget allows through ``/messages/{id}``.

    Charged at ADMISSION (before selection), so a request that is going to be refused never pays for
    the store work first. Its Retry-After is the actor's own wait, in whole seconds, or the whole
    window while the all-accounts count is spent (:meth:`AuthService.phi_read_retry_after`,
    BACKLOG #3293); the console's ``require_ui`` sends the same value."""
    auth = get_auth(request)
    if auth is not None and not auth.allow_phi_read(identity.user_id):
        log.warning(
            "PHI-read throttled (anti-automation): actor=%s path=%s",
            identity.username,
            request.url.path,
        )
        raise _GateRefusal(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many requests; please slow down",
            reason="throttled",
            headers={"Retry-After": str(auth.phi_read_retry_after(identity.user_id))},
        )


def _enforce_admin_write_pacing(
    request: Request, auth: AuthService, identity: Identity, *, reads_too: bool = False
) -> None:
    """Per-actor anti-automation pacing on the state-changing admin surface (BACKLOG #193, ASVS
    2.4.2). NON-GET only unless ``reads_too``; consulted only when auth is enabled (the caller
    guards that). A throttled write is logged (not silent) and refused early with 429 BEFORE any
    further work. Its Retry-After is the actor's own wait until the next write would be admitted,
    in whole seconds (:meth:`AuthService.admin_write_retry_after`, BACKLOG #2144); the console's
    ``require_ui`` sends the same value. Shared by at least :func:`require_step_up` (the sensitive
    step-up surface), :func:`require_step_up_action` and :func:`require_paced` (the state-changing
    surface that needs pacing WITHOUT a step-up re-proof), so every gate that calls it keys on the
    SAME per-actor limiter (one bucket per actor). ``reads_too`` charges a GET as well, for
    :func:`step_up_status`, a read that reports on the step-up proof."""
    if (reads_too or request.method != "GET") and not auth.allow_admin_write(identity.user_id):
        log.warning(
            "admin-write throttled (anti-automation): actor=%s path=%s",
            identity.username,
            request.url.path,
        )
        raise _GateRefusal(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many requests; please slow down",
            reason="throttled",
            headers={"Retry-After": str(auth.admin_write_retry_after(identity.user_id))},
        )


def require_step_up(*permissions: Permission) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require`, plus **step-up re-verification** (ASVS 7.5.3): the caller's session must
    have re-proved its credential -- at a local login that owes no factor, via ``POST /me/reauth``,
    or with a code at ``POST /auth/mfa-verify`` (``verify_mfa`` stamps the window, except on an
    ``oidc`` session, BACKLOG #2142), or at their
    console twins -- within ``[auth].step_up_max_age_seconds``. A directory login opens no window
    (BACKLOG #1144). Gates the highly sensitive admin / replay / config flows; a stale session is
    refused with 403 (the console then prompts to re-authenticate and retries). An ``oidc``
    session's refusal names the IdP leg instead of ``POST /me/reauth`` (:func:`_step_up_refusal`).
    The embedding/no-auth path is unaffected (there is no session to step up)."""

    async def dependency(request: Request) -> Identity:
        auth, identity = await _admit(request, permissions, mfa_gate=True)
        if auth is not None:
            async with _recorded_decision(request, auth, identity, permissions):
                token = bearer_token(request)
                # BACKLOG #193 (ASVS 2.4.2): per-actor anti-automation pacing on the state-changing
                # admin surface (NON-GET only), shared with require_paced so both gates draw one
                # per-actor bucket.
                _enforce_admin_write_pacing(request, auth, identity)
                # Second factor first (WP-14, ASVS 6.3.3): an MFA-required session that has not
                # verified its TOTP / recovery code cannot perform a sensitive op until it does. A
                # distinct header tells the console to prompt for a code rather than a password
                # reauth. Audited like _admit()'s factor gate, which refuses the same sessions first.
                if not await auth.mfa_satisfied(token):
                    raise await _mfa_refusal(request, auth, identity)
                # Contextual-risk layer (WP-L3-13, ASVS 8.4.2): a sensitive admin action from a client
                # IP the session has not verified from forces a fresh step-up (and audits +
                # notifies). A successful POST /me/reauth re-anchors the session to the new IP, so
                # this then clears.
                new_ip = await auth.flag_new_client_ip(
                    token, client_ip(request), path=request.url.path
                )
                if new_ip or not await auth.has_recent_step_up(token):
                    raise await _step_up_refusal(auth, token, reason=_window_reason(new_ip))
        return identity

    return _gate(dependency, _authenticate_session_before_body)


def require_reauth_only(*permissions: Permission) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require_step_up` but with **only** the password step-up — **not** the MFA gate.

    Used by the MFA *enrollment* endpoints: a user enrolling their first second factor (or a
    ``require_mfa`` administrator who has not enrolled yet) cannot satisfy an MFA gate, so a
    :func:`require_step_up` there would deadlock. Re-proving the password still defends a stolen
    session from silently enrolling an attacker-controlled authenticator (WP-14). An ``oidc``
    session re-proves at the IdP instead, and its refusal says so (:func:`_step_up_refusal`).

    ``mfa_gate=False`` extends that same deadlock carve-out to the ASVS 6.3.3 ACCESS gate now applied
    by :func:`require`: without it the enrollment routes would sit behind a factor the caller does
    not yet have."""

    async def dependency(request: Request) -> Identity:
        auth, identity = await _admit(request, permissions, mfa_gate=False)
        if auth is not None:
            async with _recorded_decision(request, auth, identity, permissions):
                token = bearer_token(request)
                # Same new-client-IP contextual-risk layer as require_step_up (WP-L3-13); the MFA
                # gate is intentionally skipped here (enrollment would otherwise deadlock — see the
                # docstring).
                new_ip = await auth.flag_new_client_ip(
                    token, client_ip(request), path=request.url.path
                )
                if new_ip or not await auth.has_recent_step_up(token):
                    raise await _step_up_refusal(auth, token, reason=_window_reason(new_ip))
        return identity

    return _gate(dependency, _authenticate_session_before_body)


def _window_reason(new_ip: bool) -> str:
    """The :data:`STEP_UP_REASON_HEADER` value for a refusal that is either a new address or a
    lapsed session window."""
    return STEP_UP_REASON_NEW_ADDRESS if new_ip else STEP_UP_REASON_REVERIFY


async def _action_step_up_ok(
    auth: AuthService, token: str | None, action: str, *, spend: bool = True
) -> str | None:
    """The step-up decision for a per-action route (ADR 0077): when action-binding is enforced
    (default), a fresh **single-use grant BOUND to** ``action`` (consumed here); when the org opted
    out (``[auth].require_action_step_up = false``), the legacy session-window recency. Split out so
    ``require_step_up_action`` and ``require_reauth_only_action`` share one place for the fallback.
    ``spend=False`` asks only that the grant is held and leaves it unspent, for
    :func:`step_up_status` (ADR 0215 section 2); it then authorizes nothing.

    Returns ``None`` to admit, otherwise the refusal's :data:`STEP_UP_REASON_HEADER` value:
    :data:`STEP_UP_REASON_VERIFY_FACTOR` for the factor-binding refusal, which no step-up clears
    (BACKLOG #1951), else :data:`STEP_UP_REASON_REVERIFY`. A caller tests the result against
    ``None``: a reason is a truthy string, so ``not`` would read every refusal as an admit.

    The factor-binding refusal below sits ABOVE that fork, so no knob reaches it (ASVS 6.3.3; the
    bypass it closes is the ADR 0077 amendment of 2026-09-14)."""
    # Above the fork rather than inside each branch, for two reasons. A control a config knob can
    # switch off is not a control, and the opt-out branch is where the hole was. And `new_ip` aside,
    # this is the one check that must precede `has_action_step_up`, which POPS the grant: refusing
    # after it would burn the proof the caller just minted and re-prompt them into the same wall.
    if await auth.factor_binding_is_blocked(token, action):
        return STEP_UP_REASON_VERIFY_FACTOR
    if auth.action_step_up_required:
        if spend:
            held = await auth.has_action_step_up(token, action)
        else:
            held = await auth.holds_action_step_up(token, action)
    else:
        held = await auth.has_recent_step_up(token)
    return None if held else STEP_UP_REASON_REVERIFY


def require_step_up_action(
    action: str, *permissions: Permission, proof_in_route: bool = False
) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require_step_up`, but the step-up must be a fresh proof **bound to** ``action``
    (single-use), not the shared session window (ADR 0077; ASVS 7.5.1 / 8.2.4). Keeps the MFA gate —
    used for the durable-takeover op that still requires the current second factor (**disable-MFA**): a
    hijacked session inside the login window can neither satisfy MFA it lacks nor reuse a broad window.

    On a stale/missing grant it 403s with ``X-Step-Up-Required`` **and** ``X-Step-Up-Action: <action>``,
    so the console echoes the action back as ``POST /me/reauth {"purpose": …}``. An ``oidc`` session
    is told the IdP leg instead (:func:`_step_up_refusal`). When the org opts out it falls back to
    the legacy session-window behaviour.

    ``proof_in_route=True`` moves the step-up decision into the route. The route must call
    :func:`spend_step_up_action` before it holds or runs anything. The rest still runs here. That
    is at least the permissions, pacing, the MFA gate, the new-address check and the
    factor-binding refusal. At least purge, reload (vault BACKLOG #2625), export and edit-resend
    use it; export and edit-resend spend after their own input checks (owner ruling 2026-10-13,
    #3241 R1 and R2). ``_proof_in_route_routes`` in ``tests/test_bound_step_up_hold_rejoin.py``
    pins the live set in ``api/app.py``. The four group-wide saves in ``api/auth_routes.py`` use
    it too, and spend only when the save ends the caller's own sessions; otherwise they call
    :func:`refuse_unless_step_up_window_live` (BACKLOG #3401). A repeat that only
    rejoins the requester's open dual-control hold then needs a live session window
    (:func:`step_up_window_live`), and no new proof. ``tests/test_bound_step_up_hold_rejoin.py``
    pins what each such route may do before its spend."""

    async def dependency(request: Request) -> Identity:
        auth, identity = await _admit(request, permissions, mfa_gate=True)
        if auth is not None:
            async with _recorded_decision(request, auth, identity, permissions):
                token = bearer_token(request)
                # BACKLOG #1148 (ASVS 2.4.2): charge the SAME per-actor anti-automation bucket
                # require_step_up charges, in the SAME position — first, so a throttled write is
                # refused before any further work. Without this, promoting a route from
                # require_step_up to this factory SILENTLY STRIPS the pacing floor while reading as a
                # hardening change, because the action binding is visible in the diff and the lost
                # pacing is not. That already happened once: PATCH /users/{user_id} was promoted and
                # lost it, and docs/SECURITY.md filed it under "No limiter of any kind" until then.
                # Adding it here closes that too rather than only sparing the routes #1148 promotes.
                _enforce_admin_write_pacing(request, auth, identity)
                # NOT redundant with the ASVS 6.3.3 gate in _admit(), despite covering the same
                # sessions for every non-exempt path. DELETE /me/mfa shares its path with the
                # MFA-exempt GET /me/mfa, so if _MFA_EXEMPT_ROUTES is ever flattened to bare paths
                # this check is the ONLY thing stopping a half-authenticated session from switching
                # its own second factor off. Measured, not assumed: neutering the base gate leaves
                # this route refused. Keep it.
                if not await auth.mfa_satisfied(token):
                    raise await _mfa_refusal(request, auth, identity)
                # `new_ip` is checked first so a short-circuit leaves the single-use grant UNCONSUMED
                # on a forced-step-up (the grant is only popped when we actually reach the action
                # check).
                new_ip = await auth.flag_new_client_ip(
                    token, client_ip(request), path=request.url.path
                )
                if proof_in_route:
                    # Every check but the step-up itself. The factor-binding refusal is the one
                    # _action_step_up_ok runs above its fork; it pops nothing, so it can run here as
                    # well as at the spend.
                    if new_ip:
                        raise await _step_up_refusal(
                            auth, token, action, reason=STEP_UP_REASON_NEW_ADDRESS
                        )
                    if await auth.factor_binding_is_blocked(token, action):
                        raise await _step_up_refusal(
                            auth, token, action, reason=STEP_UP_REASON_VERIFY_FACTOR
                        )
                elif new_ip:
                    raise await _step_up_refusal(
                        auth, token, action, reason=STEP_UP_REASON_NEW_ADDRESS
                    )
                elif (refused := await _action_step_up_ok(auth, token, action)) is not None:
                    raise await _step_up_refusal(auth, token, action, reason=refused)
            if proof_in_route:
                # For the refusal row the route body's spend may owe (_record_route_refusal).
                setattr(
                    request.state,
                    _ADMITTED_DECISION_ATTR,
                    _AdmittedDecision(auth, identity, permissions),
                )
        return identity

    return _gate(dependency, _authenticate_session_before_body)


async def spend_step_up_action(request: Request, action: str) -> None:
    """The proof half of ``require_step_up_action(action, ..., proof_in_route=True)``.

    Spends the caller's single-use grant for ``action``, or reads the session window when the org
    opted out, and refuses as the dependency would: 403 with ``X-Step-Up-Action``. A route calls it
    before it holds or runs anything. A refusal the route makes after the spend, such as a 404 or
    a 409, still costs the proof, unless the route gives it back with
    ``AuthService.refund_action_step_up``, as edit-resend does for a refusal before its store write
    (owner ruling 2026-10-13, #3241 R1), other than one in ``_EDIT_RESEND_SPENDING_REFUSALS`` in
    ``api/app.py`` (owner ruling 2026-11-07, #3241 added item 1). With no auth service attached it
    does nothing, as the dependency does. :func:`_record_route_refusal` records its refusal."""
    auth = get_auth(request)
    if auth is None:
        return
    token = bearer_token(request)
    refused = await _action_step_up_ok(auth, token, action)
    if refused is not None:
        refusal = await _step_up_refusal(auth, token, action, reason=refused)
        await _record_route_refusal(request, refusal)
        raise refusal


async def step_up_window_live(request: Request) -> bool:
    """Whether the caller's session window is live, read without spending anything.

    Purge and reload ask it before a repeat may rejoin its open hold with no proof (vault BACKLOG
    #2625). So a proof-free repeat needs what the org opt-out asks of every request, and a session
    whose window has lapsed goes to the proof instead. True with no auth service attached, as the
    dependency then checks nothing."""
    auth = get_auth(request)
    if auth is None:
        return True
    return await auth.has_recent_step_up(bearer_token(request))


async def step_up_status(
    request: Request, identity: Identity, action: str | None
) -> StepUpStatusReply:
    """``GET /me/step-up``: whether the caller's step-up is fresh, read without spending anything
    (ADR 0215 section 2).

    Before it reads, it takes the two checks :func:`require_step_up` and
    :func:`require_step_up_action` take on a write before their proof, in the opposite order: the
    new-client-IP refusal (:func:`refuse_from_new_address`) first, then the per-actor admin-write
    pacing those gates charge, here charged on this GET too. :func:`require_paced` uses this
    order, and :func:`require_phi_read` asks the new-address question before its own PHI-read
    pacing, a separate budget. :func:`require_step_up` and :func:`require_step_up_action` pace
    first, and :func:`require_reauth_only_action` does not pace. A read refused for a new address
    therefore spends no budget. Then ``window_live`` is :func:`step_up_window_live`, and with
    ``action``, ``action_proof_live`` is whether :func:`_action_step_up_ok` would admit, with the
    grant left unspent. It does not know which ids a gate names. Each answer writes an
    ``auth.step_up_status_read`` row. docs/SECURITY.md's route row says what follows for a caller.
    With no auth service attached every answer is True and nothing is written, as the gates then
    check nothing."""
    auth = get_auth(request)
    if auth is None:
        return StepUpStatusReply(
            window_live=True, action_proof_live=None if action is None else True
        )
    await refuse_from_new_address(request)
    _enforce_admin_write_pacing(request, auth, identity, reads_too=True)
    token = bearer_token(request)
    window_live = await auth.has_recent_step_up(token)
    proof_live = (
        None
        if action is None
        else await _action_step_up_ok(auth, token, action, spend=False) is None
    )
    await auth.audit_step_up_status_read(
        identity,
        request.url.path,
        action=action,
        window_live=window_live,
        action_proof_live=proof_live,
        client=client_ip(request),
    )
    return StepUpStatusReply(window_live=window_live, action_proof_live=proof_live)


async def record_check_grant(request: Request, identity: Identity, permission: Permission) -> None:
    """The decision row a gate-only ``GET /auth/check/<permission>`` route owes beyond its
    ``require(permission)`` gate's own (ADR 0215 section 2, BACKLOG #2603).

    A check route stands in for a page whose own routes audit the grant, so it writes the grant row
    for any permission whose grant is audited somewhere: under ``audit_all_authz`` every
    permission, and on the narrowed trail at least the sensitive :data:`_GRANT_AUDIT_PERMISSIONS`
    and :data:`_CHECK_ROUTE_AUDITED_ELSEWHERE`. Where the gate already wrote the row this writes
    none, so a request carries one grant row. Nothing with no auth service attached."""
    auth = get_auth(request)
    if auth is None or _audited_permission(request, (permission,)) is not None:
        return
    if (
        _audit_all_authz(request.app.state)
        or permission in _GRANT_AUDIT_PERMISSIONS
        or permission in _CHECK_ROUTE_AUDITED_ELSEWHERE
    ):
        await auth.audit_permission_granted(
            identity, permission, request.url.path, client=client_ip(request)
        )


async def refuse_unless_step_up_window_live(request: Request) -> None:
    """Refuse, as :func:`require_step_up` does, a request whose session window has lapsed.

    For a ``proof_in_route`` route whose request turns out to need only the session window, such
    as the four group-wide saves when they end none of the caller's own sessions (BACKLOG #3401).
    Moving a route to ``proof_in_route=True`` drops its dependency's window check, so without this
    call that branch would take no step-up at all. The 403 carries ``X-Step-Up-Required`` and no
    ``X-Step-Up-Action``, so a client refreshes the window with a plain ``POST /me/reauth``. Does
    nothing with no auth service attached, as the dependency then checks nothing.
    :func:`_record_route_refusal` records its refusal."""
    auth = get_auth(request)
    if auth is None or await step_up_window_live(request):
        return
    refusal = await _step_up_refusal(auth, bearer_token(request))
    await _record_route_refusal(request, refusal)
    raise refusal


def require_reauth_only_action(
    action: str, *permissions: Permission
) -> Callable[[Request], Awaitable[Identity]]:
    """Like :func:`require_reauth_only` (password step-up, **no** MFA gate) but the proof must be bound
    to ``action`` (single-use) — the action-scoped analogue for the **factor-enrollment** routes (TOTP
    enroll/confirm) a required-but-unenrolled session must still be able to reach
    (an MFA gate there would deadlock — WP-14). Re-proving the password still defends a hijacked session
    from binding an attacker authenticator, and now that proof is tied to *this* action, not the login
    window (ADR 0077). Same ``X-Step-Up-Action`` header + org opt-out as :func:`require_step_up_action`,
    and the same IdP wording for an ``oidc`` session (:func:`_step_up_refusal`).

    Carries the same ``mfa_gate=False`` opt-out as :func:`require_reauth_only`, for the same reason;
    the session-terminate routes use it too. A pending session on an account that HAS a factor is
    still refused (see ``AuthService._PENDING_REFUSED_ACTIONS``), and on the terminate routes so
    is one with no factor (BACKLOG #1149), whose detail names enrolment. Both get
    ``X-MFA-Required`` and not
    a step-up header: a password re-proof mints it nothing, so pointing it at ``POST /me/reauth``
    would loop a client that already typed the right password (BACKLOG #1951)."""

    async def dependency(request: Request) -> Identity:
        auth, identity = await _admit(request, permissions, mfa_gate=False)
        if auth is not None:
            async with _recorded_decision(request, auth, identity, permissions):
                token = bearer_token(request)
                new_ip = await auth.flag_new_client_ip(
                    token, client_ip(request), path=request.url.path
                )
                # After the new-IP signal, so a refused request still records it, and before the
                # grant check, which pops: a refusal here must not burn a grant. Audited like
                # _admit()'s MFA gate, since this is the same refusal reached past that gate's
                # carve-out.
                if await auth.factor_binding_is_blocked(token, action):
                    raise await _mfa_refusal(request, auth, identity)
                if new_ip:
                    raise await _step_up_refusal(
                        auth, token, action, reason=STEP_UP_REASON_NEW_ADDRESS
                    )
                if (refused := await _action_step_up_ok(auth, token, action)) is not None:
                    raise await _step_up_refusal(auth, token, action, reason=refused)
        return identity

    return _gate(dependency, _authenticate_session_before_body)


async def optional_identity(request: Request) -> Identity | None:
    """Best-effort caller identity that **never raises** — for read-only, non-PHI endpoints (e.g.
    ``GET /ai/policy``) that must answer even to a tokenless client, while still reporting the
    caller's RBAC when a valid token is present.

    Returns the full-access system identity when no service is attached and ``allow_no_auth`` is
    set (embedding/dev); ``None`` when auth is unconfigured/fail-closed or the token is missing/invalid. The
    ``must_change_password`` gate is intentionally *not* applied — this surfaces non-sensitive policy,
    not PHI. The ASVS 6.3.3 **MFA access gate is excluded for the same reason, deliberately**: this
    resolver answers tokenless callers by contract, so a second-factor gate here could only ever
    downgrade an already-public answer, never protect anything. Both consumers (``GET /health``,
    ``GET /ai/policy``) are non-PHI.

    A repeated ``Authorization`` header (BACKLOG #2454) reads as no token here rather than a 400,
    to keep the never-raises contract: the caller gets the tokenless answer, which grants nothing.
    It is still logged and audited like every other refusal (:func:`record_repeated_credential`)."""
    auth = get_auth(request)
    if auth is None:
        return _SYSTEM_IDENTITY if open_mode(request.app.state) else None
    if sole_authorization(request) is None:
        await record_repeated_credential(request, "authorization")
        return None
    return await auth.identity_for_token(bearer_token(request))


def ws_token(websocket: WebSocket) -> str | None:
    """Extract a WebSocket bearer token from the Authorization header.

    Header-only: the legacy ``?token=`` query-string fallback was removed because a session token in
    a URL leaks into proxy/access logs and the Referer header (ASVS Session Management; API-3). The
    web console does not authenticate here: a browser cannot set the header on a WebSocket
    handshake, so its same-origin handshake uses the session cookie through the console's own hook
    (``authorize_ui_ws``). When that hook declines, the route still calls this, finds no header and
    gets ``None``.

    A repeated header also gives ``None`` (BACKLOG #2454), so :func:`authorize_ws` refuses the
    handshake: a 403 denial where the server supports one, else a 1008 policy-violation close."""
    header = sole_authorization(websocket)
    if header is None:
        return None
    if header.startswith("Bearer "):
        return header[len("Bearer ") :].strip() or None
    return None


def _ws_origin_allowed(websocket: WebSocket) -> bool:
    """Whether the WebSocket handshake's ``Origin`` is acceptable (ASVS 4.4.2).

    A native (non-browser) client sends **no** ``Origin`` header — that is allowed. A browser always
    sends one; it is allowed only if listed in ``[api].ws_allowed_origins`` (default empty → every
    browser Origin is rejected). This blocks cross-site WebSocket hijacking at the handshake, before
    ``accept()``.

    No native client ships today. The shipped client is the browser web console. When the console
    is mounted, its same-origin handshake is tried first by the console's cookie hook
    (``authorize_ui_ws``), which checks the Origin itself and does not read ``ws_allowed_origins``.
    A handshake the hook declines, or any handshake while the console is not mounted, comes here.

    Only an ABSENT header counts as a native client. An empty or whitespace-only ``Origin``, or more
    than one ``Origin`` header, is refused (BACKLOG #5789). Taking a blank one for absent would
    pass a browser handshake as a native client's without the allow-list, and judging the first of
    several copies would let this check and a reader of another copy disagree about the origin."""
    origins = websocket.headers.getlist("origin")
    if not origins:
        return True  # native client (no browser Origin)
    if len(origins) > 1 or not origins[0].strip():
        return False
    allowed = getattr(websocket.app.state, "ws_allowed_origins", ()) or ()
    return origins[0] in allowed


async def authorize_ws(websocket: WebSocket, *permissions: Permission) -> Identity | None:
    """Authorize a WebSocket upgrade: validate the ``Origin`` (4.4.2), then the bearer token from the
    Authorization header and the listed permissions.

    Returns the :class:`Identity` on success, or ``None`` if auth fails (caller should close). On
    success it also records the handshake admitted, and on a refusal not admitted.
    :class:`WebSocketAcceptGate` reads that record on every socket, before it lets an accept or a
    denial response through.
    """
    # Not admitted until this gate answers, so a raise inside it cannot leave an earlier admission.
    record_ws_gate(websocket, admitted=False)
    identity = await _authorize_ws(websocket, *permissions)
    record_ws_gate(websocket, admitted=identity is not None)
    return identity


async def _authorize_ws(websocket: WebSocket, *permissions: Permission) -> Identity | None:
    """:func:`authorize_ws` without the admitted mark."""
    if not _ws_origin_allowed(websocket):
        return None  # cross-site / disallowed browser Origin — reject before accept()
    auth: AuthService | None = getattr(websocket.app.state, "auth", None)
    if auth is None:
        return _SYSTEM_IDENTITY if open_mode(websocket.app.state) else None
    if sole_authorization(websocket) is None:
        # BACKLOG #2454: refused like the HTTP reads, and recorded here because a handshake has no
        # exception handler to do it. ws_token below would read the repeat as no token anyway.
        await record_repeated_credential(websocket, "authorization")
        return None
    identity = await auth.identity_for_token(ws_token(websocket))
    if identity is None:
        return None
    if identity.must_change_password:
        return None  # a not-yet-rotated account is locked out of the WS too (mirrors require())
    # ASVS 6.3.3: an MFA-pending session does not stream either. No exempt set here — every WS route
    # is a data feed, none is part of the enroll/verify escape path. Audited for the same reason as
    # require(): the refusal sits above the permission loop, so nothing else would record it. The
    # /ws/stats route asks it again before every frame, through recheck_standing_or_refusal; a new
    # WS route gets that only if it calls it too, and records its own stop row (BACKLOG #3404).
    if not await auth.mfa_satisfied(ws_token(websocket)):
        await auth.audit_mfa_denied(identity, websocket.url.path, client=client_ip(websocket))
        return None
    # BACKLOG #1139: an account that owes a notification address does not stream either. BELOW the
    # factor check, as in require(), so a password-only probe still leaves its auth.mfa_denied row.
    if identity.must_set_notify_email:
        return None
    for permission in permissions:
        if not identity.has(permission):
            # Audit the denial like the HTTP require() path does, so a revoked/under-privileged
            # user probing the stats feed leaves a trail too (review low-9). ``client`` via the shared
            # :func:`client_ip` (see its docstring for why a WS-only extractor was refused).
            await auth.audit_permission_denied(
                identity, permission, websocket.url.path, client=client_ip(websocket)
            )
            return None
    # BACKLOG #195a (ASVS 16.3.2): audit the grant. Under [diagnostics].audit_all_authz — ON by default
    # since BACKLOG #1277 — every satisfied WS route is audited (PHI-view still excluded). THIS RUNS ONCE
    # PER CONNECTION, NOT PER MESSAGE, so the shipped stats feed writes one grant row per connect however
    # long it streams, plus one ws_stats.stopped row if its re-check stops it (BACKLOG #3404); that is
    # why the flipped default costs nothing measurable here. With the switch off only
    # the sensitive set is audited, and /ws/stats requires MONITORING_READ, which is not in it.
    audit_all = _audit_all_authz(websocket.app.state)
    audited = _grant_audit_permission(permissions, audit_all=audit_all)
    if audited is not None:
        await auth.audit_permission_granted(
            identity, audited, websocket.url.path, client=client_ip(websocket)
        )
    return identity


class ExportStopped(RuntimeError):
    """A running export stopped: its caller lost standing, or its scope changed (BACKLOG #1154,
    #3381). The bulk message export and the audit export raise it.

    The response has already started, so no status code can say so. The raise aborts the transfer
    instead: it leaves the app with the body unfinished, and the server drops the connection, so an
    HTTP/1.1 client sees a failed download (an incomplete chunked body) rather than a short file
    that looks complete. docs/SECURITY.md says what that measurement does not cover, such as an
    HTTP/1.0 client. It holds only while every middleware in the response path is pure ASGI.
    Starlette's ``BaseHTTPMiddleware`` (what ``@app.middleware("http")`` builds) sends the final body message
    before it re-raises, which turned a stop into a cleanly ended 200 until BACKLOG #3907 converted
    the engine's two such layers. ``tests/test_export_stop_wire.py`` measures it over real uvicorn,
    with h11 and with httptools.

    A stop is a decision, not a crash. The raising stream writes a WARNING with the counts and the
    stop's audit row before it raises (BACKLOG #3381), so ``_unhandled_exception`` writes no ERROR
    line for this type, and :class:`ExportStopLogFilter` drops the traceback uvicorn would log for
    it."""


class ExportStopLogFilter(logging.Filter):
    """Drop uvicorn's ``Exception in ASGI application`` record for an :class:`ExportStopped`
    (BACKLOG #3381); see that class for why. Every other record passes, so a real crash keeps its
    traceback."""

    def filter(self, record: logging.LogRecord) -> bool:
        # Truthiness, not ``is not None``: a call with ``exc_info=False`` leaves False there.
        return not (record.exc_info and isinstance(record.exc_info[1], ExportStopped))


_EXPORT_STOP_FILTER = ExportStopLogFilter()


def quiet_deliberate_export_stops() -> None:
    """Install :class:`ExportStopLogFilter` on ``uvicorn.error``, the logger uvicorn writes an
    exception that leaves the ASGI app to. One shared instance, which ``addFilter`` adds only once,
    however many apps are built. A logger filter, not a handler one, so it holds whatever handlers
    ``configure_logging`` or a test attaches."""
    logging.getLogger("uvicorn.error").addFilter(_EXPORT_STOP_FILTER)


#: Why :func:`recheck_standing_or_refusal` refused, as a closed set of slugs an audit row may name
#: (BACKLOG #3404). Each names a rule, never a value: no token, address or permission set.
StandingRefusal = Literal[
    "session_ended",
    "password_change_due",
    "mfa_unmet",
    "notify_email_due",
    "permission_withdrawn",
]


async def recheck_standing_or_refusal(
    auth: AuthService, token: str | None, *permissions: Permission, activity: bool = False
) -> Identity | StandingRefusal:
    """:func:`recheck_standing`, returning the refusal's reason where that returns ``None``.

    For a caller whose stop row names the rule that refused (BACKLOG #3404): the ``/ws/stats`` feed.
    The standing rules live here, so a new one goes here; :func:`recheck_standing` is this with
    the reason dropped. They run in the gates' order, the factor before the notification address
    and the permissions, so a session failing several is named as the gate would name it.

    ``session_ended`` covers every way the token stops resolving, since the lookup does not say
    which: at least a revoke, a sign-out, an expiry, an idle timeout, a disabled or deleted
    account, and a session rotation such as a step-up on that session."""
    identity = await auth.identity_for_token(token, activity=activity)
    if identity is None:
        return "session_ended"
    if identity.must_change_password:
        return "password_change_due"
    if not await auth.mfa_satisfied(token):
        # The factor check loads the session again, and finds none if it ended between the two
        # reads. Ask once more on this refusal-only path, so that end is not named a lapsed factor.
        try:
            ended = await auth.identity_for_token(token, activity=False) is None
        except AUDIT_WRITE_DEFECTS:
            raise
        except store_call_errors() as exc:
            # The read only picks the reason, and the factor check has already refused, so a store
            # fault keeps the refusal rather than raising into a caller that would then skip its
            # stop row (BACKLOG #3404). It names the factor, which is what the check that ran
            # reported and what the gate names on that check; nothing saw the session end. With
            # its traceback: ValueError and RuntimeError are also what a bug raises.
            log.warning(
                "a standing re-check could not read the session again after the factor check"
                " refused (%s); the refusal stands, as an unmet factor",
                type(exc).__name__,
                exc_info=True,
            )
            return "mfa_unmet"
        if ended:
            return "session_ended"
        return "mfa_unmet"
    if identity.must_set_notify_email:
        return "notify_email_due"
    if not all(identity.has(permission) for permission in permissions):
        return "permission_withdrawn"
    return identity


async def recheck_standing(
    auth: AuthService, token: str | None, *permissions: Permission, activity: bool = False
) -> Identity | None:
    """Resolve the caller again, mid-response, or ``None`` once it may no longer have the data.

    For a response that outlives its gate: the ``/ws/stats`` feed asks before every frame, the bulk
    message export before every row, and the audit export before every page (BACKLOG #1154, ASVS
    8.3.2). The gate resolved the
    identity once. Without this, a session revoked, a role withdrawn or a channel scope narrowed
    after that point would not reach a response already running.

    It asks what the gate asked about the account's standing: a live session, no pending password
    change, a met second factor, a notification address on file, and each of ``permissions``. It
    does not ask for a fresh step-up. A step-up proves the person at the start of an act, and the
    act has started. It moves no idle clock unless ``activity`` is True: a live feed is passive,
    but a download the caller asked for is that caller's act, and the export passes True now and
    then so a long download does not idle its own session out. It writes no audit row; the caller
    records the stop, and a caller whose row names the rule that refused calls
    :func:`recheck_standing_or_refusal`, which holds the rules. :func:`require`,
    :func:`authorize_ws` and the console's ``authorize_ui_ws`` ask the same list with audit rows
    between the steps, so a new standing rule goes in that function and in all three.

    Returns the CURRENT identity, so the caller can act on today's channel scope rather than the
    one captured at the gate: ``/ws/stats`` renders each frame with it, and the export stops when it
    differs from the scope the export started with."""
    result = await recheck_standing_or_refusal(auth, token, *permissions, activity=activity)
    return result if isinstance(result, Identity) else None
