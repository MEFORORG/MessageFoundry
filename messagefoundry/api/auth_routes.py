# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Authentication + user-administration routes, registered onto the app by :func:`add_auth_routes`.

Kept out of ``app.py`` to keep that file focused on the engine surface. Every route here is
deny-by-default: it depends on ``require(...)`` for the relevant permission (login/logout/me are the
only unauthenticated or self-scoped ones).
"""

from __future__ import annotations

import base64
import binascii
import csv
import io
import json
import logging
import time
from collections.abc import AsyncIterator, Iterable, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import StreamingResponse

# The /ui admin pages moved to the messagefoundry_webconsole package (Option B, ADR 0065); this module
# no longer imports the console at all. It returns an engine-side AdminHandlers bundle (leaf type in
# api._ui_seam — never the console package), so it imports and the engine boots with the console ABSENT.
from messagefoundry.api._ui_seam import AdminHandlers
from messagefoundry.api.auth_models import (
    _GROUP_MAX,
    STEP_UP_ACTION_MAX,
    STEP_UP_VIA_HEADER,
    STEP_UP_VIA_IDP,
    AdGroupMap,
    AdGroupMapEntry,
    AdGroupScopeEntry,
    AdGroupScopeMap,
    AuditEntry,
    AuditList,
    ChannelScope,
    CurrentUser,
    CustomRoleInfo,
    CustomRoleRequest,
    DirectoryUserCreateRequest,
    ElevatedResponse,
    EnrolmentCodeResponse,
    EnrolmentCodeRevokeResponse,
    ExpectedFederatedPair,
    FederatedIdentityRequest,
    FederatedIdentityView,
    IntegrityFailedUser,
    LoginRequest,
    LoginResponse,
    MfaConfirmRequest,
    MfaConfirmResponse,
    MfaDisableResponse,
    MfaEnrollResponse,
    MfaResetResponse,
    MfaStatusResponse,
    MfaVerifyRequest,
    NotifyEmailRequest,
    PasswordChangeRequest,
    PasswordResetResponse,
    ProvidersInfo,
    ReauthRequest,
    RoleInfo,
    RolesUpdateRequest,
    SecurityEventInfo,
    SecurityEventsList,
    SessionInfo,
    SessionList,
    SimpleMessage,
    StepUpStatusReply,
    UserCreatedResponse,
    UserCreateRequest,
    UserListEntry,
    UserLockState,
    UserPermissions,
    UserSummary,
    UserUpdateRequest,
    changed_name_refusal,
    custom_role_name_refusal,
)
from messagefoundry.api.message_scope import (
    SCOPED_READER_REFUSALS,
    refuse_a_channel_scoped_reader,
)
from messagefoundry.api.paging import ts_pinned_page
from messagefoundry.api.security import (
    AUTH_NOT_CONFIGURED,
    AuthenticatedBeforeBodyRoute,
    ExportStopped,
    RepeatedCredentialError,
    alert_administrator_granted,
    alert_directory_administrator_granted,
    answers_before_body,
    authorization_header,
    bearer_token,
    bearer_token_dependency,
    client_ip,
    get_auth,
    pending_credential_deadline,
    pending_credential_deadline_for,
    public_route,
    recheck_standing,
    record_check_grant,
    record_repeated_credential,
    refuse_unless_step_up_window_live,
    require,
    require_paced,
    require_reauth_only_action,
    require_step_up,
    require_step_up_action,
    spend_step_up_action,
    step_up_status,
)
from messagefoundry.api.validation import (
    AUDIT_EXPORT_DEFAULT_LIMIT,
    AUDIT_EXPORT_MAX_LIMIT,
    PAGE_BIND_MAX,
    ActionFilter,
    ActorFilter,
    CustomRoleId,
    DigestId,
    EpochSeconds,
    ResourceId,
)
from messagefoundry.audit_write import write_audit_soft
from messagefoundry.auth import (
    BUILTIN_ROLE_PERMISSIONS,
    ROLE_METADATA,
    AuthProvider,
    Identity,
    Permission,
    Role,
)
from messagefoundry.auth.audit_visibility import (
    AUDIT_WITHHELD_HEADER,
    CHANNEL_LIST_ACTIONS,
    audit_detail_for,
    audit_exclusion_for,
    narrows_scope_rows_for,
    withholds_rows_from,
)
from messagefoundry.auth.ldap import LdapError, canonical_group_dn
from messagefoundry.auth.permissions import CustomRoleError
from messagefoundry.auth.policy import BreachCorpusUnavailable
from messagefoundry.auth.service import (
    AUTHORITY_SEAL_FAILED_ACTION,
    ENROL_AUTHENTICATOR_FIRST,
    STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_ISSUE,
    STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_REVOKE,
    STEP_UP_ACTION_ADMIN_FEDERATED_IDENTITY,
    STEP_UP_ACTION_ADMIN_RESET_MFA,
    STEP_UP_ACTION_ADMIN_RESET_PASSWORD,
    STEP_UP_ACTION_ADMIN_USER_UPDATE,
    STEP_UP_ACTION_MFA_CONFIRM,
    STEP_UP_ACTION_MFA_DISABLE,
    STEP_UP_ACTION_MFA_ENROLL,
    STEP_UP_ACTION_REVOKE_ALL_SESSIONS,
    STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS,
    STEP_UP_ACTION_SESSION_TERMINATE,
    USERNAME_TAKEN,
    AuthService,
    ChannelScopeSourceConflict,
    CurrentPasswordCheck,
    DirectoryAccountNotFound,
    DirectoryAccountRefused,
    DirectoryObjectIdMissing,
    DirectoryRefusal,
    EnrolmentCodeIssueRefused,
    FactorEnrolmentRequired,
    FederatedBindingChanged,
    FederatedSubjectHeld,
    InvalidNotifyEmail,
    InvalidUsername,
    LastAdministratorRefused,
    NotifyEmailAlreadySet,
    PasswordChangeNotApplied,
    SelfTargetOp,
    TemporaryPasswordUnavailable,
    UsernameTaken,
    UserSealRefused,
    read_user_or_unreadable,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.controlchars import scrub_log_argument
from messagefoundry.credential import constant_time_equal
from messagefoundry.spreadsheet import SPREADSHEET_FORMULA_TRIGGERS, spreadsheet_safe
from messagefoundry.store.row_seal import (
    TRANSIT_OUTAGE_REFUSED_AUDIT_ACTION,
    UNVERIFIABLE_SUBJECT_PREFIX,
    RowSealError,
    RowSealUnverifiableError,
    SealFailureThrottle,
    TransitSealUnavailableError,
    TransitSealUnverifiableError,
    revoke_seal_refusals,
    seal_row_digest,
    seal_row_ref,
)
from messagefoundry.store.store import (
    AUTHORITY_SEAL_UNVERIFIABLE_AUDIT_ACTION,
    SessionRecord,
    UnknownRoleError,
    UserRecord,
    VerifiedUser,
)
from messagefoundry.transports.http_listener import TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS

_VALID_ROLE_IDS = {role.value for role in Role}

_log = logging.getLogger(__name__)

#: What ``/auth/mfa-verify``, ``/me/reauth`` and ``/me/mfa/confirm`` say when a directory refused
#: the account: the proof was never checked, or, on a demoted account's re-bind, it was checked and
#: the account was refused for its roles (BACKLOG #2023, #2027, #3061, #3081). One text per fix,
#: chosen by ``Elevation.directory_refusal`` (BACKLOG #3082): an account the directory did not
#: confirm, an outage included, is told to try later or ask an administrator, never to sign out,
#: since a new sign-in fails the same way and the working session would be lost. A lost role, or a
#: channel scope the groups narrowed (vault BACKLOG #3081 item 4), is told to sign in again, which
#: takes the roles and the scope the groups grant now. Neither names a group, a role or a
#: directory detail; the precise reason is on the audit row. The console's
#: ``_DIRECTORY_UNCONFIRMED_ERROR`` and ``_DIRECTORY_DEMOTED_ERROR`` name the same fixes, and a
#: console test holds them in step.
_DIRECTORY_UNCONFIRMED_DETAIL = (
    "the directory could not confirm this account; try again later, and if it is still refused,"
    " ask an administrator"
)
_DIRECTORY_DEMOTED_DETAIL = (
    "this account's access changed in the directory since this session signed in;"
    " sign out and sign in again"
)


def _directory_refusal_detail(refusal: DirectoryRefusal) -> str:
    """The 403 text for a directory refusal, by the fix that clears it (BACKLOG #3082)."""
    if refusal is DirectoryRefusal.DEMOTED:
        return _DIRECTORY_DEMOTED_DETAIL
    return _DIRECTORY_UNCONFIRMED_DETAIL


#: What ``/me/mfa/confirm`` says when ``Elevation.locked`` is set (BACKLOG #3810 finding 4): a
#: directory account's second-step lock was found before the code was checked.
_ACCOUNT_LOCKED_DETAIL = "account locked; try again later"


def _alert_administrator_granted(app: FastAPI, key: str, *, via: str, granted_by: str) -> None:
    """The user-administration routes' grant alert; :func:`alert_administrator_granted` says why
    and how. ``granted_by`` is the acting administrator's username."""
    alert_administrator_granted(app.state, key, via=via, granted_by=granted_by)


# CSV formula injection (CWE-1236 / ASVS 1.2.10). The audit export is the ONE attacker-influenced
# spreadsheet writer in the tree — actor / action / client / detail come from authenticated user input
# and request headers, and it is the file a compliance officer actually opens in Excel — so it keeps
# no local variant of the rule. It was previously the writer missing NUL from its trigger set; both
# names below now alias the canonical rule, byte-for-byte the one every other writer uses.
_CSV_FORMULA_TRIGGERS = SPREADSHEET_FORMULA_TRIGGERS
_csv_safe = spreadsheet_safe

# Rows per store read while GET /audit/export streams (vault BACKLOG #2776). The route's `limit` goes
# up to 1,000,000, and the engine process that serves it also runs the pipeline, so the export holds
# one page at a time rather than the whole result.
_AUDIT_EXPORT_PAGE = 1000


def _session_info(session: SessionRecord, current_token_hash: str) -> SessionInfo:
    """Project a stored session into the self-service view, flagging the caller's current one (WP-10)."""
    return SessionInfo(
        id=session.token_hash,
        created_at=session.created_at,
        last_used_at=session.last_used_at,
        expires_at=session.expires_at,
        client=session.client,
        # Constant-time (ASVS 11.2.4, BACKLOG #1167): both sides are session token hashes.
        current=constant_time_equal(session.token_hash, current_token_hash),
    )


def _externally_managed(provider: AuthProvider | str) -> bool:
    """True when an account's credentials/roles come from an external directory (anything but LOCAL).

    The API previously spot-checked ``is AuthProvider.AD`` / ``== AuthProvider.AD.value`` here, which
    diverges the instant a third provider exists: an ``== AD`` test would wave a non-LOCAL, non-AD
    account *through* a ceremony the engine does not own for it. Gating on ``!= LOCAL`` keeps every
    provider consistent.

    **TWO LIVE CALL SITES, and this is the SOLE enforcement point for both** — ``POST /me/password``
    and the role update. It used to describe itself as mirroring a service-layer twin; that mirror
    survives only for ``admin_reset_password``, and MFA enrollment left this set entirely (BACKLOG
    #1144), because an engine second factor IS engine-held state that any provider may hold. What
    remains is the narrower rule: the engine is not the system of record for a directory account's
    password or roles.
    Accepts either the ``AuthProvider`` enum (``Identity.auth_provider``) or its stored string value
    (``UserRecord.auth_provider``)."""
    value = provider.value if isinstance(provider, AuthProvider) else provider
    return value != AuthProvider.LOCAL.value


def _rate_limited(request: Request, label: str) -> HTTPException:
    """Log a throttled (HTTP 429) attempt so password-spraying is no longer silent (ASVS 16.3.3),
    then return the exception to raise. We log (the rotating general log) rather than write an
    audit_log row per rejection so a sustained flood can't amplify into unbounded DB growth — the
    per-account ``auth.login_failed``/``auth.login_locked``/``auth.directory_login_locked`` events
    already provide the audit trail."""
    _log.warning("rate-limited %s attempt from client=%s", label, client_ip(request))
    return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many attempts; please retry later")


@answers_before_body
async def _service(request: Request) -> AuthService:
    # ``async`` for the reason ``messagefoundry.api.app._get_engine`` gives; keep it non-blocking.
    # Marked for the same reason as that provider: it sits ahead of the gate on every route
    # here, so the check that runs before the body is read asks it first (vault BACKLOG #2739).
    auth = get_auth(request)
    if auth is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, AUTH_NOT_CONFIGURED)
    return auth


async def _arrival() -> float:
    """The moment a route's dependencies began to be solved, for ``POST /auth/logout`` (BACKLOG
    #3715), on the monotonic clock. The sign-out measures only the time since it, and the store
    measures the window on its own clock (vault BACKLOG #4276), so a wall-clock step between the
    two readings must not move it."""
    return time.monotonic()


def _current_user(identity: Identity) -> CurrentUser:
    return CurrentUser(
        user_id=identity.user_id,
        username=identity.username,
        auth_provider=identity.auth_provider.value,
        roles=sorted(r.value for r in identity.roles),
        permissions=sorted(p.value for p in identity.permissions),
    )


#: The two federated-identity routes refuse the caller's own account in the same words.
_OWN_BINDING = "another administrator must change your own binding"


async def _refuse_if_self(
    request: Request,
    service: AuthService,
    identity: Identity,
    user_id: str,
    target: UserRecord | None = None,
    *,
    op: SelfTargetOp,
    detail: str,
) -> None:
    """Raise the 400 when an admin route targets the caller's own account, after the refusal's own
    audit row (vault BACKLOG #3260).

    The path's spelling OR the stored id decides (vault BACKLOG #3259). A store whose id column
    compares case-insensitively (SQL Server) finds the caller's row from another spelling, and the
    console's ``/ui/users/{user_id}/`` routes pass the path to these handlers as a plain str, past
    the JSON plane's ``ResourceId`` pattern. ``target`` is the row the caller already read, if any.
    When it is None the row is read here, and only when the path spelling did not match."""
    if user_id != identity.user_id:
        if target is None:
            target = await read_user_or_unreadable(service.store.get_user(user_id))
        if target is None or target.id != identity.user_id:
            return
    # Soft, with no defect re-raised: a raise here would replace the 400 the caller is owed with a
    # 500. The refusal stands either way, and a lost row is logged at ERROR.
    await write_audit_soft(
        lambda: service.audit_self_target_refused(identity, op=op, client=client_ip(request)),
        log=_log,
        message="the %s self-target refusal stands, but its audit row failed",
        args=(op,),
        defects=(),
    )
    raise HTTPException(status.HTTP_400_BAD_REQUEST, detail)


def _refuse_custom_role_name(display_name: str, *, stored: str | None) -> None:
    """422 for a custom role name :func:`custom_role_name_refusal` refuses (BACKLOG #5785). Checked
    here rather than on the request model because an update compares it with ``stored``."""
    refusal = custom_role_name_refusal(display_name, stored)
    if refusal is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"display_name {refusal}")


async def _check_custom_role_name(service: AuthService, role_id: str, display_name: str) -> None:
    """:func:`_refuse_custom_role_name` for a save of the custom role ``role_id``, exempting its
    stored name (BACKLOG #5785). A name the rule takes on its own needs no stored name, so it reads
    nothing and the save goes on exactly as before the rule. An unknown id is not checked here, so
    it stays the service's 404."""
    if custom_role_name_refusal(display_name) is None:
        return
    stored = await service.custom_role_stored_name(role_id)
    if stored is not None:
        _refuse_custom_role_name(display_name, stored=stored)


def _seal_outage_503() -> HTTPException:
    """The 503 a route answers when Vault transit could not make or check a record's seal (ADR
    0217, the Outage row): the type's own fixed text, which claims nothing about what ran, and
    ``Retry-After``. An admin user read answers it having read nothing; the seal backstop answers
    it for whatever route let the Outage escape."""
    return HTTPException(
        status.HTTP_503_SERVICE_UNAVAILABLE,
        str(TransitSealUnavailableError()),
        headers={"Retry-After": str(TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS)},
    )


#: The seal refusal types the API's backstop answers (ADR 0217 (c) item 3; vault BACKLOG #8202 item
#: 161): Forged (``RowSealError``), both Unverifiable types and the Outage, the store's own set, so
#: a type added there is answered here too.
_SEAL_BACKSTOP_TYPES: tuple[type[Exception], ...] = revoke_seal_refusals()


@dataclass(frozen=True, slots=True)
class _SealBackstop:
    """What the API's seal backstop reports and answers for one refusal no route answered."""

    cause: Literal["forged", "unverifiable", "outage"]
    kind: str
    subject: str
    action: str
    detail: dict[str, object]
    reason: str
    answer: HTTPException


def _row_detail(kind: str, subject: str) -> dict[str, object]:
    """How a backstop audit row names its row: ``subject``, the raising site's subject bounded with
    :func:`seal_row_ref`. Not ``user_id`` or ``session``, as ``AuthService``'s rows of the same
    actions name theirs, since a raising site may give a ref already shortened rather than the
    stored id (``RowSealError``). Empty where the raising site gave no subject."""
    return {"subject": seal_row_ref(kind, subject)} if subject else {}


def _seal_backstop(exc: Exception, route: str) -> _SealBackstop:
    """The report and the answer for seal refusal ``exc`` that reached the API's backstop while
    answering ``route`` (ADR 0217, *The four answers* and (c) items 3 and 4). A Forged row answers
    409 with ``main``'s fixed text; an Unverifiable one 409 with (a)'s recovery text, never
    "forged"; an Outage 503 with ``Retry-After``, worded as the seal that "could not be made or
    checked". A reason names a row only by its bounded ref (:func:`seal_row_ref`), never a row
    value."""
    if isinstance(exc, TransitSealUnavailableError):
        return _SealBackstop(
            "outage",
            kind="",
            subject="",
            action=TRANSIT_OUTAGE_REFUSED_AUDIT_ACTION,
            detail={"during": "api", "route": route},
            reason=(
                f"a row seal could not be made or checked through Vault transit while the API"
                f" answered {route}"
            ),
            answer=_seal_outage_503(),
        )
    if isinstance(exc, RowSealUnverifiableError | TransitSealUnverifiableError):
        subject = exc.subject if isinstance(exc, RowSealUnverifiableError) else ""
        kind = scrub_log_argument(str(exc.kind))
        ref = seal_row_ref(kind, subject) if subject else ""
        return _SealBackstop(
            "unverifiable",
            kind=kind,
            subject=subject,
            action=AUTHORITY_SEAL_UNVERIFIABLE_AUDIT_ACTION,
            detail={
                "kind": kind,
                **_row_detail(kind, subject),
                "during": "api",
                "route": route,
                "stored_version": exc.stored_version,
                "probe_version": exc.probe_version,
            },
            reason=(
                f"a stored {kind} record's integrity seal could not be verified by Vault transit"
                f" while the API answered {route}" + (f" ({kind} {ref})" if ref else "")
            ),
            answer=HTTPException(
                status.HTTP_409_CONFLICT,
                # It never says the request was refused or that nothing was done: the backstop
                # answers whatever route let the refusal escape, perhaps after a write.
                f"a stored {kind} record's integrity seal could not be verified by Vault transit."
                " The seal may be planted: check that Vault is healthy"
                " and that every node holds the audit key's latest version, then retry; a record"
                " that still does not verify is untrusted and is re-created from an authoritative"
                " source, never from its stored values",
            ),
        )
    assert isinstance(exc, RowSealError)
    kind = scrub_log_argument(str(exc.kind))
    subject = exc.subject
    ref = seal_row_ref(kind, subject) if subject else ""
    return _SealBackstop(
        "forged",
        kind=kind,
        subject=subject,
        action=AUTHORITY_SEAL_FAILED_ACTION,
        detail={"kind": kind, **_row_detail(kind, subject), "during": "api", "route": route},
        reason=(
            f"a stored {kind} record failed its integrity check while the API answered {route}"
            + (f" ({kind} {ref})" if ref else "")
        ),
        answer=HTTPException(
            status.HTTP_409_CONFLICT,
            f"a stored {exc.kind} record fails its integrity check, so the request was refused",
        ),
    )


async def _checked_user(service: AuthService, user_id: str) -> VerifiedUser:
    """The account an admin route reads, its record checked against its seal (BACKLOG #5520), or
    the route's refusal: 404 when no row is there, 423 when the row's record fails its check, with
    nothing of the row answered. What the 423 reports, rate-limited per account, is
    :class:`~messagefoundry.auth.service.UserSealRefused`'s to say; docs/SECURITY.md, *What an
    admin user read reports*, is the operator's statement of it."""
    try:
        user = await service.checked_user(user_id)
    except UserSealRefused as exc:
        raise HTTPException(status.HTTP_423_LOCKED, str(exc)) from exc
    except TransitSealUnavailableError as exc:
        raise _seal_outage_503() from exc
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such user")
    return user


async def _refuse_own_channel_scope(
    request: Request,
    service: AuthService,
    identity: Identity,
    user_id: str,
) -> None:
    """The channel-scope write's self-target refusal (BACKLOG #1149), one definition for both planes.

    The console calls it through the seam before its own form checks and its account read
    (BACKLOG #3393), so a self-target post with a malformed form is still refused and audited, not
    answered first by a form error. ``set_channel_scope`` runs it again before the write, so the
    console's call adds the order and takes nothing away."""
    await _refuse_if_self(
        request,
        service,
        identity,
        user_id,
        op="channel_scope",
        detail="another administrator must change your own channel scope",
    )


async def _prove_group_save(request: Request, identity: Identity, ended: frozenset[str]) -> None:
    """The step-up of a group-wide save whose revoke would end the sessions of ``ended``.

    The route's gate is ``require_step_up_action(save_ends_own_sessions, USERS_MANAGE,
    proof_in_route=True)``: the permission, pacing, the MFA gate, the new-address check and the
    factor-binding refusal run there, and this takes the step-up.

    BACKLOG #3401 (ASVS 7.5.2, a #1149 follow-up). Each of these saves ends the sessions of every
    account it reaches, and that can be the caller's own. On the login window alone that was a mass
    terminate with no fresh proof. So a save that would end the caller's own sessions spends the
    single-use ``save_ends_own_sessions`` grant, which only a re-proof after sign-in mints, and an
    MFA-pending one never (owner ruling 2026-10-10, #1149 Reading B). Any other save keeps the
    session window it always took, checked here because ``proof_in_route`` drops it from the gate.

    ``ended`` comes from the service's own enumeration of the stored accounts, never from the
    identity, and the route hands it to the save, whose revoke ends it (BACKLOG #5505). Not a refusal: an Administrator whose only account is a directory
    one would then be locked out of the maps. Not a revoke that spares the caller: the edit must
    still apply to the caller's session at once (BACKLOG #1154, ASVS 8.3.2)."""
    if identity.user_id in ended:
        await spend_step_up_action(request, STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS)
    else:
        await refuse_unless_step_up_window_live(request)


def _login_response(
    token: str,
    identity: Identity,
    must_change: bool,
    *,
    mfa_required: bool = False,
    credential_expires_at: float | None = None,
) -> LoginResponse:
    return LoginResponse(
        token=token,
        must_change_password=must_change,
        mfa_required=mfa_required,
        user=_current_user(identity),
        credential_expires_at=credential_expires_at,
    )


def _parse_channel_scope(raw: str | None) -> list[str] | None:
    """Decode the stored ``channel_scope`` JSON to a list, or ``None`` when no scope is stored.

    This is the STORED shape, not the resolved one: ``auth.service._allowed_channels`` is what turns
    it into an access decision, and since BACKLOG #1152 a ``None`` here denies rather than widens.
    Malformed JSON decodes to the empty list, which denies the same way."""
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, TypeError):
        return []
    return [str(c) for c in value] if isinstance(value, list) else []


def _federated_identity_view(user: UserRecord, service: AuthService) -> FederatedIdentityView:
    """Project one account's federated binding for the console (BACKLOG #1143, ADR 0184 slice B).

    Sync, like :func:`_user_summary`, so the console never reads a ``UserRecord`` attribute itself.
    The console's users:manage pages call it, and so does ``GET /users/{id}/federated-identity``
    (BACKLOG #2331), so a JSON caller reads the same pair the console shows."""
    return FederatedIdentityView(
        user_id=user.id,
        username=user.username,
        auth_provider=user.auth_provider,
        issuer=user.oidc_issuer,
        subject=user.oidc_subject,
        bind_issuer=service.oidc_issuer,
        # The same truthiness test AuthService.bind_federated_subject refuses on.
        has_directory_object_id=bool(user.directory_object_id),
    )


def _lock_state(user: UserRecord, now: float) -> UserLockState:
    """Project one account's two ADR 0197 locks at ``now`` (BACKLOG #1131, ASVS 6.1.1).

    "Live" is the same predicate the login gate refuses on (``UserRecord.sign_in_locked`` and
    ``second_step_locked``), evaluated here on the engine's clock rather than left to a client."""
    return UserLockState(
        sign_in_locked=user.sign_in_locked(now),
        locked_until=user.locked_until,
        failed_attempts=user.failed_attempts,
        lock_cycles=user.lock_cycles,
        second_step_locked=user.second_step_locked(now),
        second_step_locked_until=user.second_step_locked_until,
        second_step_failed_attempts=user.second_step_failed_attempts,
        second_step_lock_cycles=user.second_step_lock_cycles,
    )


def _user_summary(
    user: UserRecord,
    role_ids: Sequence[str],
    *,
    credential_expires_at: float | None = None,
    lock_state_at: float | None = None,
    show_scope: bool = False,
) -> UserSummary:
    """``lock_state_at`` is the instant to evaluate the account's locks at, and passing it is what
    DISCLOSES them: pass it only on a ``users:manage`` surface (BACKLOG #1131). Left ``None``, the
    summary carries ``lock_state=None``, which reads as "not shown", never as "not locked".
    The channel scope and its source are withheld the same way unless ``show_scope=True`` is
    passed, again only on a ``users:manage`` surface (BACKLOG #3189). Withholding is the default,
    so a new caller that forgets the argument discloses nothing (vault BACKLOG #3748 item 5)."""
    return UserSummary(
        id=user.id,
        username=user.username,
        auth_provider=user.auth_provider,
        display_name=user.display_name,
        email=user.email,
        notify_email=user.notify_email,
        disabled=user.disabled,
        roles=sorted(role_ids),
        channel_scope=_parse_channel_scope(user.channel_scope) if show_scope else None,
        channel_scope_source=user.channel_scope_source if show_scope else None,
        channel_scope_withheld=not show_scope,
        credential_expires_at=credential_expires_at,
        lock_state=None if lock_state_at is None else _lock_state(user, lock_state_at),
    )


def _console_user_summary(
    user: UserRecord,
    role_ids: list[str] | None,
    *,
    show_scope: bool,
    credential_expires_at: float | None = None,
    lock_state_at: float | None = None,
) -> UserSummary:
    """:func:`_user_summary` as the console seam hands it on, with ``show_scope`` REQUIRED (vault
    BACKLOG #3748 item 5). Each console page decides, and one that forgets raises rather than
    discloses, where a withholding default would read a real scope as deny-all and offer to save
    that over it. The seam field is named ``user_summary_scoped`` so the rename moves the seam
    digest: a console from before the keyword refuses to mount, rather than mounting and failing on
    its user pages (``_ui_seam.py`` history).

    ``role_ids`` None takes the role rows a :class:`VerifiedUser`'s seal covered, so the console
    reads no record attribute for them (BACKLOG #5559); any other record raises TypeError."""
    if role_ids is None:
        if not isinstance(user, VerifiedUser):
            raise TypeError("role_ids=None takes a checked record, whose seal covered its roles")
        role_ids = list(user.role_ids)
    return _user_summary(
        user,
        role_ids,
        credential_expires_at=credential_expires_at,
        lock_state_at=lock_state_at,
        show_scope=show_scope,
    )


async def _validate_roles(service: AuthService, roles: list[str]) -> None:
    """Reject any role id that is neither a fixed built-in nor an existing custom role (ADR 0045) —
    so a user can be assigned a custom role, but never a non-existent / mistyped id (deny-by-default)."""
    unknown = set(roles) - _VALID_ROLE_IDS
    if unknown:
        custom_ids = {r.id for r in await service.list_custom_roles()}
        unknown -= custom_ids
    if unknown:
        raise _unknown_roles(unknown)


def _unknown_roles(role_ids: Iterable[str]) -> HTTPException:
    """The 400 for role ids that name no role. :func:`_validate_roles` raises it up front, and each
    role write's route raises it again for a custom role deleted after that check, which the
    service reports as :class:`UnknownRoleError` (BACKLOG #5968)."""
    return HTTPException(
        status.HTTP_400_BAD_REQUEST, f"unknown role(s): {', '.join(sorted(set(role_ids)))}"
    )


#: How many refused group keys the 400 names before it only counts the rest.
_GROUPS_NAMED = 3

#: The longest canonical group key any store can hold: SQL Server's ``ad_group NVARCHAR(512)``,
#: the request model's cap (BACKLOG #3187). Canonical form can outgrow what was typed, so the
#: route checks it again; past this, the store's write would fail with a 500, not a 400.
_STORED_GROUP_MAX = _GROUP_MAX


def _canonical_group_dns(groups: list[str]) -> list[str]:
    """Each group map key in canonical form, or a 400 if any is not a full DN (BACKLOG #2610).

    Both ``PUT /ad-group-map`` and ``PUT /ad-group-scope-map`` call this before any write and store
    what it returns, in the same order. A short name used to match a same-named group in any unit,
    so it is refused rather than stored. The canonical form is the one ``_resolve_groups`` gives a
    member's groups, so a key matches however it escapes a value (:func:`canonical_group_dn`). The
    store still strips and folds case, which changes nothing in that form. A key that is blank
    once a space, a tab and a line break are trimmed stays blank, and the store drops it as it always has. A
    canonical key longer than :data:`_STORED_GROUP_MAX` is refused too."""
    # Outer white space is trimmed first: a pasted key often carries a line break, and the last
    # RDN of a group DN is a domain component, which holds none. Only a space, a tab and a line
    # break are trimmed (BACKLOG #3222). A key that still starts or ends with a character that
    # does not print, such as a no-break space or a zero-width space, is refused with its own
    # reason: trimming it guessed, and keeping a trailing one stored a key that matches no group.
    keys = [g.strip(" \t\r\n") for g in groups]
    _refuse_group_keys(
        sorted({k for k in keys if k and not (k[0].isprintable() and k[-1].isprintable())}),
        "AD group starts or ends with white space other than a space, a tab or a line break, or "
        "with another character that does not print",
    )
    canonical = [canonical_group_dn(k) if k else "" for k in keys]
    pairs = list(zip(keys, canonical, strict=True))
    _refuse_group_keys(
        sorted({k for k, c in pairs if c is None}),
        "AD group must be a full distinguished name, such as "
        "CN=MF-Admins,OU=Groups,DC=example,DC=com",
    )
    _refuse_group_keys(
        sorted({k for k, c in pairs if c and len(c) > _STORED_GROUP_MAX}),
        f"AD group is longer than {_STORED_GROUP_MAX} characters in canonical form, where each "
        "non-ASCII character is written as several escapes",
    )
    return [c or "" for c in canonical]


def _refuse_group_keys(bad: list[str], reason: str) -> None:
    """Raise the 400 naming the first :data:`_GROUPS_NAMED` of ``bad``, if there are any.

    A key holding a character that does not print is named in its ``ascii()`` form, so a no-break
    space cannot pass for a plain one in the message (BACKLOG #3222)."""
    if bad:
        more = len(bad) - _GROUPS_NAMED
        named = [k if k.isprintable() else ascii(k) for k in bad[:_GROUPS_NAMED]]
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"{reason}; refused: {', '.join(named)}" + (f" and {more} more" if more > 0 else ""),
        )


def add_auth_routes(app: FastAPI) -> AdminHandlers:
    """Register the auth + user-administration JSON routes and RETURN the admin handler bundle.

    The /ui admin/account/audit pages themselves live in the ``messagefoundry_webconsole`` package now
    (Option B, ADR 0065) — they reuse these **nested** JSON handlers directly, so this function returns
    an engine-side :class:`AdminHandlers` bundle of references to them (plus the ``_user_summary`` /
    ``_current_user`` DTO projections) that ``create_app`` injects into ``mount_ui``. The concrete
    :class:`AdminHandlers` type lives in the engine leaf ``api._ui_seam`` (never the console package),
    so this function — called UNCONDITIONALLY from ``create_app`` — imports with the console absent.
    """
    # The credential replies below are served no-store by the route class, not by any route
    # (BACKLOG #2372), so on a router without it they would go out cacheable.
    if not issubclass(app.router.route_class, AuthenticatedBeforeBodyRoute):
        raise RuntimeError("add_auth_routes needs the AuthenticatedBeforeBodyRoute route class")

    async def _repeated_credential(request: Request, exc: Exception) -> Response:
        # BACKLOG #2454: every HTTP read of a repeated Authorization header or session cookie, on
        # the engine or the mounted console, raises this one error, so it is logged and audited in
        # one place. Then the ordinary 400 answer, the one a plain HTTPException gets.
        assert isinstance(exc, RepeatedCredentialError)
        await record_repeated_credential(request, exc.credential)
        return await http_exception_handler(request, exc)

    app.add_exception_handler(RepeatedCredentialError, _repeated_credential)

    # One per app, so per process: the backstop's page and audit row for one key go out again
    # only once SEAL_FAILURE_REPORT_INTERVAL_SECONDS has passed, while the throttle still holds
    # the key (_seal_report_key says what a key is). Its log line is never throttled.
    seal_reports = SealFailureThrottle()

    async def _row_seal_refused(request: Request, exc: Exception) -> Response:
        # BACKLOG #2592: the store refused a row that fails its integrity check. A write helper
        # meets it when the row's seal does not verify, and wrote nothing. Since BACKLOG #5505 a
        # raw read meets it when a cell the read parses does not parse. So the texts name
        # neither a write nor a change. (A supersession's read-back refusal, RevokedRowSealError, is
        # answered in the service and does not reach here.) A fixed text, never the row and never
        # a 500.
        #
        # Vault BACKLOG #8202 item 161, ADR 0217 (c) item 3: this is the API's backstop for every
        # seal refusal type no route answered, the Unverifiable and Outage types as well as Forged,
        # and it reports before it answers. Every refusal is logged with the method, the route and
        # the raising site, since no catch census names the code that let it escape yet: a Forged
        # one at WARNING as before, the others at ERROR, the level the generic handler gave them.
        # The page and the soft audit row under the cause's own action are throttled per
        # _seal_report_key. An Outage's row is TRANSIT_OUTAGE_REFUSED_AUDIT_ACTION, never a seal
        # failure. The code that raised may have reported the same refusal already, so a refusal
        # can be reported twice.
        #
        # Starlette calls this for a WebSocket route too, with a WebSocket, which has no
        # ``method`` (vault BACKLOG #8202, the round-fa5ae8c7f3 regression). So it reads only what
        # both planes' HTTPConnection carries: ``scope``, ``app`` and, through client_ip, the
        # client. A WebSocket's "method" is its scope type.
        assert isinstance(exc, _SEAL_BACKSTOP_TYPES)
        route = str(getattr(request.scope.get("route"), "path", "") or "an API route")
        method = str(request.scope.get("method") or request.scope.get("type", "")).upper()
        refusal = _seal_backstop(exc, route)
        _log.log(
            logging.WARNING if refusal.cause == "forged" else logging.ERROR,
            "%s (%s %s, raised at %s; BACKLOG #2592, #5505)",
            refusal.reason,
            scrub_log_argument(method),
            route,
            _raising_site(exc),
        )
        if seal_reports.due(_seal_report_key(refusal, route)):
            await _report_seal_refusal(request, refusal)
        return await http_exception_handler(request, refusal.answer)

    def _raising_site(exc: Exception) -> str:
        """``module:function:line`` of the innermost frame ``exc`` passed through: code names only,
        never a local or a row value."""
        tb = exc.__traceback__
        if tb is None:
            return "an unknown site"
        while tb.tb_next is not None:
            tb = tb.tb_next
        code = tb.tb_frame.f_code
        module = str(tb.tb_frame.f_globals.get("__name__", "?"))
        return f"{module}:{code.co_qualname}:{tb.tb_lineno}"

    def _seal_report_key(refusal: _SealBackstop, route: str) -> object:
        """The throttle key of one backstop report. A refusal that names its row is keyed by cause
        and the SHA-256 of the kind and the whole subject (ADR 0217, *A ref is for reading*), so
        one cause never holds back the other's report. One that names no row, and every Outage,
        is keyed by cause, kind and route instead, so the keys stay bounded by the routes and a
        refusal on one route never holds back another's. Within one key, a repeat inside the window
        is logged only."""
        if refusal.subject:
            return (refusal.cause, seal_row_digest(refusal.kind, refusal.subject))
        return (refusal.cause, refusal.kind, route)

    async def _report_seal_refusal(request: Request, refusal: _SealBackstop) -> None:
        """Page, then audit softly, one refusal the backstop answers, on the auth service's store,
        or the engine's where no auth service is attached. Never raises, so the refusal's own
        answer always goes out; a failed audit write is logged at ERROR. With neither store there,
        the log line is the only record."""
        auth = get_auth(request)
        store: Any = (
            auth.store
            if auth is not None
            else getattr(getattr(request.app.state, "engine", None), "store", None)
        )
        if store is None:
            return
        client = client_ip(request)
        pager = getattr(store, "seal_pager", None)
        if callable(pager):
            # SealPager's page methods never raise.
            seal_pager = pager()
            if refusal.cause == "outage":
                seal_pager.outage(refusal.reason)
            elif refusal.cause == "forged":
                seal_pager.forged(refusal.reason)
            elif refusal.subject:
                seal_pager.unverifiable(refusal.kind, refusal.subject, refusal.reason)
            else:
                seal_pager.page(f"{UNVERIFIABLE_SUBJECT_PREFIX}:*", refusal.reason)
        await write_audit_soft(
            lambda: store.record_audit(
                refusal.action, detail=json.dumps(refusal.detail), client=client
            ),
            log=_log,
            message="the %s audit row for a seal refusal the API answered could not be written",
            args=(refusal.action,),
            # No defect raises: the refusal's own answer must still go out.
            defects=(),
        )

    for refusal_type in _SEAL_BACKSTOP_TYPES:
        app.add_exception_handler(refusal_type, _row_seal_refused)
    # --- authentication ------------------------------------------------------

    @app.get("/auth/providers", response_model=ProvidersInfo)
    @public_route("a client asks which sign-in methods exist before it has a session")
    async def providers(
        request: Request, service: AuthService = Depends(_service)
    ) -> ProvidersInfo:
        # kerberos reflects AVAILABILITY (enabled AND the boot preflight passed, ADR 0068 §9)
        # so a native client can hide its SSO affordance when the acceptor is degraded.
        return ProvidersInfo(
            local=True,
            # RETIRED (BACKLOG #1137): the engine accepts no directory password, so no client should
            # offer an AD username/password form. Reported as a constant False rather than removed,
            # so a client built against the older contract hides the form instead of failing to
            # parse the response; the field itself is a follow-up removal.
            ad=False,
            kerberos=service.kerberos_available,
            oidc=service.oidc_available,
        )

    @app.post(
        "/auth/login",
        response_model=LoginResponse,
    )
    @public_route("sign-in itself; a session does not exist yet")
    async def login(
        body: LoginRequest, request: Request, service: AuthService = Depends(_service)
    ) -> LoginResponse:
        client = client_ip(request)
        if not service.allow_login_attempt(client):
            raise _rate_limited(request, "login")
        try:
            provider = AuthProvider(body.provider)
        except ValueError:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown provider") from None
        # ASVS 7.2.4: A PRIOR TOKEN IS ENDED HERE ONLY WHEN THE CLIENT NAMES IT (BACKLOG #2096). The
        # three console sign-in legs always end the presented one, because the server's own
        # Set-Cookie replaces the browser's session cookie, so the server is what strands it. Here
        # the response only RETURNS a token. A bearer token is not ambient: the client still holds
        # its old one, and whether it discards it is the client's own act. So ending it is an
        # explicit opt-in, the body's `supersedes`; when and how it ends is
        # AuthService._issue_session's rule, and whose session may be ended is
        # _supersede_session_hash's. This route never reads the Authorization header, so nothing
        # else it receives names a session. Revoking the user's OTHER sessions is not the answer:
        # a bearer caller may run several at once, one per tool, and a sign-in must not sign out
        # every other device.
        outcome = await service.login(
            body.username,
            body.password,
            provider=provider,
            client=client,
            supersedes=body.supersedes,
            totp_code=body.totp_code,
        )
        if not outcome.ok or outcome.token is None or outcome.identity is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
        return _login_response(
            outcome.token,
            outcome.identity,
            outcome.must_change_password,
            mfa_required=outcome.mfa_required,
            # BACKLOG #1141 (ASVS 6.4.5): the holder's own client learns when this credential dies.
            credential_expires_at=(
                await pending_credential_deadline_for(service, outcome.identity.user_id)
                if outcome.must_change_password
                else None
            ),
        )

    @app.post(
        "/auth/negotiate",
        response_model=LoginResponse,
    )
    @public_route("Kerberos sign-in itself; a session does not exist yet")
    async def negotiate(
        request: Request, service: AuthService = Depends(_service)
    ) -> LoginResponse:
        client = client_ip(request)
        if not service.allow_login_attempt(client):
            raise _rate_limited(request, "negotiate")
        header = authorization_header(request)  # 400 on a repeated header (BACKLOG #2454)
        if not header.startswith("Negotiate "):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "missing SPNEGO token")
        try:
            token_bytes = base64.b64decode(header[len("Negotiate ") :], validate=True)
        except (binascii.Error, ValueError):
            # The row GET /ui/sso writes, under the gate it uses (BACKLOG #3196).
            if service.kerberos_available:
                await service.audit_kerberos_reject("malformed_token", client=client)
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid SPNEGO token") from None
        # BACKLOG #1144 step 5: the session is born with NO step-up window, exactly as GET /ui/sso's
        # is. This route used to take the seeding default while the console passed False, so a
        # bearer client got up to `step_up_max_age_seconds` of step-up-gated access on the login
        # stamp alone. A session that owes a factor still meets X-MFA-Required first, and the code
        # it proves opens the window (verify_mfa). One that owes none meets 403 +
        # X-Step-Up-Required on its first gated action and answers with POST /me/reauth, a live
        # directory re-bind.
        outcome = await service.authenticate_kerberos(token_bytes, client=client)
        alert_directory_administrator_granted(
            request.app.state, outcome, via="directory_sign_in_negotiate"
        )
        if not outcome.ok or outcome.token is None or outcome.identity is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "SSO authentication failed")
        # ASVS 7.2.4: no prior token is revoked here. /auth/login ends one only when its body names
        # it, and this route has no body. It DOES read the Authorization header, but RFC 4559 fills
        # it with the SPNEGO token, so a prior bearer token cannot even be presented on this request.
        # mfa_required is FORWARDED here, not defaulted (BACKLOG #1144). This route used to omit it
        # because a directory session was minted MFA-satisfied and the answer was always False; the
        # Kerberos leg now mints at the minimum, so omitting it would tell the client no second factor
        # is needed and let the next call be refused with no explanation it was given.
        return _login_response(
            outcome.token,
            outcome.identity,
            outcome.must_change_password,
            mfa_required=outcome.mfa_required,
        )

    @app.post("/auth/logout", response_model=SimpleMessage)
    async def logout(
        request: Request,
        arrived: float = Depends(_arrival),
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require()),
    ) -> SimpleMessage:
        # BACKLOG #3715: the gate proved the token live after ``arrived``, which is declared first
        # so FastAPI solves it before the gate. See AuthService.logout for the bound.
        await service.logout(
            bearer_token(request),
            actor=identity.username,
            client=client_ip(request),
            proven_at=arrived,
        )
        return SimpleMessage(detail="logged out")

    @app.get("/auth/me", response_model=CurrentUser)
    async def me(identity: Identity = Depends(require())) -> CurrentUser:
        return _current_user(identity)

    # ADR 0215 section 2: gate-only routes, for the web console's later slices to sub-request before
    # a page that shows no engine data of its own renders. No console code calls them yet. Each is a
    # static gate, require(p) for one permission, registered in a loop over Permission so the route
    # walk and the route map read it; the permission never comes from the request. Each writes the
    # grant row its permission's own routes audit (record_check_grant), except the
    # SCOPED_READER_REFUSALS routes, which first refuse a channel-scoped caller; see below.
    # docs/SECURITY.md (Gate-only check routes) states what they answer and which rows they write.
    @app.get("/auth/check", response_model=SimpleMessage)
    async def auth_check(_: Identity = Depends(require())) -> SimpleMessage:
        return SimpleMessage(detail="authorized")

    def _add_permission_check(permission: Permission) -> None:
        # A permission in SCOPED_READER_REFUSALS is refused to a channel-scoped holder here too,
        # with the same auth.channel_denied row its real routes write (BACKLOG #4346). Not every
        # permission whose routes refuse such a holder is in that map: at least messages:purge
        # is not, so its check route still admits one. The other gates the real routes add, such
        # as require_phi_read's on GET /logs/tail, are not run here.
        refuses_scoped = permission in SCOPED_READER_REFUSALS

        async def auth_check_permission(
            request: Request,
            identity: Identity = Depends(require(permission)),
        ) -> SimpleMessage:
            if refuses_scoped:
                # With no auth service attached the caller is the open-mode identity, which no
                # scope narrows, and there is no store to read through it.
                auth = get_auth(request)
                if auth is not None:
                    await refuse_a_channel_scoped_reader(
                        auth.store, identity, permission, client_ip(request)
                    )
            await record_check_grant(request, identity, permission)
            return SimpleMessage(detail="authorized")

        app.add_api_route(
            f"/auth/check/{permission.value}",
            auth_check_permission,
            methods=["GET"],
            response_model=SimpleMessage,
            name=f"auth_check_{permission.name.lower()}",
        )

    for check_permission in Permission:
        _add_permission_check(check_permission)

    @app.get("/me/step-up", response_model=StepUpStatusReply)
    async def my_step_up_status(
        request: Request,
        action: Annotated[str | None, Query(max_length=STEP_UP_ACTION_MAX)] = None,
        identity: Identity = Depends(require()),
    ) -> StepUpStatusReply:
        """:func:`step_up_status`, for the caller's own session (ADR 0215 section 2)."""
        return await step_up_status(request, identity, action)

    @app.post("/me/password", response_model=SimpleMessage)
    async def change_password(
        body: PasswordChangeRequest,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require()),
        session: str | None = Depends(bearer_token_dependency),
    ) -> SimpleMessage:
        """``session`` is the caller's session token, which a wrong current password is charged to
        (BACKLOG #1138). The JSON plane resolves it from the bearer header; the web console, which
        delegates here with a cookie session, passes it explicitly."""
        # Post-session ceremony: per-ACTOR budget, not the shared unauthenticated sign-in one.
        if not service.allow_reauth_attempt(identity.user_id):
            raise _rate_limited(request, "password-change")
        if _externally_managed(identity.auth_provider):
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "AD passwords are managed in AD, not by this engine"
            )
        # ADR 0197 Amendment A, AC-A3: asked BEFORE the current password, so a holder who must enrol
        # first is not asked for a password the service would then refuse. The service refuses on
        # its own as well (below); this is the courtesy, that is the control.
        if await service.must_enrol_before_rotating(identity):
            raise HTTPException(status.HTTP_403_FORBIDDEN, ENROL_AUTHENTICATOR_FIRST)
        # Counts toward the account lockout and against this session's re-proof budget; the failure
        # that exhausts the budget revokes the session (BACKLOG #1138).
        check = await service.verify_current_password(
            identity,
            body.current_password,
            token=session if isinstance(session, str) else None,
            client=client_ip(request),
        )
        if check is CurrentPasswordCheck.SESSION_ENDED:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session ended; sign in again")
        if check is CurrentPasswordCheck.EXPIRED:
            # BACKLOG #2009 (ASVS 6.4.1): the sign-in gate's refusal, reached from a session opened
            # before the deadline. Named rather than generic: the caller held a session. The service
            # has ended that session (BACKLOG #2298), so a retry is the gate's 401. A 403 rather than
            # a 401 here, so the console re-renders this text instead of landing on sign-in.
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "your temporary password has expired; ask an administrator to reset it",
            )
        if check is not CurrentPasswordCheck.OK:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "current password is incorrect")
        # ASVS 6.4.1: a "change" that reuses the current password is not a change — it would leave an
        # expired/temp credential in place (and defeats the must_change_password claim step).
        if body.new_password == body.current_password:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "new password must differ from the current password"
            )
        try:
            violations = await service.change_password(
                identity, body.new_password, client=client_ip(request)
            )
        except FactorEnrolmentRequired as exc:
            raise HTTPException(status.HTTP_403_FORBIDDEN, ENROL_AUTHENTICATOR_FIRST) from exc
        except BreachCorpusUnavailable as exc:
            # BACKLOG #5902: the screen cannot run, so the change is refused (ASVS 6.2.4), as a
            # named 503 rather than the generic 500. The detail names no path; the log carries it.
            _log.error("password change refused: %s", exc)
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "password screening is unavailable; ask an administrator to repair it",
            ) from exc
        except PasswordChangeNotApplied as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        except UserSealRefused as exc:
            # BACKLOG #5902: the caller's record fails its seal, so nothing was set. The admin
            # reads' 423, with the same fixed text, which names no field of the record.
            raise HTTPException(status.HTTP_423_LOCKED, str(exc)) from exc
        except TransitSealUnavailableError as exc:
            # A Vault transit Outage on the record's seal: nothing was set; retry once Vault answers.
            raise _seal_outage_503() from exc
        except ValueError as exc:
            if str(exc) != "no such user":
                raise
            # BACKLOG #5902: the caller's account was deleted while this request ran.
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED, "session ended; sign in again"
            ) from exc
        if violations:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "password must " + "; ".join(violations)
            )
        return SimpleMessage(detail="password changed; please sign in again")

    @app.post("/me/notify-email", response_model=SimpleMessage)
    async def fill_notify_email(
        body: NotifyEmailRequest,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_paced()),
    ) -> SimpleMessage:
        """Set the caller's own notification address where it has none (BACKLOG #1139, ASVS 6.3.7).

        The way out of the confinement ``require()`` applies to ``must_set_notify_email``. It fills a
        missing address only: an account that has one gets 409, and an administrator changes it,
        which notifies the old address. ``require()`` leaves this route under the factor gate, so a
        session still owing its second factor cannot reach it.

        ``require_paced`` rather than the base gate (vault BACKLOG #3052 item 6), so it matches its
        console twin ``POST /ui/account/notify-address``: a request from a host the session has not
        verified from is refused with the step-up answer, and the write is paced. ``POST /me/reauth``
        stays open to a confined session, so the refusal has a way out."""
        try:
            await service.fill_own_notify_email(identity, body.email, client=client_ip(request))
        except NotifyEmailAlreadySet as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        return SimpleMessage(detail="notification address set")

    @app.post(
        "/me/reauth",
        response_model=ElevatedResponse,
    )
    async def reauth(
        body: ReauthRequest,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require()),
    ) -> ElevatedResponse:
        """Step-up re-verification (ASVS 7.5.3): re-prove the current credential to refresh this
        session's step-up window so it may perform highly sensitive operations for the configured
        period. Rate-limited like the password change; a failure is a 403 that counts against this
        session's re-proof budget, and toward the account lockout unless the sign-in lock is already
        live. The failure that exhausts the budget ends the session with a 401 (BACKLOG #1138).
        Neither account lock refuses it. A directory re-bind the directory could not judge is also a
        403, saying so, and charges nothing (BACKLOG #2027), as is a right password on an account
        the directory has demoted since sign-in (BACKLOG #3081).

        On success the session is RE-KEYED (ASVS 7.2.4) and the response carries the new bearer
        token — the one this request authenticated with is dead by the time the client reads it."""
        # Post-session ceremony: per-ACTOR budget. Sharing the sign-in global budget let an
        # unauthenticated flood deny step-up to every signed-in operator.
        if not service.allow_reauth_attempt(identity.user_id):
            raise _rate_limited(request, "reauth")
        token = bearer_token(request)
        if token is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "re-verification failed")
        elevation = await service.reauth(
            identity,
            body.password,
            token=token,
            client=client_ip(request),
            # ADR 0077: bind the fresh proof to the action the caller named (the value the 403 handed
            # back in X-Step-Up-Action). None => refresh only the session window, as before.
            purpose=body.purpose,
        )
        if elevation.token is None:
            # session_lost: the session is gone -- revoked mid-ceremony under a good password, or
            # revoked for spending its re-proof budget (BACKLOG #1138). 401, not the 403 a wrong
            # password gets, so the client signs in again instead of re-prompting.
            if elevation.session_lost:
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session ended; sign in again")
            if elevation.idp_step_up_required:
                # BACKLOG #296, ADR 0142 Amendment B: a session the federated login minted steps up
                # at the IdP, which needs a browser redirect this JSON route cannot perform. No
                # credential was checked, though the per-actor ceremony budget above was drawn, so
                # the message names the leg that works. The header is the one the step-up gates
                # send such a session (BACKLOG #2158), so a client branches on it here too rather
                # than parsing the detail. No X-Step-Up-Required: this is the step-up itself.
                # The constants the gates send too (vault BACKLOG #3145); a test pins the two
                # to each other.
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    "this session was signed in through the identity provider; re-authenticate"
                    " there, not with a password: repeat the action in the web console, which"
                    " opens /ui/reauth for it",
                    headers={STEP_UP_VIA_HEADER: STEP_UP_VIA_IDP},
                )
            if elevation.directory_refusal is not None:
                # BACKLOG #2027: the directory could not judge the password, so "failed" would
                # call a password wrong that was never checked; or (BACKLOG #3081) it judged it
                # right on an account it has demoted. Same words as /auth/mfa-verify's directory
                # refusal; the precise reason is on the audit row only.
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    _directory_refusal_detail(elevation.directory_refusal),
                )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "re-verification failed")
        return ElevatedResponse(detail="re-verified", token=elevation.token)

    # --- MFA: native TOTP second factor (WP-14, ASVS 6.3.3) ------------------

    @app.post(
        "/auth/mfa-verify",
        response_model=ElevatedResponse,
    )
    async def mfa_verify(
        body: MfaVerifyRequest,
        request: Request,
        service: AuthService = Depends(_service),
        _: Identity = Depends(require()),
    ) -> ElevatedResponse:
        """Satisfy the current session's second factor with a TOTP code or a single-use recovery code.
        Authenticated but **not** step-up/MFA-gated (this is *how* a session becomes MFA-satisfied);
        rate-limited like login. A wrong code is a 401 and changes nothing. A directory account the
        directory does not confirm is a 403, and its code is not checked (BACKLOG #2023). An
        ``oidc`` session that already met its factor is a 403 with ``X-Step-Up-Via: idp``, and its
        code is not checked either (BACKLOG #2142).

        The session is RE-KEYED on success (ASVS 7.2.4) and the new bearer token is in the body:
        this is the exact transition — pre-MFA to MFA-satisfied — that must not happen in place."""
        client = client_ip(request)
        if not service.allow_login_attempt(client):
            raise _rate_limited(request, "mfa-verify")
        token = bearer_token(request)
        if token is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid code")
        elevation = await service.verify_mfa(token, body.code, client=client)
        if elevation.token is None:
            if elevation.idp_step_up_required:
                # BACKLOG #2142, ADR 0142 Amendment F: an oidc session that already met its factor
                # owes no code, and a code opens no window for it. The code was not read, and the
                # token still authenticates, so a 403 naming the leg that works, with the header
                # /me/reauth's own refusal sends.
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    "this session was signed in through the identity provider and owes no code;"
                    " step up there by repeating the action in the web console, which opens"
                    " /ui/reauth for it",
                    headers={STEP_UP_VIA_HEADER: STEP_UP_VIA_IDP},
                )
            if elevation.directory_refusal is not None:
                # BACKLOG #2023: the code was never checked, and the token still authenticates, so a
                # 403 rather than the 401 that would send the client back to sign-in.
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    _directory_refusal_detail(elevation.directory_refusal),
                )
            # A correct code on a session revoked mid-ceremony is already a 401 here, so unlike
            # /me/reauth there is no status to split — only the message differs.
            detail = "session ended; sign in again" if elevation.session_lost else "invalid code"
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail)
        return ElevatedResponse(detail="verified", token=elevation.token)

    @app.get("/me/mfa", response_model=MfaStatusResponse)
    async def my_mfa(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require()),
    ) -> MfaStatusResponse:
        """The caller's current MFA posture (enabled, enrolled-at, recovery codes left, required),
        and whether binding its first factor would ask an enrolment code (ADR 0207)."""
        return await _my_mfa_core(service=service, identity=identity, token=bearer_token(request))

    async def _my_mfa_core(
        *, service: AuthService, identity: Identity, token: str | None
    ) -> MfaStatusResponse:
        """:func:`my_mfa` for a session ``token``: the bearer on the JSON route, the cookie session
        on the console's account page, which calls this through ``AdminHandlers.my_mfa``."""
        st = await service.mfa_status(identity)
        return MfaStatusResponse(
            enabled=st.enabled,
            enrolled_at=st.enrolled_at,
            recovery_codes_remaining=st.recovery_codes_remaining,
            required=st.required,
            webauthn_enrolled=st.webauthn_enrolled,
            totp_reenrolment_recommended=st.totp_reenrolment_recommended,
            enrolment_code_required=await service.enrolment_code_required(token, identity),
        )

    @app.post(
        "/me/mfa/enroll",
        response_model=MfaEnrollResponse,
    )
    async def enroll_mfa(
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_reauth_only_action(STEP_UP_ACTION_MFA_ENROLL)),
    ) -> MfaEnrollResponse:
        """Begin TOTP enrollment: stage a secret and return it + the ``otpauth://`` URI for the QR.
        Gated by a fresh **password** step-up BOUND to this enroll action (ADR 0077 — not MFA, you may
        have none yet; and not the shared login window, so a hijacked session can't bind a factor,
        except under ``[auth].require_action_step_up = false``, see docs/CONFIGURATION.md); not
        active until confirmed via ``/me/mfa/confirm``. No provider gate: an engine factor is engine-
        held state and every provider may hold one (BACKLOG #1144, and see
        :meth:`~messagefoundry.auth.service.AuthService.begin_mfa_enrollment` for why)."""
        try:
            enroll = await service.begin_mfa_enrollment(identity)
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        return MfaEnrollResponse(secret=enroll.secret, otpauth_uri=enroll.otpauth_uri)

    @app.post(
        "/me/mfa/confirm",
        response_model=MfaConfirmResponse,
    )
    async def confirm_mfa(
        body: MfaConfirmRequest,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_reauth_only_action(STEP_UP_ACTION_MFA_CONFIRM)),
    ) -> MfaConfirmResponse:
        """Confirm a staged enrollment by proving a live TOTP code; activates MFA and returns the
        single-use recovery codes (shown **once** — save them). A wrong code is a 400, and a
        directory account the directory could not confirm a 403 (BACKLOG #3061), as is a directory
        account under a second-step lock (BACKLOG #3810 finding 4). Gated by a fresh
        password step-up BOUND to this confirm action (ADR 0077), except under
        ``[auth].require_action_step_up = false`` (docs/CONFIGURATION.md); the bound proof is
        independent of the enroll grant."""
        # Post-session ceremony (enrolling a factor while signed in): per-ACTOR budget.
        if not service.allow_reauth_attempt(identity.user_id):
            raise _rate_limited(request, "mfa-confirm")
        token = bearer_token(request)
        if token is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
        try:
            elevation = await service.confirm_mfa_enrollment(
                identity,
                body.code,
                token=token,
                client=client_ip(request),
                enrolment_code=body.enrolment_code,
            )
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        if elevation.token is None:
            if elevation.session_lost:
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session ended; sign in again")
            if elevation.directory_refusal is not None:
                # BACKLOG #3061: the code was never checked, so "invalid code" would be false. The
                # same 403 and words as /auth/mfa-verify's directory refusal (BACKLOG #3082).
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    _directory_refusal_detail(elevation.directory_refusal),
                )
            if elevation.locked:
                # BACKLOG #3810 finding 4: a directory account's lock is found before the code is
                # checked, so "invalid code" would call an unchecked code wrong.
                raise HTTPException(status.HTTP_403_FORBIDDEN, _ACCOUNT_LOCKED_DETAIL)
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid code")
        # The body now carries BOTH the one-time recovery codes and a live session token; the route's
        # CredentialReply model keeps the reply out of every cache (BACKLOG #2372).
        # BACKLOG #1147, #3393: the offer's count, read after the confirm's own session-cap run and
        # against the rotated token. count_other_sessions answers None rather than raise, so a store
        # fault here cannot cost the recovery codes.
        others = await service.count_other_sessions(identity.user_id, hash_token(elevation.token))
        return MfaConfirmResponse(
            recovery_codes=list(elevation.recovery_codes),
            token=elevation.token,
            other_sessions=others,
        )

    @app.delete("/me/mfa", response_model=MfaDisableResponse)
    async def disable_my_mfa(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_step_up_action(STEP_UP_ACTION_MFA_DISABLE)),
    ) -> MfaDisableResponse:
        """Self-service: turn off the caller's TOTP MFA. Step-up gated — you prove your current factor
        (a TOTP or recovery code via ``/auth/mfa-verify``) and a fresh password BOUND to this disable
        action (ADR 0077): a hijacked session inside the login window can't silently strip MFA.

        A 400 whenever ``[security].require_mfa`` covers the caller's local account and TOTP is on
        (ADR 0197 Amendment A; an administrator's factor reset is the recovery), and otherwise when
        TOTP is the caller's last second factor and MFA is still required (#1022), where the caller
        must enroll another factor first. Both are CLIENT conditions, not faults, so they must
        not surface as a 500: an uncaught ValueError here would report a user error as a server
        fault AND swallow the remedy the message carries."""
        token = bearer_token(request)
        if token is None:  # pragma: no cover - require_step_up_action authenticated this bearer
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
        return await _disable_my_mfa_core(
            service=service, identity=identity, token=token, client=client_ip(request)
        )

    async def _disable_my_mfa_core(
        *, service: AuthService, identity: Identity, token: str, client: str | None
    ) -> MfaDisableResponse:
        """The disable past :func:`disable_my_mfa`'s gate, counted against ``token``: the bearer on
        the JSON route, the cookie session on the console's ``/ui/account/mfa/disable``, which takes
        the same step-up in its own gate (BACKLOG #3393).

        ``other_sessions`` is the offer to end the caller's other sessions (BACKLOG #1147), read
        after the disable committed. It is 0 when TOTP was never on, since that disable changed no
        factor, and None on a store fault, which ``count_other_sessions`` logs rather than raises."""
        try:
            was_on = await service.disable_mfa(identity, client=client)
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        others = (
            await service.count_other_sessions(identity.user_id, hash_token(token)) if was_on else 0
        )
        return MfaDisableResponse(detail="MFA disabled", other_sessions=others)

    # --- self-service session inventory (WP-10, ASVS 7.5.2/7.4.5) -------------

    @app.get("/me/sessions", response_model=SessionList)
    async def my_sessions(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require()),
    ) -> SessionList:
        current = hash_token(bearer_token(request) or "")
        sessions = await service.list_sessions(identity.user_id)
        return SessionList(sessions=[_session_info(s, current) for s in sessions])

    @app.get("/me/security-events", response_model=SecurityEventsList)
    async def my_security_events(
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require()),
        # Annotated, not ``= Query(...)``: the web console calls this handler in-process, and a
        # call that leaves one out must get the plain default, never a Query sentinel bound into SQL.
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
        offset: Annotated[int, Query(ge=0, le=PAGE_BIND_MAX)] = 0,
        as_of: Annotated[EpochSeconds | None, Query()] = None,
    ) -> SecurityEventsList:
        """The caller's own security-event history (WP-L3-05, ASVS 6.3.5/6.3.7): the audited ``auth.*``
        actions on their account (sign-ins, lockouts, password changes), most-recent-first; which
        events that includes is stated once, in ``auth/notifications.py``. The out-of-band email push
        complements this for events the user should learn of without logging in (and for
        admin-initiated changes, whose audit actor is the admin). ``offset`` and ``total`` page it,
        and ``as_of`` pins the pages to the snapshot the first one read (BACKLOG #2438): the
        caller's own requests elsewhere keep writing ``auth.*`` rows under their name. The pin is a
        timestamp, never a row id, for the reason :mod:`messagefoundry.api.paging` gives."""

        # Pass ``identity.username`` at each call, never through a local alias. The username
        # access-key screen matches the argument's shape, and an alias hides both calls from it.
        async def read(n: int, skip: int, pin: float | None) -> list[dict[str, Any]]:
            return await service.security_events_for(
                identity.username, limit=n, offset=skip, until=pin
            )

        async def count(pin: float | None) -> int:
            return await service.count_security_events_for(identity.username, until=pin)

        rows, total, as_of = await ts_pinned_page(
            as_of, limit=limit, offset=offset, read=read, count=count, ts_of=lambda r: r["ts"]
        )
        return SecurityEventsList(
            events=[SecurityEventInfo(**r) for r in rows],
            total=total,
            limit=limit,
            offset=offset,
            as_of=as_of,
        )

    @app.delete("/me/sessions/{session_id}", response_model=SimpleMessage)
    async def revoke_my_session(
        session_id: DigestId,
        request: Request,
        service: AuthService = Depends(_service),
        # 7.5.2 (ASVS): terminating a session needs a fresh PASSWORD re-proof BOUND TO THIS ACTION
        # (BACKLOG #1149) — single-use, so the login-seeded window no longer satisfies it, except
        # under [auth].require_action_step_up = false (docs/CONFIGURATION.md, that row). Still the
        # reauth-only family and NOT the MFA gate, but no pending session passes it: one on an
        # account WITH a factor is refused (#1951), and so is one with NO factor that require_mfa
        # covers, which is told to enrol (#1149). The gate runs before the
        # body and 403s identically for owned AND foreign ids, so it leaks no ownership.
        identity: Identity = Depends(require_reauth_only_action(STEP_UP_ACTION_SESSION_TERMINATE)),
    ) -> SimpleMessage:
        # Ownership-checked in the service: a 404 (not 403) avoids confirming another user's session id.
        # A miss writes one audit row there, the same for an unknown and a foreign id (vault
        # BACKLOG #3260, limb 2), and the answer here is unchanged.
        if not await service.revoke_own_session(
            identity, session_id, actor=identity.username, client=client_ip(request)
        ):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such session")
        return SimpleMessage(detail="session revoked")

    @app.delete("/me/sessions", response_model=SimpleMessage)
    async def revoke_my_other_sessions(
        request: Request,
        service: AuthService = Depends(_service),
        # 7.5.2 (ASVS): action-bound password re-proof before mass-terminating the user's other
        # sessions (BACKLOG #1149). This is the route the cell turns on — a login-seeded window let a
        # caller sign every other session out with no proof beyond the sign-in they already held.
        # Under [auth].require_action_step_up = false it still can (docs/CONFIGURATION.md, that row).
        identity: Identity = Depends(require_reauth_only_action(STEP_UP_ACTION_SESSION_TERMINATE)),
    ) -> SimpleMessage:
        current = hash_token(bearer_token(request) or "")
        revoked = await service.revoke_other_sessions(identity, current, actor=identity.username)
        return SimpleMessage(detail=f"signed out {revoked} other session(s)")

    # --- roles + user administration -----------------------------------------

    @app.get("/roles", response_model=list[RoleInfo])
    async def list_roles(
        service: AuthService = Depends(_service),
        _: Identity = Depends(require(Permission.USERS_READ)),
    ) -> list[RoleInfo]:
        out: list[RoleInfo] = []
        for role in Role:
            label, description = ROLE_METADATA[role]
            out.append(
                RoleInfo(
                    id=role.value,
                    display_name=label,
                    description=description,
                    permissions=sorted(p.value for p in BUILTIN_ROLE_PERMISSIONS[role]),
                    builtin=True,
                )
            )
        # Custom (admin-defined) roles overlay the built-ins (ADR 0045) — list them alongside so the
        # admin UI renders the full assignable set. Permissions are defensively decoded by the service.
        for custom in await service.list_custom_roles():
            out.append(
                RoleInfo(
                    id=custom.id,
                    display_name=custom.display_name,
                    description=custom.description,
                    permissions=sorted(p.value for p in custom.permissions),
                    builtin=False,
                )
            )
        return out

    @app.get("/roles/custom", response_model=list[CustomRoleInfo])
    async def list_custom_roles(
        service: AuthService = Depends(_service),
        _: Identity = Depends(require(Permission.USERS_READ)),
    ) -> list[CustomRoleInfo]:
        return [
            CustomRoleInfo(
                id=r.id,
                display_name=r.display_name,
                description=r.description,
                permissions=sorted(p.value for p in r.permissions),
            )
            for r in await service.list_custom_roles()
        ]

    @app.post("/roles/custom", response_model=CustomRoleInfo, status_code=status.HTTP_201_CREATED)
    async def create_custom_role(
        body: CustomRoleRequest,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_step_up(Permission.USERS_MANAGE)),
    ) -> CustomRoleInfo:
        _refuse_custom_role_name(body.display_name, stored=None)
        try:
            role = await service.create_custom_role(
                display_name=body.display_name,
                description=body.description,
                permissions=body.permissions,
                actor=identity.username,
            )
        except CustomRoleError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        return CustomRoleInfo(
            id=role.id,
            display_name=role.display_name,
            description=role.description,
            permissions=sorted(p.value for p in role.permissions),
        )

    @app.put("/roles/custom/{role_id}", response_model=CustomRoleInfo)
    async def update_custom_role(
        role_id: CustomRoleId,
        body: CustomRoleRequest,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS, Permission.USERS_MANAGE, proof_in_route=True
            )
        ),
    ) -> CustomRoleInfo:
        """Edit a custom role. Ends the sessions of every holder, so a caller who holds it takes
        the bound proof (BACKLOG #3401, :func:`_prove_group_save`)."""
        ended = await service.sessions_ended_by_custom_role_save(role_id)
        await _prove_group_save(request, identity, ended)
        return await _update_custom_role_core(
            role_id, body=body, service=service, identity=identity, ended=ended
        )

    async def _update_custom_role_core(
        role_id: str,
        *,
        body: CustomRoleRequest,
        service: AuthService,
        identity: Identity,
        ended: frozenset[str] | None = None,
    ) -> CustomRoleInfo:
        """The edit past :func:`update_custom_role`'s step-up. The console's route takes the same
        proof in its own gate, so the seam hands it this. ``ended`` is the set the gate read, which
        the revoke ends (BACKLOG #5505)."""
        # BACKLOG #5785: the stored name is exempt, so a role stored under a name the rule refuses
        # can still have its permissions edited.
        await _check_custom_role_name(service, role_id, body.display_name)
        try:
            role = await service.update_custom_role(
                role_id,
                display_name=body.display_name,
                description=body.description,
                permissions=body.permissions,
                actor=identity.username,
                ended=ended,
            )
        except CustomRoleError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
        return CustomRoleInfo(
            id=role.id,
            display_name=role.display_name,
            description=role.description,
            permissions=sorted(p.value for p in role.permissions),
        )

    @app.delete("/roles/custom/{role_id}", response_model=SimpleMessage)
    async def delete_custom_role(
        role_id: CustomRoleId,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS, Permission.USERS_MANAGE, proof_in_route=True
            )
        ),
    ) -> SimpleMessage:
        """Delete a custom role. Ends the sessions of every holder, so a caller who holds it takes
        the bound proof (BACKLOG #3401, :func:`_prove_group_save`)."""
        ended = await service.sessions_ended_by_custom_role_save(role_id)
        await _prove_group_save(request, identity, ended)
        return await _delete_custom_role_core(
            role_id, service=service, identity=identity, ended=ended
        )

    async def _delete_custom_role_core(
        role_id: str,
        *,
        service: AuthService,
        identity: Identity,
        ended: frozenset[str] | None = None,
    ) -> SimpleMessage:
        """The delete past :func:`delete_custom_role`'s step-up, for the seam. ``ended`` is as
        :func:`_update_custom_role_core` takes it."""
        try:
            await service.delete_custom_role(role_id, actor=identity.username, ended=ended)
        except ValueError as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
        return SimpleMessage(detail="custom role deleted")

    @app.get("/users", response_model=list[UserListEntry])
    async def list_users(
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require(Permission.USERS_READ)),
    ) -> list[UserListEntry]:
        # BACKLOG #1131 (ASVS 6.1.1): lock state goes only to a users:manage holder, which no custom
        # role can grant (ADR 0045 D1). A users:read-only caller gets lock_state=None on every row.
        # No step-up, like GET /users/{id}/channel-scope: every users:manage holder is an
        # Administrator, who already reads each lock as it happens (auth.account_locked) in the
        # audit trail with no step-up, so this read gives such a session nothing it lacked.
        # BACKLOG #2292 (ASVS 16.3.2): on the JSON API, `require` audits this read as a users:read
        # grant, even when lock state goes out. We judge the route permission enough. Every
        # users:manage holder also holds audit:read. audit_visibility.audit_exclusion_for shows such
        # a reader every auth.account_locked row. So this read shows nothing the trail hides from
        # them. The row does not say whether lock state went out; the actor's roles at that time do.
        # tests/test_lock_state_surface.py pins the premise and the row. With
        # [diagnostics].audit_all_authz off, this GET writes no grant row. The web console calls
        # this handler in-process and writes none at all, an open gap (BACKLOG #1197).
        # One instant for the whole list, so every row answers "locked now?" for the same now.
        manager = identity.has(Permission.USERS_MANAGE)
        lock_state_at = time.time() if manager else None
        summaries: list[UserListEntry] = []
        # BACKLOG #5520: through the service's checked reader, roles included, which the seal
        # covers. An account whose record fails stays listed by id alone (IntegrityFailedUser).
        try:
            checked = await service.list_checked_users()
        except TransitSealUnavailableError as exc:
            raise _seal_outage_503() from exc
        for listed in checked:
            user = listed.user
            if user is None:
                summaries.append(IntegrityFailedUser(id=listed.id, integrity_failed=True))
                continue
            # No credential_expires_at here, deliberately (BACKLOG #1141). This route needs only
            # users:read, and which accounts hold a live admin-issued temporary password, and until
            # when, is a target list. The users:manage surfaces state it.
            # BACKLOG #3189: every account's channel scope, and who wrote it, go only to a
            # users:manage holder, the tier GET /users/{id}/channel-scope reads on. users:read can
            # be minted into a custom role, which can be channel-scoped, and the list would
            # otherwise name every other account's channels to it.
            summaries.append(
                _user_summary(user, user.role_ids, lock_state_at=lock_state_at, show_scope=manager)
            )
        return summaries

    @app.get("/users/{user_id}/permissions", response_model=UserPermissions)
    async def get_user_permissions(
        user_id: ResourceId,
        service: AuthService = Depends(_service),
        _: Identity = Depends(require(Permission.USERS_READ)),
    ) -> UserPermissions:
        """Effective-permission inspector (BACKLOG #177): resolve the FLATTENED effective permission
        set — built-in-role ∪ custom-role ∪ extras — for an arbitrary user id, for RBAC
        troubleshooting. Reuses the same ``Identity.build`` flattening path ``/auth/me`` uses for the
        caller (via :meth:`AuthService.identity_for_checked_user`) rather than re-deriving the union.
        Gated like ``/users`` (``USERS_READ``, deny-by-default); a non-existent user id 404s, and
        one whose record fails its integrity seal 423s (BACKLOG #5520)."""
        checked = await _checked_user(service, user_id)
        resolved = await service.identity_for_checked_user(checked)
        # The flattened Identity carries only built-in Roles; list the actual held role ids (built-in +
        # custom:) so an operator can see WHERE a grant came from, mirroring _user_summary. From the
        # checked record, whose seal covers them (BACKLOG #5520), never a bare store read.
        role_ids = checked.role_ids
        return UserPermissions(
            user_id=resolved.user_id,
            username=resolved.username,
            roles=sorted(role_ids),
            permissions=sorted(p.value for p in resolved.permissions),
        )

    @app.post(
        "/users",
        response_model=UserCreatedResponse,
        status_code=status.HTTP_201_CREATED,
        # ADR 0197 Amendment A (AC-A2): the reply carries the generated credential (ASVS 14.2.2),
        # so its CredentialReply model makes the route class serve it no-store (BACKLOG #2372).
    )
    async def create_user(
        body: UserCreateRequest,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_step_up(Permission.USERS_MANAGE)),
    ) -> UserCreatedResponse:
        await _validate_roles(service, body.roles)
        if await service.store.get_user_by_username(body.username) is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, USERNAME_TAKEN)
        try:
            # ADR 0197 Amendment A, AC-A2: the engine generates the credential; nobody chooses it.
            created = await service.create_local_user(
                username=body.username,
                display_name=body.display_name,
                email=body.email,
                roles=body.roles,
                actor=identity.username,
                client=client_ip(request),  # ADR 0150, BACKLOG #315: attribute the user.created row
            )
        except UsernameTaken as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        except UnknownRoleError as exc:
            # BACKLOG #5968: a role deleted after _validate_roles. The service removed the account
            # its first write committed, or logged why it could not.
            raise _unknown_roles(exc.role_ids) from exc
        except (InvalidNotifyEmail, InvalidUsername) as exc:
            # BACKLOG #2018, #5521: raised before any write, as on PATCH /users/{id}. The message
            # names the rule and never echoes the value. The request model refuses the same
            # username first; this is the service's own check, for every other caller.
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        except TemporaryPasswordUnavailable as exc:
            # ADR 0197 Amendment A: the credential is generated now, so the reset's 503 applies here
            # too -- a site setting no generated candidate clears, raised before any account row is
            # written. The console answers 503 as well.
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
        # Only after the create succeeded: a lost username race (409 above) granted nobody anything.
        if Role.ADMINISTRATOR.value in body.roles:
            _alert_administrator_granted(
                app, f"user:{body.username}", via="account_created", granted_by=identity.username
            )
        user = await service.store.get_user(created.user_id)
        assert user is not None
        # BACKLOG #1141 (ASVS 6.4.5): the initial password is a must-change credential the login gate
        # expires, so the one response the issuing administrator reads states when. Read back off the
        # stored stamp create_local_user just wrote, never a fresh clock.
        summary = _user_summary(
            user,
            sorted(body.roles),
            credential_expires_at=pending_credential_deadline(service, user),
            lock_state_at=time.time(),
            show_scope=True,  # users:manage, under step-up
        )
        return UserCreatedResponse(
            **summary.model_dump(), temp_password=created.credential.password
        )

    @app.post("/users/directory", response_model=UserSummary, status_code=status.HTTP_201_CREATED)
    async def create_directory_user(
        body: DirectoryUserCreateRequest,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_step_up(Permission.USERS_MANAGE)),
    ) -> UserSummary:
        """Create a directory (AD) account's mirror row by name, without a sign-in (BACKLOG #2021).

        Gated as ``POST /users`` is. The row's directory identity comes from a service-account
        lookup, never from the request (see ``AuthService.create_directory_account``), so the row can
        then take ``PUT /users/{id}/federated-identity`` on a site with no Windows SSO. 404 when the
        directory has no enabled account by that name, 409 when a row already holds it, 503 when the
        directory cannot be reached, 400 for every other refusal."""
        try:
            user_id = await service.create_directory_account(
                body.username,
                actor=identity.username,
                client=client_ip(request),
                notify_email=body.notify_email,
            )
        except DirectoryAccountNotFound as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
        except UsernameTaken as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        except LdapError as exc:
            # The directory's own text can name hosts and DNs. It is logged, not returned.
            _log.warning("directory account create: the directory lookup failed: %s", exc)
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE, "directory unavailable"
            ) from exc
        except (DirectoryAccountRefused, DirectoryObjectIdMissing, InvalidNotifyEmail) as exc:
            # Named rather than a bare ValueError: each is raised before any write, so a 400 here
            # never answers "refused" for a row that exists.
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        user = await service.store.get_user(user_id)
        assert user is not None
        return _user_summary(user, [], lock_state_at=time.time(), show_scope=True)

    @app.patch("/users/{user_id}", response_model=SimpleMessage)
    async def update_user(
        user_id: ResourceId,
        body: UserUpdateRequest,
        request: Request,
        service: AuthService = Depends(_service),
        # 7.5.1 (ASVS): the one broad-admin route promoted to ACTION-binding (fresh single-use grant
        # bound to admin_user_update, not the shared login window). The other USERS_MANAGE routes keep
        # the session window (7.5.3). Falls back to the window under require_action_step_up=False.
        identity: Identity = Depends(
            require_step_up_action(STEP_UP_ACTION_ADMIN_USER_UPDATE, Permission.USERS_MANAGE)
        ),
    ) -> SimpleMessage:
        # BACKLOG #5520: the checked record, so a row whose record fails its seal answers 423, as
        # GET /users shows it, rather than the store's refused write. Its profile fields fill an
        # omitted PATCH field below, so an unchecked value is never written back.
        # The read follows the gate above, so wherever the gate spends a single-use grant, every
        # refusal from here on costs it: at least this 423, the 404, the 503 with Retry-After for
        # a Vault transit Outage, and the 422 below for a changed display name the name rule
        # refuses (BACKLOG #5784); docs/SECURITY.md states when that is. Checking first would need the
        # proof moved into this route, and the console calls this function after its own gate, so
        # that move would need the console path reworked too; admin_user_update is not a refundable
        # action (_REFUNDABLE_ACTIONS, ADR 0197).
        current = await _checked_user(service, user_id)
        if body.disabled:
            await _refuse_if_self(
                request,
                service,
                identity,
                user_id,
                current,
                op="disable",
                detail="cannot disable your own account",
            )
        # SEC-015: disabling is a lock-out path equivalent to stripping the admin role, so it carries
        # the same last-admin guard. The guard is inside service.update_user now, in one store
        # transaction with the write (vault BACKLOG #2779); LastAdministratorRefused is mapped below.
        # PATCH is partial: only fields actually present in the body should change. Omitted
        # display_name/email keep their current value (the store sets them unconditionally, so a
        # partial PATCH would otherwise NULL them); an explicit null still clears (review M-20).
        supplied = body.model_fields_set
        # BACKLOG #5784: a changed display name takes the name rule; the stored one, re-sent while
        # another field is edited, is exempt (``changed_name_refusal``).
        if "display_name" in supplied:
            refusal = changed_name_refusal(body.display_name, current.display_name)
            if refusal is not None:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT, f"display_name {refusal}"
                )
        # BACKLOG #1139, ADR 0182 Amendment A (the rule is on AuthService.update_user): notify_email
        # is NOT filled from the stored row when omitted, and an explicit null is refused, because a
        # client sending it asked for a clear the address does not allow.
        if "notify_email" in supplied and body.notify_email is None:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "the notification address can be changed but not cleared",
            )
        try:
            await service.update_user(
                user_id,
                display_name=(
                    body.display_name if "display_name" in supplied else current.display_name
                ),
                email=body.email if "email" in supplied else current.email,
                disabled=body.disabled if "disabled" in supplied else None,
                notify_email=body.notify_email,
                actor=identity.username,
            )
        except InvalidNotifyEmail as exc:
            # Raised before any write, so this refuses the whole save. The message names the rule
            # and never echoes the value.
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        except LastAdministratorRefused as exc:
            # Ordinarily raised before any write. When a concurrent removal got past the service's
            # early read, the profile edit has landed (audited, with disable_refused) and only the
            # disable was refused; see AuthService.update_user.
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        return SimpleMessage(detail="updated")

    @app.delete("/users/{user_id}", response_model=SimpleMessage)
    async def delete_user(
        user_id: ResourceId,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_step_up(Permission.USERS_MANAGE)),
    ) -> SimpleMessage:
        target = await read_user_or_unreadable(service.store.get_user(user_id))
        await _refuse_if_self(
            request,
            service,
            identity,
            user_id,
            target,
            op="delete",
            detail="cannot delete your own account",
        )
        if target is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such user")
        # SEC-015: deleting the last enabled admin is the same lock-out path. service.delete_user
        # checks and deletes in one store transaction (vault BACKLOG #2779).
        try:
            await service.delete_user(user_id, actor=identity.username)
        except LastAdministratorRefused as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        return SimpleMessage(detail="deleted")

    @app.delete("/users/{user_id}/sessions", response_model=SimpleMessage)
    async def admin_revoke_user_sessions(
        user_id: ResourceId,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_step_up(Permission.USERS_MANAGE)),
    ) -> SimpleMessage:
        """Force-sign-out: revoke all of a user's sessions (e.g. after a compromise or offboarding).

        Refuses the caller's own account (BACKLOG #1149, ASVS 7.5.2). This route takes the login
        window, so on yourself it would end every session you hold with no fresh proof. The
        self-service ``DELETE /me/sessions`` ends your other sessions behind a single-use
        ``session_terminate`` grant, except under ``[auth].require_action_step_up = false``
        (docs/CONFIGURATION.md, that row), and sign-out ends the current one."""
        target = await read_user_or_unreadable(service.store.get_user(user_id))
        await _refuse_if_self(
            request,
            service,
            identity,
            user_id,
            target,
            op="revoke_sessions",
            detail="use the self-service session controls for your own account",
        )
        if target is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such user")
        revoked = await service.revoke_sessions_for_user(user_id, actor=identity.username)
        return SimpleMessage(detail=f"revoked {revoked} session(s)")

    @app.delete("/sessions", response_model=SimpleMessage)
    async def admin_revoke_all_sessions(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_step_up_action(STEP_UP_ACTION_REVOKE_ALL_SESSIONS, Permission.USERS_MANAGE)
        ),
    ) -> SimpleMessage:
        """End every account's sessions at once (BACKLOG #2614), the response to a suspected
        compromise. The caller's own session is kept where the revoke re-stamps it, so the caller
        stays signed in; otherwise it ends too, and the reply says which. Their other sessions end
        with everyone's. ``users:manage``, as the per-account revoke above, behind a
        single-use proof bound to this action while ``[auth].require_action_step_up`` is on (the
        default), since it ends sessions of the caller's own; off, the session's step-up window
        serves instead. The audit row, with the count even when it is zero, is written after the
        revoke commits: a store that refuses it fails the request with the sessions already
        ended."""
        revoked, kept = await service.revoke_every_session(
            actor=identity.username,
            keep_token_hash=hash_token(bearer_token(request) or ""),
            client=client_ip(request),
        )
        outcome = "this session was kept" if kept else "this session was ended too"
        # The count is every unrevoked row the sweep ended, an expired one never purged among
        # them, as admin-revoke-sessions words it (BACKLOG #5095).
        return SimpleMessage(
            detail=f"ended {revoked} unrevoked session row(s), expired ones included; {outcome}"
        )

    @app.put("/users/{user_id}/roles", response_model=SimpleMessage)
    async def set_user_roles(
        user_id: ResourceId,
        body: RolesUpdateRequest,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_step_up(Permission.USERS_MANAGE)),
    ) -> SimpleMessage:
        # BACKLOG #1149 (ASVS 7.5.2): a role write revokes the target's sessions, so on yourself it
        # was a mass terminate on the login window. The guard runs before ``_validate_roles``, so a
        # self-target naming a role that does not exist is still refused 400. It does not run before
        # the body model. A body that fails ``RolesUpdateRequest`` is answered first, with no audit
        # row: FastAPI answers 422 on the JSON plane, and the console route that builds the model
        # renders "invalid input" with a 400.
        await _refuse_if_self(
            request,
            service,
            identity,
            user_id,
            op="set_roles",
            detail="another administrator must change your own roles",
        )
        await _validate_roles(service, body.roles)
        # BACKLOG #5520 items 2 and 13: the route decides on the record, so it reads it checked: a
        # record that fails its seal answers the reads' 423, not the write's own 409.
        user = await _checked_user(service, user_id)
        if _externally_managed(user.auth_provider):
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "AD users get roles from the AD-group map"
            )
        # BACKLOG #315: promotion mints an approver exactly as creation does, so it pages too. Only a
        # GRANT pages: re-saving an existing Administrator's roles changes nothing.
        granted = (
            Role.ADMINISTRATOR.value in body.roles and Role.ADMINISTRATOR.value not in user.role_ids
        )
        try:
            # The last-administrator guard is inside, in one store transaction with the role write
            # (vault BACKLOG #2779).
            await service.set_roles(user_id, body.roles, actor=identity.username)
        except LastAdministratorRefused as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        except UnknownRoleError as exc:
            # BACKLOG #5968: a role deleted after _validate_roles; nothing was written.
            raise _unknown_roles(exc.role_ids) from exc
        if granted:
            _alert_administrator_granted(
                app, f"user:{user.username}", via="roles_changed", granted_by=identity.username
            )
        return SimpleMessage(detail="roles updated")

    @app.post(
        "/users/{user_id}/reset-password",
        response_model=PasswordResetResponse,
    )
    async def reset_user_password(
        user_id: ResourceId,
        request: Request,
        service: AuthService = Depends(_service),
        # BACKLOG #1148 (ASVS 7.5.1): the proof must be BOUND TO THIS ACTION and single-use, not
        # the login-seeded window, except under [auth].require_action_step_up = false
        # (docs/CONFIGURATION.md, that row). require_step_up_ACTION, never the reauth_only variant -- that
        # one carries mfa_gate=False and would DROP the second factor from an admin resetting
        # someone else's credential. The enrolment deadlock that justifies mfa_gate=False does
        # not exist here: the operator's own enrolment has nothing to do with the target's.
        identity: Identity = Depends(
            require_step_up_action(STEP_UP_ACTION_ADMIN_RESET_PASSWORD, Permission.USERS_MANAGE)
        ),
    ) -> PasswordResetResponse:
        """Admin password reset (ASVS 6.4.6 / WP-L3-12): issue a one-time, must-change credential the
        administrator never keeps. Returned **once** for out-of-band delivery; the affected user is also
        notified by email. Use change-password for your own account.

        BACKLOG #1141 (ASVS 6.4.5): the response also carries ``expires_at``, the instant the login
        gate stops accepting this credential, so the administrator conveying it out-of-band can state
        the deadline. Nothing else on this path ever reaches the holder."""
        await _refuse_if_self(
            request,
            service,
            identity,
            user_id,
            op="password_reset",
            detail="use change-password for your own account",
        )
        # BACKLOG #5520 items 2 and 13: a record that fails its seal answers the reads' 423, not
        # the service loader's 404. The service reads the account again before it writes.
        await _checked_user(service, user_id)
        try:
            issued = await service.admin_reset_password(user_id, actor=identity.username)
        except ValueError as exc:
            detail = str(exc)
            code = (
                status.HTTP_404_NOT_FOUND
                if detail == "no such user"
                else status.HTTP_400_BAD_REQUEST
            )
            raise HTTPException(code, detail) from exc
        except TemporaryPasswordUnavailable as exc:
            # Raised before the account is touched; only the refusal's audit row is written. The
            # grant the gate spent is given back, so a request that changed nothing costs no proof
            # (ADR 0197 Amendment A, Manager decision 2026-09-29; the refund's docstring says what
            # it can and cannot buy).
            # It restores only the grant THIS request's gate spent, on either plane: the console
            # calls this handler in-process, in the same request, after its own gate.
            service.refund_action_step_up(STEP_UP_ACTION_ADMIN_RESET_PASSWORD)
            # A site setting, not a bad request, so a 503 like this module's other server-side
            # refusals. It is mapped rather than left to the generic handler, which says only
            # "internal error": the message names the setting to fix. The web console renders this
            # detail on the user page and answers 503 too (`_refusal_status` in its admin routes).
            # It re-raises a 404 and answers 400 for the other refusals. The service already wrote
            # the `auth.credential_issue_refused` row, so neither surface audits it again (BACKLOG
            # #2359).
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
        return PasswordResetResponse(temp_password=issued.password, expires_at=issued.expires_at)

    @app.post(
        "/users/{user_id}/reset-mfa",
        response_model=MfaResetResponse,
        # ADR 0197 Amendment A (AC-A4): a local account's reply carries the generated credential,
        # so its CredentialReply model makes the route class serve it no-store (BACKLOG #2372).
    )
    async def reset_user_mfa(
        user_id: ResourceId,
        request: Request,
        service: AuthService = Depends(_service),
        # BACKLOG #1148 (ASVS 7.5.1). This is the sharper of the two: one call clears the TOTP
        # secret, every recovery code and every passkey on the target account.
        identity: Identity = Depends(
            require_step_up_action(STEP_UP_ACTION_ADMIN_RESET_MFA, Permission.USERS_MANAGE)
        ),
    ) -> MfaResetResponse:
        """Admin MFA reset (lost authenticator + no recovery codes): clear the user's TOTP enrollment
        and revoke their sessions so they re-enroll. The acting admin is itself step-up + MFA gated."""
        # SELF-EXCLUSION, AND IT BELONGS HERE RATHER THAN IN THE SERVICE (BACKLOG #1022).
        #
        # `AuthService.admin_reset_mfa` is the RECOVERY for a locked-out passkey user whose record
        # passes its seal (a failing one is refused below) and is deliberately unguarded (its own
        # docstring, and ADR 0068 §2 via auth/webauthn.py). An actor check inside it would narrow the one path that exists when a
        # user has lost every factor. This route is the only caller today, so the distinction is
        # about WHICH CASE is refused, not about which function holds the line: cross-user recovery
        # still reaches the service, and the only actor check here is the self-target refusal.
        # The checked read below refuses no actor: it refuses a target whose record fails its
        # seal (423), which the service's own loader already refused as "no such user".
        #
        # SELF-TARGETING IS NEVER RECOVERY, which is what makes the refusal safe. Reaching this
        # route at all requires passing `require_step_up_action(... ADMIN_RESET_MFA ...)`, which is
        # itself MFA-gated -- so a genuinely locked-out operator cannot call it in the first place.
        # What the refusal removes is a THIRD ROUTE TO ZERO FACTORS: `disable_totp` and
        # `delete_webauthn_credential` both refuse when they would drop the caller to zero factors
        # while MFA is required (ADR 0068 decision 5), and using the ADMIN reset on yourself skipped
        # that check entirely. `AuthService.disable_totp`'s docstring names this item for exactly
        # that reason: two self-service routes to zero factors behind one step-up gate, and only one
        # of them asked.
        #
        # Copied in shape from reset_user_password above, which has carried the same guard since
        # ASVS 6.4.6 -- the two admin routes now refuse the same case the same way.
        await _refuse_if_self(
            request,
            service,
            identity,
            user_id,
            op="mfa_reset",
            detail="use the self-service MFA settings for your own account",
        )
        # BACKLOG #5520 item 13: a record that fails its seal answers the reads' 423, as
        # reset-password does, not the service loader's 404. The service reads the account again
        # before it writes.
        await _checked_user(service, user_id)
        try:
            reset = await service.admin_reset_mfa(
                user_id, actor=identity.username, actor_id=identity.user_id
            )
        except TemporaryPasswordUnavailable as exc:
            # As on the password reset: raised before the account is touched, so the factors and
            # sessions are untouched, the spent grant is given back, and the console answers 503.
            service.refund_action_step_up(STEP_UP_ACTION_ADMIN_RESET_MFA)
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
        except ValueError as exc:
            detail = str(exc)
            code = (
                status.HTTP_404_NOT_FOUND
                if detail == "no such user"
                else status.HTTP_400_BAD_REQUEST
            )
            raise HTTPException(code, detail) from exc
        # ADR 0197 Amendment A, AC-A4: a local account's reset also issued a generated credential,
        # returned ONCE here for the administrator to convey out-of-band.
        # ADR 0207 section 5: an enabled directory account's reset issued an enrolment code instead,
        # returned once in the same reply.
        issued = reset.credential
        enrolment = reset.enrolment_code
        return MfaResetResponse(
            detail="MFA reset",
            temp_password=None if issued is None else issued.password,
            expires_at=None if issued is None else issued.expires_at,
            enrolment_code=None if enrolment is None else enrolment.code,
            enrolment_code_expires_at=None if enrolment is None else enrolment.expires_at,
        )

    # --- a directory account's enrolment code (ADR 0207 section 4) -------------------------------
    #
    # Both are action-bound, single-use and MFA-gated, as the resets are: the code decides who may
    # bind the account's first factor. USERS_MANAGE is Administrator-only (no custom role may grant
    # it), so the issuer has proved its own factor and just re-proved. The console leg calls these
    # handlers by reference through AdminHandlers and re-asserts the same action-bound gate.

    @app.post("/users/{user_id}/enrolment-code", response_model=EnrolmentCodeResponse)
    async def issue_user_enrolment_code(
        user_id: ResourceId,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_ISSUE, Permission.USERS_MANAGE
            )
        ),
    ) -> EnrolmentCodeResponse:
        """Issue a single-use enrolment code for a directory account's first engine factor,
        returned ONCE. Refused for the caller's own account, a local account, an account that holds
        a factor, a disabled account (400) and an unknown one (404). The engine never sends the code:
        hand it over after confirming who is asking by something the directory password does not
        give, never through the account's own mail or chat (docs/SECURITY.md)."""
        return await _issue_enrolment_code_core(
            request=request, service=service, identity=identity, user_id=user_id, via="api"
        )

    async def _issue_enrolment_code_core(
        *, request: Request, service: AuthService, identity: Identity, user_id: str, via: str
    ) -> EnrolmentCodeResponse:
        """The issue past :func:`issue_user_enrolment_code`'s gate. The console's
        ``/ui/users/{id}/enrolment-code`` calls it with ``via="ui"`` after re-asserting the same
        action-bound gate; ``via`` is never read from the request, so the audit row's plane is the
        route's own word."""
        await _refuse_if_self(
            request,
            service,
            identity,
            user_id,
            op="enrolment_code_issue",
            detail="an Administrator cannot issue an enrolment code for its own account",
        )
        try:
            issued = await service.issue_enrolment_code(
                user_id, actor=identity.username, issuer_id=identity.user_id, via=via
            )
        except EnrolmentCodeIssueRefused as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
        return EnrolmentCodeResponse(
            code=issued.code, expires_at=issued.expires_at, replaced=issued.replaced
        )

    @app.delete("/users/{user_id}/enrolment-code", response_model=EnrolmentCodeRevokeResponse)
    async def revoke_user_enrolment_code(
        user_id: ResourceId,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_REVOKE, Permission.USERS_MANAGE
            )
        ),
    ) -> EnrolmentCodeRevokeResponse:
        """Clear an outstanding enrolment code, for a handover that went wrong. ``revoked`` is False
        when none was outstanding. Refused for the caller's own account (400) and an unknown one
        (404)."""
        await _refuse_if_self(
            request,
            service,
            identity,
            user_id,
            op="enrolment_code_revoke",
            detail="an Administrator cannot revoke an enrolment code on its own account",
        )
        try:
            revoked = await service.revoke_enrolment_code(user_id, actor=identity.username)
        except ValueError as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
        return EnrolmentCodeRevokeResponse(revoked=revoked)

    # --- federated identity binding (BACKLOG #1143 / #295, ADR 0184) ---------------------------------
    #
    # THE ONLY PATH THAT CREATES A FEDERATED BINDING. Owner ruling 2026-09-06: a federated login never
    # binds, and an unbound one is refused (ADR 0184 AC-4). Both routes ship in the same change as
    # that refusal, never before it: while login still bound on first presentation, an unbind here
    # would have let the next login bind whatever subject then presented.
    #
    # The PUT and DELETE are action-bound, single-use and MFA-gated, like the password reset: which
    # IdP identity may sign in as an account is an attribute that affects authentication (ASVS
    # 7.5.1). The console leg (ADR 0184 slice B, /ui/users/{id}/federated-identity) calls those two
    # handlers BY REFERENCE through AdminHandlers, which skips the Depends below, so it re-asserts the
    # same action-bound gate. The GET (BACKLOG #2331) is JSON only; the console reads the same view
    # through its own page.

    @app.get("/users/{user_id}/federated-identity", response_model=FederatedIdentityView)
    async def get_user_federated_identity(
        user_id: ResourceId,
        service: AuthService = Depends(_service),
        _: Identity = Depends(require(Permission.USERS_MANAGE)),
    ) -> FederatedIdentityView:
        """The account's stored federated pair, as the console's federated-identity screen shows it
        (BACKLOG #2331). A JSON caller reads it here and sends it back as ``expected_issuer`` and
        ``expected_subject``. Before this route it had to guess, and each wrong guess was a 409
        that spent the single-use grant.

        Gated and audited like ``GET /users/{id}/channel-scope``: ``users:manage`` through
        :func:`require`, whose ``auth.permission_granted`` row is the read's only audit row, and no
        step-up, so it spends no grant. The console's page of the same pair asks for the step-up
        window (``require_ui_step_up``) because it offers the link and unlink forms; this read
        offers neither. 404 for an unknown user, 423 for one whose record fails its integrity seal,
        whose pair is then unchecked and not shown (BACKLOG #5520)."""
        return _federated_identity_view(await _checked_user(service, user_id), service)

    @app.put("/users/{user_id}/federated-identity", response_model=SimpleMessage)
    async def bind_user_federated_identity(
        user_id: ResourceId,
        body: FederatedIdentityRequest,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_step_up_action(STEP_UP_ACTION_ADMIN_FEDERATED_IDENTITY, Permission.USERS_MANAGE)
        ),
    ) -> SimpleMessage:
        """Bind the account to an IdP ``sub`` under the configured issuer, or rebind it. Either
        one revokes the account's sessions (vault BACKLOG #2609). The body carries the pair the caller
        saw, and a stored pair that differs is refused with nothing changed (BACKLOG #2026). 404 for
        an unknown user, 409 on a conflict or a changed pair, 400 for every other refusal,
        including the caller's own account."""
        # SELF-EXCLUSION, as the two reset routes above do. Re-pointing or removing your own
        # federated identity ends every session you hold, the calling one included, and on a site
        # where you sign in only through the IdP it can leave the last administrator locked out.
        await _refuse_if_self(
            request,
            service,
            identity,
            user_id,
            op="federated_bind",
            detail=_OWN_BINDING,
        )
        try:
            bound = await service.bind_federated_subject(
                user_id,
                body.subject,
                expected_issuer=body.expected_issuer,
                expected_subject=body.expected_subject,
                actor=identity.username,
            )
        except (FederatedSubjectHeld, FederatedBindingChanged) as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        except ValueError as exc:
            detail = str(exc)
            code = (
                status.HTTP_404_NOT_FOUND
                if detail == "no such user"
                else status.HTTP_400_BAD_REQUEST
            )
            raise HTTPException(code, detail) from exc
        first = bound.previous_subject is None and bound.previous_issuer is None
        return SimpleMessage(
            detail=f"federated identity {'bound' if first else 'rebound'}; "
            f"revoked {bound.sessions_revoked} session(s)"
        )

    @app.delete("/users/{user_id}/federated-identity", response_model=SimpleMessage)
    async def unbind_user_federated_identity(
        user_id: ResourceId,
        body: ExpectedFederatedPair,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_step_up_action(STEP_UP_ACTION_ADMIN_FEDERATED_IDENTITY, Permission.USERS_MANAGE)
        ),
    ) -> SimpleMessage:
        """Remove the account's federated binding and revoke its sessions (BACKLOG #1474's service
        method). Its next federated login is refused until it is bound again. The body carries the
        pair the caller saw; a stored pair that differs is refused 409 with nothing changed
        (BACKLOG #2026)."""
        await _refuse_if_self(
            request,
            service,
            identity,
            user_id,
            op="federated_unbind",
            detail=_OWN_BINDING,
        )
        try:
            revoked = await service.unbind_federated_subject(
                user_id,
                expected_issuer=body.expected_issuer,
                expected_subject=body.expected_subject,
                actor=identity.username,
            )
        except FederatedBindingChanged as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        except ValueError as exc:
            detail = str(exc)
            code = (
                status.HTTP_404_NOT_FOUND
                if detail == "no such user"
                else status.HTTP_400_BAD_REQUEST
            )
            raise HTTPException(code, detail) from exc
        return SimpleMessage(detail=f"federated identity unbound; revoked {revoked} session(s)")

    @app.get("/users/{user_id}/channel-scope", response_model=ChannelScope)
    async def get_channel_scope(
        user_id: ResourceId,
        service: AuthService = Depends(_service),
        _: Identity = Depends(require(Permission.USERS_MANAGE)),
    ) -> ChannelScope:
        """The account's stored channel scope. 404 for an unknown user, 423 for one whose record
        fails its integrity seal, which covers the scope (BACKLOG #5520)."""
        user = await _checked_user(service, user_id)
        return ChannelScope(channels=_parse_channel_scope(user.channel_scope))

    @app.put("/users/{user_id}/channel-scope", response_model=SimpleMessage)
    async def set_channel_scope(
        user_id: ResourceId,
        body: ChannelScope,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_step_up(Permission.USERS_MANAGE)),
    ) -> SimpleMessage:
        """Set a user's per-channel RBAC scope. ``channels: ["*"]`` grants every channel;
        ``channels: null`` clears the scope, which DENIES every channel (BACKLOG #1152 — null used
        to be the wide value). Administrators are always all-channels, so a scope set on one has no
        effect.

        Saving over a directory scope needs ``expected_source: "ad"``, and a stale or mismatched
        ``expected_source`` answers 409 (BACKLOG #2098); :meth:`AuthService.set_channel_scope` says
        why.

        Refuses the caller's own account (BACKLOG #1149, ASVS 7.5.2): the write revokes the
        target's sessions, as the role write does. As on the role write, a body that fails
        ``ChannelScope`` is answered 422 by FastAPI before the guard runs, with no audit row; the
        console route runs the guard before its own checks (BACKLOG #3393)."""
        await _refuse_own_channel_scope(request, service, identity, user_id)
        # BACKLOG #5520 items 2 and 13: as on the role write, a record that fails its seal answers
        # the reads' 423, not the service loader's 404. The service reads it again to decide.
        await _checked_user(service, user_id)
        try:
            await service.set_channel_scope(
                user_id,
                body.channels,
                actor=identity.username,
                expected_source=body.expected_source,
            )
        except ValueError as exc:
            if str(exc) != "no such user":
                raise
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such user") from exc
        except ChannelScopeSourceConflict as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        return SimpleMessage(detail="channel scope updated")

    # --- AD group -> role mapping --------------------------------------------

    @app.get("/ad-group-map", response_model=AdGroupMap)
    async def get_ad_group_map(
        service: AuthService = Depends(_service),
        _: Identity = Depends(require(Permission.USERS_MANAGE)),
    ) -> AdGroupMap:
        # BACKLOG #2592: through the service, which leaves out a map that fails its integrity seal.
        pairs = await service.list_ad_group_role_map()
        return AdGroupMap(entries=[AdGroupMapEntry(ad_group=g, role=r) for g, r in pairs])

    @app.put("/ad-group-map", response_model=SimpleMessage)
    async def set_ad_group_map(
        body: AdGroupMap,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS, Permission.USERS_MANAGE, proof_in_route=True
            )
        ),
    ) -> SimpleMessage:
        """Replace the AD-group to role map. Ends the sessions of the accounts
        ``sessions_ended_by_ad_map_save`` names, so a caller among them takes the bound proof
        (BACKLOG #3401, :func:`_prove_group_save`)."""
        ended = await service.sessions_ended_by_ad_map_save()
        await _prove_group_save(request, identity, ended)
        return await _set_ad_group_map_core(body, service=service, identity=identity, ended=ended)

    async def _set_ad_group_map_core(
        body: AdGroupMap,
        *,
        service: AuthService,
        identity: Identity,
        ended: frozenset[str] | None = None,
    ) -> SimpleMessage:
        """The save past :func:`set_ad_group_map`'s step-up, for the seam. ``ended`` is the set the
        gate read, which the revoke ends (BACKLOG #5505)."""
        groups = _canonical_group_dns([e.ad_group for e in body.entries])
        await _validate_roles(service, [e.role for e in body.entries])

        # BACKLOG #315: mapping a group to Administrator makes every member who signs in an approver,
        # so each group that newly maps to it pages, as a promotion does. Read back from the store on
        # both sides, because the store normalises group names and a re-save must not page.
        async def admin_groups() -> set[str]:
            return {
                g
                for g, r in await service.list_ad_group_role_map()
                if r == Role.ADMINISTRATOR.value
            }

        grants = any(e.role == Role.ADMINISTRATOR.value for e in body.entries)
        before = await admin_groups() if grants else set()
        try:
            await service.set_ad_group_map(
                [(g, e.role) for g, e in zip(groups, body.entries, strict=True)],
                actor=identity.username,
                ended=ended,
            )
        except UnknownRoleError as exc:
            # BACKLOG #5968: a role deleted after _validate_roles; nothing was written.
            raise _unknown_roles(exc.role_ids) from exc
        for group in sorted((await admin_groups() - before) if grants else set()):
            _alert_administrator_granted(
                app, f"ad-group:{group}", via="ad_group_map", granted_by=identity.username
            )
        return SimpleMessage(detail="ad-group map updated")

    @app.get("/ad-group-scope-map", response_model=AdGroupScopeMap)
    async def get_ad_group_scope_map(
        service: AuthService = Depends(_service),
        _: Identity = Depends(require(Permission.USERS_MANAGE)),
    ) -> AdGroupScopeMap:
        # BACKLOG #2592: through the service, which leaves out a map that fails its integrity seal.
        pairs = await service.list_ad_group_scope_map()
        return AdGroupScopeMap(entries=[AdGroupScopeEntry(ad_group=g, channel=c) for g, c in pairs])

    @app.put("/ad-group-scope-map", response_model=SimpleMessage)
    async def set_ad_group_scope_map(
        body: AdGroupScopeMap,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS, Permission.USERS_MANAGE, proof_in_route=True
            )
        ),
    ) -> SimpleMessage:
        """Replace the AD-group to channel-scope map. Ends the same accounts'
        sessions as the role map does, and takes the same step-up (BACKLOG #3401)."""
        ended = await service.sessions_ended_by_ad_map_save()
        await _prove_group_save(request, identity, ended)
        return await _set_ad_group_scope_map_core(
            body, service=service, identity=identity, ended=ended
        )

    async def _set_ad_group_scope_map_core(
        body: AdGroupScopeMap,
        *,
        service: AuthService,
        identity: Identity,
        ended: frozenset[str] | None = None,
    ) -> SimpleMessage:
        """The save past :func:`set_ad_group_scope_map`'s step-up, for the seam. ``ended`` is as
        :func:`_set_ad_group_map_core` takes it."""
        groups = _canonical_group_dns([e.ad_group for e in body.entries])
        await service.set_ad_group_scope_map(
            [(g, e.channel) for g, e in zip(groups, body.entries, strict=True)],
            actor=identity.username,
            ended=ended,
        )
        return SimpleMessage(detail="ad-group scope map updated")

    # --- audit ---------------------------------------------------------------

    async def _read_audit(
        service: AuthService,
        identity: Identity,
        *,
        limit: int,
        actor: str | None = None,
        action: str | None = None,
        since: float | None = None,
        until: float | None = None,
        before_id: int | None = None,
        offset: int = 0,
    ) -> Sequence[Any]:
        """THE ONE READ OF THE TRAIL FOR A CALLER. ``GET /audit``, the console's ``/ui/audit`` and
        ``GET /audit/export`` all come through here, so none of them can skip the owner-ruled lock-row
        exclusion of 2026-09-28 (BACKLOG #1131; :mod:`messagefoundry.auth.audit_visibility`). It is
        keyed on ``identity``, which is why this takes one: a caller without ``users:manage`` gets
        the trail minus the lock rows, applied in SQL before ``limit`` and ``offset`` so a page is
        never short. ``before_id`` is the export's keyset cursor (vault BACKLOG #2776);
        ``offset`` is the numbered pager's position (BACKLOG #2438).

        Every filter value is passed as a keyword to the store, which binds it as a SQL parameter
        across all three backends (BACKLOG #170) -- never string-interpolated into the query.

        Each row's ``detail`` is the one ``identity`` may read (:func:`audit_detail_for`), so the
        channel lists and scope sources of the rows ``CHANNEL_LIST_ACTIONS`` names are withheld
        here, for every caller without ``users:manage``, on all three reads (vault BACKLOG #3748)."""
        rows = await service.store.list_audit(
            limit=limit,
            actor=actor,
            action=action,
            since=since,
            until=until,
            exclude=audit_exclusion_for(identity),
            before_id=before_id,
            offset=offset,
        )
        if not narrows_scope_rows_for(identity):
            return rows
        # A row of a CHANNEL_LIST_ACTIONS action is copied with its narrowed detail, whether or not
        # the narrowing changed it; every other row is returned as stored, uncopied.
        return [
            {**row, "detail": audit_detail_for(identity, row["action"], row["detail"])}
            if row["action"] in CHANNEL_LIST_ACTIONS
            else row
            for row in rows
        ]

    async def _count_audit(
        service: AuthService,
        identity: Identity,
        *,
        limit: int | None,
        actor: str | None,
        action: str | None,
        since: float | None,
        until: float | None,
        before_id: int | None,
    ) -> int:
        """How many rows :func:`_read_audit` would return for the same caller and arguments, under
        the same lock-row exclusion (BACKLOG #1131), counted in SQL rather than read. The export
        records it before it streams (vault BACKLOG #2776). ``limit=None`` is the uncapped total a
        pager states (BACKLOG #2438)."""
        return await service.store.count_audit(
            limit=limit,
            actor=actor,
            action=action,
            since=since,
            until=until,
            exclude=audit_exclusion_for(identity),
            before_id=before_id,
        )

    async def _audit_list(
        service: AuthService,
        identity: Identity,
        *,
        limit: int = 100,
        offset: int = 0,
        as_of: float | None = None,
        actor: str | None = None,
        action: str | None = None,
        since: float | None = None,
        until: float | None = None,
        client: str | None = None,
    ) -> AuditList:
        """Plain-default core shared by the HTTP route below and the webconsole seam wrapper.

        A channel-scoped caller is refused before any read (BACKLOG #4346):
        :func:`refuse_a_channel_scoped_reader`. ``client`` is the address for that refusal's row.

        The total is counted under the same exclusion as the page, so a reader without
        users:manage is told how many rows IT can page through, never how many the trail holds
        (BACKLOG #2438). Every page is pinned to rows at or before ``as_of``. A caller that names
        none gets the newest row's ``ts``, and passes that back. Without the pin, the grant row
        ``require(AUDIT_READ)`` writes before each read would push every row down one, so each
        page would repeat the last row of the one before it. The pin is a timestamp and never a
        row id: :mod:`messagefoundry.api.paging` says why an id would leak the lock rows."""

        await refuse_a_channel_scoped_reader(service.store, identity, Permission.AUDIT_READ, client)

        def bound(pin: float | None) -> float | None:
            # The pin is one more ``until``, so the tighter of the two applies.
            return pin if until is None else until if pin is None else min(pin, until)

        filters: dict[str, Any] = {"actor": actor, "action": action, "since": since}

        async def read(n: int, skip: int, pin: float | None) -> Sequence[Any]:
            return await _read_audit(
                service, identity, limit=n, offset=skip, until=bound(pin), **filters
            )

        async def count(pin: float | None) -> int:
            return await _count_audit(
                service, identity, limit=None, until=bound(pin), before_id=None, **filters
            )

        rows, total, as_of = await ts_pinned_page(
            as_of, limit=limit, offset=offset, read=read, count=count, ts_of=lambda r: r["ts"]
        )
        return AuditList(
            entries=[
                AuditEntry(
                    ts=r["ts"],
                    actor=r["actor"],
                    action=r["action"],
                    client=r["client"],
                    channel_id=r["channel_id"],
                    detail=r["detail"],
                )
                for r in rows
            ],
            total=total,
            limit=limit,
            offset=offset,
            as_of=as_of,
            # BACKLOG #2446: said by permission, never by whether a hidden row is in range.
            withheld=withholds_rows_from(identity),
        )

    @app.get("/audit", response_model=AuditList)
    async def list_audit(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require(Permission.AUDIT_READ)),
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0, le=PAGE_BIND_MAX),
        as_of: EpochSeconds | None = Query(
            None, description="the snapshot pin a previous page returned; omit it on the first page"
        ),
        actor: ActorFilter | None = Query(None),
        action: ActionFilter | None = Query(None),
        since: EpochSeconds | None = Query(
            None, description="inclusive lower bound on the epoch-float ts"
        ),
        until: EpochSeconds | None = Query(
            None, description="inclusive upper bound on the epoch-float ts"
        ),
    ) -> AuditList:
        return await _audit_list(
            service,
            identity,
            limit=limit,
            offset=offset,
            as_of=as_of,
            actor=actor,
            action=action,
            since=since,
            until=until,
            client=client_ip(request),
        )

    async def _audit_ui_list(
        *,
        service: AuthService,
        _: Identity,
        limit: int = 100,
        offset: int = 0,
        as_of: float | None = None,
    ) -> AuditList:
        # The webconsole /ui/audit page invokes this seam callable DIRECTLY (not through FastAPI), so its
        # defaults MUST be plain values — a route Query(...) sentinel must never reach the store bind
        # (BACKLOG #170 regression guard: 'type Query is not supported'). It pages the trail newest
        # first by ``offset`` under the ``as_of`` pin and returns the total the page states
        # (BACKLOG #2438). The filters are on GET /audit and the CSV is GET /audit/export.
        # AUDIT_READ is enforced by the webconsole route's own require_ui dependency, so this
        # wrapper carries no auth dependency of its own. The identity it is handed is the page's
        # caller, and it decides which rows that caller may read (BACKLOG #1131).
        return await _audit_list(service, _, limit=limit, offset=offset, as_of=as_of)

    @app.get("/audit/export")
    async def export_audit(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require(Permission.AUDIT_EXPORT)),
        format: str = Query("csv", pattern="^csv$"),
        limit: int = Query(AUDIT_EXPORT_DEFAULT_LIMIT, ge=1, le=AUDIT_EXPORT_MAX_LIMIT),
        actor: ActorFilter | None = Query(None),
        action: ActionFilter | None = Query(None),
        since: EpochSeconds | None = Query(
            None, description="inclusive lower bound on the epoch-float ts"
        ),
        until: EpochSeconds | None = Query(
            None, description="inclusive upper bound on the epoch-float ts"
        ),
        token: str | None = Depends(bearer_token_dependency),
    ) -> StreamingResponse:
        """Stream the filtered audit trail as a downloadable CSV report (BACKLOG #170), so a compliance
        officer can produce a scoped, offline audit report without a downstream SIEM.

        Same filters and the same parameterized store query as ``GET /audit``, gated by the dedicated
        ``audit:export`` permission. Only audit metadata is emitted — ``ts, actor, action,
        channel_id, client, detail`` — the exact columns ``GET /audit`` already returns; the audit writers store
        at least filter shapes, counts and ids in ``detail`` (never a raw message body), so no message
        body leaves on this path. The ``audit_log.detail`` row of docs/PHI.md says what else they
        store. The export itself is recorded as an ``audit.export`` event (who, which filter, how
        many rows).

        A caller without ``users:manage`` exports the trail without the lock rows, exactly as it reads
        it (BACKLOG #1131), and ``count`` is the number of rows the export sends it. The
        ``X-Audit-Withheld`` header and the ``audit.export`` row's ``withheld`` say whether that
        exclusion applied, by permission and never by the rows (BACKLOG #2446), so a filtered CSV
        does not read as the whole trail.

        The rows are read in pages of ``_AUDIT_EXPORT_PAGE``, newest first, each page keyed below the
        last ``id`` of the one before (vault BACKLOG #2776), so the process holds one page and not the
        whole result. The first page is read before the ``audit.export`` row is written, and every
        later page sits below it, so the export never contains its own row. ``count`` is counted in
        SQL over the same rows, from the first page's newest ``id`` down, and the stream stops at it.
        A first page that is short, or that already holds ``limit`` rows, is the whole result, so it
        is its own count and no count query runs.

        The later pages are read after the 200 status and the ``audit.export`` row, so a body that
        ends before ``count`` rows -- a store failure, a disconnect, a page that comes back short --
        cannot change either. The engine log records how many of ``count`` rows were sent.

        The caller is resolved again from ``token`` before each page is sent (BACKLOG #1154). A
        failed standing stops the stream. So does a caller who may now read fewer rows than the
        export started with, and one that is now channel-scoped (BACKLOG #4346). A stop records ``audit.export.stopped`` and raises
        :class:`ExportStopped`, which reaches the client as a failed download (BACKLOG #3907); see that class. The JSON route
        reads ``token`` from the bearer, and the console's ``/ui/audit/export`` passes its cookie
        session."""
        # A direct caller that passed no token hands on the Depends marker. Refuse it here, before
        # the audit.export row, so a wiring fault never reads as a revoked grant in the trail.
        if not isinstance(token, str):
            raise TypeError("export_audit needs the caller's session token")
        # BACKLOG #4346: a channel-scoped caller is refused before the first page and before the
        # audit.export row, so a refusal records no export.
        await refuse_a_channel_scoped_reader(
            service.store, identity, Permission.AUDIT_EXPORT, client_ip(request)
        )
        page_size = min(limit, _AUDIT_EXPORT_PAGE)

        async def _page(size: int, before_id: int | None) -> Sequence[Any]:
            return await _read_audit(
                service,
                identity,
                limit=size,
                actor=actor,
                action=action,
                since=since,
                until=until,
                before_id=before_id,
            )

        first = await _page(page_size, None)
        count = (
            len(first)
            if len(first) < page_size or page_size == limit
            else await _count_audit(
                service,
                identity,
                limit=limit,
                actor=actor,
                action=action,
                since=since,
                until=until,
                before_id=int(first[0]["id"]) + 1,
            )
        )
        withheld = withholds_rows_from(identity)
        # Record the export as its own audit event BEFORE streaming — the detail is metadata only (the
        # applied filter + row count), never a message body.
        await service.store.record_audit(
            "audit.export",
            actor=identity.username,
            detail=json.dumps(
                {
                    "format": "csv",
                    "count": count,
                    "withheld": withheld,
                    "filter": {
                        "actor": actor,
                        "action": action,
                        "since": since,
                        "until": until,
                        "limit": limit,
                    },
                }
            ),
            client=client_ip(request),
        )

        touch_every = service.session_idle_seconds / 4
        start_exclusion = audit_exclusion_for(identity)

        async def _stop_reason(touch: bool) -> str | None:
            """Why the export must stop before its next page, or ``None`` to send it. Asked per
            page rather than per row. A page is one store read and one chunk, so a change lands
            within one page. Per row would add a session lookup for each of up to 1,000,000 rows."""
            current = await recheck_standing(
                service, token, Permission.AUDIT_EXPORT, activity=touch
            )
            if current is None:
                return "standing_changed"
            # A caller that is now channel-scoped may not read the trail at all (BACKLOG #4346).
            # A scope edit ends the account's sessions, which the line above catches; this covers a
            # standing that resolves narrowed with its session still live.
            if current.allowed_channels is not None:
                return "channel_scoped"
            # The pages are read with the starting identity's exclusion. If the caller may now
            # read fewer rows, as after losing users:manage, the export stops. If it may read the
            # same rows or more, it goes on: the start already hid at least as much.
            exclusion = audit_exclusion_for(current)
            if exclusion is not None and exclusion != start_exclusion:
                return "scope_changed"
            return None

        async def _iter_csv() -> AsyncIterator[str]:
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["ts", "actor", "action", "channel_id", "client", "detail"])
            page, remaining = first, count
            stopped: str | None = None
            # A flowing download is the caller's own act, so it moves the idle clock at most every
            # quarter of the idle window, as the message export does. The clock starts now because
            # the gate has just moved it. A stall of about three quarters of the window can still
            # idle the session, and the next page's re-check then ends both.
            last_touch = time.monotonic()
            try:
                yield buf.getvalue()
                while page:
                    touch = time.monotonic() - last_touch >= touch_every
                    if touch:
                        last_touch = time.monotonic()
                    stopped = await _stop_reason(touch)
                    if stopped is not None:
                        # Counts only, never a row.
                        _log.warning(
                            "audit export by %s stopped after %d of %d rows: %s",
                            identity.username,
                            count - remaining,
                            count,
                            stopped,
                        )
                        await service.store.record_audit(
                            "audit.export.stopped",
                            actor=identity.username,
                            detail=json.dumps(
                                {
                                    "count": count,
                                    "streamed": count - remaining,
                                    "reason": stopped,
                                }
                            ),
                            client=client_ip(request),
                        )
                        raise ExportStopped(
                            f"audit export stopped after {count - remaining} of {count} rows"
                        )
                    # One chunk per page, not per row. Neutralize spreadsheet formula injection
                    # (CWE-1236) in every string cell before it reaches the CSV a compliance officer
                    # may open in Excel/Sheets.
                    buf.seek(0)
                    buf.truncate(0)
                    writer.writerows(
                        [
                            _csv_safe(c)
                            for c in (
                                r["ts"],
                                r["actor"],
                                r["action"],
                                r["channel_id"],
                                r["client"],
                                r["detail"],
                            )
                        ]
                        for r in page[:remaining]
                    )
                    yield buf.getvalue()
                    remaining -= len(page)
                    # A short page is the end of the trail; a full one may have more below it.
                    if remaining <= 0 or len(page) < page_size:
                        return
                    page = await _page(min(page_size, remaining), int(page[-1]["id"]))
            finally:
                # The 200 and the audit.export row are already out, so an early end -- an
                # exception, a cancel, a closed generator, a short page -- can only be logged. The
                # row count is metadata, never a body. A stop has logged its own line.
                if remaining > 0 and stopped is None:
                    _log.warning(
                        "audit export by %s ended early: %d of %d rows sent",
                        identity.username,
                        count - remaining,
                        count,
                    )

        return StreamingResponse(
            _iter_csv(),
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="audit-export.csv"',
                AUDIT_WITHHELD_HEADER: "true" if withheld else "false",
            },
        )

    # The /ui admin/account/audit pages moved to messagefoundry_webconsole (Option B, ADR 0065). Return
    # the engine-side AdminHandlers bundle of references to the nested JSON handlers above (+ the two
    # sync DTO projections); create_app injects it into mount_ui when serve_ui is on.
    return AdminHandlers(
        list_roles=list_roles,
        list_users=list_users,
        checked_user=_checked_user,
        list_custom_roles=list_custom_roles,
        create_user=create_user,
        update_user=update_user,
        set_user_roles=set_user_roles,
        set_channel_scope=set_channel_scope,
        refuse_own_channel_scope=_refuse_own_channel_scope,
        reset_user_password=reset_user_password,
        reset_user_mfa=reset_user_mfa,
        # ADR 0207: the issue core (the console passes via="ui") and the revoke route.
        issue_user_enrolment_code=_issue_enrolment_code_core,
        revoke_user_enrolment_code=revoke_user_enrolment_code,
        bind_user_federated_identity=bind_user_federated_identity,
        unbind_user_federated_identity=unbind_user_federated_identity,
        admin_revoke_user_sessions=admin_revoke_user_sessions,
        delete_user=delete_user,
        create_custom_role=create_custom_role,
        # BACKLOG #3401: the cores past the JSON routes' step-up. Each /ui route in front of one
        # takes the same conditional proof in its own gate.
        update_custom_role=_update_custom_role_core,
        delete_custom_role=_delete_custom_role_core,
        get_ad_group_map=get_ad_group_map,
        get_ad_group_scope_map=get_ad_group_scope_map,
        set_ad_group_map=_set_ad_group_map_core,
        set_ad_group_scope_map=_set_ad_group_scope_map_core,
        # ADR 0207: the core, given the console's cookie session, so the page can say whether the
        # account's first factor needs an enrolment code.
        my_mfa=_my_mfa_core,
        change_password=change_password,
        enroll_mfa=enroll_mfa,
        # BACKLOG #3393: the core past the JSON route's gate, given the console's cookie session.
        disable_my_mfa=_disable_my_mfa_core,
        list_audit=_audit_ui_list,
        export_audit=export_audit,
        my_security_events=my_security_events,
        user_summary_scoped=_console_user_summary,
        federated_identity_view=_federated_identity_view,
        current_user=_current_user,
    )
