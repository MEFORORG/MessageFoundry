# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""L4a admin surface (ADR 0065; #75 phase 4): user, role, and AD-group-mapping /ui pages + actions. Clients of the injected JSON handlers (called directly, re-asserting each gate via require_ui*)."""

from __future__ import annotations

import logging
import time
import traceback
from collections.abc import Awaitable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import ValidationError

from messagefoundry.api._ui_seam import UiDeps
from messagefoundry.api.auth_models import (
    AdGroupMap,
    AdGroupMapEntry,
    AdGroupScopeEntry,
    AdGroupScopeMap,
    ChannelScope,
    CustomRoleInfo,
    CustomRoleRequest,
    EnrolmentCodeResponse,
    ExpectedFederatedPair,
    FederatedIdentityRequest,
    FederatedIdentityView,
    MfaResetResponse,
    PasswordResetResponse,
    RolesUpdateRequest,
    UserCreatedResponse,
    UserCreateRequest,
    UserUpdateRequest,
)
from messagefoundry.api.security import (
    initial_credential_window_hours,
    is_account_read_refusal,
    pending_credential_deadline,
)
from messagefoundry.auth import Identity, Permission
from messagefoundry.auth.identity import ALL_CHANNELS
from messagefoundry.auth.permissions import CUSTOM_ROLE_FORBIDDEN_PERMISSIONS
from messagefoundry.auth.service import (
    FEDERATED_BINDING_CHANGED,
    STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_ISSUE,
    STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_REVOKE,
    STEP_UP_ACTION_ADMIN_FEDERATED_IDENTITY,
    STEP_UP_ACTION_ADMIN_RESET_MFA,
    STEP_UP_ACTION_ADMIN_RESET_PASSWORD,
    STEP_UP_ACTION_ADMIN_USER_UPDATE,
    STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS,
    AuthService,
)
from messagefoundry.controlchars import scrub_log_argument

from .. import pages
from .._auth import (
    assert_same_origin,
    clear_session_cookie,
    gate_ended_sessions,
    register_ui_action,
    require_ui,
    require_ui_step_up,
    require_ui_step_up_action,
    require_ui_step_up_when_own_sessions_end,
    session_token,
)
from .._service import _service
from ..pages._common import _seg
from ..pages.admin import (
    CONFIRM_MANUAL_SCOPE_FIELD,
    CONFIRM_MANUAL_SCOPE_VALUE,
    needs_manual_scope_confirm,
    ticked_scope_expected_source,
)
from ._common import _form_pairs

_log = logging.getLogger(__name__)

#: The text a re-render's page shows for a store refusal from one of its reads, the account or the
#: role list, which carries no status of its own (BACKLOG #5559 added item 7).
_READ_FAILED = "the account's page could not be read; try again"

register_ui_action(
    r"^/ui/users/new$",
    Permission.USERS_MANAGE,
    auto_retry=False,
    unlock=True,
    label="Open the create-user form",
)
# BACKLOG #1737: the user-detail page is the unlock continuation for the body-carrying
# POST /ui/users/{id}/update, whose JSON twin (PATCH /users/{id}) is bound to admin_user_update. The
# POST path itself can never be the continuation -- a body-carrying action is deliberately in neither
# allow-list -- so the grant has to be minted HERE, against the page the operator is 303'd back to.
#
# That page also hosts the /roles and /channel-scope forms, which stay window-gated, so a re-auth
# aimed at either of those mints an admin_user_update grant nothing consumes. Accepted: the grant is
# single-use, bound to that one action id, keyed on that one session's token hash, and expires on the
# same clock as the step-up window it replaces -- so the whole of its effect is that an operator who
# just re-proved their password may submit ONE profile update inside the window they re-proved for.
# The alternative, a narrower continuation, means a new confirm page for a form that already has one.
register_ui_action(
    r"^/ui/users/[^/?#]+$",
    Permission.USERS_MANAGE,
    auto_retry=False,
    unlock=True,
    action=STEP_UP_ACTION_ADMIN_USER_UPDATE,
    label="Open a user's account settings",
)
# BACKLOG #1148 (ASVS 7.5.1): the two RESET lanes are split out and TAGGED. Combined and untagged,
# /ui/reauth minted nothing for them, so the browser path -- the only operator surface that ships --
# kept riding the login-seeded window even after the JSON routes were bound. revoke-sessions and
# delete stay combined and untagged: they are out of 7.5.1's scope, which names attributes that
# affect AUTHENTICATION, and tagging them would be motion without a requirement behind it.
register_ui_action(
    r"^/ui/users/[^/?#]+/reset-password$",
    Permission.USERS_MANAGE,
    action=STEP_UP_ACTION_ADMIN_RESET_PASSWORD,
    label="Reset a user's password",
)
register_ui_action(
    r"^/ui/users/[^/?#]+/reset-mfa$",
    Permission.USERS_MANAGE,
    action=STEP_UP_ACTION_ADMIN_RESET_MFA,
    label="Reset a user's second factor",
)
# ADR 0207 section 4: each enrolment-code lane is action-bound and TAGGED, as the resets are, so
# /ui/reauth mints the one grant the POST that follows consumes.
register_ui_action(
    r"^/ui/users/[^/?#]+/enrolment-code$",
    Permission.USERS_MANAGE,
    action=STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_ISSUE,
    label="Issue a directory account's enrolment code",
)
register_ui_action(
    r"^/ui/users/[^/?#]+/enrolment-code/revoke$",
    Permission.USERS_MANAGE,
    action=STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_REVOKE,
    label="Revoke a directory account's enrolment code",
)
# Two entries rather than one alternation, so each names its own action on /ui/reauth (#2764).
register_ui_action(
    r"^/ui/users/[^/?#]+/revoke-sessions$",
    Permission.USERS_MANAGE,
    label="Sign out all of a user's sessions",
)
register_ui_action(r"^/ui/users/[^/?#]+/delete$", Permission.USERS_MANAGE, label="Delete a user")
# BACKLOG #5559: the confirmation the users list leads to before that delete, for an account whose
# record fails its seal. A GET continuation like the federated unlink confirmation, untagged like
# the delete it leads to.
register_ui_action(
    r"^/ui/users/[^/?#]+/delete-confirm$",
    Permission.USERS_MANAGE,
    auto_retry=False,
    unlock=True,
    label="Open a user's delete confirmation",
)
# BACKLOG #1143 / #295 (ADR 0184 slice B): the federated-identity screen. Its two POSTs are
# action-bound to admin_federated_identity, like their JSON twins, and NEITHER is registered: the link
# POST carries a body, and an unlink is never auto-re-POSTed across a re-auth. Each stale POST maps
# back to a GET page instead, the stepdown-confirm shape. Those two GET pages are the continuations,
# and each is TAGGED, so /ui/reauth mints the one grant the POST that follows consumes. A fresh
# login window opens the pages without minting one; the POST then bounces once through /ui/reauth
# and the operator submits again. That is the admin_user_update lane's cost, accepted there first.
register_ui_action(
    r"^/ui/users/[^/?#]+/federated-identity$",
    Permission.USERS_MANAGE,
    auto_retry=False,
    unlock=True,
    action=STEP_UP_ACTION_ADMIN_FEDERATED_IDENTITY,
    label="Manage a user's federated identity",
)
register_ui_action(
    r"^/ui/users/[^/?#]+/federated-identity/unlink-confirm$",
    Permission.USERS_MANAGE,
    auto_retry=False,
    unlock=True,
    action=STEP_UP_ACTION_ADMIN_FEDERATED_IDENTITY,
    label="Open the federated identity unlink confirmation",
)

register_ui_action(
    r"^/ui/roles/new$",
    Permission.USERS_MANAGE,
    auto_retry=False,
    unlock=True,
    label="Open the create-role form",
)
# BACKLOG #3401 (ASVS 7.5.2): the three continuations of the four group-wide saves are TAGGED, so a
# re-auth toward one mints the save_ends_own_sessions grant a save that ends the caller's own
# sessions spends. A save that ends none of them takes the window and leaves that grant unspent:
# single-use, bound to this one action and session, and expiring on the window's clock, the cost
# the admin_user_update entry above accepts.
register_ui_action(
    r"^/ui/roles/[^/?#]+/edit$",
    Permission.USERS_MANAGE,
    auto_retry=False,
    unlock=True,
    action=STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS,
    label="Edit a role",
)
register_ui_action(
    r"^/ui/roles/custom/[^/?#]+/delete$",
    Permission.USERS_MANAGE,
    action=STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS,
    label="Delete a custom role",
)
register_ui_action(
    r"^/ui/ad-groups$",
    Permission.USERS_MANAGE,
    auto_retry=False,
    unlock=True,
    action=STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS,
    label="Open the AD group mappings",
)


async def _role_holders(request: Request, auth: AuthService) -> frozenset[str]:
    """Whose sessions an edit or delete of the path's custom role ends (BACKLOG #3401)."""
    return await auth.sessions_ended_by_custom_role_save(request.path_params["role_id"])


async def _directory_accounts(_request: Request, auth: AuthService) -> frozenset[str]:
    """Whose sessions a save of either AD group map ends (BACKLOG #3401)."""
    return await auth.sessions_ended_by_ad_map_save()


async def _after_group_save(request: Request, service: AuthService, to: str) -> Response:
    """Where a group-wide save sends the browser: ``to``, or the sign-in page when the save ended
    the caller's own session (BACKLOG #3401).

    The session is read again rather than predicted, so the landing follows what the revoke did.
    The cookie is cleared, with Clear-Site-Data, as on every other landing after a session ends."""
    if await service.identity_for_token(session_token(request), activity=False) is not None:
        return RedirectResponse(to, status_code=303)
    resp = RedirectResponse("/ui/login?e=own_sessions_ended", status_code=303)
    clear_session_cookie(resp, request)
    return resp


def _refusal_status(exc: Exception) -> int:
    """The status a user form page answers with when the JSON handler refused (BACKLOG #2359). A
    server-side status passes through: the 503 these routes raise means no generated credential
    cleared the site's own policy (ADR 0197 Amendment A), a setting the administrator cannot fix by
    editing the form. So does a 423, a record its checked read refused (BACKLOG #5559 added item
    7), which no edit of the form repairs either. Every other refusal is about the request, and
    keeps the console's 400."""
    if isinstance(exc, HTTPException) and (
        exc.status_code >= status.HTTP_500_INTERNAL_SERVER_ERROR
        or exc.status_code == status.HTTP_423_LOCKED
    ):
        return exc.status_code
    return status.HTTP_400_BAD_REQUEST


def _refused_page(
    user_id: str,
    read: HTTPException,
    *,
    action_error: str | None = None,
    action_status: int = status.HTTP_400_BAD_REQUEST,
    reason: str | None = None,
) -> HTMLResponse:
    """A console page in place of a user page whose checked read of the account was refused other
    than with a 404 (BACKLOG #5559 added items 4 and 7), so a browser gets HTML, not a JSON body.

    With no ``action_error`` it answers the read's own status and headers, a 503's
    ``Retry-After`` included. With one, the page was being re-rendered for an action the handler
    refused, and that refusal stays the answer, with its own status: the read only failed to show
    the account beside it, so a 423 or a 503 from the read does not replace it. The read's
    headers are then left off, since they describe the read, not the refusal answered, unless
    the two refused with the same text and status, which is then shown once. The page says the
    account's page and its form are not shown, since the action's text can point at them.
    ``reason`` is what the log says the read did, for a read that answered no status."""
    refusal = str(read.detail)
    if action_error is None:
        code = read.status_code
    else:
        code = action_status
        _log.warning(
            "the page for a refused action on account %s was not shown: its read %s; "
            "the action's own refusal is answered",
            scrub_log_argument(user_id),
            reason or f"answered {read.status_code}",
        )
    same = action_error is None or (action_error == refusal and code == read.status_code)
    return HTMLResponse(
        pages.user_refused_page(
            user_id, refusal, action_error=None if action_error == refusal else action_error
        ),
        status_code=code,
        headers=dict(read.headers or {}) if same else None,
    )


async def _read_or_refused[T](
    read: Awaitable[T],
    user_id: str,
    *,
    action_error: str | None = None,
    action_status: int = status.HTTP_400_BAD_REQUEST,
) -> T | HTMLResponse:
    """``read``'s result, or the page :func:`_refused_page` answers in its place. The one statement
    of how a user page answers a refused checked read (BACKLOG #5559 added items 4 and 7): a 404
    is raised as before; any other ``HTTPException`` is a page. A store refusal
    (:func:`~messagefoundry.api.security.is_account_read_refusal`) is a page only on a re-render
    for a refused action, whose refusal it would otherwise replace with a 500; on a plain page it
    is raised as before."""
    try:
        return await read
    except HTTPException as exc:
        if exc.status_code == status.HTTP_404_NOT_FOUND:
            raise
        return _refused_page(user_id, exc, action_error=action_error, action_status=action_status)
    except Exception as exc:
        if action_error is None or not is_account_read_refusal(exc):
            raise
        # The read answered no status; only its text is shown, beside the action's own status.
        return _refused_page(
            user_id,
            HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, _READ_FAILED),
            action_error=action_error,
            action_status=action_status,
            reason=f"failed ({type(exc).__name__})",
        )


def _username_rule_reason(exc: ValidationError) -> str | None:
    """The new-username rule's reason from a ``UserCreateRequest`` refusal, or ``None`` when the
    rule did not refuse the name (BACKLOG #5520 items 7 and 16). The rule raises a ``ValueError``
    whose text is fixed and never echoes the value; any other error on the field, such as the
    length cap, which refuses before the rule runs, gives ``None``."""
    for error in exc.errors(include_url=False, include_input=False):
        cause = error.get("ctx", {}).get("error")
        if error["loc"] == ("username",) and isinstance(cause, ValueError):
            return str(cause)
    return None


def _group_keys(pairs: list[tuple[str, str]]) -> list[str]:
    """The form's AD group values, trimmed of a space, a tab and a line break only.

    The engine route trims the same set and refuses a key that still starts or ends with other
    white space (BACKLOG #3222). A bare ``strip()`` here took a no-break space too, so the console
    stored a key the API would have refused."""
    return [v.strip(" \t\r\n") for k, v in pairs if k == "ad_group"]


def _frames(exc: BaseException) -> str:
    """Where ``exc`` was raised from, its own frames then each ``__cause__``'s, as code-object
    names and line numbers alone, outermost call first. ``walk_tb`` reads no source line, so no
    file is opened on the event loop, and nothing of the exception's message is included
    (BACKLOG #5559)."""
    chain: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        chain.append(
            " -> ".join(
                f"{frame.f_code.co_qualname}:{lineno}"
                for frame, lineno in traceback.walk_tb(current.__traceback__)
            )
            or "(no frames)"
        )
        current = current.__cause__
    return " | caused by ".join(chain)


def _fallback_refused(user_id: str, reason: str, exc: BaseException) -> None:
    """The log lines ``_shown_name`` writes for a refused read; its docstring says which."""
    _log.warning(
        "the name of account %s for a page after a landed action was not shown: its checked "
        "read %s; the page names the account by id",
        scrub_log_argument(user_id),
        reason,
    )
    if _log.isEnabledFor(logging.DEBUG):
        _log.debug(
            "the checked read of account %s raised from (message withheld): %s",
            scrub_log_argument(user_id),
            _frames(exc),
        )


def register(app: FastAPI, deps: UiDeps) -> None:
    """L4a admin surface (ADR 0065; #75 phase 4): user, role, and AD-group-mapping /ui pages + actions. Clients of the injected JSON handlers (called directly, re-asserting each gate via require_ui*)."""
    admin = deps.admin

    # Custom roles may grant any catalog permission EXCEPT the carved-out escalation primitives
    # (ADR 0045 D1) — don't offer what the service will refuse.
    _role_catalog = sorted(
        p.value for p in Permission if p not in CUSTOM_ROLE_FORBIDDEN_PERMISSIONS
    )

    async def _checked(user_id: str, service: AuthService) -> Any:
        """The account ``user_id`` names, read by the JSON plane's own checked read
        (``AdminHandlers.checked_user``; its docstring says what it refuses), never a store row
        nobody checked, which a page would show with its forged grants (BACKLOG #5559)."""
        return await admin.checked_user(service=service, user_id=user_id)

    async def _shown_name(user_id: str, service: AuthService) -> str:
        """The username a page shows after an action already landed, read as :func:`_checked`
        reads it (BACKLOG #5559). This docstring states the fallback's rule; the console
        CHANGELOG and docs/SECURITY.md point here.

        The action's one-time output was already issued and is shown nowhere else, so no
        ``Exception`` from a read made only to label it replaces the page that hands it over: the
        page names the account by its id. A refusal, ``HTTPException`` or an exception
        ``is_account_read_refusal`` reads as one, logs a WARNING naming the account and the
        status or the exception's type, then a DEBUG line with the traceback's frames. Any other
        exception, a defect that function names included, logs one ERROR naming the account,
        the exception's type and the frames. Frames are code-object names and line numbers alone,
        read without opening a source file, and no line carries the exception's message, which
        can hold the record's values (docs/PHI.md). None of these lines is rate-limited."""
        try:
            user = await _checked(user_id, service)
        except HTTPException as exc:
            # 404 gone since the action, 423 a record refused for its seal, 503 a Vault Outage.
            _fallback_refused(user_id, f"answered {exc.status_code}", exc)
        except Exception as exc:
            # Broad on purpose: the credential was issued, and the docstring says why.
            if is_account_read_refusal(exc):
                _fallback_refused(user_id, f"failed ({type(exc).__name__})", exc)
            elif _log.isEnabledFor(logging.ERROR):
                _log.error(
                    "the name of account %s for a page after a landed action was not shown: its "
                    "checked read raised a defect (%s, message withheld) from %s; the page names "
                    "the account by id",
                    scrub_log_argument(user_id),
                    type(exc).__name__,
                    _frames(exc),
                )
        else:
            return str(user.username)
        return user_id

    async def _user_detail(
        user_id: str,
        service: AuthService,
        identity: Identity,
        *,
        error: str | None = None,
        status_code: int = 200,
        scope_draft: list[str] | None = None,
        checked: Any = None,
    ) -> HTMLResponse:
        # ``checked``: a record this request already read through :func:`_checked` and has not
        # changed since, so a refusal decided from it does not read the account a second time.
        if checked is not None:
            user = checked
        else:
            read = await _read_or_refused(
                _checked(user_id, service), user_id, action_error=error, action_status=status_code
            )
            if isinstance(read, HTMLResponse):
                return read
            user = read
        # The role list is a store read too: on a re-render its refusal must not replace the
        # action's own with a 500 either (BACKLOG #5559 added item 7).
        all_roles = await _read_or_refused(
            admin.list_roles(service=service, _=identity),
            user_id,
            action_error=error,
            action_status=status_code,
        )
        if isinstance(all_roles, HTMLResponse):
            return all_roles
        return HTMLResponse(
            pages.user_detail_page(
                # BACKLOG #1141: a must-change account's page states when its credential dies.
                admin.user_summary_scoped(
                    user,
                    # BACKLOG #5559: None takes the role rows the record's seal covered.
                    None,
                    credential_expires_at=pending_credential_deadline(service, user),
                    # BACKLOG #1131 (ASVS 6.1.1): this page is users:manage, so it shows the locks.
                    lock_state_at=time.time(),
                    # And the channel scope, which the summary withholds unless asked (vault
                    # BACKLOG #3748 item 5).
                    show_scope=True,
                ),
                all_roles,
                error=error,
                # BACKLOG #3393: by the stored id, as the self-target guard decides (#3259).
                is_self=user.id == identity.user_id,
                # BACKLOG #1143 (ADR 0184 slice B): the page states the federated link.
                federated=admin.federated_identity_view(user, service),
                scope_draft=scope_draft,
            ),
            status_code=status_code,
        )

    # --- users: pages ---------------------------------------------------

    @app.get("/ui/users", response_class=HTMLResponse)
    async def ui_users(
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui(Permission.USERS_READ)),
    ) -> HTMLResponse:
        users = await admin.list_users(service=service, identity=identity)
        # Each summary says whether its scope was withheld from this caller (BACKLOG #3189). The
        # delete a failing row offers is shown only to a caller its route would let through
        # (BACKLOG #5559), as the cluster page gates its controls.
        return HTMLResponse(
            pages.users_page(users, can_delete=identity.has(Permission.USERS_MANAGE))
        )

    # Declared BEFORE /ui/users/{user_id} so the literal segment wins the route match.
    @app.get("/ui/users/new", response_class=HTMLResponse)
    async def ui_user_new(
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
    ) -> HTMLResponse:
        roles = await admin.list_roles(service=service, _=identity)
        return HTMLResponse(
            pages.user_new_page(
                roles, credential_window_hours=initial_credential_window_hours(service)
            )
        )

    @app.get("/ui/users/{user_id}", response_class=HTMLResponse)
    async def ui_user_detail(
        user_id: str,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
    ) -> HTMLResponse:
        return await _user_detail(user_id, service, identity)

    # --- users: actions ---------------------------------------------------

    @app.post("/ui/users")
    async def ui_user_create(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up(Permission.USERS_MANAGE, reauth_next=lambda _r: "/ui/users/new")
        ),
    ) -> Response:
        assert_same_origin(request)
        pairs = await _form_pairs(request)
        form = dict(pairs)
        roles = [v for k, v in pairs if k == "roles"]
        try:
            body = UserCreateRequest(
                username=form.get("username", "").strip(),
                display_name=form.get("display_name", "").strip() or None,
                # BACKLOG #2018: required, so a blank is passed through for the service to refuse
                # with a message the form can show, rather than as None.
                email=form.get("email", "").strip(),
                roles=roles,
            )
            # Annotated so the seam discovery seeds the DTO this route reads a field off, for the
            # reason the password-reset route below gives.
            created: UserCreatedResponse = await admin.create_user(
                body=body, request=request, service=service, identity=identity
            )
        except (ValidationError, HTTPException) as exc:
            detail = "invalid input" if isinstance(exc, ValidationError) else str(exc.detail)
            if isinstance(exc, ValidationError):
                # BACKLOG #5520 items 7 and 16: the username rule's reason is fixed text that never
                # echoes the value, so the form can say why; any other field keeps "invalid input".
                # Read from the model's own refusal rather than by running the rule again, so a name
                # the length cap refused is never run through the rule.
                detail = _username_rule_reason(exc) or detail
            all_roles = await admin.list_roles(service=service, _=identity)
            return HTMLResponse(
                pages.user_new_page(
                    all_roles,
                    error=detail,
                    username=form.get("username", "").strip(),
                    display_name=form.get("display_name", "").strip(),
                    email=form.get("email", "").strip(),
                    checked=roles,
                    credential_window_hours=initial_credential_window_hours(service),
                ),
                status_code=_refusal_status(exc),
            )
        # ADR 0197 Amendment A, AC-A2: the engine-generated credential is rendered ONCE, for
        # out-of-band delivery, with its deadline -- never logged or stored.
        return HTMLResponse(
            pages.temp_password_page(
                created.username,
                created.temp_password,
                created.credential_expires_at,
                heading="Account created",
            )
        )

    @app.post("/ui/users/{user_id}/update")
    async def ui_user_update(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        # BACKLOG #1737 (ASVS 7.5.1): action-bound, matching the JSON twin PATCH /users/{id}. This
        # lane sets display name, email and the DISABLED flag -- the attributes a security notice is
        # delivered to, and the switch that locks an account out -- so a login-seeded window must not
        # reach it through the console while the JSON plane refuses the same request (both planes
        # admit that window under [auth].require_action_step_up = false; docs/CONFIGURATION.md,
        # that row). Enforced HERE:
        # the JSON dependency does not run on this path (the handler FUNCTION is called via the seam).
        identity: Identity = Depends(
            require_ui_step_up_action(
                STEP_UP_ACTION_ADMIN_USER_UPDATE,
                Permission.USERS_MANAGE,
                reauth_next=lambda r: r.url.path.removesuffix("/update"),
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        form = dict(await _form_pairs(request))
        # BACKLOG #1139, ADR 0182 Amendment A. The notification address is sent only when the
        # administrator changed it from the value the page showed (`notify_email_shown`). Comparing
        # against the stored value instead would let a stale page revert another administrator's
        # move. A form with no shown value predates the field and sends a typed value as is.
        typed_notify = form.get("notify_email", "").strip()
        shown_notify = form.get("notify_email_shown")
        notify_changed = (
            typed_notify != shown_notify.strip() if shown_notify is not None else bool(typed_notify)
        )
        if notify_changed and not typed_notify:
            # The JSON twin refuses an explicit null for the same reason: it cannot be cleared.
            return await _user_detail(
                user_id,
                service,
                identity,
                error="the notification address can be changed but not cleared",
                status_code=400,
            )
        try:
            # An HTML form always posts the full profile picture, so every field is set explicitly
            # ("" clears to None; an absent checkbox means enabled) — the PATCH partial semantics of
            # the JSON handler don't apply to a form submit. The notification address is the
            # exception above.
            fields: dict[str, object] = {
                "display_name": form.get("display_name", "").strip() or None,
                "email": form.get("email", "").strip() or None,
                "disabled": "disabled" in form,
            }
            if notify_changed:
                fields["notify_email"] = typed_notify
            body = UserUpdateRequest.model_validate(fields)
            await admin.update_user(
                user_id, body=body, request=request, service=service, identity=identity
            )
        except (ValidationError, HTTPException) as exc:
            if isinstance(exc, HTTPException) and exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            # A 423 (BACKLOG #5520) needs no case of its own: it keeps its status, and the detail
            # page's checked read (BACKLOG #5559) answers it as a page.
            detail = "invalid input" if isinstance(exc, ValidationError) else str(exc.detail)
            return await _user_detail(
                user_id, service, identity, error=detail, status_code=_refusal_status(exc)
            )
        return RedirectResponse(f"/ui/users/{user_id}", status_code=303)

    @app.post("/ui/users/{user_id}/roles")
    async def ui_user_roles(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up(
                Permission.USERS_MANAGE,
                reauth_next=lambda r: r.url.path.removesuffix("/roles"),
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        pairs = await _form_pairs(request)
        roles = [v for k, v in pairs if k == "roles"]
        try:
            body = RolesUpdateRequest(roles=roles)
            await admin.set_user_roles(
                user_id, body=body, request=request, service=service, identity=identity
            )
        except (ValidationError, HTTPException) as exc:
            if isinstance(exc, HTTPException) and exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            detail = "invalid input" if isinstance(exc, ValidationError) else str(exc.detail)
            return await _user_detail(
                user_id, service, identity, error=detail, status_code=_refusal_status(exc)
            )
        return RedirectResponse(f"/ui/users/{user_id}", status_code=303)

    @app.post("/ui/users/{user_id}/channel-scope")
    async def ui_user_channel_scope(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up(
                Permission.USERS_MANAGE,
                reauth_next=lambda r: r.url.path.removesuffix("/channel-scope"),
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        # BACKLOG #3393: before anything else, the account read included; the guard's docstring
        # says why. It reads the row only to compare ids, as its JSON twin does.
        try:
            # By keyword: the seam digest records the field's name, not its parameters.
            await admin.refuse_own_channel_scope(
                request=request, service=service, identity=identity, user_id=user_id
            )
        except HTTPException as exc:
            return await _user_detail(
                user_id, service, identity, error=str(exc.detail), status_code=exc.status_code
            )
        # Checked (BACKLOG #5559): a missing account is the 404 every path here answered, and a
        # record that fails its seal is refused before anything is decided from it. The
        # directory-scope check below reuses it. A refusal other than the 404 answers as a page.
        read = await _read_or_refused(_checked(user_id, service), user_id)
        if isinstance(read, HTMLResponse):
            return read
        user = read
        form = dict(await _form_pairs(request))
        names = [ln.strip() for ln in form.get("channels", "").splitlines() if ln.strip()]
        # The tri-state scope_mode keeps deny-all distinguishable from all-channels — an empty
        # textarea alone must never widen a stored deny-all scope (review PR2-M3). Absent (a
        # pre-tri-state cached form) defaults to "list"; any OTHER value is a hand-crafted post —
        # refused rather than guessed (deny-by-default).
        #
        # BACKLOG #2099: every refusal below re-renders the form, and where it can, it passes the
        # scope the post asked for as `scope_draft`, so a refused save does not throw the edits
        # away. The draft is display only: nothing stores it, and the resubmit is a fresh post that
        # runs every check again. The page works the selected mode out FROM the draft, so a refusal
        # whose draft would read as a different mode falls back to the stored scope instead. Those
        # fallbacks are named at each one.
        mode = form.get("scope_mode", "list")
        if mode not in ("all", "list", "none"):
            # No draft: a mode the form does not offer has no option to select, and the stored
            # scope is the only honest thing to show for a hand-crafted post.
            return await _user_detail(
                user_id,
                service,
                identity,
                error="unknown scope mode",
                status_code=400,
                checked=user,
            )
        if mode == "list" and not names:
            # No draft: there are no names to keep, and an empty draft would render as the
            # deny-all mode, which this post did not choose. The stored scope is shown instead.
            return await _user_detail(
                user_id,
                service,
                identity,
                error=(
                    "list at least one connection, or choose the all-channels / "
                    "no-channels scope instead"
                ),
                status_code=400,
                checked=user,
            )
        # The token never rides in through the textarea. `set_channel_scope` stores the list as
        # typed, but `auth.service._allowed_channels` returns None -- every channel -- for any
        # stored list the token appears in, so "only these connections" with `*` in the box would
        # grant the whole estate while the form said otherwise, and the saved list would still read
        # as a narrow one. Measured: ["*", "IB_A"] resolves to None. That is the
        # read-one-thing-do-another shape the tri-state mode exists to prevent (review PR2-M3), and
        # the all-channels mode is right there for an operator who means it. Refused HERE and not in
        # the request model, because the model serves the JSON route too, and there a list holding
        # the token is the only spelling of that grant and means exactly what it says.
        if mode == "list" and ALL_CHANNELS in names:
            # The draft keeps the other names and drops the token. With the token in it, the page
            # would select all-channels, which is the widening this refusal exists to stop. A list
            # holding nothing but the token has no draft left, so the stored scope is shown.
            kept = [n for n in names if n != ALL_CHANNELS]
            return await _user_detail(
                user_id,
                service,
                identity,
                error=(
                    f"{ALL_CHANNELS!r} is the all-channels grant, not a connection name -- "
                    "choose the all-channels scope instead of listing it"
                ),
                status_code=400,
                scope_draft=kept or None,
                checked=user,
            )
        # BACKLOG #1152: all-channels is now the explicit ALL_CHANNELS grant, not a null scope. Null
        # and [] both deny, so posting null for "all" would have silently inverted this form.
        channels = [ALL_CHANNELS] if mode == "all" else ([] if mode == "none" else names)
        # BACKLOG #1958: saving a directory scope makes it manual, and the login sync never withdraws
        # a manual scope. The page warns and asks for a tick; this refuses a post without one, which
        # also catches a page rendered before an earlier sign-in made the scope the directory's.
        # BACKLOG #2098: the tick becomes `expected_source`, and the handler's write is a
        # compare-and-set on the source, so a sign-in landing between this read and the write is a
        # 409 caught below rather than an overwrite.
        #
        # Read through the summary, not the record: the console never reads a UserRecord attribute
        # itself, so the seam snapshot covers the field. The role list is not read. The record is
        # the one read after the guard.
        summary = admin.user_summary_scoped(user, [], show_scope=True)
        ticked = form.get(CONFIRM_MANUAL_SCOPE_FIELD) == CONFIRM_MANUAL_SCOPE_VALUE
        if not ticked and needs_manual_scope_confirm(summary):
            return await _user_detail(
                user_id,
                service,
                identity,
                error=(
                    "the directory owns this scope -- tick the box to confirm that "
                    "saving it here makes it manual. Your edits are below and are not "
                    "saved yet."
                ),
                status_code=400,
                scope_draft=channels,
                checked=user,
            )
        try:
            body = ChannelScope(
                channels=channels,
                expected_source=ticked_scope_expected_source(summary) if ticked else None,
            )
            await admin.set_channel_scope(
                user_id, body=body, request=request, service=service, identity=identity
            )
        except (ValidationError, HTTPException) as exc:
            if isinstance(exc, HTTPException) and exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            detail = "invalid input" if isinstance(exc, ValidationError) else str(exc.detail)
            if isinstance(exc, HTTPException) and exc.status_code == status.HTTP_409_CONFLICT:
                # The JSON wording names a request field the form does not have.
                detail = (
                    "who owns this scope changed while you were saving it, usually through a "
                    "directory sign-in -- check it and save again. Your edits are below and are "
                    "not saved yet."
                )
            # The tick check runs before the model, so a ticked resubmit can still fail here on a
            # bad connection name. Keeping the draft stops the edits being lost one step later.
            return await _user_detail(
                user_id,
                service,
                identity,
                error=detail,
                status_code=_refusal_status(exc),
                scope_draft=channels,
            )
        return RedirectResponse(f"/ui/users/{user_id}", status_code=303)

    @app.post("/ui/users/{user_id}/reset-password")
    async def ui_user_reset_password(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        # BACKLOG #1148: action-bound, and it must be enforced HERE. The JSON dependency does not
        # run on this path -- the handler FUNCTION is called through the seam below, not the route.
        identity: Identity = Depends(
            require_ui_step_up_action(STEP_UP_ACTION_ADMIN_RESET_PASSWORD, Permission.USERS_MANAGE)
        ),
    ) -> Response:
        assert_same_origin(request)
        try:
            # Annotated, and PasswordResetResponse imported for it, so the seam discovery SEEDS this
            # DTO: handler RETURN types are not otherwise reached (only import statements are), and
            # this route reads a field off one. Without the annotation a console built against a
            # newer engine would read `expires_at` off an older one and raise AttributeError at
            # reset time — the exact skew SUPPORTED_ENGINE_SEAMS exists to refuse loudly at startup.
            result: PasswordResetResponse = await admin.reset_user_password(
                user_id, request=request, service=service, identity=identity
            )
        except HTTPException as exc:
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            return await _user_detail(
                user_id, service, identity, error=str(exc.detail), status_code=_refusal_status(exc)
            )
        username = await _shown_name(user_id, service)
        # The one-time credential is rendered ONCE for out-of-band delivery — never logged/stored.
        # BACKLOG #1141 (ASVS 6.4.5): its deadline rides along on the same page, read off the same
        # response, so the administrator who conveys the credential can convey when it dies.
        return HTMLResponse(
            pages.temp_password_page(username, result.temp_password, result.expires_at)
        )

    @app.post("/ui/users/{user_id}/reset-mfa")
    async def ui_user_reset_mfa(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        # BACKLOG #1148: the browser twin of the lane that clears TOTP, every recovery code and
        # every passkey. require_ui_step_up_ACTION keeps the MFA gate, like its JSON counterpart.
        identity: Identity = Depends(
            require_ui_step_up_action(STEP_UP_ACTION_ADMIN_RESET_MFA, Permission.USERS_MANAGE)
        ),
    ) -> Response:
        assert_same_origin(request)
        try:
            reset: MfaResetResponse = await admin.reset_user_mfa(
                user_id, request=request, service=service, identity=identity
            )
        except HTTPException as exc:
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            return await _user_detail(
                user_id, service, identity, error=str(exc.detail), status_code=_refusal_status(exc)
            )
        if reset.enrolment_code is not None and reset.enrolment_code_expires_at is not None:
            # ADR 0207 section 5: an enabled directory account's reset issued an enrolment code
            # for its next first factor. Rendered ONCE, like the generated credential below.
            return HTMLResponse(
                pages.enrolment_code_page(
                    await _shown_name(user_id, service),
                    reset.enrolment_code,
                    reset.enrolment_code_expires_at,
                    heading="Authenticator reset",
                )
            )
        if reset.temp_password is None:
            return RedirectResponse(f"/ui/users/{user_id}", status_code=303)
        # ADR 0197 Amendment A, AC-A4: a local account's factor reset also issued a generated
        # credential. Rendered ONCE, like the password reset's.
        return HTMLResponse(
            pages.temp_password_page(
                await _shown_name(user_id, service),
                reset.temp_password,
                reset.expires_at,
                heading="Authenticator reset",
            )
        )

    # --- users: a directory account's enrolment code (ADR 0207 section 4) -------------------------
    #
    # Both call the JSON handlers by reference, so the refusals and the self-exclusion are the API's
    # own; each re-asserts the JSON route's action-bound gate, which a direct call skips.

    @app.post("/ui/users/{user_id}/enrolment-code")
    async def ui_user_issue_enrolment_code(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up_action(
                STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_ISSUE, Permission.USERS_MANAGE
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        try:
            issued: EnrolmentCodeResponse = await admin.issue_user_enrolment_code(
                request=request, service=service, identity=identity, user_id=user_id, via="ui"
            )
        except HTTPException as exc:
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            return await _user_detail(
                user_id, service, identity, error=str(exc.detail), status_code=_refusal_status(exc)
            )
        # Rendered ONCE for the handover; the engine keeps only the digest.
        return HTMLResponse(
            pages.enrolment_code_page(
                await _shown_name(user_id, service),
                issued.code,
                issued.expires_at,
                replaced=issued.replaced,
            )
        )

    @app.post("/ui/users/{user_id}/enrolment-code/revoke")
    async def ui_user_revoke_enrolment_code(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up_action(
                STEP_UP_ACTION_ADMIN_ENROLMENT_CODE_REVOKE, Permission.USERS_MANAGE
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        try:
            await admin.revoke_user_enrolment_code(
                user_id, request=request, service=service, identity=identity
            )
        except HTTPException as exc:
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            return await _user_detail(
                user_id, service, identity, error=str(exc.detail), status_code=_refusal_status(exc)
            )
        return RedirectResponse(f"/ui/users/{user_id}", status_code=303)

    # --- users: federated identity (BACKLOG #1143 / #295, ADR 0184 slice B) -----------------------
    #
    # The console's half of the only path that creates a federated binding. Both POSTs call the JSON
    # handlers BY REFERENCE, so the service checks, the self-exclusion and the refusal mapping are
    # the API's own. What a direct call SKIPS is the handler's require_step_up_action Depends, so
    # each POST re-asserts it here with the same action. That dependency is the gate; the pages in
    # front of it only decide what an operator is offered.
    #
    # The single-use grant is spent by the dependency, before the body is read. So a refused POST
    # costs its grant, and trying again goes through /ui/reauth first. The JSON twin behaves the
    # same, and the page says so beside the form.

    async def _federated_view(
        user_id: str,
        service: AuthService,
        *,
        error: str | None = None,
        status_code: int = status.HTTP_400_BAD_REQUEST,
    ) -> FederatedIdentityView | HTMLResponse:
        # Only the read is wrapped: a defect in the projection below stays a defect, never a
        # refused read's page (BACKLOG #5559 added items 4 and 7).
        user = await _read_or_refused(
            _checked(user_id, service), user_id, action_error=error, action_status=status_code
        )
        if isinstance(user, HTMLResponse):
            return user
        view: FederatedIdentityView = admin.federated_identity_view(user, service)
        return view

    async def _federated_screen(
        user_id: str,
        service: AuthService,
        identity: Identity,
        *,
        notice: str = "",
        error: str | None = None,
        subject: str = "",
        status_code: int = 200,
    ) -> HTMLResponse:
        view = await _federated_view(user_id, service, error=error, status_code=status_code)
        if isinstance(view, HTMLResponse):
            return view
        return HTMLResponse(
            pages.federated_identity_page(
                view,
                is_self=view.user_id == identity.user_id,
                notice=notice,
                error=error,
                subject=subject,
            ),
            status_code=status_code,
        )

    def _shown_pair(form: dict[str, str]) -> ExpectedFederatedPair | None:
        """The pair the operator's page showed, as the expected pair the engine checks.

        A link or unlink acts on the stored binding, and a page opened before another
        administrator changed it would otherwise replace or remove a binding its operator never
        saw. The engine refuses that itself, comparing this pair under the clear's own row lock
        (BACKLOG #2026), so no separate read happens here. The page renders an unset half as an
        empty field, and an empty issuer or subject can never be stored, so empty means ``None``.
        ``None`` for a POST missing either field or carrying an oversized one; it is refused as
        stale, because there is no pair to check it against."""
        issuer, subject = form.get("shown_issuer"), form.get("shown_subject")
        if issuer is None or subject is None:
            return None
        try:
            return ExpectedFederatedPair(
                expected_issuer=issuer or None, expected_subject=subject or None
            )
        except ValidationError:
            return None

    def _is_changed(exc: HTTPException) -> bool:
        return exc.status_code == status.HTTP_409_CONFLICT and str(exc.detail).startswith(
            FEDERATED_BINDING_CHANGED
        )

    # The dependency already spent this POST's single-use grant, so a retry bounces through
    # /ui/reauth first. "May", not "will": under [auth].require_action_step_up = false a fresh
    # session window stands in for the grant and no re-auth is asked.
    changed = (
        "The link changed after this page was opened, so nothing was changed. The page now shows "
        "the current link. Check it before you try again. A retry may ask you to re-authenticate "
        "first."
    )

    @app.get("/ui/users/{user_id}/federated-identity", response_class=HTMLResponse)
    async def ui_user_federated_identity(
        user_id: str,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
        m: str = Query("", max_length=16),
    ) -> HTMLResponse:
        return await _federated_screen(user_id, service, identity, notice=m)

    @app.post("/ui/users/{user_id}/federated-identity/link")
    async def ui_user_federated_link(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        # Action-bound, as PUT /users/{id}/federated-identity is. Enforced HERE: the JSON dependency
        # does not run on this path, because the handler FUNCTION is called through the seam.
        identity: Identity = Depends(
            require_ui_step_up_action(
                STEP_UP_ACTION_ADMIN_FEDERATED_IDENTITY,
                Permission.USERS_MANAGE,
                reauth_next=lambda r: r.url.path.removesuffix("/link"),
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        form = dict(await _form_pairs(request))
        # Passed as typed. The service refuses surrounding spaces rather than trimming them, because
        # the stored value must match the token byte for byte, and its refusal says so.
        subject = form.get("subject", "")
        # Echo a bounded value only: an oversized post must not size the refusal page.
        echo = subject[:255]
        shown = _shown_pair(form)
        if shown is None:
            return await _federated_screen(
                user_id, service, identity, error=changed, subject=echo, status_code=409
            )
        try:
            body = FederatedIdentityRequest(subject=subject, **shown.model_dump())
        except ValidationError:
            return await _federated_screen(
                user_id,
                service,
                identity,
                error="Enter the identity provider's subject (sub), 1 to 255 characters.",
                subject=echo,
                status_code=400,
            )
        try:
            await admin.bind_user_federated_identity(
                user_id, body=body, request=request, service=service, identity=identity
            )
        except HTTPException as exc:
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            return await _federated_screen(
                user_id,
                service,
                identity,
                error=changed if _is_changed(exc) else str(exc.detail),
                subject=echo,
                status_code=exc.status_code,
            )
        # Relink versus link, from the pair the engine just checked rather than from the handler's
        # message text, which no seam pins.
        linked = shown.expected_issuer is not None or shown.expected_subject is not None
        outcome = "relinked" if linked else "linked"
        return RedirectResponse(
            f"/ui/users/{user_id}/federated-identity?m={outcome}", status_code=303
        )

    @app.get("/ui/users/{user_id}/federated-identity/unlink-confirm", response_class=HTMLResponse)
    async def ui_user_federated_unlink_confirm(
        user_id: str,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
    ) -> HTMLResponse:
        view = await _federated_view(user_id, service)
        if isinstance(view, HTMLResponse):
            return view
        return HTMLResponse(
            pages.federated_unlink_confirm_page(view, is_self=view.user_id == identity.user_id)
        )

    @app.post("/ui/users/{user_id}/federated-identity/unlink")
    async def ui_user_federated_unlink(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        # Action-bound, as DELETE /users/{id}/federated-identity is. A stale POST goes back to the
        # confirm page rather than being re-POSTed, so the operator reads the consequence again.
        identity: Identity = Depends(
            require_ui_step_up_action(
                STEP_UP_ACTION_ADMIN_FEDERATED_IDENTITY,
                Permission.USERS_MANAGE,
                reauth_next=lambda r: r.url.path.removesuffix("/unlink") + "/unlink-confirm",
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        form = dict(await _form_pairs(request))
        shown = _shown_pair(form)
        if shown is None:
            return await _federated_screen(
                user_id, service, identity, error=changed, status_code=409
            )
        try:
            await admin.unbind_user_federated_identity(
                user_id, body=shown, request=request, service=service, identity=identity
            )
        except HTTPException as exc:
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            return await _federated_screen(
                user_id,
                service,
                identity,
                error=changed if _is_changed(exc) else str(exc.detail),
                status_code=exc.status_code,
            )
        return RedirectResponse(
            f"/ui/users/{user_id}/federated-identity?m=unlinked", status_code=303
        )

    @app.post("/ui/users/{user_id}/revoke-sessions")
    async def ui_user_revoke_sessions(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
    ) -> Response:
        assert_same_origin(request)
        try:
            await admin.admin_revoke_user_sessions(
                user_id, request=request, service=service, identity=identity
            )
        except HTTPException as exc:
            # The self-target refusal (BACKLOG #1149) renders on the user page, as delete's does.
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            return await _user_detail(
                user_id, service, identity, error=str(exc.detail), status_code=exc.status_code
            )
        return RedirectResponse(f"/ui/users/{user_id}", status_code=303)

    @app.get("/ui/users/{user_id}/delete-confirm", response_class=HTMLResponse)
    async def ui_user_delete_confirm(
        user_id: str,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
    ) -> Response:
        # BACKLOG #5559: the confirmation the users list leads to for an account whose record
        # fails its seal, behind the delete's own gate. The account is read through the checked
        # read first, so the page is shown only for a record that read refused for its seal: an intact
        # account goes to its own detail page, and a missing one, or any other refusal, is that
        # read's answer. The page names the id alone, and the POST it carries makes every check
        # the delete makes.
        try:
            await _checked(user_id, service)
        except HTTPException as exc:
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            if exc.status_code != status.HTTP_423_LOCKED:
                return _refused_page(user_id, exc)
        else:
            # Encoded as the list's link to this page is, so the path spelling is not put back raw.
            return RedirectResponse(f"/ui/users/{_seg(user_id)}", status_code=303)
        return HTMLResponse(
            pages.user_delete_confirm_page(user_id, is_self=user_id == identity.user_id)
        )

    @app.post("/ui/users/{user_id}/delete")
    async def ui_user_delete(
        user_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
    ) -> Response:
        assert_same_origin(request)
        try:
            await admin.delete_user(user_id, request=request, service=service, identity=identity)
        except HTTPException as exc:
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            # BACKLOG #5559: the delete confirmation offers the delete for a record that fails its
            # seal, whose detail page the re-render cannot show. The delete's own refusal stays the
            # answer, as a page, whatever the re-render's read answers (``_refused_page``); an
            # account gone since answers 404.
            return await _user_detail(
                user_id, service, identity, error=str(exc.detail), status_code=_refusal_status(exc)
            )
        return RedirectResponse("/ui/users", status_code=303)

    # --- roles ------------------------------------------------------------

    @app.get("/ui/roles", response_class=HTMLResponse)
    async def ui_roles(
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui(Permission.USERS_READ)),
    ) -> HTMLResponse:
        roles = await admin.list_roles(service=service, _=identity)
        return HTMLResponse(pages.roles_page(roles))

    @app.get("/ui/roles/new", response_class=HTMLResponse)
    async def ui_role_new(
        _identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
    ) -> HTMLResponse:
        return HTMLResponse(pages.role_form_page(_role_catalog))

    @app.get("/ui/roles/{role_id}/edit", response_class=HTMLResponse)
    async def ui_role_edit(
        role_id: str,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
    ) -> HTMLResponse:
        # Only CUSTOM roles are editable; a built-in (or unknown) id is a 404, mirroring the JSON API.
        for info in await admin.list_custom_roles(service=service, _=identity):
            if info.id == role_id:
                return HTMLResponse(pages.role_form_page(_role_catalog, role=info))
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such custom role")

    @app.post("/ui/roles/custom")
    async def ui_role_create(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up(Permission.USERS_MANAGE, reauth_next=lambda _r: "/ui/roles/new")
        ),
    ) -> Response:
        assert_same_origin(request)
        pairs = await _form_pairs(request)
        form = dict(pairs)
        perms = [v for k, v in pairs if k == "permissions"]
        try:
            body = CustomRoleRequest(
                display_name=form.get("display_name", "").strip(),
                description=form.get("description", "").strip() or None,
                permissions=perms,
            )
            await admin.create_custom_role(body=body, service=service, identity=identity)
        except (ValidationError, HTTPException) as exc:
            detail = "invalid input" if isinstance(exc, ValidationError) else str(exc.detail)
            return HTMLResponse(
                pages.role_form_page(
                    _role_catalog,
                    error=detail,
                    display_name=form.get("display_name", "").strip(),
                    description=form.get("description", "").strip(),
                    checked=perms,
                ),
                status_code=400,
            )
        return RedirectResponse("/ui/roles", status_code=303)

    @app.post("/ui/roles/custom/{role_id}/update")
    async def ui_role_update(
        role_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up_when_own_sessions_end(
                STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS,
                Permission.USERS_MANAGE,
                ended=_role_holders,
                reauth_next=lambda r: f"/ui/roles/{r.path_params['role_id']}/edit",
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        pairs = await _form_pairs(request)
        form = dict(pairs)
        perms = [v for k, v in pairs if k == "permissions"]
        try:
            body = CustomRoleRequest(
                display_name=form.get("display_name", "").strip(),
                description=form.get("description", "").strip() or None,
                permissions=perms,
            )
            await admin.update_custom_role(
                role_id,
                body=body,
                service=service,
                identity=identity,
                ended=gate_ended_sessions(request),
            )
        except (ValidationError, HTTPException) as exc:
            if isinstance(exc, HTTPException) and exc.status_code == status.HTTP_404_NOT_FOUND:
                raise
            detail = "invalid input" if isinstance(exc, ValidationError) else str(exc.detail)
            current = CustomRoleInfo(
                id=role_id,
                display_name=form.get("display_name", "").strip(),
                description=form.get("description", "").strip() or None,
                permissions=perms,
            )
            return HTMLResponse(
                pages.role_form_page(_role_catalog, role=current, error=detail),
                status_code=400,
            )
        return await _after_group_save(request, service, "/ui/roles")

    @app.post("/ui/roles/custom/{role_id}/delete")
    async def ui_role_delete(
        role_id: str,
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up_when_own_sessions_end(
                STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS, Permission.USERS_MANAGE, ended=_role_holders
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        await admin.delete_custom_role(
            role_id, service=service, identity=identity, ended=gate_ended_sessions(request)
        )
        return await _after_group_save(request, service, "/ui/roles")

    # --- AD group mappings --------------------------------------------------

    async def _ad_groups_response(
        service: AuthService,
        identity: Identity,
        *,
        error: str | None = None,
        status_code: int = 200,
    ) -> HTMLResponse:
        gmap = await admin.get_ad_group_map(service=service, _=identity)
        smap = await admin.get_ad_group_scope_map(service=service, _=identity)
        roles = await admin.list_roles(service=service, _=identity)
        return HTMLResponse(
            pages.ad_groups_page(gmap.entries, smap.entries, roles, error=error),
            status_code=status_code,
        )

    @app.get("/ui/ad-groups", response_class=HTMLResponse)
    async def ui_ad_groups(
        service: AuthService = Depends(_service),
        identity: Identity = Depends(require_ui_step_up(Permission.USERS_MANAGE)),
    ) -> HTMLResponse:
        return await _ad_groups_response(service, identity)

    @app.post("/ui/ad-groups/map")
    async def ui_ad_group_map(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up_when_own_sessions_end(
                STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS,
                Permission.USERS_MANAGE,
                ended=_directory_accounts,
                reauth_next=lambda _r: "/ui/ad-groups",
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        pairs = await _form_pairs(request)
        # Paired row inputs, zipped positionally (browsers submit fields in DOM order); a row with
        # an empty group or unselected role is a blank filler row — dropped. The PUT-equivalent JSON
        # handler replaces the whole map, so the surviving rows ARE the new map.
        groups = _group_keys(pairs)
        role_ids = [v.strip() for k, v in pairs if k == "role"]
        try:
            body = AdGroupMap(
                entries=[
                    AdGroupMapEntry(ad_group=g, role=r)
                    for g, r in zip(groups, role_ids, strict=True)
                    if g and r
                ]
            )
            await admin.set_ad_group_map(
                body=body, service=service, identity=identity, ended=gate_ended_sessions(request)
            )
        except (ValidationError, ValueError, HTTPException) as exc:
            detail = str(exc.detail) if isinstance(exc, HTTPException) else "invalid input"
            return await _ad_groups_response(service, identity, error=detail, status_code=400)
        return await _after_group_save(request, service, "/ui/ad-groups")

    @app.post("/ui/ad-groups/scope-map")
    async def ui_ad_group_scope_map(
        request: Request,
        service: AuthService = Depends(_service),
        identity: Identity = Depends(
            require_ui_step_up_when_own_sessions_end(
                STEP_UP_ACTION_SAVE_ENDS_OWN_SESSIONS,
                Permission.USERS_MANAGE,
                ended=_directory_accounts,
                reauth_next=lambda _r: "/ui/ad-groups",
            )
        ),
    ) -> Response:
        assert_same_origin(request)
        pairs = await _form_pairs(request)
        groups = _group_keys(pairs)
        channels = [v.strip() for k, v in pairs if k == "channel"]
        try:
            body = AdGroupScopeMap(
                entries=[
                    AdGroupScopeEntry(ad_group=g, channel=c)
                    for g, c in zip(groups, channels, strict=True)
                    if g and c
                ]
            )
            await admin.set_ad_group_scope_map(
                body=body, service=service, identity=identity, ended=gate_ended_sessions(request)
            )
        except (ValidationError, ValueError, HTTPException) as exc:
            detail = str(exc.detail) if isinstance(exc, HTTPException) else "invalid input"
            return await _ad_groups_response(service, identity, error=detail, status_code=400)
        return await _after_group_save(request, service, "/ui/ad-groups")
