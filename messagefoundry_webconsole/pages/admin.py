# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""User/RBAC administration pages for the /ui ops dashboard (ADR 0065, L4a).

Every builder returns escaped markup via :mod:`.._html` — an admin-entered display name or AD group
name can never inject markup. The body-carrying forms here (create user, set roles, custom roles, AD
maps) are the reason the step-up-to-unlock primitive exists: each **form page** is registered as an
``unlock`` action, so it always opens inside a fresh step-up window and its POST is submitted once,
same-origin, never crossing ``/ui/reauth``. A password appears in exactly one place — the create-user
password ``<input>`` — and is never echoed back into a re-rendered form.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Final, Literal

from messagefoundry.api.auth_models import (
    AdGroupMapEntry,
    AdGroupScopeEntry,
    CustomRoleInfo,
    FederatedIdentityView,
    IntegrityFailedUser,
    RoleInfo,
    UserListEntry,
    UserLockState,
    UserSummary,
)
from messagefoundry.auth.identity import ALL_CHANNELS, AuthProvider
from messagefoundry.auth.permissions import Role

from .._html import Markup, el, page, register_nav, rows_table
from ._common import _deadline_stamp, _seg

__all__ = [
    "ad_groups_page",
    "enrolment_code_page",
    "federated_identity_page",
    "federated_unlink_confirm_page",
    "role_form_page",
    "roles_page",
    "temp_password_page",
    "user_delete_confirm_page",
    "user_detail_page",
    "user_new_page",
    "user_refused_page",
    "users_page",
]


def _banner(error: str | None) -> Markup:
    return el("p", error, class_="banner") if error else Markup("")


def _hours_text(hours: float) -> str:
    """A credential window in words: ``72 hours``, ``1 hour``, ``1,000,000 hours``."""
    shown = f"{hours:,.0f}" if float(hours).is_integer() else f"{hours:,.2f}".rstrip("0")
    return f"{shown} hour" if shown == "1" else f"{shown} hours"


def _admin_links(active_page: str) -> Markup:
    """The admin area's cross-links (one nav entry, three pages)."""
    links: list[object] = []
    for href, label, key in (
        ("/ui/users", "Users", "users"),
        ("/ui/roles", "Roles", "roles"),
        ("/ui/ad-groups", "AD group mappings", "ad-groups"),
    ):
        links.append(el("a", label, href=href, class_="active" if key == active_page else None))
        links.append(Markup(" "))
    return el("p", *links, class_="muted")


# --- users --------------------------------------------------------------------


def _scope_cell(user: UserSummary) -> str:
    """The Channel scope column for one user: what that account can actually REACH.

    Two things decide it and this column has to show the resolved answer, not one input. The stored
    scope is the grant; ``None`` used to render "all" and, since BACKLOG #1152, an unset scope denies
    — so it renders "(none)" alongside an explicit empty list, and all-channels is the ``*`` grant.
    But an ADMINISTRATOR is all-channels BY ROLE whatever is stored (``_allowed_channels`` returns
    before it reads the column), so rendering their stored scope would print "(none)" beside an
    account holding the whole estate.

    Both directions of that error are worth naming, because they fail differently. Showing "all" for
    an account that reaches nothing sends an administrator hunting a permission bug that is not
    there. Showing "(none)" for an account that reaches everything hides real access from the person
    whose job is to review it, which is the worse of the two.

    A scope the engine withheld from this reader (BACKLOG #3189) renders as not shown, never as
    "(none)".
    """
    if user.channel_scope_withheld:
        return "not shown"
    if Role.ADMINISTRATOR.value in user.roles:
        return "all (administrator)"
    stored = user.channel_scope
    if stored is None:
        return "(none)"
    if ALL_CHANNELS in stored:
        return "all"
    return ", ".join(stored) or "(none)"


#: Who last wrote a user's stored scope, in words (BACKLOG #1958). The keys are the values of
#: ``UserSummary.channel_scope_source``; the rule they decide is on ``UserRecord.channel_scope_source``.
#: A value this console has not learned renders as itself rather than being dropped.
#: ``"ad"`` is the store's ``SCOPE_SOURCE_AD``, spelled here because the console does not import
#: the store; ``test_resaving_a_directory_scope_needs_a_confirmation`` fails if the two drift.
_SCOPE_SOURCE_DIRECTORY: Final[Literal["ad"]] = "ad"
_SCOPE_SOURCE_TEXT: dict[str | None, str] = {
    None: "not recorded",
    _SCOPE_SOURCE_DIRECTORY: "directory (AD group map)",
    "manual": "set by an administrator",
}


#: The checkbox an administrator ticks to confirm that saving a directory scope makes it manual
#: (BACKLOG #1958). The page and the route both decide with :func:`needs_manual_scope_confirm`.
CONFIRM_MANUAL_SCOPE_FIELD = "confirm_manual_scope"
CONFIRM_MANUAL_SCOPE_VALUE = "yes"


def needs_manual_scope_confirm(user: UserSummary) -> bool:
    """Whether a scope save must carry the confirmation tick: the AD login sync would withdraw the
    stored scope today, and a save stops it doing so.

    That is a directory scope, and also an AD account's scope with no recorded writer, which the
    sync treats the same way. Such a row can only predate the source column: nothing backfilled it.
    """
    source = user.channel_scope_source
    if source == _SCOPE_SOURCE_DIRECTORY:
        return True
    return (
        source is None
        and user.channel_scope is not None
        and user.auth_provider == AuthProvider.AD.value
    )


def ticked_scope_expected_source(user: UserSummary) -> Literal["ad"] | None:
    """The ``expected_source`` a TICKED scope save sends (BACKLOG #2098): ``"ad"`` when the directory
    owns the stored scope, which the save handler requires before it makes that scope manual.

    "Owns" is :func:`needs_manual_scope_confirm`, which the engine's save agrees with (BACKLOG
    #2252). ``None`` for any other scope, so a ticked save there works as it did before; the
    handler then compares against the source it reads itself."""
    return _SCOPE_SOURCE_DIRECTORY if needs_manual_scope_confirm(user) else None


def _scope_source_text(user: UserSummary) -> str:
    if user.channel_scope_withheld:
        return "not shown"
    source = user.channel_scope_source
    return _SCOPE_SOURCE_TEXT.get(source, str(source))


def _stamp(ts: float | None) -> str:
    """A lock expiry in the console's UTC stamp, or the raw instant if it cannot render."""
    if ts is None:
        return ""
    return _deadline_stamp(ts) or f"{ts:.0f}"


def _lock_badges(state: UserLockState) -> list[object]:
    """A "Locked until" badge for each lock that is live now (BACKLOG #1131, ASVS 6.1.1).

    Nothing renders for a lock that is not live. A badge means the engine was refusing that step
    when the page was built, with one exception: on a local account with an authenticator, a sign-in
    that sends the password and the code together passes a live sign-in lock (ADR 0197). The page
    cannot say which accounts have an authenticator, so the card states the exception as a
    condition."""
    badges: list[object] = []
    for live, until, which in (
        (state.sign_in_locked, state.locked_until, "sign-in"),
        (state.second_step_locked, state.second_step_locked_until, "second step"),
    ):
        if live:
            badges.append(
                el("span", f"Locked until {_stamp(until)} ({which})", class_="status status-error")
            )
            badges.append(Markup(" "))
    return badges


def _lock_banner(user: UserSummary) -> list[object]:
    """The user page's badge line, or nothing when no lock is live or none was disclosed."""
    badges = [] if user.lock_state is None else _lock_badges(user.lock_state)
    return [el("p", *badges)] if badges else []


def _lock_cell(user: UserSummary) -> object:
    state = user.lock_state
    if state is None:
        return "not shown"
    badges = _lock_badges(state)
    return el("span", *badges) if badges else "not locked"


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _lock_line(label: str, live: bool, until: float | None, attempts: int, cycles: int) -> Markup:
    if live:
        status = f"Locked until {_stamp(until)}"
    elif until is not None:
        status = f"not locked (the last lock ended at {_stamp(until)})"
    else:
        status = "not locked"
    counts = f"{_plural(attempts, 'failed attempt')}, {_plural(cycles, 'lock cycle')}"
    if until is not None and not live:
        # A lapsed lock restarts the attempt count at the next failure (next_lockout_state), so
        # the stored figure is history and says nothing about how near the next lock is.
        counts += " recorded up to the last lock. The attempt count restarts at the next failure"
    return el("p", f"{label}: {status}. {counts}.")


def _lock_card(user: UserSummary) -> Markup:
    """Both ADR 0197 locks, their counts, and the ways to end one early (BACKLOG #1131).

    Read-only by design: the page names the recovery routes and offers no control that unlocks. An
    AD account has no password here to reset, so its only early route is the host-gated CLI."""
    state = user.lock_state
    if state is None:
        return Markup("")
    if user.auth_provider == "ad":
        recovery = (
            "A lock ends on its own at the time shown. To end one early, run "
            "messagefoundry admin-unlock on the engine host."
        )
    else:
        recovery = (
            "A lock ends on its own at the time shown. If the account has an authenticator app, its "
            "owner can sign in past a sign-in lock by entering the password and the code "
            "together. To end a lock early, reset this user's password under Account actions, "
            "which issues a new password, or run messagefoundry admin-unlock on the engine host."
        )
    return el(
        "div",
        el("h2", "Sign-in locks"),
        _lock_line(
            "Sign-in lock",
            state.sign_in_locked,
            state.locked_until,
            state.failed_attempts,
            state.lock_cycles,
        ),
        _lock_line(
            "Second-step lock",
            state.second_step_locked,
            state.second_step_locked_until,
            state.second_step_failed_attempts,
            state.second_step_lock_cycles,
        ),
        el("p", recovery, class_="muted"),
        class_="card",
    )


def _delete_user_form(user_id: str) -> Markup:
    """The one-button form that deletes an account, on its detail page and on the delete
    confirmation the users list leads to (BACKLOG #5559)."""
    return el(
        "form",
        el("button", "Delete user", type="submit"),
        method="post",
        action=f"/ui/users/{_seg(user_id)}/delete",
        class_="ctl",
    )


def user_delete_confirm_page(user_id: str, *, is_self: bool) -> Markup:
    """The confirm step for the delete the users list offers on an account whose record fails its
    integrity seal (BACKLOG #5559): it says what the delete does before the one POST that acts.

    The route renders it only after the checked read refused the record for its seal. That 423
    carries one fixed text whether the seal failed or could not be verified (ADR 0217), so the
    page claims neither. It names
    the account by id alone, so nothing here may read as its name or roles. The caller's own
    account gets a note and no form, since the delete refuses it. The list leads here with a link,
    as the federated identity screen leads to its unlink confirmation, so the list itself holds no
    form that deletes."""
    action: object = (
        el("p", "You cannot delete your own account.", class_="muted")
        if is_self
        else _delete_user_form(user_id)
    )
    body = el(
        "div",
        el("h1", f"Delete account {user_id}"),
        el(
            "p",
            "This account's record could not be verified against its seal, so its name and "
            "roles are not shown. The engine refuses a record whose seal check fails and one "
            "whose seal it cannot verify the same way, so this page cannot tell which applies. "
            "Deleting it removes the account; the console has no undo.",
        ),
        action,
        el("p", el("a", "Cancel", href="/ui/users")),
        class_="card detail-card",
    )
    return page(f"Delete account {user_id}", body, active="users")


def user_refused_page(user_id: str, refusal: str, *, action_error: str | None = None) -> Markup:
    """The page a user page answers in place of a refused read of the account (BACKLOG #5559 added
    items 4 and 7): the read's own refusal text, under the account's id, so a browser gets a console
    page rather than a JSON body. With ``action_error``, the refusal of the action the page was
    re-rendering for leads, since that refusal is the answer and the read only failed to show the
    account beside it. The account is named by id alone: the read showed nothing of the record, so
    nothing here may read as its name or roles."""
    lead: object = _banner(action_error) if action_error else Markup("")
    # The action's text can point at the form ("your edits are below"), so the page says the form
    # is not here.
    shown = (
        "The account's page and its form could not be shown, so nothing that message says this "
        f"page shows is here: {refusal}"
        if action_error
        else refusal
    )
    body = el(
        "div",
        el("h1", f"Account {user_id}"),
        lead,
        el("p", shown, class_="muted" if action_error else "banner"),
        el("p", el("a", "Back to users", href="/ui/users")),
        class_="card detail-card",
    )
    return page(f"Account {user_id}", body, active="users")


def users_page(users: Sequence[UserListEntry], *, can_delete: bool = False) -> Markup:
    """The user list: every account with provider, roles, scope, and status; links to the admin forms.

    The Lock column appears only when the engine disclosed lock state, which it does only to a
    users:manage holder (BACKLOG #1131). An empty column would read as "nobody is locked".

    The two scope columns appear only when the engine sent at least one account's scope, which its
    ``channel_scope_withheld`` says (BACKLOG #3189), as the Lock column does. A withheld scope is
    null, which would otherwise render as "(none)", "reaches nothing", so its cells read "not
    shown". The engine decides who is shown them; this page does not re-derive the rule.

    An account whose record fails its integrity seal arrives as an :class:`IntegrityFailedUser`, its
    id alone (BACKLOG #5520). Its row names the id and says the check failed, and every other cell
    is blank: the engine sent nothing else of it, so nothing here may read as its name or roles.
    With ``can_delete``, which the route sets for a ``users:manage`` holder only, its Status cell
    links to the delete's confirmation, the one action the console takes on it (BACKLOG #5559). A
    reader without that permission is offered nothing the delete route would refuse."""
    summaries = [u for u in users if isinstance(u, UserSummary)]
    show_lock = any(u.lock_state is not None for u in summaries)
    show_scope = any(not u.channel_scope_withheld for u in summaries)
    headers = ["Username", "Provider", "Display name", "Email", "Roles"]
    if show_scope:
        headers += ["Channel scope", "Scope source"]
    headers.append("Status")
    if show_lock:
        headers.append("Lock")
    rows: list[list[object]] = []
    for u in users:
        if isinstance(u, IntegrityFailedUser):
            # Not linked: the detail page answers 423 for this record (BACKLOG #5559). The engine
            # keeps the account listed so it can be removed, so a caller who may delete it gets a
            # link to the delete's confirmation instead.
            failed: list[object] = [""] * len(headers)
            failed[0] = u.id
            status_cell: list[object] = [el("p", "integrity check failed")]
            if can_delete:
                status_cell.append(
                    el("a", "Delete user", href=f"/ui/users/{_seg(u.id)}/delete-confirm")
                )
            failed[headers.index("Status")] = el("div", *status_cell)
            rows.append(failed)
            continue
        row: list[object] = [
            el("a", u.username, href=f"/ui/users/{u.id}"),
            u.auth_provider,
            u.display_name or "",
            u.email or "",
            ", ".join(u.roles),
        ]
        if show_scope:
            row += [_scope_cell(u), _scope_source_text(u)]
        row.append("disabled" if u.disabled else "active")
        if show_lock:
            row.append(_lock_cell(u))
        rows.append(row)
    return page(
        "Users",
        el("h1", "Users"),
        _admin_links("users"),
        el("p", el("a", "+ New user", href="/ui/users/new")),
        rows_table(headers, rows),
        active="users",
    )


def _role_checkboxes(roles: Iterable[RoleInfo], checked: Iterable[str]) -> list[object]:
    """One labelled checkbox per assignable role (name=roles, value=<role id>)."""
    chosen = set(checked)
    boxes: list[object] = []
    for role in roles:
        boxes.append(
            el(
                "label",
                el(
                    "input",
                    type="checkbox",
                    name="roles",
                    value=role.id,
                    checked=role.id in chosen,
                ),
                f" {role.display_name} ({role.id})",
                class_="check",
            )
        )
    return boxes


def user_new_page(
    roles: Sequence[RoleInfo],
    *,
    error: str | None = None,
    username: str = "",
    display_name: str = "",
    email: str = "",
    checked: Iterable[str] = (),
    credential_window_hours: float | None = None,
) -> Markup:
    """The create-user form (an ``unlock`` page: it always opens inside a fresh step-up window).

    On a rejected submit the form is re-rendered with the fields preserved. There is NO password
    field (ADR 0197 Amendment A, N-B2 part 1): the engine generates the new account's credential and
    the next page shows it once, so nothing an administrator types, and nothing a caller could guess,
    is the credential.

    BACKLOG #1141 (ASVS 6.4.5): the initial password is a must-change credential the login gate
    expires. This form renders before the account exists, so it can state only the WINDOW, from
    ``[auth].initial_password_expiry_hours``. The instant itself is on the page the submit lands on.
    ``None`` means the setting is 0 and the credential never expires.
    """
    hint = (
        "The engine generates the initial password and shows it once on the next page. Convey it "
        "out-of-band. At first sign-in the user sets up an authenticator app, then chooses a password."
    )
    if credential_window_hours is not None:
        hint += (
            f" It stops working {_hours_text(credential_window_hours)} after you create the "
            "account; the exact time is shown on the next page."
        )
    form = el(
        "form",
        el("label", "Username", el("input", name="username", value=username, autofocus=True)),
        el("p", hint, class_="muted"),
        el("label", "Display name", el("input", name="display_name", value=display_name)),
        # BACKLOG #2018 (ASVS 6.3.7): required. It becomes the account's notification address, so
        # the holder is told about a change made before their first sign-in.
        el(
            "label",
            "Notification email",
            el("input", name="email", value=email, required=True),
        ),
        el("fieldset", el("legend", "Roles"), *_role_checkboxes(roles, checked)),
        el("button", "Create user", type="submit"),
        method="post",
        action="/ui/users",
        class_="login",
    )
    body = el("div", el("h1", "New user"), _banner(error), form, class_="card")
    return page(
        "New user",
        body,
        el("p", el("a", "← Users", href="/ui/users")),
        active="users",
    )


def _self_note(what: str, holds: str) -> Markup:
    """What the caller's own user page shows in place of a form whose route refuses the caller's
    own account because the write ends the target's sessions (BACKLOG #3393, #1149): what the
    account holds, read-only, and why it cannot be changed here."""
    return Markup(
        el("p", f"Current {what}: {holds}")
        + el(
            "p",
            f"You cannot change your own {what} here. Another administrator must, because the "
            "change signs the account out of every session.",
            class_="muted",
        )
    )


def user_detail_page(
    user: UserSummary,
    roles: Sequence[RoleInfo],
    *,
    error: str | None = None,
    federated: FederatedIdentityView | None = None,
    scope_draft: Sequence[str] | None = None,
    is_self: bool,
) -> Markup:
    """One user's admin page (an ``unlock`` page): profile, roles, channel scope, and account actions.

    AD accounts get their roles from the AD-group map and their password from the directory, so those
    forms are replaced by notes (the JSON handlers refuse them anyway — this just mirrors the contract).

    ``is_self`` marks the caller's own account (BACKLOG #3393). Save roles, Save channel scope and
    Sign out all sessions are replaced by notes there: each write ends the target's sessions, so
    its route refuses the caller's own account (BACKLOG #1149), and the routes still do. The roles
    and scope the account holds are still shown, read-only. The other account actions are not
    changed here: Reset password, Reset MFA and Delete user refuse the caller's own account too,
    and Save profile refuses only a disable of it.

    ``scope_draft`` fills the channel-scope form with the channels a refused save submitted,
    instead of the stored scope (BACKLOG #2099).
    """
    is_ad = user.auth_provider == "ad"
    profile = el(
        "form",
        el(
            "label",
            "Display name",
            el("input", name="display_name", value=user.display_name or ""),
        ),
        el("label", "Email", el("input", name="email", value=user.email or "")),
        # BACKLOG #1139, ADR 0182 Amendment A: the notification address is its own field, and the
        # route sends it only when it differs from `notify_email_shown`.
        el(
            "label",
            "Notification address",
            el(
                "input",
                name="notify_email",
                value=user.notify_email or "",
                aria_describedby="notify-email-hint",
            ),
        ),
        el("input", type="hidden", name="notify_email_shown", value=user.notify_email or ""),
        el(
            "p",
            "Where security notices for this account are sent. Changing it notifies the old "
            "address. It cannot be cleared. Changing the Email field does not change it.",
            id="notify-email-hint",
            class_="muted",
        ),
        el(
            "label",
            el("input", type="checkbox", name="disabled", checked=user.disabled),
            " Disabled (sign-in refused)",
            class_="check",
        ),
        el("button", "Save profile", type="submit"),
        method="post",
        action=f"/ui/users/{user.id}/update",
        class_="ctl",
    )
    if is_ad:
        roles_section: Markup = el("p", "AD users get roles from the AD-group map.", class_="muted")
    elif is_self:
        roles_section = _self_note("roles", ", ".join(user.roles) or "(none)")
    else:
        roles_section = el(
            "form",
            *_role_checkboxes(roles, user.roles),
            el("button", "Save roles", type="submit"),
            method="post",
            action=f"/ui/users/{user.id}/roles",
            class_="ctl",
        )
    # Three explicit scope states so a deny-all scope ROUND-TRIPS: an empty textarea alone cannot
    # say which of them was meant, and silently widening a stored deny-all to all-channels on a
    # re-save would be a privilege-widening bug (review PR2-M3).
    #
    # BACKLOG #1152 moved which stored value is the wide one. All-channels is now the explicit
    # ALL_CHANNELS grant; a null scope is "never granted" and denies, the same as []. Both null and
    # [] therefore land on "none" — they differ only in whether anyone has touched the field, which
    # is a provenance question the audit log answers and this form must not pretend to.
    #
    # BACKLOG #2099: a refused save passes the channels it would have stored as `scope_draft`, and
    # the form shows those in place of the stored scope. Display only: nothing stores or reads it
    # back. The "Source:" line, the warning and the tick box still follow the stored record.
    stored = scope_draft if scope_draft is not None else user.channel_scope
    listed = [c for c in (stored or []) if c != ALL_CHANNELS]
    if stored is not None and ALL_CHANNELS in stored:
        scope_mode = "all"
    elif listed:
        scope_mode = "list"
    else:
        scope_mode = "none"
    mode_options = [
        el("option", label, value=value, selected=value == scope_mode or None)
        for value, label in (
            ("all", "All channels"),
            ("list", "Only the connections listed below"),
            ("none", "No channels (deny all)"),
        )
    ]
    # BACKLOG #1958: any save here writes the scope as manual, even an unchanged one, and a manual
    # scope is one the AD login sync no longer withdraws. So a directory scope carries a warning and
    # a required tick box; the route refuses the save without the tick.
    confirm_manual: list[object] = []
    if needs_manual_scope_confirm(user):
        confirm_manual = [
            el(
                "p",
                "The directory owns this scope: a sign-in that matches no mapped AD group removes "
                "it. Saving here, even unchanged, marks it as set by an administrator, and then "
                "such a sign-in no longer removes it. A sign-in that matches a mapped group still "
                "replaces it.",
                class_="banner",
            ),
            el(
                "label",
                el(
                    "input",
                    type="checkbox",
                    name=CONFIRM_MANUAL_SCOPE_FIELD,
                    value=CONFIRM_MANUAL_SCOPE_VALUE,
                    required=True,
                ),
                " Make this scope manual",
                class_="check",
            ),
        ]
    scope = (
        _self_note("channel scope", _scope_cell(user))
        if is_self
        else el(
            "form",
            el("p", f"Source: {_scope_source_text(user)}", class_="muted"),
            el("label", "Scope", el("select", *mode_options, name="scope_mode")),
            el(
                "label",
                "Allowed connections (one per line)",
                el("textarea", "\n".join(listed), name="channels", rows=4),
            ),
            el(
                "p",
                "A new account starts with no channels and sees an empty console until you grant "
                "some. Administrators reach every channel regardless of this setting.",
                class_="muted",
            ),
            *confirm_manual,
            el("button", "Save channel scope", type="submit"),
            method="post",
            action=f"/ui/users/{user.id}/channel-scope",
            class_="ctl",
        )
    )
    danger: list[object] = []
    if not is_ad:
        # Reset password stays directory-gated: an engine password is the one credential a directory
        # account does not have, and admin_reset_password still refuses one.
        danger.append(
            el(
                "form",
                el("button", "Reset password", type="submit"),
                method="post",
                action=f"/ui/users/{user.id}/reset-password",
                class_="ctl",
            )
        )
    # Reset MFA is NOT gated (BACKLOG #1144). A directory account can hold an engine factor now, so
    # this is its only recovery from a lost authenticator -- every route that could otherwise help
    # stands behind the factor it lost. Hiding the button would make enrollment a one-way door.
    danger.append(
        el(
            "form",
            el("button", "Reset MFA", type="submit"),
            method="post",
            action=f"/ui/users/{user.id}/reset-mfa",
            class_="ctl",
        )
    )
    # ADR 0207 section 4: a directory account's first factor binds only with an issued enrolment code,
    # which an Administrator may issue here. Never offered on the caller's own account, which the route refuses too.
    if user.auth_provider == "ad" and not is_self:
        danger.append(
            el(
                "form",
                el("button", "Issue enrolment code", type="submit"),
                method="post",
                action=f"/ui/users/{user.id}/enrolment-code",
                class_="ctl",
            )
        )
        danger.append(
            el(
                "form",
                el("button", "Revoke enrolment code", type="submit"),
                method="post",
                action=f"/ui/users/{user.id}/enrolment-code/revoke",
                class_="ctl",
            )
        )
    if is_self:
        sign_out: Markup = el(
            "p",
            "You cannot sign yourself out of every session here. ",
            el("a", "Your active sessions page", href="/ui/account/sessions"),
            " ends your other sessions, and Sign out ends this one.",
            class_="muted",
        )
    else:
        sign_out = el(
            "form",
            el("button", "Sign out all sessions", type="submit"),
            method="post",
            action=f"/ui/users/{user.id}/revoke-sessions",
            class_="ctl",
        )
    danger.append(sign_out)
    danger.append(_delete_user_form(user.id))
    return page(
        f"User {user.username}",
        el("h1", f"User: {user.username}"),
        el(
            "p",
            f"Provider: {user.auth_provider} — {'disabled' if user.disabled else 'active'}",
            class_="muted",
        ),
        *_pending_credential(user),
        *_lock_banner(user),
        _banner(error),
        _lock_card(user),
        el("div", el("h2", "Profile"), profile, class_="card"),
        el("div", el("h2", "Roles"), roles_section, class_="card"),
        el("div", el("h2", "Channel scope"), scope, class_="card"),
        _federated_card(user.id, federated),
        el("div", el("h2", "Account actions"), *danger, class_="card"),
        el("p", el("a", "← Users", href="/ui/users")),
        active="users",
    )


# --- federated identity (BACKLOG #1143 / #295, ADR 0184 slice B) -----------------------------------

# The post-redirect notices, keyed by the ?m= code. An allow-list, so the query string can select a
# sentence but never supply one (the cluster page's rule). Worded for what the link does, not for
# whether federated sign-in is on: it ships off, and a disabled account signs in with nothing.
# The Windows SSO half holds whether or not federated sign-in is on (vault BACKLOG #2609).
_FEDERATED_NOTICES: dict[str, str] = {
    "linked": (
        "Linked. The account's sessions were signed out. A federated sign-in with this subject "
        "now reaches this account, and Windows SSO no longer signs it in."
    ),
    "relinked": (
        "Relinked. The account's sessions were signed out. A federated sign-in with the new "
        "subject now reaches this account, and the old subject reaches nothing."
    ),
    "unlinked": (
        "Unlinked. The account's sessions were signed out, and a federated sign-in no longer "
        "reaches it. Windows SSO can sign it in again, where Windows SSO is switched on."
    ),
}

_SELF_NOTE = (
    "Another administrator must change your own link. Linking, relinking or unlinking it ends every "
    "session you hold, this one included, and on a site where you sign in only through the "
    "identity provider it can lock you out."
)


def _federated_link_readout(view: FederatedIdentityView) -> Markup:
    """The account's stored ``(issuer, sub)``, or a sentence saying it has none.

    Both halves are shown as stored, escaped, in a key/value table. Either half alone counts as
    linked, matching the service's own test, so a half-written row is never shown as unlinked."""
    if not view.linked:
        return el("p", "Not linked. No identity provider account can sign in as this user.")
    return rows_table(
        ["Field", "Value"],
        [
            ["Issuer", view.issuer or "(none)"],
            ["Subject (sub)", view.subject or "(none)"],
        ],
        adjustable=False,
    )


def _shown_fields(view: FederatedIdentityView) -> list[object]:
    """The pair this page showed, posted back as the pair the engine must still find, or it
    refuses the change as stale (BACKLOG #2026)."""
    return [
        el("input", type="hidden", name="shown_issuer", value=view.issuer or ""),
        el("input", type="hidden", name="shown_subject", value=view.subject or ""),
    ]


def _link_form(view: FederatedIdentityView, subject: str) -> Markup:
    """The Link or Relink form, or the sentence that says why there is none."""
    if view.auth_provider != AuthProvider.AD.value:
        return el(
            "p",
            f"Only a directory (AD) account can be linked. This is a {view.auth_provider} account.",
            class_="muted",
        )
    if view.bind_issuer is None:
        return el(
            "p",
            "Linking needs [auth].oidc_issuer, and it is not set on this engine.",
            class_="muted",
        )
    if not view.has_directory_object_id:
        # BACKLOG #1143 slice C: the engine refuses this bind, so the form would only spend a
        # single-use re-authentication on a certain refusal.
        return el(
            "p",
            "This account cannot be linked. It has no immutable directory id (objectGUID), and it "
            "never gains one. An account gets one at creation, from a directory that returns "
            "objectGUID: through POST /users/directory, or at a first Windows SSO sign-in.",
            class_="muted",
        )
    return el(
        "form",
        *_shown_fields(view),
        el(
            "label",
            "Identity provider subject (sub)",
            el(
                "input",
                name="subject",
                value=subject,
                required=True,
                maxlength="255",
                autocomplete="off",
                spellcheck="false",
                aria_describedby="federated-subject-hint",
            ),
        ),
        el(
            "p",
            "The exact sub value the identity provider sends for this person. It is matched byte "
            f"for byte, so paste it with no spaces around it. The issuer is {view.bind_issuer}. "
            "Each change needs its own fresh re-authentication, so you may be asked for your "
            "password again first.",
            id="federated-subject-hint",
            class_="muted",
        ),
        el(
            "p",
            "Relinking signs the account out of every session."
            if view.linked
            else "Linking signs the account out of every session. While it is linked, Windows "
            "SSO no longer signs it in: it signs in through the identity provider only, whether "
            "or not federated sign-in is switched on.",
            class_="muted",
        ),
        el("button", "Relink" if view.linked else "Link", type="submit"),
        method="post",
        action=f"/ui/users/{_seg(view.user_id)}/federated-identity/link",
        class_="ctl",
    )


def federated_identity_page(
    view: FederatedIdentityView,
    *,
    is_self: bool,
    notice: str = "",
    error: str | None = None,
    subject: str = "",
) -> Markup:
    """View, link, relink and unlink one account's federated identity (ADR 0184 slice B).

    An ``unlock`` page tagged ``admin_federated_identity``: a re-auth aimed here mints the single-use
    grant the link POST consumes. The forms offered follow the service's refusals, so an operator is
    not handed a button that can only fail: none on their own account, and no link form on a local
    account, with no issuer set, or on an account with no directory id (BACKLOG #1143 slice C). The
    POSTs still refuse all four, because the gate is the handler's, not this page's.
    """
    base = f"/ui/users/{_seg(view.user_id)}/federated-identity"
    message = _FEDERATED_NOTICES.get(notice)
    actions: list[object] = []
    if is_self:
        actions.append(el("p", _SELF_NOTE, class_="muted"))
    else:
        actions.append(_link_form(view, subject))
        if view.linked:
            actions.append(el("p", el("a", "Unlink this identity", href=f"{base}/unlink-confirm")))
    return page(
        f"Federated identity: {view.username}",
        el("h1", f"Federated identity: {view.username}"),
        el(
            "p",
            f"Which identity provider account may sign in as {view.username}. A federated sign-in "
            "picks its account by this link, never by the name in the token.",
            class_="muted",
        ),
        el("p", message, class_="banner") if message else Markup(""),
        _banner(error),
        el("div", el("h2", "Current link"), _federated_link_readout(view), class_="card"),
        el("div", el("h2", "Change"), *actions, class_="card"),
        el("p", el("a", f"<- User {view.username}", href=f"/ui/users/{_seg(view.user_id)}")),
        active="users",
    )


def federated_unlink_confirm_page(view: FederatedIdentityView, *, is_self: bool) -> Markup:
    """The confirm step for an unlink: it states the consequence before the one POST that acts.

    An ``unlock`` page tagged ``admin_federated_identity``, the stepdown-confirm shape: a stale
    unlink POST comes back here, never re-POSTed. It re-reads the account, so a link removed in the
    meantime renders a sentence and no form, and the form posts back the pair it showed."""
    base = f"/ui/users/{_seg(view.user_id)}/federated-identity"
    parts: list[object]
    if is_self:
        parts = [el("p", _SELF_NOTE)]
    elif not view.linked:
        parts = [el("p", "This account has no federated link to remove.")]
    else:
        parts = [
            _federated_link_readout(view),
            el(
                "p",
                f"Unlinking signs {view.username} out of every session. Their next federated "
                "sign-in is refused until an administrator links them again. Windows SSO can sign "
                "them in again once they are unlinked, where Windows SSO is switched on. Where it "
                "is not, the account has no sign-in until it is linked again.",
            ),
            el(
                "form",
                *_shown_fields(view),
                el("button", f"Unlink {view.username}", type="submit"),
                method="post",
                action=f"{base}/unlink",
                class_="ctl",
            ),
        ]
    back = el("p", el("a", "Cancel", href=base))
    body = el(
        "div",
        el("h1", f"Unlink the federated identity of {view.username}"),
        *parts,
        back,
        class_="card detail-card",
    )
    return page("Unlink federated identity", body, active="users")


def _federated_card(user_id: str, federated: FederatedIdentityView | None) -> Markup:
    """The user page's Federated sign-in card (BACKLOG #1143). Nothing when the caller passed no
    view, so the page never claims "not linked" about a pair it was not given."""
    if federated is None:
        return Markup("")
    return el(
        "div",
        el("h2", "Federated sign-in"),
        _federated_link_readout(federated),
        el(
            "p",
            el(
                "a",
                "Manage the federated identity",
                href=f"/ui/users/{_seg(user_id)}/federated-identity",
            ),
        ),
        class_="card",
    )


def _pending_credential(user: UserSummary) -> list[object]:
    """BACKLOG #1141 (ASVS 6.4.5): the deadline of an admin-issued credential nobody has replaced yet.

    A new account lands here straight from the create form, so this is where the issuing
    administrator reads when the initial password dies. ``credential_expires_at`` is the engine's
    enforced instant; nothing renders when it is ``None``, because then no deadline exists.
    """
    expires = user.credential_expires_at
    when = None if expires is None else _deadline_stamp(expires)
    if when is None:
        return []
    return [
        el(
            "p",
            f"The password {user.username} was issued stops working at {when}. Tell "
            f"{user.username} to sign in and set a password before then, or reset it to issue a "
            "new one.",
            class_="muted",
        )
    ]


def temp_password_page(
    username: str,
    temp_password: str,
    expires_at: float | None = None,
    *,
    heading: str = "Temporary password issued",
) -> Markup:
    """The one-time result of an admin password reset — shown once, never stored or logged.

    BACKLOG #1141 (ASVS 6.4.5): when the credential expires, the deadline is stated HERE, on the one
    artifact the issuing administrator actually reads. The renewal instruction for an expiring
    mechanism has to be sent in time to act on it, and this page and the JSON response are the only
    two things the reset produces — a settings reference table is something an operator consults, not
    something sent with the credential. ``expires_at`` is the engine's enforced instant
    (``AuthService.initial_credential_deadline``), so the sentence below cannot overstate the window.
    ``None`` means ``[auth].initial_password_expiry_hours`` is 0 and there is genuinely no deadline;
    the sentence is then omitted rather than softened, because a vague one would be worse than none.
    """
    deadline: list[object] = []
    when = None if expires_at is None else _deadline_stamp(expires_at)
    if when is not None:
        deadline = [
            el(
                "p",
                f"It stops working at {when}. Tell {username} to sign in and "
                "set a password before then, or the credential has to be reissued.",
                class_="muted",
            )
        ]
    body = el(
        "div",
        el("h1", heading),
        el(
            "p",
            f"Convey this to {username} out-of-band. It is shown once and must be replaced at first "
            "sign-in. Where MFA is required and the account has no authenticator app, they set one "
            "up first.",
            class_="muted",
        ),
        el("p", el("code", temp_password)),
        *deadline,
        el("p", el("a", "← Users", href="/ui/users")),
        class_="card",
    )
    return page("Temporary password", body, active="users")


def enrolment_code_page(
    username: str,
    code: str,
    expires_at: float,
    *,
    replaced: bool = False,
    heading: str = "Enrolment code issued",
) -> Markup:
    """The one-time result of an enrolment-code issue (ADR 0207 section 4), shown once and never
    stored or logged. It states the handover rule, since the code is worth only what the handover
    checks: confirm who is asking by something the directory password does not give, and never send
    it through the account's own mail or chat."""
    when = _deadline_stamp(expires_at)
    deadline = (
        el("p", f"It stops working at {when}, and works once.", class_="muted")
        if when is not None
        else Markup("")
    )
    body = el(
        "div",
        el("h1", heading),
        el(
            "p",
            f"Give this code to {username} yourself, after confirming who is asking in person, by "
            "a call-back to a number on file, or through your organization's identity check. Do "
            "not send it by the account's own mail or chat: the directory password may open them. "
            "It is shown once.",
            class_="muted",
        ),
        el("p", el("code", code)),
        deadline,
        el("p", "It replaces the code issued before it.", class_="muted")
        if replaced
        else Markup(""),
        el("p", el("a", "Back to Users", href="/ui/users")),
        class_="card",
    )
    return page("Enrolment code", body, active="users")


# --- roles ---------------------------------------------------------------------


def roles_page(roles: Sequence[RoleInfo]) -> Markup:
    """All assignable roles: the six fixed built-ins plus admin-defined custom roles (ADR 0045)."""
    rows: list[list[object]] = []
    for role in roles:
        name: object = (
            role.display_name
            if role.builtin
            # Encoded like the update/delete actions below, which carry this same value. Leaving it
            # bare rested on role ids being `custom:` + uuid4().hex -- the trusted-identifier
            # argument BACKLOG #1107 names as its live trap -- and made one file disagree with
            # itself about the context of one value.
            else el("a", role.display_name, href=f"/ui/roles/{_seg(role.id)}/edit")
        )
        rows.append(
            [
                name,
                role.id,
                "built-in" if role.builtin else "custom",
                ", ".join(role.permissions),
            ]
        )
    return page(
        "Roles",
        el("h1", "Roles"),
        _admin_links("roles"),
        el("p", el("a", "+ New custom role", href="/ui/roles/new")),
        el(
            "p",
            "Built-in roles are fixed; a custom role grants a named subset of the permission "
            "catalog (never user administration, approvals, or DR).",
            class_="muted",
        ),
        rows_table(["Role", "Id", "Type", "Permissions"], rows),
        active="users",
    )


def _permission_checkboxes(catalog: Sequence[str], checked: Iterable[str]) -> list[object]:
    chosen = set(checked)
    return [
        el(
            "label",
            el("input", type="checkbox", name="permissions", value=perm, checked=perm in chosen),
            f" {perm}",
            class_="check",
        )
        for perm in catalog
    ]


def role_form_page(
    catalog: Sequence[str],
    *,
    role: CustomRoleInfo | None = None,
    error: str | None = None,
    display_name: str | None = None,
    description: str | None = None,
    checked: Iterable[str] | None = None,
) -> Markup:
    """Create (``role is None``) or edit a custom role (an ``unlock`` page).

    ``display_name``/``description``/``checked`` override the role's stored values when re-rendering a
    rejected submit, so typed input isn't lost.
    """
    name_value = display_name if display_name is not None else (role.display_name if role else "")
    desc_value = (
        description if description is not None else (role.description or "" if role else "")
    )
    perm_checked = checked if checked is not None else (role.permissions if role else ())
    action = f"/ui/roles/custom/{_seg(role.id)}/update" if role else "/ui/roles/custom"
    form = el(
        "form",
        el("label", "Name", el("input", name="display_name", value=name_value, autofocus=True)),
        el("label", "Description", el("input", name="description", value=desc_value)),
        el("fieldset", el("legend", "Permissions"), *_permission_checkboxes(catalog, perm_checked)),
        el("button", "Save role" if role else "Create role", type="submit"),
        method="post",
        action=action,
        class_="login",
    )
    extras: list[object] = []
    if role:
        extras.append(
            el(
                "form",
                el("button", "Delete role", type="submit"),
                method="post",
                action=f"/ui/roles/custom/{_seg(role.id)}/delete",
                class_="ctl",
            )
        )
    title = "Edit custom role" if role else "New custom role"
    body = el("div", el("h1", title), _banner(error), form, *extras, class_="card")
    return page(title, body, el("p", el("a", "← Roles", href="/ui/roles")), active="users")


# --- AD group mappings -----------------------------------------------------------

#: The example full DN each group input shows. A placeholder only: nothing is stored from it.
_GROUP_DN_EXAMPLE = "CN=MF-Admins,OU=Groups,DC=example,DC=com"


def _map_rows(
    pairs: Sequence[tuple[str, Markup]],
    blank: Markup,
    blanks: int = 3,
) -> list[object]:
    """Rows of an ``ad_group`` input and its partner (existing entries + a few blank rows; empty
    rows are ignored on save).

    Each group input shows an example full DN, because both group maps refuse a short name
    (BACKLOG #2610, #3222)."""
    rows: list[object] = []
    for value, partner in [*pairs, *[("", blank)] * blanks]:
        group = el("input", name="ad_group", value=value, placeholder=_GROUP_DN_EXAMPLE)
        rows.append(el("div", group, partner, class_="maprow"))
    return rows


def _role_select(roles: Sequence[RoleInfo], selected: str = "") -> Markup:
    options: list[object] = [el("option", "", value="")]
    for role in roles:
        options.append(el("option", role.id, value=role.id, selected=role.id == selected or None))
    return el("select", *options, name="role")


def ad_groups_page(
    map_entries: Sequence[AdGroupMapEntry],
    scope_entries: Sequence[AdGroupScopeEntry],
    roles: Sequence[RoleInfo],
    *,
    error: str | None = None,
) -> Markup:
    """Both AD-group mappings (group→role and group→channel scope), each saved as a full replacement.

    Rows with an empty group or an unselected role/channel are dropped on save — the blank tail rows
    exist to add entries without any client-side scripting (CSP: no inline JS).
    """
    role_rows = _map_rows(
        [(e.ad_group, _role_select(roles, e.role)) for e in map_entries],
        _role_select(roles),
    )
    role_form = el(
        "form",
        *role_rows,
        el("button", "Save role map", type="submit"),
        method="post",
        action="/ui/ad-groups/map",
        class_="ctl",
    )
    scope_rows = _map_rows(
        [
            (e.ad_group, el("input", name="channel", value=e.channel, placeholder="channel or *"))
            for e in scope_entries
        ],
        el("input", name="channel", value="", placeholder="channel or *"),
    )
    scope_form = el(
        "form",
        *scope_rows,
        el("button", "Save scope map", type="submit"),
        method="post",
        action="/ui/ad-groups/scope-map",
        class_="ctl",
    )
    return page(
        "AD group mappings",
        el("h1", "AD group mappings"),
        _admin_links("ad-groups"),
        _banner(error),
        el(
            "div",
            el("h2", "Group → role"),
            el("p", "AD users receive the mapped roles at sign-in.", class_="muted"),
            role_form,
            class_="card",
        ),
        el(
            "div",
            el("h2", "Group → channel scope"),
            el("p", "Channel ", el("code", "*"), " grants all channels.", class_="muted"),
            scope_form,
            class_="card",
        ),
        active="users",
    )


# Nav registration (append-at-tail): ONE entry for the admin area; Roles + AD mappings cross-link.
register_nav("users", "/ui/users", "Users")
