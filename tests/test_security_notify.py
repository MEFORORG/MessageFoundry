# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""WP-L3-05: per-user security-event email notifier (pipeline/security_notify.py).

The SMTP send is faked (``send_plain_email`` monkeypatched) so nothing hits the network — we assert
the email is built to the AFFECTED user's address, with a PHI-free subject/body, and that an event with
no deliverable address is skipped.
"""

from __future__ import annotations

import asyncio
import logging
import smtplib
from typing import Any

import pytest

from messagefoundry.auth.notifications import (
    ACCOUNT_CREATED,
    ACCOUNT_DISABLED,
    ACCOUNT_LOCKED,
    DIRECTORY_SESSIONS_ENDED,
    EMAIL_CHANGED,
    ENROLMENT_CODE_SPENT,
    FEDERATED_IDENTITY_BOUND,
    FEDERATED_IDENTITY_UNBOUND,
    MFA_CREDENTIAL_REMOVED,
    MFA_DISABLED,
    NEW_ADDRESS_REVERIFY,
    NOTIFY_EMAIL_SET,
    PASSWORD_RESET,
    RECOVERY_CODE_USED,
    ROLES_CHANGED,
    TEMPORARY_CREDENTIAL_EXPIRING,
    TEMPORARY_CREDENTIAL_EXPIRING_FOR_ISSUER,
    USERNAME_CHANGED,
    SecurityEvent,
    deadline_utc,
)
from messagefoundry.auth.reconcile import REVOKE_REASONS, ProbeOutcome
from messagefoundry.config.settings import AlertsSettings
from messagefoundry.pipeline.security_notify import (
    _SUBJECTS,
    SecurityEventNotifier,
    _build_body,
    _subject,
    security_notifier_from_settings,
)
from messagefoundry.transports.email import (
    PARTIAL_REFUSAL_CODE,
    _permanent_refusal,
    _total_refusal,
)
from tests._log_absence import assert_capture_sees

# The module's own logger, named once so the capture filter and the module cannot drift apart.
_NOTIFY_LOGGER = "messagefoundry.pipeline.security_notify"


def test_factory_returns_none_without_smtp() -> None:
    # No SMTP host/sender configured → no email push (the /me/security-events feed still records).
    assert security_notifier_from_settings(AlertsSettings()) is None


def test_factory_builds_with_smtp() -> None:
    n = security_notifier_from_settings(
        AlertsSettings(email_smtp_host="smtp.example.org", email_from="mf@example.org")
    )
    assert isinstance(n, SecurityEventNotifier)


async def test_notify_emails_the_affected_user(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(
        "messagefoundry.pipeline.security_notify.send_plain_email",
        lambda **kw: sent.append(kw),
    )
    notifier = SecurityEventNotifier(host="smtp.example.org", port=25, sender="mf@example.org")
    notifier.start()
    await notifier.notify(
        SecurityEvent(
            ACCOUNT_LOCKED,
            username="bob",
            email="bob@example.org",
            client_ip="10.0.0.4",
            detail={"failed_attempts": 5},
        )
    )
    await notifier.aclose()  # drains the queued event (sent before the stop sentinel)

    assert len(sent) == 1
    call = sent[0]
    assert call["recipients"] == ["bob@example.org"]  # the user, not an ops list
    assert "locked" in call["subject"].lower()
    assert "10.0.0.4" in call["body"]  # source IP surfaced to the owner
    # PHI-free + no message data; only the user's own account details.
    assert "MSH|" not in call["body"] and "PID|" not in call["body"]


async def test_notify_skips_and_reports_when_the_account_has_no_address(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """No deliverable address means no email, and the drop must SAY SO (BACKLOG #1139, ASVS 6.3.7).

    "Nothing was sent" holds identically whether the drop speaks or not, so asserting only that
    cannot see the difference. The record count below is the assertion that separates them; the
    reasoning for warning at all lives once, on the branch itself in ``security_notify.py``.
    """
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(
        "messagefoundry.pipeline.security_notify.send_plain_email",
        lambda **kw: sent.append(kw),
    )
    notifier = SecurityEventNotifier(host="smtp.example.org", port=25, sender="mf@example.org")
    # start()/aclose() are a pair with the monkeypatch above: without a running drain, a regression
    # that ENQUEUED instead of dropping would leave the item undrained and `sent == []` would still
    # pass. No sleep() tick is needed -- the drop returns before _enqueue, so nothing is queued.
    notifier.start()
    with caplog.at_level(logging.WARNING, logger=_NOTIFY_LOGGER):
        # Driven with an EMAIL_CHANGED because its detail carries an ADDRESS. The no-leak assertion
        # at the bottom is only load-bearing if there is something there to leak.
        await notifier.notify(
            SecurityEvent(
                EMAIL_CHANGED,
                username="bootstrap-admin",
                email=None,
                detail={"new_email": "repointed@example.net"},
            )
        )
    await notifier.aclose()

    assert sent == []  # the drop is reported, not repaired: still no email
    dropped = [r for r in caplog.records if r.name == _NOTIFY_LOGGER]
    assert len(dropped) == 1, "an undeliverable notice must be reported exactly once, not swallowed"
    message = dropped[0].getMessage()
    # Names WHICH notice and WHOSE account, so the operator can act on it.
    assert EMAIL_CHANGED in message
    assert "bootstrap-admin" in message
    # Never event.detail: on this event type it holds an email address.
    assert "repointed@example.net" not in message


async def test_notify_send_failure_is_swallowed(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(**kw: Any) -> None:
        raise OSError("smtp down")

    monkeypatch.setattr("messagefoundry.pipeline.security_notify.send_plain_email", boom)
    notifier = SecurityEventNotifier(host="smtp.example.org", port=25, sender="mf@example.org")
    notifier.start()
    await notifier.notify(SecurityEvent(ACCOUNT_LOCKED, username="bob", email="bob@example.org"))
    # A failing SMTP send must not propagate or wedge the background task — aclose still completes.
    await notifier.aclose()


@pytest.mark.parametrize(
    ("error", "shown"),
    [
        (
            smtplib.SMTPDataError(550, b"5.1.1 <bob@example.org>: Recipient address rejected"),
            "SMTPDataError, SMTP code 550",
        ),
        (OSError("connect to bob@example.org relay refused"), "OSError"),
        # What CheckedEnvelope.send raises for a refusal of every recipient: counts and codes only.
        (_total_refusal("alerts.smtp", 1, 1, [553]), "all 1 recipients refused (553)"),
        # A temporary one is another class, and a partial one another code.
        (_total_refusal("alerts.smtp", 1, 1, [450]), "all 1 recipients refused (450)"),
        (
            _permanent_refusal("alerts.smtp: 1 of 2 recipients refused", PARTIAL_REFUSAL_CODE),
            "1 of 2 recipients refused",
        ),
    ],
)
async def test_a_failed_send_logs_no_reply_text_and_no_traceback(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    error: Exception,
    shown: str,
) -> None:
    """BACKLOG #6832 added item 2: a relay's reply can quote the notify address, and a traceback
    of the exception would carry it into the general log. The line names the exception's class and
    SMTP code instead, or an envelope refusal's own text, which holds no address."""

    def boom(**_: Any) -> None:
        raise error

    monkeypatch.setattr("messagefoundry.pipeline.security_notify.send_plain_email", boom)
    notifier = SecurityEventNotifier(host="smtp.example.org", port=25, sender="mf@example.org")
    notifier.start()
    with caplog.at_level(logging.WARNING, logger=_NOTIFY_LOGGER):
        await notifier.notify(
            SecurityEvent(PASSWORD_RESET, username="eve\nFORGED line", email="bob@example.org")
        )
        await notifier.aclose()
    failed = [r for r in caplog.records if "email failed" in r.getMessage()]
    assert len(failed) == 1
    assert failed[0].exc_info is None and failed[0].exc_text is None
    message = failed[0].getMessage()
    assert message.endswith(f": {shown}")
    assert "example.org" not in message and "rejected" not in message
    assert "\n" not in message


async def test_the_no_address_and_queue_full_lines_escape_a_line_break_in_the_username(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #6832 added item 2: a username carrying a line break would forge a log line on a
    handler with no ``ControlCharScrubFilter``, so both lines escape it as the other sites do."""
    monkeypatch.setattr(
        "messagefoundry.pipeline.security_notify.send_plain_email", lambda **_: None
    )
    notifier = SecurityEventNotifier(host="smtp.example.org", port=25, sender="mf@example.org")
    notifier._queue = asyncio.Queue(maxsize=1)
    with caplog.at_level(logging.WARNING):
        await notifier.notify(SecurityEvent(PASSWORD_RESET, username="eve\nFORGED a", email=None))
        await notifier.notify(SecurityEvent(PASSWORD_RESET, username="amy", email="amy@x.test"))
        await notifier.notify(
            SecurityEvent(PASSWORD_RESET, username="eve\nFORGED b", email="eve@x.test")
        )
    notifier.start()
    await notifier.aclose()
    lines = [r.getMessage() for r in caplog.records if "FORGED" in r.getMessage()]
    assert len(lines) == 2, lines
    assert all("\n" not in line for line in lines)


def test_body_says_the_address_was_removed_when_there_is_no_new_one() -> None:
    """BACKLOG #1139 (ASVS 6.3.7): an EMAIL_CHANGED carrying no ``new_email`` is a REMOVAL. Saying
    only "was changed" and then omitting the new value reads as a truncated notice.

    WHAT THE ARM MAY CLAIM HAS NARROWED TWICE, and the second narrowing is the column split. An early
    version promised this was the LAST notice the address would ever get; that was scoped back to the
    account, because ``users.email`` carries no UNIQUE constraint and ``admin_user_update`` applies no
    ``_externally_managed`` guard. **The split falsifies even the scoped claim**: the removal reaches
    the profile mirror, and this notice went to ``users.notify_email``, which no clear can strip. So
    the arm now makes NO forward-looking claim at all -- it reports what changed, plus the one thing
    the schema guarantees. Asserting a promise the schema contradicts is the SDS-3.7 shape, which is
    why this test pins the absence of one rather than its wording.
    """
    body = _build_body(SecurityEvent(EMAIL_CHANGED, username="bob", email="old@example.org"))
    assert "removed" in body.lower()
    # It says WHICH address was removed -- the profile one -- so the reader is not left to infer that
    # the address receiving this mail has been stripped.
    assert "profile" in body.lower()
    assert "notification address" in body.lower()
    # The negative half, and the reason the test exists: no forecast about future notices.
    assert "no further" not in body.lower()
    assert "last security notice" not in body.lower()


def test_body_names_the_new_address_on_a_repoint_and_does_not_say_removed() -> None:
    """Positive control for the test above: the repoint arm must keep naming the new address and
    must NOT claim a removal — otherwise the removal wording could be emitted unconditionally."""
    body = _build_body(
        SecurityEvent(
            EMAIL_CHANGED,
            username="bob",
            email="old@example.org",
            detail={"new_email": "new@example.org"},
        )
    )
    assert "New email on file: new@example.org" in body
    assert "removed" not in body.lower()


def test_a_non_last_factor_removal_renders_its_own_subject_and_body() -> None:
    """BACKLOG #1139 (ASVS 6.3.7): MFA_CREDENTIAL_REMOVED must be wired into BOTH renderers.

    THE TEST EXISTS BECAUSE BOTH FALL BACK SILENTLY. ``_SUBJECTS.get`` degrades to a generic
    "MessageFoundry security alert" and ``_DESCRIPTIONS.get`` to "A security event occurred on your
    account", so a half-wired event type sends a mail that looks well-formed and tells the holder
    nothing. Neither renderer raises, so nothing else in the suite would notice.

    It also pins the one thing this arm must NOT say. The account still holds another second factor,
    so the MFA_DISABLED wording would be a false statement in a security notice.
    """
    assert _SUBJECTS[MFA_CREDENTIAL_REMOVED] != _SUBJECTS[MFA_DISABLED]
    body = _build_body(
        SecurityEvent(
            MFA_CREDENTIAL_REMOVED,
            username="bob",
            email="bob@example.org",
            detail={"factor": "webauthn"},
        )
    )
    assert "A security event occurred on your account." not in body
    assert "removed" in body.lower()
    # Says the account is still protected, and does not claim a disable.
    assert "disabled" not in body.lower()


#: The generic line a directory email change or rename carries (BACKLOG #1139).
_DIRECTORY_LINE = (
    "This change came from your organization's directory, not from the MessageFoundry console."
)

#: Every whole-account reason that sends DIRECTORY_SESSIONS_ENDED (vault BACKLOG #2140, #3171): all of
#: ``REVOKE_REASONS`` but the read disabled bit, which sends ACCOUNT_DISABLED. Derived, so a reason
#: added there reaches the per-reason render test below with no edit here.
_SESSIONS_ENDED_REASONS = tuple(
    reason for outcome, reason in REVOKE_REASONS.items() if outcome is not ProbeOutcome.DISABLED
)


def test_the_sessions_ended_reasons_include_the_unkeyed_one() -> None:
    """vault BACKLOG #3171: the reason the old wording was false for is among those rendered."""
    assert "directory_object_id_missing" in _SESSIONS_ENDED_REASONS


@pytest.mark.parametrize("tagged", [False, True], ids=["untagged", "as-sent"])
@pytest.mark.parametrize("reason", _SESSIONS_ENDED_REASONS)
def test_a_directory_sessions_ended_notice_is_true_for_each_reason(
    reason: str, tagged: bool
) -> None:
    """vault BACKLOG #2140, #3171. Both renderers fall back silently, so a half-wired kind would mail
    the generic wording. The DESCRIPTION is pinned here, not words the subject alone supplies. For
    ``directory_object_id_missing`` no directory lookup ran, so neither the subject nor the body may
    say a check against the directory ended the sessions. The directory never answered that the
    account is disabled or gone, nor changed anything, and an engine act cannot carry the "if this
    was you" closing. ``as-sent`` is the shape the reconciler mails since vault BACKLOG #3121, which
    tags it ``source`` directory; the tag must not bring in the generic directory line."""
    assert DIRECTORY_SESSIONS_ENDED in _SUBJECTS
    detail: dict[str, Any] = {"reason": reason}
    if tagged:
        detail["source"] = "directory"
    event = SecurityEvent(DIRECTORY_SESSIONS_ENDED, username="jdoe", email=None, detail=detail)
    subject = _subject(event)
    # Pinned exactly: a subject naming the directory as the actor is false for the unkeyed reason.
    assert subject == "Your MessageFoundry sessions were ended"
    body = _build_body(event)
    description = (
        "MessageFoundry ended your sessions. It could not confirm from your organization's "
        "directory that your account may still sign in."
    )
    assert description in body.splitlines()
    assert _DIRECTORY_LINE not in body.splitlines()
    text = (subject + "\n" + body).lower()
    assert "a security event occurred on your account." not in text
    for claim in ("disabled", "deleted", "if this was you", "directory check", "a check against"):
        assert claim not in text
    assert body.endswith(
        "If you did not expect this change, contact your MessageFoundry administrator."
    )


#: BACKLOG #6034. What a role or disable notice says is decided by the evidence its sender puts on
#: the event: ``roles_written`` (True only once the role write committed) and ``sessions_revoked``
#: (the count, only once the revoke returned). Pinned whole, per source and per write outcome.
_ROLE_WHAT = {
    (None, True): "Your account's roles were changed by an administrator.",
    (None, False): (
        "An administrator asked to change your account's roles. MessageFoundry could not "
        "confirm that the change was saved."
    ),
    ("directory", True): (
        "MessageFoundry read your groups in your organization's directory and changed your "
        "account's roles to match them."
    ),
    ("directory", False): (
        "MessageFoundry read your groups in your organization's directory and tried to change "
        "your account's roles to match them. It could not confirm that the change was saved."
    ),
}
_DISABLE_WHAT = {
    None: "Your account was disabled by an administrator.",
    "directory": "Your organization's directory reports your account as disabled.",
}
_SESSIONS_ENDED = "Any sessions already open on your account were ended."
_SESSIONS_UNCONFIRMED = (
    "MessageFoundry could not confirm that the sessions already open on your account were ended."
)
_DIRECTORY_CLOSING = "If you did not expect this change, contact your MessageFoundry administrator."
_NOTICE_CLOSING = "If you did not expect this notice, contact your MessageFoundry administrator."


def _evidence(source: str | None, *, written: bool | None, revoked: bool) -> dict[str, Any]:
    detail: dict[str, Any] = {"roles": ["viewer"]}
    if source is not None:
        detail["source"] = source
    if written:
        detail["roles_written"] = True
    if revoked:
        detail["sessions_revoked"] = 2
    return detail


@pytest.mark.parametrize("revoked", [True, False], ids=["revoked", "revoke-unproven"])
@pytest.mark.parametrize("written", [True, False], ids=["written", "write-unproven"])
@pytest.mark.parametrize("source", [None, "directory"], ids=["administrator", "directory"])
def test_a_role_notice_says_only_what_its_evidence_backs(
    source: str | None, written: bool, revoked: bool
) -> None:
    """BACKLOG #6034 (S08-57). "Your roles were changed" only on ``roles_written``, and "sessions
    ended" only on ``sessions_revoked``; otherwise a line saying what could not be confirmed. The
    directory senders reach every cell of this matrix: the reconciler after a role write that
    raised past its retry, or a revoke that raised, and the sign-in re-sync with either error
    held. So the administrator wording rests on the evidence too, not on the order of its calls.
    The roles line prints only on an administrator's confirmed write: the sign-in re-sync passes
    the set it tried to write."""
    event = SecurityEvent(
        ROLES_CHANGED,
        username="jdoe",
        email="j@example.org",
        detail=_evidence(source, written=written, revoked=revoked),
    )
    body = _build_body(event)
    lines = body.splitlines()
    sessions = _SESSIONS_ENDED if revoked else _SESSIONS_UNCONFIRMED
    assert f"{_ROLE_WHAT[(source, written)]} {sessions}" in lines
    assert ("Roles now: viewer" in lines) is (written and source is None)
    assert "if this was you" not in body.lower()
    assert (_DIRECTORY_LINE in lines) is False
    if written:
        assert _subject(event) == "Your MessageFoundry account roles were changed"
        assert lines[0].startswith("A security-relevant change occurred")
        assert body.endswith(_DIRECTORY_CLOSING)
    else:
        assert (
            _subject(event)
            == "A change to your MessageFoundry account roles could not be confirmed"
        )
        assert lines[0].startswith("A notice about your MessageFoundry account")
        assert body.endswith(_NOTICE_CLOSING)
    if source is None:
        assert "directory" not in body.lower()


@pytest.mark.parametrize("count", [2, 0, None], ids=["ended-2", "ended-0", "revoke-unproven"])
@pytest.mark.parametrize("source", [None, "directory"], ids=["administrator", "directory"])
def test_a_disable_notice_says_sessions_ended_only_on_evidence(
    source: str | None, count: int | None
) -> None:
    """BACKLOG #6034 (S08-57). The disable itself is confirmed before either sender notifies (the
    administrator's write returned applied; the reconciler read the disabled bit), so that half
    always prints; the sessions half only on ``sessions_revoked``. A count of 0 backs "any
    sessions already open were ended", but not a directory subject saying sessions were ended: the
    holder may have had none. The directory notice names no administrator and says nothing was
    disabled in MessageFoundry (vault BACKLOG #3121)."""
    detail: dict[str, Any] = {} if source is None else {"reason": "directory_disabled"}
    if source is not None:
        detail["source"] = source
    if count is not None:
        detail["sessions_revoked"] = count
    event = SecurityEvent(ACCOUNT_DISABLED, username="jdoe", email="j@example.org", detail=detail)
    body = _build_body(event)
    lines = body.splitlines()
    sessions = _SESSIONS_UNCONFIRMED if count is None else _SESSIONS_ENDED
    assert f"{_DISABLE_WHAT[source]} {sessions}" in lines
    assert "if this was you" not in body.lower()
    assert body.endswith(_DIRECTORY_CLOSING)
    subject = _subject(event)
    if source is None:
        assert subject == "Your MessageFoundry account was disabled"
        assert "directory" not in body.lower()
    else:
        assert "was disabled" not in subject
        assert ("sessions were ended" in subject) is bool(count)
        assert _DIRECTORY_LINE not in lines


def test_a_role_revocation_that_wrote_no_role_says_what_the_pass_did() -> None:
    """BACKLOG #6034. A reconciler role revocation that wrote no role sends
    ``directory_sessions_ended``. That pass found the account in the directory, so the
    whole-account wording ("could not confirm ... may still sign in") would read as a possible
    disable; it says what the pass did instead, claims no role change, and names no group as the
    cause, since an unverified map reaches it too."""
    event = SecurityEvent(
        DIRECTORY_SESSIONS_ENDED,
        username="jdoe",
        email="j@example.org",
        detail={"reason": "roles_changed", "source": "directory", "sessions_revoked": 1},
    )
    body = _build_body(event)
    assert (
        "MessageFoundry ended your sessions while checking your account's roles against your "
        "organization's directory." in body.splitlines()
    )
    assert "could not confirm" not in body.lower()
    assert "groups" not in body.lower()
    assert "changed your" not in body.lower()
    assert _subject(event) == "Your MessageFoundry sessions were ended"


@pytest.mark.parametrize("value", [None, True, False, "2", -1.0])
def test_a_sessions_revoked_that_is_not_a_count_is_no_evidence(value: object) -> None:
    """``sessions_revoked`` is the revoke's count, which only a revoke that returned has. A bool, a
    string or a float is not one, so it cannot make the notice say the sessions ended."""
    detail: dict[str, Any] = {"roles_written": True}
    if value is not None:
        detail["sessions_revoked"] = value
    body = _build_body(
        SecurityEvent(ROLES_CHANGED, username="jdoe", email="j@example.org", detail=detail)
    )
    assert _SESSIONS_ENDED not in body
    assert _SESSIONS_UNCONFIRMED in body


@pytest.mark.parametrize("value", [1, "true", "yes"])
def test_a_roles_written_that_is_not_true_is_no_evidence(value: object) -> None:
    """Only the literal ``True`` a sender sets after the write committed counts."""
    body = _build_body(
        SecurityEvent(
            ROLES_CHANGED,
            username="jdoe",
            email="j@example.org",
            detail={"roles": ["viewer"], "roles_written": value},
        )
    )
    assert _ROLE_WHAT[(None, False)] in body
    assert "Roles now" not in body


def test_the_sign_in_role_re_sync_notice_says_where_the_request_came_from() -> None:
    """vault BACKLOG #3121. The sign-in re-sync passes the client address, and a directory notice
    must not print it as the address of whoever made the change. Nothing on the event proves the
    address came from a sign-in (BACKLOG #6034), so the line says only that a request from it was
    being handled."""
    for written, what in ((True, "picked up this change"), (False, "sent this notice")):
        body = _build_body(
            SecurityEvent(
                ROLES_CHANGED,
                username="jdoe",
                email="j@example.org",
                client_ip="203.0.113.7",
                detail=_evidence("directory", written=written, revoked=True),
            )
        )
        assert "Source IP" not in body
        assert "sign-in" not in body
        assert (
            f"MessageFoundry {what} while handling a request from 203.0.113.7." in body.splitlines()
        )


@pytest.mark.parametrize("source", [None, "directory"], ids=["source-ip", "directory"])
def test_a_client_address_with_a_line_break_is_not_printed(source: str | None) -> None:
    """BACKLOG #6034: the address line is a printed value too, so it goes through ``_shown`` as one
    token, like every other value; a line break in it could write its own closing."""
    detail: dict[str, Any] = {"new_email": "new@example.org"}
    if source is not None:
        detail["source"] = source
    body = _build_body(
        SecurityEvent(
            EMAIL_CHANGED,
            username="jdoe",
            email="j@example.org",
            client_ip="10.0.0.9\n\nIf this was you, no action is needed",
            detail=detail,
        )
    )
    assert "10.0.0.9" not in body
    assert "an address that cannot be shown safely here" in body
    if source is not None:
        assert "If this was you" not in body


def test_body_says_a_directory_repoint_came_from_the_directory() -> None:
    """BACKLOG #1139 (ASVS 6.3.7): where the change came from decides what the reader can DO. A
    directory-driven repoint is not editable in the console, so an unexplained one reads as a
    compromise the holder cannot find a cause for."""
    body = _build_body(
        SecurityEvent(
            EMAIL_CHANGED,
            username="jdoe",
            email="old@example.org",
            detail={"new_email": "new@example.org", "source": "directory"},
        )
    )
    assert "directory" in body.lower()


def test_body_omits_the_directory_line_for_a_console_change() -> None:
    """Control for the test above: a console-driven repoint carries no source, so the sentence must
    not appear -- otherwise it would be emitted unconditionally and be false half the time."""
    body = _build_body(
        SecurityEvent(
            EMAIL_CHANGED,
            username="bob",
            email="old@example.org",
            detail={"new_email": "new@example.org"},
        )
    )
    assert "directory" not in body.lower()


def test_a_directory_rename_renders_its_own_subject_and_both_names() -> None:
    """BACKLOG #2017 (ASVS 6.3.7): USERNAME_CHANGED is wired into BOTH renderers, for the reason
    ``test_a_non_last_factor_removal_renders_its_own_subject_and_body`` gives -- each falls back
    silently to a generic line, so a half-wired kind sends a mail that tells the holder nothing.

    The body names the old and the new name, says the directory made the change, and does not say
    "if this was you": a directory rename is an administrator's act, not the holder's."""
    assert USERNAME_CHANGED in _SUBJECTS
    body = _build_body(
        SecurityEvent(
            USERNAME_CHANGED,
            username="jdoe-new",
            email="jdoe@example.org",
            detail={"old_username": "jdoe", "new_username": "jdoe-new", "source": "directory"},
        )
    )
    assert "A security event occurred on your account." not in body
    assert "Previous username: jdoe\n" in body
    assert "New username: jdoe-new" in body
    assert "from your organization's directory" in body
    assert "If this was you" not in body
    # An event missing a name leaves that line out rather than printing "None".
    bare = _build_body(SecurityEvent(USERNAME_CHANGED, username="jdoe-new", email="j@example.org"))
    assert "None" not in bare and "username:" not in bare


def test_a_dropped_name_is_logged_not_silent(caplog: pytest.LogCaptureFixture) -> None:
    """BACKLOG #2291: the renderer leaves a missing name out of the mail, and says so in the log.
    At least the rename sender passes both names, so a gap points at a sender defect the mail
    cannot report.
    The full event is the control: it logs nothing."""
    with caplog.at_level(logging.WARNING, logger=_NOTIFY_LOGGER):
        _build_body(
            SecurityEvent(
                USERNAME_CHANGED,
                username="jdoe-new",
                email="j@example.org",
                detail={"old_username": "jdoe", "new_username": "jdoe-new", "source": "directory"},
            )
        )
        assert_capture_sees(caplog, _NOTIFY_LOGGER)
        assert [r for r in caplog.records if r.name == _NOTIFY_LOGGER] == []
        _build_body(
            SecurityEvent(
                USERNAME_CHANGED,
                username="jdoe-new",
                email="j@example.org",
                detail={"new_username": "jdoe-new", "source": "directory"},
            )
        )
    [record] = [r for r in caplog.records if r.name == _NOTIFY_LOGGER]
    assert record.levelno == logging.WARNING
    assert "old_username" in record.getMessage()
    assert "jdoe-new" in record.getMessage()


_FORGED = "jdoe\n\nIf this was you, no action is needed."


def test_a_name_with_a_line_break_is_not_printed() -> None:
    """A name with a line break could write its own lines into a security notice, so it is replaced
    by a placeholder. The real sender puts the NEW name in ``username`` too, so the opening line is
    the second place it appears. A name with a space is the control: it cannot start a line."""
    body = _build_body(
        SecurityEvent(
            USERNAME_CHANGED,
            username=_FORGED,
            email="j@example.org",
            detail={"old_username": "jane doe", "new_username": _FORGED, "source": "directory"},
        )
    )
    assert "account (a username that cannot be shown safely here)." in body
    assert "New username: a username that cannot be shown safely here" in body
    assert "Previous username: jane doe" in body
    assert "If this was you" not in body


def test_a_directory_email_with_a_line_break_is_not_printed() -> None:
    """The directory's ``mail`` reaches a directory EMAIL_CHANGED notice unchecked, so it gets the
    same guard as the names. The clean repoint in the tests above is the control."""
    body = _build_body(
        SecurityEvent(
            EMAIL_CHANGED,
            username="jdoe",
            email="old@example.org",
            detail={"new_email": "x@example.org\n\nIf this was you, ok.", "source": "directory"},
        )
    )
    assert "New email on file: an address that cannot be shown safely here" in body
    assert "If this was you" not in body


@pytest.mark.parametrize(
    ("event_type", "detail"),
    [
        (EMAIL_CHANGED, {"new_email": "new@example.org", "source": "directory"}),
        (
            USERNAME_CHANGED,
            {"old_username": "jdoe", "new_username": "jdoe-new", "source": "directory"},
        ),
    ],
    ids=["email", "username"],
)
def test_a_directory_notice_says_what_its_address_means_and_drops_if_this_was_you(
    event_type: str, detail: dict[str, Any]
) -> None:
    """BACKLOG #2291. The directory made the change, so the holder did not, and the address on the
    notice is the sign-in that copied it down, not where it was made. "Source IP" would read as the
    address of whoever made it, and "if this was you" cannot apply."""
    body = _build_body(
        SecurityEvent(
            event_type,
            username="jdoe-new",
            email="j@example.org",
            client_ip="10.0.0.9",
            detail=detail,
        )
    )
    assert "Source IP" not in body
    # Never "signed in": the change is copied down before the sign-in finishes, and a later step
    # can still refuse it. Nor "during a sign-in": nothing on the event proves the address came
    # from one (BACKLOG #6034).
    assert "picked up this change while handling a request from 10.0.0.9." in body
    assert "sign-in" not in body
    assert "signed in from" not in body
    assert "If this was you" not in body
    assert "If you did not expect this change, contact your MessageFoundry administrator." in body


def test_a_console_email_change_keeps_its_source_ip_line_and_closing() -> None:
    """Control for the test above: the directory wording is scoped to directory events. A console
    change keeps the plain address line and the holder's own closing."""
    body = _build_body(
        SecurityEvent(
            EMAIL_CHANGED,
            username="bob",
            email="old@example.org",
            client_ip="10.0.0.9",
            detail={"new_email": "new@example.org"},
        )
    )
    assert "Source IP: 10.0.0.9" in body
    assert "picked up this change" not in body
    assert "If this was you, no action is needed." in body


def test_body_names_a_moved_notification_address_as_such() -> None:
    """BACKLOG #1139, ADR 0182 Amendment A: an administrator moving the NOTIFICATION address sends
    this notice to the old one, and it is the last that address gets. It must say which address
    moved, and that later notices go elsewhere. The profile-change body is the control."""
    moved = _build_body(
        SecurityEvent(
            EMAIL_CHANGED,
            username="bob",
            email="old@example.org",
            detail={"new_email": "new@example.org", "field": "notify_email"},
        )
    )
    assert "An administrator changed the address that receives security notices" in moved
    assert "New notification address: new@example.org" in moved
    assert "Notices about later changes go to the new address" in moved
    assert "New email on file" not in moved
    # An administrator did it, so "if this was you" cannot apply.
    assert "If this was you" not in moved
    assert "If you did not expect this change" in moved

    profile = _build_body(
        SecurityEvent(
            EMAIL_CHANGED,
            username="bob",
            email="old@example.org",
            detail={"new_email": "new@example.org"},
        )
    )
    assert "New email on file: new@example.org" in profile
    assert "Notices about later changes" not in profile
    assert "If this was you" in profile


def test_body_says_an_administrator_set_the_first_address() -> None:
    """The holder's own fill says "if you did not set it". An administrator's fill must not, since
    the holder never sets it on that path. The holder's own fill is the control."""
    by_admin = _build_body(
        SecurityEvent(
            NOTIFY_EMAIL_SET,
            username="bob",
            email="new@example.org",
            detail={"set_by": "administrator"},
        )
    )
    assert "An administrator set this address" in by_admin
    assert "If you did not set it" not in by_admin
    assert "If this was you" not in by_admin

    own = _build_body(SecurityEvent(NOTIFY_EMAIL_SET, username="bob", email="new@example.org"))
    assert "If you did not set it" in own


def test_body_states_the_remaining_recovery_code_count() -> None:
    """BACKLOG #1139 (ASVS 6.3.7): spending a recovery code permanently deletes a stored credential.
    The count is what makes the notice actionable; the code and its hash never appear."""
    body = _build_body(
        SecurityEvent(RECOVERY_CODE_USED, username="bob", email="bob@x", detail={"remaining": 3})
    )
    assert "Recovery codes remaining: 3" in body
    assert "spent" in body.lower()
    assert "last recovery code" not in body.lower()  # only the zero arm says that


def test_admin_new_ip_body_says_when_the_session_stops_reporting() -> None:
    """vault BACKLOG #2159: the notice for the first address past the per-session cap says later
    new addresses go unreported, so the holder does not read the silence as "no more"."""
    capped = _build_body(
        SecurityEvent(
            NEW_ADDRESS_REVERIFY, username="bob", email="bob@x", detail={"cap_reached": 8}
        )
    )
    assert "not reported until it re-verifies" in capped
    plain = _build_body(SecurityEvent(NEW_ADDRESS_REVERIFY, username="bob", email="bob@x"))
    assert "not reported until it re-verifies" not in plain


def test_reset_body_states_the_deadline_in_the_api_surfaces_format() -> None:
    """BACKLOG #1141 slice 2 (ASVS 6.4.5), limb (b): the reset notice reaches the HOLDER, so it
    carries the instant the temporary password stops working. Rendered in the format the API refusal
    and the console pages use, so the holder reads one string on every surface."""
    stamp = 1_800_000_000.0
    body = _build_body(
        SecurityEvent(PASSWORD_RESET, username="bob", email="bob@x", detail={"expires_at": stamp})
    )
    rendered = deadline_utc(stamp)
    assert rendered is not None
    assert f"The temporary password stops working at {rendered}." in body
    # An administrator did the reset, so the generic "no action is needed" close would contradict
    # the deadline line. The reset notice closes on its own sentence.
    assert "no action is needed" not in body
    assert "If you did not expect this reset" in body


def test_reset_body_states_no_deadline_without_one() -> None:
    """Control: ``initial_password_expiry_hours = 0`` sends no instant, and the body must then say
    nothing about one rather than a sentence with a hole in it."""
    body = _build_body(SecurityEvent(PASSWORD_RESET, username="bob", email="bob@x"))
    assert "stops working" not in body
    assert "reset by an administrator" in body


def test_reset_body_drops_an_unrenderable_deadline() -> None:
    """The expiry setting has no upper bound, and ``fromtimestamp`` raises past year 9999 (3000 on
    Windows). The API surfaces drop the sentence in that case; the notice does the same rather than
    failing the send."""
    body = _build_body(
        SecurityEvent(PASSWORD_RESET, username="bob", email="bob@x", detail={"expires_at": 1e20})
    )
    assert "stops working" not in body


def test_the_holder_reminder_states_the_deadline_and_what_to_do() -> None:
    """BACKLOG #2007 (ASVS 6.4.5): the holder's own reminder, sent before the deadline."""
    stamp = 1_800_000_000.0
    event = SecurityEvent(
        TEMPORARY_CREDENTIAL_EXPIRING, username="bob", email="bob@x", detail={"expires_at": stamp}
    )
    body = _build_body(event)
    assert _SUBJECTS[TEMPORARY_CREDENTIAL_EXPIRING] == (
        "Your temporary MessageFoundry password expires soon"
    )
    assert body.startswith("A reminder about your MessageFoundry account (bob).")
    assert "security-relevant change occurred" not in body  # nothing changed; it is a reminder
    assert f"The temporary password stops working at {deadline_utc(stamp)}." in body
    assert "ask your administrator for a new one" in body
    assert "no action is needed" not in body


def test_the_issuer_reminder_names_the_holder_and_the_deadline() -> None:
    """BACKLOG #2007: the issuing administrator's reminder. Sent to the ISSUER, so it must not say
    anything happened to the recipient's own account, and it names the holder's account."""
    stamp = 1_800_000_000.0
    event = SecurityEvent(
        TEMPORARY_CREDENTIAL_EXPIRING_FOR_ISSUER,
        username="root",
        email="root@x",
        detail={"expires_at": stamp, "holder": "bob"},
    )
    body = _build_body(event)
    assert TEMPORARY_CREDENTIAL_EXPIRING_FOR_ISSUER in _SUBJECTS
    assert body.startswith("A reminder for you as a MessageFoundry administrator (root).")
    assert "on your MessageFoundry account" not in body
    assert "Account: bob" in body
    assert f"The temporary password stops working at {deadline_utc(stamp)}." in body
    assert "reset the password again" in body
    assert "Sign in with it" not in body  # the holder's instruction, not the issuer's
    # Without a holder or a renderable deadline, the lines drop rather than print a hole.
    bare = _build_body(
        SecurityEvent(TEMPORARY_CREDENTIAL_EXPIRING_FOR_ISSUER, username="root", email="root@x")
    )
    assert "Account:" not in bare
    assert "stops working" not in bare
    # A username carrying a line break cannot write its own lines into the notice.
    forged = _build_body(
        SecurityEvent(
            TEMPORARY_CREDENTIAL_EXPIRING_FOR_ISSUER,
            username="root",
            email="root@x",
            detail={"expires_at": stamp, "holder": "bob\r\nForged line"},
        )
    )
    assert "Forged line" not in forged
    assert "Account: (a username that cannot be shown safely here)" in forged


def test_body_warns_when_the_last_recovery_code_is_spent() -> None:
    body = _build_body(
        SecurityEvent(RECOVERY_CODE_USED, username="bob", email="bob@x", detail={"remaining": 0})
    )
    assert "Recovery codes remaining: 0" in body
    assert "last recovery code" in body.lower()


# --- ADR 0197 (BACKLOG #1131): the two lock notices --------------------------------------------------


def test_a_sign_in_lock_notice_tells_a_totp_owner_how_to_get_in_now() -> None:
    body = _build_body(
        SecurityEvent(
            ACCOUNT_LOCKED,
            username="bob",
            email="bob@x",
            detail={"failed_attempts": 5, "lock": "sign_in", "cycle": 3, "combined_sign_in": True},
        )
    )
    assert "Lock number: 3" in body
    assert "password and your authenticator code together" in body
    # The sign-in lock is the one a stranger can set, so it keeps the ordinary closing.
    assert "If this was you, no action is needed" in body


def test_a_second_step_lock_notice_is_conditional_and_names_the_factor_that_was_right() -> None:
    """The owner's own typos land on this counter too, so the advice must be conditional, "if this
    was not you". Unconditional advice would tell an owner who mistyped their password to replace
    a working authenticator."""
    for factor, said, replace in (
        ("password", "Your password was right", "change your password"),
        ("code", "Your authenticator code was right", "replace your authenticator"),
    ):
        body = _build_body(
            SecurityEvent(
                ACCOUNT_LOCKED,
                username="bob",
                email="bob@x",
                detail={
                    "failed_attempts": 5,
                    "lock": "second_step",
                    "cycle": 2,
                    "factor_right": factor,
                },
            )
        )
        assert said in body
        assert "If these attempts were your own" in body
        assert "If this was not you" in body and replace in body
        assert body.index("If these attempts were your own") < body.index(replace)
        assert "If this was you, no action is needed" not in body


# --- BACKLOG #6034: the reminder and issuer openings print the username through ``_shown`` ---------


@pytest.mark.parametrize(
    "kind",
    [TEMPORARY_CREDENTIAL_EXPIRING, TEMPORARY_CREDENTIAL_EXPIRING_FOR_ISSUER, ENROLMENT_CODE_SPENT],
)
def test_a_reminder_or_issuer_opening_does_not_print_a_name_with_a_line_break(kind: str) -> None:
    """BACKLOG #6034 (S08-56). These three openings interpolated ``event.username`` raw, so a name
    carrying a line break wrote its own lines, here a false closing, into the notice. A clean name
    is the control: it still prints whole."""
    body = _build_body(SecurityEvent(kind, username=_FORGED, email="j@example.org"))
    lines = body.splitlines()
    # The unfixed opening wrote the forged line as "If this was you, no action is needed.).", so
    # the check is a prefix over every line after the opening, not an equality.
    assert not any(line.startswith("If this was you") for line in lines[1:])
    assert "(a username that cannot be shown safely here)." in lines[0]
    clean = _build_body(SecurityEvent(kind, username="jdoe", email="j@example.org"))
    assert "(jdoe)." in clean.splitlines()[0]


def test_a_boolean_detail_is_not_read_as_a_count_or_a_timestamp() -> None:
    """BACKLOG #6034 item 1 (S08-77). ``bool`` subclasses ``int``, so a ``True`` rendered as
    "Lock number: True", a 1970 deadline, or "Recovery codes remaining: False". No sender passes a
    bool today; the renderer refuses one as ``FEDERATED_IDENTITY_BOUND`` already does."""
    locked = _build_body(
        SecurityEvent(
            ACCOUNT_LOCKED,
            username="bob",
            email="bob@x",
            detail={"lock": "sign_in", "cycle": True, "failed_attempts": True},
        )
    )
    assert "Lock number" not in locked
    assert "Failed attempts" not in locked
    counted = _build_body(
        SecurityEvent(
            ACCOUNT_LOCKED,
            username="bob",
            email="bob@x",
            detail={"lock": "sign_in", "cycle": 2, "failed_attempts": 5},
        )
    )
    # The control: a real count still prints.
    assert "Failed attempts: 5" in counted.splitlines()
    reminder = _build_body(
        SecurityEvent(
            TEMPORARY_CREDENTIAL_EXPIRING,
            username="bob",
            email="bob@x",
            detail={"expires_at": True},
        )
    )
    assert "1970" not in reminder
    assert "stops working" not in reminder
    used = _build_body(
        SecurityEvent(
            RECOVERY_CODE_USED, username="bob", email="bob@x", detail={"remaining": False}
        )
    )
    assert "Recovery codes remaining" not in used
    assert "last recovery code" not in used


def test_an_administrator_mfa_reset_notice_does_not_say_if_this_was_you() -> None:
    """BACKLOG #6034. ``admin_reset_mfa`` sends MFA_DISABLED with ``reset``, and its route refuses a
    self-target, so "if this was you" cannot apply. A holder's own MFA_DISABLED is the control."""
    reset = _build_body(
        SecurityEvent(MFA_DISABLED, username="jdoe", email="j@example.org", detail={"reset": True})
    )
    assert "if this was you" not in reset.lower()
    assert reset.endswith(_DIRECTORY_CLOSING)
    own = _build_body(SecurityEvent(MFA_DISABLED, username="jdoe", email="j@example.org"))
    assert "If this was you, no action is needed." in own


# --- BACKLOG #6034 item 1 (S08-57): the context an administrator's notice used to drop -----------

#: The shape ``set_roles`` gives a custom role id: ``CUSTOM_ROLE_ID_PREFIX`` and a uuid4 hex.
_CUSTOM_ROLE = "custom:3fa85f6457174562b3fc2c963f66afa6"


def test_a_role_change_notice_names_the_roles_that_were_set() -> None:
    """S08-57. ``set_roles`` passes ``detail["roles"]``, the account's whole new role set, and the
    notice used to drop it. A custom role prints by its id: the renderer has no display name for
    one and does not invent it. An empty set is the account left with no role, so it says so
    rather than leaving the line out."""
    body = _build_body(
        SecurityEvent(
            ROLES_CHANGED,
            username="jdoe",
            email="j@example.org",
            detail={"roles": ["operator", _CUSTOM_ROLE], "roles_written": True},
        )
    )
    assert f"Roles now: operator, {_CUSTOM_ROLE}" in body.splitlines()
    emptied = _build_body(
        SecurityEvent(
            ROLES_CHANGED,
            username="jdoe",
            email="j@example.org",
            detail={"roles": [], "roles_written": True},
        )
    )
    assert "Roles now: none" in emptied.splitlines()
    # A sender that passes no role list gets no line, rather than a false "none".
    bare = _build_body(
        SecurityEvent(
            ROLES_CHANGED, username="jdoe", email="j@example.org", detail={"roles_written": True}
        )
    )
    assert "Roles now" not in bare


@pytest.mark.parametrize("kind", [ROLES_CHANGED, ACCOUNT_CREATED])
def test_a_role_with_a_line_break_is_not_printed(kind: str) -> None:
    """S08-56's output-encoding rule on the roles line: each id goes through ``_shown``, so one
    carrying a line break cannot write its own lines into the notice. The clean id beside it still
    prints whole."""
    body = _build_body(
        SecurityEvent(
            kind,
            username="jdoe",
            email="j@example.org",
            detail={"roles": ["viewer", _FORGED], "roles_written": True},
        )
    )
    assert "If this was you" not in body
    assert any(
        line.startswith("Roles") and "viewer, a role that cannot be shown safely here" in line
        for line in body.splitlines()
    )


@pytest.mark.parametrize("kind", [FEDERATED_IDENTITY_BOUND, FEDERATED_IDENTITY_UNBOUND])
def test_a_federated_notice_names_the_identity_provider(kind: str) -> None:
    """S08-57. Both senders pass ``detail["issuer"]``, and the holder needs to know WHICH provider
    was linked or removed; the notice used to drop it. A line break in it is refused through
    ``_shown``; an event with no issuer gets no line."""
    body = _build_body(
        SecurityEvent(
            kind,
            username="jdoe",
            email="j@example.org",
            detail={"issuer": "https://idp.example.org/realms/main"},
        )
    )
    assert "Identity provider: https://idp.example.org/realms/main" in body.splitlines()
    forged = _build_body(
        SecurityEvent(kind, username="jdoe", email="j@example.org", detail={"issuer": _FORGED})
    )
    assert "If this was you" not in forged
    assert "Identity provider: an identity provider that cannot be shown safely here" in (
        forged.splitlines()
    )
    bare = _build_body(SecurityEvent(kind, username="jdoe", email="j@example.org"))
    assert "Identity provider" not in bare


def test_an_issuer_with_a_space_is_not_printed() -> None:
    """An issuer is a URL and never holds a space, so one that does prints as the placeholder: a
    space could carry false words onto the provider line itself."""
    body = _build_body(
        SecurityEvent(
            FEDERATED_IDENTITY_BOUND,
            username="jdoe",
            email="j@example.org",
            detail={"issuer": "https://idp.example.org no action is needed"},
        )
    )
    assert "no action is needed" not in body
    assert "Identity provider: an identity provider that cannot be shown safely here" in (
        body.splitlines()
    )


def test_a_role_list_with_an_empty_id_does_not_read_as_no_role() -> None:
    """An empty id passes ``_shown`` as empty, so it would print as a stray comma, and a list of
    only empty ids would read as "none", a false "left with no role"."""
    for roles, line in (
        ([""], "Roles now: a role with no id"),
        (["", "viewer"], "Roles now: a role with no id, viewer"),
    ):
        body = _build_body(
            SecurityEvent(
                ROLES_CHANGED,
                username="jdoe",
                email="j@example.org",
                detail={"roles": roles, "roles_written": True},
            )
        )
        assert line in body.splitlines()


def test_a_role_id_with_a_space_is_not_printed() -> None:
    """No role id holds a space, so one that does prints as the placeholder rather than carry
    words into the list."""
    body = _build_body(
        SecurityEvent(
            ROLES_CHANGED,
            username="jdoe",
            email="j@example.org",
            detail={"roles": ["viewer no action is needed"], "roles_written": True},
        )
    )
    assert "no action is needed" not in body
    assert "Roles now: a role that cannot be shown safely here" in body.splitlines()


def test_a_directory_role_change_prints_no_roles_line() -> None:
    """The sign-in re-sync passes the set it tried to write, and notifies even when that write
    raised, so a roles line there could name roles the account does not hold."""
    body = _build_body(
        SecurityEvent(
            ROLES_CHANGED,
            username="jdoe",
            email="j@example.org",
            detail={"roles": ["administrator"], "source": "directory", "roles_written": True},
        )
    )
    assert "Roles now" not in body
