# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Email transport: an SMTP destination that delivers each transformed payload as an email (ADR 0029).

The **destination** sends one payload (the email *body*, already produced by the Handler) as a
plain-text SMTP message to a configured server and maps the outcome onto the engine's retry model:

- **send accepted** → delivered (returns ``None`` — a one-way delivery, no application reply to
  capture, exactly like File).
- **connect/EHLO/STARTTLS/AUTH/send failure** (``smtplib.SMTPException`` / ``OSError`` /
  ``TimeoutError``) → :class:`DeliveryError` (transient — the staged queue retries with backoff).
- **a body that cannot be encoded for the configured ``encoding``** maps to the permanent, content-free
  :class:`~messagefoundry.transports.base.NegativeAckError` that
  :func:`~messagefoundry.transports.base.encode_wire_body` raises (dead-lettered, never retried).
- **a relay that refuses some recipients and accepts the rest** maps to a permanent
  ``partial-refusal`` :class:`~messagefoundry.transports.base.NegativeAckError` naming two counts
  and no address (:meth:`CheckedEnvelope.send`; dead-lettered, never retried).

Standard library only (``smtplib`` + ``email.message``) — no new dependency (ADR 0029 §"What this
must not break"; CLAUDE.md §7). The synchronous SMTP core is **lifted** from
``pipeline/alert_sinks.py``'s ``send_plain_email`` (a transport must not import ``pipeline/`` — the
one-way dependency rule, CLAUDE.md §4); the two copies are deliberately independent. The address
check runs the allowed way: :func:`checked_envelope` lives here, and ``send_plain_email`` and the
Direct destination import it (vault BACKLOG #2870).

**STARTTLS by default** (``use_tls=True``): the connector issues ``STARTTLS`` before ``AUTH``/data on
the ``587`` submission port; port ``465`` (implicit TLS) maps to ``smtplib.SMTP_SSL``. Disabling TLS
(``use_tls=False``) is **refused unless** the project-wide dev escape ``MEFOR_ALLOW_INSECURE_TLS`` is
set on an instance at ``[security].enforcement = warn`` — read through the CLAMPED
``weakened_tls_escape_permitted_here()`` (#200, ADR 0092), so the blunt global escape cannot silence
a cleartext hop while enforcing — or the connection attests the hop (``tls_hop_attested``) or
accepts it (``cleartext_accepted``, ADR 0153). Credentials are **never** sent to a peer the engine
has not verified: a ``username`` on a cleartext hop, or with ``tls_verify`` or
``tls_check_hostname`` off, raises at construction, and no escape, posture or attestation lifts
that (:func:`refuse_unverified_smtp_credential`, vault BACKLOG #3230). The message
**body** is PHI on that same cleartext hop, so it is additionally governed by the shared
:class:`~messagefoundry.transports.mllp.InsecureHopGuard` gradient every other cleartext-egress
transport consumes (refuse enforcing-production-PHI off-loopback, warn non-enforcing PHI, allow
loopback / synthetic / attested), rather than the bare warning it used to get. The
``[egress].allowed_smtp`` allowlist is the authoritative fail-closed host gate (enforced by the runner
at load/reload/start), and the deny-by-default ``[egress].allowed_recipient_domains`` list bounds the
``recipients`` (vault BACKLOG #2616) and the ``sender``'s domain (vault BACKLOG #2912).

**Idempotency.** Delivery is at-least-once, so a retry **re-sends** the email; a mailbox has no
idempotency key, so a rare duplicate is possible after a transient failure between server-accept and
connector-success — **documented and accepted** (ADR 0029), a duplicate beats a drop. See
docs/CONNECTIONS.md.

There is **no email source yet** — an inbound IMAP/POP read + M365/Google XOAUTH2 is Phase 2 (ADR
0029), out of scope here.
"""

from __future__ import annotations

import asyncio
import email.policy
import logging
import smtplib
import ssl
import string
from collections.abc import Mapping
from dataclasses import dataclass
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from typing import Any, TypeGuard

from messagefoundry.config.models import ConnectorType, Destination, bool_setting
from messagefoundry.config.settings import (
    INSECURE_TLS_ESCAPE_ENV,
    weakened_tls_escape_permitted_here,
)
from messagefoundry.config.tls_policy import (
    HOP_ATTESTATION_LEVER,
    InsecureHopRefused,
    RevocationHopGuard,
    build_smtp_tls_context,
    hop_name_prefix,
    smtp_login_approved,
)
from messagefoundry.controlchars import has_control_char, has_lone_surrogate
from messagefoundry.domainshape import MAX_MAIL_ADDRESS, domain_shape_problem
from messagefoundry.transports.base import (
    DeliveryError,
    DeliveryResponse,
    DestinationConnector,
    NegativeAckError,
    encode_wire_body,
    float_setting,
    port_setting,
    register_destination,
)
from messagefoundry.transports.mllp import InsecureHopGuard

__all__ = [
    "CheckedEnvelope",
    "EmailDestination",
    "PARTIAL_REFUSAL_CODE",
    "TOTAL_REFUSAL_CODE",
    "checked_envelope",
    "checked_sender",
    "envelope_address_problem",
    "envelope_recipients",
    "envelope_refusal_under",
    "is_envelope_refusal",
    "refuse_unsafe_subject",
]

logger = logging.getLogger(__name__)


def _recipient_entries(value: Any) -> list[str]:
    """The ``recipients`` setting as a list of entries (a lone string is one entry); empty for an
    empty or invalid value."""
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if str(item)]
    return []


def _as_recipients(value: Any) -> list[str]:
    """Coerce the ``recipients`` setting to a non-empty list of address strings (a lone string is
    treated as a single recipient). Raises :class:`ValueError` for an empty/invalid value."""
    recipients = _recipient_entries(value)
    if not recipients:
        raise ValueError("Email destination requires a non-empty 'recipients' setting")
    return recipients


#: The refusal for a recipients entry holding a line break or other control character.
_RECIPIENT_CONTROL_CHAR = "a recipient holds a control character"


def envelope_recipients(value: Any) -> list[str]:
    """Every envelope address an Email destination with this ``recipients`` setting would send to.

    One entry can hold several addresses, so this splits the entries joined with ``", "`` rather
    than reading one address per entry. It uses :func:`email.utils.getaddresses`, which does NOT
    decode RFC 2047 encoded words, so the text checked is the text sent. The destination passes
    this list to ``send_message`` as ``to_addrs`` and builds ``To:`` from it, and the ``[egress]``
    recipient-domain check (vault BACKLOG #2616) checks the same list. An address the parser cannot
    read comes back as ``""``, which :func:`envelope_address_problem` refuses. Raises
    :class:`ValueError` for an empty setting, as construction does, and for an entry holding a
    control character: the parser drops a bare CR or LF, so ``a<LF>b@host`` would come back as
    ``ab@host``, which is the text checked and sent but not the address written (vault BACKLOG
    #2870)."""
    entries = _as_recipients(value)
    if any(_holds_control_char(entry) for entry in entries):
        raise ValueError(_RECIPIENT_CONTROL_CHAR)
    return [addr for _, addr in getaddresses([", ".join(entries)])]


#: What a recipient's local part may hold, between dots: RFC 5322 ``atext`` without ``%`` and ``!``,
#: which some relays read as a further routing hop, without ``|`` and ``/``, which some mail servers
#: read as pipe or file delivery during alias expansion, and without ``=`` and ``?``, so no part of
#: an address can form an RFC 2047 encoded word that a later parse would decode. An allowlist, not
#: a denylist, so a character nobody thought of is refused rather than passed (vault BACKLOG #2616).
_LOCAL_ATEXT = frozenset(string.ascii_letters + string.digits + "#$&'*+-^_`{}~")
#: The line breaks ``str.splitlines()`` honours beyond C0 and DEL (NEL, LINE SEPARATOR, PARAGRAPH
#: SEPARATOR). ``policy.default`` refuses a header value holding one, so a subject or sender with
#: one would fail every send. The shared ``controlchars`` alphabet is deliberately blind to them.
_UNICODE_LINE_BREAKS = frozenset("\u0085\u2028\u2029")
#: The RFC 5321 limit on a local part. The whole-address limit is ``domainshape.MAX_MAIL_ADDRESS``.
_MAX_LOCAL = 64


def envelope_address_problem(address: str) -> str | None:
    """Why one :func:`envelope_recipients` address cannot be sent to as written, or ``None``.

    The address must be a plain ``local@domain`` that reads back unchanged, within the RFC 5321
    size limits: a dot-separated local part of :data:`_LOCAL_ATEXT` that does not start with ``-``,
    and a hostname-shaped domain. ``smtplib`` writes an address it cannot re-read onto the
    ``RCPT TO`` line raw, so anything looser could put a mailbox there that is not the one checked.
    The ``[egress]`` recipient-domain check calls this, and so does :func:`checked_envelope`, which
    also applies it to the sender, which is ``MAIL FROM``. The text names no part of the address.

    Hostname-shaped is :func:`~messagefoundry.domainshape.domain_shape_problem`, the one rule the
    ``[egress]`` and ``[security]`` domain lists also apply at load (vault BACKLOG #2843). Its
    docstring says what it refuses. RFC 5321 section 4.1.3 writes an IP address only as a bracketed
    address literal, which that rule's character test refuses, so a bare dotted quad names no mail
    domain either, and the rule refuses it (vault BACKLOG #2911)."""
    if parseaddr(address)[1] != address:
        return "does not read back as the same address"
    local, at, domain = address.rpartition("@")
    if not (at and local and domain):
        return "is not a readable address"
    if len(local) > _MAX_LOCAL or len(address) > MAX_MAIL_ADDRESS:
        return "is longer than SMTP allows"
    if any(not part or set(part) - _LOCAL_ATEXT for part in local.split(".")):
        return "has a local part outside plain mailbox characters"
    if local.startswith("-"):
        # A leading hyphen reads as an option to some local delivery programs.
        return "has a local part that starts with a hyphen"
    problem = domain_shape_problem(domain)
    return None if problem is None else f"has {problem}"


def _holds_control_char(value: str) -> bool:
    """Whether ``value`` holds a character ``policy.default`` refuses in a header: every
    ``str.splitlines()`` separator, which is the C0 controls the shared alphabet covers plus the
    three outside it named in :data:`_UNICODE_LINE_BREAKS`."""
    return has_control_char(value) or any(ch in _UNICODE_LINE_BREAKS for ch in value)


def _checked_header(cell: str, field: str, checked: list[str], what: str) -> list[Address]:
    """The ``From:`` or ``To:`` addresses, built from checked address strings rather than from the
    raw setting.

    ``policy.default`` still parses whatever a header is given, Address objects included, and that
    parser decodes RFC 2047 encoded words. Two things keep it from naming an unchecked address.
    :data:`_LOCAL_ATEXT` admits no ``=`` or ``?``, so no encoded word can form. And this function
    sets the header on a scratch message and folds it under both policies a send can use (``SMTP``
    and ``SMTPUTF8``), which is the text the generator writes. It refuses any result that is not
    exactly the checked list, so a later widening of that allowlist fails closed at construction
    instead of reaching the wire."""
    addresses = [
        Address(username=local, domain=domain)
        for local, _, domain in (address.rpartition("@") for address in checked)
    ]
    probe = EmailMessage()
    probe[field] = addresses
    header = probe[field]
    expected = ", ".join(checked)
    # Folding breaks the line only after a comma, so dropping each CRLF leaves the joined text.
    written = [
        header.fold(policy=pol).partition(":")[2].replace("\r\n", "").strip()
        for pol in (email.policy.SMTP, email.policy.SMTPUTF8)
    ]
    if str(header) != expected or any(text != expected for text in written):
        raise ValueError(f"{cell}: the {field} header does not match the checked {what}")
    return addresses


def refuse_unsafe_subject(subject: str, *, transport: str) -> None:
    """Refuse at least a subject holding a C0 control character, DEL or a Unicode line break, raw
    or inside an encoded word, and a subject holding a lone surrogate.

    Raises :class:`ValueError` whose text starts with ``transport``, the outbound's label such as
    ``"Email destination"``, and holds no subject text."""
    if _holds_control_char(subject):
        raise ValueError(f"{transport} 'subject' holds a control character")
    if has_lone_surrogate(subject):
        raise ValueError(f"{transport} 'subject' holds a lone surrogate")
    probe = EmailMessage()
    failure = ""
    try:
        probe["Subject"] = subject
    except (UnicodeError, ValueError) as exc:
        failure = type(exc).__name__
    if failure:
        # Raised outside the handler and type-only: UnicodeEncodeError.object holds the subject or
        # its decoded text.
        raise ValueError(f"{transport} 'subject' cannot be set as a header ({failure})")
    # Read-back of encoded words (vault BACKLOG #3206).
    if _holds_control_char(str(probe["Subject"])):
        raise ValueError(
            f"{transport} 'subject' holds an encoded word that decodes to a control character"
        )


@dataclass(frozen=True)
class CheckedEnvelope:
    """One SMTP cell's envelope and its ``From:`` and ``To:`` headers, all built from addresses that
    passed :func:`envelope_address_problem`. Build it with :func:`checked_envelope`.

    Given no ``from_addr`` or ``to_addrs``, ``smtplib``'s ``send_message`` derives ``MAIL FROM`` and
    ``RCPT TO`` from a parse of the headers, and that parse decodes encoded words and expands groups.
    So the envelope could differ from the text that was checked. :meth:`send` passes both halves
    explicitly. At least the Email, Direct and alert-mail cells send through it (vault BACKLOG
    #2841, #2870)."""

    sender: str
    recipients: tuple[str, ...]
    from_header: tuple[Address, ...]
    to_header: tuple[Address, ...]

    def address(self, msg: EmailMessage) -> None:
        """Set ``From:`` and ``To:`` on ``msg`` from the checked addresses."""
        msg["From"] = list(self.from_header)
        msg["To"] = list(self.to_header)

    def send(self, smtp: smtplib.SMTP, msg: EmailMessage, *, cell: str) -> None:
        """Submit ``msg`` with ``MAIL FROM`` and ``RCPT TO`` taken from the checked addresses.

        ``smtplib`` raises when the relay refuses every recipient, or drops the session. When it
        refuses some, the send succeeds and ``send_message`` returns the refused ones in a dict, so
        a message one of two recipients never got would read as delivered. A non-empty dict is
        therefore a failed delivery: a permanent
        :class:`~messagefoundry.transports.base.NegativeAckError` with code ``partial-refusal``,
        which the delivery worker dead-letters at once (vault BACKLOG #2924). Permanent because the
        relay already accepted the message for the other recipients, so a retry would send them a
        duplicate every attempt; a replay of the dead-lettered row is the operator's choice and
        re-sends to every recipient. Neither fault flag is set: one mailbox refused is not a fault
        in the connection, and a config fault would stop the lane.

        Each identical entry gets one ``RCPT``. smtplib decides "every recipient refused" by
        comparing the dict's size with the list's, so a listed-twice address refused would
        otherwise read as a partial refusal of a message nobody received. Entries differing only
        in case stay apart, as the ``To:`` header keeps them.

        A refusal of EVERY recipient is smtplib's ``SMTPRecipientsRefused``, whose args hold each
        address and the relay's reply. It agrees with the partial decision that a refusal is not
        retried (vault BACKLOG #2884, #2924 step 5): when every reply is a permanent ``5xx`` other
        than ``552`` it is a permanent ``NegativeAckError`` with code ``total-refusal``, no fault
        flag set, which dead-letters at once rather than being retried to the attempt ceiling.
        When any reply is a temporary ``4xx``, such
        as greylisting, or ``552``, which RFC 5321 section 4.5.3.1.10 tells a client to treat as
        temporary at ``RCPT``, it is a retried
        :class:`~messagefoundry.transports.base.DeliveryError`, since the next attempt may pass.
        Either way the relay took no message, so nobody gets a duplicate. smtplib also raises it
        when a ``421`` closes the session during ``RCPT``, holding only the refusals up to and
        including the ``421``; the text then gives that count out of the whole, and says the
        session closed.

        The text is ``cell`` and counts, and for a total refusal the distinct reply codes. It holds
        no address and no reply text, because a reply text can echo the address, and the raise is
        in no ``except`` block, so the chain carries nothing either. A caller that sends ``QUIT``
        after this raises recovers the refusal with :func:`envelope_refusal_under`."""
        to_addrs = list(dict.fromkeys(self.recipients))
        try:
            refused = smtp.send_message(msg, from_addr=self.sender, to_addrs=to_addrs)
        except smtplib.SMTPRecipientsRefused as exc:
            # The reply codes only: the dict's keys are the addresses, and its texts can echo them.
            codes = sorted({_reply_code(reply) for reply in exc.recipients.values()})
            seen = len(exc.recipients)
        else:
            if not refused:
                return
            raise _permanent_refusal(
                f"{cell}: {len(refused)} of {len(to_addrs)} recipients refused",
                PARTIAL_REFUSAL_CODE,
            )
        # Outside the handler, so the chain does not carry SMTPRecipientsRefused.
        raise _total_refusal(cell, seen, len(to_addrs), codes)


#: The :class:`~messagefoundry.transports.base.NegativeAckError` code of a partial RCPT refusal.
PARTIAL_REFUSAL_CODE = "partial-refusal"

#: The :class:`~messagefoundry.transports.base.NegativeAckError` code of a permanent refusal of
#: every recipient.
TOTAL_REFUSAL_CODE = "total-refusal"

#: The codes :func:`envelope_refusal_under` recovers.
_REFUSAL_CODES = frozenset({PARTIAL_REFUSAL_CODE, TOTAL_REFUSAL_CODE})


def _reply_code(reply: object) -> int:
    """The reply code of one ``SMTPRecipientsRefused`` entry, ``(code, text)``; -1 for an entry
    of any other shape, which then reads as not permanent."""
    if isinstance(reply, tuple) and reply and isinstance(reply[0], int):
        return reply[0]
    return -1


def _permanent_refusal(text: str, code: str) -> NegativeAckError:
    """A permanent envelope refusal. Neither fault flag is set: a refused mailbox is not a fault
    in the connection, and a config fault would stop the lane."""
    return NegativeAckError(
        text, code=code, permanent=True, credential_fault=False, config_fault=False
    )


class _TemporaryEnvelopeRefusal(DeliveryError):
    """A refusal of every recipient that the next attempt may clear: retried, and recovered by
    :func:`envelope_refusal_under` so a refused ``QUIT`` does not replace its text."""


def _permanent_reply(code: int) -> bool:
    """A ``5xx`` reply, except ``552``, which RFC 5321 section 4.5.3.1.10 says a client SHOULD
    treat as temporary when it answers ``RCPT``."""
    return 500 <= code <= 599 and code != 552


def _total_refusal(cell: str, seen: int, count: int, codes: list[int]) -> DeliveryError:
    """The error for a refusal of every recipient: permanent when there is a code and every one
    is permanent. ``seen`` is how many refusals smtplib kept; a ``421`` closed the session at the
    last of them, so the recipients after it were never asked."""
    shown = ", ".join(map(str, codes))
    if 421 in codes:
        text = f"{cell}: {seen} of {count} recipients refused, then the session closed ({shown})"
    else:
        text = f"{cell}: all {count} recipients refused ({shown})"
    if codes and all(_permanent_reply(code) for code in codes):
        return _permanent_refusal(text, TOTAL_REFUSAL_CODE)
    return _TemporaryEnvelopeRefusal(text)


def is_envelope_refusal(exc: BaseException) -> TypeGuard[DeliveryError]:
    """Whether ``exc`` is a refusal :meth:`CheckedEnvelope.send` raised, partial or total, whose
    text holds counts and reply codes but no address and no reply text."""
    if isinstance(exc, NegativeAckError):
        return exc.code in _REFUSAL_CODES
    return isinstance(exc, _TemporaryEnvelopeRefusal)


def envelope_refusal_under(exc: BaseException) -> DeliveryError | None:
    """The refusal :meth:`CheckedEnvelope.send` raised, partial or total, when ``exc``
    replaced it on the way out of a ``with smtplib.SMTP(...)`` block, or ``None``.

    The block's exit sends ``QUIT`` and raises ``SMTPResponseException`` on any reply but ``221``.
    That exception then carries the refusal only as its ``__context__``, and a caller's
    ``SMTPException`` arm would turn a permanent refusal into a transient retry, re-sending to the
    recipients that already have the message, or to recipients the relay will never take, and a
    temporary one into a generic failure that hides the refusal's own content-free text. Every
    caller of :meth:`CheckedEnvelope.send` checks this first and raises the refusal instead,
    outside its handler. The dropped ``QUIT`` failure is logged here, by class and reply code
    only, since a reply text can echo an address."""
    context = exc.__context__
    if context is None or not is_envelope_refusal(context):
        return None
    logger.info(
        "%s; the relay then refused QUIT (%s %s), and the refusal stands",
        context,
        type(exc).__name__,
        getattr(exc, "smtp_code", "-"),
    )
    return context


def checked_envelope(cell: str, sender: str, recipients: Any) -> CheckedEnvelope:
    """Check ``sender`` and every :func:`envelope_recipients` address of ``recipients`` against
    :func:`envelope_address_problem`, then build the headers from the checked text.

    Raises :class:`ValueError` naming ``cell`` and the problem, never the address. A display name on
    a recipient is dropped, as :func:`envelope_recipients` reads it. The sender gets no such reading:
    it must already be one plain address, because it is ``MAIL FROM``, where bounces go."""
    entries = _recipient_entries(recipients)
    if not entries:
        raise ValueError(f"{cell} requires a non-empty 'recipients' setting")
    # Checked here as well as in envelope_recipients, so the refusal names the cell.
    if any(_holds_control_char(entry) for entry in entries):
        raise ValueError(f"{cell}: {_RECIPIENT_CONTROL_CHAR}")
    envelope = envelope_recipients(entries)
    for address in envelope:
        problem = envelope_address_problem(address)
        if problem is not None:
            raise ValueError(f"{cell}: a recipient {problem}")
    return CheckedEnvelope(
        sender=sender,
        recipients=tuple(envelope),
        from_header=tuple(checked_sender(cell, sender)),
        to_header=tuple(_checked_header(cell, "To", envelope, "recipients")),
    )


def checked_sender(cell: str, sender: str) -> list[Address]:
    """Check ``sender`` the way :func:`checked_envelope` does and return its ``From:`` addresses.

    For a cell that must refuse a bad sender before it has any recipients, such as the per-user
    security notifier at startup. This checks shape only. The ``[egress]`` check gates the
    ``Email()`` sender's domain against ``allowed_recipient_domains`` (vault BACKLOG #2912). The
    alert sink and the notifier send no message body (ADR 0127 limits alert mail to fields with no
    PHI), so their senders' domains stay ungated. Raises
    :class:`ValueError` naming ``cell``, never the address."""
    problem = envelope_address_problem(sender)
    if problem is not None:
        raise ValueError(f"{cell}: the sender {problem}")
    return _checked_header(cell, "From", [sender], "sender")


def refuse_unverified_smtp_credential(
    cell: str,
    *,
    connection: str | None,
    username: str | None,
    use_tls: bool,
    tls_verify: bool,
    tls_check_hostname: bool,
) -> None:
    """Refuse an SMTP login to a peer the engine has not verified: a cleartext hop, or TLS with the
    certificate check or the name check off. The Email and Direct destinations both call it, first,
    so no refusal that offers an escape or an attestation is reached by a credentialed hop. None of
    those lifts this one (docs/SECURITY-LOOSENING.md, *No escape sends a credential to an
    unverified peer*; vault BACKLOG #3230).

    The name-check arm is BACKLOG #1314: with the chain verified and the name not, any certificate
    from the anchor is accepted, whoever it was issued to.

    Keyed on ``username``, because the connectors log in only when one is set. Raises
    :class:`ValueError` naming ``connection`` and the settings that do fix it, never the
    credential."""
    if username is None:
        return
    if not use_tls:
        weakness = "over cleartext (use_tls=false)"
        need = "STARTTLS/implicit TLS"
    elif not tls_verify:
        weakness = "over an unverified TLS session (tls_verify=false)"
        need = "a verified TLS session"
    elif not tls_check_hostname:
        weakness = "over a TLS session whose peer NAME is unverified (tls_check_hostname=false)"
        need = "a session bound to the host, not merely to the trust anchor"
    else:
        return
    raise ValueError(
        f"{hop_name_prefix(connection)}{cell} sends SMTP authentication credentials {weakness}; "
        f"refused -- credentials require {need}. No escape, posture or attestation lifts this. "
        "Turn on use_tls, tls_verify and tls_check_hostname (all on by default), and pin a private "
        "CA with tls_ca_file if the relay's certificate does not chain to a public root."
    )


class EmailDestination(DestinationConnector):
    """Deliver each transformed payload as a plain-text SMTP email (outbound only — ADR 0029 Phase 1).

    Validated loud at construction (a missing ``host``/``sender``/``recipients`` or a cleartext-
    credential misconfiguration raises here, so it fails at ``check``/dry-run/start, not as a wire-time
    surprise — the ``RestDestination`` pattern). The blocking SMTP exchange runs off the event loop via
    ``asyncio.to_thread`` inside :meth:`send`.
    """

    def __init__(self, config: Destination) -> None:
        s = config.settings
        host = s.get("host")
        if not isinstance(host, str) or not host:
            raise ValueError("Email destination requires a 'host' setting")
        sender = s.get("sender")
        if not isinstance(sender, str) or not sender:
            raise ValueError("Email destination requires a 'sender' setting")
        self.host = host
        self.port = port_setting(s.get("port", 587), transport="Email destination")
        self.sender = sender
        self.recipients = _as_recipients(s.get("recipients"))
        self.subject = str(s.get("subject", ""))
        refuse_unsafe_subject(self.subject, transport="Email destination")
        # A control character in the sender would raise inside _build_message at every send, where
        # it dead-letters as an internal error. Refuse it here, at load. The sender needs no
        # surrogate check: the address rule below already refuses any non-ASCII sender.
        if _holds_control_char(self.sender):
            raise ValueError("Email destination 'sender' holds a control character")
        # Each recipient gets the rule the [egress] check applies, held here too so no build path
        # that skips that check can put an unchecked mailbox on the RCPT line. The sender is MAIL
        # FROM, where bounces go, so it gets the same rule (vault BACKLOG #2841). The headers are
        # built once, so a mismatch is refused here rather than at send time.
        self._envelope = checked_envelope("Email destination", self.sender, self.recipients)
        username = s.get("username")
        password = s.get("password")
        self.username: str | None = str(username) if username else None
        self.password: str | None = str(password) if password else None
        self.use_tls = bool_setting(s, "use_tls", default=True)
        # #323: server-certificate verification on the TLS hop. Defaults ON — smtplib's own default is
        # an UNVERIFIED context, so before this the encrypted session was unauthenticated.
        self.tls_verify = bool_setting(s, "tls_verify", default=True)
        tls_ca_file = s.get("tls_ca_file")
        self.tls_ca_file: str | None = str(tls_ca_file) if tls_ca_file else None
        self.tls_check_hostname = bool_setting(s, "tls_check_hostname", default=True)
        self.timeout: float = float_setting(
            s.get("timeout_seconds", 30.0), knob="timeout_seconds", transport="Email destination"
        )
        self.encoding: str = str(s.get("encoding", "utf-8"))

        # STARTTLS-by-default posture. Disabling TLS puts the body (PHI) on the wire in cleartext, so
        # it is refused unless the project-wide dev escape is set. A credential on that hop never gets
        # this far: refuse_unverified_smtp_credential refuses it below, and no lever here lifts that.
        # The escape is the SAME project-wide gate every sibling connector uses — not a new
        # mechanism — but it is now read through the CLAMPED weakened_tls_escape_permitted_here()
        # (#200, ADR 0092 decision 2) rather than the raw insecure_tls_allowed(): the blunt global
        # escape must not silence a cleartext hop on an ENFORCING production-PHI instance, exactly as
        # it no longer does for MLLP/anonymous-FTPS tls_verify=false. A per-connection `tls_hop_attested` also satisfies this opt-in gate, so an operator who has attested the hop
        # is legitimately secure (a trusted segment / on-box relay) is not forced to ALSO set a blunt
        # process-wide env var — without this, attestation would be dead config on EMAIL alone.
        self._hop_guard: InsecureHopGuard | None = None
        # Set on the verify-ON arm below and acted on after the TLS context exists (BACKLOG #299 --
        # the guard reads the CRL flag off that context). Only that arm ever sets it; the cleartext and
        # verify-off arms carry their own gates and deliberately have no revocation guard.
        revocation_guard_pending = False
        # The credential refusal runs before the arms below, because the levers their refusals name
        # (the escape, tls_hop_attested, cleartext_accepted) never lift it (vault BACKLOG #3230).
        # Each arm then decides only the hop's body, with no credential on it.
        refuse_unverified_smtp_credential(
            "Email destination",
            connection=config.name,
            username=self.username,
            use_tls=self.use_tls,
            tls_verify=self.tls_verify,
            tls_check_hostname=self.tls_check_hostname,
        )
        if not self.use_tls:
            # ADR 0153: `cleartext_accepted` joins this disjunction. The pre-gate fires BEFORE the shared
            # authority below, so without this arm an SMTP outbound that declared the acceptance would
            # still be refused here and the declaration would be dead config on EMAIL alone — exactly the
            # trap `tls_hop_attested` was added to this gate to avoid. Passing the pre-gate is not
            # permission to cross: the guard below still decides the hop, and an accepted hop is WARNed
            # and audited there, never silently allowed.
            if not (
                weakened_tls_escape_permitted_here()
                or config.tls_hop_attested
                or config.cleartext_accepted
            ):
                raise ValueError(
                    "Email destination use_tls=false sends the message over "
                    f"cleartext SMTP; refused unless the connection sets {HOP_ATTESTATION_LEVER} "
                    "(the hop IS secure by other means), or "
                    "cleartext_accepted=true with a cleartext_reason (the hop is NOT secure and that "
                    "is accepted), or "
                    f"{INSECURE_TLS_ESCAPE_ENV} is set on an instance at [security].enforcement = warn "
                    "(dev/trusted-network only) — use STARTTLS (the default)."
                )
            # #200 (ADR 0092): the credential is refused outright above, but the message BODY is PHI and
            # was previously only WARNed about before being put on the wire — a warn where the (strictly
            # less sensitive) credential got a refusal. Route the body decision through the ONE shared
            # authority every other cleartext-egress transport consumes (raw TCP / X12 / plaintext DIMSE /
            # anonymous FTP), so SMTP decides identically: REFUSE an enforcing production-PHI hop
            # off-loopback, WARN a non-enforcing PHI hop, ALLOW loopback / synthetic / per-connection-
            # attested. Off the construction gate (posture unstamped) the hop is judged as enforcing
            # (BACKLOG #4527).
            self._hop_guard = InsecureHopGuard.capture(
                host=self.host,
                port=self.port,
                cell="EMAIL outbound",
                description="cleartext SMTP egress (use_tls=false)",
                attested=config.tls_hop_attested,
                attested_reason=config.tls_hop_attested_reason,
                cleartext_accepted=config.cleartext_accepted,
                cleartext_reason=config.cleartext_reason,
                connection=config.name,
            )
            self._hop_guard.enforce_construction()
        elif not self.tls_verify:
            # #323 arm 2: TLS is on but verification is off. Refused unless the CLAMPED escape permits
            # it (#200, ADR 0092 decision 2) — inlined here exactly as the MLLP and FTPS verify-off arms
            # inline it (remotefile.py:176, mllp.py:547), not routed through a shared helper, because
            # the sibling cells do it this way and a third spelling is how the next bug gets written.
            # NOTE the raw insecure_tls_allowed() is deliberately NOT used: the blunt process-wide
            # escape must not silence a verify-off PHI hop on an enforcing instance.
            if not weakened_tls_escape_permitted_here():
                raise ValueError(
                    "Email destination tls_verify=false disables server-certificate verification on "
                    f"the SMTP hop to {self.host} — the session is encrypted but UNAUTHENTICATED, so "
                    "an on-path attacker presenting any certificate reads the message body (PHI). "
                    "Use a trusted CA (tls_ca_file, or [tls].internal_ca_file "
                    f"for the instance), or set {INSECURE_TLS_ESCAPE_ENV}=1 on an instance at "
                    "[security].enforcement = warn to allow it on a trusted-network bind (the escape "
                    "has no effect while enforcing, the default, or with no posture)."
                )
            # No RevocationHopGuard here: a hop that does not verify the certificate at all has nothing
            # whose revocation status could matter, and the composition rule forbids two gates deciding
            # the same hop (docs/DEPLOYMENT.md §"composition"). The refusal above is that hop's gate.
        else:
            # #201 (ADR 0078 amendment): the hop now genuinely verifies the server cert (#323 — it did
            # not before; smtplib's default context is ssl._create_unverified_context), but stdlib ssl
            # does NO OCSP/CRL revocation, so a revoked-but-unexpired SMTP-server cert is still
            # accepted. The message body carries PHI over this verified hop, so refuse an off-loopback
            # production-PHI hop unless revocation is attested (loopback / synthetic / non-prod /
            # attested byte-identical). Same posture-keyed RevocationHopGuard as the REST/SOAP/FHIR/
            # DICOMweb https paths; SMTP is a different construction seam (smtplib, not the urllib/ssl
            # scheme), so it calls the guard directly rather than the https-scheme-keyed
            # refuse_unrevoked_verified_hop wrapper. Composes with the two refusals above: this arm is
            # reached only when use_tls=true AND tls_verify=true, which is the guard's documented
            # precondition (tls_policy.py: "the caller has already built a verifying context") — that
            # precondition was VIOLATED by this call site before #323.
            revocation_guard_pending = True
        # Built once at construction (fail-fast), reused by every send. None when TLS is off entirely.
        self._tls_context: ssl.SSLContext | None = (
            build_smtp_tls_context(
                host=self.host,
                cell="Email destination",
                verify=self.tls_verify,
                ca_file=self.tls_ca_file,
                check_hostname=self.tls_check_hostname,
                trust_anchor_policy=config.trust_anchor_policy,
                name=config.name,
            )
            if self.use_tls
            else None
        )
        # The revocation guard runs AFTER the context exists (BACKLOG #299), because it now reads
        # VERIFY_CRL_CHECK_LEAF off the very context this destination will hand to smtplib: a
        # [tls].crl_file that reached this hop through the resolved anchor closes the gap the guard
        # refuses on, and asking the context is the only way to know it reached THIS hop. The refusals
        # above still precede it, so an unverified or credential-leaking hop is rejected first and the
        # guard's documented precondition (the caller has already built a verifying context) holds.
        if revocation_guard_pending:
            RevocationHopGuard.capture(
                host=self.host,
                # "TLS on SMTP", not "SMTP TLS": the log redaction scrubs two adjacent ALL-CAPS tokens.
                cell="Email destination (verified TLS on SMTP, no revocation check)",
                description="delivers over verified TLS on SMTP but performs no certificate revocation checking",
                attested=config.tls_revocation_attested,
                attested_reason=config.tls_revocation_attested_reason,
                connection=config.name,
                context=self._tls_context,
            ).enforce_construction()

    async def send(
        self, payload: str, *, metadata: Mapping[str, str] | None = None
    ) -> DeliveryResponse | None:  # metadata (#68): unused — no per-message header knob here
        # smtplib is blocking — keep it off the event loop (the delivery worker awaits this). A one-way
        # delivery: SMTP submission has no application reply to capture, so return None (like File).
        await asyncio.to_thread(self._send, payload)
        return None

    def check_send(self, payload: str, *, metadata: Mapping[str, str] | None = None) -> None:
        """The refusals :meth:`send` makes before it dials (vault BACKLOG #2829): the message it
        would submit is built, which refuses a body its ``encoding`` cannot carry and a configured
        header that cannot be encoded, and then discarded."""
        self._build_message(payload)

    def _build_message(self, payload: str) -> EmailMessage:
        # set_content() below encodes with a bare str.encode(charset), whose UnicodeEncodeError names
        # a character of the message and holds the whole payload on `.object`. The shared helper fails
        # permanent and content-free instead (see its docstring).
        encode_wire_body(payload, self.encoding, transport=f"Email {self.host}:{self.port}")
        msg = EmailMessage()
        # The headers and the body get separate arms, so a header fault is never reported as the
        # body's (vault BACKLOG #3033). Load refuses a subject, sender or recipient a header cannot
        # encode, so this arm is a backstop for one that got past that. Every row would fail the same
        # way, so it is the connection's fault: config_fault, which the delivery worker handles under
        # credential_fault_policy, rather than a bad body dead-lettered one message at a time.
        failure = ""
        try:
            msg["Subject"] = self.subject
            self._envelope.address(msg)
        except UnicodeError as exc:
            failure = type(exc).__name__
        if failure:
            raise NegativeAckError(
                f"Email {self.host}:{self.port}: a configured header (subject, sender or "
                f"recipients) could not be encoded ({failure})",
                code="encoding",
                permanent=True,
                config_fault=True,
            )
        # Backstop for set_content()'s own encode, in Direct's shape (see `encode_wire_body`). Python
        # 3.15 encodes there with the email package's OUTPUT charset (euc-jp and shift_jis become
        # iso-2022-jp), not the name the guard checked, so a body can pass the guard and still fail.
        # Keep only the type name and raise outside the handler, so neither chain link holds the
        # error whose `.object` is the whole payload.
        try:
            # The Handler-produced payload IS the body (content-agnostic — an HL7 string, a JSON/XML
            # report, plain text); rendering it human-readable is the Handler's job, not the transport's.
            msg.set_content(payload, charset=self.encoding)
        except UnicodeError as exc:
            failure = type(exc).__name__
        if failure:
            raise NegativeAckError(
                f"Email {self.host}:{self.port}: the message could not be encoded for "
                f"{self.encoding!r} ({failure})",
                code="encoding",
                permanent=True,
            )
        return msg

    def _connect(self) -> smtplib.SMTP:
        """Open an SMTP connection, applying STARTTLS / implicit TLS per config. The caller is
        responsible for closing it (``with`` / ``quit``)."""
        if self.port == 465 and self.use_tls:
            # Port 465 is implicit TLS — the whole session is wrapped from connect, so SMTP_SSL rather
            # than SMTP+STARTTLS (ADR 0029 §D3). The submission port (587) keeps STARTTLS below.
            # context= is REQUIRED (#323): SMTP_SSL's own default is an unverified stdlib context.
            return smtplib.SMTP_SSL(
                self.host, self.port, timeout=self.timeout, context=self._tls_context
            )
        smtp = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
        if self.use_tls:
            smtp.starttls(context=self._tls_context)
        return smtp

    def _send(self, payload: str) -> None:
        # Lifted from pipeline/alert_sinks.py send_plain_email (NOT imported — the one-way dependency
        # rule, ADR 0029). PHI/secret-safe error text: the host + SMTP failure class only, never the
        # body, the recipients' PHI, or the password.
        if self._hop_guard is not None:
            # Zero-I/O send-time backstop at the byte crossing (the tcp/x12/dicom pattern): re-assert the
            # captured cleartext decision so a reload can't route PHI around the construction-only gate.
            # Raised classified, as the lane-stopping configuration fault, not a bare ValueError the
            # worker would file as an internal error (BACKLOG #8214 item 22).
            self._hop_guard.assert_delivery(connector="EMAIL")
        msg = self._build_message(payload)
        refusal: DeliveryError | None = None
        try:
            with self._connect() as smtp:
                if self.username is not None:
                    # NOT smtp.login(): its preference order is internal and tries CRAM-MD5 FIRST, an
                    # HMAC over MD5 (BACKLOG #1171, ASVS 11.4.1 — Appendix C marks MD5 disallowed with
                    # no default-off escape). smtp_login_approved drives auth() against the server's
                    # advertised list restricted to PLAIN/LOGIN.
                    #
                    # The helper's cleartext-AUTH refusal is ABSOLUTE, which is what this cell needs:
                    # the construction gate above refuses username+use_tls=false outright, even with
                    # the escape set. A send-time check weaker than the construction-time one it
                    # backs up is how a backstop becomes a hole (BACKLOG #1171).
                    smtp_login_approved(
                        smtp,
                        self.username,
                        self.password or "",
                        channel_encrypted=self.use_tls,
                        cell="EMAIL outbound",
                    )
                # A recipient refusal raises what CheckedEnvelope.send says, which no arm below
                # catches, so it reaches the delivery worker as it is (vault BACKLOG #2924, #2884).
                self._envelope.send(smtp, msg, cell=f"Email {self.host}:{self.port}")
        except InsecureHopRefused as exc:
            # A POLICY refusal is not an internal code error. Unconverted it is a ValueError,
            # which escapes the arms below and lands in the delivery worker's catch-all --
            # labelled "internal error (our bug, not the partner)" and dead-lettered. That
            # sends an operator to read our source over a partner that offers no approved AUTH
            # mechanism, or a connection configured without TLS. Same misdirection as mapping a
            # rejected credential to a refusal, one layer down (BACKLOG #1171).
            #
            # The refusal text is config and capability only -- host, cell, mechanism names --
            # so it is carried whole rather than reduced to a type name: it is the one thing an
            # operator needs and it contains no message content.
            raise DeliveryError(f"Email {self.host}:{self.port} refused: {exc}") from exc
        except smtplib.SMTPException as exc:
            # A QUIT refused after a permanent refusal must not turn it into a retry. The refusal
            # is raised below, outside this handler, so its own chain stays empty.
            refusal = envelope_refusal_under(exc)
            if refusal is None:
                raise DeliveryError(
                    f"Email {self.host}:{self.port} SMTP send failed: {type(exc).__name__}"
                ) from exc
        except (TimeoutError, OSError) as exc:
            raise DeliveryError(
                f"Email {self.host}:{self.port} unreachable: {type(exc).__name__}"
            ) from exc
        if refusal is not None:
            raise refusal

    async def test_connection(self) -> None:
        await asyncio.to_thread(self._probe)

    def _probe(self) -> None:
        # Reachability/auth only: connect + (STARTTLS) + EHLO + optional login + NOOP, then quit. NO
        # MAIL FROM / DATA, so a connection test never sends a real email (ADR 0029 §D5). A connect/
        # TLS/auth failure raises DeliveryError (surfaced as unreachable by POST /connections/{name}/test).
        try:
            with self._connect() as smtp:
                smtp.ehlo_or_helo_if_needed()
                if self.username is not None:
                    # Same restriction as _send: a connection TEST that authenticated via CRAM-MD5
                    # would report a hop healthy that the real send path refuses, which is worse than
                    # either behaviour alone.
                    smtp_login_approved(
                        smtp,
                        self.username,
                        self.password or "",
                        channel_encrypted=self.use_tls,
                        cell="EMAIL outbound probe",
                    )
                smtp.noop()
        except InsecureHopRefused as exc:
            # A POLICY refusal is not an internal code error. Unconverted it is a ValueError,
            # which escapes the arms below and lands in the delivery worker's catch-all --
            # labelled "internal error (our bug, not the partner)" and dead-lettered. That
            # sends an operator to read our source over a partner that offers no approved AUTH
            # mechanism, or a connection configured without TLS. Same misdirection as mapping a
            # rejected credential to a refusal, one layer down (BACKLOG #1171).
            #
            # The refusal text is config and capability only -- host, cell, mechanism names --
            # so it is carried whole rather than reduced to a type name: it is the one thing an
            # operator needs and it contains no message content.
            raise DeliveryError(f"Email {self.host}:{self.port} refused: {exc}") from exc
        except smtplib.SMTPException as exc:
            raise DeliveryError(
                f"Email {self.host}:{self.port} probe failed: {type(exc).__name__}"
            ) from exc
        except (TimeoutError, OSError) as exc:
            raise DeliveryError(
                f"Email {self.host}:{self.port} unreachable: {type(exc).__name__}"
            ) from exc


register_destination(ConnectorType.EMAIL, EmailDestination)
