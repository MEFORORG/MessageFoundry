# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Transport connector interfaces + registry.

A *source* receives inbound messages and (for request/response transports like MLLP)
returns a reply to the sender. A *destination* delivers one already-transformed payload
and either returns normally (delivered) or raises :class:`DeliveryError` (the pipeline
then reschedules per the channel's retry policy).

Connectors are keyed by :class:`~messagefoundry.config.models.ConnectorType` in a small
registry, and the pipeline builds them through it. ``ConnectorType`` is a closed enum today:
``ConnectorType("kafka")`` raises, and adding a transport means at least a new member in
``config/models.py``, a builder registered here, and the per-type arms elsewhere (the egress
allow-list, the authoring factory).

The registry holds one builder per type. :func:`register_source` and
:func:`register_destination` refuse a type that already has one unless the caller passes
``replace=True``, so a second registration cannot silently swap out a built-in connector.
"""

from __future__ import annotations

import abc
import asyncio
import contextlib
import errno
import logging
import math
import numbers
import operator
import os
import re
import ssl
import time
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, ClassVar, Final, Protocol, runtime_checkable

from messagefoundry.config.models import (
    AckMode,
    ConnectorType,
    ContentType,
    Destination,
    Source,
    flag_from_settings,
)
from messagefoundry.config.settings import EgressSettings

# Re-exported beside the connector contract it belongs to; :mod:`messagefoundry.connection_events`
# says why it is defined in a leaf (BACKLOG #1624).
from messagefoundry.connection_events import CONNECTION_EVENT_KINDS

# Re-exported, not defined here: the matcher moved to the neutral, stdlib-only
# ``messagefoundry.netaddr`` so the operator-surface allow-list
# ([security].allowed_client_networks, enforced in API middleware) can share ONE matcher and one
# CIDR syntax with the per-connection source_ip_allowlist. The API must not import transports/ and
# transports/ must not import api/, so the shared leaf lives at the package root. The five connector
# call sites (mllp/tcp/x12/dicom/http_listener) keep importing it from here, unchanged.
from messagefoundry.netaddr import peer_ip_allowed
from messagefoundry.redaction import safe_exc

__all__ = [
    "ENCODING_CODE",
    "InboundHandler",
    "CONNECTION_EVENT_KINDS",
    "ConnectionEventSink",
    "IntakeAuditSink",
    "INTAKE_AUDIT_ACTIONS",
    "IntakeRateLimiter",
    "IntakeGate",
    "intake_open",
    "wait_for_intake",
    "HANDLER_RETRY_DELAYS",
    "HANDLER_FAULT_REPORT_AFTER",
    "HandlerFaultUnrecovered",
    "HeldFrameRecorder",
    "hold_and_retry",
    "owes_hl7_reply",
    "recover_handler_fault",
    "InboundReply",
    "ReplyOutcome",
    "SyncReplyResolver",
    "ProcessedFileLedger",
    "ProcessedArchive",
    "ArchiveGuard",
    "archive_dir_key",
    "build_archive_guard",
    "guarded_destination_dirs",
    "guard_dir_settings",
    "guarded_setting_keys",
    "guarded_source_dirs",
    "may_archive",
    "FILE_KEY_SCHEME",
    "FILE_KEY_SCHEMES",
    "FileKeyError",
    "check_file_key",
    "file_key_forms",
    "ledger_holds",
    "DeliveryError",
    "NegativeAckError",
    "INSECURE_HOP_REFUSED_CODE",
    "insecure_hop_refused",
    "closed_connector_error",
    "SourceStartupError",
    "TestNotSupportedError",
    "DeliveryResponse",
    "ReplyBodyDropped",
    "SourceConnector",
    "DestinationConnector",
    "register_source",
    "register_destination",
    "build_source",
    "build_destination",
    "RegisteredKinds",
    "registered_kinds",
    "ECH_UNSUPPORTED_DESTINATION_MSG",
    "ECH_UNSUPPORTED_SOURCE_MSG",
    "peer_ip_allowed",
    "probe_tcp_reachable",
    "DEFAULT_MAX_ITEMS_PER_POLL",
    "POLL_STOP_GRACE_S",
    "PollStopGuard",
    "cap_setting",
    "count_setting",
    "float_setting",
    "port_setting",
    "positive_seconds",
    "request_timeout_seconds",
    "nonnegative_seconds",
    "MAX_REQUEST_TIMEOUT_SECONDS",
    "positive_cap",
    "resolve_poll_ceiling",
]

#: Per-tick intake ceiling for the three POLL sources — FILE, REMOTEFILE and DATABASE, which are
#: exactly the sources that set :attr:`SourceConnector.polls_shared_resource`. **It ships ON.** One
#: tick hands at most this many items to the pipeline and leaves the rest where they are; the next
#: tick takes the next batch. Each connector exposes it as its own setting (``poll_max_files`` on the
#: two file sources, ``poll_max_rows`` on the database poll), and None/0 (in any spelling) disables it.
#:
#: **Why a poll source may default this ON while the MLLP message pacer deliberately ships OFF**
#: (``transports/mllp.py`` ``DEFAULT_MAX_MESSAGES_PER_SECOND``, ruled 2026-08-11). Here a ceiling is a
#: DEFERRAL, not a drop: an unread file stays in the drop directory and an unselected row stays in the
#: table, so the next tick picks it up. Nothing is refused, no disposition changes, and the
#: count-and-log invariant is untouched — a deferred item was never received, so there is nothing to
#: count. On a listen socket the same bound has to refuse or stall a sender mid-conversation, which is
#: why that one waits for the site's own number. **Do not "fix" the inconsistency by defaulting these
#: three off**; the two cases differ in what a bound does to the sender, not in taste.
#:
#: **Why 500.** The published measurements are the anchor: ``docs/THROUGHPUT.md`` records ~450 msg/s at
#: intake (ACK-on-receipt) and ~60 msg/s end-to-end on one ordered interface, and
#: ``docs/SYSTEM-REQUIREMENTS.md`` puts the highest rate ever measured from one engine process at ~97
#: msg/s sustained (~107 as a burst). At the shipped poll intervals 500 items per tick allows 500/s on
#: the FILE source (``poll_seconds`` 1.0) and 100/s on REMOTEFILE and DATABASE (``poll_seconds`` 5.0) —
#: at or above every one of those figures, so the ceiling cannot be the constraint that throttles a
#: feed the engine could otherwise have kept up with. It is also low enough to bind the pathological
#: tick this exists for: a partner dropping a hundred thousand files at once, or a queue table that has
#: gone unattended for a week. Ingesting faster than the engine drains would not deliver anything
#: sooner anyway — it moves the backlog from the source system, where it is visible and its owner
#: controls it, into this engine's store.
DEFAULT_MAX_ITEMS_PER_POLL = 500


#: ASCII text that spells zero: ``"0"``, ``"00"``, ``"0.0"``, ``"-0.0"``, ``".0"``. A cap reads this
#: as "off" without ``float()``, so text that ``float()`` merely rounds to zero, such as
#: ``"1e-400"``, reaches :func:`count_setting` or :func:`float_setting` and is refused there
#: (BACKLOG #3431, #3432). It is a shortcut, not the whole rule: ``int()`` and :func:`_spells_zero`
#: each read a few more exact zeros, such as ``"0_0"``.
_ZERO_TEXT = re.compile(r"[+-]?(?:0+(?:\.0*)?|\.0+)")


def count_setting(value: Any, *, knob: str, transport: str) -> int:
    """Read one integer setting as a whole count, or refuse it naming the key (BACKLOG #3431).

    **This docstring holds the rule; the readers that use it point here.** They are at least every
    ``int`` cap read through :func:`cap_setting`, each connector's ``port`` through
    :func:`port_setting`, plus the setting reads that call this directly. Not every integer read in
    the engine uses it yet. ``int()`` turns ``True`` into 1 and ``1.9`` into
    1, so either one used to build a live cap of one byte or one connection, from a value nobody
    meant as that number. So:

    - an ``int`` passes, and so does any other whole number: ``2048.0``, ``Decimal("2048")``,
      ``Fraction(4, 2)``, or another ``numbers.Integral`` type;
    - a bool is refused, ``False`` as well as ``True``: a bool is not a count, so ``False`` is not a
      spelling of "off" either;
    - a number that is not whole is refused, of any numeric type, so ``0.5``, ``1.9``,
      ``Decimal("1.9")`` and ``Fraction(19, 10)`` all fail rather than truncate;
    - an infinity or a NaN is refused;
    - text is read by ``int()``, so ``" 7 "`` and ``"+5"`` pass and ``"1e3"`` and ``"2048.0"`` fail;
    - anything else is refused, whatever ``int()`` would have made of it.

    Zero and negatives come back as they are. What a zero means, and whether a negative is a typo, is
    each caller's own question, answered with a message naming its own key.

    The refusal names the transport, the key and the reason, and withholds the value. Settings arrive
    here already ``env()``-resolved, and a resolved value stays out of an error, as it does in
    ``_lookup_max_rows`` in ``transports/database.py`` (BACKLOG #1183). Every raise below sits outside
    the handler, so ``int()``'s own message, which quotes the value, is not left on ``__context__``
    (BACKLOG #1796). The range refusals in :func:`positive_cap`, :func:`resolve_poll_ceiling` and
    :func:`poll_interval` withhold it too (BACKLOG #3432)."""
    reason: str
    if isinstance(value, bool):
        reason = "a count is not a bool"
    elif isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            reason = "text must be a whole number in digits"
    elif isinstance(value, numbers.Integral):
        return operator.index(value)
    elif isinstance(value, numbers.Number):
        # numbers.Number promises no conversion to int, so the type checker cannot see one; a number
        # without one (a complex) makes int() raise TypeError below, which is a refusal too.
        number: Any = value
        try:
            count: int = int(number)
        except (TypeError, ValueError, OverflowError):
            reason = "a count is a finite real number"
        else:
            if count == number:
                return count
            reason = "a count is a whole number, and int() would truncate this one"
    else:
        reason = f"a count is a number or text, not {type(value).__name__}"
    raise ValueError(f"{transport} {knob} is not a valid int value (value withheld): {reason}")


def float_setting(value: Any, *, knob: str, transport: str) -> float:
    """Read one float setting, such as a timeout or a rate, as a finite number, or refuse it naming
    the key (BACKLOG #3432).

    **This docstring holds the rule; the readers that use it point here.** They are at least every
    ``float`` cap read through :func:`cap_setting`, :func:`poll_interval`, and the timeout reads that
    call this directly. A bare ``float()`` turns ``True`` into 1.0, takes ``"nan"`` and ``"inf"``,
    and rounds ``"1e-400"`` to ``0.0``. So a bool built a one-second timeout, a NaN built a timeout
    that fires at once, and text that only rounds to zero could turn a guard off. So:

    - an ``int`` or a ``float`` passes, and so does another real number, such as a ``Decimal`` or a
      ``Fraction``;
    - a bool is refused, ``False`` as well as ``True``: a bool is not a number of seconds;
    - a NaN or an infinity is refused, and so is a number too large for a float, such as ``1e400``;
    - a value that ``float()`` only rounds to zero is refused, such as the text ``"1e-400"`` or
      ``Decimal("1e-400")``. Text is zero only when every digit in it is a zero and it has no
      exponent. So ``"0"``, ``"0.0"``, ``"-0"``, ``"0_0"`` and the full-width ``"０"`` are zero,
      as :func:`count_setting`'s ``int()`` reads the whole-number ones, and ``"0e0"`` is refused;
    - other text is read by ``float()``, so ``" 2.5 "`` and ``"+2.5"`` pass;
    - anything else is refused, whatever ``float()`` would have made of it.

    Zero and negatives come back as they are. What a zero means, and whether a negative is a typo, is
    each caller's own question, answered with a message naming its own key.

    **A TOML literal is parsed before this rule sees it.** ``tomllib`` reads ``x = 1e-400`` as
    ``0.0``, so in ``connections.toml`` that literal reads exactly as a written ``0.0`` does, which is
    zero. That stays: the spelling is gone before any reader runs, and the alternative is a
    ``parse_float`` hook on the whole file. Text from an uncast ``env()`` reference keeps its
    spelling, so the rule above applies to it.

    The refusal names the transport, the key and the reason, and withholds the value, by the rule in
    :func:`count_setting` (BACKLOG #1183, #1796)."""
    reason: str
    if isinstance(value, bool):
        reason = "it is a bool"
    elif isinstance(value, str | numbers.Number):
        # numbers.Number promises no conversion to float; one without it (a complex) raises TypeError.
        number: Any = value
        try:
            seconds = float(number)
        except OverflowError:
            reason = "it is too large for a float"
        except (TypeError, ValueError):
            reason = "it is not a real number"
        else:
            if not math.isfinite(seconds):
                reason = "it is not a finite number"
            elif seconds == 0 and not _spells_zero(value):
                reason = "float() reads it as zero, but it is not an exact zero in plain digits"
            else:
                return seconds
    else:
        reason = f"it is a {type(value).__name__}, not a number or text"
    raise ValueError(f"{transport} {knob} is not a valid float value (value withheld): {reason}")


def positive_seconds(value: Any, *, knob: str, transport: str) -> float:
    """:func:`float_setting`, then refuse a value that is not above zero, withholding it.

    For a number of seconds with no "off", where zero or a negative would make every wait end at
    once: at least ``poll_seconds``, the HTTP reply timeouts and the Timer's ``interval_seconds``.
    Through :func:`request_timeout_seconds`, which adds an upper bound, it also reads the HTTP
    request timeouts of at least the REST, SOAP, FHIR and DICOMweb
    destinations, ``fhir_lookup`` and the SMART and OAuth2 token hops (BACKLOG #5796, #5959),
    because urllib reads a zero timeout as a non-blocking socket and refuses a negative one, so
    either would build a connection that then failed every request."""
    seconds = float_setting(value, knob=knob, transport=transport)
    if seconds <= 0:
        raise ValueError(
            f"{transport} {knob} must be a number of seconds above zero (value withheld)"
        )
    return seconds


#: The largest socket timeout, in seconds, that every supported platform accepts (BACKLOG #5959).
#: Windows converts a socket timeout to a C ``int`` of milliseconds, so ``settimeout`` takes
#: 2147483.647 and raises ``OverflowError`` on 2147483.648; a whole number of seconds keeps the
#: bound readable. It is about 24.8 days, far past any request a peer would answer.
MAX_REQUEST_TIMEOUT_SECONDS: Final = float((2**31 - 1) // 1000)


def request_timeout_seconds(value: Any, *, knob: str, transport: str) -> float:
    """:func:`positive_seconds`, then refuse a value above :data:`MAX_REQUEST_TIMEOUT_SECONDS`,
    withholding it (BACKLOG #5959).

    For the HTTP request timeouts, at least those of the REST, SOAP, FHIR and DICOMweb destinations,
    ``fhir_lookup`` and the SMART and OAuth2 token hops. urllib hands the number to the socket, and a
    finite timeout above the bound built a connection whose every request then raised a raw
    ``OverflowError`` on Windows, outside the delivery error contract. Refusing it at build makes
    the same config fail the same way on every platform, at ``serve`` and ``messagefoundry check``.
    Not for the asyncio waits :func:`positive_seconds` also reads, such as ``poll_seconds`` and the
    Timer's ``interval_seconds``: the event loop caps each of its own waits, so they take no bound."""
    seconds = positive_seconds(value, knob=knob, transport=transport)
    if seconds > MAX_REQUEST_TIMEOUT_SECONDS:
        raise ValueError(
            f"{transport} {knob} must be at most {MAX_REQUEST_TIMEOUT_SECONDS:.0f} seconds, the "
            "largest whole number of seconds Windows accepts as a socket timeout (value withheld); "
            "set a shorter timeout"
        )
    return seconds


def nonnegative_seconds(value: Any, *, knob: str, transport: str) -> float:
    """:func:`float_setting`, then refuse a negative, withholding it (BACKLOG #5959).

    For a number of seconds where zero has a meaning and a negative is a typo: at least the SMART
    and OAuth2 token hops' ``expiry_skew_seconds``, where zero re-mints at the server's stated
    expiry. The hop clamped a negative to zero in silence, so a typo built a hop that skewed nothing
    while its config said otherwise. A NaN or an infinity is refused by :func:`float_setting`."""
    seconds = float_setting(value, knob=knob, transport=transport)
    if seconds < 0:
        raise ValueError(f"{transport} {knob} must be zero or more seconds (value withheld)")
    return seconds


def port_setting(value: Any, *, transport: str) -> int:
    """Read one ``port`` setting by the rule in :func:`count_setting`, then refuse a number outside
    0 to 65535, withholding it (BACKLOG #1650).

    An uncast ``env()`` reference hands the connector the environment's value as it stands, and no
    check before this one has seen it. A bare ``int()`` read a ``true`` in ``environments/<env>.toml``
    as port 1 and ``2575.9`` as port 2575, so a delivery would have dialled a port nobody named, and
    its own refusal of bad text quoted the value. A number outside the range used to surface only
    when the socket opened; here it surfaces when the connector is built, which ``serve`` and
    ``messagefoundry check`` both do.

    Zero passes, because it asks a listener for an ephemeral port. What a dial to port 0 does is the
    socket's own refusal."""
    port = count_setting(value, knob="port", transport=transport)
    if not 0 <= port <= 65535:
        raise ValueError(f"{transport} port must be from 0 to 65535 (value withheld)")
    return port


def _spells_zero(value: Any) -> bool:
    """Whether ``value``, which ``float()`` read as zero, is an exact zero: a number equal to zero, or
    text whose digits are all zeros and which has no exponent.

    ``float()`` has already parsed the text, so without an exponent its value is its digits; when
    every digit is a zero, the value is exactly zero. That takes ``"0_0"`` and the full-width
    ``"０"``, which ``int()`` reads as ``0`` on an ``int`` cap too. An exponent is refused even on
    zero digits, as ``"0e0"`` is on an ``int`` cap."""
    if isinstance(value, str):
        return not any(c in "eE" or (c.isdecimal() and int(c) != 0) for c in value)
    return bool(value == 0)


def cap_setting[NumT: (int, float)](
    value: Any, kind: type[NumT], *, knob: str, transport: str
) -> NumT | None:
    """Read one connector cap: a number, or ``None`` for the documented ``None``/``0`` disable.

    **Decide "off" on the NUMBER, not on Python truthiness.** The older idiom ``int(v) if v else
    None`` tests the RAW settings value, and a raw ``"0"`` is a non-empty string — truthy — so it
    survives that test and becomes a live cap of zero. That spelling is reachable rather than
    contrived: a ``connections.toml`` ``env()`` reference without a ``cast`` hands the connector the
    environment's TEXT (``docs/CONNECTIONS.md``), so an operator disabling a cap through the environment
    writes ``"0"`` and gets the opposite of what they asked for — a listener that refuses every
    connection, rejects every frame, or closes every socket the instant it opens, depending on which cap
    it was. Engine PR 1309 fixed that on the MLLP listener; BACKLOG #1872 moved this helper here so every
    connector reads its caps by one rule.

    ``None`` and ``""`` short-circuit before either conversion, and both are needed: a key may be
    absent, and ``resolve_env_settings`` tests membership rather than truthiness, so an env var that
    is SET but empty arrives as ``""`` — which ``int()``/``float()`` would raise on.

    **An ``int`` cap is read by :func:`count_setting`, and only its exact zero is "off".** That
    refuses a bool and every fraction, so nothing truncates to zero: a ``max_connections_per_host`` of
    ``-0.5`` cannot silently disable a security cap the caller's guard is supposed to refuse. On an
    ``int`` cap, text is off when it spells zero in plain digits, such as ``"0"``, ``" 0 "``,
    ``"0.0"`` or ``"-0.0"``, or when ``int()`` reads it as ``0``. Text is never tested with
    ``float()`` there, which would round ``"1e-400"`` to ``0.0`` and read it as off; that text goes to
    :func:`count_setting`, which refuses it, as it refuses ``"0e0"``. A number that equals zero, such
    as ``0.0`` or ``-0.0``, is off too.

    **A ``float`` cap is read by :func:`float_setting`, and only an exact zero is its "off" (BACKLOG
    #3432).** Its exact zeros are a little wider than an ``int`` cap's: text whose digits are all
    zeros with no exponent, so ``"0_0.0"`` is off on a ``float`` cap and refused on an ``int`` cap,
    whose ``int()`` cannot read it. ``"1e-400"`` and ``"0e0"`` are refused on both, and a bool, a NaN
    and an infinity are refused too. That function's docstring holds the rule, including why a
    ``connections.toml`` literal ``1e-400`` still reads as zero.

    A negative value is returned as-is, for the callers that refuse one at build with a message naming
    their own key; :func:`positive_cap` is that caller for most sites. It is a different mistake with a
    different answer, and folding it into "off" here would swallow the typo. A value that is not a
    number is refused here, naming the key and withholding the value.
    """
    if value is None or value == "":
        return None
    if isinstance(value, str) and _ZERO_TEXT.fullmatch(value.strip()):
        return None
    if kind is int:
        count = count_setting(value, knob=knob, transport=transport)
        return None if count == 0 else count
    # kind is float here, so kind() converts nothing; it gives the result the NumT type.
    cap = kind(float_setting(value, knob=knob, transport=transport))
    return None if cap == 0 else cap


def positive_cap[NumT: (int, float)](
    value: Any,
    kind: type[NumT],
    *,
    knob: str,
    transport: str,
    off_hint: str = "use None or 0 to disable it",
) -> NumT | None:
    """:func:`cap_setting`, then refuse at build whatever is left that is not above zero (BACKLOG #1872).

    After zero has been read as "off", what reaches the check is a negative. It is a cap that refuses
    all traffic, or, for a timeout, closes every peer the moment it connects, and nobody writes one on
    purpose. Refused here, the typo surfaces at wiring and in ``messagefoundry check``, not as a
    connection that reports running and accepts nothing. :func:`cap_setting` has already refused a
    NaN (BACKLOG #3432). The refusal withholds the value, by the rule in :func:`count_setting`.

    ``off_hint`` ends the not-above-zero refusal. The default tells the operator how to turn the cap
    off. A caller where ``None``/``0`` does NOT turn it off passes its own text, so the refusal does not
    point at an off switch that does not exist (the DICOM SCP's ``max_object_bytes``, BACKLOG #2103)."""
    cap = cap_setting(value, kind, knob=knob, transport=transport)
    if cap is not None and cap <= 0:
        raise ValueError(f"{transport} {knob} must be above zero (value withheld; {off_hint})")
    return cap


def resolve_poll_ceiling(value: Any, *, knob: str, transport: str) -> int | None:
    """Read one poll source's per-tick ceiling from its settings: a positive count, or ``None`` for the
    documented unlimited opt-out (``None``/``0`` in any spelling, including the string ``"0"`` an uncast
    ``env()`` reference yields — BACKLOG #1872; before it, ``"0"`` raised while a TOML ``0`` meant
    unlimited).

    A **negative** value is refused at construction rather than clamped or accepted. Accepted, it would
    stop the source ingesting anything at all while the connection still reported running — the worst
    outcome this control can produce, and one an operator would have no reason to expect from a typo.
    Clamping it to 1 would instead silently ingest at a rate nobody asked for. The connector already
    raises a :class:`ValueError` for a bad ``after_read``, so a bad number surfaces the same way: at
    wiring / ``messagefoundry check``, before the connection ever starts. The count itself is read by
    :func:`count_setting`, and the refusal withholds the value by its rule."""
    # ``value`` is typed Any rather than object because every call site reads it out of an untyped
    # settings mapping; object would need a `type: ignore` on this line, and a suppression a reader
    # has to decide whether to trust is worse than the honest Any.
    ceiling = cap_setting(value, int, knob=knob, transport=transport)
    if ceiling is None:
        return None
    if ceiling < 1:
        raise ValueError(
            f"{transport} {knob} must be a positive number of items per poll "
            "(value withheld; or 0 for unlimited)"
        )
    return ceiling


def poll_interval(settings: Mapping[str, Any], *, default: float, transport: str) -> float:
    """Read a poll source's ``poll_seconds``: a finite number of seconds above zero, or ``default``
    when the key is absent (vault BACKLOG #2774).

    The value is the timeout of the wait between scans, so zero or a negative one makes every wait
    end at once and the source scans a directory or runs its SELECT continuously, and NaN or
    infinity is no interval at all. On the File and RemoteFile sources it is also the settle window
    (BACKLOG #1811, #2071), which zero would shrink to nothing. Each is refused at construction, so the typo surfaces at
    wiring and in ``messagefoundry check``, as ``transports/timer.py`` refuses a non-positive
    ``interval_seconds``.

    Deliberately not :func:`positive_cap`: that helper reads ``0`` as "off", and an interval has no
    off. Read by :func:`positive_seconds` (BACKLOG #3432)."""
    return positive_seconds(
        settings.get("poll_seconds", default), knob="poll_seconds", transport=transport
    )


# A source hands each inbound message (raw bytes, MLLP framing already stripped) to this
# callback and sends whatever it returns back to the sender (unless the source declares
# ``SourceConnector.wants_receipt``, when it is started with a ``ReceiptHandler`` returning an
# ``IngressReceipt`` instead, both in ``transports/receipt.py``). Return ``None`` for
# fire-and-forget transports (e.g. file) that have no reply channel.
InboundHandler = Callable[[bytes], Awaitable[str | None]]

# A source emits connection-lifecycle / transport events (Corepoint-style log, #46) to this OPTIONAL,
# store-agnostic sink: ``(kind, peer_host, reason)``, where ``kind`` is a member of
# :data:`CONNECTION_EVENT_KINDS` (:class:`SourceConnector` says what happens to any other). The
# runner injects it after build and binds the connection name + transport + direction; the source
# only knows the wire-level facts.
# ``None`` (the default) makes every emit site a no-op (byte-identical when off). Metadata only —
# never a raw frame or message body; the source passes a ``safe_exc``-scrubbed reason and the store
# scrubs again (#120).
ConnectionEventSink = Callable[[str, str | None, str | None], Awaitable[None]]

# A listener whose sender waits for no reply hands a held frame it is about to lose to this
# OPTIONAL, store-agnostic recorder (BACKLOG #1619 item 6): ``(frame, reason)``, where ``reason`` is
# value-free text built from a ``safe_exc``-scrubbed fault. The runner injects one that records the
# frame as an ``ERROR`` row and returns its message id; ``None`` (the default) records nothing, so a
# direct build or test is byte-identical. :func:`hold_and_retry` says when it is called.
HeldFrameRecorder = Callable[[bytes, str], Awaitable[str]]

# A source reports an intake-authentication refusal to this OPTIONAL, store-agnostic sink (ADR 0154
# D6): ``(action, client, detail)``. The runner injects an adapter that writes a tamper-evident
# ``audit_log`` row binding the connection; the source knows only the wire-level facts.
#
# Why this exists alongside :data:`ConnectionEventSink`, which already carries the same refusal:
# ``connection_event`` is operator-disableable diagnostics, while ``audit_log`` is a hash chain an
# operator cannot silently switch off — and an authentication refusal on a PHI intake socket belongs
# in the record that survives someone turning diagnostics off.
#
# **No credential material ever crosses this seam** — not the value, not a prefix, not its length.
# ``detail`` carries the mode and the outcome only.
IntakeAuditSink = Callable[[str, str | None, str | None], Awaitable[None]]

#: ``connection_event`` kind -> ``audit_log`` action for an intake refusal (ADR 0154 D6), the one
#: map both listeners that refuse a peer at intake read: the HTTP listener for ``intake_auth``, and
#: the MLLP listener for ``tls_client_subjects`` (BACKLOG #4907), whose refused sender is audited
#: under the same actions as HTTP's ``mtls_subject``. The kinds double as the ``connection_event``
#: vocabulary, which CI derives from the literal emit call sites and asserts against
#: ``docs/PHI.md`` section 7 and ``CONNECTION_EVENT_KINDS`` as an exact set, so a kind added here
#: without those two is a build failure, by design.
INTAKE_AUDIT_ACTIONS: Final[Mapping[str, str]] = {
    "intake_auth_failed": "intake.auth_failed",
    "auth_subject_denied": "intake.auth_subject_denied",
    "auth_rate_limited": "intake.auth_rate_limited",
}


class IntakeRateLimiter(Protocol):
    """The failed-attempt budget an intake-authenticating source consults (ADR 0154 D6).

    Injected by the runner as a **synchronous** predicate so ``transports/`` gains no ``auth/`` edge,
    and synchronous is honest: the underlying sliding window completes without awaiting, so it is
    atomic on the event loop.

    Consulting, charging and noting are separate methods because the budget is charged on **failure
    only**; :meth:`check_peer` is a narrower read of the same budget. Consulting
    and charging in one call — which is what the shipped ``allow()`` does — would turn a
    brute-force bound into a per-peer throughput cap, silently refusing an authenticated partner's
    traffic pre-ingress, where it is not even counted.
    """

    def check(self, peer: str) -> bool:
        """Whether ``peer`` may make another attempt. **Read-only** — never records one."""
        ...

    def check_peer(self, peer: str) -> bool:
        """Whether ``peer``'s OWN per-address budget admits another attempt, the global arm unread.
        **Read-only**, as :meth:`check` is.

        For a source that can tell a listed peer apart before anything is read, as MLLP's
        ``tls_client_subjects`` (BACKLOG #4907) and the HTTP listener's ``mtls_subject`` arm
        (BACKLOG #6627 item 3) can: it consults this before the compare and the
        global arm only once the compare has refused, so refusals from other addresses can never
        close a listed sender unread.
        """
        ...

    def charge_failure(self, peer: str, *, charge_global: bool = True) -> None:
        """Record one FAILED attempt against ``peer``. Called only on the refusal branch.

        ``charge_global=False`` charges ``peer``'s own budget alone, for a second key of one failed
        request, such as the HTTP listener's second reading of an ambiguous forwarded hop: the
        global budget counts failed requests, not keys (BACKLOG #5525)."""
        ...

    def note_success(self, peer: str) -> None:
        """Record that ``peer`` authenticated successfully within the current window.

        This is what keeps the global arm from denying a legitimate partner (AC-19): a global
        failed-attempt budget refuses irrespective of key, so without this an attacker generating
        refusals from any address would exhaust the shared budget and lock out a peer that is
        authenticating correctly.
        """
        ...


#: How often a paused connection re-checks its own stop signal. A resume wakes it at once through the
#: gate's event, so this bounds only how long a paused connection takes to see ``stop()`` or its peer
#: closing. It costs nothing while the gate is open, because an open gate is never waited on.
INTAKE_PAUSE_POLL_SECONDS = 1.0


class IntakeGate:
    """The engine-wide intake pause a source consults before it READS (BACKLOG #290, slice 2).

    Closed while any reason holds it: the staged backlog is over ``[inbound].max_staged_depth``, or
    free disk on a SQLite store is below ``[retention].min_free_disk_mb``. ``pipeline/`` owns the
    measuring and holds or releases a reason; a source only asks :attr:`is_open`. One gate is shared
    by every inbound in the process, injected by the runner the same way as
    :attr:`SourceConnector.on_connection_event`, so ``transports/`` gains no ``store``/``pipeline``
    edge.

    **The pause is backpressure, and only backpressure.** A source checks the gate BEFORE it reads
    the next bytes, row or file, and never between reading a message and committing it. So a paused
    source never NAKs, drops or skips the commit of anything already read. What it has not read yet
    stays with the sender, which is what makes the pause lossless: a byte never read was never
    received, so the count-and-log invariant has nothing to count. The DICOM SCP is the one source
    that answers rather than stays silent: it refuses a NEW association as busy, before any object
    is sent (``DicomScpSource._refuse_association_while_paused`` says why).

    The gate is created before any event loop runs, so its ``asyncio.Event`` is made lazily, by the
    first waiter, inside the loop that uses it. Holding and releasing are synchronous and never
    await, so they are atomic on the loop."""

    def __init__(self) -> None:
        self._reasons: set[str] = set()
        self._opened: asyncio.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def is_open(self) -> bool:
        """True when no reason holds the gate: sources read as normal."""
        return not self._reasons

    @property
    def reasons(self) -> frozenset[str]:
        """The reasons holding the gate now. Empty when it is open."""
        return frozenset(self._reasons)

    def hold(self, reason: str) -> bool:
        """Close the gate for ``reason``. Returns True only when ``reason`` was not already held."""
        if reason in self._reasons:
            return False
        self._reasons.add(reason)
        if self._opened is not None:
            self._opened.clear()
        return True

    def release(self, reason: str) -> bool:
        """Drop ``reason``. Returns True only when it was held. The gate opens once no reason is left."""
        if reason not in self._reasons:
            return False
        self._reasons.discard(reason)
        if not self._reasons and self._opened is not None:
            self._opened.set()
        return True

    def opened_event(self) -> asyncio.Event:
        """The event set while the gate is open, created on first use inside the running loop.

        Made afresh when the running loop changes, so an engine stopped and started again under a
        new loop does not wait on an event bound to the old one."""
        loop = asyncio.get_running_loop()
        if self._opened is None or self._loop is not loop:
            self._loop = loop
            self._opened = asyncio.Event()
            if self.is_open:
                self._opened.set()
        return self._opened


def intake_open(gate: IntakeGate | None) -> bool:
    """Whether a poll source may run this tick: True with no gate, or with an open one."""
    return gate is None or gate.is_open


async def wait_for_intake(
    gate: IntakeGate | None,
    *,
    stopped: Callable[[], bool],
    poll_seconds: float = INTAKE_PAUSE_POLL_SECONDS,
) -> bool:
    """Wait, without reading anything, until ``gate`` is open. Returns True to go on reading.

    Returns False when ``stopped()`` turns True first: the source is stopping or the peer's socket is
    closing, so the caller ends its read loop the way it would on EOF. Returns at once, with no
    await, when there is no gate or it is open, so an unpaused read path pays one attribute read."""
    if gate is None or gate.is_open:
        return True
    opened = gate.opened_event()
    while not gate.is_open:
        if stopped():
            return False
        # Woken at once by a release; the timeout only lets the stop signal be seen.
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(opened.wait(), poll_seconds)
    return True


#: The pause before each further attempt, for :func:`hold_and_retry`; the last repeats until the
#: frame is recorded or the listener stops. Short at first, since a store blip is the common case,
#: then backing off, so a long outage costs the store one attempt per connection per 30 s.
HANDLER_RETRY_DELAYS: tuple[float, ...] = (0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0)

#: Failed attempts after which :func:`hold_and_retry` reports the fault (``handler_error`` and an
#: ERROR line). A blip the first retries recover leaves WARNING lines and no ``handler_error``.
HANDLER_FAULT_REPORT_AFTER = 4

#: How often a held retry looks at its ``stopped`` predicate while it pauses. A poll, not a wait on
#: an event: the listeners' only stop signal is ``ListenerAdmission.stopping``, a plain flag that
#: every socket listener and its tests set directly. A quarter second is well inside stop()'s 5 s
#: grace for its client tasks.
_HOLD_STOP_POLL_SECONDS = 0.25

#: The bound on the ``handler_error`` report a cancelled hold still makes, and, separately, on its
#: write of the held frame's ``ERROR`` row (BACKLOG #1619 item 6). The store may be what is hung,
#: and stop() waits for the task it cancelled, so neither may hold stop() open.
_CANCELLED_REPORT_SECONDS = 1.0


def owes_hl7_reply(ack_mode: AckMode, content_type: ContentType | None) -> bool:
    """Whether a listener's inbound answers each frame in HL7, so its sender waits for a reply.

    Mirrors the runner, which replies only on an HL7 inbound with acknowledgements on.
    ``content_type`` is injected by the runner; ``None`` (a direct build, as in tests) reads as HL7,
    the conservative answer, since a sender told nothing then resends.
    """
    return ack_mode is not AckMode.NONE and content_type in (None, ContentType.HL7V2)


class HandlerFaultUnrecovered(Exception):
    """The inbound handler did not record the frame it faulted on, and the caller closes the
    connection. :func:`recover_handler_fault` has already logged it and reported ``handler_error``;
    a held frame may by then be an ``ERROR`` row, through the hold's ``record_loss``."""


async def recover_handler_fault(
    handler: InboundHandler,
    frame: bytes,
    reason: str,
    *,
    owes_reply: bool,
    transport: str,
    peer: object,
    log: logging.Logger,
    stopped: Callable[[], bool],
    report: Callable[[str], Awaitable[None]],
    record_loss: HeldFrameRecorder | None = None,
) -> str | None:
    """What the raw-TCP and X12 listeners do when ``handler`` faults on a frame their decoder read
    cleanly (BACKLOG #5022). Returns the handler's reply once an attempt records the frame, or
    raises :class:`HandlerFaultUnrecovered` when the connection is to close.

    ``reason`` is the fault already scrubbed with ``safe_exc``. The caller passes the text and calls
    this after its ``except`` clause, so a hold that can last hours keeps neither the exception's
    traceback, with the frames and message locals it references, nor a context every retry's
    exception would chain to.

    With ``owes_reply`` (:func:`owes_hl7_reply`) the sender waits for a reply and resends on a close,
    so this logs at ERROR, calls ``report`` with ``reason`` for the caller's ``handler_error`` event,
    and raises at once: the sender resends this frame and those behind it, in order, and a retry
    would hold it past its own reply timeout. Otherwise the sender never resends, and
    :func:`hold_and_retry` holds the frame, with ``record_loss`` for a hold that ends without it.
    """
    if not owes_reply:
        return await hold_and_retry(
            handler,
            frame,
            reason,
            transport=transport,
            peer=peer,
            log=log,
            stopped=stopped,
            report=report,
            record_loss=record_loss,
        )
    log.error(
        "%s message from %s failed in the inbound handler: %s (this inbound sends a reply, so "
        "closing the connection for the sender to resend)",
        transport,
        peer,
        reason,
    )
    await report(reason)
    raise HandlerFaultUnrecovered


async def _pause(delay: float, stopped: Callable[[], bool]) -> None:
    """Sleep ``delay`` seconds, waking early once ``stopped()`` turns True. It yields at least once,
    so a zero delay still lets a cancellation or a timeout reach the task."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + delay
    while True:
        await asyncio.sleep(min(_HOLD_STOP_POLL_SECONDS, max(deadline - loop.time(), 0.0)))
        if stopped() or loop.time() >= deadline:
            return


async def hold_and_retry(
    handler: InboundHandler,
    frame: bytes,
    reason: str,
    *,
    transport: str,
    peer: object,
    log: logging.Logger,
    stopped: Callable[[], bool],
    report: Callable[[str], Awaitable[None]],
    record_loss: HeldFrameRecorder | None = None,
    slot: Callable[[], contextlib.AbstractAsyncContextManager[object]] | None = None,
) -> str | None:
    """Retry ``handler`` on a frame it faulted on, for a listener whose sender waits for no reply
    (BACKLOG #5022), and return its reply once one attempt succeeds. ``reason`` is the first fault,
    scrubbed (see :func:`recover_handler_fault`).

    That sender never resends, so the frame in hand is its only copy. It is held, and the handler
    retried after each :data:`HANDLER_RETRY_DELAYS` pause, until it is recorded or ``stopped()``
    turns True. Nothing is read meanwhile, so TCP flow control stalls the sender rather than the
    listener taking frames it cannot record. After :data:`HANDLER_FAULT_REPORT_AFTER` failed
    attempts it calls ``report`` with the scrubbed reason, once, for the caller's ``handler_error``
    event; a fault the earlier retries clear leaves WARNING lines and no event. A fault that never
    clears holds the connection until the listener stops.

    Once a stop is seen, the next attempt to start is the last, made at once, inside stop()'s grace
    for its client tasks: a stop during a pause cuts it short, and a stop during a failing attempt
    still gets one after it. Should that fail too, or should stop() cancel the task, the hold ends
    without the frame,
    and the frames behind it on this connection are lost with it, since the connection closes and
    the sender never resends. Each way logs one ERROR line saying so and reports, unless it already
    has. A failed last attempt raises :class:`HandlerFaultUnrecovered`. A cancel bounds the report
    by :data:`_CANCELLED_REPORT_SECONDS` and re-raises; one that cuts off an attempt inside the
    handler says the frame may or may not be recorded, since the cut may follow its commit. A fault
    that came after the commit means a retry commits another copy, which at-least-once delivery
    allows. Nothing is acknowledged here, so the ACK-after-commit rule holds. Every line carries
    the ``safe_exc`` text, never the frame.

    Where the hold ends without the frame, the held frame is handed to ``record_loss`` first, so it
    is counted and logged as an ``ERROR`` row rather than lost uncounted (BACKLOG #1619 item 6). The
    frames behind it are still lost: the listener never handed them to the handler. The reason it
    is given is fixed text and the scrubbed fault, never a byte of the frame. It is best-effort: a
    write that raises logs a WARNING, and the ERROR line then still says the frame is not recorded.
    After a cancel it is bounded by :data:`_CANCELLED_REPORT_SECONDS`, as the report is. A cancel
    inside an attempt records it too, and its reason says the cut-off attempt may also have
    recorded it, since a second row is a lesser fault than a frame that may be lost uncounted. It
    is called only once the hold has ended, so the hold itself still has no attempt cap.

    ``slot``, where given, names the context each attempt waits in before it calls ``handler``, such
    as the MLLP listener's in-flight bound. A cancel while an attempt waits there did not cut off
    ``handler``, so it is recorded as a cancel, not as an attempt that may have committed. That
    wait need not end at once, so a stop seen once the slot is held also makes the attempt the last.
    """
    failed = 1  # attempts that ended in a fault
    reported = False
    in_attempt = False
    try:
        while True:
            # The last attempt is the first one to START once the stop is seen, so a stop that
            # lands during a failing attempt still gets one after it.
            last = stopped()
            if last:
                log.warning(
                    "%s message from %s failed in the inbound handler (attempt %d): %s; the "
                    "listener is stopping, so making one last attempt now",
                    transport,
                    peer,
                    failed,
                    reason,
                )
            else:
                if failed == HANDLER_FAULT_REPORT_AFTER:
                    log.error(
                        "%s message from %s failed in the inbound handler %d times: %s (this "
                        "inbound sends no reply, so the frame is held and retried until it is "
                        "recorded or the listener stops; the sender is stalled meanwhile)",
                        transport,
                        peer,
                        failed,
                        reason,
                    )
                    await report(reason)
                    reported = True
                delay = HANDLER_RETRY_DELAYS[min(failed, len(HANDLER_RETRY_DELAYS)) - 1]
                log.warning(
                    "%s message from %s failed in the inbound handler (attempt %d): %s; retrying "
                    "in %.2fs",
                    transport,
                    peer,
                    failed,
                    reason,
                    delay,
                )
                await _pause(delay, stopped)
                last = stopped()  # a stop during the pause makes this attempt the last
            try:
                async with slot() if slot is not None else contextlib.nullcontext():
                    last = last or stopped()  # a stop during the slot wait makes this the last
                    in_attempt = True
                    reply = await handler(frame)
            except Exception as exc:  # noqa: BLE001 -- any escape is a handler fault; see the docstring
                in_attempt = False
                reason = safe_exc(exc)
                failed += 1
                if last:
                    break
                continue
            in_attempt = False
            if reported:
                log.warning(
                    "%s message from %s was recorded on attempt %d after the inbound handler faults",
                    transport,
                    peer,
                    failed + 1,
                )
            return reply
    except asyncio.CancelledError:
        await _end_hold(
            frame,
            reason,
            failed=failed,
            why="the listener task was cancelled",
            cut_off=in_attempt,
            bound=_CANCELLED_REPORT_SECONDS,
            reported=reported,
            transport=transport,
            peer=peer,
            log=log,
            report=report,
            record_loss=record_loss,
        )
        raise
    await _end_hold(
        frame,
        reason,
        failed=failed,
        why="the listener is stopping",
        cut_off=False,
        bound=None,
        reported=reported,
        transport=transport,
        peer=peer,
        log=log,
        report=report,
        record_loss=record_loss,
    )
    raise HandlerFaultUnrecovered


async def _end_hold(
    frame: bytes,
    reason: str,
    *,
    failed: int,
    why: str,
    cut_off: bool,
    bound: float | None,
    reported: bool,
    transport: str,
    peer: object,
    log: logging.Logger,
    report: Callable[[str], Awaitable[None]],
    record_loss: HeldFrameRecorder | None,
) -> None:
    """End a hold without its frame: report it unless already reported, hand the frame to
    ``record_loss``, then log one ERROR line saying what became of it. ``cut_off`` says a cancel cut
    off an attempt inside the handler. ``bound``, after a cancel, bounds the report and the write
    each, since stop() waits for the task it cancelled.

    The report goes first because it is a non-blocking enqueue, and the write may be what hangs.
    The ERROR line is written in a ``finally``, so a further cancel during either still logs it."""
    mid: str | None = None
    writing = False
    try:
        if not reported:
            if bound is None:
                await report(reason)
            else:
                try:
                    await asyncio.wait_for(report(reason), bound)
                except TimeoutError:
                    log.warning(
                        "%s handler_error event for %s not written within %.1fs of the cancel",
                        transport,
                        peer,
                        bound,
                    )
        if record_loss is not None:
            writing = True
            mid = await _record_held_frame(
                record_loss,
                frame,
                _held_loss_reason(failed, reason, cut_off=cut_off),
                transport=transport,
                peer=peer,
                log=log,
                bound=bound,
            )
            writing = False
    finally:
        if cut_off and mid is not None:
            log.error(
                "%s message from %s is recorded as ERROR message %s, which may duplicate a row "
                "the cut-off attempt committed: the listener task was cancelled inside attempt %d, "
                "after %d failed with: %s. No frame behind it on this connection is recorded "
                "(closing the connection)",
                transport,
                peer,
                mid,
                failed + 1,
                failed,
                reason,
            )
        elif cut_off:
            log.error(
                "%s message from %s may or may not be recorded: the listener task was cancelled "
                "inside attempt %d, after %d failed with: %s. No frame behind it on this connection "
                "is recorded (closing the connection)",
                transport,
                peer,
                failed + 1,
                failed,
                reason,
            )
        elif mid is not None:
            _log_hold_recorded(log, transport, peer, failed, reason, why, mid)
        else:
            _log_hold_loss(log, transport, peer, failed, reason, why)
        if writing:
            # A cancel landed during the ERROR write, which may have committed before it.
            log.warning(
                "%s ERROR row for the held message from %s may or may not be written: the write "
                "was cancelled",
                transport,
                peer,
            )


def _held_loss_reason(failed: int, reason: str, *, cut_off: bool) -> str:
    """The value-free ``ERROR`` reason for a held frame the hold ends without: fixed text, a count
    and the ``safe_exc`` text of the last fault. Kept short, since the store bounds the column to
    200 characters and a head note goes in front of it. "copies may exist" because an
    attempt whose fault came after its commit, or one a cancel cut off, may have recorded the frame,
    and that copy may since have moved to any status, so the text names none."""
    cut = "last attempt cancelled; " if cut_off else ""
    return (
        f"held until the listener stopped; {cut}handler failed {failed} times "
        f"(copies may exist): {reason}"
    )


async def _record_held_frame(
    record_loss: HeldFrameRecorder,
    frame: bytes,
    reason: str,
    *,
    transport: str,
    peer: object,
    log: logging.Logger,
    bound: float | None,
) -> str | None:
    """Hand the held frame to ``record_loss`` and return the ``ERROR`` row's message id, or ``None``
    when its write failed. A failure is logged, never raised: the caller's loss line is the record
    then. ``CancelledError`` is not a write failure and propagates."""
    try:
        if bound is None:
            return await record_loss(frame, reason)
        return await asyncio.wait_for(record_loss(frame, reason), bound)
    except Exception as exc:  # noqa: BLE001 -- best effort: the caller's loss line records the frame
        if isinstance(exc, TimeoutError) and bound is not None:
            log.warning(
                "%s ERROR row for the held message from %s not written within %.1fs of the "
                "cancel; a write cut off at its commit may still have committed",
                transport,
                peer,
                bound,
            )
        else:
            log.warning(
                "%s ERROR row for the held message from %s not written: %s",
                transport,
                peer,
                safe_exc(exc),
            )
    return None


def _log_hold_recorded(
    log: logging.Logger,
    transport: str,
    peer: object,
    failed: int,
    reason: str,
    why: str,
    message_id: str,
) -> None:
    # The held frame is counted as an ERROR row; the frames behind it are lost, as before.
    log.error(
        "%s message from %s is recorded as ERROR message %s, but no frame behind it on this "
        "connection is: the inbound handler failed %d times and %s: %s (closing the connection)",
        transport,
        peer,
        message_id,
        failed,
        why,
        reason,
    )


def _log_hold_loss(
    log: logging.Logger, transport: str, peer: object, failed: int, reason: str, why: str
) -> None:
    # The sender never resends, and the connection closes with the frames behind the held one still
    # unhandled in the read or unread in the socket, so the loss is all of them, not one frame.
    log.error(
        "%s message from %s is not recorded, nor is any frame behind it on this connection: the "
        "inbound handler failed %d times and %s: %s (closing the connection)",
        transport,
        peer,
        failed,
        why,
        reason,
    )


class ReplyOutcome(str, Enum):  # noqa: UP042 - matches MessageStatus/OutboxStatus house style
    """How a synchronous-reply wait ended (ADR 0154 D5). One member per row of the outcome table.

    ``degraded`` is deliberately **not** folded into ``timeout``. The SLO series an operator pages on
    is ``rate(timeout)/rate(total)`` — the proxy API's error budget — so counting our own store
    errors or a rendezvous refusal as partner timeouts would silently corrupt the one number that is
    supposed to mean "the partner is not answering".
    """

    REPLY = "reply"  # the partner replied and we return it verbatim
    EMPTY = "empty"  # a successful round-trip with a deliberately empty payload
    REJECTED = "rejected"  # the partner replied negatively; the reply is still returned
    FAILED = "failed"  # the delivery row went dead/cancelled — no reply exists
    PURGED = "purged"  # the row exists but retention has already nulled the body
    NO_ROUTE = "no_route"  # nothing routed to the awaited destination
    TIMEOUT = "timeout"  # reply_timeout expired with the message still flowing
    DEGRADED = "degraded"  # OUR fault: a store read raised, or the rendezvous was full
    SHUTTING_DOWN = "shutting_down"  # the listener stopped mid-wait


@dataclass(frozen=True)
class InboundReply:
    """The result of one synchronous-reply wait, handed to the listener by the injected resolver.

    **``body`` is PHI**, and the rule around it is structural rather than a redaction promise:
    reply-derived bytes are never passed to an exception, a log call, a ``connection_event.reason`` or
    a ``message_events.detail``. The listener may report only :attr:`outcome`, :attr:`destination`,
    :attr:`response_seq` and :attr:`waited_ms`. That is deliberately stronger than routing it through
    ``safe_text``, because ``safe_text`` is an **HL7-shaped** redactor — segment runs, ``| ^ ~ &``
    density, date and capitalised-name runs — while this payload class is JSON/SOAP-XML/FHIR. A
    Salesforce error body is only *partially* scrubbed by it, so identifiers such as an MRN in a JSON
    field pass straight through. Partial redaction is not a PHI control.

    :meth:`__repr__` is overridden to omit the body for the same reason: a frozen dataclass's default
    repr would otherwise put the partner's reply into any log line, traceback or assertion message
    that happens to interpolate the object — which is exactly the accident the structural rule
    exists to prevent, and the kind that survives review because nothing looks wrong at the call site.

    ``body`` is ``str`` rather than ``bytes`` deliberately. Every capture path already decodes with
    ``errors="replace"`` before the store (``rest.py``, ``fhir.py``, ``soap.py``), ``DeliveryResponse.body``
    is ``str``, and the ``response.body`` column is encrypted TEXT — so non-UTF-8 fidelity is destroyed
    at capture and a ``bytes`` type here would be false precision, promising a faithfulness the
    pipeline cannot deliver.
    """

    outcome: ReplyOutcome
    #: The partner's reply text. Populated only for ``reply`` and ``rejected``; ``None`` otherwise.
    body: str | None = None
    #: The captured ``content-type`` when the inbound echoes it (``reply_content_type="passthrough"``).
    content_type: str | None = None
    #: The awaited outbound connection name — non-PHI, safe to log.
    destination: str | None = None
    #: ``response_seq`` of the row returned — non-PHI, safe to log.
    response_seq: int | None = None
    #: How long the turn blocked, in milliseconds — non-PHI, safe to log.
    waited_ms: int = 0

    def __repr__(self) -> str:  # pragma: no cover - trivial, but load-bearing for PHI
        return (
            f"InboundReply(outcome={self.outcome.value!r}, destination={self.destination!r}, "
            f"response_seq={self.response_seq!r}, waited_ms={self.waited_ms!r}, "
            f"body=<{0 if self.body is None else len(self.body)} chars redacted>)"
        )


#: Resolve the synchronous reply for an **already-committed** message (ADR 0154 D2/D3).
#:
#: The single argument is the ``message_id`` that ``enqueue_ingress`` returned, and that is how
#: ACK-on-receipt is enforced **structurally** rather than by convention: the id does not exist until
#: the body is durably committed to the ingress stage, so the listener cannot begin waiting before the
#: commit even if it wanted to. There is no shape of this call that observes an uncommitted message.
#:
#: Runner-owned, injected after build like every other seam here, so ``transports/`` keeps its
#: CI-enforced freedom from ``store/`` and ``pipeline/`` imports (AC-17) while still returning bytes
#: that came out of the store.
SyncReplyResolver = Callable[[str], Awaitable[InboundReply]]


@runtime_checkable
class ProcessedArchive(Protocol):
    """A running inbound that archives what it read into a directory the retention pass may age out:
    the local File source's ``.processed`` (owner ruling A2 of 2026-10-08, BACKLOG #1188).

    The retention runner reads these from the live graph each pass and never imports a transport. It
    hands every archive, as ``protected``, an :class:`ArchiveGuard` over each watch and ``.error``
    directory any inbound in the deployment names (:func:`guarded_source_dirs`) and each outbound
    target directory (:func:`guarded_destination_dirs`), bound or not, so one whose archive directory
    is, or holds, any of those deletes nothing: a misconfigured ``processed_subdir`` must never let an
    age sweep reach undelivered drops, files awaiting a partner's pickup, or the ``.error`` copies,
    whose deletion nobody has ruled on (#3335). ``archiving`` says whether this source writes the
    archive at all; one that does not is protected but never swept."""

    directory: Path
    processed_dir: Path
    error_dir: Path

    @property
    def archiving(self) -> bool: ...

    async def prune_processed_archive(
        self,
        older_than: float,
        *,
        protected: ArchiveGuard,
        deadline_hit: Callable[[], bool],
    ) -> int | None:
        """Delete archived files whose archive time is before ``older_than`` (epoch seconds), and
        return how many went, or None when this archive refused or could not open its directory,
        which leaves a directory it shares to a sibling. A file it cannot remove is skipped and
        tried again next pass. Only an ``OSError`` may escape, and the caller contains it."""
        ...


@dataclass(frozen=True)
class ArchiveGuard:
    """What an archive sweep must not reach (BACKLOG #1188).

    ``keys`` holds each guarded directory's :func:`archive_dir_key`, for the check before the archive
    directory is opened. ``ids`` holds the ``(st_dev, st_ino)`` of each guarded directory and of every
    readable directory above one, for the check once it is open: an archive directory that is, or
    holds, a guarded one under another name (a UNC path and the local path of one share, a bind
    mount, a DFS link, a lexical ``x/..``) is recognised by what was actually opened.

    ``unresolved`` holds each guarded directory that exists, or may, but whose identity could not be
    read, an unreachable share or a refused ``stat`` say. Without that identity an alias of it would
    pass the check once the archive is open, so each archive reads them again under its own
    identity (an alternate credential may reach a share the engine's own account cannot), and an
    archive that still cannot read one deletes nothing: the guard fails closed, as the sweep does
    for an opened archive directory whose identity it cannot read."""

    keys: frozenset[str] = frozenset()
    ids: frozenset[tuple[int, int]] = frozenset()
    unresolved: frozenset[Path] = frozenset()
    #: The :func:`archive_dir_key` of each engine-owned tree (the backup destination, the log
    #: directory, say): an archive directory INSIDE one is refused too, not only one that is or holds
    #: it. Compared by resolved path only.
    trees: frozenset[str] = frozenset()


def archive_dir_key(path: Path) -> str:
    """The form in which an archive sweep compares directories (BACKLOG #1188): links resolved, and
    case folded on EVERY platform. A case-sensitive volume holding two directories that differ only in
    case then reads them as one, which can only make the sweep refuse more, never reach further.
    Blocking (``realpath``), and it can raise ``OSError`` on an unreachable share."""
    return os.path.normcase(os.path.realpath(path)).casefold()


#: What an absent directory raises: one not created yet (a ``.error`` before the first quarantine, an
#: outbound directory before the first write) has nothing an archive could alias. Windows is read by
#: its own codes, an allowlist, because it maps an unreachable network path (``ERROR_BAD_NETPATH``,
#: ``ERROR_BAD_NET_NAME``) to ``ENOENT`` too, and those must fail closed.
_ABSENT_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR})
_ABSENT_WINERRORS = frozenset({2, 3})  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND


def _is_absent(exc: OSError) -> bool:
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror in _ABSENT_WINERRORS
    return exc.errno in _ABSENT_ERRNOS


def build_archive_guard(dirs: Iterable[Path]) -> ArchiveGuard:
    """The :class:`ArchiveGuard` over ``dirs``. Blocking (``realpath``, ``stat``).

    A directory that cannot be resolved is compared by its absolute path. Its identity, and that of
    each directory above it, is recorded for the check once the archive is open. A directory that
    does not exist yet stands in by its nearest existing ancestor. A directory whose identity cannot
    be read for any other reason goes into :attr:`ArchiveGuard.unresolved`, and so does one none of
    whose path can be read, and so does one whose stat reports inode 0: Windows answers a refused
    directory from its parent's listing with inode 0 rather than raising, and some file systems
    report 0 for every directory. An ancestor above a readable directory that cannot itself be read
    (a traverse-only parent) is passed over, and an ancestor's inode 0 is not recorded, since it
    would match every directory so reported. Each directory is stat'ed once per call."""
    keys: set[str] = set()
    ids: set[tuple[int, int]] = set()
    unresolved: set[Path] = set()
    seen: set[Path] = set()
    for path in dict.fromkeys(dirs):
        try:
            here = Path(os.path.realpath(path))
        except (OSError, ValueError):
            here = Path(os.path.abspath(path))
        keys.add(os.path.normcase(str(here)).casefold())
        found = False
        for candidate in (here, *here.parents):
            if candidate in seen:
                found = True
                break  # it, with its identity, and everything above it were recorded already
            try:
                st = os.stat(candidate)
            except (OSError, ValueError) as exc:
                if found:
                    continue  # a traverse-only ancestor; the guarded directory itself was read
                if isinstance(exc, OSError) and _is_absent(exc):
                    continue  # not created yet; the nearest existing ancestor stands in for it
                break  # the guarded directory exists, or may, and cannot be read
            if not st.st_ino and not found:
                break  # no identity for the guarded directory (or its stand-in): unresolved
            found = True
            if st.st_ino:
                # Only a directory with an identity is memoised: one of inode 0 reached first as an
                # ancestor must still be unresolved when it is itself a guarded directory.
                seen.add(candidate)
                ids.add((st.st_dev, st.st_ino))
        if not found:
            unresolved.add(Path(path))
    return ArchiveGuard(frozenset(keys), frozenset(ids), frozenset(unresolved))


def guarded_setting_keys(kind: ConnectorType, *, outbound: bool = False) -> tuple[str, ...] | None:
    """The settings the connector registered for ``kind`` reads its guarded directories from
    (:func:`guarded_source_dirs`, :func:`guarded_destination_dirs`): ``()`` when it declares no
    directories, and None when it declares directories but not the settings they come from."""
    builder = (_DESTINATIONS if outbound else _SOURCES).get(kind)
    if not callable(getattr(builder, "guarded_dirs", None)):
        return ()
    keys = getattr(builder, "guarded_setting_keys", None)
    return None if keys is None else tuple(keys)


def guard_dir_settings(
    kind: ConnectorType, settings: Mapping[str, Any], *, outbound: bool = False
) -> dict[str, Any] | None:
    """Only the settings a connection of ``kind`` reads its guarded directories from, copied out of
    ``settings`` before ``env()`` resolution (:func:`guarded_setting_keys`): empty when it declares no
    directories, and None when it declares directories but not their settings, which the guard
    treats as unresolvable (fail closed) rather than handing ``guarded_dirs`` every setting. Nothing
    else is carried, so a credential setting never travels with the guard, and another setting's
    ``env()`` value, a not-deployed connection's secret say, is neither read nor able to switch the
    sweep off (BACKLOG #1188)."""
    keys = guarded_setting_keys(kind, outbound=outbound)
    if keys is None:
        return None
    return {k: settings[k] for k in keys if k in settings}


def may_archive(kind: ConnectorType, settings: Mapping[str, Any]) -> bool:
    """Whether an inbound of ``kind`` built from ``settings``, read before ``env()`` resolution,
    could write an archive the ``.processed`` age sweep ages out (:class:`ProcessedArchive`), so
    that the sweep would run for it and resolve every connection's guarded directories (BACKLOG
    #5775). A connector declares it with an ``archives(settings)`` callable on what it registered,
    so the caller asks without naming a connector type. It answers True wherever it cannot tell: at
    least a type nothing has registered, a builder that is not a class, such as a factory function
    whose product cannot be seen, and a class that can prune an archive but declares no
    ``archives`` callable, or one that raises ``TypeError``, ``AttributeError``, ``KeyError`` or
    ``ValueError``. Any other exception the hook raises propagates."""
    builder = _SOURCES.get(kind)
    declare = getattr(builder, "archives", None)
    if callable(declare):
        try:
            return bool(declare(settings))
        except (TypeError, AttributeError, KeyError, ValueError) as exc:
            # An unrelated `archives`, or one that cannot judge these settings: count (R8: logged,
            # by type only, since a message could quote a setting).
            logging.getLogger(__name__).warning(
                "source type %s: its archives() hook raised %s, so the value-file check counts "
                "its switched-off connections' directory settings",
                kind,
                type(exc).__name__,
            )
            return True
    if not isinstance(builder, type):
        return True
    return callable(getattr(builder, "prune_processed_archive", None))


def guarded_source_dirs(config: Source) -> tuple[Path, ...]:
    """The directories an inbound built from ``config`` reads drops from or quarantines into, which no
    archive sweep may reach (BACKLOG #1188). Empty for a connector that declares none. A connector
    declares them with a ``guarded_dirs(config)`` callable on what it registered, and the settings
    that callable reads in ``guarded_setting_keys``, so the pipeline asks without naming a connector
    type."""
    declare = getattr(_SOURCES.get(config.type), "guarded_dirs", None)
    if not callable(declare):
        return ()
    return tuple(declare(config))


def guarded_destination_dirs(config: Destination) -> tuple[Path, ...]:
    """The directories an outbound built from ``config`` writes into, which no archive sweep may reach
    (BACKLOG #1188): a written file can be awaiting a partner's pickup. Empty for a connector that
    declares none. Declared like :func:`guarded_source_dirs`."""
    declare = getattr(_DESTINATIONS.get(config.type), "guarded_dirs", None)
    if not callable(declare):
        return ()
    return tuple(declare(config))


class ProcessedFileLedger(Protocol):
    """The store-backed **process-in-place dedup ledger** a leave-in-place (``after_read='leave'``) poll
    source uses (ADR 0129, BACKLOG #142). The runner injects an adapter closing over the store + the
    inbound's channel id; the source passes only a **HASHED** ``file_key`` (a derived id — the scheme
    tag :data:`FILE_KEY_SCHEME`, ``:``, then sha256 hex of the file's path + mtime/size, BACKLOG #3424;
    a lookup may also present the bare pre-tag digest), so ``transports/`` never imports the store and **no cleartext path crosses
    the seam** (a filename/path can embed an MRN). ``None`` on the source means no durable ledger (a
    direct caller / test), and the connector falls back to a bounded in-process cache. Same
    runtime-injection shape as :data:`ConnectionEventSink`.
    """

    async def is_processed(self, file_key: str) -> bool:
        """True iff this connection already ingested the file with this hashed ``file_key``."""
        ...

    async def mark_processed(self, file_key: str) -> None:
        """Record this file as ingested — called AFTER a successful emit (the file is the dedup unit)."""
        ...

    async def prune(self) -> None:
        """Bound the ledger's growth (age + count). Called at most once per poll tick, only when a new
        file was recorded, so a stable read-only share never churns the store."""
        ...


#: The scheme tag every ``processed_files.file_key`` this release WRITES carries (BACKLOG #3424, ASVS
#: 11.2.2). It names how the key was derived: SHA-256, hex, over the source's identity
#: string, which each source computes itself (``_file_key_forms`` in ``file.py`` and
#: ``remotefile.py``). A release that changes the derivation adds a new tag, writes it, and keeps
#: computing the old forms for lookup only, so a file left in place is not read again just because
#: its key changed. Compiled in, never a setting: no operator selects a scheme.
FILE_KEY_SCHEME = "fk1"

#: Every tag this release can read. A key PRESENTED to the ledger with any other tag is refused
#: (:func:`check_file_key`). A STORED row with an unknown tag is never parsed: every lookup is by the
#: exact key a source derives, so such a row is simply never matched.
FILE_KEY_SCHEMES = frozenset({FILE_KEY_SCHEME})

_HEX64 = re.compile(r"[0-9a-f]{64}")


class FileKeyError(ValueError):
    """A dedup-ledger key whose scheme this release does not know, or whose shape is wrong."""


def file_key_forms(digest: str) -> tuple[str, ...]:
    """Every form under which a file whose identity hashes to ``digest`` (SHA-256 hex) may sit in the
    dedup ledger, the one written today first.

    The second form is the bare digest, the key every release before BACKLOG #3424 wrote. It is
    the same hash with no tag, so a ledger row written before the tag existed still marks its file
    read. It needs looking up only while such a row can survive: the ledger's age prune
    (``PROCESSED_FILE_LEDGER_TTL_SECONDS``) removes it once its window has passed, but only on a
    tick that records a new file, so a stable share can keep one longer. The runner's ledger adapter
    therefore asks the store whether the channel still holds an untagged row, and answers a
    bare-digest lookup False without a round trip once it holds none.
    """
    return (f"{FILE_KEY_SCHEME}:{digest}", digest)


async def ledger_holds(ledger: ProcessedFileLedger | None, forms: tuple[str, ...]) -> bool:
    """True if ``ledger`` holds the file under any of ``forms`` (from :func:`file_key_forms`), asked
    in order, so a file recorded today costs one lookup and only a miss asks for an older form."""
    if ledger is None:
        return False
    for form in forms:
        if await ledger.is_processed(form):
            return True
    return False


def check_file_key(file_key: str, *, write: bool) -> None:
    """Refuse a key this release did not derive, before the store sees it. A write must carry
    :data:`FILE_KEY_SCHEME`; a read may carry any tag in :data:`FILE_KEY_SCHEMES`, or be the bare
    pre-#3424 digest. Any other tag is refused rather than looked up or recorded. The message never
    echoes the key: a refused key is by definition not a derived hash, so it may be cleartext."""
    scheme, sep, digest = file_key.partition(":")
    if not sep:
        if not write and _HEX64.fullmatch(file_key):
            return
        raise FileKeyError("a dedup-ledger key carries no scheme tag")
    if scheme not in FILE_KEY_SCHEMES:
        raise FileKeyError("a dedup-ledger key carries a scheme tag this release does not know")
    if write and scheme != FILE_KEY_SCHEME:
        raise FileKeyError("a dedup-ledger write carries a scheme tag other than today's")
    if not _HEX64.fullmatch(digest):
        raise FileKeyError("a dedup-ledger key's digest is not 64 lowercase hex")


#: How long an ordinary stop() of a Database or RemoteFile source waits for its poll task before it
#: gives up on a blocked external call (BACKLOG #4685). The figure is FileSource's own
#: ``_STOP_GRACE_S`` (BACKLOG #1620), the bound this one mirrors.
POLL_STOP_GRACE_S = 5.0


class PollStopGuard:
    """Bounds a poll source's ordinary stop() without ever cutting a store call (BACKLOG #4685).

    The poll task wraps each store call, at least a pipeline hand-off or a processed-ledger read or
    write, in :meth:`store_call`. :meth:`join` then waits for the task: a grace at a time while it
    is inside a store call, and a full grace after the last one ended, so the task always gets a
    whole grace to reach its next stop check. Once a grace passes outside a store call it returns False, and the
    caller cancels the task. That is safe there because the task is blocked on an external call (at
    least a listing, a retrieve or a driver call), and the next poll does that call's work again
    (at-least-once). The wait is so bounded for a blocked external call, and only as bounded as the
    store for a store call, as ``FileSource.stop()``'s is.

    The inside mark is keyed by task, so a cut task unwinding late cannot clear the mark of a task
    a later start() made. The end time is not: a late one can only lengthen a grace."""

    def __init__(self) -> None:
        self._inside: asyncio.Task[Any] | None = None
        self._ended = 0.0

    @contextlib.contextmanager
    def store_call(self) -> Iterator[None]:
        """Mark the current task as inside a store call, which :meth:`join` never gives up on."""
        me = asyncio.current_task()
        self._inside = me
        try:
            yield
        finally:
            if self._inside is me:
                self._inside = None
            self._ended = time.monotonic()

    def inside(self, task: asyncio.Task[Any]) -> bool:
        """Whether ``task`` is inside a store call now."""
        return self._inside is task

    async def join(self, task: asyncio.Task[Any], grace: float) -> bool:
        """Wait for ``task``: True once it is done, False when the caller should give up on it.

        Waits through :func:`asyncio.wait`, so a cancel of the caller is not forwarded into
        ``task``; the caller decides what a cancel does to it."""
        if grace <= 0:
            raise ValueError("a stop grace must be positive")  # zero would spin in a store call
        deadline = time.monotonic() + grace
        while True:
            done, _pending = await asyncio.wait(
                {task}, timeout=max(0.0, deadline - time.monotonic())
            )
            if done:
                return True
            if self.inside(task):
                deadline = time.monotonic() + grace  # never cut a store call; look again in a grace
                continue
            deadline = max(deadline, self._ended + grace)
            if time.monotonic() >= deadline:
                return False


class DeliveryError(Exception):
    """A destination failed to deliver. Triggers retry/backoff in the pipeline.

    The base class is a **transport failure** (connect/IO/timeout) — transient, so the pipeline
    retries it. A *partner* rejection (a negative HL7 ACK) is the more specific
    :class:`NegativeAckError`, which the delivery worker can treat differently (permanent rejects
    fail-fast instead of blocking the lane forever). Any non-``DeliveryError`` exception escaping a
    connector's ``send`` is treated as an **internal/code error** — see the failure-policy split in
    :class:`~messagefoundry.pipeline.wiring_runner.RegistryRunner`.
    """


class NegativeAckError(DeliveryError):
    """The partner accepted the bytes but **rejected the message** with a negative HL7 ACK.

    Distinct from a transport failure: the message reached the peer, which said no. ``code`` is the
    logical MSA-1 outcome (``"AE"`` application error / ``"AR"`` application reject — enhanced-mode
    ``CE``/``CR`` are normalized to these). ``permanent`` is ``True`` for a **reject** (``AR``/``CR``):
    the partner will never accept this message, so the worker dead-letters it immediately rather than
    holding the FIFO lane hostage to a head that can't succeed. ``AE`` (transient error) stays
    ``permanent=False`` and is retried like a transport failure.

    ``credential_fault`` (BACKLOG #109, ADR 0095) marks a permanent failure that is a **bad
    credential / would lock out the partner account** (an auth rejection), as opposed to a bad
    *message*. The delivery worker treats it specially under the ``credential_fault_policy`` — STOP the
    lane and retain the backlog un-errored rather than dead-letter each queued row and hammer the
    partner's auth (which could trip an account lockout). Only meaningful when ``permanent`` is True.

    ``config_fault`` (BACKLOG #2083) marks a permanent failure every queued row would meet because
    of the **connection** rather than the message or the credential: its own settings, or the
    endpoint they name (ADR 0095 Amendment B.2). At least: an FTP server refusing ``AUTH TLS`` or
    ``PROT P``, demanding TLS of a plain session, or refusing the greeting; an HTTP endpoint or web
    proxy sending a Digest challenge the engine refuses (BACKLOG #2323); or an OAuth2 or SMART
    token endpoint answering a coded 2xx reply, as
    :func:`~messagefoundry.transports.smart.request_token` scopes it (``token-reply-coded``,
    BACKLOG #5910). Every queued row would fail the same way, so the delivery worker stops the lane and keeps the queue, under the
    same ``credential_fault_policy`` as a credential fault. ADR 0095 Amendment B says where "every row"
    is weaker for HTTP than for FTP. Only meaningful when ``permanent`` is True.

    ``remedy`` is a fixed operator-facing phrase naming where to fix a lane-stopping fault, for a
    fault whose fix is not the connection's configuration (ADR 0095 Amendment B.2). It is the
    transport's own text and never carries message content; ``None`` keeps the stop's generic text.
    """

    def __init__(
        self,
        message: str,
        *,
        code: str,
        permanent: bool,
        credential_fault: bool = False,
        config_fault: bool = False,
        remedy: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.permanent = permanent
        self.credential_fault = credential_fault
        self.config_fault = config_fault
        self.remedy = remedy


#: ``NegativeAckError.code`` of a delivery its send-time hop re-check refused (:func:`insecure_hop_refused`).
INSECURE_HOP_REFUSED_CODE = "insecure-hop-refused"


def insecure_hop_refused(exc: Exception, *, connector: str) -> NegativeAckError:
    """The delivery-time form of a send-time hop refusal ``exc`` (BACKLOG #2989, #5719, #5718).

    The HTTP family's ``InsecureHopGuard.assert_delivery_url`` (``transports/rest.py``) and the
    raw-TCP family's ``InsecureHopGuard.assert_delivery`` (``transports/mllp.py``) both raise it, so
    the two classify alike. Only an outbound whose send calls one of those two, or raises this
    itself, classifies its refusal: at least MLLP, X12, the HTTP family, the remote-file, email and
    database outbounds do (BACKLOG #8214 item 22); an outbound that still calls the bare
    ``assert_send`` leaves the refusal an internal error. A permanent configuration fault: the guard keys on the connection's own
    target and the posture captured when it was built, so every queued row would meet the same
    refusal until an operator changes the connection and reloads. Under the default
    ``credential_fault_policy`` the delivery worker stops the lane and keeps the queue. The text is
    the guard's, which names the connection, the cell and the hop, and no message content."""
    return NegativeAckError(
        f"{connector} send refused: {exc}",
        code=INSECURE_HOP_REFUSED_CODE,
        permanent=True,
        config_fault=True,
    )


def closed_connector_error(
    transport: str, host: str, port: int, *, written: bool = False
) -> DeliveryError:
    """The retryable error of a send that reached an outbound ``aclose()`` already closed.

    A reload swaps the connector out and closes the old one, so a send still holding it retries on
    the replacement. It is a plain :class:`DeliveryError` on purpose: never a permanent or
    configuration fault, because the replacement may deliver where the closed connector would not.
    ``written`` says the close cut a send whose payload had already been written, so the partner may
    hold it and the retry may deliver it twice."""
    when = " after the payload was written (delivery indeterminate)" if written else ""
    return DeliveryError(
        f"{transport} destination {host}:{port} is closed (stop/reload){when}; "
        "delivery retries on the replacement connector"
    )


class TestNotSupportedError(Exception):
    """A connector has no external resource to probe, so ``test_connection`` is a no-op it can't
    perform (e.g. a TIMER source, or a listen source that is already bound). Distinct from a
    :class:`DeliveryError` (a real reachability/auth failure) so the API can report "not supported"
    separately from "unreachable"."""

    __test__ = False  # not a pytest test class despite the "Test" prefix


class SourceStartupError(Exception):
    """A source's **opt-in at-start validation** (:meth:`SourceConnector.validate_startup`) failed — a
    File/RemoteFile connection whose ``validate_directory`` toggle is on, pointed at a directory that is
    **missing or unusable** at start (BACKLOG #114). Raised from the runner's bind path so ADR 0031
    isolates the connection as ``failed`` at start, instead of the default run-time deferral (a scan
    that logs-and-retries every poll). Distinct from :class:`DeliveryError` (a delivery outcome).

    Not only the opt-in directory check raises it: a source may run an unconditional start-time
    refusal in ``validate_startup``, and the remote-file inbound does, refusing on a text content
    type an ``encoding`` the ingress decode cannot use, whatever ``validate_directory`` says
    (BACKLOG #6400)."""


class DestinationStartupError(Exception):
    """The outbound mirror of :class:`SourceStartupError`: a destination's **opt-in at-start
    validation** (:meth:`DestinationConnector.validate_startup`) failed — a File/RemoteFile outbound
    whose ``validate_directory`` toggle is on, pointed at a target directory that is **missing or
    unusable** at start (BACKLOG #114). Raised from the runner's outbound start path so ADR 0031
    isolates the lane as ``failed`` (no live connector, its delivery worker still spawned so routed rows
    are retried, never dropped) instead of the default run-time deferral — which on an outbound means
    the target directory is silently ``mkdir``ed on the first write. Distinct from
    :class:`DeliveryError` so a start-time refusal is never mistaken for a retryable send failure."""


#: The :class:`NegativeAckError` code of a payload :func:`encode_wire_body` cannot encode.
ENCODING_CODE = "encoding"


def encode_wire_body(payload: str, encoding: str, *, transport: str) -> bytes:
    """Encode an outbound payload to the bytes that go on the wire (or to disk), failing CONTENT-FREE.

    A bare ``payload.encode(encoding)`` raises ``UnicodeEncodeError``, which is a **``ValueError``** —
    so a connector's ``except (TimeoutError, OSError)`` does not catch it, and in several connectors
    the encode sits outside the ``try`` entirely. It escapes ``send()`` to the delivery worker's
    generic handler, which persists ``internal error: {safe_exc(exc)}`` into **``queue.last_error``**
    *and* **``message_events.detail``** — plaintext on a default (``IdentityCipher``) store. And
    ``str(UnicodeEncodeError)`` **names the offending character**::

        UnicodeEncodeError: 'ascii' codec can't encode character '\\xe9' in position 137

    That character is a character of the *message*: PHI, or a credential once a config secret can
    reach the body. ``safe_exc``/``redact`` scrub HL7 *shapes* and have no notion of either.

    So this names the codec and the **position** — an index, never the content — and severs the
    exception chain entirely: the ``UnicodeEncodeError`` carries ``.object``, which is the **entire
    payload**, so any handler that walks the chain would resurrect what we just refused to log.

    **``from None`` is NOT enough to sever it, and that is the whole reason the raise below sits
    outside the ``except`` block.** ``raise ... from None`` clears ``__cause__`` and sets
    ``__suppress_context__``, but it leaves ``__context__`` **populated**: the flag only tells the
    default traceback *printer* to stop walking, it does not detach the exception. Anything that
    reads the chain by attribute rather than formatting it the default way — a structured-logging
    serializer, a crash reporter, a debugger, a custom formatter, or a bare
    ``exc.__context__.object`` — still reaches the whole body. CPython populates ``__context__``
    only when the raise happens *while an exception is being handled*, so hoisting the raise out of
    the handler (keeping just the index in a local) leaves **both** chains empty.

    **Permanent** because it is: the same bytes will never encode on a retry, so it dead-letters
    rather than looping the lane forever. (``direct.py`` once mapped this to a *transient* error, so
    an un-encodable body retried there instead of dead-lettering; it calls this helper now, BACKLOG
    #1919/#1920.)"""
    try:
        return payload.encode(encoding)
    except UnicodeEncodeError as exc:
        # Keep the INDEX and nothing else; `exc` dies with the handler, taking `.object` with it.
        offending_position = exc.start
    raise NegativeAckError(
        f"{transport}: payload is not encodable as {encoding!r} "
        f"(first offending character at position {offending_position})",
        code=ENCODING_CODE,
        permanent=True,
    )


# The closed vocabulary for a captured reply's outcome (ADR 0013). Kept here, beside the transport
# contract, because the transport is what derives it (MLLP MSA-1, HTTP status, SOAP fault).
RESPONSE_OUTCOMES = frozenset({"accepted", "rejected", "unparseable", "no_reply"})


@dataclass(frozen=True)
class DeliveryResponse:
    """A captured reply from a request/response destination (ADR 0013 Increment 1).

    A capturing ``send`` returns one of these instead of ``None``; a non-capturing ``send`` returns
    ``None`` exactly as before (byte-identical). The transport hands back the **already-derived**
    outcome it computed anyway (the MSA-1 family, the HTTP status, a SOAP fault) so the store never
    re-parses the stored body to reconstruct it.

    * ``body`` — the partner's reply text, already decoded by the transport (PHI). The store cipher
      covers it at rest only when a store key is configured; a keyless store writes it in
      plaintext. ``docs/PHI.md`` section 3 says when ``serve`` accepts a keyless store (BACKLOG
      #5017).
    * ``outcome`` — one of :data:`RESPONSE_OUTCOMES`. ``accepted`` (a positive reply), ``rejected`` (a
      partner ``<Fault>``/negative content on an otherwise-OK transport), ``unparseable`` (a reply
      frame **was received** but its content could not be parsed — **never** "no reply was received",
      which is a retryable :class:`DeliveryError`), or ``no_reply`` (a successful round-trip with a
      deliberately empty payload — e.g. an empty 2xx).
    * ``detail`` — a short, possibly-PHI reason (``MSA-1=AA``, ``HTTP 201``); encrypted at rest
      only when a store key is configured. The store passes it through ``safe_text(detail,
      limit=200)`` before it is written (BACKLOG #2984): that redacts the PHI shapes the scrubber
      knows, such as an HL7 segment fragment, and keeps at most 200 characters of the scrubbed text,
      cut back to a whole token, followed by a ``(+N chars)`` note when it cut. A ``detail`` longer
      than the scan window loses its tail unscanned and gains a ``[redaction bound: dropped N more
      chars unscanned]`` marker (BACKLOG #5017). ``docs/PHI.md`` section 3, *The store's
      200-character bound*, is the one statement of the window, both notes, and when a stored value
      can run past 200 characters. The scrub does not catch every identifier: at least a lone
      surname such as ``Smith``, an identifier such as ``MRN7731`` and a resource id such as
      ``Patient/12345`` read back unchanged through ``response_get(dest).detail``, so a connector
      author keeps partner free text out of ``detail``.
    * ``headers`` — a captured **allow-listed** subset of the reply's HTTP response headers (BACKLOG
      #154, ADR 0013 amendment 2026-07-12). Empty ``{}`` by default (every non-HTTP / non-configured
      destination is byte-identical). Only the per-connection ``capture_response_headers`` names are
      ever captured: a partner reply header could carry sensitive data, so it is opt-in by name,
      never all headers. The allow-list bounds which names are captured, not their values;
      ``docs/PHI.md`` section 3 says what covers a captured value (BACKLOG #2984). This is a
      **captured external value** (like the ``fhir_lookup`` read-only carve-out): it is read off
      the wire at delivery and, unlike a pure transform output,
      reflects the partner's reply at that pass — the capture itself is deterministic per reply
      (the same names off the same reply → the same dict), so it re-ingresses re-run-stably from the
      immutable stored copy. Surfaced to a re-ingressed answer's Handler via
      ``response_get(dest).headers`` (ADR 0013 Increment 2).
    """

    body: str
    outcome: str
    detail: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ReplyBodyDropped:
    """A delivery the partner answered 2xx, whose reply body the engine could not read and dropped.

    A non-capturing ``send`` returns this instead of ``None`` when nothing reads the body (vault
    BACKLOG #2180). The body was over the byte bound, or, since BACKLOG #2989, cut short of its
    declared length or misframed, or, since BACKLOG #5910, in a content coding the engine does not
    decode. The message is delivered. The delivery worker marks the row done with a
    ``reply_dropped`` event in one transaction, and only then logs a WARNING that names the message
    (vault BACKLOG #3040 items 2 and 5).

    It carries the status, the bound and ``fault``, and no byte of the reply.
    """

    status: int
    limit: int
    #: What was wrong with the body, as fixed text from ``bounded_read``, never a byte the peer
    #: sent. ``None`` means it was over the bound.
    fault: str | None = None

    @property
    def problem(self) -> str:
        """What was wrong with the body, in words that follow "reply body"."""
        return self.fault if self.fault is not None else f"over the {self.limit}-byte bound"

    @property
    def detail(self) -> str:
        """The ``reply_dropped`` event's detail: the status and the problem, nothing else."""
        return f"HTTP {self.status}; reply body {self.problem}"


class SourceConnector(abc.ABC):
    """Inbound connector. ``start`` sets the source up, begins delivering received
    messages to ``handler`` in the background, and **returns once the source is live**
    (bound/listening or polling) — so a caller can rely on it being ready. ``stop`` shuts
    it down; :meth:`stop` states what it must guarantee (bounded, closes peers, idempotent).

    :attr:`polls_shared_resource` documents whether the source **polls a shared external
    resource** (a directory, a DB table, a remote dir) — intake that must be **single-node** in a
    cluster, since two nodes polling it would ingest the same file/row twice. It is ``False`` by
    default (a **listen** source like MLLP/TCP, which has its own per-node endpoint and no
    double-read problem) and set ``True`` on the poll sources. It is documentation + lets a caller
    log/identify poll sources; the actual single-node gating is done by ``leader_gate`` below.

    **Never accept and drop** (CLAUDE.md section 1: every message a connection takes in is counted
    and logged). Here "the inbound handler" is the :data:`InboundHandler` callable :meth:`start`
    receives, the engine's intake, not a code-first ``@handler``. A source hands every message it
    reads to the inbound handler, and only after it returns does the source tell the sender the
    message was accepted or remove it from where it came from: an ACK or ``202``, a file moved or
    deleted, a row marked. The inbound handler is what counts and logs the message, as a
    ``RECEIVED`` ingress row or an ``ERROR`` row. Any outcome that does not hand a message over must
    leave it with the sender or keep the item. Those outcomes include at least these:

    * a **refusal before ingress** (a peer not on the allow-list, an oversize frame, a failed
      intake authentication, a method the listener does not take) is answered or closed, so the
      sender knows nothing was accepted and keeps the message;
    * a **quarantine** (a file the source cannot read, moved to its error directory; a row it
      cannot decode, left unmarked) keeps the item and logs why;
    * a **deferral** (a per-poll ceiling, an intake pause, a file not yet settled) leaves the item
      unread where it is, with the sender or in its directory or table, for a later read.

    Some sources also report some refusals and quarantines through :attr:`on_connection_event`,
    where capture is on; no source reports a deferral there. Each kind passed there must be a
    member of :data:`CONNECTION_EVENT_KINDS`. While the runner's connection-event queue exists, it
    drops any other with a throttled WARNING, and the store refuses one as a backstop. At least one
    configuration has no queue, and there every event is discarded with no row and no warning
    (``RegistryRunner._enqueue_connection_event`` names it).

    **When the inbound handler raises.** The inbound handler records every message-level outcome
    itself (a parse or validation failure is an ``ERROR`` row, and it returns). An exception
    escaping it is therefore an infrastructure failure, most often a store write that did not
    commit, and the message may not be recorded anywhere. A source must then:

    1. **not acknowledge it**: send no ACK or ``202``, and do not move, delete or mark the item.
       A listener whose sender waits for an answer sends a negative acknowledgement or an error
       status, or closes the connection, so that sender resends. A poll source leaves the item in
       place, so the next tick reads it again (at-least-once);
    2. **log it scrubbed**: ``safe_exc`` on the exception, never the message body;
    3. **stay alive**: catch it in the per-connection task or the poll loop, so one failed message
       cannot stop intake while the connection still reports running. ``CancelledError`` is not an
       inbound-handler failure and propagates.

    The FILE source's handler-failure arm and the DATABASE source's ``_ingest_row`` are worked
    examples, and so is the MLLP listener's ``handler_error`` arm for a sender that waits for an
    answer; the raw-TCP and X12 listeners close with no reply for such a sender, and the HTTP
    listener answers an error status by the exception's type, as docs/CONNECTIONS.md Table B
    states (BACKLOG #5680). A sender that
    waits for none cannot be told to resend, so the frame in hand is its only copy. The MLLP,
    raw-TCP and X12 listeners hold the frame and retry the handler until it is recorded or the
    listener stops (:func:`hold_and_retry`, BACKLOG #5022). A stop during the hold whose last
    attempt also fails or is cancelled hands the held frame to the runner-injected
    :attr:`record_lost_frame`, which records it as an ``ERROR`` row (BACKLOG #1619 item 6), and
    loses every frame behind it on that connection, logging that at ERROR. At least two things lose
    the held frame too: that ``ERROR`` write failing as well, which logs the loss at ERROR, and the
    process dying during the hold, which logs nothing, since the held frames are only in memory.

    The MLLP listener does not hold the frame of a sender the ``tls_client_subjects`` allowlist
    refuses (BACKLOG #4907). Its connection closes after the read either way, and a hold would keep a refused peer's
    socket open for a whole store outage, so its frame gets one attempt, ``handler_error`` and an
    ERROR line, and the refusal's ``ERROR`` row is not written. Other sources may have gaps of
    their own."""

    # Documentation flag (see the class docstring): True on poll sources, False on listen sources.
    polls_shared_resource: ClassVar[bool] = False

    #: Which handler contract this source is started with. ``False`` (the default): the handler's
    #: ``str`` return is a wire reply (an HL7 ACK) the source sends back, and ``None`` means "no reply".
    #: ``True``: a RECEIPT handler (``transports/receipt.py``) -- it returns an ``IngressReceipt``
    #: holding the committed message id, or, when it REFUSED the body (recorded ``ERROR``, committed no
    #: ingress row), the refusal's kind and that row's id (BACKLOG #2105). A source whose answer to the
    #: sender is its own protocol status (an HTTP ``202``, a DIMSE C-STORE status) needs the receipt
    #: form, because under the default form ``None`` means both "committed" and "refused" (BACKLOG
    #: #1910).
    wants_receipt: ClassVar[bool] = False

    #: Optional connection-event sink (Corepoint-style log, #46), **injected by the runner after build**
    #: (not a builder arg, not a settings value — same runtime-injection shape as ``leader_gate`` is
    #: passed). A listen source (MLLP/TCP) calls it on accept / refuse / close; ``None`` (the default)
    #: makes every emit site a no-op, so a poll/file source that never sets it is byte-identical. Keeping
    #: it an injected awaitable keeps ``transports/`` free of any ``store``/``pipeline`` import.
    on_connection_event: ConnectionEventSink | None = None

    #: The inbound's declared payload format (ADR 0004), **injected by the runner after build** (same
    #: runtime-injection shape as ``on_connection_event`` — not a builder arg, since the transport
    #: :class:`~messagefoundry.config.models.Source` config carries no content_type; that lives on the
    #: wiring's ``InboundConnection``). A content-sniffing poll source (RemoteFileSource) uses it to
    #: gate the HL7-header quarantine to ``hl7v2`` drops only, so a legitimate X12/DICOM/binary drop is
    #: not wrongly rejected. ``None`` (the default) = unset → no content gating, so a direct caller /
    #: test that never sets it is byte-identical.
    content_type: ContentType | None = None

    #: Optional runner-injected process-in-place dedup ledger (ADR 0129, BACKLOG #142), backed by the
    #: store's ``processed_files`` table. A leave-in-place (``after_read='leave'``) poll source uses it to
    #: record each file it has ingested (by a HASHED key — never a cleartext filename) and skip it on a
    #: later poll, so a read-only share whose files another system owns can be polled without moving or
    #: deleting them. ``None`` (the default) = no durable ledger (a direct caller / test) → the source
    #: falls back to an in-process set. Same runtime-injection shape as :attr:`on_connection_event`;
    #: ``transports/`` stays store-agnostic.
    processed_ledger: ProcessedFileLedger | None = None

    #: Optional intake-authentication audit sink (ADR 0154 D6), **injected by the runner after build**
    #: — same runtime-injection shape as :attr:`on_connection_event`, and for the same reason: it keeps
    #: ``transports/`` free of any ``store`` import while still letting a refusal reach the
    #: tamper-evident ``audit_log``. ``None`` (the default) makes the emit site a no-op, so a direct
    #: caller or test that never sets it is byte-identical.
    on_intake_audit: IntakeAuditSink | None = None

    #: Optional intake-auth failed-attempt budget (ADR 0154 D6), **injected by the runner after build**.
    #: A synchronous predicate, so ``transports/`` gains no ``auth/`` edge. ``None`` (the default)
    #: disables rate limiting entirely — a direct caller or test is byte-identical, and an operator who
    #: sets ``intake_auth_rate_limit=None`` gets the same.
    intake_rate_limiter: IntakeRateLimiter | None = None

    #: Optional synchronous-reply resolver (ADR 0154 D2), **injected by the runner after build** —
    #: the sixth attribute on this seam, not the "fourth" the ADR calls it (``on_connection_event``,
    #: ``content_type``, ``processed_ledger``, ``on_intake_audit`` and ``intake_rate_limiter``
    #: precede it). ``None`` (the default) means this inbound declares no ``reply_from``, so the
    #: shipped ``202`` path is byte-identical — which is what AC-8 pins.
    #:
    #: This is the seam that lets the listener return bytes that came out of the store while
    #: ``transports/`` keeps importing neither ``store/`` nor ``pipeline/`` (AC-17, CI-enforced).
    sync_reply: SyncReplyResolver | None = None

    #: Optional drain hook for blocked synchronous-reply turns (ADR 0154 D5), **injected by the
    #: runner after build**. ``stop()`` calls it **before** closing client writers, so a blocked turn
    #: can still answer ``503`` + ``Retry-After`` through a live socket — a write issued after
    #: ``close()`` is typically discarded with no exception at all, so the answer would simply
    #: vanish. A plain callable rather than the rendezvous object, so ``transports/`` gains no
    #: ``pipeline/`` import (AC-17). ``None`` on every inbound without ``reply_from``.
    reply_drain: Callable[[str], None] | None = None

    #: Optional engine-wide intake pause (BACKLOG #290, slice 2), **injected by the runner after
    #: build** -- one :class:`IntakeGate` shared by every inbound. A source that honours it checks it
    #: BEFORE it reads (a listener before its next socket read, a poll source at the top of a tick)
    #: and never between reading a message and committing it. ``None`` (the default) means no pause,
    #: so a direct caller or test that never sets it is byte-identical. At least the listeners, the
    #: poll sources and the timer consult it. The loopback and pass-through sources read nothing.
    intake_gate: IntakeGate | None = None

    #: Optional refusal for a message from a sender whose verified certificate is not on its
    #: inbound's certificate-subject allowlist (BACKLOG #4907), **injected by the runner after
    #: build**, the same runtime-injection shape as :attr:`on_connection_event`. The runner
    #: records the message as an ``ERROR`` row, then returns the ``AR`` reply where the inbound
    #: answers in HL7, else ``None``, so a refused message is counted and logged rather than
    #: accepted and dropped. Only the MLLP listener's ``tls_client_subjects`` calls it so far.
    #: ``None`` (a direct build) means nothing can record such a message, and a listener that
    #: refuses a sender then reads none of its messages.
    refuse_unlisted_sender: InboundHandler | None = None

    #: Optional recorder for a held frame a no-reply listener is about to lose (BACKLOG #1619 item
    #: 6), **injected by the runner after build**, the same runtime-injection shape as
    #: :attr:`on_connection_event`. The MLLP, raw-TCP and X12 listeners pass it to
    #: :func:`hold_and_retry`, which says when it is called. ``None`` (a direct build) records
    #: nothing, so the frame is lost with an ERROR line, as before this seam existed.
    record_lost_frame: HeldFrameRecorder | None = None

    @abc.abstractmethod
    async def start(
        self, handler: InboundHandler, *, leader_gate: Callable[[], bool] | None = None
    ) -> None:
        """Begin delivering received messages to ``handler``; return once live.

        ``leader_gate`` is an **optional** predicate returning ``True`` when THIS node may poll a
        **shared external resource** (Track B Step 4b leader-gating). ``None`` (the default) means
        *always poll* — the single-node / direct-caller / test path, byte-identical to before the
        gate existed. A **poll** source (:attr:`polls_shared_resource` True) must SKIP its
        scan/select-and-process for a tick whenever the gate returns ``False`` (so only the leader
        reads the shared resource); the loop keeps ticking, so when this node later becomes leader
        the next tick scans. A **listen** source (MLLP/TCP) ignores it: it runs on every node."""
        ...

    @abc.abstractmethod
    async def stop(self) -> None:
        """Shut the source down: stop taking new work, then await every task it owns.

        Every source must meet three obligations. Review findings on the shipped sources produced
        them, and they are written here for the next connector (BACKLOG #1624):

        1. **Bounded.** Return within a bounded time even when a peer, a share call or the handler
           is stuck. Wait for in-flight work with a grace, then cancel or abandon what is left and
           log that you did. A caller may await ``stop()`` with no timeout of its own, so one
           unbounded ``stop()`` can stall a whole reload or shutdown.
        2. **Closes established peers.** Close every connection already open, not only the
           listener. Closing the listener alone leaves peers attached, and ``wait_closed()`` then
           waits on them.
        3. **Idempotent.** A second call, or a call before :meth:`start`, returns promptly and does
           not raise.

        A message the handler already committed stays committed. Stopping loses at most the step
        after the commit (a reply not yet sent, a file not yet moved, a row not yet marked), and the
        message comes in again (at-least-once).

        This is the contract a source is written against, and not every shipped source meets it
        yet. Several await a poll task or a worker thread with no timeout, so they miss the first
        obligation (review finding P2-05 is the file source's case). A source that misses it has
        a defect to fix, not an exception to copy. ``tests/test_connector_contract.py`` checks
        obligation 3 before start on every registered source and after start on every source whose
        start dials nothing, and obligation 2 on the four asyncio listeners.
        """

    async def validate_startup(self) -> None:
        """Optional **opt-in** at-start validity check for the source's external resource, run by the
        runner in ``_start_inbound_unsafe`` right before the bind (BACKLOG #114). The **default is a
        no-op** — validation stays deferred to run time (byte-identical: a poll source that can't reach
        its resource logs-and-retries every poll rather than failing start). A poll source (FILE/
        REMOTEFILE) overrides it to **fail-fast** when its ``validate_directory`` setting is on: a
        missing/unusable directory raises :class:`SourceStartupError`, which the caller isolates as
        ADR-0031 ``failed`` at start. Unlike :meth:`test_connection` (the on-demand ``POST
        /connections/{name}/test`` probe, which may **create** the watch directory), this check must
        **not** create anything — a merely-missing directory must FAIL, not be fabricated and pass.

        The hook is not only that opt-in directory check: a source may also run an unconditional
        start-time refusal here, and the remote-file inbound does, refusing on a text content type
        an ``encoding`` the ingress decode cannot use, whatever ``validate_directory`` says (BACKLOG
        #6400). So a caller must run it even when the directory flag is off."""
        return None

    async def test_connection(self) -> None:
        """Probe the source's external resource for reachability — sending NO real data and writing no
        message — for the ``POST /connections/{name}/test`` API. Returns on success; raises
        :class:`DeliveryError` (or a subclass) on a connectivity/auth failure; raises
        :class:`TestNotSupportedError` (the default) when there is nothing external to probe (a listen
        source like MLLP/TCP is already bound; a TIMER source has no resource). Poll/dial-out sources
        (DATABASE, FILE, REMOTEFILE) override this with a real probe (a FILE probe may create the
        watch directory, as a real run would)."""
        raise TestNotSupportedError(f"{type(self).__name__} does not support connection testing")


class DestinationConnector(abc.ABC):
    """Outbound connector. ``send`` delivers one payload or raises :class:`DeliveryError`.

    ``send`` returns ``None`` for a one-way delivery (the default for every non-capturing outbound —
    byte-identical to before ADR 0013). A **response-capturing** outbound returns a
    :class:`DeliveryResponse` carrying the partner's reply; the delivery worker persists it inside the
    same transaction that marks the row done. A non-capturing send whose 2xx reply body it could not
    read returns :class:`ReplyBodyDropped`, which is still a delivery. ``aclose`` releases any
    held resources (no-op by default).

    ``metadata`` (BACKLOG #68) is this message's read-only **user** metadata bag (the ADR 0081 ``SetMeta``
    writes, decrypted), or ``None``. It rides the message as pure DATA — the delivery worker supplies it
    only when :attr:`consumes_metadata` is set, so the default path is byte-identical and pays no read.
    A connector interprets it for a per-message transport knob (the REST/FHIR destinations project
    ``http.header.*`` entries onto per-message request headers); every other connector ignores it.

    **Never accept and drop** (CLAUDE.md section 1: every message a connection puts out is counted
    and logged). The delivery worker records the outcome of every ``send``, so a destination
    reports what happened rather than hiding it. Returning means the payload was delivered, and the
    worker marks the row done. A failure raises: :class:`DeliveryError` for a transport fault the
    worker retries under the outbound's policy, :class:`NegativeAckError` for a partner refusal.
    Any other exception is a connector defect, which the outbound's internal-error policy handles
    (dead-letter the row and move on, or stop the lane for an operator). A ``send`` must never
    catch a failure and return as if it had delivered: the row would be marked done for a message
    the partner never received.
    """

    #: Whether this connector wants the per-message user-metadata bag passed to :meth:`send` (#68). Left
    #: ``False`` by default so the delivery worker skips the metadata read entirely (byte-identical); a
    #: connector that consumes per-message metadata (REST/FHIR with ``dynamic_headers``) sets it ``True``.
    consumes_metadata: bool = False

    @abc.abstractmethod
    async def send(
        self, payload: str, *, metadata: Mapping[str, str] | None = None
    ) -> DeliveryResponse | ReplyBodyDropped | None: ...

    async def aclose(self) -> None:
        return None

    def check_frame(self, payload: str, *, rewrite: bool = True) -> None:
        """Raise the permanent :class:`NegativeAckError` :meth:`send` would raise for a ``payload``
        its frame cannot carry (ADR 0205 rule 1), that holds more than one message (ADR 0209), or
        that its delimiter rewrite refuses (ADR 0206), without sending it. The default is a no-op: only
        the MLLP and TCP destinations frame. The delivery stage calls it where no single-payload
        :meth:`send` runs: on a simulate (shadow) outbound, and on each MLLP batch member with
        ``rewrite=False``, because a member sits in the envelope as stored and :meth:`send` applies
        any delimiter rewrite to the whole envelope, not to the member."""
        return None

    def check_send(self, payload: str, *, metadata: Mapping[str, str] | None = None) -> None:
        """Raise what :meth:`send` would raise for ``payload`` and this message's ``metadata``
        before it sends a byte, without sending it (vault BACKLOG #2829): usually a permanent
        :class:`NegativeAckError`, though a family whose :meth:`send` raises something else there
        raises that, and the delivery worker handles it as it would live, a lane stop included.
        The delivery stage calls it on a simulate (shadow) outbound, where :meth:`send` never runs,
        so a payload a live send would refuse is refused in shadow too. An override runs on a
        worker thread, off the loop's own code, though a check that is one long C call can still
        hold the loop while it runs; the default runs inline, as the frame check did before the
        hook.

        The default is :meth:`check_frame`. A connector family overrides it with the refusals its
        :meth:`send` makes on the payload: an encoding the body cannot take, a body its format
        refuses, a request built from the message that the send would refuse. It must do no I/O,
        mint no credential and leave the connector's delivery state as it found it, since nothing
        is sent. The hop guards are not here: they keep a byte from crossing a refused hop, and
        shadow sends none, so on a hop a live send would stop for, shadow judges the payload
        instead. A refusal a live send meets only after it dials, such as X12's encode, is here
        too, since every retry meets it; shadow then refuses at once where live first retries a
        peer it cannot reach."""
        self.check_frame(payload)

    async def forget_payload(self, payload: str) -> None:
        """Drop any state this connector keeps in memory about ``payload`` across sends. The delivery
        worker calls it once the store has dead-lettered a single row it sent ``payload`` for at the
        retry policy's ``max_attempts``, so a replay of that row starts clean. The default is a no-op:
        at least the DICOM C-STORE SCU overrides it, for its count of unanswered stores of a large
        object (vault BACKLOG #4908)."""
        return None

    async def validate_startup(self) -> None:
        """Optional **opt-in** at-start validity check for the destination's external resource, run by
        the runner in ``_start_outbound`` right after the connector is built (BACKLOG #114) — the
        outbound mirror of :meth:`SourceConnector.validate_startup`. The **default is a no-op**, so
        every connector that does not override it (and every File/RemoteFile outbound that leaves
        ``validate_directory`` off) is byte-identical: validation stays deferred to run time. The FILE
        and REMOTEFILE destinations override it to **fail-fast** when ``validate_directory`` is on — a
        missing/unusable target directory raises :class:`DestinationStartupError`, which the runner
        isolates as an ADR-0031 ``failed`` lane.

        Like the source hook, this must **not** create anything — a merely-missing directory has to
        FAIL. That is the whole reason it exists on an outbound: :meth:`test_connection` (the on-demand
        ``POST /connections/{name}/test`` probe) **creates** the target directory on both FILE and
        REMOTEFILE, so asking it whether the directory exists makes the answer yes."""
        return None

    async def test_connection(self) -> None:
        """Probe the downstream peer for reachability — sending NO real payload and writing no message
        — for the ``POST /connections/{name}/test`` API. Returns on success; raises
        :class:`DeliveryError` (or a subclass) on a connectivity/auth failure; raises
        :class:`TestNotSupportedError` (the default) when this destination can't be probed without
        delivering. Most destinations override this (a socket connect / ``SELECT 1`` / ``HEAD``); a
        FILE/REMOTEFILE probe may create the target directory, exactly as a real delivery would."""
        raise TestNotSupportedError(f"{type(self).__name__} does not support connection testing")


# --- registry ----------------------------------------------------------------

SourceBuilder = Callable[[Source], SourceConnector]
DestinationBuilder = Callable[[Destination], DestinationConnector]

_SOURCES: dict[ConnectorType, SourceBuilder] = {}
_DESTINATIONS: dict[ConnectorType, DestinationBuilder] = {}


def register_source(kind: ConnectorType, builder: SourceBuilder, *, replace: bool = False) -> None:
    """Register the builder for an inbound ``kind``.

    Raises :class:`ValueError` when ``kind`` already has a builder, unless ``replace`` is ``True``.
    A silent overwrite would let a second registration swap out a built-in connector with no error
    and no log line (review finding P2-10). ``replace=True`` is for a caller that means it, such as
    a test fixture that installs a stand-in and restores the original afterwards."""
    _register(_SOURCES, "source", kind, builder, replace=replace)


def register_destination(
    kind: ConnectorType, builder: DestinationBuilder, *, replace: bool = False
) -> None:
    """Register the builder for an outbound ``kind``. Same duplicate rule as :func:`register_source`."""
    _register(_DESTINATIONS, "destination", kind, builder, replace=replace)


def _register[B](
    table: dict[ConnectorType, B], role: str, kind: ConnectorType, builder: B, *, replace: bool
) -> None:
    if not replace and kind in table:
        raise ValueError(
            f"a {role} connector is already registered for {kind.value!r}; "
            "pass replace=True to replace it deliberately"
        )
    table[kind] = builder


@dataclass(frozen=True, slots=True, kw_only=True)
class RegisteredKinds:
    """The connector kinds the registry holds a builder for, per direction. See :func:`registered_kinds`.

    A dataclass, not a tuple: both fields have the same type, so positional unpacking or comparison
    against a plain pair could swap the directions with no type error. Keyword-only construction,
    so neither field can be filled by position."""

    sources: frozenset[ConnectorType]
    destinations: frozenset[ConnectorType]


def registered_kinds() -> RegisteredKinds:
    """A read-only snapshot of which kinds have an inbound and which an outbound builder.

    The public way to ask "what connectors exist" without reaching into ``_SOURCES`` /
    ``_DESTINATIONS``, so a client (the test harness's ``--coverage`` report) depends on no
    private engine name. Engine-side tests still read the tables directly.

    It lists the kinds registered when it is called. Take it from the package,
    ``from messagefoundry.transports import registered_kinds``: that import completes the package
    ``__init__``, which registers every built-in, or raises. Importing ``transports.base`` alone
    does not guarantee that. The answer is partial in at least these cases: a call made while the
    package ``__init__`` is still running (from a connector module at import time, or from another
    thread), and a call after a failed package import. The two tables are copied one after the
    other, not as one atomic snapshot; registration finishing at import is what makes that safe.
    The builders are deliberately not exposed: building a connector goes through
    :func:`build_source` / :func:`build_destination`, which carry the checks."""
    return RegisteredKinds(sources=frozenset(_SOURCES), destinations=frozenset(_DESTINATIONS))


# --- ECH egress: refuse the key where it would be a silent no-op (ADR 0139, ASVS 12.1.5, #1176) ----
#
# `ech_egress` routes a connection's egress through a loopback ECH sidecar so the outbound SNI is
# hidden. Exactly ONE connector implements that send path (the REST destination); every other one
# would build happily and ignore the key, leaving an ordinary SNI-leaking handshake behind an operator
# belief that routing was on. The refusal lives HERE, in the seam every connector is constructed
# through, rather than copied into each connector: a per-connector copy is exactly what left the rest
# of them silently accepting it, and a copy has to be remembered every time a connector is added.
# This is a self-contained settings-key check on purpose -- base.py must not import rest.py (the
# dependency runs the other way), so it cannot call rest.py's resolver. It reads the key strictly,
# as that resolver does (vault BACKLOG #6092), so a string such as "false" is refused, not on.

_ECH_ROUTING_DESTINATIONS: frozenset[ConnectorType] = frozenset({ConnectorType.REST})

ECH_UNSUPPORTED_DESTINATION_MSG = (
    "ech_egress (ASVS 12.1.5 SNI hiding) is supported only on the REST destination in this "
    "build; on this connector it would NOT hide the SNI, so it is refused rather than silently "
    "leaking it (ADR 0139)"
)

ECH_UNSUPPORTED_SOURCE_MSG = (
    "ech_egress (ASVS 12.1.5 SNI hiding) is an outbound setting -- no inbound connector originates "
    "the TLS handshake it would hide, so it is refused rather than silently ignored (ADR 0139)"
)


# The egress policy is a REQUIRED argument of both builders, and each builder runs the check itself
# (vault BACKLOG #2605). A caller that wants a connector must say which policy it runs under, so no
# build path can construct one unchecked. The import is lazy because `transports.egress` imports
# connector modules that import this one.


def build_source(config: Source, *, egress: EgressSettings) -> SourceConnector:
    from messagefoundry.transports.egress import check_source_allowed

    try:
        builder = _SOURCES[config.type]
    except KeyError:
        raise ValueError(f"no source connector registered for {config.type.value!r}") from None
    check_source_allowed(config, config.name or config.type.value, egress)
    if flag_from_settings(config.settings, "ech_egress"):
        raise ValueError(ECH_UNSUPPORTED_SOURCE_MSG)
    return builder(config)


def build_destination(
    config: Destination, *, egress: EgressSettings, warn_query_credentials: bool = True
) -> DestinationConnector:
    from messagefoundry.transports.egress import check_egress_allowed

    try:
        builder = _DESTINATIONS[config.type]
    except KeyError:
        raise ValueError(f"no destination connector registered for {config.type.value!r}") from None
    check_egress_allowed(config, egress, warn_query_credentials=warn_query_credentials)
    if (
        flag_from_settings(config.settings, "ech_egress")
        and config.type not in _ECH_ROUTING_DESTINATIONS
    ):
        raise ValueError(ECH_UNSUPPORTED_DESTINATION_MSG)
    return builder(config)


#: The most a connection test waits for a TLS 1.3 peer's verdict on the client's side of the
#: handshake (:func:`tls13_peer_refusal`). A peer that accepts usually answers at once with a
#: session ticket, which ends the wait early.
TLS13_VERDICT_SECONDS = 1.0
_TLS13_VERDICT_POLL_SECONDS = 0.01


async def tls13_peer_refusal(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float
) -> BaseException | None:
    """For a connection test, a TLS 1.3 peer's closing of the session before it accepted the
    client's side of the handshake, or ``None`` (BACKLOG #311).

    Under TLS 1.3 the server judges the client's certificate (a missing one, an untrusted one)
    after the client has already sent its Finished, so ``open_connection`` returns before the
    server's verdict arrives. This waits, at most ``timeout`` and never past
    :data:`TLS13_VERDICT_SECONDS`, for whichever comes first:

    - a session ticket, which a server sends only once it has accepted the handshake: ``None``;
    - the transport failing, which the stream reader holds as its exception: that exception;
    - the peer closing before any ticket. asyncio can surface a refused handshake as a plain end
      of stream with no exception (measured on Windows, Python 3.14), so this reads as a closing
      without acceptance. A peer that issues no tickets and closes an idle connection at once
      reads the same.

    A peer that sends no ticket and does not close costs the whole wait, and is taken as
    accepting. It reads no application byte. Not TLS 1.3, or no TLS: ``None`` at once, since an
    earlier version settles the client's certificate in the handshake.

    Only the connection test calls this. A send does not: a peer that took the payload, issues
    no tickets and then closes would read the same, so a send failed on it would be retried and
    delivered twice. A no-reply send over TLS 1.3 therefore does not detect a rejected client
    certificate; ``docs/CONNECTIONS.md`` states that residual."""
    ssl_object = writer.get_extra_info("ssl_object")
    if ssl_object is None or ssl_object.version() != "TLSv1.3":
        return None
    loop = asyncio.get_running_loop()
    deadline = loop.time() + min(timeout, TLS13_VERDICT_SECONDS)
    while True:
        session = ssl_object.session
        if session is not None and session.has_ticket:
            return None
        refusal = reader.exception()
        if refusal is not None:
            return refusal
        if reader.at_eof():
            return ConnectionAbortedError("end of stream before any session ticket")
        if loop.time() >= deadline:
            return None
        await asyncio.sleep(_TLS13_VERDICT_POLL_SECONDS)


async def probe_tcp_reachable(
    host: str,
    port: int,
    timeout: float,
    label: str,
    *,
    ssl_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
    await_tls13_verdict: bool = False,
) -> None:
    """Open a connection to ``host:port`` and immediately close it — a no-data reachability probe
    shared by the socket destinations (MLLP/TCP/X12) for ``test_connection``. Raises
    :class:`DeliveryError` if the connect, the TLS handshake, or either one's timeout fails.

    ``ssl_context`` makes the probe cross **the hop the connector itself would cross** (BACKLOG
    #1178, ASVS 12.3.1). Two things go wrong when it is omitted for a ``tls=true`` destination.
    The probe puts an unencrypted hop to the partner on the wire, which the cell counts however
    few bytes ride it — "it sends zero bytes so nothing is disclosed" is about disclosure, and the
    verb ranges over the protocol. And a connection test that never handshakes cannot see a bad
    cert, an untrusted CA, an expired chain or a hostname mismatch, so it reports the partner
    reachable and the first real delivery finds the break instead.

    ``None`` (the default) keeps the plaintext probe. That is the honest posture for a hop with no
    TLS to speak, such as a raw-TCP or X12 destination with ``tls`` off, where the plaintext socket
    *is* the hop, gated separately by :class:`InsecureHopGuard` at construction.

    It stays a **no-data** probe either way: under TLS the handshake is all that crosses and no
    application byte is ever sent. There is deliberately no plaintext retry when the handshake
    fails — that downgrade is the fall-back ASVS 12.3.1 forbids, and the failure is the finding.
    ``server_hostname`` defaults to ``host``, matching the send path's SNI and hostname-check
    subject. ``await_tls13_verdict`` (the raw-TCP and X12 destinations, BACKLOG #311) also waits
    for a TLS 1.3 peer's verdict on the client's certificate (:func:`tls13_peer_refusal`) and
    raises when the peer closes without accepting the session, so the test finds a rejected
    client certificate that a no-reply send does not."""
    # asyncio rejects server_hostname on a plaintext connection, so it is threaded only alongside
    # a context.
    hostname = (server_hostname or host) if ssl_context is not None else None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_context, server_hostname=hostname),
            timeout,
        )
    except (TimeoutError, OSError) as exc:
        # ssl.SSLError subclasses OSError, so the handshake arm is already caught here; name it
        # separately because "connect failed" reads as an unreachable partner and sends the
        # operator to the firewall for what is a certificate problem.
        stage = "TLS handshake" if isinstance(exc, ssl.SSLError) else "connect"
        raise DeliveryError(f"{label} {stage} to {host}:{port} failed: {exc}") from exc
    try:
        refusal = await tls13_peer_refusal(reader, writer, timeout) if await_tls13_verdict else None
    finally:
        # Closed on every exit, a cancellation during the wait included.
        writer.close()
    if refusal is not None:
        raise DeliveryError(
            f"{label} TLS to {host}:{port}: the peer closed without accepting the session; a "
            f"rejected client certificate is the likely cause: {type(refusal).__name__}: "
            f"{refusal}"
        ) from refusal
    try:  # noqa: SIM105
        await writer.wait_closed()
    except OSError:
        pass
