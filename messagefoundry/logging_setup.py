# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Process-wide logging setup for the engine service.

Stdlib ``logging`` only (no structlog): a stdout stream handler with a timestamped text format by
default, optionally **structured JSON** (one object per line, ``[logging].format = "json"``), with
uvicorn's own loggers routed through the same handler. When the engine runs under NSSM as a Windows
service, NSSM captures stdout/stderr to rotating files, so we add **no file handler by default** — the
supervisor owns those files. The one exception is opt-in and engine-owned end to end:
``[logging].file`` adds a second, size-rotating sink the engine itself opens, rotates and rolls
(BACKLOG #122, :mod:`messagefoundry.logging_guard`), and the settings validator refuses a path inside
``[logging].log_dir`` so the supervisor and the engine can never rotate the same file. Every sink is
wrapped in the two-stage write guard: a failed write rolls the sink, and only an unwritable
*replacement* stops this process's connections.
A copy of every record can also be **forwarded off-box** to a syslog/SIEM collector
(``[logging].forward_*``; sec-offbox-log, ASVS 16.x) so log evidence survives a host compromise; PHI
redaction + control-char scrubbing apply to the forwarded stream exactly as to stdout. The off-box
transport is UDP (RFC 5426), plaintext TCP (RFC 6587), or **native TLS** (RFC 5425 — an ``ssl``-wrapped
TCP socket, ADR 0080); both stream arms send octet-counted frames (:meth:`_TimeoutSysLogHandler.emit`,
BACKLOG #5924), so evidence can be encrypted on the wire without a local forwarding agent. That
socket is reached through a **bounded hand-off queue drained by its own thread**
(:class:`_ForwardQueueHandler`), so the network send never runs on the thread that logged the record.

This module also exposes :func:`query_sntp_offset`, the bounded stdlib SNTP probe behind the opt-in
startup clock-sync gate (``[logging].require_time_sync``; ASVS 16.2.2) — cross-host log correlation
depends on synchronized clocks. The gate's *policy* (warn vs refuse) lives in ``__main__.serve``.
"""

from __future__ import annotations

import collections
import contextlib
import errno
import json
import logging
import logging.handlers
import queue
import re
import socket
import ssl
import sys
import threading
import time
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, TextIO

from messagefoundry.config.tls_policy import (
    HopPosture,
    RevocationHopGuard,
    harden_cipher_suites,
    harden_crl_check,
    harden_verify_flags,
    narrow_to_approved_suites,
    record_ca_bundle_crls,
)

# The escape table and this function were DEFINED here until BACKLOG #1591 and now live in
# controlchars, which imports only the standard library and is therefore reachable from
# ``logging_guard`` too. That
# module's docstring carries the reasoning; this is now an ordinary import of a leaf.
from messagefoundry.controlchars import (
    escape_lone_surrogates,
    log_field_token,
    scrub_control_chars,
)
from messagefoundry.keywrap import load_checked_cert_chain
from messagefoundry.log_spool import LogSpool, SpoolEntry, SpoolUnavailable
from messagefoundry.logging_guard import (
    GuardedFileHandler,
    GuardedStreamHandler,
    LogWriteGuard,
    set_active_guard,
)
from messagefoundry.redaction import _REDACTED as PHI_PLACEHOLDER
from messagefoundry.redaction import (
    ExcInfo,
    clamp_untrusted,
    prepare_log_record,
    redact,
    redact_binary_carriage,
    redact_untrusted,
    safe_traceback,
)
from messagefoundry.secretscrub import (
    _BYTES_PROBE,
    _KV_TAILS,
    _SHIPPED_TAILS,
    CREDENTIAL_PLACEHOLDER,
    _braced_tail,
    _mask_only,
    _without_tails,
    could_take_a_tail,
    mask_private_key_blocks_then,
    scrub_credentials,
    scrub_credentials_without_tails,
)

# THE OTHER LEAF IMPORTED FOR ITS DEFINITION (BACKLOG #1478): the credential-label vocabulary, held in
# one place so the write-time filters here and the read-time support-bundle redactor cannot disagree
# about what a credential looks like. Stdlib ``re`` only, so no cycle. Deliberately NOT the engine's
# credential REGISTRIES, which ``config/settings.py`` holds -- that module imports LOG_LEVELS from
# here, so the dependency must not go the other way. The query-string keys the query filter below
# hides are secretscrub's tuple too, re-exported, so the widened DSN reading there stops at the keys
# this filter hides (BACKLOG #5386); the BACKLOG #1184 ruling is on the tuple there.
from messagefoundry.secretscrub import (
    _CREDENTIAL_QUERY_KEYS as _CREDENTIAL_QUERY_KEYS,
)

__all__ = [
    "LogFile",
    "build_stderr_handler",
    "configure_logging",
    "configure_stderr_logging",
    "ensure_logger_sink",
    "install_filtered_last_resort",
    "scrub_log_text",
    "sink_readings",
    "set_runtime_level",
    "current_log_level",
    "LogLevelRefused",
    "PRODUCTION_DEBUG_REFUSED",
    "level_refused_on_production",
    "ControlCharScrubFilter",
    "RedactionFilter",
    "JsonFormatter",
    "CredentialQueryScrubFilter",
    "CredentialScrubFilter",
    "BinaryCarriageScrubFilter",
    "redact_log_value",
    "redacted_log_field",
    "UNREADABLE_LOG_VALUE",
    "LOG_FIELD_READ_MAX",
    "SyslogForward",
    "ForwarderStatus",
    "FORWARD_LOSS_COUNTERS",
    "AUDIT_LOGGER_NAME",
    "forwarder_status",
    "query_sntp_offset",
    "LOG_LEVELS",
]

_log = logging.getLogger(__name__)

# Timestamps in UTC with a trailing 'Z' so log correlation across hosts/timezones is unambiguous
# (ASVS 16.2.2); the handler's formatter converter is set to time.gmtime below.
_LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
_DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

#: Accepted ``--log-level`` values (used for argparse choices too).
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

# Logger names uvicorn configures itself; we route them through the root handler.
_UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access")

#: Stamped on every physical line of a record's ``exc_text``/``stack_info`` (BACKLOG #335). A traceback
#: is multi-line by nature, so collapsing it the way the rendered message is collapsed would cost the
#: operator the readability an incident depends on. Its line breaks are kept and every line is indented
#: instead, so no traceback line starts at column 0 and none can impersonate the ``_LOG_FORMAT`` record
#: prefix (ASVS 16.4.1 — the readability call ADR 0034 §1 deferred).
_CONTINUATION_PREFIX = "    | "


def _scrub_block(text: str) -> str:
    """Escape control characters in a multi-line block (``exc_text``/``stack_info``) while KEEPING its
    line breaks, indenting every line with :data:`_CONTINUATION_PREFIX`.

    The **first** line is indented too, so the guarantee does not rest on it being the stdlib
    ``Traceback (most recent call last):`` header: ``Formatter.formatException`` emits no header at all
    when the exception carries no ``__traceback__``, and that first line is then peer-derived text.

    Idempotent — the prefix is stripped before it is re-applied — because every handler carries its own
    filter chain, so a record dispatched to stdout *and* the off-box forwarder is scrubbed twice and the
    two sinks must not disagree."""
    return "\n".join(
        _CONTINUATION_PREFIX + scrub_control_chars(line.removeprefix(_CONTINUATION_PREFIX))
        for line in text.split("\n")
    )


#: The one line the tee is logging in this context, for the length of that call. Module-private,
#: and read by identity, so an equal string, a subclass or a copied attribute does not match it.
_finished_line_in_flight: ContextVar[str | None] = ContextVar(
    "messagefoundry_finished_audit_line", default=None
)


def _log_finished_audit_line(logger: logging.Logger, document: str) -> None:
    """Log ``document``, a serialized audit tee record whose fields were each scrubbed BEFORE it
    was serialized (BACKLOG #5649), at INFO with the handlers' text passes skipping it, for this
    call only. Those passes could take a closing quote with a span, and every handler re-runs
    them over the one shared record. The log alphabet is escaped here, in escapes valid inside a
    JSON string, so the line is safe to frame without the control filter rewriting it.

    Every handler's filters run synchronously inside ``logger.info``, on this thread, the
    forwarder's included (:class:`_ForwardQueueHandler` filters on the near side of its queue), so
    the mark does not need to outlive the call. Logging the same object again afterwards is
    redacted like any other record.

    **THIS STOPS A MISTAKE AND AN ORDINARY LOG CALL. IT IS NOT A SECURITY BOUNDARY.** A Router or
    Handler runs in this process under the default ``[sandbox].mode = off``, and in-process Python
    is not contained here. Code that sets out to can still import this private function and call
    it, set the context variable, replace the filters, remove the handlers, or write to a sink
    directly. Beyond that, the skip covers at least any call on the audit logger that passes
    this very string object, with no ``args``, while this function's call is in flight, such as
    one a handler or filter makes from inside it. No shipped code makes one."""
    line = scrub_control_chars(document)
    token = _finished_line_in_flight.set(line)
    try:
        logger.info(line)
    finally:
        _finished_line_in_flight.reset(token)


def _is_finished_line(record: logging.LogRecord) -> bool:
    """Whether ``record``'s message is the very line :func:`_log_finished_audit_line` is logging
    now, with no ``args``, on :data:`AUDIT_LOGGER_NAME`. Only then do the text passes skip it."""
    in_flight = _finished_line_in_flight.get()
    return (
        in_flight is not None
        and record.msg is in_flight
        and not record.args
        and _is_audit_record(record)
    )


def _rewrite_record(
    record: logging.LogRecord,
    scrub: Callable[[str], str],
    *,
    block: Callable[[str], str] | None = None,
) -> None:
    """Apply ``scrub`` to every field of ``record`` that reaches a sink: the rendered message, and the
    two blocks ``Formatter.format`` appends VERBATIM (``exc_text``, ``stack_info``).

    THE WALK IS SHARED BECAUSE THE OMISSION WAS INVISIBLE WHILE IT WAS NOT (BACKLOG #1478). Three
    filters had hand-copied this body and the fourth, :class:`CredentialQueryScrubFilter`, had only
    the message half -- so an OIDC authorization code inside a traceback was scrubbed by nothing,
    and no reviewer comparing four separate ``filter`` methods would see the field that was missing
    from one of them. With one walk it cannot be written.

    ``block`` scrubs the two multi-line fields when they need different treatment from the rendered
    message; it defaults to ``scrub``. Only :class:`ControlCharScrubFilter` needs it: a traceback's
    line breaks must SURVIVE while every line is indented, which is a different function from the
    one that collapses a single rendered line.

    ``record.args`` is cleared whenever ``msg`` is rewritten, so the formatter cannot re-apply ``%``
    substitution to text that no longer carries the placeholders. A record that needed no change
    keeps its lazy ``msg``/``args`` untouched. The audit tee's finished line
    (:func:`_is_finished_line`) is not rewritten, because the tee scrubbed it field by field before
    serializing it; the two blocks of its record still are."""
    if not _is_finished_line(record):
        message = record.getMessage()
        scrubbed = scrub(message)
        if scrubbed != message:
            record.msg = scrubbed
            record.args = ()
    scrub_block = block if block is not None else scrub
    if record.exc_text:
        record.exc_text = scrub_block(record.exc_text)
    if record.stack_info:
        record.stack_info = scrub_block(record.stack_info)


class ControlCharScrubFilter(logging.Filter):
    """Neutralize CR/LF and the rest of the log alphabet in the rendered log message to prevent log
    injection / forging (ASVS 16.4.1). The alphabet is ``controlchars._escapes_in_a_log_line``'s.

    Untrusted MLLP peer data and HL7-derived exception text reach the general log; without this a
    crafted value containing a newline could inject a forged log line into NSSM's captured stdout.
    We render the message (applying ``%`` args) once, escape any control characters, and only then
    replace ``record.msg`` — clean messages keep their lazy ``msg``/``args`` untouched.

    ``record.exc_text`` and ``record.stack_info`` are covered too (BACKLOG #335, ADR 0034 §1), via
    :func:`_scrub_block`. This filter is installed **last** (see :func:`_install_phi_filters`), so
    :class:`RedactionFilter` has already rendered ``exc_info`` into ``exc_text`` and cleared it; a
    handler carrying this filter *without* that one would leave an unrendered ``exc_info`` for the
    formatter to expand unscrubbed."""

    def filter(self, record: logging.LogRecord) -> bool:
        # The rendered message is only half the record: ``Formatter.format`` appends ``exc_text`` and
        # ``stack_info`` VERBATIM, so a CR/LF inside an exception message forged a whole line on the
        # text sink (BACKLOG #335). ``RedactionFilter`` is installed first and renders ``exc_info``
        # into ``exc_text``, so both fields are already populated when this filter runs.
        _rewrite_record(record, scrub_control_chars, block=_scrub_block)
        return True


class _SafeExcFormatter(logging.Formatter):
    """A formatter whose traceback prints a ``UnicodeError`` the way ``safe_exc`` does (vault BACKLOG
    #3185). On the configured handlers :class:`RedactionFilter` renders the traceback first, so this
    matters to a handler that carries no filter chain."""

    def formatException(self, ei: ExcInfo) -> str:  # noqa: N802 - the stdlib's name
        return safe_traceback(ei)


class RedactionFilter(logging.Filter):
    """Scrub HL7-shaped PHI from each emitted record — the rendered **message** and the formatted
    **exception traceback** (chained ``__cause__``/``__context__`` included) — via
    :func:`~messagefoundry.redaction.redact` (PHI.md §7, Gate #1). It passes over the message of
    the audit tee's finished line, which the tee scrubbed field by field before serializing it,
    and at least the other records :func:`_log_finished_audit_line` names
    (:func:`_is_finished_line`, BACKLOG #5649).

    Inbound HL7 is PHI-bearing and a Router/Handler is user code that can ``raise ValueError(f"…{raw}")``;
    an outer-loop ``log.exception(...)`` / ``exc_info=`` (the delivery/router/transform catches, the
    ``_on_*_worker_done`` callbacks, the file/db/remotefile pollers, and the cluster leader-sweep /
    heartbeat loops) renders that exception's full traceback into the general log. Installing this as a
    **handler filter** redacts every such site *by construction* — current and future — so PHI safety
    doesn't depend on each call site remembering to pre-redact. ``redact`` rewrites only HL7-shaped spans
    (segment lines + runs carrying ≥2 ``|^~&`` delimiters), so ordinary operational messages pass through
    unchanged. Pair it with :class:`ControlCharScrubFilter` (added after, so it scrubs the redacted text).

    *Residual:* ``redact`` now also applies a conservative free-text heuristic — date/DOB runs and
    multi-token name runs (e.g. ``DOE JANE``) are scrubbed even without HL7 delimiters — so this flows
    through to both the stdout handler and the off-box forwarder by construction. Residuals remain, at
    least a *single-token* or non-name-shaped identifier and the shapes docs/PHI.md section 7 lists.
    The "never put PHI in an exception message" convention binds only the engine's own authors, Router
    and Handler authors included, in text they write themselves, and never a remote peer, a library or the runtime (docs/PHI.md
    section 7, *Who the exception-message convention binds*).
    A message escaped before it reaches this filter is another residual: a name or date beside an
    escape can pass. :func:`~messagefoundry.store.audit_tee.emit_audit_tee` says what the audit
    tee does about that.

    **EVERY FIELD IS BOUNDED BEFORE IT IS SCANNED (BACKLOG #1576).** This filter had no ceiling at all,
    and it is the worst place in the engine not to have one: a ``logging.Filter`` is synchronous by the
    stdlib's contract, so it runs on whatever thread emitted the record — for the engine, the asyncio
    event loop — and its input is a whole rendered traceback whose length a remote peer chooses. A
    negative acknowledgment at a 16 MiB frame cap would have charged the loop the better part of a
    second per record.
    :func:`~messagefoundry.redaction.redact_untrusted` cuts each field first, at a whitespace boundary
    chosen so the bound does not strand the fragment a threshold-based pattern would then miss — see
    :data:`~messagefoundry.redaction._CUT_CHARS` for which patterns that covers and which it does
    not. Head-first is the right end for a traceback: Python renders the frames before the
    exception message, so what a bound drops is the peer-sized payload and what it keeps is the part
    an operator reads.

    **The bound reaches the filters installed after this one too, and by order rather than by
    their own code.** :class:`CredentialScrubFilter` and :class:`CredentialQueryScrubFilter` walk the
    same fields, and ``secretscrub``'s DSN-password pattern is itself superlinear over dotted text.
    They are bounded today only because this filter runs first and writes the clamped text back onto
    the record. That is a real property of :func:`_install_phi_filters`'s ORDER, not an accident — and
    it is why the order argument there is a correctness argument, not a preference.

    *Two residuals, stated rather than hidden.*

    **The RENDER is still unbounded, only the SCAN is bounded.**
    ``Formatter.formatException`` joins the exception's message into a traceback string before this
    filter can clamp anything, and that is a linear string copy no pattern-level bound reaches.
    Measured on a 16 MiB message: render 58.6 ms, clamp 0.1 ms, scan 0.9 ms — against a 255.5 ms scan
    before the bound, so the filter went from about 314 ms to about 60 ms and what remains is the
    render. Bounding it means consuming ``traceback.format_exception`` lazily and stopping at the
    window, which is a change to traceback rendering rather than to redaction, and is not in BACKLOG
    #1576.

    **A record can be clamped twice and differ between sinks.** Redaction can lengthen its input
    (``||`` becomes a ten-character placeholder), so a crafted record whose REDACTED form still
    exceeds the window is clamped again on the second handler's pass. Both sinks hold redacted text;
    the difference is length, never PHI."""

    def filter(self, record: logging.LogRecord) -> bool:
        # The realistic PHI vector is a chained exception carrying a raw body, so render the traceback
        # (chained causes included by default) before the walk, and clear exc_info UNCONDITIONALLY so
        # no formatter -- even a custom one ignoring exc_text -- can re-render the raw exception.
        #
        # THEN THE SHARED WALK, WHICH THIS FILTER WAS THE LAST TO JOIN (#1576). It hand-copied
        # `_rewrite_record`'s body, which is the shape BACKLOG #1478 records as a defect: four filters
        # with four copies, and the one field missing from one of them was invisible to a reviewer
        # comparing four `filter` methods. #1576 would have added a second thing to remember per field.
        #
        # A UnicodeError prints from its attributes in the traceback and as a message or argument
        # (vault BACKLOG #3185): its str() names the character or byte the codec failed on, which no
        # pattern can tell from prose. The tray's chain shares the step, through the same function.
        prepare_log_record(record)
        try:
            _rewrite_record(record, _redact_masking_key_blocks)
        except Exception as exc:  # noqa: BLE001 -- a log call must never raise, as in the tray's filter
            # getMessage() runs the caller's % format and its arguments' own __str__/__repr__, and
            # Handler.handle does not guard a filter. Fail closed: a fixed line, never the raw record.
            record.msg = f"[log record dropped: {type(exc).__name__} while redacting it]"
            record.args = ()
            record.exc_text = None
            record.stack_info = None
        return True


#: The label words ``secretscrub`` redacts a value under: its credential, token and key-material
#: words. A COPY, though nothing forces one: this module already imports ``secretscrub``'s
#: underscore-named ``_CREDENTIAL_QUERY_KEYS`` above, so those tuples are reachable from here too.
#: ``tests/test_logging.py``
#: holds this copy, the ``MEFOR_`` prefix and the label prefix below to their sources there, so a
#: change made there and not here goes red.
_QUERY_STOP_WORDS = (
    "password",
    "passwd",
    "passphrase",
    "pass",
    "pwd",
    "secret",
    "credential",
    "authorization",
    "bearer",
    "token",
    "session",
    "api_key",
    "api-key",
    "apikey",
    "encryption_keys_retired",
    "encryption_key",
    "private_key",
    "intake_api_key_next",
)

#: A credential label whose value starts where a query value ends (BACKLOG #3002). The label is a
#: word above, or a ``MEFOR_`` name, with an optional dotted, hyphenated or underscored prefix of
#: at most six segments, ``secretscrub``'s bound. Unlike there, the walk starts at the separator
#: and cannot restart later, so a label with a deeper dotted or hyphenated prefix is not stopped
#: for. Then an optional quote, its ":" or "=", and a QUOTE that opens its value, with optional
#: spaces around the ":" or "=". So the label's value lies outside the query value, and the label
#: is all the stop leaves behind.
#:
#: THE QUOTE IS REQUIRED, as it is for ``secretscrub``'s own stop. Without it the stop fired on a
#: label with an empty value, and a credential such as a base64 code whose tail reads ``/Pwd=``
#: printed that tail, which the query value used to hide. Measured in review, 2026-10-12.
_LABEL_WITH_ITS_VALUE_OUTSIDE = (
    r"\b(?:(?-i:MEFOR_[A-Z0-9_]+)|(?:[A-Za-z0-9]+[._-]){0,6}(?:"
    + "|".join(re.escape(word) for word in sorted(_QUERY_STOP_WORDS, key=len, reverse=True))
    + r"))\b['\"]?\s*[:=]\s*['\"]"
)

#: A query value: every character up to "&", whitespace or a quote, as before, except that it stops
#: BEFORE A SEPARATOR FOLLOWED BY SUCH A LABEL (BACKLOG #3002). Until then the value ran on through
#: ``;password=`` and ended at the quote that opened the password's value. The label went with it,
#: so ``CredentialScrubFilter`` after this filter found no label, and ``token=a;password="v w"``
#: printed "v w" on every configured sink.
#:
#: A separator is any value character a label cannot hold, so at least ";", ",", ":", "=", "|", "/"
#: and "+". Where the label's value is not quoted, as in ``token=a;password=b`` or
#: ``token=a;password=``, the value runs on and is hidden whole, as before. A single value holding
#: a bare ";" or "," is hidden whole too. The ".", "-" and "_" are label characters, so a label glued on by one of them still goes
#: with the value: ``token=a.password="v w"`` still prints "v w". That residual is #2966's and
#: #3122's, not this filter's.
#:
#: Other shapes still print the later value, at least these, and each printed the same before:
#: a braced value (``;PWD={p w}``, also #2966's); an unquoted value after a space
#: (``;password= v``); a label deeper than the prefix bound above; a ``MEFOR_`` name with any
#: prefix; a bare ``Bearer`` scheme word; a token-word label quoted before its ":" or "=", which
#: ``secretscrub`` does not read either; and a separator that is a Unicode letter or a
#: percent-encoded one, where the label has no ``\b``.
#:
#: LINEAR. The two branches take disjoint characters and are possessive. The lookahead runs only at a
#: separator. It walks at most six label segments and the label's word, so it ends at the next
#: separator. Past a quote or a space it walks one run of spaces, and then the value has ended.
_QUERY_VALUE = (
    r"(?:[A-Za-z0-9._\-]++|[^A-Za-z0-9._\-&\s\"'](?!" + _LABEL_WITH_ITS_VALUE_OUTSIDE + r"))++"
)

#: A query value that is a Python bytes literal, ``token=b"v w"``, takes ``secretscrub``'s bytes tail
#: after the ``b`` the value class takes, and writes it back masked (BACKLOG #5547). Refusing the
#: ``b`` instead would print what the value class hid.
_CREDENTIAL_QUERY_RE = re.compile(
    r"(?i)\b(" + "|".join(_CREDENTIAL_QUERY_KEYS) + r")=" + _BYTES_PROBE + _QUERY_VALUE + _KV_TAILS,
)
# Registered where secretscrub's ``_without_tails`` checks it, so a strip of this pattern that
# changes nothing, a respelled fragment, raises rather than leaving :func:`_scrub_credential_query`
# comparing a reading with itself.
_SHIPPED_TAILS[id(_CREDENTIAL_QUERY_RE)] = (_KV_TAILS, _BYTES_PROBE)


def _scrub_credential_query(text: str) -> str:
    """Replace each credential-bearing query parameter's VALUE, keeping the parameter name.

    ``CREDENTIAL_PLACEHOLDER`` rather than a second literal ``<redacted>``: one log line must not be
    able to carry two spellings of "a credential was here", and a hand-copied literal is how it
    would."""
    tailed = _CREDENTIAL_QUERY_RE.sub(_query_repl, text)
    if tailed is text or not could_take_a_tail(text):
        return tailed
    # A bytes tail masks text the credential pass after this filter reads (BACKLOG #5547), and this
    # filter has no union behind it. So the tailed value is kept only where what that pass then
    # prints is what it printed before the tails, with characters written as "x"; the comment on
    # secretscrub's _NO_LABEL_BEFORE states this control.
    before = _scrub_credential_query_without_tails(text)
    if tailed == before or _mask_only(
        scrub_credentials_without_tails(before), scrub_credentials(tailed)
    ):
        return tailed
    return before


def _scrub_credential_query_without_tails(text: str) -> str:
    """:func:`_scrub_credential_query` as it read before the masked tails (BACKLOG #5547)."""
    return _without_tails(_CREDENTIAL_QUERY_RE).sub(_query_repl, text)


def _query_repl(m: re.Match[str]) -> str:
    return f"{m.group(1)}={CREDENTIAL_PLACEHOLDER}{_braced_tail(m)}"


def _redact_masking_key_blocks(text: str) -> str:
    """:func:`~messagefoundry.redaction.redact_untrusted` with the PRIVATE KEY block mask between
    its clamp and its scan (BACKLOG #5550). The mask runs before the PHI pass because that pass reads
    a block's markers as a name run and rewrites them, so no pass after it could find the block;
    after the clamp, so it scans no more than the PHI pass does (BACKLOG #1576).
    :func:`~messagefoundry.secretscrub.mask_private_key_blocks_then` keeps the PHI pass's reading of
    the unmasked text wherever, read through the credential passes the chain runs next
    (:func:`_credential_passes`), the masked one differs from it at anything but an "x". The
    comparison holds only as read through those passes, so a caller that does not run them after
    compares through the PHI pass alone, as :class:`JsonFormatter`'s ``exc_info`` branch does."""
    return mask_private_key_blocks_then(clamp_untrusted(text), redact, _credential_passes)


def _credential_passes(text: str) -> str:
    """The credential passes the chain runs after the PHI pass, which the key-block comparison
    reads through: a masked body line can take away a label they read."""
    return scrub_credentials(_scrub_credential_query(text))


def _shipped_filters() -> tuple[logging.Filter, ...]:
    """The ``logging.Filter`` objects :func:`_install_phi_filters` puts on a shipped handler, built
    by that function, so the reading :func:`redact_log_value` takes follows the text rewrites those
    objects make to a record (BACKLOG #3770). It would not model, at least, a filter that is not a
    ``logging.Filter`` instance, which this drops, or a filter's return value (a veto or a
    replacement record), which :func:`_settled_reading` ignores."""
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    return tuple(f for f in handler.filters if isinstance(f, logging.Filter))


#: The most handler passes :func:`_settled_reading` runs before it gives up on a line that is still
#: changing (BACKLOG #3770); one that is still changing is read as unreadable rather than as any one
#: pass's output. The cap is the only bound on the passes: the count has no limit of its own, and a
#: run of quotes can add a pass per quote (review round-c0b0d12d measured a 59-character path that
#: changed on 13 passes, which logs the placeholder). Review round-5454441c measured, over 6,000
#: seeded paths of quote and label pieces, at most 8 passes that changed the line. A line stops at
#: the first pass that changes nothing.
_SHIPPED_READING_MAX_PASSES = 12

#: The longest text :func:`redact_log_value` reads through the filters; it reads longer text as
#: unreadable, so :func:`redacted_log_field` logs :data:`UNREADABLE_LOG_VALUE` (BACKLOG #3770).
#: This bounds the work on the caller's thread: one field can run several readings, each of up to
#: :data:`_SHIPPED_READING_MAX_PASSES` passes of the whole chain and as many again for the tab
#: round. Review round-c0b0d12d measured one past-cap field near this bound at about 76 ms, against
#: about 10 ms for main's three-handler line, on a loaded box. Blanking is safe because the
#: placeholder carries none of the text. Never cut the text to the field bound before reading it
#: instead: a quote that closes past the cut decides what the logged head hides. The value is set
#: above the 5,000-character path ``tests/test_admin_new_ip.py`` pins as logging a cut form.
LOG_FIELD_READ_MAX = 8192


def _settled_reading(text: str, filters: tuple[logging.Filter, ...]) -> str | None:
    """What a shipped handler writes for a record whose message is ``text`` once further handlers
    change it no more, or ``None`` when it is still changing after
    :data:`_SHIPPED_READING_MAX_PASSES` passes (BACKLOG #3770). Each handler runs the whole chain
    over the one shared record, as on a configured logger, so the Nth sink writes what N passes
    leave; a reading taken at a fixed count would hide less than a logger with more handlers, and
    :func:`configure_logging` installs up to three. The settled line is what every later pass
    leaves, so it does not depend on the handler count."""
    record = logging.LogRecord(__name__, logging.WARNING, __file__, 0, "%s", (text,), None)
    # The filters keep no state, so a first pass that leaves the text as it was already settles.
    previous = text
    for _ in range(_SHIPPED_READING_MAX_PASSES):
        for log_filter in filters:
            log_filter.filter(record)
        out = record.getMessage()
        if out == previous:
            return out
        previous = out
    return None


def _shipped_reading(line: str) -> str | None:
    """``line`` as :func:`_settled_reading` reads it, then, when that holds a tab, read again with
    each tab written as a space: a tab, which the control-character escape keeps, makes the
    encoded-HL7-run pass of :func:`messagefoundry.redaction.redact` (its
    ``_HL7_ENCODED_FIELD_RUN`` substitution) read the text as not printable and skip it; its other
    passes still run (BACKLOG #3770). ``None`` when either reading did not settle."""
    filters = _shipped_filters()
    out = _settled_reading(line, filters)
    if out is not None and "\t" in out:
        out = _settled_reading(out.replace("\t", " "), filters)
    return out


#: The most handlers :func:`configure_logging` installs: stdout, the file and the forwarder.
SHIPPED_HANDLER_COUNT = 3


def sink_readings(text: str, *, sinks: int = SHIPPED_HANDLER_COUNT) -> list[str]:
    """the Nth item is what N passes of the installed filters leave, since each handler runs the
    whole chain over the one shared record, as :func:`_settled_reading` models. For a
    caller that must hide what those passes would hide on every sink, not just the first, as the
    audit tee's field scrub does (BACKLOG #3045, #5649)."""
    filters = _shipped_filters()
    record = logging.LogRecord(__name__, logging.WARNING, __file__, 0, "%s", (text,), None)
    readings = []
    for _ in range(sinks):
        for log_filter in filters:
            log_filter.filter(record)
        readings.append(record.getMessage())
    return readings


def redact_log_value(text: str, *, before: str = "", after: str = "") -> str | None:
    """``text`` as :func:`_shipped_reading` reads it in the line ``before`` + ``text`` + ``after``,
    or ``None`` when that line's context did not survive, the reading did not settle within
    :data:`_SHIPPED_READING_MAX_PASSES` passes, or ``text`` is longer than
    :data:`LOG_FIELD_READ_MAX`, which is not read (BACKLOG #3770). It takes no ``checks``, so a
    caller does not call it directly for a logged field: it calls :func:`redacted_log_field`.

    The field's own escape hides its text from every handler, so this value is meant to carry what
    the handlers would have hidden in that line. The filters are the ones
    :func:`_install_phi_filters` installs, not a copy, and the context is kept because some passes
    read past a value.

    The value is what lies between ``before`` and ``after``, each found exactly at its end of the
    result. When a pass rewrote either, the boundary is unknown, so this returns ``None`` rather
    than a value that may carry the context's text; a caller logs a fixed placeholder then. A
    control logs as its escape spelling and a tab as a space, so the value no longer tells either
    from that text."""
    if len(text) > LOG_FIELD_READ_MAX:
        return None
    out = _shipped_reading(before + text + after)
    if out is None or len(out) < len(before) + len(after):
        return None
    if not (out.startswith(before) and out.endswith(after)):
        return None
    return out[len(before) : len(out) - len(after)]


#: What :func:`redacted_log_field` logs when its value cannot be read apart from its context,
#: escaped and bounded like any value, so it logs as ``"unreadable-redacted"`` at every limit of
#: 19 or more; a limit of 16 to 18 gives a cut form, its first 0 to 2 characters and a checksum,
#: and a limit under 16 gives ``"unloggable-ValueError"``. Spelled apart from the two
#: placeholders, so it does not read as a credential or PHI redaction. The escape keeping a
#: character does not stop a filter reading it, so what keeps this spelling whole is only that the
#: shipped handlers leave it unchanged, which ``tests/test_admin_new_ip.py`` checks through two of
#: them: a second handler that changes nothing leaves the line the same for every later one. A
#: respelling needs that check again.
UNREADABLE_LOG_VALUE = "unreadable-redacted"


def redacted_log_field(
    text: str,
    limit: int,
    *,
    before: str,
    after: str = "",
    checks: tuple[tuple[str, str], ...],
) -> str:
    """``text`` as one ``key="value"`` field value of a log line (BACKLOG #3770): ``text`` as
    :func:`redact_log_value` reads it in the line ``before`` + ``text`` + ``after``, escaped and
    bounded by :func:`~messagefoundry.controlchars.log_field_token`; or
    :data:`UNREADABLE_LOG_VALUE`, escaped and bounded by ``limit``; or ``unloggable-`` and an
    exception type when a reading or the bound raises, since a log argument must never raise. A
    ``checks`` pair is read only to compare with, never logged, so its text never reaches the field.
    The placeholders the passes write are kept as they are, not escaped, so a search for
    ``<redacted>`` or ``[redacted]`` finds a value they wrote unless the bound cuts it off; a search
    for redactions also needs :data:`UNREADABLE_LOG_VALUE`, which a limit under 19 cuts, and the
    ``unloggable-`` spelling. Its hides-no-less-than-main tests cover only the call in
    :func:`messagefoundry.auth.service._new_ip_path_field`, and no rule for what to pass in
    ``before``, ``after`` and ``checks`` is stated beyond this one, which is necessary and not
    enough: text from a request, a message, configuration or another field never goes in ``before``
    or ``after``. What a caller passes there decides what the field hides, and empty or wrongly
    spelled context can leave readable what the shipped filters would redact in the full line. A new
    caller adds its own hides-no-less-than-main test, as tests/test_admin_new_ip.py does, before it
    ships. Two checks back this up in code (BACKLOG #3770): ``before`` and ``checks`` have no
    default, so a caller states both, an empty one included; and
    ``tests/test_redacted_log_field_census.py`` pins the references to this function,
    :func:`redact_log_value` and :func:`~messagefoundry.controlchars.log_field_token` that its walk
    of the shipped packages finds by name, fails on a new one or on a ``before`` or ``after`` that
    is not a literal or a module constant bound once, and names for each pinned caller a test
    module with a test that calls it. That test's docstring lists at least what the walk misses.

    The reading is the one every later shipped handler leaves, not a fixed number of handler
    passes, so the field hides what the last sink of a logger with any number of handlers would
    have hidden; :func:`_settled_reading` gives up after a fixed number of passes, and a line still
    changing then reads as unreadable.

    Apart from a bound under 16, which gives ``unloggable-ValueError``, and a bound of 16 to 18,
    which gives the cut form :data:`UNREADABLE_LOG_VALUE` states where that value is due, the field
    is :data:`UNREADABLE_LOG_VALUE` at least when ``text`` is longer than
    :data:`LOG_FIELD_READ_MAX`, when the reading of ``before`` + ``text`` + ``after`` does not keep
    ``before`` and ``after`` whole at its ends, or when, for a
    ``(head, tail)`` of ``checks``, the reading of ``head`` + ``text`` + ``tail`` does not read as
    ``head``, the value, and the tail either as it was or as written alone; or when a reading
    does not settle. This rule is stated here once for callers to link to.

    For example (measured, each pinned in ``tests/test_admin_new_ip.py`` through the new-address
    path field, whose check puts ``seen_ip=`` and the seen address after the path):

    - a percent-encoded HL7 run, as ``/api/x a%7Cb%7Cc``, with a seen address that turns a pass
      off for the whole line, as ``code=SECRETVALUE`` or ``10.0.0.1`` and a no-break space;
    - a path ending in a credential label followed by ``:`` or ``=``, as ``/x/password:`` or
      ``/x/password=``, or in the Bearer word, as ``/api/auth/bearer``;
    - a path holding a no-break space or a credential shape, as ``/x code=SECRETVALUE``, with a
      seen address holding an encoded HL7 run and a tab, as ``a%7Cb%7Cc``, a tab and ``x``;
    - a path holding a credential matrix parameter, as ``/x;password=abc``, ``;token=``,
      ``;secret=``, ``;id_token=`` or ``;access_token=``: the repeat line logs the label and the
      placeholder, and the past-cap line logs :data:`UNREADABLE_LOG_VALUE` with ``10.0.0.1``,
      ``2001:DB8:0:0:0:0:0:1`` and the hostile seen texts the tests name. Not with every seen
      text: with ``||`` or ``a^b^c`` that line logs what the repeat line logs, the value still
      replaced by the placeholder."""
    try:
        value = redact_log_value(text, before=before, after=after)
        if value is None or not all(_reads_as(value, head, text, tail) for head, tail in checks):
            return log_field_token(UNREADABLE_LOG_VALUE, limit)
        return log_field_token(value, limit, literals=(CREDENTIAL_PLACEHOLDER, PHI_PLACEHOLDER))
    except Exception as exc:  # noqa: BLE001 -- a log argument must never raise
        name = type(exc).__name__
        # Reported by type only, since the message and traceback may carry the value, and once per
        # type, since a replayed request reaches this on every call.
        if name not in _UNLOGGABLE_REPORTED:
            _UNLOGGABLE_REPORTED.add(name)
            logging.getLogger(__name__).error(
                "a log field could not be redacted (%s); it logs as a placeholder", name
            )
        # No space or ":": a type name is an identifier, so this holds nothing that ends a field.
        return f'"unloggable-{name}"'


def _reads_as(value: str, head: str, text: str, tail: str) -> bool:
    """Whether the line ``head`` + ``text`` + ``tail`` reads with ``value`` unchanged where ``text``
    stood, then ``tail`` as it was or as the passes write it alone (BACKLOG #3770). The tail is read
    alone only when the line is not exactly ``head``, ``value`` and ``tail``. A reading that did not
    settle matches nothing."""
    line = _shipped_reading(head + text + tail)
    if line is None:
        return False
    if line == head + value + tail:
        return True
    alone = _shipped_reading(tail)
    return alone is not None and line == head + value + alone


#: The exception types :func:`redacted_log_field` has reported, so each is reported once.
_UNLOGGABLE_REPORTED: set[str] = set()


class CredentialQueryScrubFilter(logging.Filter):
    """Redact credential-bearing **query parameters** from each emitted record (ADR 0142 AC-10),
    passing over the audit tee's finished line, as :class:`RedactionFilter` says.

    The motivating case is uvicorn's access log: ``GET /ui/oidc/callback?code=…&state=…`` is emitted at
    INFO by ``uvicorn.access``, which :func:`configure_logging` deliberately routes to the same stdout
    handler NSSM captures to disk and the off-box forwarder ships to a SIEM. AC-10 says the engine
    SHALL NOT log the authorization ``code``; a live (if short-lived, PKCE-bound) credential landing in
    a shipped log file is exactly what that forbids.

    Installed as a **handler filter**, like :class:`RedactionFilter`, so it covers current *and future*
    call sites by construction rather than depending on each one remembering to pre-scrub. The
    parameter NAME is kept so a log stays diagnosable — only the value is replaced.

    It reached ONLY the rendered message until BACKLOG #1478, so an authorization ``code`` inside an
    exception traceback was scrubbed by nothing. That was not a decision — it was a hand-copied record
    walk missing one field, which is why the walk is now :func:`_rewrite_record` and shared.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        _rewrite_record(record, _scrub_credential_query)
        return True


class CredentialScrubFilter(logging.Filter):
    """Redact credential VALUES from each emitted record -- the rendered **message**, the formatted
    **exception traceback**, and ``stack_info`` -- via
    :func:`~messagefoundry.secretscrub.scrub_credentials` (BACKLOG #1478). It passes over the
    message of the audit tee's finished line, as :class:`RedactionFilter` says.

    THE GAP THIS CLOSES. Before it, the three filters :func:`_install_phi_filters` installed carried no
    credential vocabulary between them: seven engine credential shapes passed all three verbatim, with
    the OIDC ``code``/``state`` control scrubbing in the same run.
    ``tests/test_logging_credential_scrub.py`` holds that measurement and the fixtures it was taken
    with; :mod:`messagefoundry.secretscrub` holds the vocabulary and the boundary against
    :class:`CredentialQueryScrubFilter`, which is scoped to a URL query string and stays separate.

    ORDER. Installed **after** :class:`RedactionFilter` and **before**
    :class:`ControlCharScrubFilter`. After, because ``RedactionFilter`` is what renders ``exc_info``
    into ``exc_text`` and clears it -- running first would leave the realistic vector, a connection
    error whose traceback carries a DSN, entirely uncovered. Before, because ``ControlCharScrubFilter``
    must stay last (its own docstring says so)."""

    def filter(self, record: logging.LogRecord) -> bool:
        _rewrite_record(record, scrub_credentials)
        return True


class BinaryCarriageScrubFilter(logging.Filter):
    """Replace an ``mfb64:v1:`` binary-carriage body in each emitted record -- message, exception
    traceback and ``stack_info`` -- via :func:`~messagefoundry.redaction.redact_binary_carriage`
    (BACKLOG #5378). It passes over the message of the audit tee's finished line, as
    :class:`RedactionFilter` says.

    ORDER. Installed **after** :class:`CredentialScrubFilter`, the last label pass, and **before**
    :class:`ControlCharScrubFilter`, which must stay last. After, because ``/``, ``+`` and ``=`` are
    base64 characters: a carriage pass run earlier took a label joined to the run and left its value
    for no pass to find. :data:`~messagefoundry.redaction._BINARY_CARRIAGE` states the rest."""

    def filter(self, record: logging.LogRecord) -> bool:
        _rewrite_record(record, redact_binary_carriage)
        return True


class JsonFormatter(_SafeExcFormatter):
    """Render each record as a single line of JSON — one object per line — for a log shipper / SIEM
    (sec-offbox-log).

    PHI redaction + control-char scrubbing run upstream as **handler filters** (see
    :func:`configure_logging`), so by the time ``format`` runs ``record.getMessage()`` and
    ``record.exc_text`` are already redacted; ``json.dumps`` additionally escapes any residual C0
    control, so a record cannot put a raw newline into the one-object-per-line framing (ASVS 16.4.1).
    UTC ``Z`` timestamps match the text formatter (16.2.2). The exception/stack fields are populated
    **and already redacted** by :class:`RedactionFilter` (which clears ``exc_info`` after rendering),
    so they are emitted from ``exc_text``/``stack_info`` without re-rendering the raw exception.

    **A handler with this formatter and no filters is not safe** (BACKLOG #2976 item 3). Under
    ``ensure_ascii=False``, ``json.dumps`` escapes the C0 controls and nothing else in the log
    alphabet. It writes the rest raw: at least DEL, the C1 controls, the format characters such as a
    bidirectional override, U+2028 and U+2029, a lone surrogate, and the private-use and unassigned
    code points (vault BACKLOG #2815). Such a handler also leaves the message, its arguments and
    ``stack_info`` unredacted, and scrubs no credential anywhere, except that the ``exc_info``
    branch below can mask the body of a PRIVATE KEY block in the traceback it renders, where the
    masked reading passes that branch's comparison; where it does not, the body prints whole
    (BACKLOG #5550). That branch is the only
    PHI redaction on it, and it runs only when no earlier formatter on the same record has already
    cached a raw traceback in ``exc_text``. Every handler :func:`configure_logging` builds
    carries the filters, so none of this reaches a configured sink. Use this formatter only on a
    handler that carries the same filters.

    The limit is kept on purpose, by a Manager ruling on BACKLOG #2976 item 3. Escaping alone would
    still leave the message unredacted, so it would not make such a handler safe. Any escape added
    here must also keep the JSON-valid spelling the audit tee's document relies on (vault BACKLOG
    #3012, #3032). ``tests/test_logging.py`` pins this paragraph and the raw characters together."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            # UTC ``Z`` timestamp, byte-for-byte parity with the text formatter (gmtime + _DATE_FORMAT).
            "time": time.strftime(_DATE_FORMAT, time.gmtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_text:
            payload["exception"] = record.exc_text
        elif record.exc_info:
            # Defensive: RedactionFilter normally pre-renders + redacts exc_text and clears exc_info,
            # so this branch is dead on the configured handlers. On a filter-less handler it redacts
            # the rendered traceback, the likeliest PHI carrier, unless an earlier formatter already
            # cached it raw in exc_text. It does not make that handler safe; the class docstring
            # lists what still passes.
            # Bounded for the same reason and on the same terms as the filter's own call (#1576): a
            # filter-less handler is exactly the one with nothing upstream to have clamped it already.
            # The key-block mask is compared through the PHI pass alone: no credential pass runs
            # after this branch, so its output is the PHI pass's reading of the clamped traceback,
            # or that reading with characters written as "x" (BACKLOG #5550).
            payload["exception"] = mask_private_key_blocks_then(
                clamp_untrusted(self.formatException(record.exc_info)), redact
            )
        if record.stack_info:
            payload["stack"] = record.stack_info
        return json.dumps(payload, ensure_ascii=False)


@dataclass(frozen=True)
class SyslogForward:
    """Off-box syslog forwarding target (sec-offbox-log). A value object carrying no ``config.settings``
    import: that module imports ``LOG_LEVELS`` from here, so the dependency must not go the other way.
    (``config.tls_policy`` is fine and is already imported above — it is a stdlib-only leaf that imports
    nothing from ``messagefoundry``, so it cannot close that cycle. This docstring used to say
    "free of a config import", which over-stated the rule and is corrected here rather than worked
    around.) ``protocol`` is ``"udp"`` (RFC 5426; fire-and-forget), ``"tcp"`` (RFC 6587),
    or ``"tls"`` (RFC 5425; ssl-wrapped TCP — ADR 0080); a down collector is tolerated for the
    connection-oriented protocols (see :func:`configure_logging`). ``fmt`` is ``"json"`` or ``"text"``
    and is independent of the stdout format. The ``tls_*`` fields apply only when ``protocol == "tls"``:
    ``tls_ca_file`` is the PEM trust anchor (only that CA is trusted; system roots are not loaded),
    ``tls_verify`` toggles certificate + hostname verification (default on), ``tls_client_cert`` is
    an optional PEM cert+key chain for mutual TLS, and ``tls_crl_file`` (BACKLOG #299) is an optional
    CRL that turns on leaf revocation checking against the collector's certificate.

    ``hop_posture`` (BACKLOG #1498, ADR 0173 §4.3) is the derived instance posture, threaded in by
    ``serve`` so the revocation guard in :func:`_build_tls_context` can key on it. This handler is built
    outside the connectors' ``active_hop_posture`` construction scope, so the posture cannot be read
    ambiently here and must arrive explicitly — the same reason ``auth/ldap.py`` takes one. ``None`` (a
    direct test construction, or any caller that resolves no posture) leaves the guard a no-op, which is
    the shipped ``posture is None`` semantics of every other hop guard rather than a new relaxation."""

    host: str
    port: int = 514
    protocol: str = "udp"
    fmt: str = "json"
    tls_ca_file: str | None = None
    tls_verify: bool = True
    tls_client_cert: str | None = None
    tls_crl_file: str | None = None
    hop_posture: HopPosture | None = None
    #: The on-disk spool behind the hand-off queue (BACKLOG #1966): its directory, and its cap in bytes.
    #: ``None`` or a cap of ``0`` leaves the forwarder spool-less, which is the pre-#1966 behaviour.
    #: :mod:`messagefoundry.log_spool` states the format, rotation, replay order and PHI disposition.
    spool_dir: str | None = None
    spool_max_bytes: int = 0


#: Socket timeout (seconds) pinned on a **TCP** off-box forwarder.
#:
#: The send now runs on the forwarder's own listener thread (:class:`_ForwardQueueHandler`), never on
#: the thread that logged the record, so this timeout no longer stands between a stalled collector and
#: the engine's event loop — the queue does. It still bounds two things that would otherwise be
#: unbounded. **The drain:** an unbounded blocking ``sendall`` to a stalled-but-connected collector
#: (TCP back-pressure / a wedged SIEM) would park the listener for good, so the hand-off queue would
#: fill and the engine would drop records it could otherwise have shipped. **Shutdown:**
#: :meth:`_ForwardQueueListener.stop_within` waits out at most one in-flight send, and an unbounded one
#: would hold process exit open.
#:
#: On the timeout ``SysLogHandler.emit`` raises ``socket.timeout`` and routes it to ``handleError``,
#: which loses that record and drops the socket so the next one reconnects (see
#: :meth:`_TimeoutSysLogHandler.handleError`). UDP is connectionless (fire-and-forget) and needs no
#: timeout. Off-box forwarding is best-effort by design; a collector that never drains is a collector
#: that loses records, and the drop is reported rather than silent.
_FORWARD_TCP_TIMEOUT = 5.0

#: Depth of the hand-off queue between the engine's threads and the forwarder's listener thread.
#: Bounded on purpose: unbounded, a long collector outage becomes unbounded memory growth, which is a
#: worse failure than losing log lines. Sized an order of magnitude above
#: ``pipeline.alert_sinks._MAX_QUEUE`` because that queue carries rare operator alerts while this one
#: carries ordinary log traffic — at a few hundred bytes of rendered text per record this holds single-
#: digit megabytes at full depth.
#:
#: **The count-and-log invariant (CLAUDE.md §2) is not in play here.** That invariant governs received
#: *messages*, which are persisted before the ACK and never accepted-and-dropped. A log record is not a
#: message. Dropping one under back-pressure is a legitimate choice for this queue in a way that
#: dropping a message never is — provided the drop is **reported**, which
#: :meth:`_ForwardQueueHandler.enqueue` is what makes true.
#:
#: This is the depth of the GENERAL lane only. Audit tee lines have their own lane, sized by
#: :data:`_FORWARD_AUDIT_QUEUE_MAXSIZE`; :class:`_ForwardLanes` says why.
_FORWARD_QUEUE_MAXSIZE = 10_000

#: Depth of the audit lane of the hand-off queue (vault BACKLOG #2612). Only records on
#: :data:`AUDIT_LOGGER_NAME` use it, so only audit traffic can fill it.
_FORWARD_AUDIT_QUEUE_MAXSIZE = 10_000

#: The most audit lines :class:`_ForwardLanes` sends in a row while a general record waits.
_FORWARD_AUDIT_BURST = 4

#: The logger the off-box audit tee writes to (:mod:`messagefoundry.store.audit_tee`). Defined here
#: because the forwarder routes on it, and that module already imports this one.
AUDIT_LOGGER_NAME = "messagefoundry.audit"

#: Seconds :meth:`_ForwardQueueHandler.close` gives the listener to drain what is already queued before
#: it starts discarding the remainder. Shutdown must not hang on a wedged collector one send at a time.
_FORWARD_DRAIN_TIMEOUT = 5.0

#: Minimum seconds between two "records were dropped" warnings. The drop report is **itself a log
#: record**, so one per drop would be self-amplifying during the exact outage it reports on. This is
#: the one place this queue must not behave like ``alert_sinks._BackgroundDispatcher``, which warns per
#: dropped item because an alert is a rare, operator-facing event rather than log traffic.
_FORWARD_DROP_REPORT_INTERVAL = 60.0

#: How many queued records :meth:`_ForwardQueueListener.enqueue_sentinel` will discard to make room for
#: the stop sentinel before giving up and letting the bounded join report the thread instead.
_SENTINEL_PUT_ATTEMPTS = 100

#: With a spool, the first wait before retrying a collector that refused a send, in seconds. It
#: doubles on each further failure up to :data:`_SPOOL_RETRY_MAX`. While waiting, records go to the
#: spool without touching the network, which is the backoff BACKLOG #1199 recorded as missing.
_SPOOL_RETRY_MIN = 1.0
_SPOOL_RETRY_MAX = 60.0

#: How long the listener waits on an empty queue before it tries the spool again, in seconds. Without
#: it a spooled backlog would wait for the next live record to be retried.
_SPOOL_POLL = 1.0

#: The most spooled entries one replay pass sends before the listener goes back to the queue. A long
#: backlog must not keep live records waiting until the queue fills; they are spooled behind it
#: instead, which keeps the order.
_SPOOL_REPLAY_BATCH = 500

#: The least time, in seconds, from a UDP forwarder's socket being built to its rebuild after a
#: failed send (BACKLOG #5923). A rebuild clears a socket that went bad; the interval keeps an
#: outage from costing a new socket per record.
_UDP_SOCKET_REBUILD_SECONDS = 30.0


def is_permanent_connect_error(exc: BaseException) -> bool:
    """Whether a connect failure will not fix itself by waiting (BACKLOG #1966).

    A collector certificate that fails verification, or a host name that does not resolve, is a
    configuration fault. Deferring it as "not reachable yet" would fill the spool while telling the
    operator to wait, so both are reported as permanent at ERROR instead.

    Two look-alikes stay TRANSIENT and are deferred to the spool: a lookup that failed for a
    temporary reason (``EAI_AGAIN``, a DNS server down), and a certificate that is "not yet valid",
    which is what a host whose clock has not synced at boot sees. Only "no such name" and a real
    verification failure are permanent."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return getattr(exc, "verify_code", None) != _X509_V_ERR_CERT_NOT_YET_VALID
    if isinstance(exc, socket.gaierror):
        return exc.errno in _EAI_NO_SUCH_NAME
    return False


#: OpenSSL's X509_V_ERR_CERT_NOT_YET_VALID: a clock problem on this host, not a bad certificate.
_X509_V_ERR_CERT_NOT_YET_VALID = 9

#: ``getaddrinfo`` codes meaning the name does not exist: POSIX EAI_NONAME, and Windows
#: WSAHOST_NOT_FOUND (11001), which is how a missing name surfaces there. EAI_AGAIN is not here.
#: Nor are the "no address record" codes, Linux EAI_NODATA (-5) and Windows WSANO_DATA (11004),
#: although a misconfigured name can return them (BACKLOG #4063): glibc also returns EAI_NODATA
#: when one of its A and AAAA queries timed out, and Windows returns 11004 on a host whose network
#: is not up yet, so either can be a boot-time state that waiting fixes. Read as permanent, they
#: would cost the forwarder for the process life even with a spool behind it (BACKLOG #1966).
#: ``socket.EAI_NODATA`` is no help on Windows: there it is an alias of EAI_NONAME (11001).
_EAI_NO_SUCH_NAME = frozenset(
    code for code in (getattr(socket, "EAI_NONAME", None), 11001) if code is not None
)


class _TimeoutSysLogHandler(logging.handlers.SysLogHandler):
    """:class:`~logging.handlers.SysLogHandler` that pins a socket timeout on its socket — including on
    any reconnect inside ``emit`` — so a runtime send to a stalled TCP collector can't park the calling
    thread indefinitely. That thread is the forwarder's listener thread (:class:`_ForwardQueueHandler`);
    :data:`_FORWARD_TCP_TIMEOUT` says what the bound still buys once the send is off the event loop.

    It also makes ``emit``'s reconnect branch reachable — see :meth:`handleError` — and frames a
    stream send by octet counting (:meth:`emit`). Every forwarder arm is this class or its TLS
    subclass, UDP included, so the listener reads every arm's send errors (BACKLOG #5923)."""

    #: ANNOTATION ONLY (no value), so nothing is created at runtime and the base class's own attribute
    #: is inherited untouched. ``SysLogHandler.socket`` is set at runtime and is absent from typeshed,
    #: so without this line the checker infers the attribute's type from the first assignment it finds
    #: in this class — ``None`` in :meth:`handleError` — and then rejects the ``SSLSocket`` the TLS
    #: subclass legitimately assigns. ``Any`` states the runtime truth instead of encoding one arm.
    socket: Any

    #: Set by :meth:`handleError` when a send failed on a network error, and cleared by the spooling
    #: listener before each send. ``SysLogHandler.emit`` swallows the error, so this is the only way
    #: the listener learns that a record did not leave (BACKLOG #1966).
    send_failed: bool = False
    #: Set by :meth:`handleError` for a send error that is NOT a network error (a formatting bug,
    #: say). The listener never counts such a record as sent (BACKLOG #1966).
    send_error: bool = False
    #: The last failed send's exception type and errno, set by :meth:`handleError` for the
    #: listener's report (BACKLOG #5923). Never the exception's text, which for a formatting error
    #: can quote the record, and never a record field.
    send_error_cause: str = ""
    #: The connect error a ``defer_connect`` handler absorbed at construction, or ``None``.
    startup_error: OSError | None = None
    #: When :meth:`createSocket` last ran, on the monotonic clock: a UDP socket is rebuilt after a
    #: failed send only once :data:`_UDP_SOCKET_REBUILD_SECONDS` have passed since.
    _socket_built_at: float = 0.0
    #: True while ``SysLogHandler.__init__`` runs, when :meth:`createSocket` does nothing; the
    #: constructor connects once after it returns (BACKLOG #4063).
    _constructing: bool = False

    def __init__(
        self,
        *args: Any,
        timeout: float | None = None,
        defer_connect: bool = False,
        **kwargs: Any,
    ) -> None:
        self._sock_timeout = timeout
        # Forward the timeout to the stdlib ctor as well (BACKLOG #350). SysLogHandler.createSocket
        # applies `self.timeout` via settimeout() *before* sock.connect(), so this is the only thing
        # that bounds the STARTUP connect; our own settimeout in createSocket runs after connect has
        # already returned and can bound nothing but later sends/reconnects. Without this the startup
        # connect fell back to the OS default — on a collector host that DROPS rather than refuses,
        # that stalls engine start, contradicting this class's own "can't block the calling thread"
        # contract and _build_syslog_handler's docstring.
        # Routed through kwargs rather than passed explicitly: `timeout` is also SysLogHandler's 4th
        # POSITIONAL parameter, so `super().__init__(*args, timeout=...)` is a possible double-bind
        # that mypy rejects outright. Every construction site here is keyword-only, so this is
        # equivalent at runtime and honest to the checker.
        kwargs["timeout"] = timeout
        # BACKLOG #4063: SysLogHandler.__init__ calls createSocket() (3.11+), and from CPython
        # 3.14.9 it swallows a lookup error there, leaving `socket` None, so a collector name that
        # does not resolve would read as a forwarder that started. createSocket does nothing while
        # the stdlib constructor runs, and the connect runs once after it, outside any swallow, on
        # every CPython: one lookup, whose error is the one raised and classified. The tests in
        # tests/test_log_spool.py that simulate the 3.14.9 constructor run on any interpreter.
        # The `socket` check matters only where a test replaced createSocket, so it ran in there.
        self._constructing = True
        try:
            try:
                super().__init__(*args, **kwargs)
            finally:
                self._constructing = False
            if getattr(self, "socket", None) is None:
                self.createSocket()
        except OSError as exc:
            # BACKLOG #1966: with a spool behind it, a collector that is down at start must not cost
            # the process its forwarder for good. SysLogHandler.__init__ has set every attribute,
            # and a failed connect leaves `socket` None, so the handler is whole: the first send
            # retries the connect, fails, and the listener spools.
            if not defer_connect or is_permanent_connect_error(exc):
                self.close()  # deregisters the half-built handler; its socket is already None
                raise
            self.startup_error = exc

    def createSocket(self) -> None:
        if self._constructing:
            return  # the constructor connects once the stdlib's own __init__ has returned
        self._socket_built_at = time.monotonic()
        super().createSocket()
        # SysLogHandler.socket is set at runtime (not in typeshed); getattr keeps this mypy-clean
        # across typeshed versions without a fragile per-version type: ignore.
        sock = getattr(self, "socket", None)
        if self._sock_timeout is not None and sock is not None:
            sock.settimeout(self._sock_timeout)

    def emit(self, record: logging.LogRecord) -> None:
        """Send ``record`` as ``<PRI>`` plus the formatted line in UTF-8, framed for the transport.

        A stream send is octet-counted and a datagram is not (BACKLOG #5924); the framing, and the
        collectors it does not fit, are stated once, in ``docs/CONFIGURATION.md``, ``[logging]``,
        ``forward_protocol``. The stdlib handler sent a stream record NUL-terminated with no length.

        Otherwise this is the stdlib ``emit`` for a **network address**: the same priority, the same
        encoding, the same lazy reconnect, and every failure routed to :meth:`handleError`. The
        stdlib's Unix-socket branch is left out, because every forwarder arm is built with a
        ``(host, port)`` address; do not build this class with a socket path."""
        try:
            msg = self.format(record)
            if self.ident:
                msg = self.ident + msg
            pri = self.encodePriority(self.facility, self.mapPriority(record.levelname))
            payload = b"<%d>" % pri + msg.encode("utf-8")
            if not self.socket:
                self.createSocket()
            if self.socktype == socket.SOCK_DGRAM:
                if self.append_nul:
                    payload += b"\x00"
                self.socket.sendto(payload, self.address)
            else:
                self.socket.sendall(b"%d %b" % (len(payload), payload))
        except Exception:
            self.handleError(record)

    def handleError(self, record: logging.LogRecord) -> None:
        """Drop a stream socket after a network error, so the **next** record reconnects (BACKLOG
        #1199); a UDP socket only on the age and error terms the comment in the body gives.

        ``SysLogHandler.emit`` reconnects only under ``if not self.socket``, and it never clears
        ``self.socket`` when a send fails. On the shipped handler a stream forwarder that broke
        mid-run would therefore stay broken for the life of the process, and silently: ``emit``
        swallows the error through this method. Clearing the socket here is the whole of what turns
        that dead branch back into a reconnect loop.

        **Only an ``OSError`` resets it.** ``handleError`` also fires for a formatting error, which is
        not the socket's fault; reconnecting on one would buy nothing and would hide the real bug.

        Without a spool, a collector that is down costs one bounded connect attempt per record, paid
        on the listener thread; the bounded queue fills and :meth:`_ForwardQueueHandler.enqueue`
        reports the drops. With a spool (BACKLOG #1966, ADR 0200) this also sets :attr:`send_failed`,
        and the listener backs off and keeps the record on disk instead of losing it.

        **A datagram too large to send** (``EMSGSIZE`` on a datagram socket, never from a
        ``socket.gaierror``) sets :attr:`send_error`, never :attr:`send_failed` (BACKLOG #5923). A
        retry resends the same record as the same datagram, so read as a network failure it would
        hold every later spooled entry behind it for as long as the size limit that refused it
        stands. It is the only ``OSError`` read that way; why every other one, ``EACCES``
        included, stays a failed send is ADR 0200 Amendment B. On a stream arm an ``EMSGSIZE``
        keeps the reconnect path, since a ``sendall`` that raised may have written part of a frame.

        **It never calls the stdlib** ``handleError`` (BACKLOG #5923), which writes a traceback, the
        call stack and the record's message and arguments to stderr on every failed send, outside
        every log control, unless the process-wide ``logging.raiseExceptions`` is off. It logs
        nothing itself, since it runs under this handler's lock, mid-send. It leaves
        :attr:`send_error_cause` for :meth:`_ForwardQueueListener._send`, which reports once the
        send has returned, throttled and with no record content.
        """
        exc = sys.exception()
        if exc is not None:
            errno_part = f", errno {exc.errno}" if isinstance(exc, OSError) and exc.errno else ""
            self.send_error_cause = type(exc).__name__ + errno_part
        if exc is not None and (
            not isinstance(exc, OSError)
            or (
                exc.errno == errno.EMSGSIZE
                and self.socktype == socket.SOCK_DGRAM
                and not isinstance(exc, socket.gaierror)
            )
        ):
            # Not the network's fault, or a datagram a retry would resend unchanged, so no
            # reconnect; but never counted as sent (BACKLOG #1966, #5923).
            self.send_error = True
        elif isinstance(exc, OSError):
            self.send_failed = True
            sock = getattr(self, "socket", None)
            # A stream socket is dropped on every failure. An unconnected datagram socket usually
            # stays usable after a failed sendto, so it is dropped, for the next send to rebuild,
            # only once it is older than an interval (BACKLOG #5923): never dropped, one that went
            # bad stayed bad for good; dropped each time, an outage would cost a new socket per
            # record. A failed lookup of the collector's name is no fault of the socket, so it
            # drops nothing.
            if sock is not None and (
                self.socktype != socket.SOCK_DGRAM
                or (
                    not isinstance(exc, socket.gaierror)
                    and time.monotonic() - self._socket_built_at >= _UDP_SOCKET_REBUILD_SECONDS
                )
            ):
                self.socket = None  # cleared first; a concurrent emit must not use a closing socket
                # Already-broken sockets raise here. Closing was housekeeping; the point (stop reusing
                # it) is achieved above, and logging from inside the logging error path would recurse.
                with contextlib.suppress(OSError):
                    sock.close()


def _build_tls_context(forward: SyslogForward) -> ssl.SSLContext:
    """Build the client :class:`ssl.SSLContext` for a ``protocol == "tls"`` forwarder (RFC 5425).

    ``create_default_context(cafile=...)`` trusts **only** the supplied CA anchor when one is given
    (system roots are NOT loaded) — an on-prem SIEM's private cert is anchored explicitly rather than
    silently accepting the public CA bundle. ``forward.tls_verify=False`` is the documented insecure
    opt-out (``CERT_NONE`` + no hostname check); ``tls_client_cert`` adds a client chain for mutual
    TLS. The settings validator guarantees a CA file is present when verification is on, so the default
    path is always CA-anchored + hostname-checked.

    **RAISES on a verifying hop with no revocation** (BACKLOG #1498) — see
    :func:`_refuse_forward_revocation`. The decision lives here rather than beside its #200 sibling in
    ``serve`` because it has to read the finished context, and ``serve`` renders the exit code."""
    ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH, cafile=forward.tls_ca_file)
    if not forward.tls_verify:
        # Insecure opt-out: check_hostname must be cleared before verify_mode (ssl rejects the reverse).
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if forward.tls_client_cert is not None:
        # Mutual TLS: a single PEM carrying both the client cert and its key (keyfile defaults to it).
        # This setting takes no passphrase, so an encrypted key is refused here rather than sent to
        # OpenSSL's terminal prompt, and a weak wrap is refused like any other (BACKLOG #1352, #1171).
        # It stays outside the verify-path branch below: on the tls_verify=False arm the chain is still
        # presented, as client authentication only, with the collector unauthenticated. The settings
        # check that keeps the setting loadable there depends on it (BACKLOG #5316).
        load_checked_cert_chain(
            ctx,
            forward.tls_client_cert,
            None,
            None,
            cert_setting="[logging].forward_tls_client_cert",
            key_setting="[logging].forward_tls_client_cert",
            unlock_setting=None,
        )
    # The approved AEAD suites are every engine-built hop's default (BACKLOG #300).
    narrow_to_approved_suites(ctx)
    # Assert forward secrecy LAST of the suite work, so it sees the final suite list (ASVS 12.1.2).
    # This runs on the tls_verify=False arm too: that opt-out drops peer AUTHENTICATION, and the log
    # records still cross the network encrypted, so the suite list still decides whether a recorded
    # session stays private.
    harden_cipher_suites(ctx, connector="syslog TLS forwarder")
    if forward.tls_verify:
        # Everything below is VERIFY-path only: the opt-out arm above is CERT_NONE, so there is no
        # chain to validate, no chain to check a CRL against, and no verified hop to gate. The #200
        # forward_hop_disposition gate in `serve` owns that arm.
        if forward.tls_crl_file is not None:
            # BACKLOG #299: revocation checking against the collector's certificate. Loads after the CA
            # and any client chain, so harden_crl_check's "the CRL really landed" assertion answers for
            # the final trust store.
            harden_crl_check(ctx, forward.tls_crl_file, setting="[logging].forward_tls_crl_file")
            # Vault BACKLOG #2319: the CA file loaded by cafile= above, so a CRL in it is live too.
            record_ca_bundle_crls(ctx, forward.tls_ca_file, setting="[logging].forward_tls_ca_file")
        # #1498: strict RFC 5280 path validation. An ASSERTION here rather than a fix -- this builder
        # uses create_default_context, which already sets the flag. The reasoning and both measured arms
        # live at tests/test_hop_refusal_revocation.py::
        # test_a_default_context_already_carries_the_strict_flag_a_raw_one_does_not.
        harden_verify_flags(ctx)
        _refuse_forward_revocation(forward, ctx)
    return ctx


#: The syslog forwarder's OWN ways across, replacing the connection-shaped default that names
#: `[tls].crl_file` and a per-connection flag -- neither of which can reach a hop that is not a
#: connection. A local agent on 127.0.0.1 is NOT offered: since BACKLOG #1966 an enforcing PHI
#: instance refuses a loopback collector, so that remedy would only move the operator to the next
#: refusal.
_FORWARD_WAYS_ACROSS = (
    "Set [logging].forward_tls_crl_file to a CRL from the collector's CA, so the engine checks "
    "revocation on this hop (ADR 0080)."
)


def _refuse_forward_revocation(forward: SyslogForward, ctx: ssl.SSLContext) -> None:
    """Apply the #201 posture-keyed revocation guard to the off-box forwarder (BACKLOG #1498, ADR 0173
    §4.3). The ``store/postgres.py:_refuse_store_revocation`` shape, for the same reason: a hop built
    outside the connector-construction gate, so its posture is threaded rather than ambient.

    This hop has **no** revocation signal of any kind in the shipped code. Its #200 sibling
    (:func:`~messagefoundry.config.settings.forward_hop_disposition`) returns ALLOW for verified TLS --
    *"an encrypted+authenticated hop, nothing to gate"* -- so on a first deployment a verified
    collector whose certificate had been revoked **would** keep receiving the audit evidence stream
    with no refusal, no warning and no audit entry (conditional per CLAUDE.md §0: there are zero
    deployments, so nothing has received anything). The two gates stay disjoint: that one owns the
    plaintext and verify-off arms, this one only the verified arm.

    **Known limit, recorded rather than left for the next reader to find.** The WARN arm on a
    non-enforcing instance logs *after* ``configure_logging`` has set the root level, so it is
    filtered out at ``[logging].level`` above WARNING -- unlike its #200 sibling's AUDIT record,
    which ``serve`` and ``supervise`` write after ``configure_logging`` through a path ``[logging].level``
    does not filter (``__main__._write_start_audit``, BACKLOG #5390, #5391), with a stderr warning at the
    decision.
    The REFUSE arm is unaffected (it raises).
    Measured 2026-09-22 at ``WARNING`` and ``ERROR``.

    Called with the FINISHED context, which is the whole point of ``context=``: a
    ``forward_tls_crl_file`` that really loaded sets ``VERIFY_CRL_CHECK_LEAF`` on the very context
    ``wrap_socket`` will use, and the guard reads that flag rather than the setting.

    ``attested=False`` deliberately. ``[logging].forward_hop_attested`` is the #200 claim that an
    *unprotected* hop is secure by other means; ``config/models.py`` records the two attestations as
    DISTINCT, and letting one answer the other's question is how a flag silently widens."""
    RevocationHopGuard.capture(
        host=forward.host,
        cell="[logging] syslog TLS forwarder (verified TLS, no revocation check)",
        description=(
            "ships the log and audit evidence stream over verified TLS but performs no "
            "certificate revocation checking"
        ),
        attested=False,
        context=ctx,
        posture=forward.hop_posture,
        ways_across=_FORWARD_WAYS_ACROSS,
        connection=None,  # the syslog forwarder, not a connection
    ).enforce_construction()


class _TlsSysLogHandler(_TimeoutSysLogHandler):
    """A TCP :class:`~logging.handlers.SysLogHandler` whose connected socket is wrapped in TLS (RFC
    5425 syslog-over-TLS). The wrap happens in ``createSocket`` *after* the base handler has connected
    and pinned the socket timeout, so the TLS handshake itself runs under ``_FORWARD_TCP_TIMEOUT`` — a
    collector that completes the TCP connect but stalls the handshake can't park the calling thread
    (the forwarder's listener thread) indefinitely. A handshake/verification failure raises
    ``ssl.SSLError`` (a subclass of ``OSError``). At startup :func:`configure_logging` splits it
    (BACKLOG #1966, :func:`is_permanent_connect_error`): a certificate that fails verification is
    PERMANENT, reported at ERROR, and the process runs without the forwarder, spool or not; a
    "not yet valid" certificate (a clock not synced at boot) and other handshake failures are
    treated like an unreachable collector: deferred to the spool when there is one, skipped with a
    warning when there is not. A failed handshake always clears the connected plain socket.
    At runtime every failed send is backed off and retried; no runtime failure is classified."""

    def __init__(
        self, *args: Any, ssl_context: ssl.SSLContext, server_hostname: str, **kwargs: Any
    ) -> None:
        self._ssl_context = ssl_context
        self._server_hostname = server_hostname
        super().__init__(*args, **kwargs)

    def createSocket(self) -> None:
        super().createSocket()  # plain TCP connect + bounded timeout (inherited posture)
        sock = getattr(self, "socket", None)
        if sock is not None:
            try:
                # server_hostname drives SNI + hostname verification; harmless when verification is off.
                self.socket = self._ssl_context.wrap_socket(
                    sock, server_hostname=self._server_hostname
                )
            except BaseException:
                # A failed handshake must not leave the CONNECTED PLAIN socket in place: a handler
                # that survives this (defer_connect, BACKLOG #1966) would otherwise send the next
                # record over it in cleartext. Clear it so the next send reconnects and re-wraps.
                self.socket = None
                with contextlib.suppress(OSError):
                    sock.close()
                raise


def _make_formatter(fmt: str) -> logging.Formatter:
    """A JSON formatter for ``fmt == "json"``, else the human-readable text formatter (the default)."""
    if fmt == "json":
        return JsonFormatter()
    formatter = _SafeExcFormatter(_LOG_FORMAT, datefmt=_DATE_FORMAT)
    formatter.converter = time.gmtime  # emit UTC timestamps (16.2.2)
    return formatter


def _install_phi_filters(handler: logging.Handler) -> None:
    """Attach the PHI-redaction, credential-scrub and control-char-scrub filters to ``handler``.

    Order matters: redact PHI from the raw content first (which also renders ``exc_info`` into
    ``exc_text``, so the credential passes have a traceback to read), scrub credentials from the
    result, then replace a binary-carriage body, after every label pass so a label joined to the
    run keeps its value hidden (BACKLOG #5378), then scrub control chars last. Applied to **every** handler a logger carries (stdout,
    stderr, and the off-box forwarder's queue handler) so the forwarded stream is held to the same
    PHI-safety, secret-safety and log-injection guarantees as stdout. Every handler re-runs the
    chain over the ONE shared record, so a later handler filters the earlier one's escaped output.
    That second pass is NOT idempotent for every input: it can redact more than the first did. So
    the audit tee, whose message is a JSON document, scrubs each field first and logs it through
    :func:`_log_finished_audit_line`, and these passes do not rewrite that message (BACKLOG #5649).

    For the forwarder this means the **queue** handler, on the near side of the hand-off, and the
    socket handler behind it carries no chain of its own — see :class:`_ForwardQueueHandler`, which is
    where that placement is argued."""
    handler.addFilter(RedactionFilter())  # PHI redaction — message + exception traceback (Gate #1)
    handler.addFilter(CredentialQueryScrubFilter())  # OIDC code/state in a URL (ADR 0142 AC-10)
    handler.addFilter(CredentialScrubFilter())  # credential labels + values (BACKLOG #1478)
    handler.addFilter(BinaryCarriageScrubFilter())  # mfb64 bodies, after every label (#5378)
    handler.addFilter(ControlCharScrubFilter())  # log-injection defense (16.4.1)


def scrub_log_text(text: str) -> str:
    """``text`` through the text passes :func:`_install_phi_filters` installs, in its order, as
    they read before the masked tails (see below): PHI redaction (bounded), the credential query
    scrub, the credential scrub, then the binary-carriage pass. The control scrub, which runs last on a handler, is left out, so a control character stays
    as it is.

    For a caller that must filter a value before it is encoded, as the audit tee does (BACKLOG
    #3045). The audit tee's field scrub reads a value through it; the text the tee ships is then
    settled through :func:`_chain_message_passes` (BACKLOG #5649).

    It reads as those passes did before the masked tails and the PRIVATE KEY block mask (BACKLOG
    #5546 to #5550). The tee compares readings of a value with its controls read as spaces, where a
    tail can fire that the value itself refuses, and it hid the whole field where the two
    differed."""
    return redact_binary_carriage(
        scrub_credentials_without_tails(
            _scrub_credential_query_without_tails(redact_untrusted(text))
        )
    )


def _message_pass_filters() -> tuple[logging.Filter, ...]:
    """The filters :func:`_shipped_filters` builds, without :class:`ControlCharScrubFilter`, in the
    order :func:`_install_phi_filters` installs them. For :func:`_chain_message_passes`."""
    return tuple(f for f in _shipped_filters() if not isinstance(f, ControlCharScrubFilter))


def _chain_message_passes(text: str, filters: tuple[logging.Filter, ...] | None = None) -> str:
    """``text`` as the filters :func:`_install_phi_filters` installs rewrite a record whose message
    it is, one pass, without the control scrub, so a control character stays as it is. The filters
    are those objects themselves (:func:`_message_pass_filters`, or ``filters`` where a caller
    built them once), not a copy, so a filter added there is run here too.

    For the audit tee, whose finished line those filters do not rewrite (BACKLOG #5649): it runs
    each field through this until one more run changes it no more, and holds the result to what
    the filters leave of the field on each modelled sink. A plain string has no arguments or
    traceback for the filters' other steps to read."""
    record = logging.LogRecord(__name__, logging.WARNING, __file__, 0, "%s", (text,), None)
    for log_filter in _message_pass_filters() if filters is None else filters:
        log_filter.filter(record)
    return record.getMessage()


def _build_syslog_handler(
    forward: SyslogForward, *, defer_connect: bool = False
) -> logging.handlers.SysLogHandler:
    """A :class:`logging.handlers.SysLogHandler` for ``forward``. For UDP the socket is created but not
    connected (never fails on a down collector, never blocks on send). For TCP/TLS the constructor
    connects (and, for TLS, completes the handshake) and may raise ``OSError`` if the collector is down
    or its certificate can't be verified at startup (:func:`configure_logging` treats that as best-
    effort — ``ssl.SSLError`` is an ``OSError`` subclass), and a runtime socket timeout
    (``_FORWARD_TCP_TIMEOUT``) is pinned so a stalled collector can't park the listener thread
    indefinitely — that record is lost and the socket is dropped for a reconnect.

    The handler this returns is **not** attached to a logger directly. :func:`configure_logging` puts
    it behind :class:`_ForwardQueueHandler`, which is what keeps the send off the caller's thread.

    **The UDP arm is a** :class:`_TimeoutSysLogHandler` **too** (BACKLOG #5923), with no timeout.
    The plain stdlib handler carried no failure flag, so the listener counted a ``sendto`` that
    raised on this host (``ENETUNREACH``, for example) as delivered, and with a spool behind it
    replay deleted the spooled entry unsent. The spool is kept on UDP: it holds at least what the
    drain deadline spooled at stop and what a network send error left unsent. A datagram to a
    collector that is down still raises nothing, which no flag can see, and neither does one this
    host drops after ``sendto`` returned.

    ``defer_connect`` (BACKLOG #1966, set when a spool is behind the handler) absorbs a failed
    startup connect instead of raising it: the handler is returned unconnected, carrying the error
    in ``startup_error``, and its first send retries. A TLS context that cannot be BUILT still
    raises, because that is configuration, not a collector being down."""
    if forward.protocol == "tls":
        return _TlsSysLogHandler(
            address=(forward.host, forward.port),
            socktype=socket.SOCK_STREAM,
            timeout=_FORWARD_TCP_TIMEOUT,
            ssl_context=_build_tls_context(forward),
            server_hostname=forward.host,
            defer_connect=defer_connect,
        )
    if forward.protocol == "tcp":
        return _TimeoutSysLogHandler(
            address=(forward.host, forward.port),
            socktype=socket.SOCK_STREAM,
            timeout=_FORWARD_TCP_TIMEOUT,
            defer_connect=defer_connect,
        )
    # A UDP createSocket connects nothing, but it can still raise an OSError, at least for a failed
    # name lookup. Without a spool every such error raises. With one, every such error is deferred
    # as on the stream arms except a name that does not exist (EAI_NONAME, or 11001 on Windows),
    # which still raises (is_permanent_connect_error).
    return _TimeoutSysLogHandler(
        address=(forward.host, forward.port),
        socktype=socket.SOCK_DGRAM,
        defer_connect=defer_connect,
    )


def _is_audit_record(item: object) -> bool:
    return isinstance(item, logging.LogRecord) and item.name == AUDIT_LOGGER_NAME


def _depth_cap(records: queue.Queue[Any]) -> int | None:
    """The most any depth or count the forwarder publishes from its queue may read (BACKLOG #2612,
    #1131). ``None`` means no cap: an unbounded plain queue, which only a test builds. A lane bound
    of 0 is a cap of 0, not "no cap".

    For :class:`_ForwardLanes` it is the smaller lane bound. Once EITHER lane is full every
    published reading is pinned at it, so an audit row written while the general lane is full
    cannot move one, and a full lane of either kind reads the same whatever the two bounds are.
    Below the cap a reading is the one a single queue of that bound would give for the same
    records, so it says nothing the single queue did not. For a plain bounded queue it is the
    queue's own bound, which that queue's depth never passes anyway."""
    if isinstance(records, _ForwardLanes):
        return min(records.lane_maxsize, records.audit_maxsize)
    return records.maxsize if records.maxsize > 0 else None


def _published_counts(records: queue.Queue[Any], *counts: int) -> tuple[int, ...]:
    """``counts``, capped TOGETHER at :func:`_depth_cap`, taken in order: the form in which the
    queue's depth reaches ``queued`` on ``GET /status`` and the two shutdown lines close() logs.
    The drop counters are raw, and docs/SECURITY.md records what they tell an audit-row reader.

    Together, because the counts close() reports at shutdown share one budget: on a single
    bounded queue the records still queued at the drain deadline, spooled and lost alike, never
    passed its bound, so on the two lanes neither the parts nor their sum may pass the cap.
    Capping each part alone would let two parts that sum past the cap tell how far past it the
    lanes were, which is the audit-row signal the cap is there to hide (BACKLOG #1131). close()
    passes the loss first, so a record that reached neither the collector nor the spool is never
    hidden behind one the spool kept. The cost: a spool that fills part way through the drain
    splits the capped total in a way that can move with audit rows; docs/SECURITY.md says so."""
    budget = _depth_cap(records)
    if budget is None:
        return counts
    published = []
    for count in counts:
        count = min(max(count, 0), budget)
        published.append(count)
        budget -= count
    return tuple(published)


class _ForwardLanes(queue.Queue[Any]):
    """The hand-off queue as two bounded FIFO lanes behind one blocking ``get`` (vault BACKLOG #2612).

    Records on :data:`AUDIT_LOGGER_NAME` go in the audit lane; everything else goes in the general
    lane. Each lane has its own bound, so a flood of general log traffic against a collector that
    is not draining fills the general lane and drops general records, and the audit lane still has
    room. With one shared queue, the flood dropped the audit lines too.

    ``get`` takes from the audit lane first, but at most :data:`_FORWARD_AUDIT_BURST` audit lines in
    a row while a general record waits. So an audit line can reach the collector ahead of a general
    line logged before it, and the time stamps cannot always undo that: a line's own stamp has whole
    seconds only. The cap is there because failed sign-ins write audit rows, so an unauthenticated
    client can drive the audit rate; uncapped, it would hold every general line back, the
    forwarder's own drop reports included. The stop sentinel is served only once the audit lane is
    empty, so a clean stop never leaves an audit line behind it.

    The bound is checked in :meth:`_put`, under the queue's own lock, and raises ``queue.Full``
    there. The base ``put`` raises it before it counts the item, so a refused record leaves no
    trace in the queue. The stop sentinel is exempt, so it always fits and no record is discarded
    to make room for it. The base class is built unbounded, so the lanes' bounds are the only ones.

    One listener thread drains both lanes through one socket and one spool, so what the spool keeps
    is in the order the listener took it."""

    def __init__(self, maxsize: int, audit_maxsize: int) -> None:
        self.lane_maxsize = maxsize
        self.audit_maxsize = audit_maxsize
        super().__init__()

    def _init(self, maxsize: int) -> None:
        super()._init(maxsize)
        self.audit: collections.deque[Any] = collections.deque()
        #: Audit lines served in a row since the last general record. Read under the queue's lock.
        self._audit_run = 0

    def _qsize(self) -> int:
        return len(self.queue) + len(self.audit)

    def _put(self, item: Any) -> None:
        audit = _is_audit_record(item)
        lane, bound = (self.audit, self.audit_maxsize) if audit else (self.queue, self.lane_maxsize)
        if item is not None and len(lane) >= bound:  # None is the listener's stop sentinel
            raise queue.Full
        lane.append(item)

    def _get(self) -> Any:
        if self.audit and (
            not self.queue or self.queue[0] is None or self._audit_run < _FORWARD_AUDIT_BURST
        ):
            self._audit_run += 1
            return self.audit.popleft()
        self._audit_run = 0
        return self.queue.popleft()


class _ForwardQueueListener(logging.handlers.QueueListener):
    """The thread that owns the off-box socket. It takes rendered lines off the hand-off queue and
    hands them to the syslog handler, so every blocking network call belongs to this thread and to no
    other. :class:`_ForwardQueueHandler` is the near side and carries the reasoning for the split.

    Two stdlib behaviours are replaced because both fail on exactly the queue this design bounds.
    ``enqueue_sentinel`` uses ``put_nowait``, which raises on a **full** queue; and ``stop`` joins
    without a timeout, which on a wedged collector never returns."""

    #: Annotation only — the stdlib's own ``_sentinel = None`` is inherited untouched. Typeshed does
    #: not declare it, and :meth:`enqueue_sentinel` has to name it.
    _sentinel: Any

    def __init__(
        self,
        records: queue.Queue[Any],
        target: logging.Handler,
        *,
        spool: LogSpool | None = None,
    ) -> None:
        super().__init__(records, target)
        #: The same object as ``self.queue``, typed. Typeshed narrows ``QueueListener.queue`` to a
        #: put-only protocol, and :meth:`enqueue_sentinel` needs ``get_nowait`` to make room.
        self._records = records
        self._target = target
        #: Set by :meth:`stop_within`. Past it a still-queued record is counted and discarded rather
        #: than sent, so shutdown cannot be held open one bounded send at a time.
        self._drain_deadline: float | None = None
        #: Records the deadline above discarded. :meth:`_ForwardQueueHandler.close` reports it.
        self.undrained = 0
        #: Whether the stop sentinel is on the queue and not yet consumed. The sentinel occupies a
        #: slot, so ``qsize`` counts it — and the shutdown report would claim one more lost record
        #: than there is. Tracked rather than inferred.
        self._sentinel_queued = False
        #: BACKLOG #1966. Owned by THIS thread alone once :meth:`start` runs; see LogSpool.
        self.spool = spool
        #: Monotonic time before which the collector is not tried again. 0.0 = try now.
        self._retry_at = 0.0
        self._retry_delay = _SPOOL_RETRY_MIN
        #: Records the deadline above sent to the spool instead of discarding (spool only). Raw:
        #: it rises by one per audit row too, so close() publishes it only through
        #: :func:`_published_counts`.
        self.spooled_at_stop = 0
        #: Records made undeliverable by a datagram too large to send (``EMSGSIZE``, BACKLOG #5923)
        #: or by a send error that was not a network error (BACKLOG #1966). Never "sent".
        self.undeliverable = 0
        self._last_undeliverable_report: float | None = None
        #: When :meth:`_send` last reported a failed network send (BACKLOG #5923).
        self._last_send_failure_report: float | None = None
        self._spool_drops_reported = 0
        self._last_spool_drop_report: float | None = None
        #: ``spool.read_errors`` as of the last read-fault report (BACKLOG #2278).
        self._spool_read_errors_reported = 0
        self._last_spool_read_report: float | None = None
        #: Monotonic time before which :meth:`_reclaim_spool` does not try again. 0.0 = try now.
        self._reclaim_at = 0.0
        self._reclaim_delay = _SPOOL_RETRY_MIN
        self._reclaimed_at_stop = False
        #: Records a network error cost with no spool to keep them (BACKLOG #2612). They are gone.
        self.unsent = 0
        #: Whether the last send hit a network error. :func:`forwarder_status` reads it. A deferred
        #: connect (BACKLOG #1966) starts out failing; the first good send clears it.
        self.send_failing = getattr(target, "startup_error", None) is not None
        #: Sends that hit a network error, spooled or not. It tells a collector that is still
        #: failing from one whose last failure is simply the last thing that happened.
        self.send_failures = 0

    def handle(self, record: logging.LogRecord) -> None:
        deadline = self._drain_deadline
        past_deadline = deadline is not None and time.monotonic() >= deadline
        spool = self.spool
        if spool is None:
            if past_deadline:
                self.undrained += 1
                return
            if not self._send(record):
                # No spool, so nothing keeps it. Counted, because the collector being down is
                # otherwise silent here until the queue fills (BACKLOG #2612).
                self.unsent += 1
            return
        if past_deadline:
            # Shutdown: no more network, but the record is kept for the next start.
            if not self._reclaimed_at_stop:
                # One last try whatever the backoff says: close() frees this space a moment
                # later anyway, and by then a record dropped for want of it is gone.
                self._reclaimed_at_stop = True
                self._reclaim_spool(force=True)
            if self._spool_record(record):
                self.spooled_at_stop += 1
            else:
                self.undrained += 1
            return
        self._reclaim_spool()
        if spool.pending or time.monotonic() < self._retry_at:
            # Something older is still waiting, or the collector is backing off: queue behind it.
            self._spool_record(record)
            self._replay()
            return
        # `pending` is False for an unreadable spool as well as a drained one. On a busy engine the
        # idle poll never runs, so this is the only place that fault would be noticed.
        self._report_spool_read_fault()
        if not self._send(record):
            self._spool_record(record)
            self._collector_failed()

    def dequeue(self, block: bool) -> Any:
        if self.spool is None or not block:
            record = super().dequeue(block)
        else:
            # Wake up now and then with nothing queued, so a spooled backlog is retried even when
            # the engine is quiet. queue.Empty never leaves this loop.
            while True:
                try:
                    record = self._records.get(block, _SPOOL_POLL)
                    break
                except queue.Empty:
                    self._reclaim_spool()
                    self._replay()
        if record is self._sentinel:
            self._sentinel_queued = False
        return record

    # --- the spool (BACKLOG #1966) ---------------------------------------------------------------

    def _send(self, record: logging.LogRecord) -> bool:
        """Send one record through the target; ``False`` if it hit a network error.

        ``SysLogHandler.emit`` swallows the error, so the answer is read off the flag
        :meth:`_TimeoutSysLogHandler.handleError` sets, on every arm, UDP included (BACKLOG #5923).
        A target without the flags (a test double) reports every send as sent.

        Both reports below run here, after the send returned and outside the target's lock, never
        from ``handleError`` (BACKLOG #5923). Each names the exception's type and errno from
        :attr:`_TimeoutSysLogHandler.send_error_cause` and no record content."""
        target = self._target
        if isinstance(target, _TimeoutSysLogHandler):
            target.send_failed = False
            target.send_error = False
            target.send_error_cause = ""
        super().handle(record)
        cause = getattr(target, "send_error_cause", "") or "no exception recorded"
        if getattr(target, "send_error", False):
            # A datagram too large to send, or an error that is not a network error (a record that
            # could not be formatted or encoded, say): a retry would repeat the same attempt, so it
            # would hold every later entry behind it. The record is
            # dropped as undeliverable and reported; it is never counted as sent.
            self.undeliverable += 1
            now = time.monotonic()
            last = self._last_undeliverable_report
            # Rate limited like the two sibling drop reports: this line goes back through the same
            # forwarder, so one per failure would feed itself if every record fails the same way.
            if last is None or now - last >= _FORWARD_DROP_REPORT_INTERVAL:
                self._last_undeliverable_report = now
                _log.error(
                    "off-box log forwarding could not send a record (%s: a datagram too large "
                    "to send, or an error that is not a network error, so a retry would repeat "
                    "the same attempt; %d so far); it was dropped as undeliverable, not delivered.",
                    cause,
                    self.undeliverable,
                )
            return True
        self.send_failing = bool(getattr(target, "send_failed", False))
        if self.send_failing:
            self.send_failures += 1
            now = time.monotonic()
            last = self._last_send_failure_report
            # Throttled for the same reason as the report above. The count is a running total, so
            # failures inside the window are in the next report's figure rather than lost. During
            # the shutdown drain too, unless the throttle holds it: the line then reaches the local
            # sinks only, and close() counts nothing a failed send cost. It does not wait on the
            # queue handler's lock, which logging.shutdown holds, because the queue handler's
            # handle() skips that lock on this thread (BACKLOG #5923); at least another root
            # handler's lock, or logging's module lock, can still hold it. ERROR, not WARNING, so
            # it survives [logging].level = "ERROR", as the stdlib's stderr traceback did.
            if last is None or now - last >= _FORWARD_DROP_REPORT_INTERVAL:
                self._last_send_failure_report = now
                _log.error(
                    "off-box log forwarding: a send to the collector failed (%s; %d failed "
                    "send(s) so far). Record content is not shown here.",
                    cause,
                    self.send_failures,
                )
        return not self.send_failing

    def _spool_record(self, record: logging.LogRecord) -> bool:
        assert self.spool is not None
        # QueueHandler.prepare rendered the line into record.msg with no args, through the near-side
        # filter chain, so getMessage() is the filtered text and nothing here re-reads the raw record.
        ok = self.spool.append(SpoolEntry(level=record.levelname, line=record.getMessage()))
        if not ok:
            self._report_spool_drop()
        return ok

    def _reclaim_spool(self, *, force: bool = False) -> None:
        """Try again to delete sent segments whose delete failed (BACKLOG #2279). They hold
        delivered text and count against the cap.

        Each try is one ``unlink`` per leftover on this thread, so it is not paid per record: the
        wait doubles from :data:`_SPOOL_RETRY_MIN` to :data:`_SPOOL_RETRY_MAX` while the delete
        keeps failing, and starts over once nothing is left. A short hold on a file (a scanner, a
        backup agent) is then retried within seconds, and a lasting one about once a minute."""
        spool = self.spool
        if spool is None or not spool.undeleted_segments:
            return
        now = time.monotonic()
        if not force and now < self._reclaim_at:
            return
        spool.reclaim()
        if spool.undeleted_segments:
            self._reclaim_at = now + self._reclaim_delay
            self._reclaim_delay = min(self._reclaim_delay * 2, _SPOOL_RETRY_MAX)
        else:
            self._reclaim_at, self._reclaim_delay = 0.0, _SPOOL_RETRY_MIN

    def _collector_failed(self) -> None:
        self._retry_at = time.monotonic() + self._retry_delay
        self._retry_delay = min(self._retry_delay * 2, _SPOOL_RETRY_MAX)

    def _replay(self) -> None:
        """Send up to :data:`_SPOOL_REPLAY_BATCH` spooled entries, oldest first, stopping at the first
        failure. Not before :attr:`_retry_at`, and not once the drain deadline has passed."""
        spool = self.spool
        if spool is None or time.monotonic() < self._retry_at or self._drain_deadline is not None:
            return
        for _ in range(_SPOOL_REPLAY_BATCH):
            if self._drain_deadline is not None:
                return  # shutdown began mid-batch: stop sending, keep the rest on disk
            entry = spool.peek()
            if entry is None:
                # Drained, or unreadable just now. Only the second is a fault, and peek() counts it.
                self._report_spool_read_fault()
                return
            level = logging.getLevelName(entry.level)
            replayed = logging.makeLogRecord(
                {
                    # A line from a raw LogSpool caller may hold a lone surrogate, which the send's
                    # UTF-8 encode refuses, and the entry would be dropped as undeliverable
                    # (BACKLOG #2279 item 2a). Only surrogates are escaped: the full scrub would
                    # also escape the line breaks a text-format traceback block keeps.
                    "msg": escape_lone_surrogates(entry.line),
                    "levelname": entry.level,
                    "levelno": level if isinstance(level, int) else logging.WARNING,
                }
            )
            if not self._send(replayed):
                self._collector_failed()
                return
            spool.advance()
            self._retry_delay = _SPOOL_RETRY_MIN

    def _report_spool_drop(self) -> None:
        """Report spool drops at most once per :data:`_FORWARD_DROP_REPORT_INTERVAL`. The report is a
        log record that comes back through this listener, which is why it is rate limited."""
        assert self.spool is not None
        now = time.monotonic()
        last = self._last_spool_drop_report
        if last is not None and now - last < _FORWARD_DROP_REPORT_INTERVAL:
            return
        self._last_spool_drop_report = now
        total = self.spool.dropped
        batch, self._spool_drops_reported = total - self._spool_drops_reported, total
        # Two faults fill a spool without the collector being down, and "the spool is full" alone
        # would blame neither (BACKLOG #2278, #2279). A segment that cannot be read is never sent,
        # so never deleted. A sent segment that would not delete still counts against the cap.
        cause = ""
        if self.spool.read_faulted:
            cause += (
                " The spool cannot be read just now, and a segment that cannot be read is never "
                "freed, so a read fault may be what filled it."
            )
        undeleted = self.spool.undeleted_segments
        if undeleted:
            cause += (
                f" {undeleted} segment(s) already sent could not be deleted and still count "
                "against the cap."
            )
        _log.warning(
            "off-box log forwarding dropped %d record(s): the on-disk spool at %s is full (%d bytes "
            "cap) or refused the write; %d dropped since this process started.%s Evidence for "
            "this window does not reach the collector.",
            batch,
            self.spool.directory,
            self.spool.max_bytes,
            total,
            cause,
        )

    def _report_spool_read_fault(self) -> None:
        """Report new spool read faults at most once per :data:`_FORWARD_DROP_REPORT_INTERVAL`
        (BACKLOG #2278).

        :meth:`LogSpool.peek` retires nothing when a read fails for a reason other than a missing
        segment file, a missing spool directory included, and returns ``None``, which is also what
        a drained spool returns. Without this report
        the only sign was the "spool is full" drop warning, long after and naming the wrong cause.
        The line carries a count and a directory, never a record. It is rate limited for the same
        reason as :meth:`_report_spool_drop`: it comes back through this listener, and every pass
        over an unreadable segment counts one more fault."""
        assert self.spool is not None
        total = self.spool.read_errors
        if total == self._spool_read_errors_reported:
            return
        now = time.monotonic()
        last = self._last_spool_read_report
        if last is not None and now - last < _FORWARD_DROP_REPORT_INTERVAL:
            return
        self._last_spool_read_report = now
        batch, self._spool_read_errors_reported = total - self._spool_read_errors_reported, total
        _log.warning(
            "off-box log forwarding could not read its on-disk spool at %s: %d read(s) failed (%d "
            "since this process started), for a reason other than a missing segment file; a "
            "missing spool directory counts. No segment is retired for it, and what the spool "
            "holds is not sent until a read succeeds. Newer records can be sent ahead of it "
            "meanwhile.",
            self.spool.directory,
            batch,
            total,
        )

    def undelivered(self) -> int:
        """A **floor** on the records that did not reach the collector: what the drain deadline
        discarded, plus what is still on the queue, minus the sentinel's slot. A record already
        inside the target's ``emit`` is in neither count, which is why this is a floor.

        Raw, and over both lanes, so it rises by one per audit row while the general lane is full.
        :meth:`_ForwardQueueHandler.close` publishes it only through :func:`_published_counts`."""
        pending = self._records.qsize() - (1 if self._sentinel_queued else 0)
        return max(0, self.undrained + pending)

    def enqueue_sentinel(self) -> None:
        """Put the stop sentinel on the queue **even when it is full**, by discarding queued records
        to make room.

        The stdlib's ``put_nowait`` raises ``queue.Full`` here, and a full queue is precisely the
        state a collector outage produces — so the shipped call would raise out of ``stop`` during
        shutdown and leave the listener thread running with its socket open. Losing a record already
        destined for a collector that is not draining costs nothing that the drop report has not
        already accounted for.

        The shipped queue, :class:`_ForwardLanes`, always takes the sentinel, so there the first
        put succeeds and nothing is discarded. The loop serves a plain bounded queue."""
        for _ in range(_SENTINEL_PUT_ATTEMPTS):
            try:
                self._records.put_nowait(self._sentinel)
                self._sentinel_queued = True
                return
            except queue.Full:
                # Empty may fire if another thread drained it between the two calls; the retry fits.
                with contextlib.suppress(queue.Empty):
                    self._records.get_nowait()
        # Out of attempts: a producer is refilling faster than this loop empties. Fall through — the
        # bounded join below reports the surviving thread rather than blocking on it.

    def stop_within(self, timeout: float) -> bool:
        """Drain for at most ``timeout`` seconds, then stop. Returns whether the thread actually ended.

        The join allows the drain window plus one :data:`_FORWARD_TCP_TIMEOUT`, because a send may
        already be in flight when the deadline is set and nothing can shorten that one; every record
        behind it is discarded by :meth:`handle` without touching the socket. The thread is a daemon
        (the stdlib makes it one), so a ``False`` here delays nothing at interpreter exit — it means
        the queued tail did not reach the collector, which is what the caller reports."""
        thread = self._thread
        if thread is None:
            return True
        self._drain_deadline = time.monotonic() + timeout
        self.enqueue_sentinel()
        thread.join(timeout + _FORWARD_TCP_TIMEOUT + 1.0)
        if thread.is_alive():
            return False
        self._thread = None
        return True


class _ForwardQueueHandler(logging.handlers.QueueHandler):
    """The near side of the off-box hand-off: the only forwarder handler a logger ever carries.

    **Why it exists.** The engine logs synchronously from asyncio workers on the event-loop thread.
    Attached directly, the syslog handler's ``sendall`` to a stalled-but-connected collector would run
    on that thread, so on a first deployment a wedged SIEM would cost the whole event loop up to
    :data:`_FORWARD_TCP_TIMEOUT` per record — and then lose the record anyway. This handler enqueues
    instead, and :class:`_ForwardQueueListener` does the sending on its own thread.

    **The filter chain is on THIS side of the queue, and that placement is the load-bearing decision.**
    :func:`_install_phi_filters` runs on the caller's thread, inline, before anything is enqueued, so
    what the queue holds is already redacted, credential-scrubbed and control-char-escaped. Filters on
    the far side would put PHI-bearing records into an in-memory queue — and into any later on-disk
    spool — unredacted, which is the opposite of what the chain is for. Two smaller consequences fall
    out the same way and both matter:

    * ``QueueHandler.prepare`` clears ``exc_info``/``exc_text``/``stack_info`` after formatting, so a
      :class:`RedactionFilter` on the far side would find no traceback left to redact. Its exception
      limb, which is the realistic PHI vector, would be dead.
    * A far-side chain would re-redact an already-rendered line. On the JSON format that is a known
      framing defect (an HL7-shaped run inside the rendered object reads as a segment and is cut to
      end of line, losing the closing brace), recorded on BACKLOG #1199 as pre-existing on the
      double-redacted audit-tee path. Filtering near side adds no far-side pass. It does not stop
      the near-side chain re-running over a record an earlier handler, such as stdout's, already
      filtered; :func:`_install_phi_filters` states what that second pass can break.

    **The formatter is on this side too**, and the socket handler is left with an identity formatter,
    so the object on the queue is the exact line that goes on the wire. (A spooled line replayed with a
    lone surrogate in it, which only a raw ``LogSpool`` caller writes, goes with that surrogate
    escaped; BACKLOG #2279.) That is the strongest available
    statement about queue contents: not "a record that will be redacted later" but "the redacted text".
    It also keeps the rendering cost exactly where it is today — inline on the caller — so the only
    thing this change moves off that thread is the network.
    """

    def __init__(self, records: queue.Queue[Any], listener: _ForwardQueueListener) -> None:
        super().__init__(records)
        #: The same object as ``self.queue``, typed. Typeshed narrows ``QueueHandler.queue`` to a
        #: put-only protocol, and :meth:`close` needs ``qsize`` to report what it left behind.
        self._records = records
        self._listener = listener
        #: Cleared by :meth:`close` so producers stop refilling and the drain can terminate.
        self._accepting = True
        self._stopped = False
        #: Re-entrant (BACKLOG #2612): a signal handler or a finalizer can run on a thread that
        #: already holds it, inside :meth:`_count_drop`, and log a record that is dropped in turn.
        #: A plain lock would deadlock that thread on itself. The nested count can land between
        #: the outer read of the batch and its reset, and is then left out of the next batch
        #: report; :attr:`dropped` still counts it.
        self._counter_lock = threading.RLock()
        #: Records dropped for a full queue over the life of this handler. Read it for posture.
        self.dropped = 0
        self._dropped_since_report = 0
        self._last_drop_report: float | None = None
        #: Re-entrancy guard: the drop report is a log record that reaches this handler.
        self._reporting = threading.local()

    @property
    def targets(self) -> tuple[logging.Handler, ...]:
        """The handlers on the far side of the queue — the syslog forwarder itself."""
        return tuple(self._listener.handlers)

    def handle(self, record: logging.LogRecord) -> bool:
        """``Handler.handle`` without the handler lock on the listener thread (BACKLOG #5923).

        ``logging.shutdown`` holds this handler's lock across :meth:`close`, which joins the
        listener thread. A record the listener logs then, at least its failed-send, undeliverable,
        spool-drop and spool-read-fault reports, reaches this handler through the root logger, and
        under the stdlib ``handle`` it would wait on that lock until the join gave up, leaving the
        listener running and the tail unsent. On that thread the lock is skipped: the filters run
        outside it in the stdlib too, ``put_nowait`` is thread-safe, and the drop counters carry
        their own lock. Every other thread still takes it, so a producer cannot read
        ``_accepting`` before close() and enqueue after close() counted the tail."""
        if threading.current_thread() is not self._listener._thread:
            return super().handle(record)
        rv = self.filter(record)
        if isinstance(rv, logging.LogRecord):
            record = rv
        if rv:
            self.emit(record)
        # bool, as typeshed declares it; the stdlib returns the record, and no caller here reads it.
        return bool(rv)

    def enqueue(self, record: logging.LogRecord) -> None:
        """Hand ``record`` to the listener, or **count and report** it when the queue is full.

        A full queue means the collector is not draining. The choice made here is to drop the
        **newest** record: it is one failed ``put_nowait`` rather than a non-atomic evict-then-insert,
        and it keeps the oldest evidence, which is the part an incident reconstruction needs first to
        establish what happened before the outage. Dropping the oldest would also silently rewrite
        evidence the engine had already accepted.

        The drop is never silent — that is what BACKLOG #1199 objects to — but the warning is rate
        limited to one per :data:`_FORWARD_DROP_REPORT_INTERVAL` and carries the batch count, because
        the report is itself a log record arriving at this same full queue.

        An audit tee line has its own lane (:class:`_ForwardLanes`), so it is dropped only when that
        lane is full. Its drop is counted and reported exactly as a general record's is, and the
        report reads the same whichever lane dropped (BACKLOG #1131)."""
        if not self._accepting:
            if (
                getattr(self._reporting, "active", False)
                or threading.current_thread() is self._listener._thread
            ):
                # close()'s own report, or one the listener logged during the drain (BACKLOG
                # #5923), arriving at the handler it is closing. Neither was going to the
                # collector, and counting it would log a false "queue is full" drop.
                return
            self._count_drop()
            return
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            self._count_drop()

    def _count_drop(self) -> None:
        with self._counter_lock:
            self.dropped += 1
            self._dropped_since_report += 1
            if getattr(self._reporting, "active", False):
                # We ARE the report. Counting is all we may do here; warning again would recurse.
                return
            now = time.monotonic()
            last = self._last_drop_report
            if last is not None and now - last < _FORWARD_DROP_REPORT_INTERVAL:
                return
            self._last_drop_report = now
            batch, total = self._dropped_since_report, self.dropped
            self._dropped_since_report = 0
            if not batch:
                # A nested count on this thread (the lock is re-entrant) reported the batch
                # first, between our read of ``last`` and our stamp. Nothing is left to report.
                return
        cap = _depth_cap(self._records)
        depth = 0 if cap is None else cap  # an unbounded plain queue printed 0 before, as here
        # The line names no lane and prints the smaller lane bound whichever lane dropped, the cap
        # every published depth reads (:func:`_depth_cap`), so its wording adds no audit-row
        # signal to ``GET /logs/tail`` (BACKLOG #1131). Its counts
        # are combined over both lanes, as ``queue_dropped`` on ``GET /status`` is, and they can
        # still rise with audit rows alone; docs/SECURITY.md records that as not closed.
        self._reporting.active = True
        try:
            _log.warning(
                "off-box log forwarding dropped %d record(s): the hand-off queue is full (depth %d) "
                "because the collector is not draining it; %d dropped since this process started. "
                "Evidence for this window does not reach the collector.",
                batch,
                depth,
                total,
            )
        finally:
            self._reporting.active = False

    def close(self) -> None:
        """Stop accepting, drain what is queued within :data:`_FORWARD_DRAIN_TIMEOUT`, then close the
        socket handler.

        **No new shutdown path was wired for this.** ``logging.shutdown`` is registered with ``atexit``
        by the standard library and closes every handler it ever handed out, newest first — and this
        handler is built after the syslog handler it wraps, so it drains before that socket closes. One
        hook covers every entry point at once, which a per-entry-point call would not.
        :func:`configure_logging` also calls this on its own previously-installed forwarder, so a
        second call cannot leak a thread and a socket."""
        if self._stopped:
            return
        self._stopped = True
        self._accepting = False
        drained = self._listener.stop_within(_FORWARD_DRAIN_TIMEOUT)
        # The spool, only once the listener thread has ENDED: it owns the spool, so its counts are
        # final and closing it is safe only then. A thread that outlived its join keeps the lock
        # until the process exits, which is when the OS releases it anyway.
        spool = self._listener.spool if drained else None
        # Both counts rise by one per audit row while the general lane is full, and this log is
        # served by GET /logs/tail, so they are published capped together, the loss first
        # (BACKLOG #2612, #1131): _published_counts says why. Both are floors, and say so.
        undelivered, kept = _published_counts(
            self._records,
            self._listener.undelivered(),
            self._listener.spooled_at_stop if spool is not None else 0,
        )
        for target in self.targets:
            target.close()
        if spool is not None:
            spool.close()
        undeleted = spool.undeleted_segments if spool is not None else 0
        # These two lines are logged while this handler may still be on a logger, so they come
        # straight back to enqueue(); the flag tells it they are not dropped records.
        self._reporting.active = True
        try:
            if spool is not None and kept:
                # Not a loss, so INFO.
                _log.info(
                    "off-box log forwarding moved at least %d record(s) still queued at the drain "
                    "deadline "
                    "to the on-disk spool at %s; they are sent after the next start.",
                    kept,
                    spool.directory,
                )
            if spool is not None and undeleted:
                # close() made the last try. Say so, or duplicates at the collector after the
                # next start have nothing in the log to explain them.
                _log.warning(
                    "off-box log forwarding left %d spool segment(s) at %s that were already "
                    "sent and could not be deleted; the next start sends them again.",
                    undeleted,
                    spool.directory,
                )
            if not drained or undelivered:
                _log.warning(
                    "off-box log forwarding shut down with at least %d record(s) undelivered "
                    "after %.1fs (listener stopped cleanly: %s); they did not reach the collector.",
                    undelivered,
                    _FORWARD_DRAIN_TIMEOUT,
                    drained,
                )
        finally:
            self._reporting.active = False
        super().close()


def _build_queued_forwarder(
    target: logging.Handler, *, fmt: str, spool: LogSpool | None = None
) -> _ForwardQueueHandler:
    """Wrap ``target`` in a started :class:`_ForwardQueueListener` and return the handler to attach.

    ``target`` keeps an identity formatter on purpose: the line is rendered on the near side, by the
    formatter installed here, so the far side re-renders nothing. :class:`_ForwardQueueHandler` says
    why both halves of that arrangement matter. ``spool`` (BACKLOG #1966) is an OPEN spool the
    listener thread takes over; :meth:`_ForwardQueueHandler.close` releases it."""
    target.setFormatter(logging.Formatter("%(message)s"))
    records = _ForwardLanes(_FORWARD_QUEUE_MAXSIZE, _FORWARD_AUDIT_QUEUE_MAXSIZE)
    listener = _ForwardQueueListener(records, target, spool=spool)
    handler = _ForwardQueueHandler(records, listener)
    handler.setFormatter(_make_formatter(fmt))
    _install_phi_filters(handler)  # near side — see _ForwardQueueHandler for why that is the point
    listener.start()
    return handler


def _warn_leftover_segments(spool_dir: str, why: str) -> None:
    """Log one WARNING if ``spool_dir`` holds segments this start will not send (BACKLOG #2279).

    Warn, never delete: they are records that were not delivered, and a delete cannot be undone."""
    from messagefoundry.log_spool import count_segments

    try:
        leftover = count_segments(spool_dir)
    except OSError as exc:
        _log.warning(
            "%s, and %s could not be checked for spool segments an earlier run left: %s",
            why,
            spool_dir,
            exc,
        )
        return
    if leftover:
        _log.warning(
            "%s, but %s still holds %d spool segment(s) from an earlier run. They are not sent "
            "and not deleted. Once the spool runs again it sends them; or remove them by hand "
            "when they are no longer needed.",
            why,
            spool_dir,
            leftover,
        )


_SPOOL_IN_USE_FACTS = (
    ". This WARNING reads the same for at least these causes: another process holds the lock, this "
    "process already holds it on another handle, or taking the lock failed. Until this process "
    "restarts with a spool it can lock, the forwarder this WARNING belongs to has no on-disk spool "
    "and sends nothing from that directory. A spool directory's segments are sent only by a process "
    "that holds its lock, so a change to a process's spool directory can leave segments in its old "
    "directory unsent. Two engines that are not engine shards share one spool directory, not only "
    "its root, at least when their [logging].forward_spool_dir values resolve to one path, or are "
    "both unset or empty and their store paths resolve into one directory. "
    'One directory serves one process (ADR 0200, "One process per directory").'
)


def _open_forward_spool(forward: SyslogForward) -> LogSpool | None:
    """The opened on-disk spool for ``forward``, or ``None`` when it has none or cannot use it.

    A spool that cannot be opened (an unwritable directory, or one whose lock it cannot take) warns and
    leaves the forwarder spool-less rather than refusing to start: the spool adds durability to a
    best-effort stream, and losing it must not cost the message path its start (BACKLOG #1966)."""
    if not forward.spool_dir:
        return None
    if forward.spool_max_bytes <= 0:
        _warn_leftover_segments(
            forward.spool_dir,
            "the on-disk log spool is turned off ([logging].forward_spool_max_bytes = 0)",
        )
        return None
    spool = LogSpool(forward.spool_dir, max_bytes=forward.spool_max_bytes)
    try:
        spool.open()
    except SpoolUnavailable as exc:
        # Only the in-use case gets the extra facts. They are facts, not a procedure: the WARNING
        # cannot say who holds the lock, and ``in_use`` is also set on a lock fault and when this
        # process holds the lock on another handle (``_try_lock``), so any instruction would be
        # wrong for some deployment (BACKLOG #5400). Keying the default directory by HA node id
        # was declined (decision d20261127T075251741-b90a7b): an unset node id is new on every
        # start and would strand the last run's records.
        _log.warning(
            "%s; off-box log forwarding runs without an on-disk spool%s",
            exc,
            _SPOOL_IN_USE_FACTS if exc.in_use else "",
        )
        # Whoever holds the lock sends what it holds. A lock fault also reads as in use, though,
        # and gets no leftover count here (BACKLOG #8138 item 43).
        if not exc.in_use:
            _warn_leftover_segments(forward.spool_dir, "the on-disk log spool could not be opened")
        return None
    return spool


def _forward_targets(logger: logging.Logger) -> list[logging.Handler]:
    """The off-box handlers reachable from ``logger``, looked up **through** the queue hand-off.

    The forwarder is no longer a handler on the logger — the logger carries the queue handler and the
    socket lives on the listener — so the older
    ``[h for h in root.handlers if isinstance(h, SysLogHandler)]`` returns nothing on a forwarding
    engine. This is the replacement for that idiom."""
    targets: list[logging.Handler] = []
    for handler in logger.handlers:
        if isinstance(handler, _ForwardQueueHandler):
            targets.extend(handler.targets)
    return targets


# --- forwarder health, for the alert and GET /status (BACKLOG #2612) ------------------------------

#: What the last :func:`configure_logging` call was asked for, and how a failed start ended.
#: Module state because the forwarder is process-wide, like the root logger it hangs on.
_forward_configured = False
_forward_start_failure = ""
#: False for a UDP forwarder. See :attr:`ForwarderStatus.delivery_confirmed`.
_forward_delivery_confirmed = True

#: The :class:`ForwarderStatus` counts that are LOSSES, each with the fixed word an alert names it
#: by. The one list: :attr:`ForwarderStatus.lost` adds these up, and the watch names the ones that
#: rose (``pipeline/log_forward_watch.py``).
FORWARD_LOSS_COUNTERS = (
    ("queue_dropped", "queue_full"),
    ("unsent", "collector_unreachable"),
    ("undeliverable", "send_error"),
    ("spool_dropped", "spool_refused"),
    ("spool_skipped", "spool_damaged"),
)


@dataclass(frozen=True, slots=True)
class ForwarderStatus:
    """A point-in-time reading of the off-box log forwarder. Counts and fixed words only: never a
    record, a host name or an exception text. Every count but ``queued`` is since this process
    started. Every count reads zero while :attr:`installed` is false, whatever was counted before:
    that covers a listener thread that ended with the handler still queuing.

    One reading per process. Under engine shards each ``serve --shard`` process has its own
    forwarder, so each reports its own."""

    #: Whether ``[logging].forward_host`` asked for a forwarder at all.
    configured: bool = False
    #: Whether a forwarder is attached and accepting records.
    installed: bool = False
    #: Why a configured forwarder is not installed: ``"permanent"`` (a certificate that fails
    #: verification or a name that does not resolve), ``"transient"`` (the collector did not answer
    #: and there is no spool to wait behind), or ``""``.
    start_failure: str = ""
    #: Whether a send that does not reach the collector is visible here at all. ``False`` over
    #: UDP, where a datagram to a dead collector raises nothing: ``send_failing``, ``unsent`` and
    #: so ``lost`` can then stay at zero while every record is lost on the wire. What the engine
    #: can see there is at least a ``sendto`` that raises on this host (BACKLOG #5923), and queue
    #: and spool losses. A network error such as ``ENETUNREACH`` sets ``send_failing``; a datagram
    #: too large to send (``EMSGSIZE``) is counted in ``undeliverable`` and never sets
    #: ``send_failing``.
    delivery_confirmed: bool = True
    #: Whether the last send hit a network error. Also true from a deferred start, where the
    #: connect failed, until the first good send. A spool keeps the records while it has room.
    send_failing: bool = False
    #: Sends that hit a network error, whether or not a spool kept the record.
    send_failures: int = 0
    #: Records on the in-memory hand-off queue right now, both lanes, capped at the smaller lane
    #: bound (BACKLOG #2612). A level, not a loss. Records waiting in the on-disk spool are not in
    #: it, and no field here counts them.
    queued: int = 0
    #: Records dropped because their lane of the hand-off queue was full, both lanes counted
    #: together. No field says which lane dropped (BACKLOG #2612, #1131).
    queue_dropped: int = 0
    #: Records a network error cost, with no spool to keep them.
    unsent: int = 0
    #: Records dropped for a datagram too large to send (``EMSGSIZE``) or a send error that was
    #: not a network error.
    undeliverable: int = 0
    #: Records the on-disk spool refused: full, or the write failed.
    spool_dropped: int = 0
    #: Spooled records skipped as torn or malformed, and segments found gone before they were sent.
    spool_skipped: int = 0
    #: Spool reads that failed for a reason other than a missing segment file, a missing spool
    #: directory included. Nothing is retired for them.
    spool_read_errors: int = 0
    #: Whether the last spool read failed that way.
    spool_read_faulted: bool = False

    @property
    def lost(self) -> int:
        """Records that will not reach the collector, as a floor: the five counted causes only."""
        return sum(getattr(self, field) for field, _ in FORWARD_LOSS_COUNTERS)

    @property
    def state(self) -> str:
        """``"off"``, ``"not_installed"``, ``"degraded"``, ``"unconfirmed"`` or ``"healthy"``.

        ``degraded`` means :attr:`send_failing` is set, the spool cannot be read, or a record was
        lost since this process started. The last one does not clear while this forwarder runs: the
        records are still missing at the collector. ``unconfirmed`` is a forwarder with no fault
        seen whose protocol cannot show one (:attr:`delivery_confirmed`), so it is never called
        healthy."""
        if not self.configured:
            return "off"
        if not self.installed:
            return "not_installed"
        if self.send_failing or self.spool_read_faulted or self.lost:
            return "degraded"
        return "healthy" if self.delivery_confirmed else "unconfirmed"


def forwarder_status() -> ForwarderStatus:
    """Read the forwarder's health from memory. It touches no socket and no disk, so it is safe on
    the event loop and still answers when the collector does not.

    The counters belong to other threads and are read without their locks. Each is one integer
    that only goes up, so a reading is at worst one record behind. ``queued`` is the exception: it
    is read under the queue's own mutex, as ``Queue.qsize`` reads it."""
    configured, start_failure = _forward_configured, _forward_start_failure
    confirmed = _forward_delivery_confirmed
    for handler in logging.getLogger().handlers:
        if isinstance(handler, _ForwardQueueHandler) and handler._accepting:
            break
    else:
        return ForwarderStatus(
            configured=configured, start_failure=start_failure, delivery_confirmed=confirmed
        )
    listener = handler._listener
    thread = listener._thread
    if thread is not None and not thread.is_alive():
        # The listener thread ended without being stopped. The handler still queues, and
        # nothing takes a record off the queue, so this forwarder sends nothing.
        return ForwarderStatus(
            configured=True, start_failure=start_failure, delivery_confirmed=confirmed
        )
    spool = listener.spool
    # Both lanes, capped at the smaller lane bound (BACKLOG #2612, #1131): _depth_cap says why.
    (queued,) = _published_counts(handler._records, handler._records.qsize())
    return ForwarderStatus(
        configured=True,
        installed=True,
        delivery_confirmed=confirmed,
        send_failing=listener.send_failing,
        send_failures=listener.send_failures,
        queued=queued,
        queue_dropped=handler.dropped,
        unsent=listener.unsent,
        undeliverable=listener.undeliverable,
        spool_dropped=spool.dropped if spool is not None else 0,
        spool_skipped=spool.unreadable if spool is not None else 0,
        spool_read_errors=spool.read_errors if spool is not None else 0,
        spool_read_faulted=spool.read_faulted if spool is not None else False,
    )


def _resolve_level(level: str) -> int:
    resolved = logging.getLevelName(level.upper())
    if not isinstance(resolved, int):
        raise ValueError(f"unknown log level: {level!r}")
    return resolved


@dataclass(frozen=True, slots=True)
class LogFile:
    """``[logging].file`` — the OPT-IN application-log file the ENGINE owns end to end (#122, ADR 0162).

    Distinct from ``[logging].log_dir``, which is where the SUPERVISOR (NSSM) parks and rotates the
    captured stdout: the engine opens this path, size-rotates it, and rolls it aside on a write
    failure. The settings validator refuses a ``file`` inside ``log_dir`` so the two rotation owners
    can never collide on one directory (docs/SERVICE.md)."""

    path: str
    max_bytes: int = 50_000_000
    backup_count: int = 5


def configure_logging(
    level: str = "INFO",
    *,
    fmt: str = "text",
    forward: SyslogForward | None = None,
    log_file: LogFile | None = None,
    stop_on_write_failure: bool = True,
) -> bool:
    """Install the stdout handler on the root logger, route uvicorn through it, and optionally forward
    a copy of every record off-box to a syslog/SIEM collector. Returns whether the off-box forwarder
    was actually installed (so a caller's "forwarding enabled" log only fires when it is truly live).

    ``fmt`` selects the stdout rendering: ``"text"`` (default, human-readable) or ``"json"`` (one JSON
    object per line). ``forward`` adds a second handler shipping to a remote syslog collector; both
    handlers carry the same PHI-redaction + control-char-scrub filters, so the off-box stream is held
    to the same guarantees as stdout.

    The forwarder is **best-effort and never blocks the engine**: UDP is fire-and-forget; a TCP or
    TLS collector **unreachable at startup** is deferred when a spool is configured (records spool
    until it answers) and skipped when none is (the connect error is logged on stdout and the service
    starts without it), and so is a UDP collector whose name lookup failed for a temporary reason
    (BACKLOG #5923); a certificate that fails verification or a name that does not resolve is
    reported at ERROR and skipped either way; and the send itself runs on the forwarder's own listener thread
    (:class:`_ForwardQueueHandler`), so a collector that **stalls at runtime** costs the engine's
    threads nothing at all. A stalled collector instead fills a bounded hand-off queue, and records
    that no longer fit are dropped **with a rate-limited warning** rather than silently.

    That is the durability half of BACKLOG #1199. **The on-disk spool is built (BACKLOG #1966, ADR
    0200):** with ``forward.spool_dir`` set and a positive ``spool_max_bytes``, a record the collector
    does not take is kept on disk, in order, and sent when it answers again, and a TCP or TLS collector
    down at start is retried instead of dropped for the process life. :mod:`messagefoundry.log_spool`
    states the format. Without a spool the old behaviour holds: records queued at process exit or
    dropped for a full queue are gone, and the
    reconnect (:meth:`_TimeoutSysLogHandler.handleError`) retries per record with no backoff.

    ``log_file`` adds the OPT-IN engine-managed application-log file (``[logging].file``, #122/ADR
    0162) alongside stdout. Unlike the forwarder it is **NOT best-effort**: a path the engine cannot
    open raises here, so the service refuses to start rather than starting unable to log — the same
    fail-closed reasoning as ``stop_on_write_failure`` itself, applied at configuration time.

    Both sinks are wrapped in the two-stage write guard
    (:mod:`~messagefoundry.logging_guard`): a write failure rolls the sink and heals; only an
    unwritable *replacement* escalates, and ``stop_on_write_failure`` decides whether that escalation
    stops this process's connections. The guard is installed process-wide
    (:func:`~messagefoundry.logging_guard.set_active_guard`); the engine's ``RegistryRunner`` wires
    itself to it at start, so a process with no engine (a CLI subcommand, a test) rolls and reports on
    stderr but stops nothing.

    Idempotent: replaces any handlers a previous call installed, so it is safe to call from tests as
    well as the CLI. Pair with ``uvicorn.run(..., log_config=None)`` so uvicorn's loggers propagate to
    these handlers instead of installing their own.
    """
    numeric = _resolve_level(level)

    guard = LogWriteGuard(stop_on_unwritable=stop_on_write_failure)
    stdout_handler = GuardedStreamHandler(sys.stdout, guard=guard, sink="stdout")
    stdout_handler.setFormatter(_make_formatter(fmt))
    _install_phi_filters(stdout_handler)

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
        if isinstance(existing, _ForwardQueueHandler):
            # OURS, and it owns a live thread and an open socket, so removing it is not enough. Only
            # ours is closed: a handler this function did not install is removed, never closed, since
            # a caller (pytest, an embedding host) may still be using it.
            existing.close()
    root.addHandler(stdout_handler)
    root.setLevel(numeric)

    if log_file is not None:
        # No try/except: an OSError here means the operator named a path the engine cannot write, and
        # starting anyway would ship exactly the silent blindness #122 exists to end.
        file_handler = GuardedFileHandler(
            log_file.path,
            guard=guard,
            sink="file",
            max_bytes=log_file.max_bytes,
            backup_count=log_file.backup_count,
        )
        file_handler.setFormatter(_make_formatter(fmt))
        _install_phi_filters(file_handler)
        root.addHandler(file_handler)

    # Published LAST, so a concurrently-starting engine never wires itself to a half-built guard.
    set_active_guard(guard)

    forwarder_installed = False
    global _forward_configured, _forward_start_failure, _forward_delivery_confirmed
    _forward_configured, _forward_start_failure = forward is not None, ""
    # UDP is fire-and-forget (RFC 5426): a send that reaches nobody raises nothing here.
    _forward_delivery_confirmed = forward is None or forward.protocol != "udp"
    if forward is not None:
        spool = _open_forward_spool(forward)
        try:
            fwd_handler = _build_syslog_handler(forward, defer_connect=spool is not None)
        except BaseException as exc:
            if spool is not None:
                # On ANY failure, or the lock outlives it (InsecureHopRefused too). The spool was
                # opened first because whether to defer the connect depends on having one; with no
                # forwarder to put behind it, take back the directory and lock file this call
                # created. Segments an earlier run left are kept (BACKLOG #2279).
                spool.discard_unused()
                if isinstance(exc, OSError) and forward.spool_dir:
                    _warn_leftover_segments(
                        forward.spool_dir, "off-box log forwarding did not start"
                    )
            if not isinstance(exc, OSError):
                raise
            permanent = is_permanent_connect_error(exc)
            # A fixed word, read by forwarder_status(): this is what the alert and /status carry.
            _forward_start_failure = "permanent" if permanent else "transient"
            if permanent:
                # Never deferred, even with a spool: waiting cannot fix a bad certificate or name.
                _log.error(
                    "off-box log forwarding to %s:%d (%s) failed permanently: %s; fix the collector "
                    "certificate or host name. Continuing without the forwarder.",
                    forward.host,
                    forward.port,
                    forward.protocol,
                    exc,
                )
            else:
                # A down collector with no spool would otherwise crash startup at socket-connect
                # time. Warn (now visible on the just-installed stdout handler) and run without it.
                _log.warning(
                    "off-box log forwarding to %s:%d (%s) is unavailable: %s; continuing without it",
                    forward.host,
                    forward.port,
                    forward.protocol,
                    exc,
                )
        else:
            # The formatter and the PHI filter chain go on the QUEUE handler, not on fwd_handler.
            # _ForwardQueueHandler carries the reasoning; the short form is that a record must be
            # redacted before it is queued, not after.
            startup_error = getattr(fwd_handler, "startup_error", None)
            if startup_error is not None:
                # Deferred, not skipped (BACKLOG #1966): the spool holds records until it answers.
                _log.warning(
                    "off-box log forwarding to %s:%d (%s) is not reachable yet: %s; records are "
                    "spooled to %s and sent once the collector can be reached",
                    forward.host,
                    forward.port,
                    forward.protocol,
                    startup_error,
                    forward.spool_dir,
                )
            root.addHandler(_build_queued_forwarder(fwd_handler, fmt=forward.fmt, spool=spool))
            forwarder_installed = True
            if spool is None and forward.spool_dir and forward.spool_max_bytes <= 0:
                # Logged once the forwarder is installed, so the line is sent to the collector too
                # (best effort, like every forwarded line), and only when it is. A start whose
                # forwarder does not install says so through the arm above that it takes: at least
                # a WARNING for a transient connect failure and an ERROR for a permanent one, both
                # of which [logging].level can still filter, while a refused hop raises. A clean
                # spool-off start was otherwise silent (vault BACKLOG #1199). Through Logger.handle,
                # which skips the logger's level, so [logging].level does not filter this line.
                # Unlike __main__._write_start_audit it does not check logging.disable() and records
                # no caller location (at least the line number and function name).
                _log.handle(
                    _log.makeRecord(
                        _log.name,
                        logging.WARNING,
                        __file__,
                        0,
                        "off-box log forwarding to %s:%d (%s) runs without loss protection: the "
                        "on-disk log spool is turned off ([logging].forward_spool_max_bytes = 0), "
                        "so a record whose send fails is dropped, not kept on disk for a later send",
                        (forward.host, forward.port, forward.protocol),
                        None,
                    )
                )

    # Let uvicorn's loggers flow to the root handler(s) (one shared format/stream/forwarder).
    for name in _UVICORN_LOGGERS:
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True
        uvicorn_logger.setLevel(numeric)

    return forwarder_installed


def build_stderr_handler() -> logging.Handler:
    """A **stderr** handler carrying the shared text formatter and the PHI-redaction + control-char-
    scrub filter chain — the single definition of "a MessageFoundry log sink on stderr".

    Redaction here is a property of the **handler**, not of the logger or the call site (see
    :func:`_install_phi_filters`), so anything that builds its own stderr handler builds an
    *unfiltered* one unless it asks for the chain. At least two callers need one:
    :func:`configure_stderr_logging`, for a process whose stdout is a binary channel, and
    :func:`ensure_logger_sink`, for a process that installed no handler at all. Stating the chain
    once means they cannot drift apart.

    The handler level is left at ``NOTSET`` — matching the handlers :func:`configure_logging`
    installs, so a record's only level gate is its logger's. ``sys.stderr`` is bound at build time,
    exactly as :func:`configure_logging` binds ``sys.stdout``.
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_make_formatter("text"))
    _install_phi_filters(handler)
    return handler


def _fallback_sink_name(logger: logging.Logger) -> str:
    """The handler name :func:`ensure_logger_sink` tags its own sink with, derived from ``logger``.

    Deliberately **not** spelled "last resort", though that is what it is: this package already has a
    ``messagefoundry.last_resort`` logger for excepthook reporting, and the standard library has
    ``logging.lastResort``. Three unrelated things under one grep is the adjacent-name confusion
    CLAUDE.md §11 keeps apart by rule.
    """
    return f"{logger.name}.fallback-sink"


def ensure_logger_sink(logger: logging.Logger) -> None:
    """Guarantee the next record on ``logger`` reaches a handler, in a process that configured none
    (BACKLOG #1199). Idempotent, and self-removing once the process configures a real sink.

    **The defect this closes.** A process with an EMPTY root handler list sends every record to
    ``logging.lastResort``, which is WARNING-only, so an INFO record is dropped outright rather than
    degraded. The measured instance is the off-box audit tee
    (:mod:`messagefoundry.store.audit_tee`), whose whole purpose is that a copy of every audit record
    leaves the box.

    **Which processes still reach that shape.** When #1199 landed, every CLI subcommand but ``serve``
    and ``supervise`` did. Since BACKLOG #1441, ``__main__.main`` gives most subcommands a filtered
    stderr root handler before dispatch (``__main__._CONFIGURES_OWN_LOGGING`` names the exceptions
    and points at what covers their windows), so they normally find a handler and do not build one
    here. Any process that logs without going through ``main()`` still can. This used to say "only
    two call sites in the package install a root handler", which was an enumeration over a search
    that could not see a bare ``root.addHandler`` (the tray entrypoint has one). Read the install
    sites from the tree.

    **What it does.** Takes our own handler off ``logger``, then asks ``logging.Logger.hasHandlers``
    whether anything else would receive the record. That predicate is not an approximation of the
    question: checked against the interpreter's source, it walks the chain — own handlers, then each
    parent while ``propagate`` holds — with the SAME stop condition ``callHandlers`` uses, so it is
    true exactly when ``callHandlers`` would find at least one handler, which is the condition that
    decides whether the standard library diverts to its last resort. Handler LEVEL is deliberately
    not consulted, for the same reason ``callHandlers`` does not consult it in that count: the
    question is whether the process configured a sink at all, not whether that sink chose to keep
    this record. On false, put ours back — the standard library's idea, at ``NOTSET`` instead of
    WARNING and carrying the PHI filter chain. On true, ours simply stays off.

    Removing first is what lets the standard library answer the question — ``hasHandlers`` cannot be
    told to ignore one handler — and the removed object goes straight back rather than being rebuilt,
    so a handler-less process builds one handler for its lifetime, not one per call.

    **Lazy and per-call, unlike the two shipped patterns**, which are entry-point configuration
    (``pipeline/_sandbox_worker``) and import-time remediation (``parsing/__init__``). Neither works
    here: :func:`configure_logging` clears the **root** logger's handlers and never touches a named
    one, so a sink installed once at import or at an entry point would survive into ``serve`` and
    double-emit for the life of the service. Re-checking is what makes self-removal possible.

    **Stderr, not stdout**, and that is a requirement rather than a preference: subcommands print a
    machine-readable payload to stdout under ``--json``, and a log line there would corrupt the
    document a caller parses.

    **Not a forwarder.** This puts the record in front of an operator and into whatever the service
    manager captures; it does not transmit anything off the host. The durable off-box forwarder, and
    the question of what the ASVS off-box logging requirement asks beyond it, stay open on BACKLOG
    #1199.

    Costs nothing on a configured process: it takes the ``hasHandlers`` branch and builds nothing, so
    no new work lands on the event-loop thread a caller may be running on.
    """
    name = _fallback_sink_name(logger)
    ours = [h for h in logger.handlers if h.name == name]
    for handler in ours:
        logger.removeHandler(handler)
    if logger.hasHandlers():
        return
    if ours:
        logger.addHandler(ours[0])
        return
    # Unsynchronized on purpose. Two threads racing here both install, and the loser's handler is
    # dropped on the next call — so the worst case is ONE duplicated line, never a dropped one, and it
    # self-heals. A lock on every call would buy nothing against that. Since #1441 main() installs a
    # root handler for most subcommands first, so the callers left are the ones the docstring names.
    handler = build_stderr_handler()
    handler.set_name(name)
    logger.addHandler(handler)


def configure_stderr_logging(level: int = logging.WARNING) -> logging.Handler:
    """Install a **stderr-only** root handler carrying the same PHI-redaction + control-char-scrub
    filter chain :func:`configure_logging` puts on stdout, and return it.

    For a MessageFoundry process whose **stdout is not a log channel**. At least three shapes reach
    here, which is why this is not sandbox-specific machinery. (1) A child whose stdout is a **binary
    channel**: the ADR 0087 sandbox worker, whose stdout carries the MFW2 IPC frames, so a stray log
    byte written there would corrupt a frame. (2) A **CLI subcommand invoked with ``--json``**, whose
    stdout carries one machine-parsed document; ``__main__.main`` calls this before dispatch and
    carries the measurement (BACKLOG #1489). (3) **Most other CLI subcommands**, when the root has no
    handler yet (BACKLOG #1441); ``__main__.main`` carries the reasoning. The obvious way to express any,
    ``logging.basicConfig(stream=sys.stderr)``, gets the stream right and the *filters* wrong: it
    installs a handler with **no filters at all**, so a child's records would reach the stderr the
    parent captures and relays (ADR 0176) with neither PHI redaction nor CR/LF neutralization
    (BACKLOG #1054). :func:`build_stderr_handler` is what supplies the chain and the shared text
    formatter here, and says why that has to be asked for.

    Replaces any handlers already on the root logger, exactly as :func:`configure_logging` does, so it
    is idempotent and safe to call from a test.
    """
    handler = build_stderr_handler()

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level)
    return handler


#: The standard library's own ``logging.lastResort``, so :func:`install_filtered_last_resort` can
#: tell it from one a host set (BACKLOG #3768). ``logging`` keeps it as ``_defaultLastResort``;
#: reading ``lastResort`` at import instead would take a host's choice made before that import.
_STDLIB_LAST_RESORT: logging.Handler | None = getattr(
    logging, "_defaultLastResort", logging.lastResort
)


class _FilteredLastResort(logging.StreamHandler[TextIO]):
    """The standard library's ``logging.lastResort`` with the PHI filter chain added.

    Like the stdlib's own: level ``WARNING``, and ``sys.stderr`` looked up at every emit rather
    than bound when built, so a later swap of ``sys.stderr`` is followed. ``StreamHandler.__init__``
    is skipped for that reason, as the stdlib's ``_StderrHandler`` skips it. Assigning the stream,
    as ``setStream`` does, raises ``AttributeError`` as it does on the stdlib's, rather than being
    dropped while the caller is told nothing (BACKLOG #4716)."""

    def __init__(self) -> None:
        logging.Handler.__init__(self, logging.WARNING)
        self.setFormatter(_make_formatter("text"))
        _install_phi_filters(self)

    @property
    def stream(self) -> TextIO:
        return sys.stderr

    @stream.setter
    def stream(self, value: TextIO) -> None:
        raise AttributeError("the filtered lastResort always writes to the current sys.stderr")


def install_filtered_last_resort() -> logging.Handler | None:
    """Replace ``logging.lastResort`` with one carrying the PHI filter chain, and return it (BACKLOG
    #3768). Checked in this order: where the root logger already has a handler, return None and
    change nothing, even when ``lastResort`` is already the filtered one; where ``lastResort`` is
    already the filtered one, return it and build nothing; where it is neither that nor the
    standard library's own, return None and change nothing.

    The standard library hands a record to ``logging.lastResort`` when no handler took it: no
    handler on the logger or any ancestor it propagates to. That handler prints ``WARNING`` and
    above to stderr with no filter, and under NSSM that stderr is ``service.err.log``. The
    ``main()`` of every command that runs :func:`messagefoundry.cli_common.run_cli` calls this
    right after hardening its console streams, before it parses the arguments, and
    ``tests/test_logging.py`` pins that for every such caller. For every command it covers
    argument parsing; ``serve`` and ``supervise`` also call :func:`configure_logging` only
    part-way through (``__main__._serve``, ``__main__._supervise``), so it covers their start
    too. Records keep the level gate and the rule for when they arrive, and each is now redacted
    and scrubbed. A record a handler took never reaches it, so nothing is written twice. It is
    left in place for the life of the process, and a second call builds nothing.

    **Only on an empty root and the stdlib's own** ``lastResort``, as ``run_cli``'s sink: the
    choice is process-wide, and a host that configured logging first, such as an embedding host
    or pytest's capture, or that set ``lastResort`` itself, even to None, owns it. What this
    leaves unfiltered, and where and how what it takes is written, is stated once, in
    ``docs/PHI.md`` section 7 row 1."""
    if logging.getLogger().handlers:
        return None
    if not isinstance(logging.lastResort, _FilteredLastResort):
        if logging.lastResort is not _STDLIB_LAST_RESORT:
            return None
        logging.lastResort = _FilteredLastResort()
    return logging.lastResort


def level_refused_on_production(level: str, *, production: bool) -> bool:
    """Whether ``level`` is refused on an instance whose production tier is ``production``.

    This is serve's Gate #1 predicate, and the ONE place it is written: ``serve`` refuses to START at
    such a level and :func:`set_runtime_level` refuses to SWITCH to it, so the start-up and run-time
    paths cannot disagree (vault BACKLOG #2777). DEBUG can surface PHI (full message bodies, raw field
    values) into the general log and any off-box forwarder, which is why a production instance refuses
    it on both paths. ``production`` is the caller's resolved tier; a caller that cannot resolve it
    passes ``True``, the strictest answer.

    It compares the numeric threshold, not the name, so a level more verbose than DEBUG (``NOTSET``,
    or one a later change adds to :data:`LOG_LEVELS`) is refused too, and a name ``logging`` does not
    know is refused rather than waved through."""
    if not production:
        return False
    try:
        return _resolve_level(level) <= logging.DEBUG
    except ValueError:
        return True


class LogLevelRefused(Exception):
    """:func:`set_runtime_level` refused a level the instance's production tier does not allow.

    Deliberately NOT a ``ValueError``: an invalid level name is a bad request, while this is a valid
    level that policy refuses, and a caller mapping the two to HTTP must be able to tell them apart."""


#: Why a production instance refuses DEBUG, shared by serve's start-up refusal and the
#: :class:`LogLevelRefused` raised at run time, so the two cannot drift apart. It names the posture and
#: the legitimate route without inviting a reader to relabel a production instance, which would put
#: PHI in its logs by another door (SDS-3.4).
PRODUCTION_DEBUG_REFUSED = (
    "DEBUG logging is refused on a production instance (the --env prod tier, or "
    "[security].production_instance = true): it can surface PHI (full message bodies, raw field "
    "values) into logs. Use INFO or higher here. DEBUG is available only on an instance that is "
    "non-production from start-up, so reproduce the problem on a separate non-production instance "
    "fed synthetic or de-identified messages, never a copy of the production feed; do not relabel "
    "this one."
)


def set_runtime_level(level: str, *, production: bool) -> str:
    """Change the live root + uvicorn log level at runtime (BACKLOG #171, ADR 0130), WITHOUT rebuilding
    handlers — the surgical counterpart of :func:`configure_logging`, which owns the stream/off-box
    handlers + PHI/scrub filters. ``level`` is validated against :data:`LOG_LEVELS` (a ``ValueError`` is
    raised otherwise, so a caller can 4xx a bad value) and applied to the **root logger** and the three
    ``_UVICORN_LOGGERS`` — exactly the level surface ``configure_logging`` sets, so the override re-levels
    whatever handlers are installed (leaving room for a later file handler to build on this cleanly).

    ``production`` is the instance's production tier, and it is keyword-only and required so that no
    run-time caller can switch the level without answering the posture question. A level
    :func:`level_refused_on_production` refuses raises :class:`LogLevelRefused` and leaves the level
    untouched: a production instance that serve refused to START at DEBUG cannot be switched to DEBUG
    once running (vault BACKLOG #2777, ADR 0130 amendment of 2026-10-06).

    The override is **process-in-memory and ephemeral**: a **process restart** re-runs
    ``configure_logging(settings.logging.level, …)`` and re-asserts the configured baseline, so the
    override is gone; a **``/config/reload`` does NOT re-run ``configure_logging``**, so a runtime override
    **survives a reload** and resets only on restart (ADR 0130 §1). Returns the normalized (upper-case)
    level name applied."""
    normalized = level.upper()
    if normalized not in LOG_LEVELS:
        raise ValueError(f"invalid log level: {level!r}; expected one of {'/'.join(LOG_LEVELS)}")
    if level_refused_on_production(normalized, production=production):
        raise LogLevelRefused(f"{PRODUCTION_DEBUG_REFUSED} The level was not changed.")
    numeric = _resolve_level(normalized)
    logging.getLogger().setLevel(numeric)
    for name in _UVICORN_LOGGERS:
        logging.getLogger(name).setLevel(numeric)
    return normalized


def current_log_level() -> str:
    """The root logger's current effective level name (``"DEBUG"``…``"CRITICAL"``) — reflects the startup
    ``configure_logging`` baseline or a later :func:`set_runtime_level` override (BACKLOG #171)."""
    return logging.getLevelName(logging.getLogger().level)


#: Seconds between the NTP epoch (1900-01-01) and the Unix epoch (1970-01-01) — RFC 4330.
_NTP_UNIX_EPOCH_DELTA = 2_208_988_800
#: Default bound (seconds) on the startup SNTP probe so a silent/absent peer never blocks serve().
_SNTP_TIMEOUT = 2.0


def query_sntp_offset(peer: str, *, port: int = 123, timeout: float = _SNTP_TIMEOUT) -> float:
    """Query an SNTP server (RFC 4330) and return the local-minus-server clock offset, in seconds.

    A minimal stdlib UDP SNTP client (no new dependency): send a 48-byte client request, read the
    server's *transmit* timestamp from the reply, and return how far the local clock leads (positive)
    or lags (negative) the peer. **Bounded + best-effort:** the socket carries ``timeout`` so a silent
    or absent peer raises ``socket.timeout`` (a subclass of ``OSError``) instead of blocking. This
    powers the opt-in startup clock-sync gate (ASVS 16.2.2) only — it is never on the message path, and
    SNTP is unauthenticated (a coarse drift check for a trusted management network, not NTS).

    Raises ``OSError`` (incl. ``socket.timeout``/``socket.gaierror``) if the peer can't be reached or
    returns a short/invalid reply."""
    request = b"\x1b" + 47 * b"\x00"  # LI=0, VN=3, Mode=3 (client); remaining fields zero
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(request, (peer, port))
        data, _ = sock.recvfrom(48)
    if len(data) < 48:
        raise OSError(f"short SNTP reply from {peer!r}: {len(data)} bytes")
    # Transmit timestamp is bytes 40..47: 32-bit seconds (NTP epoch) + 32-bit fractional seconds.
    seconds = int.from_bytes(data[40:44], "big")
    fraction = int.from_bytes(data[44:48], "big") / 2**32
    server_unix = (seconds - _NTP_UNIX_EPOCH_DELTA) + fraction
    return time.time() - server_unix
