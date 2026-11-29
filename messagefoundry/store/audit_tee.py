# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Off-box audit tee — the single redaction path shared by every store backend (sec-offbox-log).

Each store backend's ``record_audit`` (``SqliteStore``, ``PostgresStore``, ``SqlServerStore``) calls
:func:`emit_audit_tee` immediately after the row is durably committed. So does a write that
commits an audit row in its own transaction, through ``AuditAppend.tee`` (BACKLOG #2100). At least
those paths reach it. So a **metadata** copy of the audit record, with HL7-shaped spans scrubbed
from its ``detail``, is emitted for off-box shipping. That scrub is best-effort and does not make
the copy PHI-free (BACKLOG #1133). The copy goes via the ``messagefoundry.audit`` logger — which
propagates to the root stdout + optional syslog/SIEM forwarder configured by
:mod:`messagefoundry.logging_setup`. So the records a collector has already received survive a
host/DB compromise (ASVS 16.x).

One helper means there is exactly **one** place the off-box redaction lives, identical
across all three backends — not three copies that could drift.

**Propagation is only half the guarantee.** A record reaches that forwarder only if the process
installed a handler for it to propagate to, which is a property of the *process*, not of this module
— so :func:`~messagefoundry.logging_setup.ensure_logger_sink` supplies one when nothing else has
(BACKLOG #1199; that function states the defect, and this file does not restate it). This module
transmits nothing itself. The copy reaches every handler the process installed. The one built to
ship it off the host is the syslog forwarder that :mod:`messagefoundry.logging_setup` installs when
forwarding is configured and the forwarder comes up. The forwarder's protocol is whatever
``[logging].forward_protocol`` says: TLS is ADR 0080, and the on-disk spool for a collector that is
down is ADR 0200. The other handlers keep the copy on the host, though a copy in the engine's log file
can still leave through ``GET /logs/tail`` or a support bundle.

The forwarder carries the copy in its own lane of the in-memory hand-off queue, so a flood of
general log lines cannot drop it from that queue (vault BACKLOG #2612). The on-disk spool behind the
queue is shared and size-capped, so a flood there can still cost audit lines; ``docs/CONFIGURATION.md``
says how. No handler is attached to the ``messagefoundry.audit`` logger for that, so each sink still
sees the copy once, through propagation.
"""

from __future__ import annotations

import json
import logging
import re
from collections import Counter
from collections.abc import Callable

from messagefoundry.controlchars import scrub_control_chars
from messagefoundry.logging_setup import (
    _SHIPPED_READING_MAX_PASSES,
    AUDIT_LOGGER_NAME,
    _chain_message_passes,
    _log_finished_audit_line,
    _message_pass_filters,
    ensure_logger_sink,
    scrub_log_text,
    sink_readings,
)
from messagefoundry.redaction import (
    _DEFAULT_LIMIT,
    _REDACT_WINDOW,
    _REDACTED,
    clamp_untrusted,
    safe_text,
    safe_text_bound,
)
from messagefoundry.secretscrub import dsn_readings_as_before_batch_20010

__all__ = [
    "AuditObserver",
    "add_audit_observer",
    "audit_logger",
    "emit_audit_tee",
    "remove_audit_observer",
]

log = logging.getLogger(__name__)

#: A synchronous callable told about each committed audit row: ``(action, actor, channel_id, client,
#: detail)``. ``detail`` is the row's own, unredacted; an observer must not forward it anywhere.
AuditObserver = Callable[[str, str | None, str | None, str | None, str | None], None]

#: The observers this process has registered (vault BACKLOG #2613). A tuple, rebound whole on each
#: change, so a call iterates a snapshot and needs no lock.
_OBSERVERS: tuple[AuditObserver, ...] = ()
#: Whether this process has logged an observer failure; see :func:`emit_audit_tee`.
_OBSERVER_FAILURE_LOGGED = False


def add_audit_observer(observer: AuditObserver) -> None:
    """Tell ``observer`` about each audit row this process tees, after its commit (#2613).

    The tap the security-signal rule layer reads, chosen so it costs the request path no store
    round trip: the row is already committed, and the observer sees it in memory. It is per
    PROCESS, like the tee: an engine shard's rows reach that shard's observers only."""
    global _OBSERVERS
    _OBSERVERS = (*_OBSERVERS, observer)


def remove_audit_observer(observer: AuditObserver) -> None:
    """Undo one :func:`add_audit_observer`; a no-op when ``observer`` is not registered."""
    global _OBSERVERS
    remaining = list(_OBSERVERS)
    if observer in remaining:
        remaining.remove(observer)
    _OBSERVERS = tuple(remaining)


# Pinned to INFO so audit evidence forwards regardless of the deployment's general log level: the
# logging_setup root handlers are NOTSET, so a record's only level gate is this logger's own level.
# It propagates to those root handlers, so no logging_setup change is needed to reach the forwarder.
audit_logger = logging.getLogger(AUDIT_LOGGER_NAME)
audit_logger.setLevel(logging.INFO)

#: Whether this process has logged a tee failure; see the handler in :func:`emit_audit_tee`.
_TEE_FAILURE_LOGGED = False


#: The keys of a JSON ``detail`` whose values the tee withholds, in the objects
#: :func:`_withhold_detail` reaches; its docstring names at least what it misses. ``recovery_wrap`` is
#: the store master key wrapped under the recovery key, which a host-provider store's genesis row
#: keeps (``store.store.audit_genesis_detail``). The row keeps it, behind the audit read gates; the
#: tee's copy does not. ``tests/test_audit_tee_recovery_wrap.py`` holds this name to the writer's.
_WITHHELD_DETAIL_FIELDS = frozenset({"recovery_wrap"})
#: The action of the audit chain's genesis and range rows, ``store.store.AUDIT_KEY_EPOCH_ACTION``,
#: which only the engine writes. Only these rows' details are withheld from. A literal, since
#: ``store.store`` imports this module; ``tests/test_audit_tee_recovery_wrap.py`` holds it to the
#: constant.
_KEY_EPOCH_ACTION = "audit.key_epoch"
#: What a withheld value ships as, so a reader sees the field exists.
_DETAIL_WITHHELD = "<withheld>"
#: What a ``detail`` ships as, whole, when withholding a field in it faults.
_DETAIL_WITHHELD_WHOLE = json.dumps({"withheld": _DETAIL_WITHHELD})
#: What a field scrubbed whole is shipped as: the redactor's own placeholder.
_FIELD_REDACTED = _REDACTED


#: Whether this process has logged a fault while withholding; see :func:`_withhold_detail`.
_WITHHOLD_FAULT_LOGGED = False


def _names_a_withheld_field(text: str) -> bool:
    return any(name in text for name in _WITHHELD_DETAIL_FIELDS)


def _withhold_detail(detail: str | None) -> str | None:
    """``detail`` as the tee may copy it: where it is JSON holding a withheld key in any object it
    nests, with each such key's value as :data:`_DETAIL_WITHHELD`, and otherwise unchanged.

    The text is parsed only where it holds a withheld field's name, and re-encoded only where a
    value was replaced, by ``json.dumps``'s defaults. That is the genesis writer's encoder, and the
    parse keeps its sorted key order; another writer's separators or number forms can change. An
    object's string value that is itself such a JSON text, and a detail that is a JSON string
    holding one, is withheld the same way. What is not matched includes at least a key spelled
    with a JSON escape, unless the name also appears unescaped elsewhere in the text, a JSON text
    held in a string inside a list or in an object key, and text that strict JSON parsing refuses, such as one with a raw control character, a byte order mark or trailing text;
    no engine writer writes the wrap in any of those. Any other fault, such as a nest too deep to
    read or an integer too long to parse, ships the text being read as
    :data:`_DETAIL_WITHHELD_WHOLE`, since the value may still be in it: the whole detail, or, for
    a fault in a JSON text held in a string value, that value. It is logged once per process. A
    detail longer than the redaction window, :data:`~messagefoundry.redaction._REDACT_WINDOW`, that
    holds a withheld field's name is not parsed, and ships whole as withheld."""
    if not detail or not _names_a_withheld_field(detail):
        return detail
    if len(detail) > _REDACT_WINDOW:
        # Bound the work as the other passes are: a longer detail naming a field is not parsed.
        return _DETAIL_WITHHELD_WHOLE
    changed = False

    def hook(obj: dict[str, object]) -> dict[str, object]:
        nonlocal changed
        for key, value in obj.items():
            if key in _WITHHELD_DETAIL_FIELDS:
                obj[key], changed = _DETAIL_WITHHELD, True
            elif isinstance(value, str) and (inner := _withhold_detail(value)) is not value:
                obj[key], changed = inner, True
        return obj

    try:
        try:
            parsed = json.loads(detail, object_hook=hook)
        except json.JSONDecodeError:  # not JSON; an over-long integer is a plain ValueError
            return detail
        if isinstance(parsed, str) and (inner := _withhold_detail(parsed)) is not parsed:
            parsed, changed = inner, True
        return json.dumps(parsed) if changed else detail
    except Exception as exc:  # noqa: BLE001 - fail closed; the tee must still ship the record
        global _WITHHOLD_FAULT_LOGGED
        if not _WITHHOLD_FAULT_LOGGED:
            _WITHHOLD_FAULT_LOGGED = True
            log.warning(
                "the audit tee could not withhold a field in a detail (%s); the text it was "
                "reading ships whole as withheld, and further such faults in this process are not "
                "logged",
                type(exc).__name__,
            )
        return _DETAIL_WITHHELD_WHOLE


#: A raw C0 control, U+0000 to U+001F, which ``json.dumps`` escapes.
_RAW_C0 = re.compile(r"[\x00-\x1f]")
#: One JSON string escape, matched from the left, so the second half of an escaped backslash is
#: never read as the start of an escape: in a JSON text, ``CORP\\bJONES`` is a backslash and a
#: letter, not a backspace.
_JSON_ESCAPE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|.)", re.DOTALL)
#: The JSON escapes that spell a C0 control: the short forms and ``\u0000`` to ``\u001f``.
_C0_ESCAPE = re.compile(r"\\(?:[btnfr]|u00[01][0-9a-fA-F])")
#: The C0 controls Python's ``\s`` does not match: all but tab, LF, VT, FF, CR and U+001C to
#: U+001F.
_NONSPACE_C0 = re.compile(r"[\x00-\x08\x0e-\x1b]")
#: A JSON escape on the tee line, its backslash itself escaped any number of times. LINEAR: a
#: match starts only at the first backslash of a run and takes the run possessively, so a long
#: run, at the end of the text above all, is walked once, not once per backslash in it. The
#: unanchored ``\\+`` form was quadratic there.
_LINE_ESCAPE = re.compile(r"(?<!\\)\\++(?:u[0-9a-fA-F]{4}|[^\\]|\Z)")
#: Placeholders the passes write, which are not text of the value: :data:`_FIELD_REDACTED`
#: and :data:`~messagefoundry.secretscrub.CREDENTIAL_PLACEHOLDER`. Spelled out so the static regex
#: scan can read it; ``tests/test_audit_offbox_tee.py`` holds it to the two constants.
_PLACEHOLDERS = re.compile(r"\[redacted\]|<redacted>")
#: A run of letters or digits: a word.
_WORD = re.compile(r"[^\W_]+")
#: Whether this process has logged a field scrub fault; see :func:`_scrub_field`.
_FIELD_SCRUB_FAULT_LOGGED = False
#: Whether this process has logged a fault that hid a whole field in emit_audit_tee; apart from
#: :data:`_FIELD_SCRUB_FAULT_LOGGED`, so one class of fault cannot silence the other.
_RECORD_SCRUB_FAULT_LOGGED = False
#: The end of :func:`~messagefoundry.redaction.clamp_untrusted`'s note, and what :func:`_tee_line`
#: writes in its place.
_CLAMP_NOTE_END = re.compile(r"more chars unscanned\]\Z")
_TEE_CUT_NOTE_END = "more chars, cut to fit the line]"
#: The record's free-text fields, the ones :func:`_tee_line` may cut to keep the line bounded.
_TEXT_FIELDS = ("action", "actor", "channel_id", "client", "detail")


def _read(text: str, stand_in: str) -> str:
    """``text`` read with every C0 control as a space, or, for ``""``, with every control the
    patterns do not already read as whitespace removed. Removing a tab or a line break would
    glue two lines into one word, a name or a date that is not in the text."""
    return (_RAW_C0 if stand_in else _NONSPACE_C0).sub(stand_in, text)


def _words(text: str, stand_in: str) -> Counter[str]:
    """The words ``text`` shows outside the placeholders, read as :func:`_read` reads it.
    Counted, so a reading that hides one of two equal words is seen to hide it."""
    return Counter(_WORD.findall(_read(_PLACEHOLDERS.sub(" ", text), stand_in)))


def _letters(words: Counter[str]) -> Counter[str]:
    """The letters and digits of ``words``, counted, whatever the breaks between them."""
    letters: Counter[str] = Counter()
    for word, count in words.items():
        for ch in word:
            letters[ch] += count
    return letters


def _line_words(line: str) -> tuple[Counter[str], Counter[str]]:
    """The words a tee line shows outside the placeholders, counted, in two readings: each JSON
    escape on it, however many backslashes encode it, read as a break; and the line read as JSON
    text, left to right, so an escaped backslash is one break and what follows it is text, as in
    a literal ``\\\\u1234``, whose digits the first reading takes as part of an escape."""
    text = _PLACEHOLDERS.sub(" ", line)
    return (
        Counter(_WORD.findall(_LINE_ESCAPE.sub(" ", text))),
        Counter(_WORD.findall(_JSON_ESCAPE.sub(" ", text))),
    )


def _shows_no_more(line: str, bar: tuple[Counter[str], Counter[str]]) -> bool:
    """Whether ``line`` shows no word, counted, beyond ``bar``, a :func:`_line_words` reading, in
    either reading: a word the bar's line hid in one reading is not let through by the other."""
    return all(shown <= limit for shown, limit in zip(_line_words(line), bar, strict=True))


def _parses(text: str) -> bool:
    try:
        json.loads(text)
    except (ValueError, RecursionError):  # a deep nest raises the second
        return False
    return True


def _decode_c0_escapes(text: str) -> str:
    """``text`` with each JSON escape that spells a C0 control replaced by that control."""
    return _JSON_ESCAPE.sub(
        lambda m: json.loads(f'"{m.group()}"') if _C0_ESCAPE.fullmatch(m.group()) else m.group(),
        text,
    )


#: Each C0 control as ``json.dumps`` spells it inside a string.
_C0_SPELLING = {chr(code): json.dumps(chr(code))[1:-1] for code in range(0x20)}


def _encode_c0(text: str) -> str:
    """The inverse of :func:`_decode_c0_escapes`, for a text that held no raw control before it.
    Each control is spelled as ``json.dumps`` spells it, ``\\n`` rather than ``\\u000a``."""
    return _RAW_C0.sub(lambda m: _C0_SPELLING[m.group()], text)


def _window(value: str, *, detail: bool) -> tuple[str, str]:
    """``(head, note)``: the part of ``value`` the field scrub reads, and the note naming what it
    left unread, ``""`` when the value fit and ``head is value``. A ``detail``'s window is
    :func:`~messagefoundry.redaction.safe_text`'s; any other field's is the handler chain's,
    :func:`~messagefoundry.redaction.clamp_untrusted`, and its note keeps that cut's newline
    joiner."""
    if detail:
        return safe_text_bound(value)
    clamped = clamp_untrusted(value)
    if clamped is value:
        return value, ""
    cut = clamped.rfind("\n")  # the cut appends its note after a newline of its own
    return clamped[:cut], clamped[cut:]


def _bounded_detail(kept: str, note: str, old: str) -> str:
    """``kept``, the scrubbed detail, bounded by :func:`~messagefoundry.redaction.safe_text` as
    the value was, with ``note``, the bound note ``safe_text`` gave the value, which the scrub's
    own window cut off. Where ``old``, the value's own ``safe_text`` form, parses as JSON and the
    bounded result does not, it ships as the JSON string ``"[redacted]"`` instead.

    ``kept`` is redacted knowing that ``note`` follows it, as ``old`` is, so a value the cut left
    last is not judged as ending the text (BACKLOG #5925,
    :func:`~messagefoundry.redaction.redact_bounded_head`); with no note, this is
    ``safe_text(kept)``."""
    shipped = safe_text(kept, follows=note) + note
    if _parses(old) and not _parses(shipped):
        return json.dumps(_FIELD_REDACTED)
    return shipped


# The readings compared here read the DSN passes as before batch 20010; the function says why.
@dsn_readings_as_before_batch_20010()
def _scrub_field(value: str, *, detail: bool = False) -> str:
    """One tee field, scrubbed by the handlers' text passes before ``json.dumps`` escapes a C0
    control in it (BACKLOG #3045). A value the scrub finds no C0 control in, within the window
    :func:`_window` names, is returned unchanged.

    Otherwise the windowed value is scrubbed as written, the plain result. Two readings, every
    control as a space and every control the patterns do not read as whitespace removed
    (:func:`_read`), are scrubbed too, of the plain result and, where the plain pass changed
    anything, of the value. If a reading of the plain result shows fewer of its letters and
    digits, or a reading of the value does not show every word the plain result shows, counted,
    the whole field is returned as :data:`_FIELD_REDACTED`.

    Where the plain result changed nothing, the value is returned. Otherwise the plain result is
    returned only if, encoded, it shows no word, counted, beyond what the handler chain alone
    leaves of the encoded value, and the whole field is returned if not. A field other than
    ``detail`` gets the window's note appended to its plain result; :func:`_bounded_detail`
    appends a ``detail``'s.

    With ``detail``, a value that parses as JSON and holds no raw control has each JSON escape
    that spells a C0 control decoded first and encoded again after, and the whole field is then
    the JSON string ``"[redacted]"``, as it is where the result no longer parses. On a fault the
    whole field is returned. :func:`_finished` then scrubs what this returns, control or none."""
    as_json = False
    try:
        probe, note = _window(value, detail=detail)
        as_json = (
            detail
            and _C0_ESCAPE.search(probe) is not None
            and not _RAW_C0.search(probe)
            and _parses(probe)
        )
        written = probe
        if as_json:
            probe = _decode_c0_escapes(probe)
        if not _RAW_C0.search(probe):
            return value
        whole = json.dumps(_FIELD_REDACTED) if as_json else _FIELD_REDACTED
        first = scrub_log_text(probe)
        # A reading of the plain result keeps its placeholders, so it can only hide more, and a
        # drop in the letters it shows says so whatever the word breaks. A reading of the value
        # can also show what the plain result hid, so it is compared word for word.
        for stand_in in (" ", ""):
            shown = _words(first, stand_in)
            if not _letters(shown) <= _letters(
                _words(scrub_log_text(_read(first, stand_in)), stand_in)
            ):
                return whole
        if first != probe and any(
            not _words(first, stand_in) <= _words(scrub_log_text(_read(probe, stand_in)), stand_in)
            for stand_in in (" ", "")
        ):
            return whole
        if first == probe:
            return value
        result = _encode_c0(first) if as_json else first
        if as_json and not _parses(result):
            return whole
        # This result must hide every word the field scrub's passes alone hide over the encoded
        # value. The plain pass can redact a span those passes read differently, a name run that
        # takes a ``Bearer`` label with it, and leave the credential they would have caught. Those
        # passes read without the masked tails and the key-block mask (``scrub_log_text`` says
        # why), so this bar is the chain as it read before them. :func:`_finished` then holds the
        # field, read alone, to what the chain leaves of it by ``sink_readings``; nothing reads the
        # whole line.
        alone = scrub_log_text(json.dumps(written, ensure_ascii=False)[1:-1])
        if not _shows_no_more(json.dumps(result, ensure_ascii=False)[1:-1], _line_words(alone)):
            return whole
        # A detail's note goes on after safe_text bounds it, in _bounded_detail.
        return result if detail else result + note
    except Exception as exc:  # noqa: BLE001 - fail closed; the tee must still ship the record
        _log_scrub_fault(exc)
        return json.dumps(_FIELD_REDACTED) if as_json else _FIELD_REDACTED


def _log_scrub_fault(exc: Exception) -> None:
    """Log a fault in the field scrub once per process, by type and never with the value."""
    global _FIELD_SCRUB_FAULT_LOGGED
    if not _FIELD_SCRUB_FAULT_LOGGED:
        _FIELD_SCRUB_FAULT_LOGGED = True
        log.warning(
            "the audit tee's field scrub failed (%s); the text it was scrubbing is hidden whole, "
            "and further faults in this process are not logged",
            type(exc).__name__,
        )


def _log_record_fault(exc: Exception) -> None:
    """Log, once per process, a fault that hid one field of a record whole, by type only."""
    global _RECORD_SCRUB_FAULT_LOGGED
    if not _RECORD_SCRUB_FAULT_LOGGED:
        _RECORD_SCRUB_FAULT_LOGGED = True
        log.warning(
            "the audit tee's scrub failed (%s); the field it was finishing ships as [redacted], "
            "and further such faults in this process are not logged",
            type(exc).__name__,
        )


def _settled(text: str) -> str | None:
    """``text`` once the handlers' message rewrites, as
    :func:`~messagefoundry.logging_setup._chain_message_passes` runs them, change it no more, or
    ``None`` if they still do after the shipped chain's own cap. A further pass can redact more
    than the first."""
    filters = _message_pass_filters()
    for _ in range(_SHIPPED_READING_MAX_PASSES):
        out = _chain_message_passes(text, filters)
        if out == text:
            return out
        text = out
    return None


def _finished(key: str, written: str, scrubbed: str) -> str:
    """The text to ship for field ``key``, written as ``written`` and scrubbed so far to
    ``scrubbed`` (BACKLOG #5649). No filter reads the finished line, so this must hide what they
    would have.

    ``scrubbed`` is run to :func:`_settled`. Unless that left the field as written, with nothing
    for ``json.dumps`` or the control scrub to escape, the result must also show no word, counted,
    beyond what each modelled sink leaves of the field alone as a JSON member, written and
    scrubbed, the forms the handler chain used to read (:func:`~messagefoundry.logging_setup.sink_readings`). If it shows
    more, or a reading does not settle, the whole field is :data:`_FIELD_REDACTED`."""
    settled = _settled(scrubbed)
    if settled is None:
        return _FIELD_REDACTED
    # Spelled as the line will be, so an escape splits words here as it does in the readings.
    shown = scrub_control_chars(json.dumps(settled, ensure_ascii=False)[1:-1])
    if settled == written and shown == written:  # escapes only lengthen, so nothing was escaped
        return written
    if not _within_bar(key, (written, settled), shown):
        return _FIELD_REDACTED
    return settled


def _within_bar(key: str, forms: tuple[str, ...], shown: str) -> bool:
    """Whether ``shown``, a field's text as the line spells it, shows no word, counted, beyond
    what each modelled sink leaves of each of ``forms`` as the one member ``key`` of a JSON
    object (:func:`~messagefoundry.logging_setup.sink_readings`). The words of the member's own
    key are taken off the bar, so they cannot widen what the field may show.

    Every form is checked: the chain can hide more of the scrubbed text than of the raw text, as
    where a placeholder and the line after it read as one credential value."""
    own_line, own_text = _line_words(json.dumps({key: ""}, ensure_ascii=False))
    for text in dict.fromkeys(forms):
        member = json.dumps({key: text}, ensure_ascii=False)
        for reading in dict.fromkeys(sink_readings(member)):
            by_line, by_text = _line_words(reading)
            if not _shows_no_more(shown, (by_line - own_line, by_text - own_text)):
                return False
    return True


def _finished_detail(detail: str) -> str:
    """``detail`` scrubbed and bounded for the line. It keeps its bound note, and where the
    :func:`~messagefoundry.redaction.safe_text` form parses as JSON the result parses too."""
    # safe_text reads the head knowing its note follows (BACKLOG #5925). The note is read apart for
    # a scrubbed detail, whose own window cut it off; _bounded_detail bounds that one the same way.
    note = safe_text_bound(detail)[1]
    bounded = safe_text(detail)
    # _scrub_field reads the whole window, so text past the 200-character bound, which never ships,
    # can still hide a clean head here, as it does on the code before BACKLOG #5649. Left as it is:
    # a name or credential can straddle the bound, and that reading is what catches its head.
    kept = _scrub_field(detail, detail=True)
    # The bar in _finished is judged against the bounded text alone.
    candidate = bounded if kept is detail else _bounded_detail(kept, note, bounded)
    final = _finished("detail", bounded, candidate)
    if _parses(bounded) and not _same_shape(bounded, final):
        # The passes read a JSON detail as plain text, where a key and its value can read as one
        # credential span, as ``"session": "ref"`` does: the result no longer parses, or parses
        # with keys lost or renamed, or the detail was hidden whole. Each value is then finished
        # on its own, and the whole is held to the same bar. Not where the C0 field scrub changed
        # the detail: a value read alone after its control is decoded loses that scrub's reading,
        # and the bar, read over the escaped text, would not catch what it hid.
        per_value = _finished_json_values("detail", bounded) if kept is detail else None
        # The re-encode can lengthen the detail, a placeholder for a short value or an escape for
        # a character included, so safe_text's bound is held again here. A detail that parses is
        # one safe_text did not truncate, so it was within the limit.
        if per_value is None or len(per_value) > _DEFAULT_LIMIT:
            return json.dumps(_FIELD_REDACTED)
        return per_value
    if final == _FIELD_REDACTED:
        return _bounded_detail(_FIELD_REDACTED, note, bounded)
    return final


def _shape(node: object) -> object:
    """``node``'s keys and nesting, with every scalar as ``None``."""
    if isinstance(node, dict):
        return {k: _shape(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_shape(v) for v in node]
    return None


def _same_shape(text: str, result: str) -> bool:
    """Whether ``result`` parses as JSON with the keys and nesting ``text``, a JSON text, has,
    so that the passes changed values only. A placeholder for the whole detail does not."""
    if result in (_FIELD_REDACTED, json.dumps(_FIELD_REDACTED)) and text != result:
        return False
    try:
        return bool(_shape(json.loads(result)) == _shape(json.loads(text)))
    except (ValueError, RecursionError):
        return False


def _pair_rewritten(key: str, value: object) -> bool:
    """Whether the passes rewrite ``{key: value}`` as a JSON text, with or without
    ``ensure_ascii``. ``value`` can be any JSON value."""
    spellings = (json.dumps({key: value}, ensure_ascii=a) for a in (False, True))
    return any(_settled(pair) != pair for pair in dict.fromkeys(spellings))


class _KeyChanged(Exception):
    """A JSON detail's key that the passes would rewrite; see :func:`_finished_json_values`."""


def _finished_json_values(key: str, text: str) -> str | None:
    """``text``, a JSON text, with each string value in it finished on its own by
    :func:`_finished`, re-encoded by ``json.dumps`` with ``ensure_ascii`` where ``text`` is all
    ASCII and without it otherwise, except that a value of any JSON type whose pair with its key
    the passes rewrite (:func:`_pair_rewritten`) ships as :data:`_FIELD_REDACTED`. ``None`` where
    that result shows a word, counted, beyond what the modelled sinks leave of ``text`` as the
    member ``key``
    (:func:`_within_bar`), where a key in it is text the passes would rewrite, or where the nest
    is too deep to walk, or where an object in it repeats a key, which the re-encode would
    collapse. A value read alone loses the context of the key before it, so the bar over the whole
    text is what holds it to the chain's reading. The re-encode can respell a number, which can
    then fail the bar and hide the whole detail."""

    def walk(node: object) -> object:
        if isinstance(node, str):
            return _finished(key, node, _scrub_field(node))
        if isinstance(node, list):
            return [walk(v) for v in node]
        if isinstance(node, dict):
            if any(_settled(k) != k for k in node):
                raise _KeyChanged
            # A value whose pair with its key the passes rewrite, as they do ``"password": "..."``,
            # is hidden whole: read alone it would lose that key. Any value, not only a string: the
            # passes rewrite ``"password": 123456789``, ``"api_key": true`` and
            # ``"password": ["..."]`` too, and a number, a boolean or a container walked alone
            # would ship verbatim. The pair is read in both spellings a writer's json.dumps gives.
            return {
                k: _FIELD_REDACTED if _pair_rewritten(k, v) else walk(v) for k, v in node.items()
            }
        return node

    def no_repeats(pairs: list[tuple[str, object]]) -> dict[str, object]:
        if len({k for k, _ in pairs}) != len(pairs):
            raise _KeyChanged
        return dict(pairs)

    try:
        parsed = json.loads(text, object_pairs_hook=no_repeats)
        # Spelled as the writer spelled it, so a detail written with ASCII escapes keeps them and
        # the bar reads the same words in both.
        candidate = json.dumps(walk(parsed), ensure_ascii=text.isascii())
    except (_KeyChanged, RecursionError):
        return None
    shown = scrub_control_chars(json.dumps(candidate, ensure_ascii=False)[1:-1])
    # Both forms, as _finished holds a field: the chain can hide more of one than of the other.
    return candidate if _within_bar(key, (text, candidate), shown) else None


def _spelled(value: object) -> int:
    """How many characters ``value`` takes on the tee line, its quotes included."""
    return len(scrub_control_chars(json.dumps(value, ensure_ascii=False)))


def _tee_cut(text: str, window: int) -> str:
    """``text`` cut by :func:`~messagefoundry.redaction.clamp_untrusted` to ``window``, its note
    ending ``cut to fit the line]``: the text past the cut was scanned, and is cut to fit."""
    return _CLAMP_NOTE_END.sub(_TEE_CUT_NOTE_END, clamp_untrusted(text, window=window), count=1)


def _cut_to_spell(text: str, budget: int) -> str | None:
    """``text`` cut, as :func:`_tee_cut` cuts it, at the longest window whose result takes at
    most ``budget`` characters on the line, or ``None`` if no cut does. Searched, not scaled by
    length: an escape takes up to six characters on the line, so a cut scaled by the field's mean
    spelling keeps too much where the escapes sit at its front (BACKLOG #5649)."""
    best: str | None = None
    lo, hi = 0, len(text) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        cut = _tee_cut(text, mid)
        if _spelled(cut) <= budget:
            best, lo = cut, mid + 1
        else:
            hi = mid - 1
    return best


def _tee_line(record: dict[str, object]) -> str:
    """``record`` as the finished line, no longer than the handler chain's redaction window.

    The chain bounded the whole line, and it no longer reads this one, so the bound moves here.
    A line over the window has its longest text field, by length on the line, cut by
    :func:`~messagefoundry.redaction.clamp_untrusted` at the longest window that brings the line
    to the bound, measured as the line spells the cut (:func:`_cut_to_spell`), and this repeats
    until the line fits. That cut falls at whitespace and appends its note, which here ends ``cut to fit the line]``, not
    ``unscanned]``, since :func:`_finished` scanned the text it drops. So a field with no
    whitespace before the cut ships as the note alone. A field the cut cannot shorten ships as
    :data:`_FIELD_REDACTED`. A ``None`` field is never cut, and among fields of equal length
    ``action`` is cut last. If the line is still over the window after one round per text field
    and one more, every text field that is not ``None`` ships as :data:`_FIELD_REDACTED`. Each
    key stays present, so the line still parses and keeps its anchors. A cut ``detail`` that was a JSON text may no longer
    parse as JSON on its own."""
    fields = dict(record)
    for _ in range(len(_TEXT_FIELDS) + 1):
        line = scrub_control_chars(json.dumps(fields, ensure_ascii=False))
        excess = len(line) - _REDACT_WINDOW
        if excess <= 0:
            return line
        # By length on the line, where one control can take six characters. A None field is
        # never cut, so it keeps its null; among equals the engine's own action is cut last.
        spelled = {k: _spelled(fields[k]) for k in _TEXT_FIELDS if fields[k] is not None}
        if not spelled:
            break
        key = max(spelled, key=lambda k: (spelled[k], k != "action"))
        value = str(fields[key] or "")
        cut = _cut_to_spell(str(record[key] or ""), spelled[key] - excess)
        fields[key] = cut if cut is not None and len(cut) < len(value) else _FIELD_REDACTED
    line = scrub_control_chars(json.dumps(fields, ensure_ascii=False))
    if len(line) <= _REDACT_WINDOW:
        return line
    hidden = {k: _FIELD_REDACTED for k in _TEXT_FIELDS if record[k] is not None}
    return scrub_control_chars(json.dumps({**record, **hidden}, ensure_ascii=False))


#: Whether this process has logged a fault in bounding or logging a finished line; see
#: :func:`_log_minimal_record`. Apart from the other flags, so one class of fault cannot silence
#: another.
_LINE_FAULT_LOGGED = False


def _log_line_fault(exc: Exception) -> None:
    """Log, once per process, a fault in bounding or logging a finished line, by type only."""
    global _LINE_FAULT_LOGGED
    if not _LINE_FAULT_LOGGED:
        _LINE_FAULT_LOGGED = True
        log.warning(
            "the audit tee could not bound or log a record (%s); it ships with its anchors and "
            "action only, and further such faults in this process are not logged",
            type(exc).__name__,
        )


def _log_minimal_record(record: dict[str, object]) -> None:
    """Log ``record``, a finished record whose line could not be bounded or logged, with its
    anchors and its finished ``action``, and every other text field that is not ``None`` as
    :data:`_FIELD_REDACTED`, so no field text ships and the record is not lost. ``action`` ships
    as :data:`_FIELD_REDACTED` too where it is not a string or the line would pass the window.

    Logged as a finished line first, then, if that call faults too, by an ordinary log call. The
    second reaches the handlers' text passes, which may rewrite the line; it holds no field text
    for them to miss."""
    minimal = {
        **record,
        **{k: None if record[k] is None else _FIELD_REDACTED for k in _TEXT_FIELDS},
        "action": record["action"],
    }
    line = scrub_control_chars(json.dumps(minimal, ensure_ascii=False))
    if not isinstance(record["action"], str) or len(line) > _REDACT_WINDOW:
        minimal["action"] = _FIELD_REDACTED
        line = scrub_control_chars(json.dumps(minimal, ensure_ascii=False))
    try:
        _log_finished_audit_line(audit_logger, line)
    except Exception:  # noqa: BLE001 - the finished-line call faulted; this line holds no text
        audit_logger.info(line)


def emit_audit_tee(
    *,
    action: str,
    actor: str | None,
    channel_id: str | None,
    detail: str | None,
    ts: float,
    row_id: int,
    seq: int,
    row_hash: str,
    client: str | None = None,
) -> None:
    """Tee a just-persisted ``audit_log`` record off-box as metadata (sec-offbox-log, ASVS 16.x).
    Emits actor / action / channel / client address / timestamp / chain anchor plus a best-effort
    **redacted** ``detail`` to the ``messagefoundry.audit`` logger; the copy is not PHI-free
    (BACKLOG #1133).

    ``seq`` and ``row_hash`` are the just-committed row's sequence number and its chain hash -- the
    ANCHOR fields (BACKLOG #1198). ``seq`` is the row's position in the chain and is inside its MAC,
    so it is the SAME number ``audit-anchor`` prints and ``audit-verify`` takes: a collector's last
    ``seq`` and ``row_hash`` can be passed back as an anchor unchanged (vault BACKLOG #2594). They
    are required, not optional: an anchor that could be omitted silently would make an off-box copy
    with no anchor indistinguishable from one whose writer chose not to send it. ``row_id`` is the
    row's primary key, sent so a reader can find the row; it is not a chain coordinate, and it may
    skip numbers where ``seq`` never does. None of the three carries PHI directly or discloses a key:
    two are counters and ``row_hash`` is a digest, or on a keyed chain an HMAC.

    **One residual, stated because "the head hash carries nothing" is too strong.** In
    the keyless posture ``row_hash`` is a plain SHA-256 over a canonical list. So a reader of the
    log can TEST guesses offline, one hash per guess (``seq`` travels in the record too).
    The same holds for at least any field the field scrub or the line bound below rewrote, cut
    or shipped as ``[redacted]``, ``actor`` included.
    It does not arise for a row written by a process that holds a key, where the digest is
    an HMAC under a DEK-derived subkey or a Transit MAC. Keyless is not the shipped default. A row
    written without a key keeps its plain SHA-256: no later open re-keys it, and a keyed process
    reports it as a break. The "Audit chain" row in ``docs/ASVS-L2-PHASE0-CHANGES.md`` says when a
    chain is keyed. It is recorded here rather than left for a reader to rediscover.

    **What the anchor fields do and do not buy, stated here so nobody over-reads them.** A within-store
    chain walk cannot see TAIL truncation -- deleting the newest rows leaves a prefix that still
    verifies -- so an off-box record of ``(seq, row_hash)`` is the witness that the chain once
    reached that length with that head. That witness is only as good as the hop it travels. The default
    forwarder is lossy by
    :func:`~messagefoundry.logging_setup.configure_logging`'s own account: UDP is fire-and-forget; a
    TCP or TLS collector unreachable at startup is skipped for the process lifetime when the on-disk
    spool is off, and deferred when it is on; and even with the spool, delivery is best effort, not at
    least once (ADR 0200: a peer reset can lose a record, a restart can resend one). Over that transport a gap in the collector's copy is
    AMBIGUOUS (dropped in flight, or truncated in the store) and a forged anchor line is injectable, so
    these fields close tail truncation only over an authenticated, gap-detecting hop. Do not describe
    them as making the audit log unmodifiable.

    ``client`` (ADR 0150) is the caller's network address, or ``None`` for an engine-internal write. It
    is forwarded verbatim unless at least the field scrub below finds text to redact in it, which
    it can rewrite or hide as ``[redacted]``, or the line bound cuts or hides it — it is an infrastructure identifier, not message content, and the whole point
    of the off-box copy is that attribution survives a host/DB compromise, which it cannot do if the
    "from where" is dropped on the way out. It is emitted as a discrete field (never folded into
    ``detail``) so a SIEM can index it without parsing the redacted blob.

    **Never emits a raw message body.** ``detail`` can embed raw HL7 fragments from an exception
    message, and **it is NOT a cipher column at rest** -- `audit_log` is absent from
    ``SqliteStore._CIPHER_COLUMNS`` on every backend, while the comment block in that same tuple names
    ``message_events.detail``, ``connection_event.reason`` and ``alert_instance.reason`` as covered. So
    on an encrypted store the security log's free-text column is the plaintext outlier and three lesser
    operational logs are sealed. (This docstring asserted the opposite until 2026-08-22, which made the
    redaction below look like defence in depth over an already-sealed column. It is not: it is the only
    thing standing between an HL7 fragment and the off-box copy.) Covering the column is not a one-line
    change and must not be attempted as one -- ``audit_row_hash`` hashes the PLAINTEXT ``detail`` into
    the tamper-evident chain, and key rotation rewrites every cipher column, so naive coverage would
    break chain verification on the first rekey. See BACKLOG #1198. Because of all that, ``detail`` is
    run through
    :func:`~messagefoundry.redaction.safe_text` — which scrubs HL7-shaped spans and bounds length —
    before it leaves the process. No handler filter re-reads this message (BACKLOG #5649), so the
    scrub here is its only redaction, independent of handler config and **identical across every
    backend**.

    **A withheld field ships as a placeholder (owner ruling 2026-11-22).** On a row whose
    ``action`` is :data:`_KEY_EPOCH_ACTION`, which only the engine writes, where ``detail`` is JSON
    holding a key in :data:`_WITHHELD_DETAIL_FIELDS` in an object it nests, that key's value ships
    as ``<withheld>``, before the passes below read it. The genesis row of a store minted under
    ``[store].key_provider = "host"`` holds one, ``recovery_wrap``. The row in ``audit_log`` keeps
    the value, and the observers are passed it. :func:`_withhold_detail` names at least what it
    does not match, and says what a fault there ships. Any other row's ``detail`` is not read for
    this, so it ships as it did before the placeholder existed.

    **Each field is scrubbed, then the record is serialized, and no filter rewrites the result
    (BACKLOG #5649).** A failed sign-in sets ``actor`` to the typed name, so a client chooses its
    characters. The handler filters read a line as plain text, so a span they redacted could take a
    closing quote with it: a typed name of ``password=`` or ``a|b|c`` broke the document, and every
    handler re-ran them over the one shared record. So ``action``, ``actor``, ``channel_id``,
    ``client`` and ``detail`` each go through the same text passes here (:func:`_finished`), and
    the line is logged through :func:`~messagefoundry.logging_setup._log_finished_audit_line`, the
    one call whose message the handlers' text passes leave alone; that function says what the
    check does not stop. Its control characters are escaped when it is built, with
    escapes valid inside a JSON string (:mod:`messagefoundry.controlchars`). A fault while finishing
    a field hides that field whole and never ships it raw; the other fields still ship. A fault in
    bounding or logging the line ships the record with its anchors and ``action`` and no other
    field text (:func:`_log_minimal_record`), and logs the fault's type once per process.

    **A C0 control in a text field is read before it is encoded (BACKLOG #3045).** ``json.dumps``
    escapes the 32 C0 controls, and each escape ends in a word character, so a pattern needing a
    word boundary or whitespace would miss the text beside one. :func:`_scrub_field` says how the
    field is read. What the field scrub leaves, at least:

    * A control only past the scanned window is not seen.
    * All controls in a value are read the same way, as a space or as nothing, so text that needs
      one read each way is missed. The tests pin one such case as a strict xfail.
    * A pattern that misses the text with a space, or nothing, in the control's place misses it
      here too. A control the patterns read as whitespace, at least tab, LF and CR, is not
      removed in either reading, so inside a word it splits the word, as on a plain log line.
    * The comparisons count words, runs of letters and digits, so punctuation can ship.
    * A field holding a control can ship whole as ``[redacted]``, so a client can make its own
      typed sign-in name ship that way.
    * In a JSON ``detail``, an escape is decoded only where it spells a C0 control, one level deep,
      and where the detail parses as JSON within the bound and holds no raw control.

    **Fields are read one at a time.** A pattern that would have needed text from two fields of
    the line no longer sees them together, so a value split across two fields is not redacted as
    one. The line is bounded by :func:`_tee_line`. A field other than ``detail`` longer than the
    redaction window ships whole as ``[redacted]``, clean text included, and at least one that
    fits but whose JSON spelling passes the window can too. A reader that re-redacts the stored
    line as text, such as ``GET /logs/tail`` or a support bundle, is outside this guarantee.

    Best-effort: a logging failure must never fail the audit write (already committed), so it is
    caught and logged, not raised. It runs synchronously on the caller's thread, so its scrub
    and any handler that writes there, such as the stdout or file handler, run on the event loop
    wherever it is called (BACKLOG #5649, S01-90); the shipped forwarder hands its records to a
    queue and sends from its own thread. Callers are meant to call it **after commit**, so only what persisted
    is forwarded, and **outside the write lock**, so that block does not also hold the lock;
    ``record_audit`` does both. Nothing here enforces either."""
    # On the engine's key epoch rows only, the line copies the row's detail with any withheld
    # field's value replaced, before any other pass reads it. Every other row's detail is not read
    # for withholding, so text a client writes cannot use this pass to change its copy; the C0
    # field scrub below still can. The observers below are passed the row's own.
    tee_detail = detail
    if action == _KEY_EPOCH_ACTION:
        try:
            tee_detail = _withhold_detail(detail)
        except Exception:  # noqa: BLE001 - its fault warning can raise; the row is committed
            tee_detail = _DETAIL_WITHHELD_WHOLE
    texts: dict[str, str | None] = {
        "action": action,
        "actor": actor,
        "channel_id": channel_id,
        "client": client,
    }
    try:
        scrubbed: dict[str, str | None] = {}
        # Each field guarded on its own, so a fault in one hides that field and keeps the rest.
        # ``is None``, not truthiness: the chain's MAC tells "" from None, so the copy must.
        for k, v in {**texts, "detail": tee_detail}.items():
            try:
                if v is None:
                    scrubbed[k] = None
                elif k == "detail":
                    # PHI chokepoint: redact HL7-shaped content + bound length before it ships.
                    scrubbed[k] = _finished_detail(v)
                else:
                    scrubbed[k] = _finished(k, v, _scrub_field(v))
            except Exception as exc:  # noqa: BLE001 - no filter reads this line; never ship raw
                _log_record_fault(exc)
                scrubbed[k] = _FIELD_REDACTED
        record: dict[str, object] = {
            "event": "audit",
            "ts": ts,
            "action": scrubbed["action"],
            "actor": scrubbed["actor"],
            "channel_id": scrubbed["channel_id"],
            "client": scrubbed["client"],
            # Anchor fields (BACKLOG #1198): the row's position in the chain and its head hash.
            # Discrete fields so a SIEM can index them without parsing the redacted blob. See
            # the docstring for what they close and what the default transport leaves open.
            "row_id": row_id,
            "seq": seq,
            "row_hash": row_hash,
            "detail": scrubbed["detail"],
        }
        # Inside the guard: a sink that cannot be built must not fail the caller's audit write either.
        ensure_logger_sink(audit_logger)
        try:
            _log_finished_audit_line(audit_logger, _tee_line(record))
        except Exception as exc:  # noqa: BLE001 - the record must still ship, with no field text
            # Logged only once the minimal record shipped, so the warning says what happened; a
            # sink that refuses that too is the handler below's.
            _log_minimal_record(record)
            _log_line_fault(exc)
    except Exception as exc:  # noqa: BLE001 — the audit row is durable; the off-box tee is best-effort
        # Once per process, and never naming the row (BACKLOG #1131). A line per failed row named
        # its action, and its COUNT tracked the rows, the hidden lock rows included; ``GET
        # /logs/tail`` serves this log to ``logs:view``, which the Operator holds without
        # ``users:manage``. The first failure is what an operator needs: the sink is broken, and
        # every row is still in the store's ``audit_log``. The exception's type only: its message
        # and a traceback's source lines can carry text the filters do not catch (BACKLOG #5649).
        global _TEE_FAILURE_LOGGED
        if not _TEE_FAILURE_LOGGED:
            _TEE_FAILURE_LOGGED = True
            log.warning(
                "off-box audit tee failed (%s); the rows are still in the audit_log table, and "
                "further tee failures in this process are not logged",
                type(exc).__name__,
            )
    # After the tee, so an observer fault cannot cost the off-box copy. Each is guarded on its own.
    for observer in _OBSERVERS:
        try:
            observer(action, actor, channel_id, client, detail)
        except Exception as exc:  # noqa: BLE001 - the row is durable; an observer is best-effort
            # Once per process and never the action, for the reason the tee's handler above gives:
            # a line per row would count the hidden lock rows for `logs:view` (#1131).
            global _OBSERVER_FAILURE_LOGGED
            if not _OBSERVER_FAILURE_LOGGED:
                _OBSERVER_FAILURE_LOGGED = True
                log.warning(
                    "an audit observer failed (%s); further observer failures in this process are "
                    "not logged",
                    type(exc).__name__,
                )
