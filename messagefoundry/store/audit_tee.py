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
from collections.abc import Callable, Mapping
from functools import cache
from itertools import product
from typing import overload

from messagefoundry.controlchars import scrub_control_chars
from messagefoundry.logging_setup import (
    _SHIPPED_READING_MAX_PASSES,
    AUDIT_LOGGER_NAME,
    _credential_passes,
    _log_finished_audit_line,
    ensure_logger_sink,
    scrub_log_text,
    settled_message_reading,
    sink_readings,
)
from messagefoundry.redaction import (
    _REDACT_WINDOW,
    _REDACTED,
    clamp_untrusted,
    safe_text,
    safe_text_bound,
)
from messagefoundry.secretscrub import (
    dsn_readings_as_before_batch_20010,
    mask_private_key_blocks_then,
)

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
#: The longest ``action``, ``actor``, ``channel_id`` or ``client`` the tee reads; a longer one
#: ships as ``[redacted]`` (BACKLOG #5649). It bounds what each field costs on the caller's thread.
_FIELD_CAP = 1024
#: The most C0 controls the passes do not read as whitespace that a shipped field may hold and
#: still be read with each one either way (:func:`_a_reading_hides_more`); a field holding more
#: ships as ``[redacted]``. The readings double with each one.
_READING_CONTROLS_MAX = 4
#: The record's text fields, which the tee scrubs one by one before it serializes the record.
_TEXT_FIELDS = ("action", "actor", "channel_id", "client", "detail")
#: The order :func:`_held_to_ceiling` hides fields in when each fits alone and they do not fit
#: together: the typed sign-in name first, attribution and the engine's own action last.
_HIDDEN_ORDER = ("actor", "detail", "channel_id", "client", "action")
#: An action a fault still ships: the shape of the engine's own action names.
_ACTION_SHAPE = re.compile(r"[A-Za-z][A-Za-z_.]{0,127}")
#: Whether this process has logged a fault while finishing a tee line; see :func:`emit_audit_tee`.
_FINISH_FAULT_LOGGED = False
#: Whether this process has logged a field hidden to hold a line to its ceiling; see
#: :func:`_finished_line`.
_CEILING_HID_LOGGED = False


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
    own window cut off. Where ``old``, the detail the line before #3045 shipped, parses as JSON
    and the bounded result does not, it ships as the JSON string ``"[redacted]"`` instead.

    ``kept`` is redacted knowing that ``note`` follows it, as ``old`` is (``safe_text`` of the
    whole detail), so a value the cut left last is not judged as ending the text (BACKLOG #5925,
    :func:`~messagefoundry.redaction.redact_bounded_head`); with no note, this is
    ``safe_text(kept)``. ``kept`` is the handler chain's scrub of the head, which reads no note, so
    a value that chain already rewrote can still print here where ``old`` masks it. The line check
    then sees a word ``old`` hid, and :func:`_tee_line` rejects the scrubbed line: it ships the
    line with every field the C0 scrub changed as ``[redacted]``, the detail with its note, or,
    where that line does not parse on a sink where the old one did, the old line, without the C0
    scrub. That choice is now the ceiling's (:func:`_line_before_5649`), not what ships."""
    shipped = safe_text(kept, follows=note) + note
    if _parses(old) and not _parses(shipped):
        return json.dumps(_FIELD_REDACTED)
    return shipped


@overload
def _scrub_field(value: str, *, detail: bool = False) -> str: ...
@overload
def _scrub_field(value: None, *, detail: bool = False) -> None: ...
# The readings compared here read the DSN passes as before batch 20010; the function says why.
@dsn_readings_as_before_batch_20010()
def _scrub_field(value: str | None, *, detail: bool = False) -> str | None:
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
    the JSON string ``"[redacted]"``, as it is where the result no longer parses. It is
    the pre-#5649 field scrub (``f65514f8273``), kept to compute the ceiling :func:`_line_before_5649` gives; what
    ships is :func:`_shipped_field`'s (BACKLOG #5649). A fault raises."""
    if value is None:
        return None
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
    # why), so this bar is the chain as it read before them; the chain itself is held on the
    # whole line, by ``sink_readings`` in :func:`_tee_line`.
    alone = scrub_log_text(json.dumps(written, ensure_ascii=False)[1:-1])
    if not _shows_no_more(json.dumps(result, ensure_ascii=False)[1:-1], _line_words(alone)):
        return whole
    # A detail's note goes on after safe_text bounds it, in _bounded_detail.
    return result if detail else result + note


# Its sink readings of both lines read the DSN passes as before batch 20010, as _scrub_field's do.
@dsn_readings_as_before_batch_20010()
def _tee_line(
    before: dict[str, object],
    after: dict[str, object],
    whole_detail: Callable[[], str] = lambda: _FIELD_REDACTED,
) -> str:
    """The line the pre-#5649 code (``f65514f8273``) logged for a record whose fields the C0 scrub turned from
    ``before`` into ``after`` (BACKLOG #3045), kept as the ceiling :func:`_line_before_5649` gives
    (BACKLOG #5649). ``before`` is the record as the code before #3045 built it, the old line. A
    scrubbed candidate is chosen only if its reading parses as JSON on each sink where the old
    line's did.

    The candidates, in order: the line with every scrubbed field; the old line with each changed
    field as :data:`_FIELD_REDACTED` and a changed ``detail`` as what ``whole_detail`` returns;
    then the old line. A sink's reading is :func:`~messagefoundry.logging_setup.sink_readings`, a
    model, not the formatter's output. A fault raises."""
    old_line = json.dumps(before, ensure_ascii=False)
    if after == before:
        return old_line
    # Only a changed detail calls whole_detail.
    whole = {
        k: v if after[k] == v else whole_detail() if k == "detail" else _FIELD_REDACTED
        for k, v in before.items()
    }
    bars = [(_line_words(r), _parses(r)) for r in sink_readings(old_line)]
    candidates = (after,) if whole == after else (after, whole)
    for candidate in candidates:
        line = json.dumps(candidate, ensure_ascii=False)
        paired = list(zip(sink_readings(line), bars, strict=True))
        # A candidate that shows a word is rejected without parsing its readings.
        if not all(_shows_no_more(r, words) for r, (words, _) in paired):
            continue
        if all(not parsed or _parses(r) for r, (_, parsed) in paired):
            return line
    return old_line


def _line_before_5649(
    record: dict[str, object],
    texts: dict[str, str | None],
    tee_detail: str | None,
    note: str,
    old_detail: str,
    hidden_detail: Callable[[], str],
) -> str:
    """The line the pre-#5649 code (``f65514f8273``) logged for this record, before any handler read it:
    each field through :func:`_scrub_field`, then :func:`_tee_line`'s choice. The tee no longer
    ships it. It is the CEILING :func:`_held_to_ceiling` holds the shipped fields to, read on each
    modelled sink, so no field shows a word that line left hidden there (BACKLOG #5649). Where
    the pre-#5649 code logged a fault and shipped the old line, this raises, and the record ships
    as :func:`_fault_record` builds it."""
    scrubbed: dict[str, object] = {k: _scrub_field(v) for k, v in texts.items()}
    if tee_detail:
        kept = _scrub_field(tee_detail, detail=True)
        scrubbed["detail"] = (
            old_detail if kept is tee_detail else _bounded_detail(kept, note, old_detail)
        )
    return _tee_line(record, {**record, **scrubbed}, hidden_detail)


# The readings compared here read the DSN passes as before batch 20010, as _scrub_field's do.
@dsn_readings_as_before_batch_20010()
def _a_reading_hides_more(text: str) -> bool:
    """Whether :func:`~messagefoundry.logging_setup.scrub_log_text` hides a letter or digit of
    ``text``, a field as it would ship, in some reading of its C0 controls (BACKLOG #3045, #5649).

    A reading writes each control the patterns do not read as whitespace (:data:`_NONSPACE_C0`)
    as a space or removes it, one way or the other for each, and keeps every other C0 control or
    writes them all as spaces. Every combination is read, so text that needs one control as a
    space and another as nothing is seen; the pre-#5649 code's two readings, every control one way, are
    two of them. A text holding more than :data:`_READING_CONTROLS_MAX` such controls counts as
    hiding more, unread."""
    if not _RAW_C0.search(text):
        return False
    spots = [m.start() for m in _NONSPACE_C0.finditer(text)]
    if len(spots) > _READING_CONTROLS_MAX:
        return True
    pieces = [text[a + 1 : b] for a, b in zip([-1, *spots], [*spots, len(text)], strict=True)]
    shown = _letters(_words(text, ""))
    for stand_ins in product((" ", ""), repeat=len(spots)):
        joined = pieces[0] + "".join(
            c + piece for c, piece in zip(stand_ins, pieces[1:], strict=True)
        )
        for reading in {joined, _read(joined, " ")} - {text}:
            if not shown <= _letters(_words(scrub_log_text(reading), "")):
                return True
    return False


def _settled_field(text: str, hidden: Callable[[], str] = lambda: _FIELD_REDACTED) -> str:
    """``text`` as the handlers' message rewrites leave it once later handlers change it no more
    (:func:`~messagefoundry.logging_setup.settled_message_reading`), or what ``hidden`` returns,
    the field hidden whole, where it does not settle or :func:`_a_reading_hides_more` says a
    reading hides more."""
    settled = settled_message_reading(text)
    if settled is None or (_RAW_C0.search(settled) and _a_reading_hides_more(settled)):
        return hidden()
    return settled


def _shipped_field(value: str | None) -> str | None:
    """``action``, ``actor``, ``channel_id`` or ``client`` as the tee ships it, before
    :func:`_held_to_ceiling` reads it: longer than :data:`_FIELD_CAP` as :data:`_FIELD_REDACTED`,
    and otherwise :func:`_settled_field`'s."""
    if value is None:
        return None
    return _FIELD_REDACTED if len(value) > _FIELD_CAP else _settled_field(value)


def _shipped_detail(
    tee_detail: str | None, note: str, old_detail: str, hidden: Callable[[], str]
) -> str | None:
    """``detail`` as the tee ships it, before :func:`_held_to_ceiling` reads it, read as one opaque
    string: never decoded or re-encoded. ``""`` ships as ``""`` and ``None`` as ``None`` (S01-91), since the audit
    chain's MAC tells the two apart. Otherwise the head
    :func:`~messagefoundry.redaction.safe_text_bound` gives, bounded as
    :func:`~messagefoundry.redaction.safe_text` bounds it, knowing ``note``, the bound note,
    follows, with each PRIVATE KEY block's body masked first where the masked reading differs only
    at the mask, as the handlers' PHI pass masks it
    (:func:`~messagefoundry.secretscrub.mask_private_key_blocks_then`), since that pass rewrites a
    block's markers and no pass after it could find the block; then :func:`_settled_field`'s,
    hidden whole as ``hidden`` returns. Where ``old_detail``, the detail the pre-#5649 line
    carried, parses as JSON and the result does not, as where a credential pass took a quote inside
    it, it ships as ``hidden`` returns too."""
    if tee_detail is None:
        return None
    if not tee_detail:
        return ""
    head = safe_text_bound(tee_detail)[0]
    bounded = mask_private_key_blocks_then(
        head, lambda text: safe_text(text, follows=note), _credential_passes
    )
    settled = _settled_field(bounded + note, hidden)
    if _parses(old_detail) and not _parses(settled):
        return hidden()
    return settled


def _shown(fields: dict[str, str | None]) -> tuple[Counter[str], Counter[str]]:
    """The words, counted, that ``fields`` show on the finished line, in the two readings
    :func:`_line_words` takes, each field encoded as the line encodes it."""
    shown: tuple[Counter[str], Counter[str]] = (Counter(), Counter())
    for value in fields.values():
        if value is not None:
            encoded = scrub_control_chars(json.dumps(value, ensure_ascii=False))
            for total, words in zip(shown, _line_words(encoded), strict=True):
                total.update(words)
    return shown


def _held_to_ceiling(
    record: dict[str, object],
    fields: dict[str, str | None],
    ceiling: str,
    hidden_detail: Callable[[], str],
) -> dict[str, str | None]:
    """``fields``, each a text field as it would ship, held to ``ceiling``, the line the pre-#5649
    code logged (:func:`_line_before_5649`), so the finished line shows no word, counted, of any field
    that the ceiling, read on any modelled sink (:func:`~messagefoundry.logging_setup.sink_readings`),
    did not show beyond the words of the record's frame: its keys, anchors and the rest of
    ``record`` with each text field empty. A frame word the ceiling lost, such as an anchor a span
    took with it, is not counted as one a field may show.

    The ceiling is read on each sink until a further pass changes it no more, up to
    :data:`~messagefoundry.logging_setup._SHIPPED_READING_MAX_PASSES` passes, so a logger with more
    handlers than ``configure_logging`` installs is covered as far as that.

    Where the fields together show more, each field that alone shows more ships hidden whole, as
    :data:`_FIELD_REDACTED`, or ``detail`` as ``hidden_detail`` returns; where they still do, each
    field that holds a word still shown too often is hidden in :data:`_HIDDEN_ORDER`, the ones a
    client chooses first, then a hidden ``detail`` without its bound note, then the engine's
    ``action``, until they fit; and where even that shows more, every field ships as
    :data:`_FIELD_REDACTED`.
    ``None`` stays ``None``. Words are runs of letters and digits, so punctuation the ceiling hid
    can still show."""
    frame = _line_words(
        json.dumps(
            {k: "" if k in fields and v is not None else v for k, v in record.items()},
            ensure_ascii=False,
        )
    )
    allowed = [
        tuple(reading - base for reading, base in zip(_line_words(r), frame, strict=True))
        for r in sink_readings(ceiling, sinks=_SHIPPED_READING_MAX_PASSES)
    ]

    @cache
    def words_of(value: str) -> tuple[Counter[str], Counter[str]]:
        return _shown({"": value})

    def excess(candidate: dict[str, str | None]) -> set[str]:
        """The words ``candidate`` shows more often than some sink's ceiling allows."""
        shown: tuple[Counter[str], Counter[str]] = (Counter(), Counter())
        for value in candidate.values():
            if value is not None:
                for total, words in zip(shown, words_of(value), strict=True):
                    total.update(words)
        return {
            word
            for bar in allowed
            for words, limit in zip(shown, bar, strict=True)
            for word in words - limit
        }

    if not excess(fields):
        return fields

    def hidden(k: str) -> str:
        return hidden_detail() if k == "detail" else _FIELD_REDACTED

    candidate = {k: v if v is None or not excess({k: v}) else hidden(k) for k, v in fields.items()}
    steps = [(k, hidden(k)) for k in _HIDDEN_ORDER if k != "action"]
    steps += [("detail", _FIELD_REDACTED), ("action", _FIELD_REDACTED)]
    for k, form in steps:
        over = excess(candidate)
        if not over:
            return candidate
        value = candidate.get(k)
        if value is not None and value != form and over & set().union(*words_of(value)):
            candidate[k] = form
    return candidate if not excess(candidate) else _hidden_whole(fields)


def _finished_line(
    record: dict[str, object],
    texts: dict[str, str | None],
    tee_detail: str | None,
    note: str,
    old_detail: str,
) -> str:
    """The line the tee logs (BACKLOG #5649): each text field scrubbed on its own
    (:func:`_shipped_field`, :func:`_shipped_detail`), held to the pre-#5649 line
    (:func:`_held_to_ceiling`), and then the record serialized once, by plain ``json.dumps``."""

    @cache
    def hidden_detail() -> str:
        # As the pre-#5649 code hid a detail whole: with its bound note, and its JSON-ness where it parsed.
        return _bounded_detail(_FIELD_REDACTED, note, old_detail)

    ceiling = _line_before_5649(record, texts, tee_detail, note, old_detail, hidden_detail)

    fields = {k: _shipped_field(v) for k, v in texts.items()}
    fields["detail"] = _shipped_detail(tee_detail, note, old_detail, hidden_detail)
    held = _held_to_ceiling(record, fields, ceiling, hidden_detail)
    if held != fields:
        # Once per process and never naming the row or the field, as the tee's failure log does
        # (#1131): an operator learns that some records ship with attribution hidden.
        global _CEILING_HID_LOGGED
        if not _CEILING_HID_LOGGED:
            _CEILING_HID_LOGGED = True
            log.warning(
                "an off-box audit record shipped with a field hidden, to show no word the line "
                "before BACKLOG #5649 hid; the audit_log row keeps it, and further such records "
                "in this process are not logged"
            )
    return json.dumps({**record, **held}, ensure_ascii=False)


def _hidden_whole(fields: Mapping[str, object]) -> dict[str, str | None]:
    """``fields`` with each present one as :data:`_FIELD_REDACTED`; ``None`` stays ``None``."""
    return {k: None if v is None else _FIELD_REDACTED for k, v in fields.items()}


def _fault_record(record: dict[str, object], tee_detail: str | None) -> dict[str, object]:
    """``record`` as a fault while finishing its line ships it: the frame and anchors as they are,
    ``action`` where it has the shape of an engine action name (:data:`_ACTION_SHAPE`), and every
    other text field, and an action of any other shape, as :data:`_FIELD_REDACTED`. ``None``
    stays ``None``."""
    hidden = _hidden_whole({**{k: record[k] for k in _TEXT_FIELDS}, "detail": tee_detail})
    if tee_detail == "":
        hidden["detail"] = ""  # nothing to hide, and "" is not None to the chain's MAC (S01-91)
    action = record["action"]
    if isinstance(action, str) and _ACTION_SHAPE.fullmatch(action):
        hidden["action"] = action
    return {**record, **hidden}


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
    The same holds for at least any field the field scrub below rewrote or shipped as
    ``[redacted]``, ``actor`` included.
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
    is forwarded as the field scrub below leaves it, which can rewrite it or hide it as
    ``[redacted]`` — it is an infrastructure identifier, not message content, and the whole point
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
    before it leaves the process, and then through the handlers' own passes, field by field (below).
    The handlers' ``RedactionFilter`` does not re-scrub the finished line, so redacting here is what
    keeps the off-box guarantee independent of handler config and **identical across every
    backend**.

    **A withheld field ships as a placeholder (owner ruling 2026-11-22).** On a row whose
    ``action`` is :data:`_KEY_EPOCH_ACTION`, which only the engine writes, where ``detail`` is JSON
    holding a key in :data:`_WITHHELD_DETAIL_FIELDS` in an object it nests, that key's value ships
    as ``<withheld>``, before the passes below read it. The genesis row of a store minted under
    ``[store].key_provider = "host"`` holds one, ``recovery_wrap``. The row in ``audit_log`` keeps
    the value, and the observers are passed it. :func:`_withhold_detail` names at least what it
    does not match, and says what a fault there ships. Any other row's ``detail`` is not read for
    this, so it ships as it did before the placeholder existed.

    **Each field is scrubbed, then the record is serialized once, and no handler rewrites the
    line (BACKLOG #5649).** A failed sign-in sets ``actor`` to the typed name, so a client chooses
    its characters. When the handlers' text passes rewrote the serialized line, a span could take a
    closing quote with it, so a name such as ``password=`` or ``a|b|c`` broke the record, or
    spliced it and lost the fields after it, the anchors included; and each handler re-ran the
    passes over the one shared record, so a later sink could break where stdout did not. Now each of
    ``action``, ``actor``, ``channel_id``, ``client`` and ``detail`` goes through the handlers' own
    message passes on its own, as later handlers would leave it
    (:func:`~messagefoundry.logging_setup.settled_message_reading`), and the record is serialized
    once, with plain ``json.dumps``, and logged through
    :func:`~messagefoundry.logging_setup._log_finished_audit_line`, which escapes the log alphabet
    in escapes valid inside a JSON string and which the handlers' message rewrites skip. So every
    sink receives the same line, and it parses. The shipped ``detail`` is one opaque string, never
    decoded or re-encoded; the ceiling below still parses it, as the pre-#5649 code did. :func:`_shipped_field` and :func:`_shipped_detail` say how each field is read,
    with its fixed cap: :data:`_FIELD_CAP` for the four short fields, and ``safe_text``'s bound for
    ``detail``, whose PRIVATE KEY block bodies are masked before the PHI pass rewrites the markers.

    **A C0 control is read each way (BACKLOG #3045).** A field holding one ships as
    ``[redacted]`` where some reading of its controls, each as a space or as nothing
    (:func:`_a_reading_hides_more`), lets the passes hide a letter or digit the field shows.

    **No field shows a word the pre-#5649 line hid (BACKLOG #5649).** Reading a field alone can
    miss what the passes caught across the serialized line, its escapes, or a later sink's second
    pass. So the shipped fields are held to the line the pre-#5649 code (``f65514f8273``) logged
    (:func:`_line_before_5649`), read on each modelled sink, and a field that would show a word,
    counted, that the ceiling hid there ships as ``[redacted]`` (:func:`_held_to_ceiling`). What
    this leaves, at least:

    * The comparisons count words, runs of letters and digits, so punctuation the ceiling hid can
      ship, and a sink's reading is :func:`~messagefoundry.logging_setup.sink_readings`'s model,
      not a formatter's output.
    * A field can ship whole as ``[redacted]``, so a client can make its own typed sign-in name
      ship that way, at least with more than :data:`_READING_CONTROLS_MAX` controls, more than
      :data:`_FIELD_CAP` characters, or text the ceiling hid. A name that takes a quote on
      the pre-#5649 line can also hide the fields after it there, and those then ship as ``[redacted]``.
    * The frame, ``event``, ``ts`` and the anchors, is not held to the ceiling, so it ships where
      the pre-#5649 line lost it to a span. That is the fix, and it widens the keyless guess-testing
      residual above to records whose ``row_hash`` that line lost, at least for the fields that
      then ship as ``[redacted]``.
    * The ceiling is read through a fixed number of handler passes, at most
      :data:`~messagefoundry.logging_setup._SHIPPED_READING_MAX_PASSES`.
    * The skip of the handlers' rewrites is not a security boundary;
      :func:`~messagefoundry.logging_setup._log_finished_audit_line` says what can still reach it.

    **On a fault the record still ships.** A fault while finishing the line ships the frame, the
    anchors and an engine-shaped ``action``, with every other text field as ``[redacted]``
    (:func:`_fault_record`), and is logged once per process by exception type only.

    Best-effort: a logging failure must never fail the audit write (already committed), so it is
    caught and logged, by exception type only, not raised. Callers invoke this **after commit** and
    **outside any write lock/transaction**, so the tee never holds the lock. It runs synchronously
    on the caller's thread, the event loop for the engine, wherever it is called, so a slow handler
    costs the loop either way; the off-box forwarder hands the line to a queue and sends it from its
    own thread (``logging_setup._ForwardQueueHandler``)."""
    # On the engine's key epoch rows only, the line copies the row's detail with any withheld
    # field's value replaced, before any other pass reads it. Every other row's detail is not read
    # for withholding, so text a client writes cannot use this pass to change its copy; the field
    # scrub below still can. The observers below are passed the row's own.
    tee_detail = detail
    if action == _KEY_EPOCH_ACTION:
        try:
            tee_detail = _withhold_detail(detail)
        except Exception:  # noqa: BLE001 - its fault warning can raise; the row is committed
            tee_detail = _DETAIL_WITHHELD_WHOLE
    # safe_text tells the head its note follows (BACKLOG #5925), so a value the cut left last is
    # not judged as ending the text. The note is read apart for a scrubbed detail, whose own window
    # cut it off; _bounded_detail and _shipped_detail bound that one the same way.
    note = safe_text_bound(tee_detail)[1] if tee_detail else ""
    old_detail = safe_text(tee_detail) if tee_detail else ""
    texts: dict[str, str | None] = {
        "action": action,
        "actor": actor,
        "channel_id": channel_id,
        "client": client,
    }
    # The record as the pre-#5649 code first built it, the frame of the line that ships.
    record: dict[str, object] = {
        "event": "audit",
        "ts": ts,
        **texts,
        # Anchor fields (BACKLOG #1198): the row's position in the chain and its head hash. Discrete
        # fields so a SIEM can index them without parsing the redacted blob. See the docstring for
        # what they close and what the default transport leaves open.
        "row_id": row_id,
        "seq": seq,
        "row_hash": row_hash,
        "detail": old_detail if tee_detail else None,
    }
    try:
        try:
            line = _finished_line(record, texts, tee_detail, note, old_detail)
        except Exception as exc:  # noqa: BLE001 - fail closed; the record must still ship
            global _FINISH_FAULT_LOGGED
            line = json.dumps(_fault_record(record, tee_detail), ensure_ascii=False)
            if not _FINISH_FAULT_LOGGED:
                _FINISH_FAULT_LOGGED = True
                log.warning(
                    "the audit tee could not finish a line (%s); the record ships with its "
                    "anchors and action and every other text field hidden, and further such "
                    "faults in this process are not logged",
                    type(exc).__name__,
                )
        # Inside the guard: a sink that cannot be built must not fail the caller's audit write either.
        ensure_logger_sink(audit_logger)
        _log_finished_audit_line(audit_logger, line)
    except Exception as exc:  # noqa: BLE001 — the audit row is durable; the off-box tee is best-effort
        # Once per process, and never naming the row (BACKLOG #1131). A line per failed row named
        # its action, and its COUNT tracked the rows, the hidden lock rows included; ``GET
        # /logs/tail`` serves this log to ``logs:view``, which the Operator holds without
        # ``users:manage``. The first failure is what an operator needs: the sink is broken, and
        # every row is still in the store's ``audit_log``. By type only: a traceback's text can
        # carry what a caller's exception put in it (S01-20).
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
