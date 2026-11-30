# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Toolkit-side HL7 anonymization adapter (ADR 0030 §1/§3) — the **non-parity seam**.

Drives the rule map over a message using the engine's battle-tested mutable model
(:class:`messagefoundry.parsing.message.Message`). The standalone ``tee/anon/hl7.py`` does the *same
thing* through a pure stdlib splitter (it cannot import ``messagefoundry``); the two share the
``normalized_message`` / ``read_message_seps`` / ``scrub_message_site_codes`` / ``preserve_obx5_value``
helpers and a single **fail-closed contract**. The golden-corpus + adversarial parity tests pin the
two equal on the inputs they hold; the two do NOT agree on every input, and ``docs/PHI.md`` section 9
names at least the cases known to differ. The contract:

* normalize first (strip MLLP framing, drop empty segments, ``\\r`` line endings);
* a message with **no parseable MSH / encoding characters** is **refused** — :class:`AnonError`, a
  body-free error — never emitted un-anonymized (ADR 0030 §3 / CLAUDE.md §8: parse defensively, fail
  closed); and
* any malformed-structure error from the parser is caught and re-raised as a body-free
  :class:`AnonError` rather than crashing the caller or leaking the body in a traceback; and
* OBX-5 is preserved only against an **allowlist** of value types (``preserve_obx5_value``) — an
  unrecognized, absent or empty OBX-2 means the value is redacted, never passed through. A value
  under a date type keeps its year only (``obx5_kind``); and
* a C0 control byte is refused on the paths :func:`_refuse_c0_escape_character`,
  :func:`_refuse_control` and :func:`_refuse_rewritten_escapes` name (BACKLOG #5540).

Never string-slices raw HL7: surrogation goes through ``Message.set``'s whole-field write, and the
site-code pass splits only on the message's actual separators.
"""

from __future__ import annotations

from messagefoundry.parsing.message import Message

from .keying import Keyer
from .rules import (
    HEADER_SEGMENTS,
    AnonError,
    FieldRule,
    SurrogateKind,
    _refuse_unwritable_rules,
)
from .surrogates import (
    Seps,
    SurrogateSeparatorRefused,
    _decode_hex,
    normalized_message,
    obx5_kind,
    preserve_obx5_value,
    read_message_seps,
    repeats_encoding_characters,
    scrub_message_site_codes,
    surrogate_field_recorded,
)


class HeaderRefused(AnonError):
    """A header line's delimiters cannot be trusted, so the message is refused whole (vault
    BACKLOG #5540). Body-free. Raised when the first line, or a later MSH, BHS or FHS line, names
    other delimiters than the first MSH, or when the MSH-2 of an MSH, BHS or FHS line holds a C0
    control character as its escape character or anywhere from its fifth character on, or a letter
    or a digit as an encoding character. A later header line naming another field separator is not
    this refusal: it is refused earlier as a line no rule can reach, with that refusal's advice to
    repair the line, and following that advice can emit a value. Neither a rule nor a keep helps. Its text states :data:`HEADER_REMEDY`. No edit to the message is known
    to be safe: splitting it, editing a header line or re-declaring a delimiter could each emit a
    value this refusal blocks."""


#: The remedy a :class:`HeaderRefused` states.
HEADER_REMEDY = (
    "This message cannot be anonymized as sent. Correct it at its source and capture it again; "
    "do not edit, split or re-declare the message to get past this refusal."
)


def _segment_id(path: str) -> str:
    return path.split("-", 1)[0]


def anonymize_message(
    raw: str, keyer: Keyer, rules: tuple[FieldRule, ...], blanked: list[str] | None = None
) -> str:
    """De-identify one HL7 v2 message: apply ``rules`` field-by-field, then the site-code pass.

    Pure + deterministic for a given ``keyer`` (same message + salt → same fixture). Raises
    :class:`AnonError` (carrying no body) when the message cannot be safely anonymized — fail closed.

    ``blanked``, when given, collects the address of every field the ``DATE`` kind scrubbed to empty
    (``surrogate_field_recorded``). It is the caller's list; nothing else is written to it. Those
    addresses are added only once the message has been written, so a refused message adds none
    (BACKLOG #5540).
    """
    _refuse_unwritable_rules(rules)
    # A keep rewrites nothing, so it never makes a line reachable (BACKLOG #3001).
    text = normalized_message(
        raw, tuple(rule.path for rule in rules if rule.kind != SurrogateKind.KEEP)
    )
    parsed = read_message_seps(text)
    if parsed is None:
        if repeats_encoding_characters(text):
            raise AnonError("message MSH-2 repeats an encoding character — refusing to emit")
        raise AnonError("message has no parseable MSH / encoding characters — refusing to emit")
    seps, _field_sep = parsed
    _refuse_c0_escape_character(text)
    _refuse_unsafe_encoding_characters(text)
    # None when the caller asked for no record, so the date check is not run for nothing.
    found: list[str] | None = [] if blanked is not None else None
    try:
        msg = Message.parse(text)
        # Message reads and writes under the first line's delimiters (BACKLOG #5972), the surrogates
        # and the leak check under the MSH's that read_message_seps found. Where they differ, as
        # under a BHS or FHS header of other delimiters, refuse rather than build under one and
        # write under the other.
        if msg._encoding_chars() != (
            seps.field,
            seps.component,
            seps.repetition,
            seps.escape,
            seps.subcomponent,
        ):
            raise HeaderRefused(
                "message's first line names other delimiters than its MSH; refusing to emit. "
                + HEADER_REMEDY
            )
        _refuse_later_header_delimiters(text, seps)
        for rule in rules:
            seg_id = _segment_id(rule.path)
            for occ in range(1, msg.count_segments(seg_id) + 1):
                value = msg.field(rule.path, occurrence=occ)
                if value is None:  # field absent/empty — nothing to surrogate
                    continue
                if _skip_obx5(rule, msg, occ, value, seps):
                    _refuse_control(rule.path, value, seps)
                    continue
                kind = _kind_for(rule, msg, occ)
                scrubbed = surrogate_field_recorded(rule.path, kind, value, keyer, seps, found)
                if kind != SurrogateKind.KEEP:
                    _refuse_control(rule.path, scrubbed, seps)
                msg.set(rule.path, scrubbed, occurrence=occ)
        encoded = msg.encode()
    except AnonError:
        raise  # already a body-free refusal with its own reason; do not relabel it "malformed"
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        # Convert any malformed-structure error into a body-free refusal — never crash the caller or
        # let a traceback carry the message. ValueError includes HL7PeekError, which Message.parse
        # raises for a body with no leading MSH and for a parser fault.
        raise AnonError("could not anonymize HL7 message (malformed structure)") from exc
    output = scrub_message_site_codes(encoded, keyer, rules)
    _refuse_rewritten_escapes(encoded, output, seps)
    if blanked is not None and found:
        blanked.extend(found)
    return output


#: The header ids the engine's parser takes as a first line (``_builtin_hl7.HEADER_IDS``).
_FIRST_LINE_HEADERS = ("MSH", "BHS", "FHS")


def _named_delimiters(line: str) -> tuple[str, str, str, str, str] | None:
    """The ``(field, component, repetition, escape, subcomponent)`` delimiters an MSH, BHS or FHS
    ``line`` names, read as the engine's parser reads a first line
    (``_builtin_hl7._extract_separators``): the field separator and up to four encoding
    characters, defaults filling the rest. ``None`` for a line that is no such header. The same
    reader is in ``tee/anon/hl7.py``."""
    if line[:3] not in _FIRST_LINE_HEADERS or len(line) < 5:
        return None
    end = line.find(line[3], 4, 8)
    head = line[3 : end if end != -1 else 8]
    return (
        head[0],
        head[1] if len(head) > 1 else "^",
        head[2] if len(head) > 2 else "~",
        head[3] if len(head) > 3 else "\\",
        head[4] if len(head) > 4 else "&",
    )


def _seps_tuple(seps: Seps) -> tuple[str, str, str, str, str]:
    return (seps.field, seps.component, seps.repetition, seps.escape, seps.subcomponent)


def _refuse_later_header_delimiters(text: str, seps: Seps) -> None:
    """Refuse, body-free, a message in which an MSH, BHS or FHS line after the first names other
    delimiters (:func:`_named_delimiters`) than the MSH ``read_message_seps`` read: every check
    here reads that MSH's delimiters, so a line another header governs would not be checked
    under its own (vault BACKLOG #5540). The same check is in ``tee/anon/hl7.py``."""
    expected = _seps_tuple(seps)
    for line in text.strip().split("\r")[1:]:
        named = _named_delimiters(line)
        if named is not None and named != expected:
            raise HeaderRefused(_LATER_HEADER_REFUSAL)


#: Names the cause and the remedy, and never the message body.
_LATER_HEADER_REFUSAL = (
    "message has an MSH, BHS or FHS line after the first that names other delimiters than its "
    "first MSH — refusing to emit. " + HEADER_REMEDY
)


def _refuse_c0_escape_character(text: str) -> None:
    """Refuse, body-free, a message any of whose ``MSH``, ``BHS`` or ``FHS`` lines declares a C0
    control character as its escape character, or as its truncation character or anything after
    it in MSH-2: ``surrogates._no_control`` exempts a declared escape character, so sender text a
    rule copies would carry that byte out, and the header line itself would carry it too (vault
    BACKLOG #5540). A C0 field, component, repetition or subcomponent separator is the message's
    structure and is not refused here. The same check is in ``tee/anon/hl7.py``."""
    for line in text.split("\r"):
        if line[:3].upper() not in HEADER_SEGMENTS or len(line) < 5:
            continue
        encoding = line[4:].split(line[3], 1)[0]
        if any(char < " " for char in encoding[2:3] + encoding[4:]):
            raise HeaderRefused(
                "message MSH-2 declares a C0 control character as its escape or truncation "
                "character, or holds one after it — refusing to emit. " + HEADER_REMEDY
            )


def _refuse_unsafe_encoding_characters(text: str) -> None:
    """Refuse, body-free, a message any of whose ``MSH``, ``BHS`` or ``FHS`` lines declares a
    letter or a digit as one of its four encoding characters, the first four characters of MSH-2.
    The anonymizer reads the first MSH's encoding characters as the message's delimiters, and the
    leak-check does not read them, so a value written there, such as ``MSH|123-45-6789|``, would
    be emitted as captured (vault BACKLOG #5540). What follows them in MSH-2 is not refused
    here, and on the first MSH the leak-check reads it for the IPv6 shape only, so a value there
    would be emitted. A space or a control character among the four is left as before, and a
    control escape character is refused by :func:`_refuse_c0_escape_character`.
    The same check is in ``tee/anon/hl7.py``."""
    for line in text.split("\r"):
        if line[:3].upper() not in HEADER_SEGMENTS or len(line) < 5:
            continue
        encoding = line[4:].split(line[3], 1)[0][:4]
        if any(char.isalnum() for char in encoding):
            raise HeaderRefused(
                "message MSH-2 declares a letter or a digit as an encoding character — refusing "
                "to emit. " + HEADER_REMEDY
            )


def _refuse_control(path: str, value: str, seps: Seps) -> None:
    """Refuse, body-free (:class:`SurrogateSeparatorRefused`), a value that holds NUL or a C0
    control character the message does not declare as its field, component, repetition or
    subcomponent separator, or an escape sequence that decodes to a C0 control character
    (:func:`_escape_to_c0`) (vault BACKLOG #5540). It runs on what a rule other than a ``keep``
    writes and on an OBX-5 value the free-text rule preserves, which ``surrogates._no_control``
    never sees. ``seps`` is the MSH's that ``read_message_seps`` read, which
    :func:`anonymize_message` has already matched against the first line's delimiters; what that
    leaves unchecked is in ``docs/PHI.md`` section 9. The same check is in ``tee/anon/hl7.py``."""
    structure = (seps.field + seps.component + seps.repetition + seps.subcomponent).replace(
        "\x00", ""
    )
    if any(char < " " and char not in structure for char in value):
        cause = "a C0 control character"
    elif _escape_to_c0(value, seps):
        cause = "an escape sequence that decodes to a C0 control character"
    else:
        return
    raise SurrogateSeparatorRefused(path, cause)


#: The formatting commands the engine's parser decodes to a CR (``_builtin_hl7._RICH_TEXT_MAP``).
_CR_COMMANDS = (".br", ".sp", ".ce")


def _escape_to_c0(value: str, seps: Seps) -> bool:
    """True if an escape sequence in ``value`` decodes to a C0 control character on at least the
    engine's parser: a hex escape (``\\X07\\``, ``\\X09\\``; an ``x`` in lower case counts too),
    its body read pair by pair by ``surrogates._decode_hex``, which reads a pair as that parser
    does, or a ``.br``, ``.sp`` or ``.ce`` command, which it decodes to a CR. A sequence is the
    text between one ``seps.escape`` and the next, paired in the whole of ``value`` and in each
    repetition, component and subcomponent it splits into under ``seps``. Not refused, at least: a
    delimiter escape such as ``\\T\\``, which decodes to a separator the message declares, even a
    C0 one."""
    escape = seps.escape
    if escape not in value:
        return False
    parts = [value]
    for rep in value.split(seps.repetition):
        parts.append(rep)
        for comp in rep.split(seps.component):
            parts.append(comp)
            parts.extend(comp.split(seps.subcomponent))
    for part in parts:
        # Pieces 1, 3, 5... are sequence bodies; the last piece is never one, since nothing closes it.
        for body in part.split(escape)[1:-1:2]:
            if body[:1] in ("X", "x") and any(char < " " for char in _decode_hex(body[1:])):
                return True
            if body[:3].lower() in _CR_COMMANDS:
                return True
    return False


def _refuse_rewritten_escapes(encoded: str, output: str, seps: Seps) -> None:
    """Refuse, body-free, an output field the shared site-code pass rewrote that now holds an
    escape sequence decoding to a C0 control character: that pass rewrites digits after
    :func:`_refuse_control` has run, so it could turn a hex escape's body into a C0 byte, by the
    salt (vault BACKLOG #5540). The same check is in ``tee/anon/hl7.py``."""
    before = encoded.split("\r")
    for at, segment in enumerate(output.split("\r")):
        old = before[at].split(seps.field) if at < len(before) else []
        fields = segment.split(seps.field)
        offset = 1 if fields[0] in HEADER_SEGMENTS else 0
        for index, field in enumerate(fields):
            changed = index >= len(old) or field != old[index]
            if changed and _escape_to_c0(field, seps):
                raise SurrogateSeparatorRefused(
                    f"{fields[0]}-{index + offset}",
                    "an escape sequence the site-code pass rewrote to decode to a C0 control "
                    "character",
                )


def _skip_obx5(rule: FieldRule, msg: Message, occurrence: int, value: str, seps: Seps) -> bool:
    """True if this is the OBX-5 free-text rule and the shared allowlist says THIS OBX's ``value`` may
    be preserved — see :func:`preserve_obx5_value`, which is where the decision lives."""
    if rule.path != "OBX-5" or rule.kind != SurrogateKind.FREETEXT:
        return False
    return preserve_obx5_value(msg.field("OBX-2", occurrence=occurrence), value, seps)


def _kind_for(rule: FieldRule, msg: Message, occurrence: int) -> SurrogateKind:
    """The kind to apply: the rule's own, except that the OBX-5 free-text rule hands a date-typed
    value to the ``DATE`` kind -- see :func:`obx5_kind`, which is where that decision lives."""
    if rule.path != "OBX-5" or rule.kind != SurrogateKind.FREETEXT:
        return rule.kind
    return obx5_kind(msg.field("OBX-2", occurrence=occurrence))
