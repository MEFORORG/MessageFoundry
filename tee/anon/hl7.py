# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tee-side HL7 anonymization adapter (ADR 0030 §1) — the standalone **non-parity seam**.

Does the *same thing* as ``messagefoundry_toolkit/anon/hl7.py`` but through a tiny pure-stdlib splitter, so
the tee needs no ``python-hl7`` / ``messagefoundry`` import (the write-side companion to the existing
read-only ``tee/hl7_fields.py``). It shares the ``normalized_message`` / ``read_message_seps`` /
``scrub_message_site_codes`` / ``preserve_obx5_value`` helpers and the **same fail-closed contract** as
the engine adapter: a message with no parseable MSH / encoding characters is **refused**
(:class:`AnonError`, body-free) — never passed through un-anonymized, and an OBX-5 is preserved only
against the shared **allowlist** of value types, so an unrecognized or absent OBX-2 is redacted. The
golden-corpus + adversarial parity tests pin the two to the same output / same refusal on the
inputs they hold. The two do NOT agree on every input: ``docs/PHI.md`` section 9 names at least the
cases known to differ (a header not in capitals among them). A ``BHS`` or ``FHS`` rule now reaches
the same field on both sides, and both refuse a short later header line (BACKLOG #2998).

Never string-slices in the forbidden sense: it splits only on the message's *actual* field separator
(read from MSH) and replaces whole fields. Joined back, a field value holding the field
separator would add fields and renumber every later field for any reader of the output. What a
surrogate writes itself, such as the date fill's ``+``, the free-text redaction's ``[`` and ``]``
and a street's space, is judged first, against the field separator and the MSH-2 delimiters, the
same on both adapters, in the shared ``surrogates.surrogate_field_recorded`` (BACKLOG #5540).
:func:`_whole_field` then checks the whole field a rule wrote, sender text it kept included, for
the field separator, CR, LF, an MLLP frame byte or NUL, which the engine adapter's whole-field
``Message.set`` refuses too. CR, LF and the frame bytes never reach a field:
``normalized_message`` turns CR and LF into segment breaks and strips the frame bytes, so of the
five only NUL can reach :func:`_whole_field`. Under a rule other than a ``keep``,
``surrogate_field_recorded`` refuses an undeclared C0 byte in what the surrogate wrote first
(BACKLOG #5533 item 14), so there a NUL reaches :func:`_whole_field` only when the message
declares it. A ``keep`` rule passed straight to this adapter skips that shared C0 refusal, and
the kept value is written back, so an undeclared NUL in it reaches :func:`_whole_field`, which
refuses it. Like the engine adapter, it also refuses a message whose first line names other
delimiters than its MSH (:func:`_refuse_other_first_line_delimiters`) or a later header line
that does (:func:`_refuse_later_header_delimiters`), and runs the same C0
checks, :func:`_refuse_c0_escape_character`, :func:`_refuse_control` and
:func:`_refuse_rewritten_escapes` (BACKLOG #5540); ``docs/PHI.md`` section 9 states what they
check and their limits. The shared site-code pass that runs after the
rules writes no digit the message declares as a separator.
"""

from __future__ import annotations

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


def _field_num(path: str) -> int:
    return int(path.split("-", 1)[1])


def anonymize_message(
    raw: str, keyer: Keyer, rules: tuple[FieldRule, ...], blanked: list[str] | None = None
) -> str:
    """De-identify one HL7 v2 message: apply ``rules`` field-by-field, then the site-code pass.

    Pure + deterministic for a given ``keyer``. Raises :class:`AnonError` (carrying no body) when it
    cannot safely anonymize the message — fail closed, matching the engine adapter. The causes
    include at least a message with no parseable MSH / encoding characters, a surrogate that
    would hold the field separator (see :func:`_whole_field`), and one that would hold a declared
    delimiter in a value it wrote itself (``surrogates._written``).

    ``blanked``, when given, collects the address of every field the ``DATE`` kind scrubbed to empty
    (``surrogate_field_recorded``), as the engine adapter does. Those addresses are added only once
    the message has been written, so a refused message adds none (BACKLOG #5540).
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
    seps, field_sep = parsed
    _refuse_c0_escape_character(text)
    _refuse_unsafe_encoding_characters(text)
    _refuse_other_first_line_delimiters(text, seps)
    _refuse_later_header_delimiters(text, seps)
    # None when the caller asked for no record, so the date check is not run for nothing.
    found: list[str] | None = [] if blanked is not None else None
    segments = [seg.split(field_sep) for seg in text.split("\r")]
    # The header may be spelled ``Msh``: the separators are read from it in any case and the
    # leak-check skips it in any case, so an MSH rule must reach it in any case too. Only the
    # header: a later line not in capitals is not an MSH line to the engine or to the leak-check.
    header = next((fields for fields in segments if fields[0].upper() == "MSH"), None)
    for rule in rules:
        seg_id = _segment_id(rule.path)
        # An MSH rule applies to EVERY MSH line, as on the engine side: the leak-check counts an
        # MSH-N rule's field as scrubbed, so it must be (BACKLOG #2265). Field 1 of a header
        # segment (MSH, BHS, FHS) is the field separator itself, so its field N sits one split
        # index lower than any other segment's field N. The engine's parser and the leak-check
        # number all three that way (BACKLOG #2998).
        is_msh = seg_id == "MSH"
        index = _field_num(rule.path) - (1 if seg_id in HEADER_SEGMENTS else 0)
        for fields in segments:
            if fields[0] != seg_id and not (is_msh and fields is header):
                continue
            if index >= len(fields):
                continue
            if _skip_obx5(rule, fields, seps):
                _refuse_control(rule.path, fields[index], seps)
                continue
            kind = _kind_for(rule, fields)
            value = surrogate_field_recorded(rule.path, kind, fields[index], keyer, seps, found)
            if kind != SurrogateKind.KEEP:
                _refuse_control(rule.path, value, seps)
            fields[index] = _whole_field(rule.path, value, field_sep)
    encoded = "\r".join(field_sep.join(fields) for fields in segments)
    output = scrub_message_site_codes(encoded, keyer, rules)
    _refuse_rewritten_escapes(encoded, output, seps)
    if blanked is not None and found:
        blanked.extend(found)
    return output


#: Beside the field separator, what the engine's whole-field ``Message.set`` refuses: CR, LF, then
#: its ``_STRUCTURE_REFUSED``, which the tee cannot import. A test pins the two refusing alike.
_REFUSED_IN_FIELD = ("\r", "\n", "\x0b", "\x1c", "\x00")


def _whole_field(path: str, value: str, field_sep: str) -> str:
    """``value``, unless it holds the field separator or a character in ``_REFUSED_IN_FIELD``; then a
    body-free :class:`SurrogateSeparatorRefused` naming the rule and the cause, never the value."""
    if field_sep in value:
        cause = "the message's field separator (MSH-1)"
    elif any(char in value for char in _REFUSED_IN_FIELD):
        cause = "a segment separator, an MLLP frame byte or NUL"
    else:
        return value
    raise SurrogateSeparatorRefused(path, cause)


#: The header ids the engine's parser takes as a first line (``_builtin_hl7.HEADER_IDS``).
_FIRST_LINE_HEADERS = ("MSH", "BHS", "FHS")


def _refuse_other_first_line_delimiters(text: str, seps: Seps) -> None:
    """Refuse, body-free, a message whose first line is an MSH, BHS or FHS header naming other
    delimiters than the MSH ``read_message_seps`` read, as the engine adapter refuses it (vault
    BACKLOG #5540). The engine's parser splits and decodes every line under the first line's
    delimiters (BACKLOG #5972), so checking under the MSH's would let an escape written with the
    first line's escape character through. The first line's delimiters are read as that parser
    reads them (``_builtin_hl7._extract_separators``): the field separator and up to four
    encoding characters, defaults filling the rest. A first line that is no such header is left
    as before."""
    named = _named_delimiters(text.strip().split("\r", 1)[0])
    if named is not None and named != _seps_tuple(seps):
        raise HeaderRefused(
            "message's first line names other delimiters than its MSH; refusing to emit. "
            + HEADER_REMEDY
        )


def _named_delimiters(line: str) -> tuple[str, str, str, str, str] | None:
    """The ``(field, component, repetition, escape, subcomponent)`` delimiters an MSH, BHS or FHS
    ``line`` names, read as the engine's parser reads a first line
    (``_builtin_hl7._extract_separators``): the field separator and up to four encoding
    characters, defaults filling the rest. ``None`` for a line that is no such header. The same
    reader is in ``messagefoundry_toolkit/anon/hl7.py``."""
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
    under its own (vault BACKLOG #5540). The same check is in
    ``messagefoundry_toolkit/anon/hl7.py``."""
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
    structure and is not refused here. The same check is in ``messagefoundry_toolkit/anon/hl7.py``."""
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
    The same check is in ``messagefoundry_toolkit/anon/hl7.py``."""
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
    :func:`anonymize_message` has already matched against the first line's delimiters
    (:func:`_refuse_other_first_line_delimiters`); what that leaves unchecked is in
    ``docs/PHI.md`` section 9. The same check is in ``messagefoundry_toolkit/anon/hl7.py``."""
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
    salt (vault BACKLOG #5540). The same check is in ``messagefoundry_toolkit/anon/hl7.py``."""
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


def _skip_obx5(rule: FieldRule, fields: list[str], seps: Seps) -> bool:
    """True if this is the OBX-5 free-text rule and the shared allowlist says THIS OBX's value may be
    preserved — see :func:`preserve_obx5_value`. Only the way the two adapters reach OBX-2/OBX-5
    differs; the decision itself is shared."""
    if rule.path != "OBX-5" or rule.kind != SurrogateKind.FREETEXT:
        return False
    return preserve_obx5_value(
        fields[2] if len(fields) > 2 else None,
        fields[5] if len(fields) > 5 else None,
        seps,
    )


def _kind_for(rule: FieldRule, fields: list[str]) -> SurrogateKind:
    """The kind to apply: the rule's own, except that the OBX-5 free-text rule hands a date-typed
    value to the ``DATE`` kind -- see :func:`obx5_kind`, which is where that decision lives."""
    if rule.path != "OBX-5" or rule.kind != SurrogateKind.FREETEXT:
        return rule.kind
    return obx5_kind(fields[2] if len(fields) > 2 else None)
