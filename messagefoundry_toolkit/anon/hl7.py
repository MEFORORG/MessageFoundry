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
* a message that declares a C0 escape character is refused, and so is a field a rule other than
  a ``keep`` writes, or an OBX-5 value the free-text rule preserves, that holds an undeclared C0
  byte or a hex escape that decodes to one (:func:`_refuse_control`, BACKLOG #5540).

Never string-slices raw HL7: surrogation goes through ``Message.set``'s whole-field write, and the
site-code pass splits only on the message's actual separators.
"""

from __future__ import annotations

import re

from messagefoundry.parsing.message import Message

from .keying import Keyer
from .rules import AnonError, FieldRule, SurrogateKind, _refuse_unwritable_rules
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
    _refuse_c0_escape_character(seps)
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
            raise AnonError(
                "message's first line names other delimiters than its MSH; refusing to emit"
            )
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
    if blanked is not None and found:
        blanked.extend(found)
    return output


def _refuse_c0_escape_character(seps: Seps) -> None:
    """Refuse, body-free, a message whose MSH-2 declares a C0 control character as its escape
    character: ``surrogates._no_control`` exempts a declared escape character, so sender text a
    rule copies would carry that byte out (vault BACKLOG #5540). A declared C0 field, component,
    repetition or subcomponent separator is the message's structure and is not refused here. The
    same check is in ``tee/anon/hl7.py``."""
    if seps.escape < " ":
        raise AnonError(
            "message MSH-2 declares a C0 control character as its escape character — refusing to emit"
        )


def _refuse_control(path: str, value: str, seps: Seps) -> None:
    """Refuse, body-free (:class:`SurrogateSeparatorRefused`), a value that holds a C0 control
    character the message does not declare as its field, component, repetition or subcomponent
    separator, or a hex escape that the engine's parser decodes to a C0 control character, such
    as ``\\X07\\`` or ``\\X09\\``, whatever the message declares (vault BACKLOG #5540).
    ``surrogates._no_control`` reads no escape sequence and never sees an OBX-5 value the
    free-text rule preserves. The escapes are paired in each component and subcomponent as that
    parser pairs them, and each hex body is decoded by ``surrogates._decode_hex``, which reads a
    pair as that parser does; an ``x`` in lower case counts too. Not refused, at least: any other
    escape sequence, such as ``\\.br\\``, which that parser decodes to a CR. The same check is in
    ``tee/anon/hl7.py``."""
    structure = seps.field + seps.component + seps.repetition + seps.subcomponent
    if any(char < " " and char not in structure for char in value):
        cause = "a C0 control character"
    elif _hex_escape_to_c0(value, seps):
        cause = "a hex escape that decodes to a C0 control character"
    else:
        return
    raise SurrogateSeparatorRefused(path, cause)


def _hex_escape_to_c0(value: str, seps: Seps) -> bool:
    """True if a closed hex escape in any component or subcomponent of ``value`` decodes to a C0
    control character. The text between an escape character and the next one is a sequence when
    a later escape character closes it, as the engine's parser reads a leaf."""
    escape = seps.escape
    if escape not in value:
        return False
    leaves = re.split(f"[{re.escape(seps.repetition + seps.component + seps.subcomponent)}]", value)
    for leaf in leaves:
        # Pieces 1, 3, 5... are sequence bodies; the last piece is never one, since nothing closes it.
        for body in leaf.split(escape)[1:-1:2]:
            if body[:1] in ("X", "x") and any(char < " " for char in _decode_hex(body[1:])):
                return True
    return False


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
