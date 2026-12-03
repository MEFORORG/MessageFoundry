# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The C0 control-byte paths that still passed the anonymizer's C0 refusal (vault BACKLOG #8392
items 1, 2, 4 and 5; the C0 limb of #5540).

* A C0 byte the message declares as its MSH-2 escape character, copied from the sender into a
  field a rule writes, was exempt from the shared C0 check. The escape character is never part
  of a field's structure the way a separator is, so it is refused now (item 1).
* An OBX-5 value the free-text rule preserves was never checked, so a coded or numeric value
  holding a C0 byte, raw or as a hex escape, was emitted. Such a value no longer counts as one
  the allowlist may keep, so it is redacted like any other free text (item 2).
* A hex escape such as ``\\X07\\`` or ``\\X09\\`` in sender text a rule copies decodes to a C0
  byte, and the check read only the raw text. It reads the decoded text too now (item 4).
* A ``keep`` rule passed straight to an adapter, on a field holding NUL, was refused by the tee
  as :class:`SurrogateSeparatorRefused` and by the engine adapter as a plain ``AnonError`` from
  its parser. Both adapters run the same whole-field check now, so both raise the same class
  with the same cause (item 5).

Every value here is synthetic.
"""

from __future__ import annotations

from types import ModuleType

import pytest

import messagefoundry_toolkit.anon as engine_anon
import tee.anon as tee_anon
from messagefoundry_toolkit.anon import hl7 as engine_hl7
from messagefoundry_toolkit.anon import surrogates as engine_surrogates
from tee.anon import hl7 as tee_hl7
from tee.anon import surrogates as tee_surrogates

_SALT = "b8392-c0-salt-0123456789abcdef-0123456789"
#: A value in a field no rule rewrites, after the scrubbed one, so a leaked body would show.
_MARK = "AFTERMARK"
#: The sender's identifier digits, so a refusal that quotes the value would show.
_NEEDLE = "Q77"

_SIDES = pytest.mark.parametrize(
    ("anon", "refused"),
    [
        (engine_anon, engine_surrogates.SurrogateSeparatorRefused),
        (tee_anon, tee_surrogates.SurrogateSeparatorRefused),
    ],
    ids=["engine", "tee"],
)


def _header(encoding: str = "^~\\&") -> str:
    fields = ("MSH", encoding, "APP", "FAC", "RCV", "RFAC", "20260101", "", "ADT^A01", "M1", "P")
    return "|".join((*fields, "2.5.1"))


def _message(pid3: str, encoding: str = "^~\\&") -> str:
    return f"{_header(encoding)}\rPID|1||{pid3}|||||{_MARK}"


def _outcome(anon: ModuleType, message: str) -> tuple[str, str]:
    try:
        return ("emitted", anon.anonymize(message, salt=_SALT))
    except anon.AnonError as exc:
        return (type(exc).__name__, str(exc))


# --- item 1: a declared C0 escape character -------------------------------------------------------


@_SIDES
@pytest.mark.parametrize("escape", ["\x07", "\x1b", "\x01"], ids=["BEL", "ESC", "SOH"])
def test_a_declared_c0_escape_character_in_copied_text_is_refused(
    anon: ModuleType, refused: type[Exception], escape: str
) -> None:
    """The identifier kinds keep the assigning authority (CX.4) as the sender wrote it. Under an
    MSH-2 that declares a C0 byte as its escape character, that byte in CX.4 is sender text the
    rule writes back, and it is refused like any other C0 byte."""
    message = _message(f"{_NEEDLE}34^^^HO{escape}SP^MR", encoding=f"^~{escape}&")
    with pytest.raises(refused, match="PID-3 would hold a C0 control character") as caught:
        anon.anonymize(message, salt=_SALT)
    assert _NEEDLE not in str(caught.value)
    assert _MARK not in str(caught.value)


@pytest.mark.parametrize("escape", ["\x07", "\x1b"], ids=["BEL", "ESC"])
def test_a_declared_c0_escape_character_outside_ruled_text_still_emits_alike(escape: str) -> None:
    """The control: the same header with no escape character in any field a rule writes is
    emitted, the same on both adapters."""
    message = _message(f"{_NEEDLE}34^^^HOSP^MR", encoding=f"^~{escape}&")
    engine_out = engine_anon.anonymize(message, salt=_SALT)
    assert engine_out == tee_anon.anonymize(message, salt=_SALT)
    assert _MARK in engine_out


# --- item 4: a hex escape that decodes to a C0 byte -----------------------------------------------


@_SIDES
@pytest.mark.parametrize("hexed", ["07", "09", "00", "1B", "0D0A", "41071F"])
def test_a_hex_escape_decoding_to_a_c0_byte_is_refused(
    anon: ModuleType, refused: type[Exception], hexed: str
) -> None:
    message = _message(f"{_NEEDLE}34^^^HO\\X{hexed}\\SP^MR")
    with pytest.raises(refused, match="PID-3 would hold a C0 control character") as caught:
        anon.anonymize(message, salt=_SALT)
    assert _NEEDLE not in str(caught.value)


@pytest.mark.parametrize("hexed", ["41", "7F", "20", ""])
def test_a_hex_escape_decoding_to_no_c0_byte_still_emits_alike(hexed: str) -> None:
    """The control: a hex escape that decodes to a letter, DEL, a space or nothing is not a C0
    byte, and both adapters emit it alike."""
    message = _message(f"{_NEEDLE}34^^^HO\\X{hexed}\\SP^MR")
    engine_out = engine_anon.anonymize(message, salt=_SALT)
    assert engine_out == tee_anon.anonymize(message, salt=_SALT)
    assert f"HO\\X{hexed}\\SP" in engine_out


def test_a_hex_escape_decoding_to_a_declared_c0_separator_is_not_refused() -> None:
    """A hex escape that decodes to a separator the message declares decodes to structure the
    field already holds, as ``\\S\\`` would, so it is not refused, on either adapter."""
    encoding = "\x07~\\&"
    comp = encoding[0]
    message = _message(f"{_NEEDLE}34{comp}{comp}{comp}HO\\X07\\SP{comp}MR", encoding=encoding)
    engine_out = engine_anon.anonymize(message, salt=_SALT)
    assert engine_out == tee_anon.anonymize(message, salt=_SALT)
    assert "HO\\X07\\SP" in engine_out


# --- item 2: an OBX-5 value the free-text rule would preserve -------------------------------------


#: OBX-6, the units, which no default rule rewrites, after the OBX-5 under test.
_UNITS = "UNITMARK"


def _obx_message(value_type: str, value: str) -> str:
    return f"{_header()}\rPID|1||{_NEEDLE}34^^^H^MR\rOBX|1|{value_type}|CODE^^L||{value}|{_UNITS}"


@pytest.mark.parametrize(
    ("value_type", "value"),
    [
        ("ID", "A\x07B"),
        ("IS", "A\x1bB"),
        ("NM", "5\t"),
        ("NM", "\x0c5"),
        ("CE", "C\x01D^^L"),
        ("ID", "A\\X07\\B"),
        ("CWE", "C\\X09\\D^^L"),
    ],
)
def test_an_obx5_value_holding_a_c0_byte_is_redacted_on_both_adapters(
    value_type: str, value: str
) -> None:
    message = _obx_message(value_type, value)
    engine_out = engine_anon.anonymize(message, salt=_SALT)
    assert engine_out == tee_anon.anonymize(message, salt=_SALT)
    obx = next(line for line in engine_out.split("\r") if line.startswith("OBX|"))
    assert obx.split("|")[5] == engine_surrogates.REDACTED
    assert obx.split("|")[6] == _UNITS
    assert not any(char < " " for char in engine_out.replace("\r", ""))
    assert "X07" not in engine_out
    assert "X09" not in engine_out


@pytest.mark.parametrize(
    ("value_type", "value"), [("ID", "AB"), ("NM", "5.2"), ("CE", "C1^^L"), ("ID", "A\\X41\\B")]
)
def test_an_obx5_value_with_no_c0_byte_is_still_preserved(value_type: str, value: str) -> None:
    """The control: the allowlist still keeps a value that fits its type and holds no C0 byte."""
    message = _obx_message(value_type, value)
    engine_out = engine_anon.anonymize(message, salt=_SALT)
    assert engine_out == tee_anon.anonymize(message, salt=_SALT)
    obx = next(line for line in engine_out.split("\r") if line.startswith("OBX|"))
    assert obx.split("|")[5] == value


def test_the_shared_allowlist_refuses_a_value_holding_a_c0_byte() -> None:
    """The decision lives in the one shared function, so both copies answer alike."""
    for module in (engine_surrogates, tee_surrogates):
        seps = module.Seps()
        assert module.preserve_obx5_value("ID", "AB", seps)
        assert not module.preserve_obx5_value("ID", "A\x07B", seps)
        assert not module.preserve_obx5_value("ID", "A\\X07\\B", seps)
        assert not module.preserve_obx5_value("NM", "5\t", seps)


# --- item 5: a direct keep holding NUL ------------------------------------------------------------


def test_a_direct_keep_holding_nul_is_refused_alike_by_both_adapters() -> None:
    """A keep rule passed straight to each adapter: the field it keeps holds NUL, and the adapter
    writes the kept value back. Both refuse it with the same class and the same body-free cause."""
    message = _message(f"{_NEEDLE}\x0034^^^H^MR")
    outcomes = []
    for anon, hl7 in ((engine_anon, engine_hl7), (tee_anon, tee_hl7)):
        keep = (anon.FieldRule("PID-3", anon.SurrogateKind.KEEP),)
        with pytest.raises(anon.AnonError) as caught:
            hl7.anonymize_message(message, anon.Keyer(_SALT), keep)
        assert _NEEDLE not in str(caught.value)
        outcomes.append((type(caught.value).__name__, str(caught.value)))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][0] == "SurrogateSeparatorRefused"
    assert "PID-3" in outcomes[0][1]


# --- parity across every ASCII byte in each new path ----------------------------------------------


@pytest.mark.parametrize("code", range(0x80), ids=lambda n: f"U+{n:04X}")
def test_both_adapters_agree_on_every_ascii_byte_as_a_hex_escape(code: int) -> None:
    """Every ASCII byte written as a hex escape in a ruled identifier: the two adapters refuse
    alike, with the same class and cause, or emit the same output."""
    message = _message(f"{_NEEDLE}34^^^HO\\X{code:02X}\\SP^MR")
    assert _outcome(engine_anon, message) == _outcome(tee_anon, message)


@pytest.mark.parametrize("code", range(0x80), ids=lambda n: f"U+{n:04X}")
def test_both_adapters_agree_on_every_ascii_byte_in_a_preserved_obx5(code: int) -> None:
    message = _obx_message("ID", f"A{chr(code)}B")
    assert _outcome(engine_anon, message) == _outcome(tee_anon, message)
