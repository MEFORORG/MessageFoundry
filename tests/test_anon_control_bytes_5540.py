# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Three routes by which a C0 control byte still reached the anonymizer's output, each now refused
by BOTH adapters (vault BACKLOG #5540, the C0 bytes #8392 items 1, 2 and 4 name).

Item 1. A message that declares a C0 byte as its MSH-2 escape character got that byte past
   ``surrogates._no_control``, which exempts every declared delimiter, in sender text a rule
   copies, such as the assigning authority (CX.4) an identifier rule keeps.
Item 2. An OBX-5 value the free-text rule preserves (a coded or numeric value that fits its OBX-2
   type) was written back unchecked, so a C0 byte in it reached the output.
Item 4. A hex escape such as ``\\X07\\`` or ``\\X09\\`` holds no control byte as written, so no check
   saw it, and a reader that decodes it gets one.

Each is refused with :class:`SurrogateSeparatorRefused`, naming the field and never the value. A
control row beside each shows what still passes. Every value here is synthetic.
"""

from __future__ import annotations

from types import ModuleType

import pytest

import messagefoundry_toolkit.anon as engine_anon
import tee.anon as tee_anon
from messagefoundry_toolkit.anon import surrogates as engine_surrogates
from tee.anon import surrogates as tee_surrogates

_SALT = "b5540-control-salt-0123456789abcdef-012345"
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
    return f"MSH|{encoding}|APP|FAC|RCV|RFAC|20260101||ADT^A01|M1|P|2.5.1"


def _pid(cx4: str, encoding: str = "^~\\&") -> str:
    """A message whose PID-3 keeps ``cx4`` as its assigning authority under the default rules."""
    comp = encoding[0]
    return f"{_header(encoding)}\rPID|1||{_NEEDLE}34{comp * 3}{cx4}{comp}MR|||||{_MARK}"


def _obx(value_type: str, value: str) -> str:
    """A message whose OBX-5 carries ``value`` under OBX-2 ``value_type``."""
    return f"{_header()}\rPID|1||{_NEEDLE}34^^^H^MR\rOBX|1|{value_type}|X^Y||{value}|||||F|{_MARK}"


def _same_on_both(message: str) -> str:
    out = engine_anon.anonymize(message, salt=_SALT)
    assert out == tee_anon.anonymize(message, salt=_SALT)
    return out


# --- item 1: a C0 byte declared as the escape character ------------------------------------------

_C0_ESCAPES = ["\x07", "\x1b", "\x01", "\x1a"]


@_SIDES
@pytest.mark.parametrize("escape", _C0_ESCAPES, ids=lambda c: f"U+{ord(c):04X}")
def test_a_declared_c0_escape_character_in_copied_text_is_refused(
    anon: ModuleType, refused: type[Exception], escape: str
) -> None:
    """Item 1: the identifier rule keeps CX.4 as the sender wrote it, so an escape sequence there
    carries the C0 escape character into the output."""
    encoding = f"^~{escape}&"
    with pytest.raises(refused, match="the surrogate for PID-3 would hold a C0") as caught:
        anon.anonymize(_pid(f"HOSP{escape}H{escape}A", encoding), salt=_SALT)
    assert _NEEDLE not in str(caught.value)
    assert _MARK not in str(caught.value)


@pytest.mark.parametrize("escape", _C0_ESCAPES, ids=lambda c: f"U+{ord(c):04X}")
def test_a_declared_c0_escape_character_the_output_does_not_hold_is_not_refused(
    escape: str,
) -> None:
    """Control: declaring a C0 escape character refuses nothing by itself. A message under it
    whose ruled fields hold no such byte is emitted, alike on both adapters."""
    out = _same_on_both(_pid("HOSP", f"^~{escape}&"))
    assert _MARK in out


# --- item 2: an OBX-5 value the free-text rule preserves ----------------------------------------


@_SIDES
@pytest.mark.parametrize(
    ("value_type", "value"),
    [
        ("ID", "ABC\x07"),
        ("ID", "ABC\x00"),
        ("IS", "A\x1bB"),
        ("NM", "5\x1f"),
        ("NM", "\t12"),
        ("CE", "C\x07D"),
        ("CWE", "CODE^^^ALT\x0c"),
    ],
    ids=["ID-BEL", "ID-NUL", "IS-ESC", "NM-trailing-US", "NM-leading-TAB", "CE-BEL", "CWE-FF"],
)
def test_a_c0_byte_in_a_preserved_obx5_value_is_refused(
    anon: ModuleType, refused: type[Exception], value_type: str, value: str
) -> None:
    """Item 2: these values fit their OBX-2 type, so the free-text rule preserves them, and the
    C0 byte in each reached the output."""
    with pytest.raises(refused, match="OBX-5 would hold a C0 control character") as caught:
        anon.anonymize(_obx(value_type, value), salt=_SALT)
    assert _MARK not in str(caught.value)


@pytest.mark.parametrize(
    ("value_type", "value"),
    [("ID", "ABC"), ("NM", "5.2"), ("CE", "CODE^^^ALT")],
    ids=["ID", "NM", "CE"],
)
def test_a_preserved_obx5_value_with_no_control_byte_is_still_preserved(
    value_type: str, value: str
) -> None:
    """Control: the allowlist still keeps a value that fits its type and holds no C0 byte."""
    out = _same_on_both(_obx(value_type, value))
    assert f"|{value_type}|X^Y||{value}|" in out


def test_a_declared_c0_component_separator_in_a_preserved_obx5_value_is_not_refused() -> None:
    """Control: a delimiter MSH-2 declares is the value's structure, so a coded value written
    under a BEL component separator is preserved, alike on both adapters. (A whitespace
    separator, US among them, preserves nothing, so it cannot be the control.)"""
    header = _header("\x07~\\&")
    message = f"{header}\rOBX|1|CE|X\x07Y||CODE\x07\x07\x07ALT|||||F|{_MARK}"
    out = _same_on_both(message)
    assert "CODE\x07\x07\x07ALT" in out


# --- item 4: a hex escape that decodes to a C0 byte ----------------------------------------------

_C0_HEX = [
    pytest.param("\\X07\\", id="X07"),
    pytest.param("\\X09\\", id="X09"),
    pytest.param("\\X0D0A\\", id="X0D0A"),
    pytest.param("\\X00\\", id="X00"),
    pytest.param("\\X7\\", id="X7-lone-digit"),
    pytest.param("\\x1b\\", id="x1b-lower"),
    pytest.param("\\X4107\\", id="X4107-second-pair"),
]


@_SIDES
@pytest.mark.parametrize("escape", _C0_HEX)
def test_a_c0_hex_escape_in_copied_text_is_refused(
    anon: ModuleType, refused: type[Exception], escape: str
) -> None:
    """Item 4, in sender text an identifier rule keeps (CX.4)."""
    with pytest.raises(refused, match="PID-3 would hold a hex escape") as caught:
        anon.anonymize(_pid(f"HOSP{escape}A"), salt=_SALT)
    assert _NEEDLE not in str(caught.value)
    assert _MARK not in str(caught.value)


@_SIDES
@pytest.mark.parametrize("escape", _C0_HEX)
def test_a_c0_hex_escape_in_a_preserved_obx5_value_is_refused(
    anon: ModuleType, refused: type[Exception], escape: str
) -> None:
    """Item 4, in an OBX-5 coded value the free-text rule preserves."""
    with pytest.raises(refused, match="OBX-5 would hold a hex escape"):
        anon.anonymize(_obx("ID", f"A{escape}B"), salt=_SALT)


@_SIDES
def test_a_c0_hex_escape_is_refused_even_for_a_declared_c0_delimiter(
    anon: ModuleType, refused: type[Exception]
) -> None:
    """A hex escape is refused whatever the message declares: ``\\X1F\\`` under a US component
    separator decodes to that separator, which a reader takes as structure in decoded text."""
    with pytest.raises(refused, match="PID-3 would hold a hex escape"):
        anon.anonymize(_pid("HOSP\\X1F\\A", "\x1f~\\&"), salt=_SALT)


@pytest.mark.parametrize(
    "escape",
    ["\\X41\\", "\\X7F\\", "\\.br\\", "\\T\\", "\\XZ7\\"],
    ids=["X41-letter", "X7F-DEL", "br", "T", "X-not-hex"],
)
def test_an_escape_that_decodes_to_no_c0_byte_is_not_refused(escape: str) -> None:
    """Control: a hex escape that decodes to a printable character or DEL, a formatting command
    and a delimiter escape are not hex escapes to a C0 byte, so they pass, alike on both
    adapters. ``\\.br\\`` decodes to a line break on the engine's parser; item 4 names only the
    hex escapes, so it is not refused here."""
    out = _same_on_both(_pid(f"HOSP{escape}A"))
    assert f"HOSP{escape}A" in out
