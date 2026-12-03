# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Three routes a C0 control byte took past the anonymizer's control-byte refusal, closed on BOTH
adapters alike (BACKLOG #5540, with #8392 items 1, 2 and 4).

* A message may declare a C0 byte as its MSH-2 escape character. That byte was exempt from the
  refusal, so a rule that copies sender text, such as the CX.4 an identifier rule keeps, wrote it
  back. It is now refused like any undeclared C0 byte. A C0 byte declared as the field separator
  or an MSH-2 separator is still the field's structure and still passes.
* An escape sequence such as ``\\X07\\`` or ``\\X09\\`` decodes to a C0 byte for any receiver that
  decodes the field, so a rule-written field holding one is refused as the raw byte is.
* The OBX-5 free-text rule keeps a numeric or coded value whole. A value holding a C0 byte, raw or
  as an escape sequence, does not look like the type it claims, so it is redacted like any other
  value that fails the allowlist, never kept.

Every value here is synthetic.
"""

from __future__ import annotations

from types import ModuleType

import pytest

import messagefoundry_toolkit.anon as engine_anon
import tee.anon as tee_anon
from messagefoundry_toolkit.anon import surrogates as engine_surrogates
from tee.anon import surrogates as tee_surrogates

_SALT = "b5540-c0-escape-salt-0123456789abcdef-0123"
#: A value in a field no rule rewrites, after the scrubbed one, so a leaked body would show.
_MARK = "AFTERMARK"
#: Sender text in the kept assigning authority, so a refusal that quotes the value would show.
_NEEDLE = "HOSPQ"
_REDACTED = engine_surrogates.REDACTED

_SIDES = pytest.mark.parametrize(
    ("anon", "refused"),
    [
        (engine_anon, engine_surrogates.SurrogateSeparatorRefused),
        (tee_anon, tee_surrogates.SurrogateSeparatorRefused),
    ],
    ids=["engine", "tee"],
)
_SURROGATE_MODULES = pytest.mark.parametrize(
    "surrogates", [engine_surrogates, tee_surrogates], ids=["engine", "tee"]
)


def _header(encoding: str = "^~\\&", kind: str = "ADT^A01") -> str:
    return "|".join(
        ("MSH", encoding, "APP", "FAC", "RCV", "RFAC", "20260101", "", kind, "M1", "P", "2.5.1")
    )


def _pid(cx4: str, encoding: str = "^~\\&") -> str:
    """A message whose PID-3 keeps ``cx4`` as its assigning authority (CX.4)."""
    comp = encoding[0]
    return f"{_header(encoding)}\rPID|1||Q7734{comp * 3}{cx4}{comp}MR|||||{_MARK}"


def _obx(value_type: str, value: str) -> str:
    return (
        f"{_header(kind='ORU^R01')}\rPID|1||Q7734^^^H^MR\r"
        f"OBX|1|{value_type}|CODE^^L||{value}|||{_MARK}"
    )


def _outcomes(message: str) -> list[tuple[str, str]]:
    outcomes = []
    for anon in (engine_anon, tee_anon):
        try:
            outcomes.append(("emitted", anon.anonymize(message, salt=_SALT)))
        except anon.AnonError as exc:
            outcomes.append((type(exc).__name__, str(exc)))
    return outcomes


# --- a C0 byte declared as the escape character ------------------------------------------------


@_SIDES
@pytest.mark.parametrize("escape", ["\x07", "\x1b", "\x00", "\t"], ids=["BEL", "ESC", "NUL", "TAB"])
def test_a_declared_c0_escape_character_a_rule_copies_is_refused(
    anon: ModuleType, refused: type[Exception], escape: str
) -> None:
    encoding = f"^~{escape}&"
    message = _pid(f"{_NEEDLE}{escape}T{escape}A", encoding)
    with pytest.raises(refused, match="the surrogate for PID-3 would hold a C0") as caught:
        anon.anonymize(message, salt=_SALT)
    assert _NEEDLE not in str(caught.value)
    assert _MARK not in str(caught.value)


@pytest.mark.parametrize("escape", ["\x07", "\x1b"], ids=["BEL", "ESC"])
def test_a_declared_c0_escape_character_no_rule_writes_still_passes(escape: str) -> None:
    """The refusal judges what a rule writes, not what MSH-2 declares: a message that declares a
    C0 escape character, and whose ruled fields do not hold it, is anonymized alike on both
    sides."""
    message = _pid(_NEEDLE, f"^~{escape}&")
    outcomes = _outcomes(message)
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][0] == "emitted"
    assert _MARK in outcomes[0][1]


@pytest.mark.parametrize("encoding", ["\x1f~\\&", "^\x1e\\&", "^~\\\x1d"], ids=["US", "RS", "GS"])
def test_a_c0_separator_the_message_declares_still_passes(encoding: str) -> None:
    """A C0 byte declared as a component, repetition or subcomponent separator is the field's
    structure, and the escape-character change leaves it exempt. The ruled PID-3 holds all three
    separators, so each case writes its own declared byte."""
    comp, rep, sub = encoding[0], encoding[1], encoding[3]
    cx = f"Q7734{comp * 3}HO{sub}SP{comp}MR"
    message = f"{_header(encoding)}\rPID|1||{cx}{rep}{cx}|||||{_MARK}"
    outcomes = _outcomes(message)
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][0] == "emitted"
    assert f"HO{sub}SP" in outcomes[0][1]


def test_an_escape_that_decodes_to_a_declared_c0_separator_is_refused() -> None:
    """Decoded, a separator is data rather than structure, so ``\\S\\`` under a US component
    separator writes a raw US into the value a receiver reads, and is refused."""
    outcomes = _outcomes(_pid(f"{_NEEDLE}\\S\\A", "\x1f~\\&"))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][0] == "SurrogateSeparatorRefused"


# --- an escape sequence that decodes to a C0 byte ----------------------------------------------


@_SIDES
@pytest.mark.parametrize(
    "escaped",
    ["\\X07\\", "\\X09\\", "\\X4107\\", "\\X07&\\", "\\X0D&\\", "\\.br\\", "\\.sp3\\", "\\.ce\\"],
    ids=["BEL", "TAB", "A-then-BEL", "BEL-across-sub", "CR-across-sub", "br", "sp3", "ce"],
)
def test_a_hex_escape_decoding_to_a_c0_byte_is_refused(
    anon: ModuleType, refused: type[Exception], escaped: str
) -> None:
    with pytest.raises(refused, match="the surrogate for PID-3 would hold a C0") as caught:
        anon.anonymize(_pid(f"{_NEEDLE}{escaped}A"), salt=_SALT)
    assert _NEEDLE not in str(caught.value)
    assert _MARK not in str(caught.value)


@pytest.mark.parametrize(
    "escaped",
    [
        "\\X41\\",
        "\\F\\",
        "\\S\\",
        "\\T\\",
        "\\E\\",
        "\\H\\",
        "\\.in\\",
        "\\.sk\\",
        "\\.fi\\",
        "\\.br0\\",
        "\\.br513\\",
        "\\.brX\\",
    ],
)
def test_an_escape_that_decodes_to_no_c0_byte_still_passes(escaped: str) -> None:
    """The engine's reader writes ``\\.in\\`` and ``\\.sk\\`` as spaces, ``\\.fi\\`` as nothing,
    and a break command whose count is out of range or not a number as nothing too, so none of
    these decodes to a C0 byte."""
    outcomes = _outcomes(_pid(f"{_NEEDLE}{escaped}A"))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][0] == "emitted"
    assert f"{escaped}A" in outcomes[0][1]


@pytest.mark.parametrize("code", range(0x80), ids=lambda n: f"X{n:02X}")
def test_both_adapters_judge_every_one_byte_hex_escape_alike(code: int) -> None:
    """Every one-byte hex escape in a kept component: the two adapters refuse alike, with the same
    class and cause, or emit the same output, and a C0 byte is never emitted."""
    outcomes = _outcomes(_pid(f"{_NEEDLE}\\X{code:02X}\\A"))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][0] == ("SurrogateSeparatorRefused" if code < 0x20 else "emitted")


def test_the_break_commands_match_the_engine_reader() -> None:
    """The commands the C0 check reads as a line break are the ones the engine's parser decodes
    to a control byte; the tee cannot import that table, so this pins the copy."""
    from messagefoundry.parsing._builtin_hl7 import _RICH_TEXT_MAP

    writes_control = {cmd for cmd, text in _RICH_TEXT_MAP.items() if any(c < " " for c in text)}
    assert writes_control == engine_surrogates._BREAK_FORMAT_COMMANDS
    assert writes_control == tee_surrogates._BREAK_FORMAT_COMMANDS


@_SURROGATE_MODULES
def test_the_refusal_reads_each_part_apart(surrogates: ModuleType) -> None:
    """An escape character no second one closes in its own component does not pair with one in
    the next component, as a receiver that splits before it decodes reads it."""
    seps = surrogates.Seps()
    # Read whole, ``\X07^\`` would decode its first pair to BEL; split first, neither part closes.
    surrogates._no_control("A\\X07^\\B", seps)
    with pytest.raises(surrogates.AnonError, match="C0 control character"):
        surrogates._no_control("A^\\X07\\B", seps)


# --- an OBX-5 value the free-text rule would keep ----------------------------------------------


@pytest.mark.parametrize(
    ("value_type", "value"),
    [
        ("CWE", "AB\x07C^^L"),
        ("CE", "AB\\X07\\C^^L"),
        ("ID", "A\x1bB"),
        ("IS", "A\\X09\\B"),
        ("NM", "12\t"),
        ("NM", "\x1f12"),
        ("SN", "<^12\x0c"),
        ("TM", "1230\x07"),
        ("CWE", "A\\X07&\\B^^L"),
        ("ID", "A\\.br\\B"),
    ],
    ids=[
        "CWE-BEL",
        "CE-hex-BEL",
        "ID-ESC",
        "IS-hex-TAB",
        "NM-TAB",
        "NM-US",
        "SN-FF",
        "TM-BEL",
        "CWE-hex-across-sub",
        "ID-br",
    ],
)
def test_an_obx5_value_holding_a_c0_byte_is_redacted_not_kept(value_type: str, value: str) -> None:
    outcomes = _outcomes(_obx(value_type, value))
    assert outcomes[0] == outcomes[1]
    kind, out = outcomes[0]
    assert kind == "emitted"
    assert f"|{_REDACTED}|" in out
    assert not any(char < " " and char != "\r" for char in out)
    assert "\\X07\\" not in out
    assert "\\X09\\" not in out


@pytest.mark.parametrize(
    ("value_type", "value"),
    [("CWE", "ABC^^L"), ("ID", "A\\X41\\B"), ("NM", "12"), ("SN", "<^12"), ("TM", "1230")],
)
def test_an_obx5_value_with_no_c0_byte_is_still_kept(value_type: str, value: str) -> None:
    outcomes = _outcomes(_obx(value_type, value))
    assert outcomes[0] == outcomes[1]
    assert f"|{value}|" in outcomes[0][1]


def test_a_control_byte_ending_the_last_obx5_is_a_known_difference() -> None:
    """The engine's parser trims a TAB after the last field of the last line before the rule
    reads it, so it keeps the number without the byte; the tee reads the byte and redacts the
    value (``docs/PHI.md`` section 9 lists the difference). Neither emits the byte."""
    message = f"{_header(kind='ORU^R01')}\rPID|1||Q7734^^^H^MR\rOBX|1|NM|CODE^^L||12\t"
    engine_out = engine_anon.anonymize(message, salt=_SALT)
    tee_out = tee_anon.anonymize(message, salt=_SALT)
    assert engine_out.endswith("||12")
    assert tee_out.endswith(f"||{_REDACTED}")


@_SURROGATE_MODULES
def test_the_obx5_allowlist_refuses_a_c0_byte_itself(surrogates: ModuleType) -> None:
    seps = surrogates.Seps()
    assert surrogates.preserve_obx5_value("NM", "12", seps)
    assert not surrogates.preserve_obx5_value("NM", "12\t", seps)
    assert not surrogates.preserve_obx5_value("ID", "A\\X07\\", seps)
    assert surrogates.preserve_obx5_value("ID", "A\\X41\\", seps)
