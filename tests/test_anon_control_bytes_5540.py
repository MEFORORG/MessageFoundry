# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Three routes by which a C0 control byte still reached the anonymizer's output, each now refused
by BOTH adapters (vault BACKLOG #5540, the C0 bytes #8392 items 1, 2 and 4 name).

Item 1. A message that declares a C0 byte as its MSH-2 escape character got that byte past
   ``surrogates._no_control``, which exempts every declared delimiter, in sender text a rule
   copies, such as the assigning authority (CX.4) an identifier rule keeps. Such a message is
   now refused whole, with a body-free ``AnonError``.
Item 2. An OBX-5 value the free-text rule preserves (a coded or numeric value that fits its OBX-2
   type) was written back unchecked, so a C0 byte in it reached the output.
Item 4. A hex escape such as ``\\X07\\`` or ``\\X09\\`` holds no control byte as written, so no check
   saw it, and a reader that decodes it gets one.

Items 2 and 4 are refused with :class:`SurrogateSeparatorRefused`, naming the field and never
the value. A control row beside each shows what still passes. Every value here is synthetic.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

import messagefoundry_toolkit.anon as engine_anon
import tee.anon as tee_anon
from messagefoundry.parsing.message import Message
from messagefoundry_toolkit.anon import leak as engine_leak
from messagefoundry_toolkit.anon import surrogates as engine_surrogates
from tee.__main__ import main as tee_main
from tee.anon import surrogates as tee_surrogates
from tee.store import RelayStore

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


_C0_ESCAPE_REFUSAL = "declares a C0 control character as its escape or truncation"
#: The refusal of a letter or a digit declared as an encoding character.
_LETTER_DIGIT_REFUSAL = "declares a letter or a digit as an encoding character"
#: The remedy every header refusal states, and the tee's run line repeats.
_HEADER_REMEDY = (
    "This message cannot be anonymized as sent. Correct it at its source and capture it again; "
    "do not edit, split or re-declare the message to get past this refusal."
)


@pytest.mark.parametrize("anon", [engine_anon, tee_anon], ids=["engine", "tee"])
@pytest.mark.parametrize("escape", _C0_ESCAPES, ids=lambda c: f"U+{ord(c):04X}")
@pytest.mark.parametrize("cx4", ["HOSP{e}H{e}A", "HOSP"], ids=["in-CX.4", "nowhere-else"])
def test_a_message_that_declares_a_c0_escape_character_is_refused(
    anon: ModuleType, escape: str, cx4: str
) -> None:
    """Item 1: the identifier rule keeps CX.4 as the sender wrote it, so an escape sequence there
    carried the C0 escape character into the output. The message is refused whether or not a
    ruled field holds the byte: MSH-2 itself, and every field no rule maps, would still carry it."""
    with pytest.raises(anon.AnonError, match=_C0_ESCAPE_REFUSAL) as caught:
        anon.anonymize(_pid(cx4.format(e=escape), f"^~{escape}&"), salt=_SALT)
    assert str(caught.value).endswith(f" {_HEADER_REMEDY}")
    assert _NEEDLE not in str(caught.value)
    assert _MARK not in str(caught.value)


@pytest.mark.parametrize(
    "encoding", ["\x07~\\&", "^\x1e\\&", "^~\\\x01"], ids=["comp", "rep", "sub"]
)
def test_a_declared_c0_separator_other_than_the_escape_character_is_not_refused(
    encoding: str,
) -> None:
    """Control: a C0 component, repetition or subcomponent separator is the message's structure,
    so a message under one is emitted, alike on both adapters."""
    assert _MARK in _same_on_both(_pid("HOSP", encoding))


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
    pytest.param("\\X07ZZ\\", id="X07-then-not-hex"),
    # The engine's parser reads each pair with int(pair, 16), which takes a sign, white space and
    # digits of other scripts.
    pytest.param("\\X+7\\", id="X-plus-7"),
    pytest.param("\\X 7\\", id="X-space-7"),
    pytest.param("\\X-0\\", id="X-minus-0"),
    pytest.param("\\X\u00a07\\", id="X-nbsp-7"),
    pytest.param("\\X\uff17\\", id="X-fullwidth-7"),
    pytest.param("\\X\u0660\u0667\\", id="X-arabic-indic-07"),
]


@_SIDES
@pytest.mark.parametrize("escape", _C0_HEX)
def test_a_c0_hex_escape_in_copied_text_is_refused(
    anon: ModuleType, refused: type[Exception], escape: str
) -> None:
    """Item 4, in sender text an identifier rule keeps (CX.4)."""
    with pytest.raises(refused, match="PID-3 would hold an escape sequence that decodes") as caught:
        anon.anonymize(_pid(f"HOSP{escape}A"), salt=_SALT)
    assert _NEEDLE not in str(caught.value)
    assert _MARK not in str(caught.value)


#: A coded OBX-5 value holding white space is no bare token, so the allowlist redacts it whole.
_C0_HEX_BARE = [p for p in _C0_HEX if not any(char.isspace() for char in str(p.values[0]))]


@_SIDES
@pytest.mark.parametrize("escape", _C0_HEX_BARE)
def test_a_c0_hex_escape_in_a_preserved_obx5_value_is_refused(
    anon: ModuleType, refused: type[Exception], escape: str
) -> None:
    """Item 4, in an OBX-5 coded value the free-text rule preserves."""
    with pytest.raises(refused, match="OBX-5 would hold an escape sequence that decodes"):
        anon.anonymize(_obx("ID", f"A{escape}B"), salt=_SALT)


@_SIDES
def test_a_c0_hex_escape_is_refused_even_for_a_declared_c0_delimiter(
    anon: ModuleType, refused: type[Exception]
) -> None:
    """A hex escape is refused whatever the message declares: ``\\X1F\\`` under a US component
    separator decodes to that separator, which a reader takes as structure in decoded text."""
    with pytest.raises(refused, match="PID-3 would hold an escape sequence that decodes"):
        anon.anonymize(_pid("HOSP\\X1F\\A", "\x1f~\\&"), salt=_SALT)


@_SIDES
@pytest.mark.parametrize("escape", ["A", "0", "b"], ids=["A", "0", "b"])
def test_a_hex_escape_under_a_hex_digit_escape_character_is_refused(
    anon: ModuleType, refused: type[Exception], escape: str
) -> None:
    """The escape character closes the hex body even when it is itself a hex digit, as the
    engine's parser reads it: under escape ``A``, ``AX7A`` is the body ``X7``, a BEL. A hex digit
    is a letter or a digit, so such a message is now refused whole, before any rule runs."""
    with pytest.raises(anon.AnonError, match=_LETTER_DIGIT_REFUSAL):
        anon.anonymize(_pid(f"HOSP{escape}X7{escape}Z", f"^~{escape}&"), salt=_SALT)


@pytest.mark.parametrize(
    "value",
    [
        "HOSP\\X41\\A",
        "HOSP\\X7F\\A",
        "HOSP\\T\\A",
        "HOSP\\XZ7\\A",
        "HOSP\\X0G07\\A",
        "HOSP\\E\\X07",
        "HOSP\\X07",
    ],
    ids=["X41-letter", "X7F-DEL", "T", "X-not-hex", "X-bad-first-pair", "after-E", "unclosed"],
)
def test_a_value_the_engine_decodes_to_no_c0_byte_is_not_refused(value: str) -> None:
    """Control: a hex escape that decodes to a printable character or DEL, a delimiter escape, a
    hex body whose first pair is not hex, ``X07`` written as text after ``\\E\\``, and an escape
    no second one closes all decode to no C0 byte on the engine's parser, so they pass, alike on
    both adapters. The engine's own component read of the output is the instrument."""
    out = _same_on_both(_pid(value))
    assert value in out
    assert not _has_c0(Message.parse(out).field("PID-3.4"))


def _has_c0(text: str | None) -> bool:
    return any(char < " " for char in text or "")


@_SIDES
@pytest.mark.parametrize(
    ("encoding", "value"),
    [
        ("^~\\&", "HOSP\\X07&\\A"),
        ("^~\\&", "HOSP\\X09&\\R"),
        ("^~\\A", "HOSP\\X0D12A\\Z"),
    ],
    ids=["X07-across-sub", "X09-across-sub", "hex-letter-subcomponent-separator"],
)
def test_a_hex_escape_closed_past_a_subcomponent_separator_is_refused(
    anon: ModuleType, refused: type[Exception], encoding: str, value: str
) -> None:
    """The engine's component read decodes a component whole, so an escape whose closing escape
    character sits past a subcomponent separator still decodes to a C0 byte there. Under a letter
    subcomponent separator the message is now refused whole, before any rule runs."""
    message = _pid(value, encoding)
    # The engine's own component read is the instrument: the row is a real C0 path.
    assert _has_c0(Message.parse(message).field("PID-3.4"))
    if encoding[3].isalnum():
        with pytest.raises(anon.AnonError, match=_LETTER_DIGIT_REFUSAL):
            anon.anonymize(message, salt=_SALT)
        return
    with pytest.raises(refused, match="PID-3 would hold an escape sequence that decodes"):
        anon.anonymize(message, salt=_SALT)


@_SIDES
def test_a_hex_escape_closed_past_a_subcomponent_separator_in_a_preserved_obx5_is_refused(
    anon: ModuleType, refused: type[Exception]
) -> None:
    with pytest.raises(refused, match="OBX-5 would hold an escape sequence that decodes"):
        anon.anonymize(_obx("CE", "C\\X07&\\D"), salt=_SALT)


@_SIDES
@pytest.mark.parametrize("command", ["\\.br\\", "\\.sp\\", "\\.ce\\", "\\.sp2\\"])
def test_a_formatting_command_that_decodes_to_a_cr_is_refused(
    anon: ModuleType, refused: type[Exception], command: str
) -> None:
    """The engine's parser decodes ``\\.br\\``, ``\\.sp\\`` and ``\\.ce\\`` to a CR, as it does
    ``\\X0D\\``, so copied sender text holding one is refused too."""
    message = _pid(f"HOSP{command}A")
    assert _has_c0(Message.parse(message).field("PID-3.4"))
    with pytest.raises(refused, match="PID-3 would hold an escape sequence that decodes"):
        anon.anonymize(message, salt=_SALT)


@pytest.mark.parametrize("anon", [engine_anon, tee_anon], ids=["engine", "tee"])
@pytest.mark.parametrize(
    "message",
    [
        f"{_header()}\rPID|1||{_NEEDLE}34^^^H^MR\r{_header(chr(0x5E) + '~' + chr(7) + '&')}\r"
        f"PID|1||{_NEEDLE}35^^^H^MR",
        f"{_header('^~\\&' + chr(7))}\rPID|1||{_NEEDLE}34^^^H^MR",
        f"BHS|^~{chr(7)}&|APP|FAC\r{_header()}\rPID|1||{_NEEDLE}34^^^H^MR",
    ],
    ids=["later-MSH", "truncation-character", "BHS-ahead-of-MSH"],
)
def test_a_c0_escape_or_truncation_character_on_any_header_line_is_refused(
    anon: ModuleType, message: str
) -> None:
    """Every MSH, BHS or FHS line is read, not only the one the separators come from, and a C0
    truncation character after the four encoding characters counts too."""
    with pytest.raises(anon.AnonError, match=_C0_ESCAPE_REFUSAL) as caught:
        anon.anonymize(message, salt=_SALT)
    assert _NEEDLE not in str(caught.value)


@_SIDES
def test_a_nul_declared_as_a_separator_in_a_preserved_obx5_is_refused(
    anon: ModuleType, refused: type[Exception]
) -> None:
    """Both whole-field writes refuse NUL in any field a rule writes, so a preserved OBX-5 is not
    let through with one either, even when MSH-2 declares it as the subcomponent separator."""
    message = f"{_header('^~\\' + chr(0))}\rOBX|1|CE|X^Y||CODE^^^AL{chr(0)}T|||||F|{_MARK}"
    with pytest.raises(refused, match="OBX-5 would hold a C0 control character"):
        anon.anonymize(message, salt=_SALT)


@contextlib.contextmanager
def _site_prefix(monkeypatch: pytest.MonkeyPatch, prefix: str) -> Iterator[None]:
    """``prefix`` as the only synthetic site prefix in BOTH copies, as tests/test_anon_b224_5632.py
    loads one."""
    with contextlib.suppress(engine_leak.LeakCheckUnavailable):
        engine_leak._scanner()
    try:
        monkeypatch.setenv("MEFOR_FORBIDDEN_TOKENS", f"[site_prefix]\n{prefix}\n")
        engine_surrogates.reload_site_prefixes()
        tee_surrogates.reload_site_prefixes()
        yield
    finally:
        monkeypatch.undo()
        engine_surrogates.reload_site_prefixes()
        tee_surrogates.reload_site_prefixes()


@pytest.mark.parametrize("anon", [engine_anon, tee_anon], ids=["engine", "tee"])
def test_no_hex_escape_the_site_code_pass_rewrites_decodes_to_a_c0_byte(
    anon: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The site-code pass rewrites a site code's digits after the rule checks ran. Under a ``A``
    subcomponent separator, ``\\XA971234A\\`` is a component the engine decodes whole to no C0
    byte, while its middle subcomponent is the site code ``971234``; rewritten, the hex body can
    decode to one, by the salt. A letter subcomponent separator is now refused whole, before any
    rule or the site-code pass runs, so under every salt the message is refused."""
    message = _pid("\\XA971234A\\", "^~\\A")
    assert not _has_c0(Message.parse(message).field("PID-3.4"))
    with _site_prefix(monkeypatch, "97"):
        for n in range(40):
            with pytest.raises(anon.AnonError, match=_LETTER_DIGIT_REFUSAL):
                anon.anonymize(message, salt=f"{_SALT}-{n:02d}")


_FIRST_LINE_REFUSAL = "first line names other delimiters than its MSH"


@pytest.mark.parametrize("anon", [engine_anon, tee_anon], ids=["engine", "tee"])
@pytest.mark.parametrize("header", ["BHS", "FHS"])
def test_a_first_line_naming_another_escape_character_is_refused(
    anon: ModuleType, header: str
) -> None:
    """The engine's parser decodes every line under the first line's delimiters, so under a
    leading BHS or FHS that declares ``#`` as its escape character, ``#X07#`` in a preserved
    OBX-5 decodes to a BEL. The checks read the MSH's escape character and would not see it. The
    toolkit refused such a message already; the tee emitted it, and now refuses it too."""
    message = f"{header}|^~#&|A\r{_header()}\rOBX|1|ID|X||hi#X07#there|||||F|{_MARK}"
    assert _has_c0(Message.parse(message).field("OBX-5.1"))
    with pytest.raises(anon.AnonError, match=_FIRST_LINE_REFUSAL) as caught:
        anon.anonymize(message, salt=_SALT)
    assert str(caught.value).endswith(f" {_HEADER_REMEDY}")
    assert _MARK not in str(caught.value)


@pytest.mark.parametrize("first", ["BHS|^~\\&|A", "FHS|^~\\&|A"], ids=["BHS", "FHS"])
def test_a_first_line_naming_the_msh_delimiters_is_not_refused(first: str) -> None:
    """Control: a leading BHS or FHS that names the MSH's delimiters is emitted, alike on both
    adapters."""
    assert _MARK in _same_on_both(f"{first}\r{_pid('HOSP')}")


_LATER_HEADER_REFUSAL = "line after the first that names other delimiters than its first MSH"


@pytest.mark.parametrize("anon", [engine_anon, tee_anon], ids=["engine", "tee"])
@pytest.mark.parametrize(
    "later",
    [
        f"{_header('^~!&')}\rPID|1||{_NEEDLE}35^^^H!X07!^MR",
        "BHS|^~#&|A",
        "FHS|^~#&|A",
        "BHS|\t~\\&|A",
    ],
    ids=["later-MSH-escape", "later-BHS-escape", "later-FHS-escape", "later-BHS-component"],
)
def test_a_later_header_line_naming_other_delimiters_is_refused(
    anon: ModuleType, later: str
) -> None:
    """Every check reads the first MSH's delimiters, so a later header line that names others
    governs lines no check reads under their own; the message is refused, naming the remedy.
    The first row is the engine's own reading: its batch split decodes ``!X07!`` to a BEL."""
    message = f"{_pid('HOSP')}\r{later}\rPID|1||{_NEEDLE}36^^^H^MR"
    with pytest.raises(anon.AnonError, match=_LATER_HEADER_REFUSAL) as caught:
        anon.anonymize(message, salt=_SALT)
    assert str(caught.value).endswith(f" {_HEADER_REMEDY}")
    assert _NEEDLE not in str(caught.value)
    assert _MARK not in str(caught.value)


@pytest.mark.parametrize(
    "later",
    [_header(), "BHS|^~\\&|A", "FHS|^~\\&|A", "MSH|^~|APP"],
    ids=["MSH", "BHS", "FHS", "short-MSH-defaults-match"],
)
def test_a_batch_whose_headers_all_match_is_still_emitted(later: str) -> None:
    """Control: a later header line naming the first MSH's delimiters is emitted, alike on both
    adapters."""
    out = _same_on_both(f"{_pid('HOSP')}\r{later}\rPID|1||{_NEEDLE}36^^^H^MR")
    assert _MARK in out


@pytest.mark.parametrize("anon", [engine_anon, tee_anon], ids=["engine", "tee"])
def test_a_later_short_header_whose_defaults_differ_is_refused(anon: ModuleType) -> None:
    """A later header naming three encoding characters takes the default ``&`` subcomponent
    separator, as the engine's parser reads it, so under a first MSH declaring ``#`` it names
    other delimiters."""
    message = f"{_pid('HOSP', '^~\\#')}\rMSH|^~\\|APP\rPID|1||{_NEEDLE}36^^^H^MR"
    with pytest.raises(anon.AnonError, match=_LATER_HEADER_REFUSAL):
        anon.anonymize(message, salt=_SALT)


@pytest.mark.parametrize("anon", [engine_anon, tee_anon], ids=["engine", "tee"])
@pytest.mark.parametrize("header", ["MSH", "BHS", "FHS"])
def test_a_free_text_line_break_before_a_header_id_is_refused(
    anon: ModuleType, header: str
) -> None:
    """A single message can meet the later-header refusal: a line break in a free-text value
    becomes a segment break, so text after it that starts with ``MSH|``, ``BHS|`` or ``FHS|``
    reads as a header line naming other delimiters, here letters where its encoding characters
    belong. Before vault BACKLOG #5540 both adapters emitted it; the refusal is accepted as
    fail-closed."""
    message = (
        f"{_header()}\rPID|1||{_NEEDLE}34^^^H^MR\r"
        f"OBX|1|TX|X^Y||Culture shows\n{header}|group A isolated|seen|||||F|{_MARK}"
    )
    with pytest.raises(anon.AnonError, match=_LETTER_DIGIT_REFUSAL) as caught:
        anon.anonymize(message, salt=_SALT)
    assert str(caught.value).endswith(f" {_HEADER_REMEDY}")
    assert _MARK not in str(caught.value)


def test_the_tee_run_line_gives_a_header_refusal_its_own_remedy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``python -m tee anonymize-captures`` prints no refusal's own text, so its run line is where
    the remedy has to be. A message refused for a first line or a later header line naming other
    encoding characters, or for a C0 escape character, is counted as a header refusal and told
    that it cannot be anonymized as sent, never to extend the rule map or add a keep, which would
    not help."""
    monkeypatch.setattr("tee.__main__._configure_logging", lambda level: None)
    path = str(tmp_path / "hdr.db")
    raws = [
        f"BHS|^~#&|A\r{_pid('HOSP')}",
        f"{_pid('HOSP')}\rBHS|^~#&|A\rPID|1||{_NEEDLE}36^^^H^MR",
        _pid("HOSP", "^~\x07&"),
    ]
    for raw in raws:
        with pytest.raises(tee_anon.AnonError):
            tee_anon.anonymize(raw, salt=_SALT)

    async def seed() -> None:
        store = await RelayStore.open(path)
        try:
            for n, raw in enumerate(raws):
                await store.record_capture(
                    direction="corepoint_copy", control_id=f"H{n}", raw=raw.encode("latin-1")
                )
        finally:
            await store.close()

    asyncio.run(seed())
    monkeypatch.setenv("MEFOR_ANON_SALT", _SALT)

    out = tmp_path / "ds.jsonl"
    assert tee_main(["anonymize-captures", "--db", path, "--out", str(out)]) == 1
    (error,) = [line for line in capsys.readouterr().err.splitlines() if line.startswith("error:")]
    assert f"{len(raws)} of them were refused for a header line" in error
    assert error.endswith(f" {_HEADER_REMEDY}")
    assert "xtend the rule map or add a keep" not in error
    assert "For the others:" not in error
    assert _NEEDLE not in error and _MARK not in error
    assert not out.exists()


_LATER_PID = f"PID|1||{_NEEDLE}36^^^H^MR"


@pytest.mark.parametrize("anon", [engine_anon, tee_anon], ids=["engine", "tee"])
@pytest.mark.parametrize(
    ("message", "value", "states_remedy"),
    [
        (
            "MSH|123-45-6789|APP|FAC|RCV|RFAC|20260101||ADT^A01|M1|P|2.5.1\r"
            f"PID|1||{_NEEDLE}34^^^H^MR",
            "123-45-6789",
            True,
        ),
        (f"MSH|Doe John seen|seen|||||F|{_MARK}", "Doe John", True),
        (f"{_pid('HOSP')}\rMSH|^~\x07&|John Smith|FAC\r{_LATER_PID}", "John Smith", True),
        (f"{_pid('HOSP')}\rMSH#^~\\&#John Smith#FAC\r{_LATER_PID}", "John Smith", False),
    ],
    ids=["split-off-number", "split-off-free-text", "later-c0-escape", "later-field-separator"],
)
def test_a_header_whose_encoding_characters_hold_a_value_is_refused(
    anon: ModuleType, message: str, value: str, states_remedy: bool
) -> None:
    """A message whose header line could carry a value no check reads is refused on both
    adapters, naming no value: a first MSH with a number or free text where its encoding
    characters belong, which a split of a refused batch would leave, a later MSH declaring a C0
    escape character, and a later MSH naming another field separator (vault BACKLOG #5540). The
    first three state the header remedy; the last is refused as a line no rule can reach."""
    with pytest.raises(anon.AnonError) as caught:
        anon.anonymize_checked(message, salt=_SALT)
    assert value not in str(caught.value)
    assert _MARK not in str(caught.value)
    assert str(caught.value).endswith(f" {_HEADER_REMEDY}") is states_remedy


@pytest.mark.parametrize("encoding", ["^~\\&", "^~\\&#", " ~\\&", "#~!@"])
def test_a_header_whose_encoding_characters_are_punctuation_or_space_is_emitted(
    encoding: str,
) -> None:
    """Control: a first MSH whose encoding characters are punctuation or a space, the v2.7
    truncation character included, is still emitted, alike on both adapters."""
    assert _MARK in _same_on_both(f"{_pid('HOSP', encoding)}")
