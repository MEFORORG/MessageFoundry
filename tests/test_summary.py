# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""summarize(): the search-facing one-line summary built from a Peek."""

from __future__ import annotations

import pytest

from messagefoundry.parsing import Peek, summarize

ADT = "MSH|^~\\&|APP|FAC|R|RF|20260604||ADT^A01|MSG1|P|2.5.1\rPID|1||100001^^^HOSP^MR||DOE^JANE\r"

ORU = (
    "MSH|^~\\&|APP|FAC|R|RF|20260604||ORU^R01|MSG2|P|2.5.1\r"
    "PID|1||200002^^^HOSP^MR||SMITH^JOHN\r"
    "ORC|RE|PLACER123|FILLER456\r"
    "OBR|1|PLACER123|ACC789|CBC\r"
)


def test_summarize_adt_has_mrn_and_name() -> None:
    assert summarize(Peek.parse(ADT)) == "MRN 100001 · DOE, JANE"


def test_summarize_oru_adds_order_and_accession() -> None:
    s = summarize(Peek.parse(ORU))
    assert "MRN 200002" in s
    assert "SMITH, JOHN" in s
    assert "Order PLACER123" in s  # ORC-2 placer order number
    assert "Acc ACC789" in s  # OBR-3 filler/accession


def test_summarize_omits_missing_fields() -> None:
    # MSH-only message: no PID -> empty summary (tolerant).
    assert summarize(Peek.parse("MSH|^~\\&|A|B|C|D|20260604||ADT^A01|M3|P|2.5.1\r")) == ""


@pytest.mark.parametrize("code", ["00", "0B", "1C", "0D", "0A", "09", "1F", "7F"])
def test_a_hex_escaped_control_character_stays_escaped_in_the_summary(code: str) -> None:
    """BACKLOG #2823: ``Peek.field`` unescapes ``\\X00\\`` to a raw NUL, and ``\\X0B\\`` and
    ``\\X1C\\`` to MLLP frame bytes. The summary keeps the escape instead, in every field it reads,
    so no control character reaches the store. Synthetic HL7 only."""
    esc = f"\\X{code}\\"
    oru = (
        "MSH|^~\\&|APP|FAC|R|RF|20260604||ORU^R01|MSG4|P|2.5.1\r"
        f"PID|1||3000{esc}03^^^HOSP^MR||ROE{esc}^ANN{esc}\r"
        f"ORC|RE|PL{esc}ACER\r"
        f"OBR|1||AC{esc}C\r"
    )
    peek = Peek.parse(oru)
    assert peek.field("PID-3.1") == f"3000{chr(int(code, 16))}03", "the field is not unescaped"
    summary = summarize(peek)
    assert not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in summary), repr(summary)
    assert summary == (
        f"MRN 3000{esc}03 · ROE{esc}, ANN{esc} · Order PL{esc}ACER · Acc AC{esc}C"
    ), summary


def test_escaping_millions_of_control_characters_stays_linear() -> None:
    """The first review of the #2823 build: ``str.translate`` with multi-character replacements
    took about 15 s on 4 million control characters, on the pre-ACK path. Linear work takes well
    under a second; the bound leaves room for a slow runner."""
    import time

    from messagefoundry.parsing.summary import _escape_controls

    text = "A" + "\x00\x0b" * 2_000_000 + "Z"
    started = time.perf_counter()
    escaped = _escape_controls(text)
    elapsed = time.perf_counter() - started
    assert escaped.startswith("A" + "\\X00\\\\X0B\\" * 1000)
    assert elapsed < 3.0, f"escaping took {elapsed:.1f} s"


def test_an_escaped_summary_is_never_longer_than_its_source_past_the_floor() -> None:
    """Round two of the #2823 review: each escape is five characters for one, so a field of
    control characters the peek's growth budget admitted grew five times past it on the pre-ACK
    path. Past the floor, the escaped summary is never longer than the unescaped one, holds no
    control character, and ends on a whole escape."""
    from messagefoundry.parsing.summary import _ESCAPED_FLOOR, _escape_controls

    text = "\r" * 1_000_000
    escaped = _escape_controls(text)
    assert 0 < len(escaped) <= len(text)
    assert escaped == "\\X0D\\" * (len(text) // 5)
    small = "MRN 1\x002 · ROE, ANN"
    assert _escape_controls(small) == "MRN 1\\X00\\2 · ROE, ANN", "a short summary is not cut"
    near_floor = "\x00" * 1000
    assert _escape_controls(near_floor) == "\\X00\\" * 819, "cut to fit the floor"
    assert len(_escape_controls(near_floor)) <= _ESCAPED_FLOOR


def test_printable_text_and_other_escapes_are_unchanged() -> None:
    """The control: a field with no control character reads as before, and a non-control hex
    escape is still unescaped."""
    adt = "MSH|^~\\&|APP|FAC|R|RF|20260604||ADT^A01|MSG5|P|2.5.1\rPID|1||100001||O\\X27\\HARA^JO\r"
    assert summarize(Peek.parse(adt)) == "MRN 100001 · O'HARA, JO"
