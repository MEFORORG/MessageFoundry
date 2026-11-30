# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""summarize(): the search-facing one-line summary built from a Peek."""

from __future__ import annotations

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


def test_summarize_replaces_control_characters_decoded_from_hex_escapes() -> None:
    r"""BACKLOG #2823: ``\X00\``, ``\X0B\``, ``\X1C\``, ``\X0D\`` and ``\X85\`` decode to a raw
    NUL, VT, FS, CR and NEL in ``Peek.field``. The summary replaces each with one stand-in, a
    control picture for C0 and U+FFFD for C1, so no control character reaches the store and the
    length is unchanged. Synthetic HL7."""
    msg = (
        r"MSH|^~\&|APP|FAC|R|RF|20260604||ADT^A01|MSG9|P|2.5.1" + "\r"
        r"PID|1||10\X00\01^^^HOSP^MR||DOE\X0B1C\^JANE\X0D85\^Q" + "\r"
    )
    peek = Peek.parse(msg)
    assert peek.field("PID-3.1") == "10\x0001"  # the decode the summary must not store
    s = summarize(peek)
    assert s == "MRN 10␀01 · DOE␋␜, JANE␍�"
    assert not any(ord(c) < 0x20 or 0x7F <= ord(c) < 0xA0 for c in s)


def test_summarize_keeps_tab_and_printable_text() -> None:
    msg = (
        r"MSH|^~\&|APP|FAC|R|RF|20260604||ADT^A01|MSG10|P|2.5.1" + "\r"
        r"PID|1||100001^^^HOSP^MR||D\E\OE^JO\X09\S\XC3A9\^Q" + "\r"
    )
    assert summarize(Peek.parse(msg)) == "MRN 100001 · D\\OE, JO\tS\xc3\xa9"
