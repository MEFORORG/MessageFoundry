# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``strip_documents`` reports, through ``on_unparsed``, a body holding ``OBX`` that it takes for
HL7 but cannot parse, and strips a body whose ``MSH`` follows a long run of leading white space,
so the retention pass no longer skips either silently (BACKLOG #5916 added item 1). The bodies
here are synthetic, never real content."""

from __future__ import annotations

import pytest

from messagefoundry.parsing import binary
from messagefoundry.parsing.message import Message

_BASE = "MSH|^~\\&|SEND|FAC|RECV|FAC|20240101000000||ORU^R01|MSG0001|P|2.5\rOBX|1|ED|||"


def _ed_body() -> str:
    msg = Message.parse(_BASE)
    binary.embed_obx_document(msg, b"SYNTHETIC-DOCUMENT " * 20, data_subtype="PDF")
    return msg.encode()


BODY = _ed_body()


def _strip(raw: str) -> tuple[tuple[str, int, int], int, int]:
    unparsed: list[None] = []
    unwritable: list[None] = []
    result = binary.strip_documents(
        raw,
        pruned_at=0.0,
        on_unparsed=lambda: unparsed.append(None),
        on_unwritable=lambda: unwritable.append(None),
    )
    return result, len(unparsed), len(unwritable)


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param("xxx" + BODY, id="msh-in-first-eight-but-no-parse"),
        pytest.param("MSH\rOBX|", id="msh-led-no-parse"),
    ],
)
def test_an_hl7_body_that_does_not_parse_is_reported(raw: str) -> None:
    """Red on the code before BACKLOG #5916 added item 1: ``strip_documents`` had no such
    callback, and the skip returned the body with no report."""
    result, unparsed, unwritable = _strip(raw)
    assert result == (raw, 0, 0)
    assert (unparsed, unwritable) == (1, 0)


@pytest.mark.parametrize(
    "lead",
    [pytest.param("\r\n" * 3, id="three-crlf-six-characters"), pytest.param(" " * 5000, id="long")],
)
def test_a_body_led_by_long_white_space_is_stripped(lead: str) -> None:
    """Red on the code before BACKLOG #5916 added item 1: a body whose MSH follows more than five
    leading white-space characters, which the parser reads, was returned unstripped and
    unreported. It is now stripped as the same body with no lead is."""
    (new_raw, docs, _), unparsed, unwritable = _strip(lead + BODY)
    assert (docs, unparsed, unwritable) == (1, 0, 0)
    assert binary.is_document_tombstone(Message.parse(new_raw).field("OBX-5.5") or "")


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(BODY, id="readable-and-stripped"),
        pytest.param("  " + BODY, id="leading-space-the-eight-characters-reach"),
        pytest.param(
            "MSH|^~\\&|A|B|C|D|20240101||ORU^R01|1|P|2.5\rOBX|1|TX|||text\r", id="no-document"
        ),
        pytest.param(
            "\r\n" * 3 + "MSH|^~\\&|A|B|C|D|20240101||ORU^R01|1|P|2.5\rOBX|1|NM|GLU||98\r",
            id="long-lead-no-document",
        ),
        pytest.param('{"note": "OBX and MSH are only words here"}', id="not-hl7"),
        pytest.param("\r\n" * 3 + '{"OBX": 1}', id="leading-space-then-not-hl7"),
        pytest.param("\r\n" * 3 + "MSH|^~\\&|A|B", id="no-obx"),
    ],
)
def test_an_examined_or_non_hl7_body_is_not_reported(raw: str) -> None:
    """Controls: a body the strip read, and one that never looked like HL7 with OBX, report
    nothing."""
    _, unparsed, unwritable = _strip(raw)
    assert (unparsed, unwritable) == (0, 0)


def test_the_callback_is_optional() -> None:
    """Control: with no ``on_unparsed`` the skip still returns the body unchanged."""
    raw = "xxx" + BODY
    assert binary.strip_documents(raw, pruned_at=0.0) == (raw, 0, 0)
