# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ingress summary holds no raw control character (vault BACKLOG #2823).

``summarize`` reads unescaped fields, so an HL7 hex escape such as ``\\X00\\``, ``\\X0B\\`` or
``\\X1C\\`` used to reach the stored summary as a raw NUL, VT or FS, and a NUL is refused by a
PostgreSQL text column. The summary now carries each C0 control and DEL as a visible escape, on
every store backend, since the summary is built before any backend sees it.
"""

from __future__ import annotations

import pytest

from messagefoundry.api.field_authz import mask_for_display
from messagefoundry.controlchars import escape_control_chars, has_control_char
from messagefoundry.parsing.peek import DEFAULT_MAX_MESSAGE_BYTES, Peek
from messagefoundry.parsing.summary import summarize


def _peek(pid: str, *, msg_type: str = "ADT^A01", extra: str = "") -> Peek:
    return Peek.parse(
        f"MSH|^~\\&|A|B|C|D|20260101||{msg_type}|MSG1|P|2.5.1\rEVN|A01|20260101\r{pid}\r{extra}"
    )


@pytest.mark.parametrize(
    ("escape", "shown"),
    [
        ("\\X00\\", "\\u0000"),
        ("\\X0B\\", "\\u000b"),
        ("\\X1C\\", "\\u001c"),
        ("\\X7F\\", "\\u007f"),
    ],
)
def test_a_hex_escaped_control_reaches_the_summary_escaped(escape: str, shown: str) -> None:
    summary = summarize(_peek(f"PID|1||10{escape}01^^^H^MR||DOE^JANE"))
    assert not has_control_char(summary)
    assert f"MRN 10{shown}01" in summary


def test_the_name_and_order_fields_are_escaped_too() -> None:
    peek = _peek(
        "PID|1||100^^^H^MR||DO\\X00\\E^JA\\X0D\\NE",
        msg_type="ORM^O01",
        extra="ORC|NW|ORD\\X1C\\1|ACC\\X0B\\9\r",
    )
    summary = summarize(peek)
    assert not has_control_char(summary)
    assert "DO\\u0000E, JA\\u000dNE" in summary
    assert "Order ORD\\u001c1" in summary
    assert "Acc ACC\\u000b9" in summary


def test_a_control_heavy_summary_stays_within_the_expansion_budget() -> None:
    """The escape writes six characters per control, so it must not lift the summary past the
    bound the parser's expansion budget already sets: the raw body plus DEFAULT_MAX_MESSAGE_BYTES.
    Here 4.5M hex-escaped NULs would escape to about 27M characters, past that bound."""
    count = 4_500_000
    peek = _peek("PID|1||\\X" + "00" * count + "\\^^^H^MR||DOE^JANE")
    summary = summarize(peek)
    assert len(summary) <= len(peek.raw) + DEFAULT_MAX_MESSAGE_BYTES
    assert not has_control_char(summary)
    assert "DOE, JANE" in summary


def test_over_the_limit_a_control_becomes_a_placeholder_and_values_stay_distinct() -> None:
    """Past the bound, each control is one placeholder character, so ``10<NUL>01`` never reads as
    the different identifier ``1001`` (vault BACKLOG #2823)."""
    count = 4_500_000
    peek = _peek("PID|1||10\\X00\\01^^^H^MR||\\X" + "00" * count + "\\^JANE")
    summary = summarize(peek)
    assert len(summary) <= len(peek.raw) + DEFAULT_MAX_MESSAGE_BYTES
    assert not has_control_char(summary)
    assert summary.startswith("MRN 10�01 · ")
    assert escape_control_chars("10\x0001", limit=4) == "10�01"
    assert escape_control_chars("10\x0001", limit=4) != escape_control_chars("1001", limit=4)


@pytest.mark.parametrize("value", ["\\X00\\ABC", "A\\X01\\BC", "AB\\X1F\\C"])
def test_the_display_mask_shows_no_real_character_of_a_short_escaped_value(value: str) -> None:
    """A four-character identifier is masked whole. Its stored escape makes it nine characters
    long, and the mask must not then keep a tail of the value's real characters."""
    summary = summarize(_peek(f"PID|1||{value}^^^H^MR||DOE^JANE"))
    masked = mask_for_display(summary)
    assert masked.startswith("MRN **** · ")
    assert not any(ch in masked.split(" · ")[0] for ch in "ABC")


def test_a_clean_summary_is_unchanged() -> None:
    summary = summarize(_peek("PID|1||100001^^^H^MR||DOE^JANE"))
    assert summary == "MRN 100001 · DOE, JANE"
