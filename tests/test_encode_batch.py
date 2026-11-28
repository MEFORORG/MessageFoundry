# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``encode_batch`` — BHS…BTS batch envelope encoder (BACKLOG #134 / ADR 0082).

The encode-side inverse of ``split_batch``: N MSH messages → one BHS…BTS envelope, framed from the
head member's own separators, deterministic (BHS-7/BHS-11 supplied by the caller — no clock), and
round-trippable back through ``split_batch``.
"""

from __future__ import annotations

import random
import tracemalloc

import pytest

from messagefoundry.parsing import HL7PeekError, encode_batch, split_batch
from messagefoundry.parsing.message import COLLIDING_DELIMITERS_WRITE, Message
from messagefoundry.parsing.peek import normalize
from messagefoundry.parsing.split import (
    batch_member_budget_refusal,
    batch_member_collides,
    head_control_id,
)

M1 = "MSH|^~\\&|A|B|C|D|20260101010101||ADT^A01|MSG1|P|2.5.1\rPID|1||100||DOE^JOHN\r"
M2 = "MSH|^~\\&|A|B|C|D|20260101010102||ADT^A02|MSG2|P|2.5.1\rPID|1||200||ROE^JANE\r"
M3 = "MSH|^~\\&|A|B|C|D|20260101010103||ADT^A03|MSG3|P|2.5.1\r"


def test_wraps_n_messages_in_one_bhs_bts_envelope() -> None:
    env = encode_batch([M1, M2, M3], control_id="7", timestamp="20260101120000")
    segs = env.split("\r")
    assert segs[0].startswith("BHS|^~\\&")  # separators from the head member
    assert "BTS|3" in env  # BTS-1 == the framed count
    # exactly one BHS and one BTS
    assert env.count("\rBHS") == 0 and env.startswith("BHS")
    assert sum(1 for s in segs if s.startswith("BHS")) == 1
    assert sum(1 for s in segs if s.startswith("BTS")) == 1
    # all three members are present, in order, verbatim
    assert env.index("MSG1") < env.index("MSG2") < env.index("MSG3")


def test_bhs7_timestamp_and_bhs11_control_id_land_at_the_right_fields() -> None:
    env = encode_batch([M1], control_id="42", timestamp="20260101120000")
    bhs = env.split("\r")[0]
    fields = bhs.split("|")
    # fields[0]="BHS", fields[1]=encoding chars (BHS-2), BHS-1 is the separator itself.
    # So BHS-N is fields[N-1] for N>=2: BHS-7 -> fields[6], BHS-11 -> fields[10].
    assert fields[6] == "20260101120000"  # BHS-7 batch creation time
    assert fields[10] == "42"  # BHS-11 batch control id
    assert fields[2] == fields[3] == fields[4] == fields[5] == ""  # BHS-3..6 empty placeholders
    assert fields[7] == fields[8] == fields[9] == ""  # BHS-8..10 empty placeholders


def test_deterministic_same_inputs_same_bytes() -> None:
    a = encode_batch([M1, M2], control_id="5", timestamp="20260101120000")
    b = encode_batch([M1, M2], control_id="5", timestamp="20260101120000")
    assert a == b  # no clock; a re-run re-derives byte-identical output


def test_round_trips_through_split_batch() -> None:
    # split_batch drops the envelope and yields the members in order; the bodies must survive verbatim.
    env = encode_batch([M1, M2, M3], control_id="1", timestamp="20260101120000")
    members = split_batch(env)
    assert len(members) == 3
    assert [Message.parse(m).control_id for m in members] == ["MSG1", "MSG2", "MSG3"]
    # the PID survived on the multi-segment members
    assert "DOE^JOHN" in members[0] and "ROE^JANE" in members[1]


def test_custom_separators_are_read_from_the_head_never_hardcoded() -> None:
    # A feed whose field sep is '#' (not '|') must frame the BHS with ITS separators, not |^~\&.
    custom = "MSH#@~\\&#A#B#C#D#20260101##ADT@A01#MSGX#P#2.5.1\r"
    fs, comp, rep, esc, sub = Message.parse(custom)._encoding_chars()
    assert fs == "#"  # sanity: the primitive read the custom field separator
    env = encode_batch([custom], control_id="9", timestamp="20260101120000")
    bhs = env.split("\r")[0]
    assert bhs.startswith("BHS#@~\\&")  # BHS-1='#', BHS-2='@~\&' — from the member, not hardcoded
    assert "|" not in bhs  # the hardcoded default never leaks in
    # BHS-7/BHS-11 still land correctly under the custom field separator.
    fields = bhs.split("#")
    assert fields[6] == "20260101120000" and fields[10] == "9"


def test_empty_list_raises() -> None:
    with pytest.raises(ValueError, match="at least one message"):
        encode_batch([], control_id="1", timestamp="20260101120000")


def test_message_objects_and_strings_both_accepted() -> None:
    env = encode_batch([Message.parse(M1), M2], control_id="3", timestamp="20260101120000")
    assert "MSG1" in env and "MSG2" in env and "BTS|2" in env


# --- BACKLOG #5919: the head is read for MSH-1/MSH-2 alone, and no member is copied ---------------

_TS = "20260101120000"


def _no_parse(*_args: object, **_kwargs: object) -> Message:
    raise AssertionError("a member was parsed in full")


@pytest.mark.parametrize("head", [M1, M1.replace("\r", "\n")])
def test_the_head_member_is_not_parsed(monkeypatch: pytest.MonkeyPatch, head: str) -> None:
    # Only MSH-1 and MSH-2 are needed, so a full parse of a large head is waste.
    monkeypatch.setattr(Message, "parse", staticmethod(_no_parse))
    env = encode_batch([head, M2], control_id="1", timestamp=_TS)
    assert env.startswith("BHS|^~\\&|")
    # Negative control: the patch sees a parse when one happens. An envelope-led head is parsed.
    with pytest.raises(AssertionError, match="parsed in full"):
        encode_batch(["BHS|^~\\&\r" + head, M2], control_id="1", timestamp=_TS)


def test_members_are_not_copied_before_the_join() -> None:
    # The envelope's own join is the one copy a member needs. A strip of each member and a CR
    # appended to the whole envelope each copied it again, multiplying peak memory.
    body = "OBX|1|ED|DOC||" + "A" * (4 * 1024 * 1024) + "\r"
    members: list[Message | str] = [
        f"MSH|^~\\&|A|B|C|D|{_TS}||ORU^R01|M{i}|P|2.5.1\r{body}" for i in range(3)
    ]
    total = sum(len(m) for m in members if isinstance(m, str))
    if tracemalloc.is_tracing():
        # That trace's peak is not this test's, so it is neither reset nor read as this call's.
        pytest.skip("another tracemalloc trace is running; this test measures with its own")
    tracemalloc.start()
    try:
        before, _ = tracemalloc.get_traced_memory()
        env = encode_batch(members, control_id="1", timestamp=_TS)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(env) > total  # positive control: the envelope holds every member
    # An ASCII str costs about one byte per character; one envelope is about `total` bytes.
    assert peak - before < 1.5 * total, peak - before


#: The separators read, or the refusal's exact type and message.
_Reading = tuple[str, ...]


def _parser_reading(head: str) -> _Reading:
    # The write read: the BHS is a write of the head's delimiters, so a head whose short MSH-2
    # fills a default it already uses is refused as any write to it is (BACKLOG #5972).
    try:
        return Message.parse(head)._write_encoding_chars()
    except ValueError as exc:  # HL7PeekError is one
        return type(exc).__name__, str(exc)


def _batch_reading(head: str) -> _Reading:
    try:
        bhs = encode_batch([head], control_id="1", timestamp=_TS).split("\r", 1)[0]
    except ValueError as exc:
        return type(exc).__name__, str(exc)
    return bhs[3], bhs[4], bhs[5], bhs[6], bhs[7]


#: Heads a header-only read must judge as a parse does.
_HEADS = [
    "  \r\n" + M1,  # leading whitespace, as the parser strips it
    M1.replace("\r", "\n"),  # LF line endings
    "MSH|^~\\&#|A|B|C|D|20260101||ADT^A01|MSG1|P|2.7\r",  # MSH-2 with a fifth char (v2.7)
    "MSH#@~\\&#A#B\r",  # custom delimiters
    "MSH|^~\\&|A\rOBX|1|TX|||\\.in5\\\r",  # a counted escape under the budget still frames
    "MSH#@~$&#A\rOBX#1#TX###$.in5$" + "\\.in9999999\\" * 20 + "\r",  # not its escape char
    "MSH|^~\\&",  # MSH-2 and nothing more
    "MSH|^~\\ \r",  # a trailing space the parser's strip removes, leaving MSH-2 short
    "MSH|^~\\\t",
    "MSH|^~\\ \rPID|1\r",  # the same space kept, as more follows it
    "MSH\r",
    "MSH|^~\r",
    "MSH|^~|A|B\r",
    "MSH|~|A|B\r",  # a filled default the head already uses, refused as a write
    "MSH^^A^B\r",
    "MSH|",
    "not an HL7 message",
    "\N{ZERO WIDTH NO-BREAK SPACE}" + M1,  # a byte order mark, which the parser refuses
    "BHS|^~\\&\rMSH#@~\\&#A#B\r",  # an envelope-led head, parsed as before
    "BHS|^~\\&\rPID|1\r",
    "MSH|~\nPID|1\n",  # a colliding head with LF line endings
    "  \nMSH|^~&|A\r",  # a colliding head after whitespace
    "BHS|~|A\rMSH|^~\\&|A\r",  # a colliding envelope-led head
    "MSH|~ \n",  # a trailing space the parser's strip removes, after an LF
    "MSH|~ \nPID|1\n",  # the same space kept, as more follows it
    "MSH|^~\\ \t \n\n",  # whitespace past the eight characters the read takes
]


@pytest.mark.parametrize("head", _HEADS)
def test_the_head_separators_match_the_parser(head: str) -> None:
    # The contract Message._encoding_chars kept: the separators it reads, or a refusal rather than
    # a guess.
    assert _batch_reading(head) == _parser_reading(head)


@pytest.mark.parametrize("head", _HEADS)
def test_batch_member_collides_is_the_parse_verdict(head: str) -> None:
    # The delivery stage refuses a member alone on this verdict (BACKLOG #5972), so on every head
    # the parse accepts it must match what the parse and the write read decide, without parsing.
    try:
        expected = Message.parse(head)._delimiters_collide()
    except ValueError:  # HL7PeekError is one: encode_batch still refuses it as a parse does
        expected = False
    assert batch_member_collides(head) is expected
    if expected:
        assert _batch_reading(head)[1] == COLLIDING_DELIMITERS_WRITE


@pytest.mark.parametrize(
    "head",
    [
        "MSH|~|A\rOBX|1|TX|||" + "\\.in9999999\\" * 20 + "\r",  # over the escape budget
        "BHS|~|A\rMSH",  # a later header line too short to read
    ],
)
def test_a_colliding_first_line_is_judged_alone_whatever_a_parse_refuses_later(head: str) -> None:
    # The verdict reads the first line only, as documented, so a parse refusal later in the text
    # does not change it; encode_batch still raises the parse's own refusal for such a head, the
    # budget checked before the collision, as a parse checks it before it reads anything.
    with pytest.raises(HL7PeekError):
        Message.parse(head)
    assert batch_member_collides(head) is True
    assert _batch_reading(head)[0] == "HL7PeekError"


def test_a_message_head_whose_filled_default_collides_is_refused() -> None:
    # The BHS writes the head's delimiters, so a parsed head is refused as a str head is.
    head = Message.parse("MSH|~|A|B\rPID|1\r")
    with pytest.raises(ValueError, match="a default filled in for one"):
        encode_batch([head], control_id="1", timestamp=_TS)
    assert encode_batch([Message.parse(M1)], control_id="1", timestamp=_TS).startswith("BHS|")


#: A head whose escapes could expand past the parser's budget (ASVS 1.3.3).
_OVER_BUDGET = "MSH|^~\\&|A\rOBX|1|TX|||" + "\\.in9999999\\" * 20 + "\r"


@pytest.mark.parametrize("head", [_OVER_BUDGET, " \n" + _OVER_BUDGET.replace("\r", "\n")])
def test_a_head_over_the_escape_budget_is_refused_as_a_parse_refuses_it(head: str) -> None:
    # The budget is checked on the text encode_batch frames, so a header-only read refuses a head
    # a parse refuses for its escapes, whatever its caller checked first.
    refusal = _parser_reading(head)
    assert refusal[0] == "HL7PeekError"  # positive control: a parse refuses it
    assert _batch_reading(head) == refusal


def test_a_member_over_the_escape_budget_is_named_as_a_parse_refuses_it() -> None:
    # BACKLOG #5919: the delivery stage asks this of each member where the send parses the
    # envelope, so it must refuse what that parse refuses and pass what it accepts.
    assert _parser_reading(_OVER_BUDGET)[0] == "HL7PeekError"  # positive control
    with pytest.raises(HL7PeekError) as refused:
        Message.parse(_OVER_BUDGET)
    assert batch_member_budget_refusal(_OVER_BUDGET) == str(refused.value)  # the parse's own text
    assert batch_member_budget_refusal(" \n" + _OVER_BUDGET.replace("\r", "\n"))
    assert not batch_member_budget_refusal(M1) and not batch_member_budget_refusal(
        Message.parse(M1)
    )
    under = "MSH|^~\\&|A\rOBX|1|TX|||\\.in5\\\r"  # a counted escape under the budget
    assert not batch_member_budget_refusal(under)
    # Additive: an envelope holding the member is over the budget too.
    with pytest.raises(HL7PeekError):
        Message.parse(encode_batch([M1, _OVER_BUDGET], control_id="1", timestamp=_TS))


def test_a_later_header_line_too_short_to_read_is_not_checked() -> None:
    # Where the reading parts from a parse, by design: finding one takes the whole-body split
    # BACKLOG #5919 removed, and the head's own separators are still read, not guessed.
    head = "MSH|^~\\&|A\rMSH"
    assert _parser_reading(head)[0] == "HL7PeekError"  # positive control: a parse refuses it
    assert _batch_reading(head) == ("|", "^", "~", "\\", "&")
    # The random heads below skip this shape, and only it.
    assert _has_a_short_later_header(head) and _has_a_short_later_header(head + " \n")
    assert not _has_a_short_later_header(head + "X") and not _has_a_short_later_header(head[:-4])


def _has_a_short_later_header(head: str) -> bool:
    """Whether a line after the first is a header too short to read: the one shape whose reading
    parts from a parse by design, pinned by the test above."""
    lines = normalize(head).strip().split("\r")
    return any(line[:3] in ("MSH", "BHS", "FHS") and len(line) < 4 for line in lines[1:])


def _random_head(rng: random.Random) -> str:
    """A short head: optional leading whitespace, a lead that is usually ``MSH``, then noise."""
    lead_ws = "".join(rng.choice(" \t\r\n") for _ in range(rng.choice((0, 0, 0, 1, 3))))
    lead = rng.choice(("MSH", "MSH", "MSH", "MSH", "BHS", "FHS", "PID", "MS", ""))
    alphabet = "MSH|^~\\&# \t\r\nA"
    return lead_ws + lead + "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 12)))


def test_the_head_separators_match_the_parser_over_random_heads() -> None:
    rng = random.Random(5919)
    heads = [_random_head(rng) for _ in range(10000)]
    readings = {h: _parser_reading(h) for h in heads}
    compared = [h for h in heads if not _has_a_short_later_header(h)]
    for head in compared:
        assert _batch_reading(head) == readings[head], repr(head)
    # Positive controls for the generator, over the heads compared: enough MSH-led heads whose
    # separators are read (the header-only path), one after leading whitespace, and a non-MSH lead.
    read = [h for h in compared if len(readings[h]) == 5 and h.lstrip().startswith("MSH")]
    assert len(read) >= 500, len(read)
    assert any(h[:1].isspace() for h in read)
    assert any(not h.lstrip().startswith("MSH") for h in compared)


@pytest.mark.parametrize(
    ("member", "framed"),
    [
        ("MSH|^~\\&|A\rPID|1\r", "MSH|^~\\&|A\rPID|1\r"),
        ("MSH|^~\\&|A\rPID|1", "MSH|^~\\&|A\rPID|1\r"),  # no trailing CR
        ("MSH|^~\\&|A\rPID|1\r\r\r", "MSH|^~\\&|A\rPID|1\r"),  # several trailing CRs
        ("MSH|^~\\&|A\r\nPID|1\n", "MSH|^~\\&|A\rPID|1\r"),  # LF line endings
        ("\r\rMSH|^~\\&|A\r", "MSH|^~\\&|A\r"),  # leading CRs
    ],
)
def test_each_member_is_framed_with_one_trailing_cr(member: str, framed: str) -> None:
    env = encode_batch([M1, member], control_id="1", timestamp=_TS)
    assert env == "BHS|^~\\&|||||" + _TS + "||||1\r" + M1 + framed + "BTS|2\r"


# --- BACKLOG #5919 step 1: the delivery reads the head's MSH-10 for BHS-11 without a full parse ---


def _parsed_control_id(head: str) -> tuple[str | None, ...]:
    try:
        return (Message.parse(head).control_id,)
    except ValueError as exc:  # HL7PeekError is one
        return type(exc).__name__, str(exc)


def _read_control_id(head: str) -> tuple[str | None, ...]:
    try:
        return (head_control_id(head),)
    except ValueError as exc:
        return type(exc).__name__, str(exc)


@pytest.mark.parametrize("head", [M1, M1.replace("\r", "\n"), " \r" + M1])
def test_the_head_control_id_is_read_without_a_full_parse(
    monkeypatch: pytest.MonkeyPatch, head: str
) -> None:
    monkeypatch.setattr(Message, "parse", staticmethod(_no_parse))
    assert head_control_id(head) == "MSG1"
    # Negative control: an envelope-led head is parsed in full.
    with pytest.raises(AssertionError, match="parsed in full"):
        head_control_id("BHS|^~\\&\r" + head)


@pytest.mark.parametrize(
    "head",
    [
        pytest.param("MSH|^~\\&|A|B|C|D|T||ADT^A01|ID1  \rPID|1", id="first-line-trailing-space"),
        pytest.param("MSH|^~\\&|A|B|C|D|T||ADT^A01|ID1\rMSH", id="later-short-header"),
        pytest.param("MSH|^~\\&|A|B|C|D|T||ADT^A01|ID1\rBHS \r", id="later-short-header-at-end"),
        pytest.param("MSH|^~\\&|A|B|C|D|T||ADT^A01|" + "\\.sp512\\" * 40_000, id="escape-budget"),
        pytest.param("MSH|^~\\&|A|B|C|D|T||ADT^A01|I\\T\\D~2", id="escaped-repeating-id"),
        pytest.param("NOT-HL7|X\r", id="non-hl7"),
        pytest.param("MSH|", id="short-header"),
    ],
)
def test_the_head_control_id_reads_or_refuses_as_a_parse_does(head: str) -> None:
    assert _read_control_id(head) == _parsed_control_id(head)


def _random_control_head(rng: random.Random) -> str:
    """A head with an MSH-10 of noise, then noise lines that may be short headers or blank."""
    lead_ws = "".join(rng.choice(" \t\r\n") for _ in range(rng.choice((0, 0, 0, 1, 2))))
    lead = rng.choice(("MSH", "MSH", "MSH", "MSH", "BHS", "FHS", "PID", "MS"))
    first = lead + rng.choice(("|^~\\&", "|^~\\&", "#^~\\&", "|^", "|"))
    first += "|A|B|C|D|T||ADT^A01|" + "".join(rng.choice("AB^~\\&| \t") for _ in range(5))
    tail = "".join(
        rng.choice(("\r", "\n", "\r\n")) + rng.choice(("PID|1", "MSH", "BHS", "FHS ", "", " "))
        for _ in range(rng.randrange(0, 3))
    )
    return lead_ws + first + tail


def test_the_head_control_id_matches_the_parser_over_random_heads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rng = random.Random(59191)
    heads = [_random_control_head(rng) for _ in range(5000)]
    expected = {h: _parsed_control_id(h) for h in heads}
    full_parses: list[object] = []
    real_parse = Message.parse

    def counting_parse(raw: str | bytes) -> Message:
        full_parses.append(raw)
        return real_parse(raw)

    monkeypatch.setattr(Message, "parse", staticmethod(counting_parse))
    for head in heads:
        assert _read_control_id(head) == expected[head], repr(head)
    # Positive controls for the generator: heads read and heads refused, heads with a later header
    # line too short to read, and enough heads read from their first line alone.
    read = [h for h in heads if len(expected[h]) == 1]
    assert len(read) >= 1000, len(read)
    assert len(heads) - len(read) >= 100
    assert sum(_has_a_short_later_header(h) for h in heads) >= 100
    assert len(heads) - len(full_parses) >= 500, len(full_parses)


def test_the_short_later_header_pattern_names_the_parsers_header_ids() -> None:
    # A literal for the static ReDoS scanner, so a change to HEADER_IDS must reach it by hand.
    from messagefoundry.parsing._builtin_hl7 import HEADER_IDS
    from messagefoundry.parsing.split import _SHORT_LATER_HEADER

    named = _SHORT_LATER_HEADER.pattern.split("(?:", 2)[1].split(")", 1)[0].split("|")
    assert sorted(named) == sorted(HEADER_IDS)
