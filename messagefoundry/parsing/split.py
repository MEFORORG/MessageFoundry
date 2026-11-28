# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Splitting a single inbound payload into many messages (Corepoint-style "message split").

Two independent splits, both pure (no I/O, no engine state) so they can run on the hot path and be
reused by the dry-run / Test Bench:

* :func:`split_batch` — a **batch** file (an ``FHS``/``BHS`` batch or just several ``MSH`` messages
  concatenated) becomes one message per ``MSH`` boundary, in file order. This is the canonical
  splitter the File source uses at ingress and that
  :func:`~messagefoundry.pipeline.dryrun.split_messages` delegates to; that docstring says where
  the two still differ.

* :func:`split_by_obr` — one HL7 order message (an ORM/ORU carrying several ``OBR`` order groups)
  becomes one message per ``OBR`` group, each re-attached to the shared header. This is the
  handler-side equivalent of Corepoint's ``ItemSplit`` — a pure helper a Handler calls to fan one
  order message out into per-order messages.

:func:`split_by_obr` reads the message's **own** separators (MSH-1/MSH-2) and goes through the
:class:`Message` primitive. :func:`split_batch` cuts the received text, its line ends made CR,
with no parse: at ``MSH`` boundaries and past the byte order marks that lead a later ``MSH``,
past leading header lines, and before the trailer lines that end a message, whose test reads that
message's MSH-1.
"""

from __future__ import annotations

import codecs
import itertools
import re
from dataclasses import dataclass

from messagefoundry.parsing._builtin_hl7 import (
    _SEPARATOR_HEAD,
    HEADER_IDS,
    CollidingDelimitersRefused,
    _extract_separators,
    _first_line_head,
    _whitespace_end,
    filled_default_collides,
)
from messagefoundry.parsing.message import COLLIDING_DELIMITERS_WRITE, Message
from messagefoundry.parsing.peek import (
    HL7PeekError,
    enforce_expansion_budget,
    normalize,
    parse_or_refuse,
    starts_with_msh,
)
from messagefoundry.parsing.sniff import _LEADING_WS_STR

__all__ = [
    "batch_member_budget_refusal",
    "batch_member_collides",
    "encode_batch",
    "head_control_id",
    "split_batch",
    "split_batch_bytes",
    "one_message_bytes",
    "split_by_obr",
]

# The message boundary: a line that starts with ``MSH``, or with byte order marks and then ``MSH``
# (BACKLOG #5918). It is matched *without* the trailing field separator so a batch whose MSH-1
# isn't ``|`` (e.g. ``MSH^...``) still splits per-message instead of being read as one giant
# message — after a line break a segment id is always exactly three chars, so only an ``MSH``
# segment starts with "MSH". Every reading in this module finds it through the one predicate,
# :func:`_next_boundary`, and a :class:`_Boundary` says how the text each is given spells it.
# Each reading still reads its own lead (whitespace, a byte order mark, an
# FHS/BHS header, or none), so keep the leads in step by hand. AC-7's test in
# tests/test_one_frame_one_message.py compares the delivery reading with the ingress one on a
# handful of shapes, not every input, and tests/test_msh_boundary_parity.py holds each reading to
# its answer before the BACKLOG #3759 refactor, as BACKLOG #5918 widened it.
_MSH = "MSH"
_MSH_BYTES = _MSH.encode("ascii")

#: The byte order mark, U+FEFF, named rather than written so the source stays ASCII.
_BOM = "\N{ZERO WIDTH NO-BREAK SPACE}"


@dataclass(frozen=True, slots=True)
class _Boundary[S: (str, bytes)]:
    """How one kind of text spells a boundary, for :func:`_next_boundary`: ``pattern`` matches a
    whole boundary, a line break, then any run of byte order marks, then ``msh``."""

    msh: S
    pattern: re.Pattern[S]


#: :data:`_BOM` as UTF-8 writes it, a literal so the bytes pattern below stays static.
_BOM_BYTES = b"\xef\xbb\xbf"

# A later ``MSH`` line that byte order marks lead is a boundary in every reading, as two texts read
# without stripping their marks would join it (ADR 0206 rule 5, ADR 0209, BACKLOG #5918). Each
# pattern opens with a line break, which no mark contains, so a search tries each break once and
# reads each run of marks once: linear. ``MSH`` and the mark hold no regex metacharacter, so they
# go in unescaped: the static ReDoS scanner in tests/test_security_static.py resolves a pattern
# composed from literal constants, but not one passed through ``re.escape`` or ``.encode``.

#: Text :func:`~messagefoundry.parsing.peek.normalize` wrote, which ends every line with CR alone.
_NORMALIZED = _Boundary(_MSH, re.compile("\r" + _BOM + "*" + _MSH))
#: An outbound payload, which is not normalized, so a line may end with LF too.
_OUTBOUND = _Boundary(_MSH, re.compile(r"[\r\n]" + _BOM + "*" + _MSH))
#: A received file's bytes, before any decode, so a line may end with LF too. The mark is UTF-8's,
#: read as any run of its three bytes: a class repeats at C speed where a group does not, and a
#: wider match only costs a decode, after which :func:`split_batch` reads the real marks.
_RAW_BYTES = _Boundary(_MSH_BYTES, re.compile(rb"[\r\n][" + _BOM_BYTES + rb"]*MSH"))


def _next_boundary[S: (str, bytes)](text: S, start: int, boundary: _Boundary[S]) -> int:
    """The index of the line break that begins the earliest boundary in ``text`` whose line break
    is at ``start`` or later, or -1 when there is none.

    Every boundary ends with an ``MSH`` past ``start``, so one C-level scan for ``MSH`` settles a
    text holding none, the common single message, before the pattern is searched."""
    if text.find(boundary.msh, start + 1) < 0:
        return -1
    found = boundary.pattern.search(text, start)
    return -1 if found is None else found.start()


#: The first character the parser keeps: it strips the whitespace around a body before it reads it.
_FIRST_KEPT = re.compile(r"\S")


def _holds_more_than_one_message(text: str) -> bool:
    """Whether normalized (``\\r``-delimited) ``text`` holds more than one ``MSH`` segment, by the
    parser's own reading: it strips the whitespace around the body, then treats every line whose
    first three characters are ``MSH`` as a header. A later line that byte order marks lead before
    its ``MSH`` counts too, which the parser does not read as a header but a receiver that drops
    the marks does (BACKLOG #5918). The ingress guard's reading (ADR 0206 rule 5). The boundary is
    the one :func:`split_batch` splits on, so a File source hands that guard one message at a
    time."""
    first = _FIRST_KEPT.search(text)
    if first is None:
        return False
    start = first.start()
    later = _next_boundary(text, start, _NORMALIZED)
    if later < 0:
        return False
    # Led by MSH, one later MSH line makes two messages; otherwise it takes two.
    return text.startswith(_MSH, start) or _next_boundary(text, later + 1, _NORMALIZED) >= 0


#: ``MSH`` after whitespace and any byte order mark. Wider than the parser's ``_LEADS_WITH_MSH`` by
#: the mark alone, which :func:`split_batch` reads past too: a receiver that drops the mark reads
#: the messages behind it.
_LEADS_WITH_MSH_PAST_BOM = re.compile(r"[\s" + _BOM + r"]*" + _MSH)


def _sends_more_than_one_message(payload: str) -> bool:
    """Whether an outbound ``payload`` opens with ``MSH``, past whitespace and a byte order mark,
    and holds another line that starts with ``MSH``, or with marks and then ``MSH`` (ADR 0209). The
    payload is not normalized, so a line break is a CR or an LF, and on an ``MSH``-led payload with
    no mark in its lead the answer is :func:`_holds_more_than_one_message`'s on the normalized
    text. A payload not led by ``MSH`` answers False. A payload with no ``MSH`` after its lead
    pays one scan."""
    lead = _LEADS_WITH_MSH_PAST_BOM.match(payload)
    return lead is not None and _next_boundary(payload, lead.end(), _OUTBOUND) >= 0


#: A UTF-8 byte order mark after the leading whitespace the content sniff tolerates. A match, not a
#: strip, so a file led by whitespace is not copied whole to look at its first bytes. In a bytes
#: pattern ``\s`` is exactly the bytes of ``sniff._LEADING_WS``; a test pins the two.
_LEADING_BOM = re.compile(rb"\s*" + _BOM_BYTES)

#: The batch-envelope header lines a first chunk may open with; neither is a message.
_ENVELOPE_HEADERS = ("FHS", "BHS")

#: The batch-envelope segment ids a trailer line opens with, a file's or batch's header or trailer
#: (BACKLOG #5806). :func:`_trailer_start` says what must follow one.
_ENVELOPE_IDS = ("BTS", "FTS", "BHS", "FHS")

#: An envelope segment id right after a line break, in a file's bytes or its text: where a trailer
#: line may start, so a file holding none cannot lose one. ``[BF][HT]S`` is exactly the four ids.
#: A trailer line is never a file's first line, so a line break always leads one.
_TRAILER_ID_BYTES = re.compile(rb"[\r\n][BF][HT]S")
_TRAILER_ID = re.compile(r"[\r\n][BF][HT]S")

#: Codecs (by ``codecs.lookup`` name) that write every ASCII character as that one byte and use no
#: ASCII byte for anything else, so a byte scan for a later ``MSH`` answers what a decode would.
_ASCII_SAFE_CODECS = frozenset({"utf-8", "ascii"})
_ASCII_SAFE_PREFIXES = ("iso8859-", "cp125")


def split_batch(raw: str | bytes) -> list[str]:
    """Split a possibly-batched HL7 payload into individual messages on ``MSH`` boundaries.

    A real file connection delivers each ``MSH``-delimited message separately; mirror that so a
    batch file (or an ``FHS``/``BHS`` envelope wrapping several messages) yields every message, in
    file order, not just the first. A later ``MSH`` line that byte order marks lead is a boundary
    too, and the cut is past those marks, so the message starts with ``MSH`` (BACKLOG #5918). Each
    returned message is ``\r``-delimited. The leading ``FHS``/``BHS`` envelope header lines before
    the first ``MSH`` are dropped, since each split message is routed on its own and the batch
    framing has no per-message meaning. So is the run of envelope trailer lines that ends an
    ``MSH``-led message (:func:`_trailer_start`, BACKLOG #5806): each line of it starts with
    ``BTS``, ``FTS``, ``BHS`` or ``FHS`` and then that message's own field separator (MSH-1),
    when that is ASCII. Every other cut is the one the split made before that change.

    **No message is dropped.** Only the first chunk can come before an ``MSH``. It is read past
    whitespace, a byte order mark (U+FEFF) and those envelope header lines. What remains is a
    message when it starts with ``MSH``, and is otherwise kept as one too, so the parser records its
    ``ERROR`` rather than the split discarding what the sender sent.

    A payload with a single message is a one-element list; an empty/whitespace payload yields the normalized text as the sole element
    (the caller — e.g. the parser — then reports it as malformed rather than silently dropping it).
    """
    return [_without_trailer(m) for m in _split_keeping_trailers(raw)]


def _split_keeping_trailers(raw: str | bytes) -> list[str]:
    """:func:`split_batch` before it drops trailer lines, which is the whole split as it stood
    before BACKLOG #5806."""
    text = normalize(raw)  # \r-delimited, decoupled from the inbound line endings
    bounds: list[int] = []
    at = _next_boundary(text, 0, _NORMALIZED)
    while at >= 0:
        bounds.append(at)
        at = _next_boundary(text, at + 1, _NORMALIZED)
    bounds.append(len(text))
    # Each later message runs from past its boundary's own CR, and any marks after it, so it starts
    # with MSH, up to the next boundary.
    messages = [text[cut + 1 : end].lstrip(_BOM) for cut, end in itertools.pairwise(bounds)]
    # The leading noise the content sniff tolerates.
    head = text[: bounds[0]].lstrip(_LEADING_WS_STR)
    while head.startswith(_ENVELOPE_HEADERS):
        head = head.partition("\r")[2].lstrip(_LEADING_WS_STR)
    if head.strip():  # a chunk of other whitespace alone is not a message either
        messages.insert(0, head)
    return messages or [text]


def _without_trailer(message: str) -> str:
    """``message`` cut at :func:`_trailer_start`, or ``message`` itself, uncopied, when it is not
    ``MSH``-led or ends with no trailer line."""
    cut = _trailer_start(message)
    return message if cut == len(message) else message[:cut]


def _trailer_start(text: str) -> int:
    """Where the run of envelope trailer lines that ends the normalized (``\\r``-delimited)
    ``text`` starts, or ``len(text)`` when it ends with none or is not ``MSH``-led (BACKLOG #5806).

    A trailer line starts with ``BTS``, ``FTS``, ``BHS`` or ``FHS`` and then, right after the id,
    the field separator (MSH-1) of ``text``'s own ``MSH`` line. Nothing else is one: not a line led
    by whitespace or a byte order mark, not a bare id, and not an id followed by any other
    character, so ``FHS: 140 bpm`` and, under ``|``, ``BTS^1`` stay. The run is the trailer lines
    that end ``text``, read back from its last line, which one final CR may end. It starts at its
    first line, so the CR before that line stays with the message. The ``MSH`` line is never in
    it. A message whose MSH-1 is not ASCII has no trailer run, so the dry run's latin-1 view, which
    reads such a separator as its first byte, drops what the live split drops."""
    if not text.startswith(_MSH) or len(text) <= len(_MSH):
        return len(text)
    separator = text[len(_MSH)]
    if separator == "\r" or not separator.isascii():
        return len(text)
    cut = len(text)
    end = cut - 1 if text.endswith("\r") else cut
    while True:
        start = text.rfind("\r", 0, end) + 1
        if (
            start == 0
            or end - start <= len(_MSH)
            or not text.startswith(_ENVELOPE_IDS, start)
            or text[start + len(_MSH)] != separator
        ):
            return cut
        cut = start
        end = start - 1


def split_batch_bytes(raw: bytes, encoding: str) -> list[bytes]:
    """Split a received HL7 file's bytes into one byte string per message, for a source that reads
    whole files and hands each message over on its own (ADR 0206 rule 5).

    The bytes are decoded with the connection's declared ``encoding`` at ``errors="strict"`` so the
    ``MSH`` boundaries are found in the right characters, split by :func:`split_batch`, and each
    message is re-encoded in the same ``encoding``. A file holding one message is handed over as
    :func:`one_message_bytes` says: as its own bytes, unless the parser would refuse what leads them.
    A file that does not decode (or names an unknown codec) comes back as ``[raw]`` untouched, so
    the listener's own strict decode records its ``ERROR``. Every message :func:`split_batch` finds
    is handed back.

    A file holding no ``MSH`` after a line break, with or without byte order marks between them,
    is one message the parser reads as it is. Under UTF-8 only, it must also not open with a byte
    order mark, which the split reads past. Under a single-byte charset the mark's bytes are three
    characters the split keeps. Where a byte scan can tell (:func:`_needs_a_decode`), such a file
    is handed over as its own bytes, less any trailer lines :func:`split_batch` drops from the
    message it reads there (BACKLOG #5806). One with no ``BTS``, ``FTS``, ``BHS`` or ``FHS`` right
    after a line break holds none, so it is returned without a decode or a split, and the common
    single-message file pays two scans."""
    decode = _needs_a_decode(raw, encoding)
    if not decode and _TRAILER_ID_BYTES.search(raw) is None:
        return [raw]
    try:
        text = raw.decode(encoding)
    except (UnicodeError, LookupError):
        # UnicodeError, not only UnicodeDecodeError: a codec that refuses every conversion, such as
        # "undefined", raises the bare base class, and it too must reach the listener's decode,
        # which records it as an ERROR row, rather than escape the hand-off (BACKLOG #5102).
        return [raw]
    messages = _split_keeping_trailers(text)
    if len(messages) == 1:
        if not decode:
            # The byte scan alone hands this file over as its bytes; the decode only finds the
            # trailer lines to cut from them.
            return [_less_the_trailer_lines(raw, messages[0])]
        return [one_message_bytes(raw, text, _without_trailer(messages[0]), encoding)]
    return [_without_trailer(message).encode(encoding) for message in messages]


def one_message_bytes(raw: bytes, text: str, message: str, encoding: str) -> bytes:
    """What a whole-file source hands over for a file :func:`split_batch` read as one ``message``,
    where ``text`` is the text the split was given: ``raw`` decoded with ``encoding``, or the dry
    run's view of it.

    ``raw`` when the parser reads ``text`` as it is: ``text`` starts with ``MSH`` after whitespace,
    or the split found no ``MSH``-led message in it either. In the first case the trailer lines the
    split dropped (BACKLOG #5806) are cut from ``raw`` at the line break before them, and every
    other byte stays, but only under an ``encoding`` that writes ASCII as itself, one
    :func:`_writes_ascii_as_itself` accepts: UTF-8, ASCII, ISO 8859 or Windows-125x, as
    ``_ASCII_SAFE_CODECS`` and ``_ASCII_SAFE_PREFIXES`` spell them. ``utf-8-sig``, UTF-16 and
    cp932 are not. Under any other
    encoding ``raw`` is handed over whole, trailer lines included, as it was before that change.

    Otherwise the split read the message past leading noise the parser refuses, a byte order mark
    or an ``FHS``/``BHS`` envelope header, so ``message`` is handed over re-encoded, as each member
    of a batch is. Without this, one such message was an ``ERROR`` where the same message in a
    batch of two was recorded."""
    if not message.startswith(_MSH):
        return raw
    if starts_with_msh(text):
        if not _writes_ascii_as_itself(encoding) or _TRAILER_ID.search(text) is None:
            return raw
        # The split's message, before it dropped the trailer, runs from the first MSH to the end.
        full = normalize(text)
        return _less_the_trailer_lines(raw, full[full.find(_MSH) :])
    return message.encode(encoding)


#: A line break as :func:`~messagefoundry.parsing.peek.normalize` reads one, in bytes.
_LINE_BREAK_BYTES = re.compile(b"\r\n|\r|\n")


def _less_the_trailer_lines(raw: bytes, message: str) -> bytes:
    """``raw`` less the trailer lines :func:`_trailer_start` finds at the end of ``message``, the
    split's reading of ``raw`` before it dropped them, which ends where ``raw`` ends. The cut is at
    the line break before the first of them, in ``raw``'s own bytes. Only the caller's
    :func:`_writes_ascii_as_itself` check makes that byte cut the line cut."""
    cut = _trailer_start(message)
    if cut == len(message):
        return raw
    dropped = len(message) - cut
    lines = message[cut:].removesuffix("\r").count("\r") + 1
    # A normalized character is at most two of the file's, each at most four bytes.
    return raw[: _start_of_last_lines(raw, lines, 8 * dropped + 8)]


def _start_of_last_lines(raw: bytes, lines: int, span: int) -> int:
    """Where the last ``lines`` lines of ``raw`` start, one final line break ending the last of
    them, when those lines and the break before them lie in the last ``span`` bytes of ``raw``.
    Only that tail is scanned, so a cut costs the length of what it drops."""
    ends = [found.end() for found in _LINE_BREAK_BYTES.finditer(raw, max(0, len(raw) - span))]
    if ends and ends[-1] == len(raw):
        ends.pop()
    return ends[-lines]


def _writes_ascii_as_itself(encoding: str) -> bool:
    """Whether ``encoding`` writes each ASCII character as that one byte and uses no ASCII byte for
    anything else, so a byte scan for an ASCII shape answers what a decode would."""
    try:
        name = codecs.lookup(encoding).name
    except LookupError:
        return False
    return name in _ASCII_SAFE_CODECS or name.startswith(_ASCII_SAFE_PREFIXES)


def _needs_a_decode(raw: bytes, encoding: str) -> bool:
    """Whether ``raw`` may hold an ``MSH`` after a line break, with or without UTF-8 byte order
    marks between them, or, under UTF-8, may open with a byte order mark the split reads past. It
    answers False only for an encoding that writes each ASCII character as that one byte and uses
    no ASCII byte for anything else, with neither shape present. Any other encoding answers True,
    so the caller decodes. Under a single-byte charset the mark's bytes are three characters the
    split keeps, so a leading one needs no decode, and a later one costs a decode that finds one
    message."""
    if not _writes_ascii_as_itself(encoding):
        return True
    if codecs.lookup(encoding).name == "utf-8" and _LEADING_BOM.match(raw):
        return True
    return _next_boundary(raw, 0, _RAW_BYTES) >= 0


def encode_batch(messages: list[Message | str], *, control_id: str, timestamp: str) -> str:
    """Frame N HL7 messages into one ``BHS``…``BTS`` batch envelope — the encode-side inverse of
    :func:`split_batch` (BACKLOG #134 / ADR 0082).

    Used by the outbound delivery stage to coalesce a claimed FIFO head-prefix of N rows into a single
    partner send. It is **pure and deterministic**: it derives nothing from a clock — the caller passes
    ``timestamp`` (the head row's re-run-stable ingest time, ADR 0009) and ``control_id`` (the head
    row's sequence, ADR 0082 ratified decision #3), so a crash re-run that re-claims the same prefix
    re-derives the **byte-identical** envelope (the at-least-once purity requirement).

    The ``BHS`` header is built from the **head member's own** delimiters, the ones its parse reads
    from its first line (an MSH's MSH-1 and MSH-2, a short MSH-2 filled as the parser fills it) —
    never hardcoded ``|^~\\&`` — so a custom-delimiter feed frames correctly:

    * ``BHS-1`` = the field separator (the literal char after ``BHS``), ``BHS-2`` = the encoding chars,
    * ``BHS-7`` = ``timestamp`` (batch creation date/time), ``BHS-11`` = ``control_id`` (batch control
      id); ``BHS-3``…``BHS-6`` and ``BHS-8``…``BHS-10`` are empty placeholders so the two land at the
      correct field indices,
    * ``BTS-1`` = the framed message count ``N`` (HL7 validators reject a mismatch).

    Member payloads are carried **verbatim** — only line endings are normalized to ``\\r`` (never
    ``\\n``/``\\r\\n``) and one trailing ``\\r`` is kept per segment — so the transform's exact output
    bytes are preserved (no re-parse/re-escape). ``\\r`` is the sole segment terminator. Members must be
    HL7v2 (``str``/:class:`Message`); non-HL7 batching is out of scope (ADR 0082).
    """
    if not messages:
        raise ValueError("encode_batch requires at least one message")
    # Read the batch separators from the HEAD member's own header (never hardcode |^~\&). The head drives
    # the whole envelope's framing; mixed-delimiter members in one batch are not a real feed shape.
    head = messages[0]
    if isinstance(head, Message):
        field_sep, comp_sep, rep_sep, esc, sub_sep = head._write_encoding_chars()
        head_text = head.encode()
    else:
        head_text = normalize(head)
        field_sep, comp_sep, rep_sep, esc, sub_sep = _head_separators(head_text)
    enc = (
        comp_sep + rep_sep + esc + sub_sep
    )  # MSH-2 / BHS-2: component^repetition~escape\subcomponent
    # BHS-3..BHS-11 field VALUES (BHS-1 is the separator literal, BHS-2 is `enc`, appended above).
    bhs_tail = ["", "", "", "", timestamp, "", "", "", control_id]  # BHS-3, -4, -5, -6, -7, …, -11
    bhs = "BHS" + field_sep + enc + field_sep + field_sep.join(bhs_tail)
    bts = "BTS" + field_sep + str(len(messages))
    # Every piece carries its own trailing CR, so for a member that ends with one CR the join is
    # the only copy: a strip of each member and a CR added to the joined envelope each copied it
    # again (BACKLOG #5919).
    pieces = [bhs, "\r", *_framed(head_text)]
    for m in messages[1:]:
        pieces.extend(_framed(m.encode() if isinstance(m, Message) else normalize(m)))
    pieces += [bts, "\r"]
    return "".join(pieces)


def batch_member_collides(member: Message | str) -> bool:
    """Whether ``member``'s first line names too few encoding characters and a default filled in
    for one is already another of its delimiters (BACKLOG #5972), so it cannot be written in its
    own delimiters: as a batch's head, :func:`encode_batch` refuses it, since the BHS is such a
    write, and as any member, a send that rewrites the envelope's delimiters would rewrite it
    under the BHS's. The delivery stage asks this of every member and refuses each such one alone
    rather than let one refuse the whole batch.

    Read from the first line's opening characters alone, as
    :func:`~messagefoundry.parsing._builtin_hl7._first_line_head` reads them after
    :func:`~messagefoundry.parsing.peek.normalize`, so a large hydrated member is neither copied
    nor scanned: the read stops at the first ``\\r`` or ``\\n`` within those characters, and only
    a head that ends in whitespace looks past them, as the parser's strip does. On a message the parse accepts it is the parse's own verdict,
    :meth:`Message._delimiters_collide`. It judges the first line only, so it is also ``True``
    for a colliding first line whose message a parse refuses for something later, such as its
    escape budget or a later header line too short to read; the delivery stage then refuses that
    member alone for its header. ``False`` for a member whose first line a parse refuses, such as
    one led by a byte order mark or a non-HL7 one, which ``encode_batch`` still refuses as it
    did."""
    if isinstance(member, Message):
        return member._delimiters_collide()
    end = len(member)
    start = _whitespace_end(member, 0, end)
    line = member[start : start + _SEPARATOR_HEAD].split("\r", 1)[0].split("\n", 1)[0]
    # The parse strips the text's trailing whitespace, which shortens the first line only when
    # everything after it is whitespace, so only a line ending in whitespace needs the scan.
    if line[-1:].isspace() and _whitespace_end(member, start + len(line), end) == end:
        line = line.rstrip()
    return (
        line[:3] in HEADER_IDS and len(line) >= _SEPARATORS_WIDTH and filled_default_collides(line)
    )


def batch_member_budget_refusal(member: Message | str) -> str | None:
    """The text of the refusal a parse of ``member`` alone gives it for its escapes, or ``None``
    when the parser's escape budget
    (:func:`~messagefoundry.parsing.peek.enforce_expansion_budget`, ASVS 1.3.3) accepts them,
    measured on the text :func:`encode_batch` frames for it (BACKLOG #5919). It is refused for
    escapes that could expand past the budget, or for more counted escapes than the budget
    measures. Where no ``encoding_characters`` rewrite runs first, that is the verdict a single
    send of it through MLLP's ``hl7_raw_separators``, which parses what it sends, reaches.

    The delivery stage asks this of each would-be head, which a batch's header read parses, and
    of every member on such an outbound, and refuses each such one alone, where a parse of the
    head or of the whole envelope refused every member with it. The text is the parse's own,
    which is numeric only. A member that shares the head's escape character, as a real feed's
    members do, counts the same inside the envelope. The envelope's own parse still judges the
    members together, so at least members each under the budget, or one whose escape character
    differs from the head's, such as one led by a byte order mark, can still refuse the whole
    batch there. It reads the whole member, so its caller runs it off the event loop."""
    text = member.encode() if isinstance(member, Message) else member
    try:
        enforce_expansion_budget(normalize(text))
    except HL7PeekError as exc:
        return str(exc)
    return None


#: The shortest MSH line the parser reads separators from: the id, MSH-1 and one more
#: character, which may be the field separator again (an empty MSH-2). A shorter one is refused
#: by the parse, so it goes there.
_SEPARATORS_WIDTH = len(_MSH) + 1 + 1


def _head_separators(norm: str) -> tuple[str, str, str, str, str]:
    """The ``(field, component, repetition, escape, subcomponent)`` delimiters of a batch's head
    member, normalized as ``norm``, as :meth:`Message._write_encoding_chars` reads them after a
    parse: the batch header is a write of them.

    For a head that opens with ``MSH`` after whitespace, with MSH-1 and at least one more
    character, they are read from that line's first few characters alone, through the parser's own window
    (:func:`~messagefoundry.parsing._builtin_hl7._first_line_head`) and separator read (BACKLOG
    #5919): a full parse of a large hydrated head to read eight characters copied the whole head
    at least twice. A short MSH-2 is filled with the parser's defaults, as the parse fills it;
    one whose filled default is already another separator is refused with the ``ValueError``
    every write to such a message raises. Every other head, such as an ``FHS``/``BHS``-led one, one led by a byte
    order mark or a non-HL7 one, is parsed, so it frames or raises exactly as a parse does.

    A head read from its MSH line is still checked against the parser's own escape expansion
    budget (:func:`~messagefoundry.parsing.peek.enforce_expansion_budget`, ASVS 1.3.3), run on
    ``norm`` itself, the text encode_batch frames: a head a parse refuses for its escapes raises
    the same ``HL7PeekError`` here, whatever its caller checked. On the delivery path that text is
    the hydrated head. The caller's own read (:func:`head_control_id`) checks the same budget on
    the head's stored payload, which is other text wherever a document was re-attached, so on
    the hydrated text this check is the one that runs. What else a parse checks in the rest of
    the head is not checked: at least a later header line too short to read."""
    line = _first_line_head(norm)
    # The parse's _encoding_chars returns exactly what _extract_separators reads from this line,
    # a short MSH-2 filled with the same defaults (BACKLOG #5972), so any MSH line the parse would
    # read takes the fast read; one whose filled default collides takes the write's refusal.
    if not line.startswith(_MSH) or len(line) < _SEPARATORS_WIDTH:
        return Message.parse(norm)._write_encoding_chars()
    # A parse checks the budget before it reads anything, so a head it refuses for its escapes is
    # refused here too, with the same error. The parse above checks it for itself.
    enforce_expansion_budget(norm)
    if filled_default_collides(line):
        # The parse would only reach the same write refusal, at the cost of parsing the head.
        raise CollidingDelimitersRefused(COLLIDING_DELIMITERS_WRITE)
    field_sep, comp_sep, rep_sep, sub_sep, esc = _extract_separators(line)
    return field_sep, comp_sep, rep_sep, esc, sub_sep


#: A header line after the first that is too short for the parse to read (``_builtin_hl7.parse``
#: refuses one): a line that is a header ID alone, or the text's last line once the parse's strip
#: leaves only a header ID there. A literal, so the static ReDoS scanner can read it; a test
#: holds its IDs to HEADER_IDS.
_SHORT_LATER_HEADER = re.compile(r"\r(?:MSH|BHS|FHS)(?:\r|\s*\Z)")


def head_control_id(text: str) -> str | None:
    """MSH-10 of a batch's head member as stored, what ``Message.parse(text).control_id``
    returns, read from its first line alone where that gives the same result (BACKLOG #5919).

    A full parse of a large head to read one field copied the whole head. For a head whose first
    line opens with ``MSH`` after whitespace and holds MSH-1 and one more character, the parse's
    escape budget (:func:`~messagefoundry.parsing.peek.enforce_expansion_budget`) is checked on
    the whole text, as the parse checks it first, and that one line is parsed. The MSH segment is
    split from its own line and separators alone, so its MSH-10 is the full parse's. Every other
    head, and one the full parse could refuse for a later line or read differently, is parsed in
    full, so it reads or raises exactly as the parse does: at least an ``FHS``/``BHS``-led or
    non-HL7 head, one with a later header line too short to read, and one whose first line ends in
    whitespace, which the parse's strip keeps or drops depending on what follows."""
    norm = normalize(text)
    end = len(norm)
    start = _whitespace_end(norm, 0, end)
    cr = norm.find("\r", start)
    stop = end if cr == -1 else cr
    if (
        norm.startswith(_MSH, start)
        and stop - start >= _SEPARATORS_WIDTH
        and not norm[stop - 1].isspace()
        and _SHORT_LATER_HEADER.search(norm, stop) is None
    ):
        enforce_expansion_budget(norm)
        return Message(parse_or_refuse(norm[start:stop])).control_id
    return Message.parse(norm).control_id


def _framed(text: str) -> tuple[str, ...]:
    """The pieces that frame one member's ``text`` in a batch: its segments with no leading or
    trailing CR, then one CR. ``text`` itself when it already has that shape, so the common
    member, which ends with one CR, is not copied."""
    if text.startswith("\r"):
        return text.strip("\r"), "\r"
    if not text.endswith("\r"):
        return text, "\r"
    if not text.endswith("\r\r"):
        return (text,)
    return text.rstrip("\r"), "\r"


def _non_blank(lines: list[str]) -> list[str]:
    """``lines`` without the empty ones (an empty segment carries nothing to re-attach)."""
    return [line for line in lines if line]


def split_by_obr(message: Message | str | bytes) -> list[str]:
    """Split one HL7 order message into one message per ``OBR`` order group (Corepoint ``ItemSplit``).

    **Grouping rule.** Everything *before the first* ``OBR`` is the shared **header** (``MSH`` plus
    any patient-/visit-level segments — ``EVN``/``PID``/``PV1``/``ORC``/``NTE``…). Each ``OBR`` begins
    a new **order group** that runs up to (but not including) the next ``OBR``; its group carries that
    ``OBR`` and every segment after it (``OBX``/``NTE``/``SPM``…) until the next order. Each produced
    message is ``header segments + that one order group``, re-encoded through :class:`Message` so it
    re-parses cleanly.

    **MSH-10 (control id) handling.** Splitting one message into N would otherwise emit N messages
    sharing the original control id, breaking de-dup/correlation downstream. So each split message's
    MSH-10 is **suffixed with its 1-based order index** using the message's own component separator
    is *not* involved — the suffix is appended to the existing control id with a literal ``-`` (e.g.
    ``MSG1`` → ``MSG1-1``, ``MSG1-2``). The first split is *not* special-cased (it too becomes
    ``…-1``) so every emitted message is uniquely and predictably identifiable, and a 1-OBR message
    that is "split" still gets ``…-1`` — a deliberate, documented contract a reviewer can rely on. A
    message with **no** MSH-10 is left untouched (nothing to suffix).

    **0 or 1 OBR.** A message with **one** ``OBR`` returns a single-element list (the whole message,
    with MSH-10 suffixed ``-1`` per above). A message with **zero** ``OBR`` is *not* an order message
    to split, so it is returned **as parsed** (``msg.encode()``) in a single-element list with its
    control id **unchanged** (no suffix) — the natural no-op for a non-order message. For text input
    that is the text without any empty segment lines, which :meth:`Message.parse` drops.

    **Blank segments.** :meth:`Message.parse` drops empty segment lines, so text input never
    carries one here. A :class:`Message` built straight from a parse tree still can. Such a segment
    counts as a segment when the groups are found, so every order keeps its own observations, and it
    is then left out of the parts, since it carries nothing (BACKLOG #1597).

    Accepts a :class:`Message`, or a raw ``str``/``bytes`` (parsed here), matching how the other
    parsing helpers take input. Returns re-encoded ``\r``-delimited HL7 strings.
    """
    msg = message if isinstance(message, Message) else Message.parse(message)
    segments = msg.segments()
    obr_count = segments.count("OBR")

    # No order groups: not a splittable order message — return it as parsed (control id untouched).
    if obr_count == 0:
        return [msg.encode()]

    # Index of each OBR among all segments (0-based positions in segment order). The shared header is
    # every segment before the first OBR; each group spans one OBR up to the next.
    obr_positions = [i for i, seg in enumerate(segments) if seg == "OBR"]
    header_end = obr_positions[0]
    boundaries = [*obr_positions, len(segments)]  # group i = [obr_positions[i], boundaries[i+1])

    # Work from the raw segment *lines* so each group is re-attached to the header verbatim and
    # re-parsed — no field-level reconstruction, and the original encoding characters are preserved.
    # encode() writes exactly one line per segment plus a trailing "" after the final \r, so line i
    # IS segment i. Truncate to the segment count; never filter, because an empty segment (a \r\r)
    # is a segment too, and dropping its line shifted every later slice by one (BACKLOG #1597).
    seg_lines = msg.encode().split("\r")[: len(segments)]
    header_lines = _non_blank(seg_lines[:header_end])

    out: list[str] = []
    control_id = msg.control_id
    for idx, start in enumerate(obr_positions, start=1):
        end = boundaries[idx]  # next OBR position (or end of message)
        # Empty lines go only AFTER the positional slice: they carry nothing, and a re-parsed part
        # holding one would raise on the MSH-10 set below (the whole-field set is a raising scan).
        group_lines = _non_blank(seg_lines[start:end])
        part = Message.parse("\r".join([*header_lines, *group_lines]) + "\r")
        # Suffix the control id so the N split messages stay individually correlatable downstream;
        # set() goes through the Message primitive (separator-aware, never raw slicing).
        if control_id is not None:
            part.set("MSH-10", f"{control_id}-{idx}")
        out.append(part.encode())
    return out
