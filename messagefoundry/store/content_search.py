# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Message-content matching (ADR 0046, BACKLOG #51) — the pure, decrypt-in-memory predicate.

``messages.raw`` / ``summary`` are AES-GCM-encrypted at rest (``store/crypto.py``), so a plain SQL
``LIKE`` is impossible while the cipher is on: the on-disk bytes are per-row random-nonced ciphertext.
The shippable first slice (ADR 0046 D1) is **scan-and-decrypt-per-row** — pre-filter on the indexed
metadata, then decrypt each candidate body and match the needle **in memory** here.

This module is the matcher only — **no cipher, no I/O, no DB** (it takes already-decrypted plaintext),
so it carries no PHI-at-rest material and stays trivially testable and backend-agnostic. Each store
backend feeds it the decrypted ``raw``/``summary`` for one candidate row; it returns whether the row
matches and (because matching may parse HL7) is run **off the event loop** by the backend.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from typing import Any

from messagefoundry.parsing._builtin_hl7 import escape_outside_headers, field_values
from messagefoundry.parsing.peek import HL7PeekError, Peek, parse_path

# Hard caps (ADR 0046 D1 §3 — the non-negotiable cost ceiling). ``DEFAULT_SCAN_LIMIT`` bounds how many
# candidate rows are decrypted before the scan stops and reports ``truncated``; ``MAX_SCAN_LIMIT`` is
# the upper bound an operator may request (mirrors ``/messages`` ``le=500`` for the result cap, but the
# scan ceiling is larger because most candidates won't match). A search that hits the scan cap degrades
# to "narrow your filters", never a full-store decrypt.
DEFAULT_SCAN_LIMIT = 2_000
MAX_SCAN_LIMIT = 10_000

#: How many segment occurrences and field repetitions a field-path match reads in one row before it
#: stops (BACKLOG #5883). A row's walk makes at most this many value reads, besides the parse. A
#: component read is over one repetition's text, but a whole-field read such as ``OBX-5`` is over
#: the whole field, every repetition included. It bounds the count of reads per row, not their
#: size, and nothing bounds the reads across a whole search. It covers one value per
#: segment of a message at ``Peek``'s default segment cap. A match past it is not seen, so such a
#: row can still under-report; the first value is always read.
MAX_FIELD_VALUES_PER_ROW = 10_000


class SearchTarget(str, Enum):  # noqa: UP042
    """Which decrypted column(s) a raw-substring needle is tested against."""

    RAW = "raw"  # the inbound body only
    SUMMARY = "summary"  # the ingest-derived MRN/name summary only
    BOTH = "both"  # match if either matches (the default)


@dataclass(frozen=True)
class SearchSpec:
    """A parsed, validated content-search request — the metadata pre-filter lives separately (it is the
    SQL ``WHERE``); this is only the in-memory content predicate + caps.

    Exactly one of ``substring`` / ``field_path`` is set (validated in ``__post_init__``):

    * ``substring`` — a literal case-insensitive substring tested against the decrypted target column(s).
    * ``field_path`` + ``field_value`` — an HL7 field path (``PID-3``) resolved against the decrypted
      ``raw`` across **every occurrence of the segment and every repetition of the field** (BACKLOG
      #5883); matches when any value contains ``field_value`` (case-insensitive), or — when
      ``field_value`` is ``None`` — when any value is **present/non-empty**. A whole-field path reads
      each occurrence's structural text, repetition delimiters included. Shapes the parse would
      misread are not widened, so a no-match there is not proof of absence; ``field_values`` in
      ``parsing/_builtin_hl7.py`` names them.
    """

    substring: str | None
    field_path: str | None
    field_value: str | None
    target: SearchTarget
    scan_limit: int

    def __post_init__(self) -> None:
        # make_spec clamps; a spec built any other way must already be in range, or SQLite would take
        # `LIMIT 0` / `LIMIT -1` (no limit at all) from fetch_limit and the cap would vanish (#2068).
        # A bool passes the range check (True == 1), so it is refused by type first (#6700).
        _require_int(self.scan_limit)
        if not 1 <= self.scan_limit <= MAX_SCAN_LIMIT:
            raise ContentSearchError(
                f"scan_limit must be in [1, {MAX_SCAN_LIMIT}], got {self.scan_limit}"
            )
        # The needle rules make_spec enforces, held here too, so a spec built any other way cannot
        # carry two needles, none, a blank one, or a field_value with no field path (#6700).
        for name in ("substring", "field_path", "field_value"):
            _text(name, getattr(self, name))
        if not isinstance(self.target, SearchTarget):
            raise ContentSearchError("target must be a SearchTarget")
        if (self.substring is None) == (self.field_path is None):
            raise ContentSearchError("a spec holds exactly one of a substring or a field path")
        if self.substring is not None and _sent(self.substring) is None:
            raise ContentSearchError("a spec's substring must not be empty or only whitespace")
        if self.field_path is not None and (
            not self.field_path or self.field_path != self.field_path.strip()
        ):
            raise ContentSearchError("a spec's field path must be non-empty and unpadded")
        if self.field_value is not None and (
            self.field_path is None or _sent(self.field_value) is None
        ):
            raise ContentSearchError(
                "a spec's field_value needs a field path and must not be empty or only whitespace"
            )
        if self.field_path is not None:
            # Eagerly, so a bad path is a 4xx rather than a per-row no-match.
            try:
                parse_path(self.field_path)
            except HL7PeekError as exc:
                raise ContentSearchError(str(exc)) from exc

    @property
    def fetch_limit(self) -> int:
        """How many candidate rows a backend's ``SELECT`` may read (BACKLOG #2068): the scan cap plus
        one. The extra row is never decrypted; its presence is how ``_scan_rows`` tells "stopped at
        the cap" (``truncated``) from "saw every candidate"."""
        return self.scan_limit + 1


def newest_first(rows: Iterable[Any]) -> list[Any]:
    """Order fetched candidates newest-first, as the scan walks them. Done here rather than by an
    outer SQL ``ORDER BY``, which would make the database sort the rows with their bodies (and may
    spill them to temp files) when the rows are already in memory (BACKLOG #2068).

    Equal timestamps tie-break on ``id`` in code-point order. That agrees with each backend's
    ``ORDER BY received_at DESC, id DESC`` under a binary, a case-insensitive or a default
    linguistic collation, because every message id is 32 lowercase hex characters (``uuid4().hex``
    or a truncated SHA-256 hex digest), which sort alike under each of those. A collation with
    numeric ordering would not agree (BACKLOG #6699)."""
    return sorted(rows, key=lambda r: (r["received_at"], r["id"]), reverse=True)


class ContentSearchError(ValueError):
    """A malformed content-search request: at least an empty needle, both or neither needle kinds, a
    ``field_value`` beside a content substring or with no field path, a bad field path, a bad
    ``target``, or a ``scan_limit`` not an ``int``."""


def _sent(value: str | None) -> str | None:
    """``value`` unchanged, or ``None`` when it is empty or only whitespace (counts as not sent)."""
    return value if value and not value.isspace() else None


def _text(name: str, value: object) -> str | None:
    """``value`` when it is a ``str`` or ``None``; anything else, such as a number from a stored
    preset, is refused here so it is a 400 rather than an ``AttributeError`` (BACKLOG #6700)."""
    if value is None or isinstance(value, str):
        return value
    raise ContentSearchError(f"{name} must be text, not {type(value).__name__}")


def sends_a_needle(content: str | None, field_path: str | None, field_value: str | None) -> bool:
    """Whether a request on a route where a needle is optional sent any needle term. A route calls
    :func:`make_spec` exactly when this is true, so a lone ``field_value`` is refused there rather
    than dropped (BACKLOG #6700). Any non-empty ``content`` or ``field_path`` counts, spaces only
    included, so :func:`make_spec` refuses a blank pair with a 400 rather than the route treating it
    as no needle; a ``field_value`` of only spaces does not count, as it is not sent. A non-str
    ``field_value`` does not count either, so a malformed one on a preset that carries no needle is
    left unread, as before; beside a needle, :func:`make_spec` refuses it."""
    has_value = isinstance(field_value, str) and _sent(field_value) is not None
    return bool(content or field_path) or has_value


def _require_int(scan_limit: object) -> int:
    """``scan_limit`` itself, refused unless it is an ``int`` (a ``bool`` is refused too, BACKLOG #6700)."""
    if isinstance(scan_limit, bool) or not isinstance(scan_limit, int):
        raise ContentSearchError(f"scan_limit must be an int, not {type(scan_limit).__name__}")
    return scan_limit


def make_spec(
    *,
    content: str | None,
    field_path: str | None,
    field_value: str | None,
    target: SearchTarget | str = SearchTarget.BOTH,
    scan_limit: int = DEFAULT_SCAN_LIMIT,
) -> SearchSpec:
    """Validate a content-search request into a :class:`SearchSpec`.

    Raises :class:`ContentSearchError` on an empty needle, supplying both a substring and a field
    path, a ``field_value`` beside a substring or with no field path (it would otherwise be dropped
    unread), a needle value that is not text, a malformed HL7 field path, a ``target`` outside
    :class:`SearchTarget`, or a ``scan_limit`` that is not an ``int`` (a ``bool`` is refused too). A
    value of only whitespace counts as not sent; any other needle is kept exactly as given, because
    leading or trailing spaces narrow a contains-match. ``target`` may be the enum or its string
    value. ``scan_limit`` is clamped into ``[1, MAX_SCAN_LIMIT]``."""
    limit = max(1, min(_require_int(scan_limit), MAX_SCAN_LIMIT))
    try:
        target = SearchTarget(target)
    except ValueError as exc:
        raise ContentSearchError("target must be raw, summary or both") from exc
    needle = _sent(_text("content", content))
    path = (_text("field_path", field_path) or "").strip()  # a locator: its padding is noise
    fv = _sent(_text("field_value", field_value))
    # One field_value check. With both a substring and a path, the both-needles refusal below wins.
    if fv is not None and not path:
        raise ContentSearchError(
            "field_value applies only to an HL7 field path, not to content"
            if needle is not None
            else "field_value needs an HL7 field path"
        )
    if (needle is None) == (not path):
        raise ContentSearchError("provide exactly one of a content substring or an HL7 field path")
    if needle is not None:
        return SearchSpec(
            substring=needle,
            field_path=None,
            field_value=None,
            target=target,
            scan_limit=limit,
        )
    # Field-path needle: SearchSpec parses the path, so a bad one is a 4xx, not a per-row failure.
    return SearchSpec(
        substring=None,
        field_path=path,
        field_value=fv,
        target=target,
        scan_limit=limit,
    )


def row_matches(spec: SearchSpec, *, raw: str | None, summary: str | None) -> bool:
    """Whether one candidate row matches ``spec``, given its **already-decrypted** ``raw``/``summary``.

    Pure (no I/O, no cipher). A field-path query on a body ``Peek.parse`` refuses (``HL7PeekError``)
    is **no match** (tolerant — a malformed body simply doesn't satisfy ``PID-3``). A fault in the
    parser itself reaches here as that ``HL7PeekError``, so that row also reads as no match and the
    search goes on. A fault raised while walking the parsed body is not caught here, so it aborts the
    whole search rather than skipping the row: fail-closed. A field-path query tests each segment occurrence and field repetition that
    ``field_values`` can read reliably, up to :data:`MAX_FIELD_VALUES_PER_ROW` of them."""
    if spec.substring is not None:
        needle = spec.substring.casefold()
        if spec.target in (SearchTarget.RAW, SearchTarget.BOTH) and raw is not None:  # noqa: SIM102
            if needle in raw.casefold():
                return True
        if spec.target in (SearchTarget.SUMMARY, SearchTarget.BOTH) and summary is not None:  # noqa: SIM102
            if needle in summary.casefold():
                return True
        return False
    # Field-path needle: resolve the path against the decrypted raw body.
    if raw is None:
        return False
    try:
        message = Peek.parse(raw).message
        seg, fld, comp, sub = parse_path(spec.field_path)  # type: ignore[arg-type]
    except HL7PeekError:
        return False  # unparseable body can't satisfy a field-path predicate
    wanted = None if spec.field_value is None else spec.field_value.casefold()
    body = message["raw"]
    # With no escape character to unescape, every value is a slice of the parsed body, and casefold
    # maps character by character, so a needle absent from the body matches no value.
    if (
        wanted is not None
        and body is not None
        and not escape_outside_headers(message)
        and wanted not in body.casefold()
    ):
        return False
    # No wanted value is a presence test: any non-empty value satisfies it.
    return any(
        wanted is None or wanted in value.casefold()
        for value in field_values(message, seg, fld, comp, sub, limit=MAX_FIELD_VALUES_PER_ROW)
    )
