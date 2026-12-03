# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The tag a staged-queue row's ``payload`` cell is sealed under (BACKLOG #2593).

A queue row's ``payload`` is an AEAD cell. Its associated data, the **tag**, binds the cell to the
row's identity AND to the fields the engine routes the row by: ``id``, ``message_id``, ``stage``,
``channel_id``, ``destination_name``, ``handler_name``, the body kind (``inline`` or ``ref``) and the
store id. A cell opens only on the row it was sealed for, so a change to any of those columns made
outside the store's writers stops the cell opening, and the claim dead-letters the row.

**One helper builds every tag.** :func:`queue_payload_aad` is the only builder, and
:func:`queue_row_aad` reads its inputs off a row. ``tests/test_queue_tag.py`` asserts that no store
module builds the queue payload's associated data any other way.

**One encoder.** The routing fields are encoded by :func:`~messagefoundry.store.row_seal.seal_bytes`,
the row-seal encoder (BACKLOG #2592), so a NULL ``destination_name``, the empty string and the text
``"None"`` give three different tags. The encoding is wrapped in the :func:`cell_aad` frame for
``queue.payload``, so :func:`~messagefoundry.store.crypto.aad_cell_name` still names the cell in a
refusal.

**A shared-body row seals its reference.** A store-once fan-out row (``body_ref`` set) keeps its body
once in ``shared_body``. Its own ``payload`` holds the ``shared_body`` key, sealed under the row's tag
with body kind ``ref``. :func:`open_queue_cell` opens it and refuses the row when the sealed key and
the ``body_ref`` column differ. So every deliverable row holds exactly one sealed cell, and a row whose
``payload`` is blank is never delivered on a keyed store.

**The store id.** The tag carries the store id the row was written under. No store id is minted yet
(BACKLOG #2592 uses the same placeholder), so every tag today carries
:data:`~messagefoundry.store.crypto.NO_STORE_ID`.
"""

from __future__ import annotations

import json
import logging
import math
import time
import traceback
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, ClassVar, Final, Literal, NoReturn, Protocol

from messagefoundry.store.crypto import (
    NO_STORE_ID,
    CipherError,
    CipherUnavailableError,
    UnauthenticatedCipherError,
    UnmarkedCipherError,
    cell_aad,
)
from messagefoundry.store.row_seal import seal_bytes

if TYPE_CHECKING:
    from messagefoundry.store.crypto import Cipher

__all__ = [
    "BODY_INLINE",
    "BODY_REF",
    "LIVE_INLINE_ROW",
    "QUEUE_TAG_COLUMNS",
    "QUEUE_TAG_SELECT",
    "PROGRAMMING_ERRORS",
    "QUEUE_CORRUPT_ALERT_TABLE",
    "QUEUE_TAG_CAUSES",
    "QUEUE_TAG_FAILED_ACTION",
    "TRANSIENT_OPEN_BACKOFF_SECONDS",
    "UNOPENABLE_NOT_WRITTEN_OUTCOME",
    "UNOPENABLE_WRITE_FAILED_OUTCOME",
    "ClaimEngineFault",
    "ClaimRef",
    "OpenFailureRoute",
    "QueueOpenFault",
    "RependReport",
    "check_claim_limit",
    "classify_open_failure",
    "engine_fault",
    "fault_text",
    "next_claim_stamp",
    "no_verdict_fault",
    "queue_open_fault",
    "release_unreturned",
    "repend_report",
    "set_aside_deadline",
    "CorruptQueueCellError",
    "QueueTagCause",
    "QueueTagError",
    "alert_queue_tag_failure",
    "is_tag_failure",
    "is_transient_open_failure",
    "log_unopenable",
    "log_unopenable_write_failed",
    "open_queue_cell",
    "queue_payload_aad",
    "queue_row_aad",
    "raise_bare",
    "report_queue_tag_failure",
    "reseal_unless_tag_failure",
    "set_aside_held",
    "settle_open_failure",
    "unopenable_log_text",
]

_log = logging.getLogger(__name__)

#: The body kind of a row whose body is its own ``payload``.
BODY_INLINE: Final = "inline"
#: The body kind of a store-once row: its ``payload`` holds the sealed ``shared_body`` key.
BODY_REF: Final = "ref"

#: A queue row a blank ``payload`` on a keyless store is taken as a real, empty body for (BACKLOG
#: #3495): an inline row that is still owed work. Retention blanks only ``done``, ``cancelled`` and
#: ``dead`` rows, so a blank ``pending`` or ``inflight`` row is a keyless writer's ``encrypt('')`` or a
#: plant. Nothing tells those apart on a surface with no ciphertext, where a planted plaintext value is
#: sealed too (docs/PHI.md names that limit). A blank terminal row may be an erasure and cannot be told
#: from an empty body. A ``ref`` row and a ``response`` re-ingress token are left out, because each
#: writer always stores a reference, so a blank there is damage and stays refused. Literal values, so
#: each backend can splice this beside its own spelling of "blank".
LIVE_INLINE_ROW: Final = (
    "body_ref IS NULL AND stage <> 'response' AND status IN ('pending', 'inflight')"
)

#: The ``seal_bytes`` kind the routing fields are encoded under. Its own kind, so a queue tag can
#: never equal the encoding of an authority-row seal.
_QUEUE_TAG_KIND: Final = "queue-payload"

#: The queue columns a tag is built from, in the order :func:`queue_row_aad` reads them. A reader
#: that opens a payload must SELECT every one of them.
QUEUE_TAG_COLUMNS: Final = (
    "id",
    "message_id",
    "stage",
    "channel_id",
    "destination_name",
    "handler_name",
    "body_ref",
)
#: :data:`QUEUE_TAG_COLUMNS` as a SELECT list.
QUEUE_TAG_SELECT: Final = ", ".join(QUEUE_TAG_COLUMNS)

#: How long a per-lane claim sets a row aside when opening it failed for a reason that is not the
#: row (BACKLOG #5735): the row goes back to ``pending`` with ``next_attempt_at`` this far past the
#: fault (:func:`set_aside_deadline`), so a key service that gave no verdict is retried no sooner
#: than this rather than on every sweep, with no cap and no alert of its own. Only
#: ``claim_fifo_heads`` does not use it: it hands the fault to the pooled dispatcher's ADR 0070 T17
#: path, whose own backoff, ``infra_fault_policy`` and ``lane_stuck`` alert bound it. Pooled mode
#: still runs per-lane claims, at least an unordered lane's ``claim_ready`` and a batch window's
#: ``claim_next_fifo``, and those are not bounded.
TRANSIENT_OPEN_BACKOFF_SECONDS: Final = 5.0


def set_aside_deadline(claim_now: float | None) -> float:
    """The ``next_attempt_at`` a per-lane claim sets a row aside to (BACKLOG #5735):
    :data:`TRANSIENT_OPEN_BACKOFF_SECONDS` after the fault, read from the clock at the set-aside
    write, not from the claim's start. A decrypt that timed out slowly would otherwise leave a
    deadline already past, and the row would be re-claimed at once. Never earlier than the claim's
    own ``claim_now`` plus the backoff either, so a claim given an injected time later than the
    clock still finds the row not due."""
    fault_at = time.time()
    return max(fault_at, claim_now or fault_at) + TRANSIENT_OPEN_BACKOFF_SECONDS


#: The errors that name a fault in the engine's own code, never one in the store or the key service
#: (BACKLOG #5735, #5723). From a claim's open step (the opener, the dead-letter write or the
#: tag-failure report) such an error is **never dead-lettered, never reported as a store or
#: key-service fault, never raised out of the claim and never swallowed silently**
#: (:func:`settle_open_failure`): it is the lane's own fault at that row, handled where the lane's
#: other bugs are. A per-lane claim sets the row aside, with every later row of a FIFO claim, and
#: returns the rows ahead of it; ``claim_fifo_heads`` returns that lane's rows from the failing one
#: on as :class:`ClaimEngineFault` items for the pooled dispatcher's T17 path, and every other lane
#: as normal. It stays loud: one ERROR record per occurrence, with the traceback's frames (file,
#: line, function), never source lines, their locals or the error's own text (:func:`engine_fault`).
#: The set-aside backoff (:data:`TRANSIENT_OPEN_BACKOFF_SECONDS`) bounds how often: a FIFO lane
#: writes one record per backoff, and an unordered ``claim_ready`` one per failing row per backoff.
#: T17's backoff bounds the pooled claim's. The page is the per-lane workers' rate-limited build-up
#: check, run when a claim returns fewer rows than it claimed and after a landed re-pend (BACKLOG
#: #5723 item 4, the runner's ``_held_lane_page_check``); a pooled lane pages through T17's
#: ``lane_stuck`` or ``connection_stopped``. Any other ``Exception``
#: that is neither a :class:`CipherError` nor a store read error takes the same route
#: (:func:`classify_open_failure`).
PROGRAMMING_ERRORS: Final = (AssertionError, AttributeError, LookupError, NameError, TypeError)


class QueueOpenFault(Exception):
    """A claimed queue row that could not be opened for a reason that is not the row (BACKLOG
    #5735): a key service that gave no verdict, a failed store read, or a failed dead-letter write.
    Built by :func:`queue_open_fault` with no cause or context, so a handler that logs it with
    ``exc_info`` does not print the raw key-service error, which can echo a URL or a request body
    (BACKLOG #2318). A claim hands it on unraised, so it has no traceback into the claim's frames,
    which hold other rows' plaintext (BACKLOG #6706). The re-ingress worker and handoff DO raise it
    (BACKLOG #5727), so there it gains a traceback through the frames it leaves. The worker drops
    the handoff's frames from that traceback and its own copies of the reply and the values peeked
    from it. The worker and dispatcher frames left hold that lane's response tokens, whose payloads
    are references to the reply rather than its body."""


class ClaimEngineFault(QueueOpenFault):
    """A claimed queue row whose open step hit an error in the engine's own code, or any other
    error that is neither a :class:`CipherError` nor a store read error (BACKLOG #5723, decisions
    C1 and C2). It says nothing about the message, so the row is never dead-lettered: a per-lane
    claim sets it aside, and ``claim_fifo_heads`` hands it to T17 for its lane only. Built by
    :func:`engine_fault` with no cause, context or traceback, and named by the error's type alone."""


#: What a claim's open step does with an error: dead-letter the row (a verdict on it), set it aside
#: (a key service's silence or a failed store read), or take the engine route (anything else).
OpenFailureRoute = Literal["dead_letter", "set_aside", "engine"]


def classify_open_failure(
    exc: BaseException, store_read_errors: tuple[type[BaseException], ...]
) -> OpenFailureRoute:
    """The one rule every backend's claims settle an open failure by (BACKLOG #5723 item 5).

    A :class:`CipherError` is tested first, so an error that is both a cipher error and a
    programming error, such as :class:`~messagefoundry.store.crypto.AADComponentError`, is a verdict
    on the row: dead-lettered unless the key service gave no verdict
    (:func:`is_transient_open_failure`), which sets it aside. Then :data:`PROGRAMMING_ERRORS` take
    the engine route, the backend's own ``store_read_errors`` are set aside, and every other
    ``Exception`` takes the engine route too: every content defect is already a
    :class:`CipherError`, so an error that is not one says nothing about the message."""
    if isinstance(exc, CipherError):
        return "set_aside" if is_transient_open_failure(exc) else "dead_letter"
    if isinstance(exc, PROGRAMMING_ERRORS):
        return "engine"
    if isinstance(exc, store_read_errors):
        return "set_aside"
    return "engine"


def engine_fault(logger: logging.Logger, row_id: object, exc: BaseException) -> ClaimEngineFault:
    """Log ``exc``, an engine error from a claim's open step, at ERROR with its traceback, and
    return a fresh :class:`ClaimEngineFault` for it (BACKLOG #5723 item 3).

    The traceback is formatted here, from its frame summaries: file, line and function for each
    frame, never a local and never a source line, whose lookup would read source files from disk on
    the event loop. The error is named by its type, never its text, which can echo a value. The
    record holds only that text, never the error or its traceback, so no handler that keeps records
    keeps the claim's frames, and other rows' opened bodies in them, alive."""
    named = type(exc).__name__
    summary = traceback.StackSummary.extract(
        traceback.walk_tb(exc.__traceback__), lookup_lines=False
    )
    frames = "".join(f'  File "{f.filename}", line {f.lineno}, in {f.name}\n' for f in summary)
    logger.error(
        "engine error opening claimed queue row %s (%s): not a store or key-service fault; the row"
        " is held back from delivery and never dead-lettered\nTraceback (most recent call last):"
        "\n%s%s",
        row_id,
        named,
        frames,
        named,
    )
    return ClaimEngineFault(
        f"engine error opening a claimed row ({named}); not a store or key-service fault"
    )


def raise_bare(error: BaseException) -> NoReturn:
    """Raise ``error`` with no cause and no context, keeping its own traceback (BACKLOG #5723 item
    3): nothing a claim hands on carries a chain, so a key service's error it was raised under
    (BACKLOG #2318) never travels with it. Call it outside any ``except`` block, so raising does not
    chain the error being handled there; the caller drops its own reference to ``error`` in a
    ``finally``, or the traceback's frame keeps it, and every local of that frame, alive."""
    error.__cause__ = None
    error.__context__ = None
    error.__suppress_context__ = False
    try:
        raise error
    finally:
        del error


def fault_text(exc: BaseException) -> str:
    """``exc`` named by its type, and by its own text only where ``exc`` is a
    :class:`CipherError`, whose text is the cipher's own wording and names no row's body. It is
    not value-free: a cipher's text can echo a field cut from the stored value (``crypto._echo``),
    and a Transit outage's can name its key with the cause's class or a fixed refusal text
    (BACKLOG #5982). Any other error, a failed store read or dead-letter write, is named by its
    type alone: a driver's text can echo a statement, a key or a truncated value. A text that must
    hold no stored text uses :func:`unopenable_log_text` instead."""
    if isinstance(exc, CipherError):
        return f"{type(exc).__name__}: {exc}"
    return type(exc).__name__


def queue_open_fault(exc: BaseException) -> QueueOpenFault:
    """:class:`QueueOpenFault` named by :func:`fault_text`, whose docstring says what that text
    holds; it is not value-free. The T17 path logs this fault at ERROR."""
    return QueueOpenFault(fault_text(exc))


def no_verdict_fault(exc: BaseException) -> QueueOpenFault | None:
    """The :class:`QueueOpenFault` for ``exc`` when the key service gave it no verdict
    (:func:`is_transient_open_failure`), else ``None`` (BACKLOG #5727). A fault in the engine's
    own code (:data:`PROGRAMMING_ERRORS`) is never one. The caller raises the fault outside its
    handler, so it carries no chain to the raw key-service error."""
    if isinstance(exc, PROGRAMMING_ERRORS) or not is_transient_open_failure(exc):
        return None
    return queue_open_fault(exc)


def check_claim_limit(name: str, value: int, floor: int) -> None:
    """Refuse a claim's row limit below ``floor`` with :class:`ValueError`, on every backend and
    before any statement runs (BACKLOG #5723). SQLite reads a negative ``LIMIT`` as no limit at
    all, so the claim would take every due row of its stage. An explicit refusal, never an
    ``assert``, which ``python -O`` strips."""
    if value < floor:
        raise ValueError(f"{name} must be >= {floor}, got {value}")


#: One claimed row as its holder knows it (BACKLOG #5723 design M1): the row's ``id`` and the
#: claim's stamp, the exact ``updated_at`` the claim wrote when it moved the row to ``inflight``.
#: Nothing rewrites ``updated_at`` while the row stays in flight, so a row still in flight under
#: that stamp is still this claim's.
type ClaimRef = tuple[str, float]


def next_claim_stamp(last: float, now: float) -> float:
    """The stamp a claim writes: ``max(now, nextafter(last))``, where ``last`` is the previous
    stamp this store instance wrote (BACKLOG #5723 approval change 4). So two claims of one row in
    one store instance never share a stamp, even when the clock or an injected ``now`` repeats."""
    return max(now, math.nextafter(last, math.inf))


@dataclass(frozen=True, slots=True)
class RependReport:
    """What one :meth:`~messagefoundry.store.base.QueueStore.repend_held` call found for each ref
    (BACKLOG #5723 design M2), every id in exactly one set.

    ``matched``: in flight under its own stamp, and put back by this write. ``settled``: no longer
    in flight, or gone (an earlier write landed, an unknown commit among them). ``other_node``: in
    flight under another stamp, and Postgres ``owner`` names another node. ``unaccounted``: in
    flight under another stamp, with no proof another node holds it; always so on SQLite and SQL
    Server, whose claims write no owner. ``fenced``: in flight under its own stamp, but the write's
    guard refused it (the leader epoch, or on Postgres the owner)."""

    matched: frozenset[str] = frozenset()
    settled: frozenset[str] = frozenset()
    other_node: frozenset[str] = frozenset()
    unaccounted: frozenset[str] = frozenset()
    fenced: frozenset[str] = frozenset()


def repend_report(
    refs: Sequence[ClaimRef],
    matched: Iterable[str],
    current: Mapping[str, tuple[str, float, str | None]],
    *,
    owner: str | None,
) -> RependReport:
    """Sort ``refs`` into a :class:`RependReport` from the ids the write ``matched`` and the
    ``current`` ``(status, updated_at, owner)`` of each unmatched id, read after the write in the
    same transaction. ``owner`` is this store's owner where its claims write one (Postgres), else
    ``None``, and then no row is ever ``other_node``."""
    put_back = frozenset(matched)
    settled: set[str] = set()
    other_node: set[str] = set()
    unaccounted: set[str] = set()
    fenced: set[str] = set()
    for rid, stamp in refs:
        if rid in put_back:
            continue
        row = current.get(rid)
        if row is None or row[0] != "inflight":
            settled.add(rid)
        elif row[1] == stamp:
            fenced.add(rid)
        elif owner is not None and row[2] is not None and row[2] != owner:
            other_node.add(rid)
        else:
            unaccounted.add(rid)
    # A ref whose id another ref of the same call settled or put back is not left owed.
    unaccounted -= put_back | settled
    return RependReport(
        matched=put_back,
        settled=frozenset(settled),
        other_node=frozenset(other_node - put_back),
        unaccounted=frozenset(unaccounted),
        fenced=frozenset(fenced - put_back),
    )


class _Repender(Protocol):
    async def repend_held(
        self, refs: Sequence[ClaimRef], *, until: float, now: float | None = None
    ) -> RependReport: ...


async def set_aside_held(store: _Repender, refs: Sequence[ClaimRef], until: float) -> None:
    """A per-lane claim's set-aside write (BACKLOG #5735), through ``store.repend_held`` under the
    claim's own refs (BACKLOG #5723 design M2). Two outcomes escape the claim, and the holder then
    re-pends the claim's refs: the write itself raising, and a ``fenced`` ref, still under this
    claim's stamp but refused by the leader-epoch or owner guard, which means this node is a
    superseded leader and must deliver nothing. Both escape as raised here, before any other row
    is returned.

    An ``unaccounted`` ref is in flight under another claim's stamp: another claim has re-stamped
    the row and holds it now. It is left to that claim and logged at WARNING by row id alone, and
    the write returns normally, so the claim still returns the rows it opened ahead of it (BACKLOG
    #5723 finding 1). Raising there would leave those rows in flight with no holder, while the
    rows this write put back could be delivered ahead of them."""
    report = await store.repend_held(refs, until=until)
    if report.fenced:
        raise QueueOpenFault(
            f"the set-aside write's leader-epoch or owner guard refused {len(report.fenced)}"
            " claimed row(s) still under this claim's stamp"
        )
    for row_id in sorted(report.unaccounted):
        _log.warning(
            "claimed queue row %s is in flight under another claim's stamp; left to that claim",
            row_id,
        )


class _Releaser(Protocol):
    async def release_claimed(self, ids: Sequence[str], now: float | None = None) -> None: ...


async def release_unreturned(store: _Releaser, lanes: Iterable[Iterable[Any]]) -> None:
    """Return every row of ``lanes`` that ``claim_fifo_heads`` committed but will not return to
    ``pending`` before the claim re-raises an ``Exception`` that escaped its decode (BACKLOG
    #5735), through ``store.release_claimed``, due at once, with the claim's ``attempts`` increment
    undone. The per-lane claims never put rows back themselves: they hand their refs to the holder
    (BACKLOG #5723 design M3). The claim committed before it decoded, so without
    this every lane's rows stay ``inflight`` and the next claim delivers past them. A cancellation,
    or any other ``BaseException`` that is not an ``Exception``, that escapes the decode never
    reaches this: the claim leaves its rows ``inflight`` then, as the pooled dispatcher's teardown
    leaves a cancelled serializer's (ADR 0066), for lease expiry or ``reset_stale_inflight``, with
    the claim's ``attempts`` increment left in place. The release is a return-to-``pending``
    write guarded only by ``status='inflight'``, never by owner or lease, as ADR 0157 C1 leaves
    it: a release during a demotion's cancel, or after a claim held its rows past their lease
    (Postgres), could re-pend rows a successor already claimed. A row the claim already settled
    (dead-lettered, or set aside) is not ``inflight``, and the release leaves it as it is. A
    release that fails with an ``Exception``, building the id list included, is logged and
    swallowed, so the caller re-raises the original error; the rows then stay ``inflight`` until
    lease expiry (Postgres) or ``reset_stale_inflight``. A cancellation delivered while the
    release awaits is not swallowed: it propagates in place of the original error, which survives
    only as its ``__context__``, and the release may not land, leaving the rows ``inflight`` as
    any other cancellation does."""
    ids: list[str] = []
    try:
        ids = [str(row["id"]) for rows in lanes for row in rows]
        await store.release_claimed(ids)
    except Exception as failed:  # noqa: BLE001 -- the error being re-raised must stay the caller's
        _log.error(
            "could not release %d claimed queue row(s) after an error in the claim (%s);"
            " they stay inflight until the next start, or on Postgres their lease expiry",
            len(ids),
            type(failed).__name__,
        )


#: The audit action written when a claimed queue row is refused by :func:`open_queue_cell` or a
#: claim's own check, whatever the cause: its detail's ``cause`` (:data:`QUEUE_TAG_CAUSES`) says
#: which, and only ``tag`` means the row's tag failed.
QUEUE_TAG_FAILED_ACTION: Final = "integrity.queue_tag_failed"

#: How much of a queue row id an audit row or alert names. Row ids are random, never PHI.
_ROW_REF_LEN: Final = 12


type QueueTagCause = Literal[
    "tag",
    "unknown",
    "corrupt",
    "blank",
    "non-text",
    "ref",
    "ref-unsealed",
    "ref-not-delivered",
]

#: Every ``cause`` a :class:`QueueTagError` carries, and the words its alert and WARNING use for it
#: (BACKLOG #5884). **The values are defined here once**; the ``cause`` field of an
#: ``integrity.queue_tag_failed`` audit row's detail is one of these keys. Each states only what the
#: code knows when it raises:
#:
#: - ``tag``: the cell's AEAD check failed under the row's own tag. The cell was sealed for another
#:   row, or its ciphertext was altered; an AEAD check cannot tell those apart.
#: - ``unknown``: the row was refused and its cause was not determined. Nothing more is claimed.
#:   A Vault Transit verdict that is not an AEAD failure reads this, as does a
#:   :class:`QueueTagError` raised with no cause.
#: - ``corrupt``: a cipher that names its keys refused a cell under a key it holds for a reason
#:   other than a failed AEAD check (:class:`CorruptQueueCellError`).
#: - ``blank``: the row holds a blank ``payload`` where a sealed cell must be.
#: - ``non-text``: the row's ``payload`` is not text, a planted BLOB say, which the store never
#:   writes (BACKLOG #5650).
#: - ``ref``: on a keyed store, a store-once row's cell opened and the ``shared_body`` key it holds
#:   differs from the row's ``body_ref`` column. Whether this one payload was sealed is not checked.
#: - ``ref-unsealed``: as ``ref``, on a keyless store, where nothing is sealed.
#: - ``ref-not-delivered``: a store-once row on a backend that does not deliver one; its cell opened
#:   and nothing says it was altered.
QUEUE_TAG_CAUSES: Final[Mapping[QueueTagCause, str]] = MappingProxyType(
    {
        "tag": "failed its integrity tag",
        "unknown": "was refused, and its cause was not determined,",
        "corrupt": "holds a payload that is corrupt",
        "blank": "holds no sealed payload",
        "non-text": "holds a payload that is not text",
        "ref": "holds a reference that differs from its body_ref (the store is keyed)",
        "ref-unsealed": "holds a reference that differs from its body_ref (the store is keyless)",
        "ref-not-delivered": "is a store-once row, which this backend does not deliver,",
    }
)

#: The table name :func:`alert_queue_tag_failure` hands the cipher's tag-failure hook for a corrupt
#: cell, so its alert takes its own ``integrity_drift`` subject and throttle key
#: (``pipeline.alerts.QUEUE_CORRUPT_SUBJECT``), never the drift subject's (BACKLOG #5884). A corrupt
#: cell inside the cooldown then cannot hold back a drift page, as ``cell_tag`` keys by class
#: (BACKLOG #5650). A test pins the two spellings together.
QUEUE_CORRUPT_ALERT_TABLE: Final = "queue-corrupt"


class QueueTagError(CipherError):
    """A queue row's ``payload`` was refused: it did not open under the tag its own routing fields
    build, or it opened and a check refused it.

    Raised for at least a cell whose AEAD tag fails, a cell a cipher refused for a cause it did not
    name, a corrupt cell (:class:`CorruptQueueCellError`), a blank ``payload`` where a sealed cell
    must be, a ``payload`` that is not text, a ``shared_body`` key that differs from the row's
    ``body_ref``, and a store-once row on a backend that does not deliver one. A subclass of
    :class:`CipherError`, so every claim path that already dead-letters an undecryptable row
    dead-letters this one the same way. Carries no row value. One :func:`open_queue_cell` raises
    for a cipher's refusal carries none of the cipher's text either: its message names the cipher
    error's class and a fixed code, and the cipher's error is neither its cause nor its context
    (BACKLOG #5982, :func:`_queue_cell_refusal`). Its :attr:`cause` names which case it was, from
    :data:`QUEUE_TAG_CAUSES`."""

    #: Whether the refusal is drift rather than a corrupt cell, :class:`CorruptQueueCellError`. A
    #: claim audits and alerts both; a read alerts both and writes no audit row.
    drift: ClassVar[bool] = True
    #: What the code knows about this failure, a key of :data:`QUEUE_TAG_CAUSES`.
    cause: QueueTagCause = "unknown"

    def __init__(self, message: str, *, cause: QueueTagCause | None = None) -> None:
        super().__init__(message)
        if cause is not None:
            # ``corrupt`` and ``drift`` must agree, or the alert's subject and words disagree.
            if (cause == "corrupt") == self.drift:
                raise ValueError(f"cause {cause!r} contradicts {type(self).__name__}")
            self.cause = cause


class CorruptQueueCellError(QueueTagError):
    """A queue row's ``payload`` under a key this process holds that no tag check can judge,
    because the cell is corrupt (BACKLOG #5884). That covers at least bad base64, a ciphertext too
    short to hold a tag, and a plaintext whose tag VERIFIED but is not UTF-8. A cell whose marker
    the cipher cannot read is not this error, nor any :class:`QueueTagError`: docs/PHI.md section 1,
    *A database writer is refused only where a seal or a tag covers the row*, names that gap.

    It is not drift, so its alert says corrupt rather than a failed tag, under its own alert
    subject (:data:`QUEUE_CORRUPT_ALERT_TABLE`), and a claim's audit row names cause ``corrupt``.
    Unlike :class:`~messagefoundry.store.cell_tag.CorruptCellError`, which is logged only, it keeps
    the audit row and the alert: a queue row that cannot be read is a dead-lettered message an
    operator must see. It is a :class:`QueueTagError`, so every claim and read contains it the same
    way: a claim dead-letters the row, a read is refused."""

    drift = False
    cause = "corrupt"


def queue_payload_aad(
    *,
    row_id: str,
    message_id: str,
    stage: str,
    channel_id: str,
    destination_name: str | None,
    handler_name: str | None,
    body_ref: str | None,
    store_id: bytes = NO_STORE_ID,
) -> bytes:
    """The associated data for one queue row's ``payload`` cell.

    ``body_ref`` decides the body kind and is not itself in the tag: a ``ref`` row seals the
    reference inside the cell, where :func:`open_queue_cell` checks it against the column."""
    fields: tuple[tuple[str, object], ...] = (
        ("store_id", bytes(store_id)),
        ("id", row_id),
        ("message_id", message_id),
        # A str-valued Enum member is passed by some callers; its value is what the column holds.
        ("stage", str(getattr(stage, "value", stage))),
        ("channel_id", channel_id),
        ("destination_name", destination_name),
        ("handler_name", handler_name),
        ("body_kind", BODY_INLINE if body_ref is None else BODY_REF),
    )
    encoded = seal_bytes(_QUEUE_TAG_KIND, fields)
    # The cell_aad frame names the cell, and the routing encoding is its one trailing field.
    return cell_aad("queue", "payload") + len(encoded).to_bytes(4, "big") + encoded


def queue_row_aad(row: Any) -> bytes:
    """:func:`queue_payload_aad` for a fetched queue row: anything indexable by column name that
    holds every column in :data:`QUEUE_TAG_COLUMNS`. A missing column raises, so a reader that
    forgot to select one fails closed rather than building a different tag."""
    return queue_payload_aad(
        row_id=row["id"],
        message_id=row["message_id"],
        stage=row["stage"],
        channel_id=row["channel_id"],
        destination_name=row["destination_name"],
        handler_name=row["handler_name"],
        body_ref=row["body_ref"],
    )


def is_tag_failure(cipher: Cipher, stored: str) -> bool:
    """Whether a failed open of ``stored`` means the cell does not belong to its row, rather than a
    key or format problem: the value is marked and the cipher holds the key its marker names.

    An unmarked value is the cipher's own refusal, which raises its own alert, and a value under a
    key that is not configured is a key-configuration fault. Neither is a tag failure. A cipher that
    cannot say which keys it holds (Vault Transit) counts every marked value as held. This reads the
    VALUE only: whether a given failed open was the key service failing instead is the caller's
    question, :func:`is_transient_open_failure` (BACKLOG #5765). Nor does it tell a corrupt cell
    from one sealed for another row: :func:`open_queue_cell` makes that split after this check
    (BACKLOG #5884)."""
    if not cipher.is_encrypted(stored):
        return False
    holds = getattr(cipher, "holds_key_for", None)
    return bool(holds(stored)) if callable(holds) else True


def _names_its_keys(cipher: object) -> bool:
    """Whether ``cipher`` can say which keys it holds (Vault Transit cannot)."""
    return callable(getattr(cipher, "holds_key_for", None))


#: The only HTTP statuses that are the key service's verdict on the row (BACKLOG #5765): 400 and
#: 413. A 400 is at least invalid ciphertext or input, or a key version that is unknown or below
#: the key's ``min_decryption_version``, and Transit also answers it when the configured key itself
#: is missing ("encryption key not found"); this rule reads every 400 as a verdict all the same. A
#: 413 is a payload too large. A 404 is not a verdict: Vault answers it for a path it has no handler
#: for, such as a missing mount or a wrong namespace, and the path is built from engine config,
#: never from the row.
_VERDICT_STATUSES: Final = frozenset({400, 413})

#: The ``hvac`` error classes for a reply whose status is not a verdict, as hvac 2.4.0's
#: ``VaultError.from_status`` maps them: 401 ``Unauthorized``, 403 ``Forbidden``, 404
#: ``InvalidPath``, 429 ``RateLimitExceeded``, 500 ``InternalServerError``, 501
#: ``VaultNotInitialized``, 502 ``BadGateway``, 503 ``VaultDown`` (a sealed or standby node), and
#: ``UnexpectedError`` for every other status. hvac also defines ``UnsupportedOperation`` and
#: ``PreconditionFailed``, which that map does not raise; they are kept in case another hvac
#: release or caller raises them for a 405 or 412, neither of which is a verdict. Read only when no
#: status was recorded on the error. ``InvalidRequest`` (400) is a verdict, so it is not here. Named
#: rather than imported, so ``hvac`` stays imported in ``keyprovider_vault`` only (BACKLOG #2337).
_NO_VERDICT_HVAC_ERRORS: Final = frozenset(
    {
        "Unauthorized",
        "Forbidden",
        "UnsupportedOperation",
        "InvalidPath",
        "PreconditionFailed",
        "RateLimitExceeded",
        "InternalServerError",
        "VaultNotInitialized",
        "BadGateway",
        "VaultDown",
        "UnexpectedError",
    }
)

#: The attribute the store's Vault client sets on an error raised for a reply, to that reply's
#: HTTP status (``keyprovider_vault._REPLY_STATUS_ATTR``, BACKLOG #8222). It is set on whatever
#: class hvac raised, an ``UnexpectedError``, a ``TypeError`` or any other, so it is read on a
#: cause of any class, and before the cause's class.
_REPLY_STATUS_ATTR: Final = "mefor_reply_status"

#: The engine's own refusal of a hop's TLS settings, ``tls_policy.InsecureHopRefused``, which the
#: strict Vault adapter raises as its subclass ``VaultHopRefused``. Named rather than imported, so
#: this module adds no TLS-policy use to the crypto inventory.
_HOP_REFUSED: Final = ("messagefoundry.config.tls_policy", "InsecureHopRefused")


def _key_service_gave_no_verdict(exc: CipherError) -> bool:
    """Whether ``exc`` says nothing about the row, because the key service gave no verdict on it.

    **The rule, stated here once (BACKLOG #5765, #5735).** A failed open is the key service's
    verdict on the row only when the service answered HTTP 400 (invalid ciphertext or input) or 413
    (payload too large), or when a decrypt or tag check ran and failed
    (:class:`UnauthenticatedCipherError`). Everything else about reaching or authenticating to the
    key service gives no verdict, at least: a 401, 403 or 408; a 404, which names a path the
    engine's config built, such as a missing mount or a wrong namespace; a 429 or any
    5xx; a connection failure, timeout, dropped connection or cut-off reply (an ``OSError`` cause,
    which every ``requests`` error is); a TLS or certificate refusal, the engine's own hop refusal
    (``InsecureHopRefused``) among them; a reply the engine would not read (``EgressReplyError``,
    which the strict Vault adapter raises unwrapped); an ``UnexpectedError`` with
    no recorded status; and a :class:`CipherUnavailableError`. A reply status the store's client
    recorded (:data:`_REPLY_STATUS_ATTR`) decides first, on a cause of any class.

    Any other cipher error keeps the classification it had before this rule, a verdict: one with
    no cause, or whose cause none of the above names, such as a malformed reply's ``KeyError`` or
    hvac's client-side ``ParamValidationError``.

    Deliberately not :func:`~messagefoundry.store.crypto.gave_no_verdict` or
    :func:`~messagefoundry.store.keyprovider_vault.is_vault_timeout_reply`: other modules read
    those, and this rule does not change them. Nor does it rest on the Transit cipher's own split
    into :class:`CipherUnavailableError` (``keyprovider_vault.is_vault_unavailable``), which keeps
    a 403, a 504 and a certificate refusal as plain refusals for the upload routes' 423: this rule
    reads the cause itself, so for those three the two answers differ on purpose."""
    if isinstance(exc, UnauthenticatedCipherError):
        return False  # the decrypt ran and the tag check failed
    if isinstance(exc, CipherUnavailableError):
        return True
    cause = exc.__cause__
    if cause is None:
        return False  # nothing to read: a verdict, as before this rule
    status = getattr(cause, _REPLY_STATUS_ATTR, None)
    if type(status) is int:
        return status not in _VERDICT_STATUSES
    if type(cause).__module__.split(".")[0] == "hvac":
        return type(cause).__name__ in _NO_VERDICT_HVAC_ERRORS
    from messagefoundry.transports.bounded_read import EgressReplyError  # noqa: PLC0415

    # The strict Vault adapter raises these itself, unwrapped: a hop it refused, and a reply it
    # would not read. A cause none of the above names is unknown here: a verdict, as before.
    return isinstance(cause, (OSError, EgressReplyError)) or any(
        (kind.__module__, kind.__qualname__) == _HOP_REFUSED for kind in type(cause).__mro__
    )


def is_transient_open_failure(exc: BaseException) -> bool:
    """Whether a failed open said nothing about the cell (BACKLOG #5765, #5735), by the rule
    :func:`_key_service_gave_no_verdict` states. Such a failure is never a tag failure, and a claim
    sets the row aside with a backoff (:data:`TRANSIENT_OPEN_BACKOFF_SECONDS`) rather than
    dead-lettering it. A :class:`QueueTagError` is never transient: it is raised only after this
    check passed."""
    return (
        isinstance(exc, CipherError)
        and not isinstance(exc, QueueTagError)
        and _key_service_gave_no_verdict(exc)
    )


def reseal_unless_tag_failure(cipher: Cipher, stored: str, aad: bytes) -> str | None:
    """Re-seal ``stored`` under the active key with the same ``aad``, or ``None`` for a tag failure.

    The one seam the rotation's tagged-cell loops step over a cell with (BACKLOG #2593, #5610). Only
    the DECRYPT may be skipped, and only for :class:`UnauthenticatedCipherError` on a cell
    :func:`is_tag_failure` names: a marked value whose AEAD tag fails under a key this process holds.
    Every other failure raises and stops the rotation, at least: a malformed envelope (bad base64,
    too short), a verified plaintext that is not UTF-8, and anything the ENCRYPT raises, the active
    key's invocation ceiling above all. Counting those as tag failures would leave rows under a
    retired key while the rotation reports success."""
    try:
        plaintext = cipher.decrypt(stored, aad=aad)
    except UnauthenticatedCipherError:
        if not is_tag_failure(cipher, stored):
            raise
        return None
    return cipher.encrypt(plaintext, aad=aad)


#: How the local cipher's own refusals begin, each with the code a refusal names in its place
#: (BACKLOG #5982). The prefixes are the engine's fixed wording in ``AesGcmCipher``, never a
#: value, and they decide only that diagnostic code, never what a caller does with the error.
_REFUSAL_CODES: Final = (
    ("malformed ciphertext (bad base64", "bad_base64"),
    ("malformed ciphertext (too short", "too_short"),
    ("decrypted value is not valid UTF-8", "not_utf8"),
    ("unknown at-rest marker version", "unparseable_marker"),
    ("unknown/unsupported at-rest cipher algorithm", "unparseable_marker"),
)


def _refusal_code(exc: CipherError, otherwise: str) -> str:
    """The :data:`_REFUSAL_CODES` code ``exc``'s text begins with, else ``otherwise``."""
    text = str(exc)
    return next((code for prefix, code in _REFUSAL_CODES if text.startswith(prefix)), otherwise)


def _queue_cell_refusal(cipher: Cipher, stored: str, exc: CipherError) -> CipherError:
    """What :func:`open_queue_cell` raises for ``exc``, the cipher's refusal of the marked value
    ``stored``, which is neither a key service's silence (:func:`is_transient_open_failure`) nor
    an unmarked value's refusal.

    A :class:`QueueTagError` where :func:`is_tag_failure` names the cell. So under Vault Transit,
    which cannot name its keys, every such refusal of a marked value is a :class:`QueueTagError`,
    whose cause is ``tag`` only for an AEAD failure and ``unknown`` for any other refusal
    (:data:`QUEUE_TAG_CAUSES`). That is deliberately louder than
    :func:`~messagefoundry.store.cell_tag.open_tagged_cell`, which keeps a non-AEAD Transit refusal
    as the cipher's own error: narrowing this control would rest on matching Vault's error text, and
    that change is not this fix's to make. Under a key a cipher that names its keys holds, any
    refusal but a failed AEAD check is a :class:`CorruptQueueCellError`. Any other refusal, at
    least a cell under a key the store does not hold and a marker this build cannot parse, is
    rebuilt in ``exc``'s own class, so a caller that contains, dead-letters, audits or alerts on
    it by class does so as before.

    **Its message names ``exc``'s class and a fixed code, and nothing of the cipher's text
    (BACKLOG #5982).** The local cipher's text echoes at least a ``key_id`` cut from the stored
    value. A Vault Transit refusal's text names at least the Transit key, and the hvac error, whose
    text is Vault's, is chained to it as its cause. The rebuilt error carries no cause. A claim
    still dead-letters it rather than setting it aside: it is no :class:`CipherUnavailableError`,
    the one class :func:`is_transient_open_failure` names with no cause, since ``exc`` was not one.
    A traceback printer that prints frames' locals still prints ``open_queue_cell``'s
    ``payload``, the stored value itself."""
    named = type(exc).__name__
    aead = isinstance(exc, UnauthenticatedCipherError)
    if is_tag_failure(cipher, stored):
        if not aead and _names_its_keys(cipher):
            # Under a key this process holds, only a failed AEAD check means the cell was sealed
            # for another row. Any other refusal is the cell itself being unreadable.
            return CorruptQueueCellError(
                "the queue row's payload is corrupt and cannot be read under the key it names"
                f" ({named}, {_refusal_code(exc, 'corrupt')})"
            )
        # Only a failed AEAD check says the tag failed; any other refusal here is from a cipher
        # that cannot name its keys, which cannot say whether the cell is corrupt or moved.
        return QueueTagError(
            "integrity: the queue row's payload does not open under its own tag"
            f" ({named}, {'tag_mismatch' if aead else 'refused'})",
            cause="tag" if aead else "unknown",
        )
    # A failed AEAD check under keys none of which the marker names is a key not supplied, a
    # legacy key id among them. Otherwise the cipher's own wording says why, where it is known.
    code = "unknown_key" if aead else _refusal_code(exc, "refused")
    return type(exc)(f"the queue row's payload cannot be opened ({named}, {code})")


def open_queue_cell(cipher: Cipher, row: Any) -> str:
    """Open ``row``'s ``payload`` under its own tag: the body for an inline row, the sealed
    ``shared_body`` key for a ``ref`` row.

    Raises :class:`QueueTagError`, which is drift, when the cell does not open under the row's
    tag (see :func:`_queue_cell_refusal`), when a keyed store's row (or any ``ref`` row) holds a
    blank ``payload``, when any store's row holds a ``payload`` that is not text (BACKLOG
    #5650), or when a ``ref`` row's opened key differs from its ``body_ref`` column. Any other
    key or format problem raises the cipher's own class, and a key service that gave no
    verdict (:func:`is_transient_open_failure`) the cipher's own error. That includes at least a
    cell whose marker the cipher cannot read, which then gets no queue-tag audit row and no alert:
    docs/PHI.md section 1,
    *A database writer is refused only where a seal or a tag covers the row*, states that gap.
    Raises its subclass
    :class:`CorruptQueueCellError`, which is not drift, only when a cipher that names its keys
    refuses a cell under a key it holds for a reason other than a failed AEAD check. A keyless
    store writes plaintext and has no tag to check, so there only the reference comparison binds
    anything. :data:`QUEUE_TAG_CAUSES` names each case's ``cause``.

    **What it raises for a refused marked cell carries none of the cipher's text (BACKLOG #5982).**
    :func:`_queue_cell_refusal` builds it, outside the cipher's handler, so the cipher's error is
    neither its cause nor its context, nor that of anything the build raises. It is raised from no
    local: the error's traceback holds this frame, so a local holding either error would make a
    cycle keeping every caller's frame, and other rows' opened bodies in it, alive until the
    cyclic collector ran. A key service's silence is raised as the cipher gave it, since a claim
    reads its cause to set the row aside, and so is an unmarked value's
    :class:`UnmarkedCipherError`, whose text names a column and a remedy and no value."""
    payload = row["payload"]
    body_ref = row["body_ref"]
    if not isinstance(payload, str):
        # The store writes a payload as text only, keyed or keyless, into a NOT NULL column. A
        # keyed cipher handed anything else would raise TypeError or AttributeError, which no
        # CipherError containment catches, and a keyless one would return it unchanged (BACKLOG
        # #5650).
        raise QueueTagError("integrity: the queue row's payload is not text", cause="non-text")
    if payload == "" and (cipher.encrypts or body_ref is not None):
        # A keyed writer seals every body, an empty one included, and a ref row always holds its
        # reference. Blank is what retention leaves, so it is never a cell to deliver. A keyless
        # writer's live empty body is sealed by the first keyed open (BACKLOG #3495), so a blank that
        # reaches this line on a keyed store is an erasure, a plant, or an empty body from a keyless
        # run of an already keyed store. Nothing tells those apart, so all three are refused.
        raise QueueTagError("integrity: the queue row holds no sealed payload", cause="blank")
    failure: CipherError | None = None
    try:
        opened = cipher.decrypt(payload, aad=queue_row_aad(row))
    except CipherError as exc:
        if isinstance(exc, UnmarkedCipherError) or is_transient_open_failure(exc):
            raise  # text that names no value, or a cause the claim reads to set the row aside
        failure = exc
    if failure is not None:
        # Outside the handler, so the cipher's error is neither the refusal's cause nor its
        # context (#5982), and the local is dropped as the raise leaves this frame, so no cycle
        # holds either error.
        try:
            raise _queue_cell_refusal(cipher, payload, failure)
        finally:
            del failure
    if body_ref is not None and opened != body_ref:
        raise QueueTagError(
            "integrity: the queue row's sealed reference differs from its body_ref",
            cause="ref" if cipher.encrypts else "ref-unsealed",
        )
    return opened


#: The ``outcome`` a queue-tag report carries when this call's dead-letter write wrote nothing
#: (BACKLOG #5724): another writer had already settled the row, it was gone, or the epoch fence
#: rolled the write back. Neither this nor :data:`UNOPENABLE_WRITE_FAILED_OUTCOME` contains the
#: word ``dead-lettered``, so a search for it finds only rows that were written, as the runner's
#: refusal lines promise.
UNOPENABLE_NOT_WRITTEN_OUTCOME: Final = (
    "was not settled by this call: it was already settled or gone, or the epoch fence rolled the"
    " write back"
)
#: The ``outcome`` a queue-tag report carries when the dead-letter write itself raised. A network
#: store's commit can raise after the server committed. So whether the row was written is unknown,
#: and the outcome never says the write failed. The claim keeps the row from being delivered past
#: (BACKLOG #5735).
UNOPENABLE_WRITE_FAILED_OUTCOME: Final = (
    "is held back from delivery: its dead-letter write raised, so whether it was written is unknown"
)


def unopenable_log_text(exc: BaseException) -> str:
    """What a WARNING may say about ``exc``, the error that refused a row's payload (BACKLOG #5982).

    A :class:`QueueTagError`, drift or a corrupt cell (:class:`CorruptQueueCellError`), is named
    by its class and its :attr:`~QueueTagError.cause`, the :data:`QUEUE_TAG_CAUSES` key rather
    than the words that table maps it to. Any other error is named by its class alone: a driver's
    text is not this function's to vouch for, nor is a cipher error that did not come through
    :func:`open_queue_cell`.

    The errors :func:`open_queue_cell` raises for a refused marked cell hold no cipher text, so the
    ``last_error`` and ``message_events`` ``dead`` detail a claim builds from one hold none either.
    A key service's silence keeps its text in at least the :class:`QueueOpenFault` a claim builds
    for it, which the T17 path logs at ERROR."""
    if isinstance(exc, QueueTagError):
        return f"{type(exc).__name__} (cause {exc.cause})"
    return type(exc).__name__


def log_unopenable(
    logger: logging.Logger, row_id: object, exc: BaseException, *, wrote: bool
) -> None:
    """The WARNING for a claimed row whose payload could not be opened, written after the
    dead-letter write and from what it returned (lane B review F2, BACKLOG #5724). It names the row
    and the fault as :func:`unopenable_log_text` allows, never the error itself: a record keeps its
    args, and the error's traceback holds the claim frame's locals, which can include other rows'
    opened bodies (BACKLOG #5884). Only a row this call wrote says ``dead-lettered``."""
    outcome = "was dead-lettered" if wrote else UNOPENABLE_NOT_WRITTEN_OUTCOME
    logger.warning("undecryptable queue row %s (%s) %s", row_id, unopenable_log_text(exc), outcome)


def log_unopenable_write_failed(
    logger: logging.Logger, row_id: object, exc: BaseException, failed: BaseException
) -> None:
    """The WARNING when the dead-letter write for an unopenable row raised ``failed``: the row, the
    fault and the write error's class, under :func:`log_unopenable`'s rules."""
    logger.warning(
        "undecryptable queue row %s (%s) %s (%s)",
        row_id,
        unopenable_log_text(exc),
        UNOPENABLE_WRITE_FAILED_OUTCOME,
        type(failed).__name__,
    )


class _AuditSink(Protocol):
    async def record_audit(
        self,
        action: str,
        *,
        actor: str | None = None,
        channel_id: str | None = None,
        detail: str | None = None,
        client: str | None = None,
        now: float | None = None,
        expect_prev: str | None = None,
    ) -> None: ...


async def report_queue_tag_failure(
    store: _AuditSink,
    cipher: object,
    row: Any,
    *,
    error: QueueTagError,
    outcome: str = "was dead-lettered",
) -> None:
    """Record that ``row`` was refused with ``error``: a WARNING, a :data:`QUEUE_TAG_FAILED_ACTION`
    audit row and an ``integrity_drift`` alert through the cipher's tag-failure hook (BACKLOG #2593).

    The caller has usually dead-lettered the row, so the lane has moved on and the message is
    ``ERROR``. A caller whose dead-letter write raised reports the tag failure all the same, with
    ``outcome`` saying so (BACKLOG #5735). Names the row by a short id prefix and its stage, never
    a row value. An audit or alert failure is logged and swallowed: reporting must never undo the
    dead-letter. The audit detail's ``cause`` is ``error.cause``, whose values
    :data:`QUEUE_TAG_CAUSES` defines (BACKLOG #5884)."""
    ref = str(row["id"])[:_ROW_REF_LEN]
    stage = row["stage"]  # outside the try, so a missing column is not logged as the audit's
    try:
        await store.record_audit(
            QUEUE_TAG_FAILED_ACTION,
            actor="system",
            channel_id=row["channel_id"],
            detail=json.dumps(
                {"cause": error.cause, "queue_row": ref, "stage": stage}, sort_keys=True
            ),
        )
    except Exception as exc:  # noqa: BLE001 -- the dead-letter stands whatever the audit write does
        # Class and an error code only, as cell_tag's audit failure, and no exc_info: the error's
        # traceback and __context__ reach the claim frame, whose locals can hold other rows' opened
        # bodies, and a driver's text is not this function's to vouch for (BACKLOG #5884).
        from messagefoundry.store.cell_tag import _error_code  # noqa: PLC0415 -- it imports this

        _log.error(
            "the %s audit row for queue row %s could not be written (%s, code %s)",
            QUEUE_TAG_FAILED_ACTION,
            ref,
            type(exc).__name__,
            _error_code(exc),
        )
    alert_queue_tag_failure(cipher, row, error=error, outcome=outcome)


async def settle_open_failure(
    store: _AuditSink,
    cipher: object,
    row: Any,
    exc: Exception,
    *,
    logger: logging.Logger,
    store_read_errors: tuple[type[BaseException], ...],
    dead_letter: Callable[[], Awaitable[bool]],
) -> QueueOpenFault | None:
    """Settle a claimed ``row`` whose open raised ``exc``, by :func:`classify_open_failure`, the
    same way on every backend (BACKLOG #5735, #5723 items 3 and 5). Returns ``None`` when the row
    was dead-lettered (or the store declined the write because the row was already settled), else
    the fault the caller holds the row back for: a per-lane claim sets it aside, and
    ``claim_fifo_heads`` hands it to T17. Never raises an ``Exception``.

    * A verdict on the row is dead-lettered through ``dead_letter`` and logged
      (:func:`log_unopenable`); a tag failure is also audited and alerted
      (:func:`report_queue_tag_failure`).
    * A key service's silence or a failed store read returns its :class:`QueueOpenFault`, with
      nothing written.
    * An engine error returns a :class:`ClaimEngineFault`, logged at ERROR (:func:`engine_fault`).
    * A dead-letter write that fails returns its own fault, after a tag failure is still reported:
      a :class:`ClaimEngineFault` when it is a :data:`PROGRAMMING_ERRORS` instance, else a
      :class:`QueueOpenFault` named by its type.
    * An ``Exception`` from the logging or the tag-failure report is an engine error too."""
    route = classify_open_failure(exc, store_read_errors)
    if route == "set_aside":
        return queue_open_fault(exc)
    if route == "engine":
        return engine_fault(logger, row["id"], exc)
    try:
        try:
            wrote = await dead_letter()
        except Exception as failed:  # noqa: BLE001 -- contained below, by its class
            log_unopenable_write_failed(logger, row["id"], exc, failed)
            if isinstance(exc, QueueTagError):
                await report_queue_tag_failure(
                    store, cipher, row, error=exc, outcome=UNOPENABLE_WRITE_FAILED_OUTCOME
                )
            if isinstance(failed, PROGRAMMING_ERRORS):
                return engine_fault(logger, row["id"], failed)
            return queue_open_fault(failed)
        log_unopenable(logger, row["id"], exc, wrote=wrote)
        if isinstance(exc, QueueTagError):
            # BACKLOG #5724: the tag verdict stands whoever settled the row, so the audit row is
            # written either way and its detail holds no outcome; only the WARNING and the alert
            # say what this call's write did.
            await report_queue_tag_failure(
                store,
                cipher,
                row,
                error=exc,
                **({} if wrote else {"outcome": UNOPENABLE_NOT_WRITTEN_OUTCOME}),
            )
    except Exception as bug:  # noqa: BLE001 -- the report's own engine error; logged, never raised
        return engine_fault(logger, row["id"], bug)
    return None


def alert_queue_tag_failure(
    cipher: object, row: Any, *, error: QueueTagError, outcome: str
) -> None:
    """Log a WARNING and raise the ``integrity_drift`` alert for ``row`` through the cipher's
    tag-failure hook, with no audit row (BACKLOG #2593).

    The audit-free form is for a read that runs inside a writer transaction (an operator resend's
    source), which cannot take the writer lock again; that read is refused, and ``outcome`` says
    so. Names the row by its stage and a short id prefix, never a row value. The reason says what
    ``error.cause`` says, in :data:`QUEUE_TAG_CAUSES`'s words (BACKLOG #5884). A corrupt cell
    (:class:`CorruptQueueCellError`) alerts under its own subject
    (:data:`QUEUE_CORRUPT_ALERT_TABLE`). The WARNING and the alert carry none of the error's
    text: the row's stage, a short id prefix, the cause's words and ``outcome``. Unlike the
    tagged-cell path's WARNING, none of these is rate-limited. Never raises."""
    ref = str(row["id"])[:_ROW_REF_LEN]
    reason = f"a {row['stage']} queue row {QUEUE_TAG_CAUSES[error.cause]} and {outcome} (row {ref})"
    _log.warning("%s", reason)
    report = getattr(cipher, "report_tag_failure", None)
    if callable(report):
        report("queue" if error.drift else QUEUE_CORRUPT_ALERT_TABLE, reason)
