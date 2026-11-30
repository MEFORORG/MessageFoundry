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

import builtins
import json
import logging
import pathlib
import time
import traceback
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, ClassVar, Final, Literal, Protocol, cast

from messagefoundry.config.models import RetryPolicy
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
    "CLAIM_ROW_SETTLED_ERRORS",
    "QUEUE_CORRUPT_ALERT_TABLE",
    "QUEUE_TAG_CAUSES",
    "QUEUE_TAG_FAILED_ACTION",
    "QUEUE_UNOPENABLE_ACTION",
    "TRANSIENT_OPEN_BACKOFF_SECONDS",
    "UNOPENABLE_NOT_WRITTEN_OUTCOME",
    "UNOPENABLE_WRITE_FAILED_OUTCOME",
    "QueueOpenFault",
    "fault_text",
    "no_verdict_fault",
    "queue_open_fault",
    "release_unreturned",
    "no_retry",
    "settle_unsettled_claim",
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
    "report_queue_tag_failure",
    "reseal_unless_tag_failure",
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


#: The errors a claim never contains as a failed dead-letter write (BACKLOG #5735): each names a
#: fault in the engine's own code, which must stay loud, never one in the store or the key service.
#: The unordered claim is the exception: it contains such an error to its row and logs it at
#: ERROR when healthy rows come back with it, and raises it only when none did (BACKLOG #5723,
#: :func:`settle_unsettled_claim`).
PROGRAMMING_ERRORS: Final = (AssertionError, AttributeError, LookupError, NameError, TypeError)

#: The errors the unordered claim contains to one row (BACKLOG #5723), when one escapes that
#: row's open or the handling of its failed open: an engine error
#: (:data:`PROGRAMMING_ERRORS`), which the owner's 2026-11-29 ruling ("Accept, narrow catch") lets
#: it log rather than raise when healthy rows come back, and a cipher or tag fault
#: (:class:`CipherError`, of which :class:`QueueTagError` is one), which
#: :func:`settle_unsettled_claim` handles. Any other error that escapes there propagates out of the
#: claim, and leaves the rows it had neither returned nor settled ``inflight``, as before that item.
#: On SQLite, once an error has been contained in a claim, some open errors of other types are
#: contained too, as :func:`settle_unsettled_claim` says.
CLAIM_ROW_SETTLED_ERRORS: Final = (*PROGRAMMING_ERRORS, CipherError)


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


class _Releaser(Protocol):
    async def release_claimed(self, ids: Sequence[str], now: float | None = None) -> None: ...


async def release_unreturned(store: _Releaser, lanes: Iterable[Iterable[Any]]) -> None:
    """Return every row of ``lanes`` that ``claim_fifo_heads`` claimed but will not return to
    ``pending``, through ``store.release_claimed``, before the claim re-raises an ``Exception``
    that escaped its decode (BACKLOG #5735). The claim committed before it decoded, so without
    this every lane's rows stay ``inflight`` and the next claim delivers past them. A cancellation,
    or any other ``BaseException`` that is not an ``Exception``, that escapes the decode never
    reaches this: the claim leaves its rows ``inflight`` then, as the pooled dispatcher's teardown
    leaves a cancelled serializer's (ADR 0066), for lease expiry or ``reset_stale_inflight``, with
    the claim's ``attempts`` increment left in place. A release during a demotion's cancel is a
    return-to-``pending`` write ADR 0157 C1 leaves unfenced, so it could re-pend rows a successor
    already claimed. A row the claim already settled (dead-lettered) is
    not ``inflight``, and the release leaves it as it is. A release that fails with an
    ``Exception``, building the id list included, is logged and swallowed, so the caller re-raises
    the original error; the rows then stay ``inflight`` until ``reset_stale_inflight``. A
    cancellation delivered while the release awaits is not swallowed: it propagates in place of
    the original error, which survives only as its ``__context__``, and the release may not land,
    leaving the rows ``inflight`` as any other cancellation does."""
    ids: list[str] = []
    try:
        ids = [str(row["id"]) for rows in lanes for row in rows]
        await store.release_claimed(ids)
    except Exception as failed:  # noqa: BLE001 -- the error being re-raised must stay the caller's
        _log.error(
            "could not release %d claimed queue row(s) after an error in the claim (%s);"
            " they stay inflight until the next start",
            len(ids),
            type(failed).__name__,
        )


class _DeadLetterOutcome(Protocol):
    @property
    def dead(self) -> int: ...


def no_retry() -> RetryPolicy:
    """The policy the unordered claim's fallback dead-letter passes to ``mark_failed`` (BACKLOG
    #5723): no retry, so the write takes ``mark_failed``'s DEAD branch whatever the row's attempts.
    A fresh policy per call, because a ``RetryPolicy`` is mutable and a shared one could be changed
    into a retry that re-pends the poison row."""
    return RetryPolicy(max_attempts=0)


def _raised_at(error: BaseException) -> str:
    """Where ``error`` was raised, as ``file:line in function``, from its innermost frame. Names
    code, never a value, so an ERROR line can locate an engine bug without the error's text. Reads
    no source line, so it opens no file on the event loop."""
    innermost = None
    for frame, lineno in traceback.walk_tb(error.__traceback__):
        innermost = (frame.f_code, lineno)
    if innermost is None:
        return "an unknown frame"
    code, lineno = innermost
    return f"{pathlib.PurePath(code.co_filename).name}:{lineno} in {code.co_name}"


class DeadLetterBug:
    """What ``claim_ready`` and its ``_dead_letter_unopenable`` tell each other about one refused
    row (BACKLOG #5723). The claim makes one per row.

    ``_dead_letter_unopenable`` sets :attr:`hit` when its ``dead_letter_now`` call raises a type in
    :data:`PROGRAMMING_ERRORS`. That write is the only step the fallback in
    :func:`settle_unsettled_claim` stands in for.

    The claim sets :attr:`report_first` for every row after the first whose error it contained.
    Before that item, the claim would have raised there and left such a row ``inflight``, to be
    recovered. So ``_dead_letter_unopenable`` reports such a row's refusal before its dead-letter
    write (:func:`report_before_dead_letter`), and then sets :attr:`reported`, so the row is not
    reported again in that claim. When the audit write raises, or an error escapes the alert step,
    the row is not written at all."""

    __slots__ = ("hit", "report_first", "reported")

    def __init__(self, *, report_first: bool = False) -> None:
        self.hit = False
        self.report_first = report_first
        self.reported = False


async def settle_unsettled_claim(
    store: _AuditSink,
    cipher: object,
    row: Any,
    error: Exception,
    *,
    open_error: BaseException | None,
    write_bug: bool,
    reported: bool = False,
    dead_letter: Callable[[str, str], Awaitable[_DeadLetterOutcome]],
) -> None:
    """Handle one row of an unordered claim (``claim_ready``) whose open, or the handling of its
    failed open, raised ``error`` (BACKLOG #5723), so the claim can still return the rest of its
    batch. Before this, the error propagated out of the claim and threw away the rows it had
    already opened, leaving every row it had not settled ``inflight`` until recovery.

    ``open_error`` is what the row's open raised, or ``None`` when the open itself raised
    ``error``. ``write_bug`` (:class:`DeadLetterBug`) says that ``error`` is an engine error that
    ``dead_letter_now`` raised. With a :class:`CipherError` as ``open_error``, that makes the row a
    **poison row**: the claim had already ruled out a no-verdict fault
    (:func:`is_transient_open_failure`) before it tried the write, so the row's payload, its shared
    body included, did not open, and trying that write again could hit the same bug. For a poison
    row:

    1. Unless the claim reported the row before its own write (``reported``), its handling
       stopped at that write and made no report. A row not yet reported is reported here
       **before** it is written: a tag failure by :func:`report_queue_tag_failure`, and any other
       refusal by :func:`audit_unopenable_row`, an audit row with no new alert. If that report's
       audit write raised, or an error escaped its alert step, the DEAD write is not tried, and
       the row is left as below. So this step's own write never makes a row DEAD before its audit write returned and its alert
       step raised nothing. That does not prove that an alert was delivered, as
       :func:`report_queue_tag_failure` says. Nor does this cover the claim's first write, which can
       land and then raise: a row that write made DEAD is not claimed again, so a report that then
       fails or is cancelled here is not made again. A tag failure's alert made here says that
       the claim's write raised and that whether it was written is unknown
       (:data:`UNOPENABLE_WRITE_FAILED_OUTCOME`), which is all that is known at that point.
    2. ``dead_letter`` then writes the row DEAD: the backend's ``mark_failed`` with
       :func:`no_retry`. It is not an independent path: ``mark_failed``'s DEAD branch shares at
       least the event and finalize writes with ``dead_letter_now``, so a bug there fails both. A
       WARNING gives the result. A row ``mark_failed`` declines is not written by it: at least, it
       was already resolved or gone, or a server store's epoch fence rolled the write back and
       tried to re-pend it. The report stands then, and when the write raises, so each later
       claim that refuses the row can report it again, with no limit on how many do. A written
       row's message is finalized once its other rows resolve.

    The DEAD write's event reason names the open's error type and ``error``'s type. A tag failure's
    report sets ``contain_alert``. An error that the report or ``dead_letter`` raises is logged at ERROR with
    its type when that type is in :data:`CLAIM_ROW_SETTLED_ERRORS`. An error of any other type
    propagates out of the claim.

    **Any other row is left as the claim's writes left it: nothing is written or reported here.**
    What the claim had written and reported by then stands, as before this item. At least these
    are such rows: one whose open itself raised ``error`` on PostgreSQL and SQL Server (the bug may
    fail every row's open, so dead-lettering would drain the lane; the SQLite claim handles an open
    error of any type as a failed open, unless an error was already contained in that claim: then
    one that is not a :class:`CipherError`, ``sqlite3.OperationalError`` or ``OSError`` also leaves
    its row as it is), and one where ``error`` came from another step: telling a
    no-verdict fault apart, logging, reporting or the set-aside. Once its write has returned, or
    raised an error it contains, the claim's handling makes any report it still owes itself, even
    when its log step raises an ``Exception`` (:func:`report_after_log_error`). This step never
    repeats that report, or an audit write or alert step in it that failed. After a contained error,
    a later row of the claim is reported before its first dead-letter write instead
    (:class:`DeadLetterBug`). A row still ``inflight`` is
    re-pended by at least ``reset_stale_inflight``, at start on a single-node engine and, on
    clustered SQL Server, when a node becomes leader; on clustered PostgreSQL, by at least its
    lease expiry.

    An ERROR line names the row id, ``error``'s type and where it was raised, never its text, which
    can echo a stored value. The claim itself still raises the first such error when no row of its
    batch opened."""
    row_id = str(row["id"])
    name = type(error).__name__
    if not write_bug or not isinstance(open_error, CipherError):
        _log.error(
            "opening claimed queue row %s, or handling its failed open, raised an error (%s at %s);"
            " this step writes nothing, and the row is left as the claim's writes left it",
            row_id,
            name,
            _raised_at(error),
        )
        return
    _log.error(
        "claimed queue row %s does not open and its dead-letter write raised a programming error"
        " (%s at %s), so whether it was written is unknown",
        row_id,
        name,
        _raised_at(error),
    )
    if not reported:
        # Before the write, never after it: nothing re-claims a DEAD row, so a report that came
        # after the write and then failed, or was cancelled, would never be made again.
        try:
            if isinstance(open_error, QueueTagError):
                reported = await report_queue_tag_failure(
                    store,
                    cipher,
                    row,
                    error=open_error,
                    outcome=UNOPENABLE_WRITE_FAILED_OUTCOME,
                    contain_alert=True,
                )
            else:
                reported = await audit_unopenable_row(store, row)
        except CLAIM_ROW_SETTLED_ERRORS as failed:
            _log.error(
                "could not report the refusal of claimed queue row %s (%s)",
                row_id,
                type(failed).__name__,
            )
        if not reported:
            _log.error(
                "the report of claimed queue row %s's refusal did not complete, so no fallback"
                " dead-letter write is tried",
                row_id,
            )
            return
    # ``write_bug`` is set only when the claim's dead-letter write raised ``error``; the reason
    # says no more than that its handling did.
    reason = (
        f"payload could not be opened ({type(open_error).__name__}); its handling raised {name}"
    )
    try:
        wrote = bool((await dead_letter(row_id, reason)).dead)
    except Exception as failed:  # noqa: BLE001 -- logged; an unsettled type is re-raised
        _log.error(
            "the fallback dead-letter write of claimed queue row %s raised (%s), so whether it was"
            " written is unknown",
            row_id,
            type(failed).__name__,
        )
        if not isinstance(failed, CLAIM_ROW_SETTLED_ERRORS):
            raise
        return
    # Not log_unopenable: its text comes from unopenable_log_text, and an error raised there would
    # leave the claim and withhold the rows that opened.
    _log.warning(
        "undecryptable queue row %s (%s) %s",
        row_id,
        type(open_error).__name__,
        "was dead-lettered" if wrote else UNOPENABLE_NOT_WRITTEN_OUTCOME,
    )


#: The audit action written when a claimed queue row is refused by :func:`open_queue_cell` or a
#: claim's own check, whatever the cause: its detail's ``cause`` (:data:`QUEUE_TAG_CAUSES`) says
#: which, and only ``tag`` means the row's tag failed.
QUEUE_TAG_FAILED_ACTION: Final = "integrity.queue_tag_failed"

#: The audit action :func:`audit_unopenable_row` writes for a row whose open raised a
#: :class:`CipherError` that is not a :class:`QueueTagError`, before a dead-letter write that only
#: ``claim_ready`` tries, and only since BACKLOG #5723. It says only that the row's payload, its shared body
#: included, did not open, and not why. Not ``integrity.*``: a key this process does not hold also
#: gives it, and that is no integrity failure.
QUEUE_UNOPENABLE_ACTION: Final = "store.queue_payload_unopenable"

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


#: What a queue-tag report's ``outcome``, or a WARNING, says when a dead-letter write wrote nothing
#: (BACKLOG #5724): the row was already settled, at least by another writer or by this claim's
#: own earlier write, or it was gone, or the epoch fence rolled the write back. None of this,
#: :data:`UNOPENABLE_WRITE_FAILED_OUTCOME` and :data:`UNOPENABLE_REPORTED_FIRST_OUTCOME` contains
#: the word ``dead-lettered``, so a search for it finds only rows that were written, as the
#: runner's refusal lines promise.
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


#: The ``outcome`` a queue-tag report carries when it comes before the row's dead-letter write
#: (:attr:`DeadLetterBug.report_first`, BACKLOG #5723), so it cannot say what that write does, or
#: that there is one: a report whose audit write raises, or whose alert step lets an error escape,
#: stops it. A log line after a write that is made says what it did, or that this is unknown,
#: unless that log step itself raises.
UNOPENABLE_REPORTED_FIRST_OUTCOME: Final = (
    "is held back from delivery: this claim reports it before any dead-letter write of this row,"
    " so this does not say whether the row is written"
)


async def report_before_dead_letter(
    store: _AuditSink, cipher: object, row: Any, error: Exception
) -> bool:
    """Report ``row``'s refusal with ``error`` before its dead-letter write (:class:`DeadLetterBug`),
    and return whether the caller may write it. A tag failure gets its audit row and alert, and any
    other refusal gets :func:`audit_unopenable_row`'s audit row and no new alert. ``False`` means the
    audit write raised, so the caller writes nothing to the row, and an ERROR line here says so. An error the alert step raises
    propagates, as from every report that does not set ``contain_alert``, so the caller does not
    write the row then either."""
    if isinstance(error, QueueTagError):
        reported = await report_queue_tag_failure(
            store, cipher, row, error=error, outcome=UNOPENABLE_REPORTED_FIRST_OUTCOME
        )
    else:
        reported = await audit_unopenable_row(store, row)
    if reported:
        return True
    _log.error(
        "the report of claimed queue row %s's refusal did not complete, so no dead-letter write"
        " is tried, and the row is left as the claim's writes left it",
        str(row["id"]),
    )
    return False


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


async def _audit_queue_row(
    store: _AuditSink, row: Any, stage: object, action: str, **detail: object
) -> bool:
    """Write one ``action`` audit row for ``row``. From the row it holds only the channel, the
    ``stage`` and a short id prefix, with ``detail`` beside them. Returns whether the write returned. A failure is
    logged at ERROR by its type and code, and swallowed. ``False`` does not prove that no audit row
    was written: a write can commit and then raise."""
    ref = str(row["id"])[:_ROW_REF_LEN]
    try:
        await store.record_audit(
            action,
            actor="system",
            channel_id=row["channel_id"],
            detail=json.dumps({**detail, "queue_row": ref, "stage": stage}, sort_keys=True),
        )
    except Exception as exc:  # noqa: BLE001 -- contained; the return value tells the caller
        # Class and an error code only, as cell_tag's audit failure, and no exc_info: the error's
        # traceback and __context__ reach the claim frame, whose locals can hold other rows' opened
        # bodies, and a driver's text is not this function's to vouch for (BACKLOG #5884).
        from messagefoundry.store.cell_tag import _error_code  # noqa: PLC0415 -- it imports this

        _log.error(
            "the %s audit row for queue row %s could not be written (%s, code %s)",
            action,
            ref,
            type(exc).__name__,
            _error_code(exc),
        )
        return False
    return True


async def audit_unopenable_row(store: _AuditSink, row: Any) -> bool:
    """Write a :data:`QUEUE_UNOPENABLE_ACTION` audit row for ``row``, whose open raised a
    :class:`CipherError` that is not a :class:`QueueTagError`, and return whether the write returned
    (BACKLOG #5723). It raises no alert. The cipher may already have raised its own when the open
    failed, as it does for an unmarked payload.

    Only ``claim_ready`` reaches it, and only before a dead-letter write that the claim would not
    have tried before that item: its fallback write (:func:`settle_unsettled_claim`), and the first
    write of a row after an error was contained in that claim (:func:`report_before_dead_letter`).
    The caller tries that write only if this returns ``True``. As before, every other dead-letter
    write for such a refusal adds no audit row."""
    return await _audit_queue_row(store, row, row["stage"], QUEUE_UNOPENABLE_ACTION)


async def report_queue_tag_failure(
    store: _AuditSink,
    cipher: object,
    row: Any,
    *,
    error: QueueTagError,
    outcome: str = "was dead-lettered",
    contain_alert: bool = False,
) -> bool:
    """Record that ``row`` was refused with ``error``: a WARNING, a :data:`QUEUE_TAG_FAILED_ACTION`
    audit row and an ``integrity_drift`` alert through the cipher's tag-failure hook (BACKLOG #2593).

    Most callers report after their dead-letter write, so the lane has moved on and the message is
    ``ERROR``. ``claim_ready`` can report before one (:func:`report_before_dead_letter`,
    :func:`settle_unsettled_claim`), so the audit row does not prove that the row was written. A
    caller whose dead-letter write raised reports the tag failure all the same, with
    ``outcome`` saying so (BACKLOG #5735). The audit row and the alert name the row by a short id
    prefix and its stage, never a row value. An audit write failure is logged at ERROR by its type,
    with no exception text, and swallowed. The audit
    detail's ``cause`` is ``error.cause``, whose values :data:`QUEUE_TAG_CAUSES` defines (BACKLOG
    #5884).

    Returns whether the audit write returned and the alert step raised nothing. ``False`` does not
    prove that no audit row was written: a write can commit and then raise. ``True`` does not prove
    that an alert was delivered: at least, the cipher's hook may not be set, and both
    ``report_tag_failure`` and the hook's alert forwarder swallow errors.

    An error the alert step raises propagates, unless ``contain_alert`` is set. Only
    :func:`settle_unsettled_claim` sets it. The owner ruled on 2026-11-29 for claim_ready ("Accept,
    narrow catch"); limiting ``contain_alert`` to :func:`settle_unsettled_claim` is the Manager's
    reading of that ruling's scope (BACKLOG #5723). When it is set, an error
    of a type in :data:`PROGRAMMING_ERRORS` is raised again as a new instance, with no text, of the
    nearest built-in type it derives from, and any other is logged at ERROR by its type, with no
    exception text, and swallowed."""
    row_id = str(row["id"])
    # ``row["stage"]`` is read here, outside the helper's try, so a missing column is not logged as
    # the audit's failure.
    complete = await _audit_queue_row(
        store, row, row["stage"], QUEUE_TAG_FAILED_ACTION, cause=error.cause
    )
    if not contain_alert:
        alert_queue_tag_failure(cipher, row, error=error, outcome=outcome)
        return complete
    engine_fault: Exception | None = None
    try:
        alert_queue_tag_failure(cipher, row, error=error, outcome=outcome)
    except PROGRAMMING_ERRORS as exc:
        engine_fault = _textless(exc)
    except Exception as exc:  # noqa: BLE001 -- contain_alert: the claim must still return its rows
        # The type only, never the text or exc_info, for the reason the audit failure above gives.
        complete = False
        _log.error(
            "the %s alert for queue row %s could not be raised (%s)",
            QUEUE_TAG_FAILED_ACTION,
            row_id,
            type(exc).__name__,
        )
    if engine_fault is not None:
        # Raised outside the handler, and as a new instance, so it carries neither the alert
        # error's text nor that error on its chain. settle_unsettled_claim's callers call it
        # outside their own handler, so no claim error lands on its __context__ either. The local
        # is cleared on the way out, so this frame and the error's traceback make no cycle that
        # keeps the claim frame's opened bodies alive until the GC.
        try:
            raise engine_fault
        finally:
            engine_fault = None
    return complete


async def report_after_log_error(
    store: _AuditSink, cipher: object, row: Any, exc: BaseException, *, wrote: bool | None
) -> None:
    """Report a refused row whose tag failed when the log step after its dead-letter write raised
    (BACKLOG #5723), before the caller re-raises that error. Nothing re-claims a DEAD row, so a
    report that error skipped would never be made. ``wrote`` is what the write returned, or ``None``
    when it raised. An ``Exception`` from the report is logged at ERROR by its type, so it does not
    replace the caller's error, unless that logging raises too; a cancellation during the report
    propagates in its place."""
    if not isinstance(exc, QueueTagError):
        return
    if wrote is None:
        outcome = UNOPENABLE_WRITE_FAILED_OUTCOME
    else:
        outcome = "was dead-lettered" if wrote else UNOPENABLE_NOT_WRITTEN_OUTCOME
    try:
        await report_queue_tag_failure(store, cipher, row, error=exc, outcome=outcome)
    except Exception as failed:  # noqa: BLE001 -- the error being re-raised must stay the caller's
        _log.error(
            "could not report the tag failure of claimed queue row %s (%s)",
            str(row["id"]),
            type(failed).__name__,
        )


def _textless(error: Exception) -> Exception:
    """A new instance, with no arguments, of the nearest built-in :data:`PROGRAMMING_ERRORS` type
    ``error`` derives from, so a re-raise names that type and carries none of the original's text.
    Only a built-in constructor runs, never a subclass's own code, and each built-in subclass of
    those types accepts no arguments (``tests/test_b5723_claim_ready_poison.py`` checks)."""
    for kind in type(error).__mro__:
        # Identity against the builtins module's own class, so a subclass that sets its
        # ``__module__`` to "builtins" cannot pass for a built-in and run its own constructor.
        if getattr(builtins, kind.__name__, None) is kind and issubclass(kind, PROGRAMMING_ERRORS):
            return cast("Exception", kind())
    return TypeError()  # not reached for an error of a PROGRAMMING_ERRORS type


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
    text: the row's stage, a short id prefix, the cause's words and ``outcome``."""
    ref = str(row["id"])[:_ROW_REF_LEN]
    reason = f"a {row['stage']} queue row {QUEUE_TAG_CAUSES[error.cause]} and {outcome} (row {ref})"
    _log.warning("%s", reason)
    report = getattr(cipher, "report_tag_failure", None)
    if callable(report):
        report("queue" if error.drift else QUEUE_CORRUPT_ALERT_TABLE, reason)
