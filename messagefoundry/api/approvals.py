# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Dual-control (maker-checker) approval workflow for high-value actions (ASVS 2.3.5).

Optional and **deny-by-default** (``[approvals]``, off unless enabled). When a gated operation is
invoked it is **not executed inline**: a pending request (operation key + JSON params + requester) is
persisted, and a **distinct** second user holding ``approvals:approve`` must release it — the requester
can never approve their own (enforced server-side). On approval the captured operation is re-executed
and **both identities** land in the hash-chained audit log. A request older than
``[approvals].expiry_hours`` can no longer be approved.

A release claims the row as ``executing`` before it runs the operation, then settles it to
``approved`` (it ran), ``failed`` (it did not complete) or ``interrupted`` (effects unknown, never
retried). BACKLOG #1562; :meth:`ApprovalGate.approve` carries the reasoning. An
operator later records an ``interrupted`` row's effects as applied or not applied
(:meth:`ApprovalGate.resolve_interrupted`), which never re-runs the operation. The claim records
which engine process owns the release, and at that process's next start
:meth:`ApprovalGate.reconcile_after_restart` moves any row it left ``executing`` to ``interrupted``.

A request YOUNGER than ``[approvals].min_dwell_seconds`` cannot be approved yet (ASVS 2.4.2). The expiry
is a ceiling; this is the floor. The refusal is a 409 with a ``Retry-After`` header naming the
remaining wait, an ``approval.too_early`` audit row and an ``approval_too_early`` alert, and the
request stays pending. Nothing retries it: the approver must approve again. Where the default comes
from, and what the floor does not do, is stated once in docs/SECURITY.md under "Dual-control approval
for high-value actions".

On release the **requester** is re-validated too (ASVS 8.3.2). The request is refused, audited and
alerted if the requester no longer exists, is disabled, no longer holds the permission the operation
requires, or has left the channel scope it needs. Authority is read at release rather than remembered
from the request, because it can be withdrawn inside the ``expiry_hours`` window.

The check reads the ENGINE's copy of the account: the ``users`` row and its stored roles and scope.
For a directory (AD) requester that copy lags the directory. ``docs/SECURITY.md`` states which
directory changes reach the engine's row, and when, under *Dual-control approval for high-value
actions*. Probing the directory at release is not built.

The gate cannot prove the approver is a second person (BACKLOG #315); what it flags instead is
stated once, on :meth:`ApprovalGate._approver_changes`.

Each request row carries an integrity seal over every column (BACKLOG #2592), so its captured
params and its requester id cannot be changed outside the store unseen. The gate reads requests
only through :meth:`ApprovalGate._verified`; one that fails is reported and acts on nothing. A
``pending`` one that fails is still listed, flagged ``seal_failed`` with its params withheld, and
can be rejected, so it does not stay open forever where nothing expires it (BACKLOG #3638, #3639;
:meth:`ApprovalGate.reject` says how).

The registry (op key -> executor) is populated by the API wiring, where the engine is in scope; this
module owns only the generic hold/approve/reject mechanics over the ``pending_approvals`` store table.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import threading
import time
import weakref
from collections import Counter
from collections.abc import Awaitable, Callable, Coroutine, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, NoReturn
from uuid import uuid4

from messagefoundry.api.approval_models import InterruptVerdict, OwnerLiveness
from messagefoundry.api.models import ReleaseBlocked
from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS, write_audit_soft
from messagefoundry.auth.identity import Identity
from messagefoundry.auth.permissions import Permission
from messagefoundry.auth.service import (
    AUTHORITY_SEAL_FAILED_ACTION,
    AUTHORITY_SEAL_UNVERIFIABLE_ACTION,
)
from messagefoundry.config.fingerprint import is_config_digest
from messagefoundry.config.settings import ApprovalsSettings
from messagefoundry.controlchars import scrub_log_argument
from messagefoundry.pipeline.alerts import (
    AUTHORITY_SEAL_REJECTED_SUBJECT,
    AlertSink,
    LoggingAlertSink,
    authority_seal_alert,
)
from messagefoundry.redaction import json_loads_or_refusal, safe_exc
from messagefoundry.store.base import Store
from messagefoundry.store.row_seal import (
    APPROVAL_KIND,
    RowSealError,
    SealFailureThrottle,
    TransitSealUnavailableError,
    TransitSealUnverifiableError,
)
from messagefoundry.store.store import (
    ANY_CLAIM_OWNER,
    ApprovalRow,
    AuditAppend,
    ClaimOwnerGuard,
    UserRecord,
    approval_seal_ok_async,
)
from messagefoundry.transports.http_listener import TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS

log = logging.getLogger(__name__)

#: An executor re-runs a captured operation on approval, returning a small JSON-able result summary.
#:
#: **A raise means the operation did not complete.** The gate compensates it to ``failed``. So an
#: executor raises only BEFORE its effects happen, and after them it reports trouble in its result
#: instead. In particular, a domain audit row it writes after acting must be fail-soft (BACKLOG
#: #1940). A row that commits WITH the effect, as the released replay's (BACKLOG #2624) and the
#: released purge's (vault BACKLOG #3217) do, may raise: a failed append, or a refused COMMIT,
#: rolls the effect back, so the operation did not complete. **Except for a COMMIT the server
#: applied whose reply was lost.** That raises after the effect and its row both landed, and the
#: gate still records ``failed`` for an operation that ran. Nothing here reads the effect back to
#: tell the two apart; docs/SECURITY.md states the case and what follows from it (vault BACKLOG
#: #3324). The gate does not write either row for it: the row is the one the operation's inline
#: route writes, built from detail only the executor holds, and the inline route shares the writer
#: (vault BACKLOG #2255, finding 1).
Executor = Callable[[Mapping[str, Any]], Awaitable[dict[str, Any]]]

#: Resolves a ``users.id`` to its CURRENT :class:`Identity` (roles, custom-role overlay, channel scope),
#: or ``None`` when it cannot. Injected rather than imported so this module never reaches the auth
#: service directly. The API wiring late-binds it, because the service is attached after the gate.
IdentityResolver = Callable[[str], Awaitable[Identity | None]]

#: Whether a re-resolved requester may still act on THESE captured params. This is the channel-scope
#: half of an operation's authority, which a fixed permission cannot express.
ScopeCheck = Callable[[Identity, Mapping[str, Any]], bool]

#: A refusal an operation's executor would make that THIS node's state, not the request, decides
#: (BACKLOG #5906: a reload on a cluster node that lost its lease). :meth:`ApprovalGate.approve`
#: awaits it before the claim, so a raised :class:`ApprovalError` leaves the request as it was,
#: where past the claim the executor's own raise is compensated to ``failed``. The gate writes an
#: ``approval.node_refused`` row against the approver for it. Point in time: a state that changes
#: after it returns is the executor's to meet.
BeforeClaim = Callable[[Mapping[str, Any]], Awaitable[None]]

#: What an operator records for an ``interrupted`` release, mapped to the terminal status it writes
#: (BACKLOG #1562 part B). Each status fits the SQL Server column, which is NVARCHAR(20).
RESOLVE_OUTCOMES: Mapping[str, str] = {
    "effects_applied": "resolved_applied",
    "effects_not_applied": "resolved_not_applied",
}


#: The default wait of :meth:`ApprovalGate.drain`, for a caller that passes no timeout. The drain
#: waits for the gate's writes still running, at least the outcome writes and the request writes
#: (vault BACKLOG #3193). The API lifespans do not use this default: they pass a share of the drain
#: step's bound, which can be longer or shorter. ``_SHUTDOWN_BUDGET_SECONDS`` in ``api/app.py``
#: states the budget and the graceful-stop window arithmetic (BACKLOG #3191); ``_app_drain_steps``
#: and the managed lifespan's teardown hold the steps and their order.
#: Each write is a status change or a new row with its audit row, plus at most a read-back, so a
#: few seconds is ample.
DRAIN_TIMEOUT_SECONDS = 3.0


def _param_text(params: Mapping[str, Any], key: str) -> str | None:
    """``params[key]`` when it is a non-empty string, otherwise ``None``."""
    value = params.get(key)
    return value if isinstance(value, str) and value else None


def named_requester(params: Mapping[str, Any]) -> str | None:
    """The requester's name a hold's params carry, or ``None`` when it is missing or not a non-empty
    string (vault BACKLOG #3217). One test for the executors that need the name and for the queue's
    ``params_no_requester`` prediction, so the two cannot drift."""
    return _param_text(params, "requester")


def held_fingerprint(params: Mapping[str, Any]) -> str | None:
    """The config digest a held reload's params carry, or ``None`` when it is missing or is not of
    the shape a release compares (:func:`~messagefoundry.config.fingerprint.is_config_digest`;
    vault BACKLOG #3192). A release bound to ``None`` refuses every config, and so would one bound
    to a value of another shape, so the reload executor and the queue's ``params_no_fingerprint``
    prediction read this one test."""
    value = params.get("fingerprint")
    return value if is_config_digest(value) else None


#: The audit action and the 409 text :meth:`ApprovalGate.approve` writes and answers for each
#: params refusal. One arm serves them all, so the audit row cannot differ between them.
_PARAMS_REFUSALS: Mapping[ReleaseBlocked, tuple[str, str]] = {
    "params_unreadable": (
        "approval.params_unreadable",
        "request parameters are unreadable; reject it instead",
    ),
    "params_no_requester": (
        "approval.params_no_requester",
        "this request's parameters record no requester, so the operation could not name who ran "
        "it; reject it and request the operation again",
    ),
    "params_no_fingerprint": (
        "approval.params_no_fingerprint",
        "this request's parameters record no config digest, or one not of the form the engine "
        "writes, so its release could not be bound to the config it names; reject it and request "
        "the operation again",
    ),
}


#: The claim owner of an engine that is neither an engine shard nor a cluster node (BACKLOG #1562).
#: Fixed, so a plain ``serve`` recognises its own claims after a restart. Two such engines over one
#: store would share it; that layout is unsupported for other reasons too (``__main__`` says why).
DEFAULT_CLAIM_OWNER = "engine"

#: Every gate in this process (BACKLOG #1562). A release any of them is running is live here: no
#: reconcile in this process moves it and the interrupt route refuses it, so a second app over the
#: same engine never takes the first app's live releases for leftovers. The lock keeps a gate built
#: on another thread from changing the set while it is copied.
_GATES: weakref.WeakSet[ApprovalGate] = weakref.WeakSet()
_GATES_LOCK = threading.Lock()


def _releasing_in_process(approval_id: str) -> bool:
    """Whether a gate in this process is running the release of ``approval_id`` now."""
    with _GATES_LOCK:
        gates = list(_GATES)
    return any(approval_id in gate._releasing for gate in gates)


#: Whether cluster node ``node_id`` heartbeats (BACKLOG #1562): ``True`` for a fresh heartbeat,
#: ``False`` for a lapsed one or no such node, ``None`` when this engine reads no cluster heartbeats
#: at all. A raise is a failed read. The API wiring reads ``Engine.coordinator``; injected so this
#: module never reaches the pipeline.
NodeLiveness = Callable[[str], Awaitable[bool | None]]

#: Each refused :data:`~messagefoundry.api.approval_models.OwnerLiveness`, with its status and why
#: (BACKLOG #1562). A failed heartbeat read is a 503 to retry; the rest are 409s that no retry
#: clears while they hold. :meth:`ApprovalGate.interrupt_stranded` has the three tiers.
_INTERRUPT_REFUSED: Mapping[str, tuple[int, str]] = {
    "releasing_here": (
        409,
        "this engine process is running this release now, so it records its own outcome",
    ),
    "owner_heartbeat_fresh": (
        409,
        "the cluster node that claimed this release still heartbeats, so it may be running it",
    ),
    "owner_heartbeat_unreadable": (
        503,
        "the cluster heartbeats could not be read, so the owner may be live; try again once the "
        "store answers",
    ),
    "owner_heartbeat_unavailable": (
        409,
        "a cluster node claimed this release, and this engine reads no cluster heartbeats, so it "
        "cannot tell whether that node is live; interrupt it from a cluster node",
    ),
}

#: How many open requests :meth:`ApprovalGate.rejoin` reads, newest first. A repeat whose request
#: sits further back is not found there and falls through to the proof and :meth:`ApprovalGate.guard`,
#: whose own repeat rule still joins it; only the proof-free path is lost. A renamed requester's
#: repeat matched only through ``requester_name="any"`` or ``"renamed"`` is not joined there, and
#: files a second request.
REJOIN_SCAN_LIMIT = 1000

#: The audit action of the best-effort, throttled row, under the actor ``system``, that the gate
#: writes when a Vault transit Outage leaves a request's seal unchecked (ADR 0217, the Outage row).
#: It names the request, not who was refused; it is not tried after a connection error, a timeout,
#: or a gateway or server timeout reply (HTTP 408 or 504), and may fail to write when it is tried.
#: Not ``integrity.*``: an Outage records no seal failure.
APPROVAL_SEAL_CHECK_UNAVAILABLE_ACTION = "approval.seal_check_unavailable"

#: Faults :meth:`ApprovalGate._read` raises as they are, because they name a defect in the read
#: path, not a store that is down: a 503 inviting a retry would never clear (BACKLOG #3157).
_READ_DEFECTS: tuple[type[Exception], ...] = (
    *AUDIT_WRITE_DEFECTS,
    AttributeError,
    KeyError,
    TypeError,
)

#: The refusal for a request whose row fails its integrity seal (BACKLOG #2592). Nothing re-seals
#: such a row, so it can be neither released nor resolved. A ``pending`` one can be rejected
#: (BACKLOG #3638), which is what closes it: it does not expire when ``[approvals].expiry_hours``
#: is 0, so this text promises no expiry.
_SEAL_REFUSAL = (
    "this request failed its integrity check, so it cannot be released or resolved. A pending "
    "request that fails it can still be rejected. Request the operation again if it is still needed"
)


#: The latest time a seal-failed row's value is shown as (BACKLOG #3639): the start of the year
#: 3000, in epoch seconds. Past it, or below the epoch, the platform's time conversion can raise
#: (Windows refuses a negative or a very large timestamp), so the page would fail to render.
_LATEST_SHOWN_TIME = 32503680000.0


def _unverified_float(value: Any) -> float | None:
    """A seal-failed row's time as a float for display, or ``None`` when it is not one a page can
    render: not a number, not finite (a JSON reply refuses NaN and infinity), or outside the epoch
    to :data:`_LATEST_SHOWN_TIME`. The row failed its check, so nothing decides on this (BACKLOG
    #3639)."""
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number) or not 0.0 <= number <= _LATEST_SHOWN_TIME:
        return None
    return number


@dataclass(frozen=True)
class RestartReconciliation:
    """What :meth:`ApprovalGate.reconcile_after_restart` found. Each field lists approval ids."""

    #: Rows this process had claimed in its previous life, now ``interrupted``.
    interrupted: tuple[str, ...]
    #: Rows this process owns whose move raised an ``Exception`` other than ``RowSealError``.
    unsettled: tuple[str, ...]
    #: Rows another claim owner holds. Left alone: the owner may be alive and running them.
    foreign: tuple[str, ...]


def _stored_params(
    approval_id: str, raw: Any, *, throttle: SealFailureThrottle | None = None
) -> dict[str, Any] | None:
    """A row's captured params, or ``None`` when the stored value is not a JSON object. The one
    decoder for the queue (BACKLOG #2458) and for :meth:`ApprovalGate.approve`, so the two agree on
    what is readable: the queue lists such a row as unreadable, and approve refuses it with a 409.
    Logged by id and a content-free hint only, because the value may be anything.

    ``throttle`` paces the WARNING per approval id. The queue passes one, because every list of
    the page would otherwise warn again for the same row (BACKLOG #3252). Approve passes none: each
    refused release is its own event and keeps its line."""
    params, refusal = json_loads_or_refusal(str(raw))
    if refusal is not None or not isinstance(params, dict):
        if throttle is None or throttle.due(approval_id):
            log.warning(
                "approval %s: its stored params are not a JSON object (%s)",
                approval_id,
                refusal or "not an object",
            )
        return None
    return params


def _audit_detail(fields: Mapping[str, Any]) -> str:
    """``fields`` as an audit row's JSON detail, never raising (vault BACKLOG #3193).

    ``default=str`` covers a value json cannot encode, such as a datetime, but not a dict key it
    cannot encode, such as a tuple, a circular reference, a nesting too deep, or a ``__str__`` that
    raises. Each top-level field that still fails is written as its ``str()``, or as a marker
    naming its type when that raises too, so the other fields survive intact."""
    try:
        return json.dumps(fields, default=str)
    except Exception:  # noqa: BLE001 - any encoding failure here would strand a settled row
        safe: dict[str, Any] = {}
        degraded: list[str] = []
        for key, value in fields.items():
            try:
                json.dumps(value, default=str)
            except Exception:  # noqa: BLE001 - as above
                degraded.append(str(key))
                try:
                    value = str(value)
                except Exception:  # noqa: BLE001 - as above
                    value = f"<unencodable {type(value).__name__}>"
            safe[str(key)] = value
        # Field names only, never values: a value is what could not be encoded.
        log.warning(
            "approvals: an audit detail could not be encoded as JSON, so these fields are "
            "written as text: %s",
            scrub_log_argument(", ".join(degraded)),
        )
        return json.dumps(safe, default=str)


def _claim_time(row: ApprovalRow, clock: Callable[[], float]) -> float:
    """``row``'s claim time (BACKLOG #1562); ``clock()`` only for a row that somehow has none."""
    return clock() if row.decided_at is None else row.decided_at


def _stranded_fields(row: ApprovalRow, reason: str, **extra: Any) -> dict[str, Any]:
    """The detail of a row moved out of ``executing`` by a restart or by an operator (BACKLOG
    #1562): the release, its claim owner and claim time, ``reason``, and ``extra``."""
    return {
        "approval_id": row.id,
        "operation": row.operation,
        "requester": row.requester,
        "approver": row.approver,
        "claim_owner": row.claim_owner,
        "claimed_at": row.decided_at,
        "reason": reason,
        "recorded": True,
        **extra,
    }


def _refuse_requester(row: ApprovalRow, user_id: str, *, noun: str, verb: str, done: str) -> None:
    """Refuse the original requester of ``row`` an act on their own release, keyed on the user id
    (BACKLOG #1540): 403 when ``user_id`` is theirs, and 409 when the row records no requester id.
    That fails closed, for the reason approve() gives: with no id there is no way to tell the
    requester apart from anyone else, and the stored name is not a usable key."""
    if not row.requester_user_id:
        raise ApprovalError(
            409,
            f"this request has no recorded requester id, so it cannot be checked for "
            f"self-{noun} and cannot be {done} here",
        )
    if row.requester_user_id == user_id:
        raise ApprovalError(403, f"you cannot {verb} your own request")


def _interrupt_verdict(
    liveness: OwnerLiveness,
) -> InterruptVerdict:
    """What :meth:`ApprovalGate.interrupt_stranded` does on ``liveness``: the one rule the listing
    and the route both read (BACKLOG #1562)."""
    if liveness in _INTERRUPT_REFUSED:
        return "refused"
    return "needs_attestation" if liveness == "attestation_required" else "allowed"


def _encodable_result(result: dict[str, Any]) -> dict[str, Any]:
    """An executor's ``result`` in a form JSON can carry (vault BACKLOG #3193). Unchanged when it
    already is; otherwise each top-level field json cannot encode is its text, as
    :func:`_audit_detail` writes it."""
    try:
        json.dumps(result)
    except Exception:  # noqa: BLE001 - normalised below, and logged there
        loaded = json.loads(_audit_detail(result))
        return loaded if isinstance(loaded, dict) else {"result": loaded}
    return result


def log_orphaned(
    task: asyncio.Future[Any],
    subject: str,
    *,
    cancelled: str,
    failed: str | None,
    finished: str | None = None,
    finished_subject: Callable[[Any], str] | None = None,
    level: int = logging.ERROR,
    redact: bool = False,
    logger: logging.Logger = log,
) -> None:
    """Log once how ``task`` ended after its caller was cancelled, since nothing else will read it
    (vault BACKLOG #3193 N4: the gate's three orphan loggers and :mod:`~messagefoundry.api.outlive`'s
    were near-copies of this). Reading the error here also marks it retrieved, so asyncio does not
    report it again.

    Each message is logged after ``subject`` and a colon. ``cancelled`` and ``failed`` are logged
    at ``level``, ``finished`` at WARNING, after ``finished_subject`` of the task's result where
    that is given, since the result can name a different subject. A
    ``None`` logs nothing for that ending. ``failed`` has no default: ``None`` is only for a task
    that logs its own failure, so no caller drops one by leaving it out. A failure carries its traceback, or with ``redact`` only its
    :func:`~messagefoundry.redaction.safe_exc` text, for an error whose message may hold content."""
    if task.cancelled():
        logger.log(level, "%s: %s", subject, cancelled)
        return
    error = task.exception()
    if error is None:
        if finished is not None:
            named = subject if finished_subject is None else finished_subject(task.result())
            logger.warning("%s: %s", named, finished)
    elif failed is not None:
        if redact:
            logger.log(level, "%s: %s: %s", subject, failed, safe_exc(error))
        else:
            logger.log(level, "%s: %s", subject, failed, exc_info=error)


def _log_orphaned_write(task: asyncio.Future[Any], approval_id: str) -> None:
    """:func:`log_orphaned` for a shielded outcome write, the default of
    :meth:`ApprovalGate._shielded`."""
    error = None if task.cancelled() else task.exception()
    if isinstance(error, ApprovalError) and error.status in (409, 503):
        # A refusal the gate raises on purpose. A 409, such as a resolve that lost the race to
        # another operator, is no fault: the row's status says what won. The only 503 a
        # shielded unit raises comes from _store_fault, which logged it at ERROR and paged, so a
        # second ERROR here would report one fault twice (BACKLOG #3157 item 7).
        log.warning(
            "approval %s: a shielded outcome write was refused after its caller was cancelled "
            "(%d): %s",
            approval_id,
            error.status,
            error.detail,
        )
        return
    log_orphaned(
        task,
        f"approval {approval_id}",
        cancelled="a shielded outcome write was cancelled",
        failed="a shielded outcome write failed after its caller was cancelled",
    )


async def _outlive_caller[T](task: asyncio.Future[T], label: str, *, entry: int | None = None) -> T:
    """Await ``task`` so that cancelling the CALLER does not cancel it.

    Not ``asyncio.shield``. When a shield's caller is cancelled and the task later raises, the shield
    reports the error itself through the loop's exception handler ("exception in shielded future").
    The gate logs that error too, so one failure was logged twice (BACKLOG #2087). ``asyncio.wait``
    never cancels what it waits on and reports nothing, so the gate's own log line is the only one.

    A cancellation of the caller reaches it as ``CancelledError``, and so does a cancellation of
    ``task`` while the caller is cancelling too. ``task`` cancelled while the caller is NOT
    cancelling raises :class:`OperationInterrupted` with ``label``, chaining the task's
    ``CancelledError``: a bare one would reach a caller nobody cancelled (BACKLOG #5903). The rule
    is :func:`_caller_cancelling`'s, against ``entry``: the caller's ``cancelling()`` count when it
    entered the operation, which :meth:`ApprovalGate.approve` takes once and passes to its own
    reads, the claim and its shielded writes, and which defaults to the count on entry here. A
    helper that calls this without ``entry``, such as
    :meth:`~messagefoundry.api.outlive.OutlivingOperations.run` inside an executor, reads its own
    count when it starts."""
    if entry is None:
        entry = _cancel_count()
    await asyncio.wait((task,))
    try:
        return task.result()
    except asyncio.CancelledError as exc:
        if not _caller_cancelling(entry):
            raise OperationInterrupted(label) from exc
        raise


def _cancel_count() -> int:
    """The current task's ``cancelling()`` count; 0 with no current task."""
    caller = asyncio.current_task()
    return 0 if caller is None else caller.cancelling()


def _caller_cancelling(entry: int) -> bool:
    """Whether the caller counts as cancelling, given ``entry``, its ``cancelling()`` count when it
    entered the operation (BACKLOG #5903). A caller already cancelling on entry keeps its
    ``CancelledError`` everywhere, and so does one cancelled since. Only a cancel that arose after
    entry and that the caller did not send reads as not cancelling, and becomes
    :class:`OperationInterrupted`. A missing current task counts 0."""
    return entry > 0 or _cancel_count() > entry


#: How an operator recovers a release row left 'executing' by a cut write (BACKLOG #5903). At least
#: the gate's interrupted answers that name a stranded row use it. It names the owner kinds the
#: interrupt route judges, as :meth:`ApprovalGate.interrupt_stranded` states them; the executing
#: listing gives the verdict for each row.
_STRANDED_RECOVERY = (
    "GET /approvals/executing on the engine API lists it with its claim owner and an interrupt "
    "verdict. A restart of the engine that claimed it moves it to interrupted, with no "
    "attestation, when that engine comes back under the same claim owner. Otherwise interrupt it "
    "through the engine API's interrupt route. A cluster node's claim (node:<id>) is allowed once "
    "that node's heartbeat has lapsed, as an unpinned node's old id has after it restarts. Any other owner, an engine shard "
    "or a plain engine among them, needs attest_owner_stopped, which you give only once you have "
    "checked that no engine process under that owner's name is running"
)


@dataclass(frozen=True)
class _Operation:
    key: str
    label: str  # human description, surfaced in the pending list + audit
    execute: Executor
    #: The permission the operation's own endpoint demands of the requester. Re-checked at release.
    permission: Permission
    #: Optional scope predicate over the captured params, re-checked at release beside ``permission``.
    in_scope: ScopeCheck | None = None
    #: The executor refuses params whose ``requester`` is not a non-empty string (vault BACKLOG
    #: #3217), so :meth:`ApprovalGate._release_blocked` predicts that refusal before the claim.
    requires_requester: bool = False
    #: The executor binds its release to the config digest in params ``fingerprint``, and refuses
    #: every config when there is no usable one (:func:`held_fingerprint`; vault BACKLOG #3192), so
    #: :meth:`ApprovalGate._release_blocked` predicts that refusal before the claim too.
    requires_fingerprint: bool = False
    #: Awaited after the requester's standing check and before the approver read and the claim
    #: (:data:`BeforeClaim`).
    before_claim: BeforeClaim | None = None


class OperationInterrupted(Exception):
    """An outliving operation was cancelled while its caller was NOT (BACKLOG #5903).

    :func:`_outlive_caller` raises it in place of the awaited task's ``CancelledError``, which would
    reach a request as a cancellation nobody asked for, past every exception handler. Its users
    include at least :meth:`~messagefoundry.api.outlive.OutlivingOperations.run` and the approval
    gate's shielded writes and claim. :meth:`ApprovalGate.approve` also raises it itself when the
    release's executor raises ``CancelledError`` while the approve is not cancelling. In the gate,
    "not cancelling" is :func:`_caller_cancelling`'s rule, read against the cancel count the
    approve took on entry and passed to its own reads: a caller already cancelling on entry keeps
    its ``CancelledError`` there, and only a cancel it did not send becomes this. A helper that
    takes no ``entry``, such as ``OutlivingOperations.run``, reads its own count when it starts.
    At least the
    shutdown drain cancels an operation that way
    (:meth:`~messagefoundry.api.outlive.OutlivingOperations.drain`). The operation may have run
    none, some or all of its effects, so the approval gate records a release that raised it as
    ``interrupted``, never ``failed``. Deliberately not an ``HTTPException``: the ``/ui`` routes
    render an ``HTTPException`` 503 as a refusal where nothing ran, which this is not. The app's
    own handler answers it (``_operation_interrupted`` in ``api/app.py``), with the web console's
    page for a ``/ui`` path when the console is mounted, and JSON otherwise. A route that catches
    it first answers it its own way.

    Only :meth:`ApprovalGate.approve` sets the two release marks, on one that leaves a release
    after its claim landed: ``released`` while the release's executor may not have finished, and
    ``record_cut`` once the executor had returned or raised and only a record write was cut. In
    :attr:`operator_detail`, at least the release sentence and the stranded-row recovery that
    follows it depend on them. The label itself is not
    limited to a release: every label the gate's shielded writes use carries the approval id."""

    def __init__(self, label: str) -> None:
        super().__init__(f"{label} was interrupted before it answered, and its outcome is unknown")
        self.label = label
        self.released = False
        self.record_cut = False

    @property
    def operator_detail(self) -> str:
        """The text an operator is answered with: the label and fixed text. A label names the
        operation, and the gate's labels also carry an approval id. Not "retry": the operation may
        have landed."""
        detail = f"{self}. Check the audit log and the state it changes before running it again."
        if self.record_cut:
            detail += (
                " It ran as an approval's release, and the release's operation had finished, "
                "successfully or not, before this record write was cut. Read the audit log for "
                "what it did before approving it or requesting it again."
            )
        elif self.released:
            detail += (
                " It ran as an approval's release: read that approval's state before approving it "
                "or requesting the operation again, and resolve it if it reads interrupted."
            )
        if self.record_cut or self.released:
            detail += (
                f" If the approval still reads executing, it is stranded: {_STRANDED_RECOVERY}."
            )
        return detail


class ApprovalError(Exception):
    """A pending-approval decision could not be made. ``status`` is the HTTP code the API should map
    to — at least 404 unknown, 409 already-decided/expired/unapprovable, 403 self-approval, and 503
    when the store refuses a write the decision needs before anything runs: the release row, the
    claim, a rejection or a resolution (vault BACKLOG #2255). A 503 also answers a store read the
    queue or a decision needs (BACKLOG #3157 item 1)."""

    def __init__(self, status: int, detail: str, *, headers: dict[str, str] | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        #: Response headers the API should send with the refusal, such as ``Retry-After``.
        self.headers = headers


class _SealRefusal(ApprovalError):
    """The 409 :meth:`ApprovalGate._load` raises for a request that fails its seal. ``found`` is
    the row it read, unchecked, so :meth:`ApprovalGate.reject` can take the seal-failed path
    (BACKLOG #3638). Nothing acts on its values."""

    def __init__(self, found: Any) -> None:
        super().__init__(409, _SEAL_REFUSAL)
        self.found = found


class ApprovalGate:
    """Holds the registry of approvable operations and the hold/approve/reject mechanics. One instance
    per app; created with the live store + the resolved ``[approvals]`` settings."""

    def __init__(
        self,
        store: Store,
        settings: ApprovalsSettings,
        *,
        resolve_identity: IdentityResolver | None = None,
        alert_sink: AlertSink | None = None,
        clock: Callable[[], float] = time.time,
        claim_owner: str | Callable[[], str | None] = DEFAULT_CLAIM_OWNER,
        node_liveness: NodeLiveness | None = None,
    ) -> None:
        self._store = store
        self._settings = settings
        # Written on every claim, and read back by reconcile_after_restart (BACKLOG #1562). It must
        # be the same across a restart of this engine process and differ between processes that
        # share the store; the API wiring passes Engine.instance_identity. A callable is read on
        # use and fixed once it names an owner, so an app built before its engine has loaded a
        # graph for an engine shard still claims under that engine shard's name. While it answers
        # None, the identity is not known yet: the read gives DEFAULT_CLAIM_OWNER and fixes
        # nothing (BACKLOG #3252), unless a claim is written under it, which fixes it
        # (_owner_for_claim). Either way the owner never changes once a claim carries it.
        self._claim_owner_source = claim_owner
        self._claim_owner_value = claim_owner if isinstance(claim_owner, str) else None
        # Read by interrupt_stranded on a release a cluster node claimed (BACKLOG #1562). With none,
        # every such release reads owner_heartbeat_unavailable and is refused.
        self._node_liveness = node_liveness
        # The releases this gate is running, from before the claim until the outcome write ends:
        # interrupt_stranded refuses each, because this process records that outcome itself.
        self._releasing: Counter[str] = Counter()
        self._ops: dict[str, _Operation] = {}
        # Wall-clock seconds, injectable so a test can drive the expiry ceiling and the dwell floor.
        self._clock = clock
        # Set when the restart reconcile was put off because the owner was not known yet
        # (BACKLOG #3252); _catch_up_reconcile runs it once the owner is known, over the rows
        # claimed before this gate was built, so it never takes this life's claims for leftovers.
        # The lock keeps two lists from running it at once.
        self._reconcile_owed = False
        self._born = clock()
        self._owner_lock = asyncio.Lock()
        # With no resolver the requester's permissions cannot be re-read, so approve() refuses every
        # release (fail closed) rather than executing on authority it could not check.
        self._resolve_identity = resolve_identity
        self._alert_sink: AlertSink = alert_sink if alert_sink is not None else LoggingAlertSink()
        # Writes started by _shielded, at least the outcome and request writes (vault BACKLOG
        # #3193), mapped to their approval id. Held here because a
        # caller that was cancelled no longer holds one, and the event loop keeps only a weak
        # reference to a running task. Per gate rather than per module (BACKLOG #2087), so drain()
        # sees only this gate's writes and no set outlives the loop its tasks ran on.
        self._inflight: dict[asyncio.Future[Any], str] = {}
        # When each failing request is reported again (BACKLOG #2592).
        self._seal_failures_reported = SealFailureThrottle()
        # When each request whose seal Vault transit cannot verify is reported again (ADR 0217).
        self._seal_unverifiable_reported = SealFailureThrottle()
        # When each request a Vault transit Outage left unchecked is audited again (ADR 0217).
        self._seal_outage_reported = SealFailureThrottle()
        # When the queue warns again about a request whose params are unreadable (BACKLOG #3252).
        self._unreadable_params_reported = SealFailureThrottle()
        # When a failed store read of each kind is logged again (BACKLOG #3157): the queue page
        # reads the store on every load, so an outage would otherwise log a traceback per load.
        self._read_faults_reported = SealFailureThrottle()
        with _GATES_LOCK:
            _GATES.add(self)

    async def _shielded[T](
        self,
        coro: Coroutine[Any, Any, T],
        approval_id: str,
        *,
        orphaned: Callable[[asyncio.Future[Any], str], None] = _log_orphaned_write,
        on_done: Callable[[], None] | None = None,
        entry: int | None = None,
    ) -> T:
        """Await ``coro`` so that cancelling the CALLER does not cancel it (BACKLOG #1562).

        A cancellation delivered while this awaits reaches the caller at once, and the write finishes
        on its own. Once the caller is gone nothing would read the write's error, so ``orphaned``
        reads it when the write ends, and logs it once, with the approval id. :meth:`drain` waits
        for a write still running at shutdown. ``on_done`` runs when the write ends, however it
        ends, even when the caller has gone. A write cancelled while the caller is not raises
        :class:`OperationInterrupted`, and ``orphaned`` logs it then (BACKLOG #5903). ``entry`` is
        the caller's cancel count on entry to its operation (:func:`_outlive_caller`)."""
        task = asyncio.ensure_future(coro)
        self._inflight[task] = approval_id
        task.add_done_callback(self._forget)
        if on_done is not None:
            task.add_done_callback(lambda _t: on_done())
        try:
            return await _outlive_caller(task, f"a write for approval {approval_id}", entry=entry)
        except asyncio.CancelledError:
            task.add_done_callback(lambda t: orphaned(t, approval_id))
            raise
        except OperationInterrupted:
            # The write was cancelled under a caller that was not (BACKLOG #5903). It has ended, so
            # ``orphaned`` logs it now, as it would have for a cancelled caller. One the write
            # raised itself is the caller's to answer, and is not a cancelled write.
            if task.cancelled():
                orphaned(task, approval_id)
            raise

    def _forget(self, task: asyncio.Future[Any]) -> None:
        self._inflight.pop(task, None)

    def _release_done(self, approval_id: str) -> None:
        """One release of ``approval_id`` in this gate stopped running. Counted, so a second
        approve of the same request, which loses the claim, cannot untrack the one that won."""
        self._releasing[approval_id] -= 1
        if self._releasing[approval_id] <= 0:
            del self._releasing[approval_id]

    @property
    def claim_owner(self) -> str:
        """The claim owner this gate writes and reconciles under (BACKLOG #1562).

        :data:`DEFAULT_CLAIM_OWNER` while the source cannot name one yet, unfixed, so embedded
        engine shards whose app started before their graph do not all fix that one name and share
        it (BACKLOG #3252)."""
        if self._claim_owner_value is None:
            source = self._claim_owner_source
            found = source if isinstance(source, str) else source()
            if found is None:
                return DEFAULT_CLAIM_OWNER
            self._claim_owner_value = found
        return self._claim_owner_value

    def _owner_for_claim(self) -> str:
        """:attr:`claim_owner`, fixed from now on, for a claim about to be written under it. A
        claim written under the default must be reconciled under the default too, so the owner
        cannot move after it, even if the identity becomes known later."""
        owner = self.claim_owner
        self._claim_owner_value = owner
        return owner

    async def _catch_up_reconcile(self) -> None:
        """Run the restart reconcile that :meth:`reconcile_after_restart` put off, once the
        owner is known (BACKLOG #3252).

        An embedded app can start before its engine holds its graph, when the owner is not known.
        This runs on each queue list until it completes, so the engine shard's leftover rows
        surface as ``interrupted`` once its name is known, or once a claim fixes the default. It
        moves only rows claimed before this gate was built, so a claim this process made since is
        never taken for a leftover. A failure or a cancel leaves it owed for the next list; a
        failure is logged."""
        if not self._reconcile_owed:
            return
        owner = self.claim_owner  # fixed by this read once the source can name it
        if self._claim_owner_value is None:
            return  # still not known
        async with self._owner_lock:
            if not self._reconcile_owed:
                return
            try:
                await self._reconcile(owner, claimed_before=self._born)
            except Exception:  # noqa: BLE001 - a failed reconcile fails nothing else
                log.exception(
                    "approval gate: the reconcile put off until the claim owner was known "
                    "failed; the next queue read tries again"
                )
                return
            self._reconcile_owed = False

    async def drain(self, timeout: float = DRAIN_TIMEOUT_SECONDS) -> list[str]:
        """Wait up to ``timeout`` seconds for the gate's writes still running (BACKLOG #2087): every
        write :meth:`_shielded` started, at least the outcome writes and the request writes (vault
        BACKLOG #3193).

        The managed lifespan calls this before ``engine.stop()`` closes the store. A write whose
        caller was cancelled, such as by a request timeout, then lands instead of meeting a closed
        store. Returns the approval ids of any writes still running at the deadline, and logs them
        at ERROR. Nothing is cancelled: a write that outlives the drain meets the closing store, and
        its own failure is logged. ``create_app(engine=...)`` gives its app a lifespan that calls
        this at shutdown; a caller that passes its own lifespan calls it itself, before it stops
        the engine.

        It re-reads the set until it is empty, so a write started while it waits is drained too."""
        deadline = asyncio.get_running_loop().time() + timeout
        stuck: list[str] = []
        while self._inflight:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                stuck = sorted(self._inflight.values())
                break
            _done, still = await asyncio.wait(list(self._inflight), timeout=remaining)
            if still:
                stuck = sorted(self._inflight[t] for t in still)
                break
        if stuck:
            log.error(
                "approvals: %d request or outcome write(s) still running after %.1fs at "
                "shutdown, so they may "
                "fail when the store closes; approval ids: %s",
                len(stuck),
                timeout,
                ", ".join(stuck),
            )
        return stuck

    async def reconcile_after_restart(self) -> RestartReconciliation:
        """Move this process's leftover ``executing`` rows to ``interrupted`` (BACKLOG #1562).

        Call it at startup, before the API serves approvals. It never moves a release a gate in
        this process is running (:data:`_GATES`). While the owner is not known yet it moves
        nothing and puts the work off to :meth:`_catch_up_reconcile`, which runs it once the owner
        is known and over older claims only (BACKLOG #3252). A
        row this process claimed in its previous life and never settled is a release whose outcome
        the gate never recorded. At least three things leave one: the process died mid-run, both of
        :meth:`_settle`'s writes failed (the operation ran), or a claim committed but its reply was
        lost (nothing ran). The audit trail may say which; the status does not, so each such row
        moves to ``interrupted`` with an ``approval.interrupted`` audit row in the SAME write
        (vault BACKLOG #2255), whose ``reason`` is ``engine_restart``. The move keeps the row's
        ``decided_at``, the claim time. Nothing re-runs: an operator records what happened through
        :meth:`resolve_interrupted`, exactly as for a release cut off by a cancel. A second app's
        call in the same process also moves such a row of THIS life that no gate runs, with the
        same ``engine_restart`` reason, though nothing restarted.

        **Only this process's rows.** Engine shards and cluster nodes share one store, so an
        ``executing`` row may be a sibling's release still running. A row moves only when its
        ``claim_owner`` is this gate's. Any other row is left alone and logged at WARNING, with its
        owner and claim time. If that owner never comes back, the row stays ``executing``: the
        gate cannot tell a dead owner from a slow one, so it does not guess on a timer. An operator
        can move it through :meth:`interrupt_stranded`, which judges the owner first.

        **A row with no owner is treated as this process's.** Only a claim made before the
        ``claim_owner`` column existed has none. Nothing was deployed then (CLAUDE.md section 0),
        so such a row can only be left over from a development store.

        A move that fails is logged and skipped. Writing the status
        alone would leave an ``interrupted`` row with no audit row saying why. A failed read of this
        process's rows raises, for the caller to log. A failed read of other owners' rows is logged,
        and the moves stand."""
        me = self.claim_owner
        if self._claim_owner_value is None:
            # Not known yet. Sweeping under the default now would move rows of a sibling that
            # fixed the default, and miss this engine shard's own (BACKLOG #3252).
            self._reconcile_owed = True
            log.info(
                "approval gate: the claim owner is not known yet, so the restart reconcile waits "
                "until it is"
            )
            return RestartReconciliation((), (), ())
        return await self._reconcile(me, claimed_before=None)

    async def _reconcile(self, me: str, *, claimed_before: float | None) -> RestartReconciliation:
        """The body of :meth:`reconcile_after_restart` under owner ``me``. With
        ``claimed_before``, a row claimed at or after that time is left alone: it is this life's."""
        interrupted: list[str] = []
        unsettled: list[str] = []
        # Filtered in SQL, so other owners' stranded rows cannot push ours past the read's cap.
        # A row that fails its seal is reported and left as it is: the store would refuse the move
        # anyway, and nothing re-seals it (BACKLOG #2592).
        for row in await self._verified_rows(
            await self._store.list_executing_approvals(claim_owner=me)
        ):
            if _releasing_in_process(row.id):
                continue  # live in this process (_GATES), so not a leftover
            if claimed_before is not None and (row.decided_at or 0.0) >= claimed_before:
                continue  # claimed by this process since it started, so not a leftover
            approval_id = row.id
            detail = _audit_detail(_stranded_fields(row, "engine_restart"))
            try:
                # Guarded on 'executing' and written back with the releasing approver, as the
                # resolve path does: the column says who released the request. ``decided_at``
                # keeps the claim time; the audit row's own time says when this ran.
                moved = await self._store.decide_pending_approval(
                    approval_id,
                    status="interrupted",
                    approver=row.approver,
                    decided_at=_claim_time(row, self._clock),
                    from_status="executing",
                    audit=AuditAppend("approval.interrupted", actor="system", detail=detail),
                )
            except RowSealError:
                # Changed outside the store between the read and the move. Nothing re-seals it,
                # so no later start can move it either (BACKLOG #2592).
                await self._approval_seal_failed(approval_id)
                continue
            except Exception:  # noqa: BLE001 - every store backend raises its own type
                log.exception(
                    "approval %s: could not mark this process's leftover 'executing' release "
                    "interrupted",
                    approval_id,
                )
                unsettled.append(approval_id)
                continue
            if moved:
                interrupted.append(approval_id)
            else:
                log.info(
                    "approval %s: settled by another caller between the read and the move",
                    approval_id,
                )
        # Logged before the sibling read, so a failure there cannot hide the rows already moved.
        if interrupted:
            log.warning(
                "approvals: %d release(s) this process claimed before it restarted never recorded "
                "an outcome, so they are now 'interrupted'. Check each operation's effects and "
                "record them through POST /approvals/{id}/resolve; approval ids: %s",
                len(interrupted),
                ", ".join(interrupted),
            )
        foreign: list[str] = []
        # Only logged, never acted on, so this read needs no seal check. Its values are scrubbed,
        # since an unchecked row may carry anything. Filtered in SQL to other owners' rows, so
        # rows of ours that stayed 'executing' cannot fill the cap and hide a sibling's.
        try:
            others = await self._store.list_executing_approvals(not_claimed_by=me)
        except _READ_DEFECTS:
            raise  # a defect, not an outage, as _read treats it
        except Exception:  # noqa: BLE001 - every store backend raises its own type
            # The moves above stand; only the report of other owners' rows is lost.
            log.exception(
                "approvals: reading other claim owners' 'executing' releases failed, so they are "
                "not reported at this start"
            )
            others = []
        for other in others:
            foreign.append(str(other["id"]))
            log.warning(
                "approval %s: still 'executing' under claim owner %s since %s. This process is "
                "%s, so it leaves the row alone. It moves to 'interrupted' when an engine with "
                "that owner starts, which an unpinned cluster node never does, or when an "
                "operator interrupts it through POST /approvals/{id}/interrupt once its owner "
                "reads as stopped (GET /approvals/executing)",
                scrub_log_argument(str(other["id"])),
                scrub_log_argument(str(other["claim_owner"])),
                scrub_log_argument(str(other["decided_at"])),
                me,
            )
        return RestartReconciliation(tuple(interrupted), tuple(unsettled), tuple(foreign))

    def register(
        self,
        key: str,
        label: str,
        execute: Executor,
        *,
        permission: Permission,
        in_scope: ScopeCheck | None = None,
        requires_requester: bool = False,
        requires_fingerprint: bool = False,
        before_claim: BeforeClaim | None = None,
    ) -> None:
        """Register an approvable operation. ``permission`` is REQUIRED, so no operation can become
        approvable without naming the authority its requester must still hold at release.
        ``requires_requester`` declares that ``execute`` refuses params whose ``requester`` is not a
        non-empty string, so the gate refuses such a request before it claims it and the queue
        marks it ``params_no_requester``. ``requires_fingerprint`` declares the same of
        :func:`held_fingerprint`, marked ``params_no_fingerprint``. ``before_claim`` is a node-state
        refusal approve() asks before its approver read and its claim (:data:`BeforeClaim`), with
        at least that store read between it and the claim; the queue does not
        predict it."""
        self._ops[key] = _Operation(
            key=key,
            label=label,
            execute=execute,
            permission=permission,
            in_scope=in_scope,
            requires_requester=requires_requester,
            requires_fingerprint=requires_fingerprint,
            before_claim=before_claim,
        )

    @property
    def settings(self) -> ApprovalsSettings:
        """A copy of the ``[approvals]`` this gate was built with. ``GET /security/posture`` names a
        loosened dwell or expiry from it (BACKLOG #2489), and a held list that leaves out a default
        operation or holds none (vault BACKLOG #3123). A copy, so a reader cannot change what the
        gate enforces. A request already pending keeps the deadline stamped when it was made."""
        return self._settings.model_copy(deep=True)

    def gates(self, operation: str) -> bool:
        """Whether :meth:`guard` would hold ``operation`` now. A route reads it to capture params
        that cost a read, such as a reload's config digest, only for a request that will be held."""
        return self._settings.enabled and operation in self._settings.operations

    async def guard(
        self,
        operation: str,
        params: Mapping[str, Any],
        *,
        requester: str,
        requester_user_id: str,
        client: str | None = None,
    ) -> str | None:
        """Call at the start of a gated endpoint, **after** the requester's own permission/scope checks
        pass. If dual-control is active for ``operation``, persist a pending request, audit
        ``approval.requested``, and return its **id** (the endpoint should respond 202). Otherwise
        return ``None`` — the endpoint executes inline exactly as before.

        ``requester_user_id`` is the requester's immutable ``users.id`` and is what
        :meth:`approve` compares; ``requester`` is the display/audit label (BACKLOG #1540).

        **A repeat files nothing (vault BACKLOG #2445).** When the same requester already has an
        OPEN request for this operation with identical captured params, that request's id is
        returned, so the endpoint answers the same 202. An ``approval.request_repeated`` row names
        the requester and the request they were pointed at. Two such calls racing land on one
        request: the store makes the check and the insert one serialized step.

        **A repeat that reaches here has already paid its step-up.** The JSON purge and reload
        routes take a single-use proof bound to their action (vault BACKLOG #2625). They can call
        :meth:`rejoin` BEFORE the proof is demanded, so a repeat that rejoins there needs no proof
        and never gets this far. A repeat still arrives here with a spent proof in at least these
        cases. The routes skip the rejoin when the session window has lapsed, and for a purge that
        would now be refused. The console's purge and reload demand a proof on every request. A
        repeat can also race the first request's commit. The purge core calls :meth:`rejoin` before
        this on every request, and it joins only a renamed requester's repeat, so an exact repeat
        still reaches here (BACKLOG #3740 item 9).

        **A different requester gets their own request.** The requester of record is the person
        whose authority :meth:`approve` re-checks (ASVS 8.3.2), and the executors attribute their
        rows to the name captured in the params. Folding a second person into the first one's
        request would let their ask ride on someone else's standing, and point their 202 at a
        request they do not own and could release as its checker. An approver sees both requests,
        each with its own requester. All three gated operations capture the requester in their
        params (the purge since vault BACKLOG #3217), so the params would differ anyway.

        Every approver sees ``params`` in the queue; :class:`~messagefoundry.api.models.PendingApprovalInfo`
        states what they may carry (BACKLOG #2458).

        **The write outlives its caller, and a failed one is read back (vault BACKLOG #3193).** A
        cancel, such as the request timeout, reaches the caller at once while the write finishes on
        its own, as the claim in :meth:`approve` does, and :meth:`drain` waits for it at shutdown. A
        write that reports an error is read back by its id, because a COMMIT can land with its reply
        lost: :meth:`_file_request` says what each answer means."""
        if not self.gates(operation):
            return None
        # Enforce the write half of the invariant here, matching `create_upload`'s guard on
        # `uploader_id`: a row persisted without an owner id is unapprovable, and refusing it at the
        # write boundary turns that into a caller bug instead of a request nobody can ever release.
        if not requester_user_id:
            raise ValueError(
                "requester_user_id is required (a request with no owner id is unapprovable)"
            )
        approval_id = uuid4().hex
        return await self._shielded(
            self._file_request(
                approval_id,
                operation=operation,
                params=json.dumps(dict(params), sort_keys=True),
                requester=requester,
                requester_user_id=requester_user_id,
                client=client,
            ),
            approval_id,
            # Vault BACKLOG #3193: _file_request logs and pages its own failures, so a failure is
            # only read. What only this can say is that the request was held after the caller
            # stopped waiting, so this call got no 202. For a repeat the held request is the
            # older one it joined, whose own 202 may have reached the requester.
            orphaned=lambda task, aid: log_orphaned(
                task,
                f"approval {aid}",
                cancelled="a request write was cancelled",
                failed=None,  # _file_request logged and paged it
                # Keyed on the request it holds, which for a repeat is the older one it joined.
                finished_subject=lambda held: f"approval {held}",
                finished="a request was filed or joined after its caller was cancelled, so that "
                "call got no 202. A repeat by the same requester joins this request",
            ),
        )

    async def _file_request(
        self,
        approval_id: str,
        *,
        operation: str,
        params: str,
        requester: str,
        requester_user_id: str,
        client: str | None,
    ) -> str:
        """The write :meth:`guard` makes, and what it does when that write reports an error.

        A repeat's failure is raised as it is: the request it named stays held, so a retry joins
        that request again, and only its ``approval.request_repeated`` row may be lost. A new
        request's failure is read back by ``approval_id``, which nothing else can have used:

        * **held**, with its seal intact: the COMMIT landed and only its reply was lost. The request
          and its ``approval.requested`` row are one write, so both are in the store. The id is
          returned and a WARNING is logged. Answering an error here is what used to let a retry
          the repeat rule misses file a second releasable copy. It still pages, for the reason
          below.
        * **absent**: the write most likely rolled back, so nothing is held. It is raised, logged at
          ERROR and paged, since the store refused a write.
        * **unknown**, because the read failed or the row failed its seal: it is raised, logged at
          ERROR and paged, as it was before the read-back existed.

        The off-box tee runs only after a commit the store saw succeed, so a held request's
        ``approval.requested`` row reaches the local audit log and not the off-box copy."""
        now = self._clock()
        expires_at = (
            None if self._settings.expiry_hours == 0 else now + self._settings.expiry_hours * 3600.0
        )
        detail = json.dumps({"approval_id": approval_id, "operation": operation})
        repeat_of: list[str] = []

        def _repeat(existing: str) -> AuditAppend:
            repeat_of.append(existing)
            return AuditAppend(
                "approval.request_repeated",
                actor=requester,
                detail=json.dumps({"approval_id": existing, "operation": operation}),
                client=client,  # ADR 0150: the requester's own address
            )

        try:
            # vault BACKLOG #2255: the request and its approval.requested row are one write, so no
            # releasable request exists without the row that says who asked for it.
            held = await self._store.create_pending_approval(
                approval_id=approval_id,
                operation=operation,
                params=params,
                requester=requester,
                requester_user_id=requester_user_id,
                requested_at=now,
                expires_at=expires_at,
                audit=AuditAppend(
                    "approval.requested",
                    actor=requester,
                    detail=detail,
                    client=client,  # ADR 0150: the requester's own address
                ),
                on_repeat=_repeat,
            )
        except Exception:  # noqa: BLE001 - every store backend raises its own type
            # The docstring says what each outcome means. Logged and paged where raised, since
            # the error alone reaches only this caller. A repeat's lost row is keyed on the
            # request it named, which stays held.
            if repeat_of:
                lost_id, action = repeat_of[-1], "approval.request_repeated"
                state = "The request it named is still held under this id"
            else:
                lost_id, action = approval_id, "approval.requested"
                landed = await self._read_back_request(approval_id)
                if isinstance(landed, ApprovalRow):
                    log.warning(
                        "approval %s: the write that filed this %s request by %s reported an "
                        "error, and reading it back found it held, with its approval.requested "
                        "row in the same write; answering with its id. The row's off-box copy "
                        "was not written",
                        approval_id,
                        operation,
                        scrub_log_argument(requester),  # CodeQL py/log-injection
                        exc_info=True,
                    )
                    # Still paged: the store tees off-box only after a commit it saw succeed, so
                    # the forwarded audit stream lacks this row and nothing else reports the gap.
                    # The row itself is stored, so the page says only the copy is missing (vault
                    # BACKLOG #3193 N1).
                    self._alert_offbox_copy_missing(approval_id, "approval.requested")
                    return approval_id
                state = {
                    "absent": "Reading it back found no such request, so most likely nothing is held",
                    "unsealed": "It is held but failed its integrity check, so it can never be "
                    "released",
                    "unknown": "It could not be read back, so it may be held with that row or not "
                    "at all",
                }[landed]
            log.exception(
                "approval %s: the write carrying its %s audit row failed. %s. Lost detail: "
                "actor=%s operation=%s",
                lost_id,
                action,
                state,
                scrub_log_argument(requester),  # CodeQL py/log-injection; see scrub_log_argument
                operation,
            )
            self._alert_lost_audit(lost_id, action)
            raise
        if held != approval_id:
            log.info(
                "approval %s: a repeat %s request by %s joined it; nothing new is held",
                held,
                operation,
                scrub_log_argument(requester),
            )
        return held

    async def _read_back_request(
        self, approval_id: str
    ) -> ApprovalRow | Literal["absent", "unsealed", "unknown"]:
        """The approval row a write that reported an error left in the store, its seal checked
        (vault BACKLOG #3193): a request's, or an outcome's in :meth:`_settle`. ``unsealed`` when
        it is there but fails its seal, which :meth:`_verified` reports: such a row can never be
        released, so a retry cannot make a second releasable copy of it. ``unknown`` when the read
        fails, logged here."""
        try:
            found = await self._store.get_pending_approval(approval_id)
            if found is None:
                return "absent"
            # Inside the try: a row the checker cannot even parse must still end in the caller's
            # ERROR line and page, not escape them.
            row = await self._verified(found)
            return "unsealed" if row is None else row
        except Exception:  # noqa: BLE001 - every store backend raises its own type
            log.exception(
                "approval %s: reading back its row after a write failed failed too", approval_id
            )
            return "unknown"

    async def rejoin(
        self,
        operation: str,
        params: Mapping[str, Any],
        *,
        requester: str,
        requester_user_id: str,
        client: str | None = None,
        requester_name: Literal["same", "any", "renamed"] = "same",
    ) -> str | None:
        """Point a repeat at the requester's OPEN request, filing nothing (vault BACKLOG #2625).

        Returns the id of the open request this repeat matches, after writing the same
        ``approval.request_repeated`` row :meth:`guard` writes, or ``None`` when there is no such
        request, or dual control does not gate ``operation``. ``None`` means the caller goes on to
        :meth:`guard`, after its step-up proof where it takes one. With ``requester_name="same"``
        the match is :meth:`guard`'s: same operation, same captured params, same
        ``requester_user_id``, pending and unexpired, oldest first. ``requester_name`` changes it,
        as below.

        It exists so a ``proof_in_route`` route (vault BACKLOG #2625) can answer a repeat BEFORE it
        demands an action-bound proof. The purge core also calls it past the proof, with
        ``requester_name="renamed"``, before :meth:`guard` (BACKLOG #3740 item 9). Returning an id
        here never runs anything and never holds anything new, so a caller who already has an open
        request needs no new proof to be told its id again. Its permissions, pacing, MFA and the
        rest of its gate still apply. A first request still needs the proof, because this finds
        nothing for it.

        **The read and the audit row are two steps, not one.** A request approved, rejected or
        expired between them is still named in the 202. Nothing new runs or is held because of it.
        The read also covers only the newest :data:`REJOIN_SCAN_LIMIT` open requests; past that, the
        repeat needs a proof, and :meth:`guard` then joins it. The row's write outlives a cancelled
        caller, as :meth:`guard`'s does, and :meth:`drain` waits for it.

        **``requester_name`` decides whether the ``requester`` display name must match** (BACKLOG
        #3740 item 9). An operation whose params carry that name, as the executors need, would
        otherwise give a renamed requester a second request for the same action, because
        :meth:`guard` matches the params text. ``"any"`` also matches a request whose params differ
        only in that name; ``"renamed"`` matches only such a request, and answers ``None`` when an
        exact match is open, so an exact repeat keeps :meth:`guard`'s serialized step. The match is
        still keyed on ``requester_user_id``, so a new holder of a freed name never joins the old
        holder's request, and only a request whose params name a requester counts. The rest is
        compared as canonical JSON text, as :meth:`guard` compares it. A match is renamed only when
        its ``requester`` differs from the one given, and an exact match wins over a renamed one.
        Any other ``requester_name`` raises :class:`ValueError`. The joined request keeps the name
        it was filed under, which is what the approver sees and what its executor records. A caller
        that runs this before :meth:`guard` files nothing under an earlier name: a request settled
        before this read is not found, and :meth:`guard` then files one under the current name. One
        settled after this read is still named, as above. Past the scan limit a renamed repeat is
        not found here, and :meth:`guard` files a second request."""
        # Fail closed: only these values are understood, so a typo never widens the match.
        if requester_name not in ("same", "any", "renamed"):
            raise ValueError(f"requester_name must be same, any or renamed, not {requester_name!r}")
        if not self.gates(operation) or not requester_user_id:
            return None

        def _canonical(p: Mapping[str, Any], *, unnamed: bool = False) -> str:
            kept = {k: v for k, v in p.items() if not (unnamed and k == "requester")}
            return json.dumps(kept, sort_keys=True)

        wanted = _canonical(params)
        wanted_unnamed = _canonical(params, unnamed=True)
        given_name = params.get("requester")

        def _kind(raw: Any) -> Literal["exact", "renamed"] | None:
            if str(raw) == wanted:
                return "exact"
            if requester_name == "same":
                return None
            # Parsed silently: a row that is not a JSON object matches nothing, and the queue is
            # where an unreadable row is reported.
            held, refusal = json_loads_or_refusal(str(raw))
            if (
                refusal is not None
                or not isinstance(held, dict)
                or named_requester(held) is None
                or _canonical(held, unnamed=True) != wanted_unnamed
            ):
                return None
            return "exact" if held.get("requester") == given_name else "renamed"

        # Matched first and checked after, so the seal check runs on the one or two rows that match
        # rather than on the whole scan.
        matches = await self._verified_rows(
            r
            for r in await self._store.list_pending_approvals(
                now=self._clock(), limit=REJOIN_SCAN_LIMIT
            )
            if str(r["operation"]) == operation
            and str(r["requester_user_id"] or "") == requester_user_id
            and _kind(r["params"]) is not None
        )
        if not matches:
            return None
        best = min(matches, key=lambda r: (_kind(r.params) != "exact", r.requested_at))
        if requester_name == "renamed" and _kind(best.params) == "exact":
            return None  # an exact repeat: guard joins it in its serialized step
        held = best.id
        await self._shielded(
            self._record_repeat(held, operation, requester, client),
            held,
            # BACKLOG #3740 item 9: _record_repeat logs and pages its own failure, so a failure is
            # only read.
            orphaned=lambda task, aid: log_orphaned(
                task,
                f"approval {aid}",
                cancelled="a repeat's audit write was cancelled",
                failed=None,  # _record_repeat logged and paged it
                finished="a repeat's audit row was written after its caller was cancelled, so that "
                "call got no 202",
            ),
        )
        log.info(
            "approval %s: a repeat %s request by %s rejoined it; nothing new is held",
            held,
            operation,
            scrub_log_argument(requester),
        )
        return held

    async def _record_repeat(
        self, held: str, operation: str, requester: str, client: str | None
    ) -> None:
        """The ``approval.request_repeated`` row :meth:`rejoin` writes, logged and paged when it
        fails. Run through :meth:`_shielded`, so a cancelled caller does not lose it."""
        try:
            await self._store.record_audit(
                "approval.request_repeated",
                actor=requester,
                detail=json.dumps({"approval_id": held, "operation": operation}),
                client=client,  # ADR 0150: the requester's own address
            )
        except Exception:
            log.exception(
                "approval %s: the approval.request_repeated row for a repeat %s request failed. "
                "The request is still held under this id. Lost detail: actor=%s",
                held,
                operation,
                scrub_log_argument(requester),  # CodeQL py/log-injection; see scrub_log_argument
            )
            self._alert_lost_audit(held, "approval.request_repeated")
            raise

    async def list_pending(self, *, caller_user_id: str | None = None) -> list[dict[str, Any]]:
        """Requests awaiting a second approver: ``pending`` and unexpired. ``caller_user_id`` marks
        the caller's own requests (``caller_is_requester``).

        A request that fails its integrity seal is reported (BACKLOG #2592) and listed after the
        sound ones, flagged ``release_blocked = "seal_failed"`` with its params withheld (BACKLOG
        #3639; owner ruling 2026-10-26). It can be rejected and never released;
        :meth:`_seal_failed_entry` says what it shows."""
        await self._catch_up_reconcile()
        failed: list[Any] = []
        rows = await self._verified_rows(
            await self._read(
                self._store.list_pending_approvals(now=self._clock()), what="the approval queue"
            ),
            failed=failed,
        )
        # One authority read per requester for the whole listing, however many requests they hold.
        authority: dict[str, Identity | str | None] = {}
        listed = [await self._queue_entry(r, caller_user_id, authority) for r in rows]
        return listed + [self._seal_failed_entry(found) for found in failed]

    def _seal_failed_entry(self, found: Any) -> dict[str, Any]:
        """A queue entry for a ``pending`` request that fails its seal (BACKLOG #3639).

        ``params`` is ``None`` ALWAYS: the stored params are the value a writer outside the store
        is most likely to have changed, and they are never decoded or sent to a page.
        ``approver`` and ``decided_at`` are ``None`` and ``status`` is ``pending``, whatever is
        stored. The other values are shown as stored, unverified, so the operator can tell which request it is; the
        flag says they cannot be trusted. ``caller_is_requester`` is False, because the stored
        requester id is unverified too; it only steers which button a page labels, and the reject
        it offers is open to any approver anyway. Nothing here is acted on."""
        operation = str(found["operation"])
        requested_at = _unverified_float(found["requested_at"])
        return {
            "caller_is_requester": False,
            "id": str(found["id"]),
            "operation": operation,
            "label": self._label(operation),
            "params": None,
            "requester": str(found["requester"]),
            # A time no page can render is shown as the epoch rather than failing the whole page.
            "requested_at": 0.0 if requested_at is None else requested_at,
            "expires_at": _unverified_float(found["expires_at"]),
            "status": "pending",
            "approver": None,
            "decided_at": None,
            "release_blocked": "seal_failed",
        }

    async def list_interrupted(self, *, caller_user_id: str | None = None) -> list[dict[str, Any]]:
        """Releases at ``interrupted``, awaiting an operator's record of what happened
        (:meth:`resolve_interrupted`). They do not expire. ``caller_user_id`` as for
        :meth:`list_pending`."""
        await self._catch_up_reconcile()
        rows = await self._verified_rows(
            await self._read(
                self._store.list_interrupted_approvals(), what="the interrupted releases"
            )
        )
        return [await self._queue_entry(r, caller_user_id, {}) for r in rows]

    async def record_standing_shown(
        self, approval_ids: list[str], *, actor: str, client: str | None
    ) -> None:
        """Write the one ``approval.standing_shown`` row for a queue listing that told ``actor``
        these requests are ``requester_not_authorized`` (vault BACKLOG #3747). A write that raises
        does not cost the listing its answer: the lost row is logged and paged, never raised. A
        write that stalls does, as docs/SECURITY.md says, because nothing here bounds it. The log
        line's context carries the caller and their address, which the row holds outside its
        detail. The page's key is fixed, because a lost row belongs to a listing, not to one
        request. So every lost row folds into one instance until an operator resolves it, later
        outages included, and nothing resolves it automatically.

        It records this listing's disclosure, not every route to the fact; docs/SECURITY.md says
        what it does not cover."""
        await self._record_audit_soft(
            "listing",
            "approval.standing_shown",
            actor=actor,
            # `count` first: the off-box copy cuts this detail at a length limit and keeps its front,
            # so a long listing's copy would otherwise lose how many requests it showed.
            detail=json.dumps({"count": len(approval_ids), "approval_ids": approval_ids}),
            client=client,  # ADR 0150: the caller's address, matching this row's actor
            context=(
                f"the queue was listed by {scrub_log_argument(actor)} "
                f"from {scrub_log_argument(client or 'an unknown address')}"
            ),
            alert_key="approval:listing",
        )

    async def _read[T](self, read: Awaitable[T], *, what: str) -> T:
        """A store read an approval route needs, with a fault answered as 503 rather than a raw
        500 (BACKLOG #3157 item 1). Nothing has been decided or run when it raises.

        Logged at ERROR with the exception, at most once per
        :data:`~messagefoundry.store.row_seal.SEAL_FAILURE_REPORT_INTERVAL_SECONDS` per ``what``,
        and not paged: a read writes nothing, so no audit row was lost, and ``audit_write_failed``
        (:meth:`_store_fault`) would report a loss that did not happen. A defect
        (:data:`~messagefoundry.audit_write.AUDIT_WRITE_DEFECTS`) is raised as it is, so a bug is
        not answered as an outage to retry."""
        try:
            return await read
        except _READ_DEFECTS:
            raise  # a defect in the read path, not an outage
        except Exception as exc:  # noqa: BLE001 - every store backend raises its own type
            if self._read_faults_reported.due(what):
                log.error("approvals: the store failed to read %s", what, exc_info=exc)
            raise ApprovalError(
                503,
                f"the store could not read {what}, so nothing was done; try again once it answers",
            ) from exc

    def _release_blocked(
        self, r: ApprovalRow, params: dict[str, Any] | None
    ) -> ReleaseBlocked | None:
        """Why :meth:`approve` would refuse this request whoever approves it, or ``None`` (vault
        BACKLOG #3192). approve() refuses on exactly these, so the queue cannot predict a refusal
        the gate does not make; :class:`~messagefoundry.api.models.PendingApprovalInfo` states
        what each value means and what ``None`` does not promise. The requester's standing is the
        one reason not tested here: :meth:`_queue_release_blocked` adds it for the queue, and
        approve() reads it after the dwell floor."""
        if not r.requester_user_id:
            return "no_requester_id"
        op = self._ops.get(r.operation)
        if op is None:
            return "operation_unavailable"
        if not self.gates(r.operation):
            return "not_gated"
        if params is None:
            return "params_unreadable"
        # The executor's own test, read here so the refusal comes before the claim (vault BACKLOG
        # #3217): past the claim it was compensated to 'failed' while the queue offered Approve.
        if op.requires_requester and named_requester(params) is None:
            return "params_no_requester"
        # The same kind of test for a held reload: a release bound to no digest refuses every
        # config, so it is refused before the claim rather than claimed and compensated. Whether
        # the directory still matches a digest the hold did capture is met only at release.
        if op.requires_fingerprint and held_fingerprint(params) is None:
            return "params_no_fingerprint"
        return None

    async def _queue_release_blocked(
        self,
        r: ApprovalRow,
        params: dict[str, Any] | None,
        authority: dict[str, Identity | str | None],
    ) -> ReleaseBlocked | None:
        """:meth:`_release_blocked`, then the requester's standing by the rule approve() refuses on
        (BACKLOG #3189), so a held reload or purge whose requester has since been channel-scoped is
        marked ``requester_not_authorized``. ``authority`` caches each requester's read for one
        listing, a failed read as ``None``. A read that fails predicts nothing for that requester's
        requests rather than failing the whole queue, so the operator can still reach Reject on
        every other row; approve() reads it again."""
        blocked = self._release_blocked(r, params)
        # The last two tests only narrow the types: _release_blocked returned None, so both hold.
        if blocked is not None or not r.requester_user_id or params is None:
            return blocked
        op = self._ops[r.operation]
        requester_user_id = r.requester_user_id
        if requester_user_id not in authority:
            try:
                authority[requester_user_id] = await self._requester_authority(
                    requester_user_id, outage_is_503=False
                )
            except Exception:  # noqa: BLE001 - every store backend raises its own type
                log.exception("approval %s: the requester's standing could not be read", r.id)
                authority[requester_user_id] = None
        read = authority[requester_user_id]
        if read is None:
            return None
        try:
            standing = self._standing_of(read, op, params)
        except Exception:  # noqa: BLE001 - an operation's own scope check; approve() reads it again
            log.exception("approval %s: the requester's standing could not be read", r.id)
            return None
        return None if standing is None else "requester_not_authorized"

    async def _queue_entry(
        self,
        r: ApprovalRow,
        caller_user_id: str | None,
        authority: dict[str, Identity | str | None],
    ) -> dict[str, Any]:
        operation = r.operation
        params = _stored_params(r.id, r.params, throttle=self._unreadable_params_reported)
        # Only a pending row can be approved; an interrupted one is resolved instead, so its
        # requester's standing is not read.
        blocked = (
            await self._queue_release_blocked(r, params, authority)
            if r.status == "pending"
            else None
        )
        return {
            # BACKLOG #2460: keyed on the immutable id, like the refusals it predicts (#1540), so a
            # page can hide Approve from the requester. A row with no id never matches; approve
            # refuses it anyway.
            "caller_is_requester": bool(caller_user_id)
            and (r.requester_user_id or "") == caller_user_id,
            "id": r.id,
            "operation": operation,
            "label": self._label(operation),
            "params": params,
            "requester": r.requester,
            "requested_at": r.requested_at,
            "expires_at": r.expires_at,
            "status": r.status,
            "approver": r.approver,
            "decided_at": r.decided_at,
            "release_blocked": blocked,
        }

    async def approve(
        self,
        approval_id: str,
        *,
        approver: str,
        approver_user_id: str,
        client: str | None = None,
    ) -> dict[str, Any]:
        """Release a pending request: the captured operation is re-executed and both identities are
        audited. Refuses self-approval (the requester is not a valid second approver). Also refuses a
        request whose requester no longer holds the authority it needs (:meth:`_requester_standing`),
        one younger than ``[approvals].min_dwell_seconds`` (409, ``approval.too_early``), and one
        whose operation dual control no longer gates (409, ``approval.no_longer_gated``;
        :meth:`_refuse_ungated`), and one its operation's ``before_claim`` refuses on this node's
        state (:data:`BeforeClaim`), with the status that hook raises and an
        ``approval.node_refused`` row.

        **The refusal compares user ids, never usernames (BACKLOG #1540).** The stored ``requester``
        and the live ``approver`` are two snapshots of a directory-writable name, taken up to
        ``[approvals].expiry_hours`` apart (``users.username`` became mutable in BACKLOG #1532), so a
        name comparison is wrong in both directions: a requester renamed inside the window passes the
        refusal and releases their own request, and whoever is later given the freed name is refused
        as a self-approver they are not. ``users.id`` never changes, so it is the key.

        **The audit log must accept the release before the operation runs (BACKLOG #1940).** The
        claim (``pending`` to ``executing``) and its ``approval.release_attempted`` row are ONE
        write (vault BACKLOG #2255). If it fails the approve is refused with 503, nothing runs, and
        the request stays pending. Once the operation has run, the outcome write does not raise; see
        :meth:`_settle`.

        **The writes on this path answer a mapped status in a store outage (vault BACKLOG #2255).** A
        refusal's own audit row (at least ``approval.too_early``, ``approval.stale_requester``,
        ``approval.no_longer_gated``, ``approval.params_unreadable``,
        ``approval.params_no_requester`` and ``approval.params_no_fingerprint``) that fails to write is
        logged and the refusal still answers 409, since it runs nothing. A release whose approver account changed after the request
        writes ``approval.approver_provenance``. That row is soft too, and pages if it fails. It is
        written whether the operation succeeded, failed or was cut off. Many failed writes on this path also page
        ``audit_write_failed``, but not all of them. docs/SECURITY.md, in its approvals section,
        names at least the ones that do and at least the ones that do not. That list is not closed,
        and the code is the authority. The store READS here (the request row, the
        requester's account) answer 503 too, through :meth:`_read`, which logs and does not page
        (BACKLOG #3157 item 1). The requester's identity, read through the injected resolver, is
        not mapped.

        **Who writes the post-execution audit row.** The gate writes ``approval.approved``; an
        executor writes the domain row its inline route writes too, because only it holds that
        row's detail and the inline route shares the writer. Some of those rows commit WITH the
        effect, at least ``dead_letter_replay`` (BACKLOG #2624) and ``connection_purge`` (vault
        BACKLOG #3217), so a failed append rolls the effect back. Others are written after it, at
        least ``config_reload``, and that executor must not raise once its effects have happened,
        since a raise reads as "did not complete" and is compensated to ``failed``.
        :data:`Executor` states the rule and the case it misses."""
        # One cancel baseline for the gate's own reads below, the claim, the shielded writes and the
        # executor arm (BACKLOG #5903): a caller already cancelling on entry keeps its
        # CancelledError, and only a cancel it did not send becomes an interruption. A helper the
        # executor awaits, OutlivingOperations.run say, reads its own count when it starts.
        entry = _cancel_count()
        row = await self._require_pending(approval_id)
        operation = row.operation
        params = _stored_params(approval_id, row.params)
        # vault BACKLOG #3192: the refusals no approver can get past are tested once, in
        # _release_blocked, which the queue reads too, so the page's prediction cannot drift.
        blocked = self._release_blocked(row, params)
        if blocked == "no_requester_id":
            # Fail closed. A request with no recorded requester id cannot be checked for
            # self-approval, and the stored NAME is not a usable fallback -- after a rename it may
            # belong to somebody else, so comparing it would key the refusal on the wrong person.
            # Deliberately NOT the 403 text below: this is a stale row, not an accusation. FALSY,
            # not `is None` (in _release_blocked): an empty id would otherwise compare unequal
            # below, silently switching the refusal off for that row.
            raise ApprovalError(
                409,
                "this request predates requester-id attribution and can no longer be approved — "
                "reject it and request the operation again",
            )
        requester_user_id = row.requester_user_id
        if requester_user_id == approver_user_id:
            raise ApprovalError(403, "you cannot approve your own request")
        if blocked == "operation_unavailable":
            # The registered op was removed between request and approval: refuse, stay pending.
            raise ApprovalError(409, f"operation '{operation}' is no longer available")
        if blocked == "not_gated":
            # Dual control was turned off for this operation after the request was held. Releasing
            # it now would run a held request under a control the deployment no longer applies,
            # and the request's own configured shape (who must approve, how old) says nothing
            # about that. Fail closed: refuse, stay pending until it expires or is rejected.
            await self._refuse_ungated(approval_id, row, approver=approver, client=client)
        params_refusal = None if blocked is None else _PARAMS_REFUSALS.get(blocked)
        if params_refusal is not None:
            # Each is a 409 that leaves the row pending for a reject, as the queue predicts:
            # unreadable params (BACKLOG #2458) rather than a 500 from a bare parse, and the two the
            # executor would otherwise refuse only after the claim, compensated to 'failed' (vault
            # BACKLOG #3217, #3192). Before the dwell floor, so a row that can never be released
            # writes no too-early row or alert. Audited like the other refusals (vault BACKLOG
            # #3192), soft for the same reason. The detail carries no params: for one of them,
            # they are what could not be read.
            action, refusal = params_refusal
            await self._record_audit_soft(
                approval_id,
                action,
                actor=approver,
                detail=json.dumps(
                    {"approval_id": approval_id, "operation": operation, "requester": row.requester}
                ),
                client=client,  # ADR 0150: the approver's address, matching this row's actor
                context="the release was refused",
            )
            raise ApprovalError(409, refusal)
        op = self._ops.get(operation)
        if blocked is not None or not requester_user_id or op is None or params is None:
            # Unreachable while every reason has its arm above. Fail closed if one is added
            # without one, rather than release past a refusal the queue already predicts.
            raise ApprovalError(409, f"this request cannot be released ({blocked})")
        # ASVS 2.4.2: the FLOOR on the request's age, beside the expiry CEILING in _require_pending.
        # Here, inside approve(), because every release path calls this method, so no caller can skip
        # it. Checked BEFORE the transition, so the row stays pending and the approver can simply
        # approve again.
        #
        # The age compares two WALL-CLOCK readings, and they can come from two engine processes that
        # share one store. Skew cuts both ways. A clock BEHIND the requester's reads as too young and
        # fails closed until it catches up. A clock AHEAD reads as older than it is and fails OPEN by
        # the size of the skew, and so does a forward clock step. Stamping both ends from the store's
        # own clock would close that; it is not built.
        #
        # `min_dwell > 0` first, so a floor of 0 really is "no floor". Without it a clock reading even
        # 1 ms behind requested_at gives a negative age, and `age < 0.0` would refuse the approve.
        min_dwell = self._settings.min_dwell_seconds
        age = self._clock() - row.requested_at
        if min_dwell > 0 and age < min_dwell:
            # vault BACKLOG #2255: a refusal runs nothing, so an audit log that refuses this row
            # must not turn the documented 409 into a 500. The loss is logged and paged instead.
            await self._record_audit_soft(
                approval_id,
                "approval.too_early",
                actor=approver,
                detail=json.dumps(
                    {
                        "approval_id": approval_id,
                        "operation": operation,
                        "requester": row.requester,
                        "age_seconds": round(age, 3),
                        "min_dwell_seconds": min_dwell,
                    }
                ),
                client=client,  # ADR 0150: the approver's address, matching this row's actor
                context="the release was refused",
            )
            # BACKLOG #287: page on it too. An approve inside the floor is faster than the published
            # human-timing figure, so it may be a script. Best effort, after the durable audit row.
            # A NEGATIVE age is a clock behind the requester's, not a fast approver, so it pages
            # nothing; the audit row still records it. A small positive skew cannot be told apart.
            if age >= 0:
                try:
                    self._alert_sink.approval_too_early(
                        f"approval:{approval_id}", operation=operation
                    )
                except Exception:  # noqa: BLE001 - a sink that breaks its never-raise contract
                    # must not turn the documented 409 into a 500. The audit row is already attempted.
                    log.exception("approval %s: the too-early alert failed to emit", approval_id)
            # The real remaining wait, not the floor: when this clock is behind the requester's, the
            # wait is longer than the floor, and saying "less than 2 seconds old" would mislead.
            # age < min_dwell here, so the ceiling is at least 1 and Retry-After is never 0.
            wait = math.ceil(min_dwell - age)
            raise ApprovalError(
                409,
                f"this request is too new to approve (the minimum is {min_dwell} seconds); "
                f"review it and approve it again in {wait} second(s)",
                headers={"Retry-After": str(wait)},
            )
        # ASVS 8.3.2: the requester's authority is re-read NOW. It was checked when the request was
        # made, and it can be withdrawn at any point inside the expiry window: the user deleted or
        # disabled, a role removed, a channel scope narrowed. It reads the engine's copy of the
        # account, so a directory-side change counts once it reaches that copy (module docstring). Checked
        # BEFORE the transition, so a refused request stays pending, like a removed operation above.
        # It can still be rejected, or released later if the requester's authority is restored.
        # The queue reads the same rule, as requester_not_authorized (BACKLOG #3189).
        reason = await self._requester_standing(requester_user_id, op, params)
        if reason is not None:
            await self._refuse_stale_requester(
                approval_id,
                operation=op,
                approver=approver,
                requester=row.requester,
                reason=reason,
                client=client,
            )
            raise ApprovalError(
                409,
                "the requester no longer holds the authority this operation requires; reject the "
                "request, and have an authorized user request it again if it is still needed",
            )
        # BACKLOG #5906: a refusal this node's state decides, asked after the other refusals and
        # before the claim, so a raise leaves the request pending for a release on another node or
        # later.
        if op.before_claim is not None:
            try:
                await op.before_claim(params)
            except ApprovalError as refused:
                # Against the approver, as the other refusals here are; soft for the same reason.
                # The detail is the engine's own fixed text, never the params.
                await self._record_audit_soft(
                    approval_id,
                    "approval.node_refused",
                    actor=approver,
                    detail=json.dumps(
                        {
                            "approval_id": approval_id,
                            "operation": operation,
                            "requester": row.requester,
                            "status": refused.status,
                            "refusal": refused.detail,
                        }
                    ),
                    client=client,  # ADR 0150: the approver's address, matching this row's actor
                    context="the release was refused on this node",
                )
                raise
        # BACKLOG #315 (b): READ the approver's account now, before the transition, so no store read
        # sits between the transition and the executor. The flag is written in the `finally` below.
        changed = await self._approver_changes(approver_user_id, row.requested_at)
        requester = row.requester
        # Claim the row FIRST (atomic, guards a double-approve race); only then execute. The claim
        # moves it to 'executing', not 'approved' (BACKLOG #1562): 'approved' is written only once the
        # executor has returned, so the status never asserts an outcome the gate has not seen.
        #
        # BACKLOG #1940, vault BACKLOG #2255: the claim and its approval.release_attempted row are
        # ONE write, so the audit log has accepted the release before anything runs, and a claimed
        # row always has it. The row names both identities, so a completed operation always has a
        # record even if approval.approved is lost later. A claim that loses the race, or meets a
        # reject, moves nothing and writes no row. A fault answers 503 and nothing has run. A
        # claim whose COMMIT landed before the fault was reported can still leave the row
        # 'executing' with nothing run; reconcile_after_restart moves it to 'interrupted' at this
        # process's next start, and the claim owner written here is how it knows the row is ours.
        attempted = AuditAppend(
            "approval.release_attempted",
            actor=approver,
            detail=json.dumps(
                {"approval_id": approval_id, "operation": operation, "requester": requester}
            ),
            client=client,  # ADR 0150: the approver's address, matching this row's actor
        )
        claim = asyncio.ensure_future(
            self._store.decide_pending_approval(
                approval_id,
                status="executing",
                approver=approver,
                decided_at=self._clock(),
                audit=attempted,
                claim_owner=self._owner_for_claim(),
            )
        )
        # Live from before the claim lands, so the row never reads 'executing' here untracked
        # (BACKLOG #1562). A claim that did not land is untracked in the `finally`; a write handed
        # the release (handed_off) untracks it when that write ends, even after the caller has gone.
        self._releasing[approval_id] += 1
        claimed = handed_off = False
        try:
            claimed = await _outlive_caller(
                claim, f"the claim of approval {approval_id}", entry=entry
            )
        except RowSealError as exc:
            # The row changed outside the store after it was read, and the store refused the claim
            # (BACKLOG #2592). Nothing ran, and nothing was written. The cause carries the row kind
            # only, never a value.
            await self._approval_seal_failed(approval_id)
            raise ApprovalError(409, _SEAL_REFUSAL) from exc
        except asyncio.CancelledError:
            # Cancelled while claiming. The UPDATE can still commit, and the row would then sit in
            # 'executing' for an operation that never started. Settle it once the claim lands. The
            # approve waits for that settle before it re-raises, on purpose, like the interrupted
            # record below: the record lands before the caller answers. A second cancel stops the
            # wait, not the settle.
            handed_off = True
            await self._shielded(
                self._settle_cancelled_claim(
                    claim,
                    approval_id,
                    operation=operation,
                    approver=approver,
                    requester=requester,
                    client=client,
                ),
                approval_id,
                entry=entry,
                on_done=lambda: self._release_done(approval_id),
            )
            raise
        except OperationInterrupted as exc:
            # The claim itself was cancelled while this approve was not (BACKLOG #5903). Nothing
            # in the tree is known to do that; this arm keeps such a cancel from reaching the
            # caller bare. The executor never started. Its COMMIT may still have landed, so the
            # row can read 'executing', and its audit row may be lost, so it is paged as a store
            # fault is, under its own cause. Nothing settles the row here: the claim's result is
            # gone, so whether it landed is unknown.
            log.error(
                "approval %s: the claim was cancelled before it answered; this approve did not "
                "run the operation, and if the request reads 'executing' its outcome is unknown: "
                "a concurrent approve may hold that claim and may have run it",
                approval_id,
            )
            self._alert_lost_audit(approval_id, attempted.action)
            raise ApprovalError(
                503,
                "the claim of this release was interrupted before it answered. This approve did "
                "not run the operation. If the request still reads pending, approve it again. If "
                "it reads executing, it is stranded and its outcome is unknown: a concurrent "
                "approve of the same request may hold that claim and may have run the operation. "
                f"{_STRANDED_RECOVERY}. Then check the operation's effects before you resolve it.",
            ) from exc
        except Exception as exc:  # noqa: BLE001 - every store backend raises its own type
            # Mapped here rather than inside the claim's future: a cancelled claim's settle logs
            # its own fault, and the same fault must be logged once (BACKLOG #2087).
            raise self._store_fault(
                approval_id,
                exc,
                what="claim",
                action=attempted.action,
                retry=(
                    "The operation did not run. If the request still reads pending, approve it "
                    "again once the store accepts writes"
                ),
            ) from exc
        finally:
            if not claimed and not handed_off:
                self._release_done(approval_id)
        if not claimed:
            raise ApprovalError(409, "request was already decided")
        handed_off = False
        # Every OperationInterrupted that leaves the release from here on is marked, so its answer
        # carries the release sentence (BACKLOG #5903). Its label names the approval id when one of
        # this gate's shielded writes raised it, or when the gate turned the executor's own bare
        # cancel into one ("the release of approval ..."). One the executor raised carries the label
        # of the operation it awaited, such as "released config reload", and no approval id.
        # ``released`` while the executor may not have finished, ``record_cut`` once it has
        # returned or raised and only a record write was cut.
        executor_finished = False
        try:
            try:
                # Encodable once, here, so the audit row and the caller's answer carry one form, and
                # an unencodable result cannot turn a release that ran into a 500 (vault BACKLOG #3193).
                result = _encodable_result(await op.execute(params))
            except (asyncio.CancelledError, OperationInterrupted) as exc:
                # BACKLOG #1562. The approve was cancelled while the executor ran -- at least a request
                # timeout (RequestTimeoutMiddleware) does this. The executor may have finished none, some
                # or all of its effects, so the outcome is UNKNOWN: record 'interrupted', never 'failed'
                # (which says the operation did not happen) and never 'approved'. Nothing retries it; a
                # blind re-run of an operation that may already have run is worse than the stuck row.
                # Shielded, so a cancellation re-delivered here cannot cancel the record of the first one.
                # OperationInterrupted is the same unknown outcome: the executor's operation was
                # cancelled under an approve that was not (#5903).
                handed_off = True
                await self._shielded(
                    self._record_interrupted_execution(
                        approval_id,
                        operation=operation,
                        approver=approver,
                        requester=requester,
                        client=client,
                    ),
                    approval_id,
                    entry=entry,
                    on_done=lambda: self._release_done(approval_id),
                )
                if isinstance(exc, asyncio.CancelledError) and not _caller_cancelling(entry):
                    # The executor's own cancel, under an approve nobody cancelled: a bare one
                    # would pass every handler, so it is an interruption, as _outlive_caller
                    # makes one (BACKLOG #5903). Marked as a release below.
                    raise OperationInterrupted(f"the release of approval {approval_id}") from exc
                raise
            except Exception as exc:
                # ASVS 2.3.3 COMPENSATING TRANSITION. The row was claimed BEFORE the executor ran (that
                # ordering is load-bearing -- it guards the double-approve race -- and must stay). If the
                # executor raises, the row would otherwise be stranded in 'executing' for an operation
                # that did not complete, with no outcome recorded. Roll it to 'failed' and audit the
                # failure against both identities, then re-raise so the caller still sees the error.
                #
                # `except Exception` is deliberate and is not a swallow: ANY executor failure has to
                # compensate, and the original is re-raised below. CancelledError is handled above,
                # because a cancelled approve has an unknown outcome and must not be recorded as a failure,
                # and so is OperationInterrupted.
                # Shielded for the same reason as the interrupted record above.
                executor_finished = True
                handed_off = True
                await self._shielded(
                    self._compensate_failed_execution(
                        approval_id,
                        operation=operation,
                        approver=approver,
                        requester=requester,
                        error=exc,
                        client=client,
                    ),
                    approval_id,
                    entry=entry,
                    on_done=lambda: self._release_done(approval_id),
                )
                raise
            else:
                # The executor returned, so the operation ran. Settled HERE, in `else`, because `else`
                # runs before `finally`: a cancellation landing in the provenance write below must not
                # skip it. Shielded (BACKLOG #1562): a cancellation that lands while the outcome is being
                # written must not leave the row in 'executing' for an operation that completed. The
                # caller still sees the cancellation; the record completes.
                executor_finished = True
                handed_off = True
                await self._shielded(
                    self._record_approved_execution(
                        approval_id,
                        operation=operation,
                        approver=approver,
                        requester=requester,
                        result=result,
                        client=client,
                    ),
                    approval_id,
                    entry=entry,
                    on_done=lambda: self._release_done(approval_id),
                )
            finally:
                # An outcome write untracks the release when it ends; nothing else will.
                if not handed_off:
                    self._release_done(approval_id)
                # After the transition, so only a release that really happened is flagged, and in a
                # `finally`, so the flag lands whether the executor succeeded, failed or was cancelled.
                # On success it now lands AFTER approval.approved (the settle is in `else`), so a
                # stalled settle delays the flag; that is the price of the settle not being skipped.
                # Shielded: a cancellation re-delivered here (a request timeout inside a middleware task
                # group) would otherwise cancel the audit write too, on exactly the release it describes.
                if changed:
                    await self._shielded(
                        self._flag_approver_provenance(
                            approval_id,
                            operation=operation,
                            actor=approver,
                            requester=requester,
                            changed=changed,
                            client=client,
                            act="release",
                        ),
                        approval_id,
                        entry=entry,
                    )
        except OperationInterrupted as exc:
            if executor_finished:
                exc.record_cut = True
            else:
                exc.released = True
            raise
        return {
            "operation": operation,
            "requested_by": requester,
            "approved_by": approver,
            "result": result,
        }

    async def _record_approved_execution(
        self,
        approval_id: str,
        *,
        operation: str,
        approver: str,
        requester: str,
        result: dict[str, Any],
        client: str | None,
    ) -> None:
        """Move a completed release from ``executing`` to ``approved`` with its
        ``approval.approved`` row (:meth:`_settle`).

        The operation has run by the time this is called, so nothing here raises (BACKLOG #1940). A
        500 would tell the approver the release failed, and a new request would then run the
        operation a second time. If ``approval.approved`` is lost, what is lost is the result
        summary: the ``approval.release_attempted`` row written with the claim already records the
        release against both identities. The loss is logged at ERROR, result included (the
        executors return counts and step names, never message content)."""
        await self._settle(
            approval_id,
            status="approved",
            action="approval.approved",
            approver=approver,
            # _settle serializes a result json cannot encode as text rather than raising, since
            # the operation has already run.
            fields={
                "approval_id": approval_id,
                "operation": operation,
                "requester": requester,
                "result": result,
            },
            flag=None,
            # ADR 0150: the APPROVER's address, matching this row's actor. The requester's own
            # address is on their earlier approval.requested row, so dual control records both
            # halves of the ceremony from two independently-attributed hosts.
            client=client,
            context=f"operation '{operation}' RAN (approval.release_attempted still records it)",
        )

    async def _settle(
        self,
        approval_id: str,
        *,
        status: str,
        action: str,
        approver: str,
        fields: dict[str, Any],
        flag: str | None,
        client: str | None,
        context: str,
    ) -> None:
        """Move a claimed row out of ``executing`` to ``status``, with its ``action`` audit row in
        the SAME write (vault BACKLOG #2255). Never raises: by now the operation has run, or its
        outcome is unknown, and the caller's own answer must stand.

        The write is guarded on ``executing``, so it can only move the row this release claimed.

        **When the combined write fails**, the status is written alone, so an audit outage never
        leaves the row ``executing``. If that status write finds the row already moved, the method
        writes no row alone and reads the row back (vault BACKLOG #3193 N1). Found at ``status``
        with this write's ``decided_at``, the combined write committed, and it pages
        ``audit_offbox_copy_missing``, since that row's off-box copy was never sent. Found in any
        other state, or not read, it pages ``audit_write_failed``. If the status write moves the
        row, the audit row is written alone. If that fails as well, the loss is
        logged at ERROR with the detail and pages ``audit_write_failed``. If the status
        write fails too, the row may still read ``executing`` until this process restarts, when
        :meth:`reconcile_after_restart` moves it to ``interrupted`` (BACKLOG #2087 limb 4).

        ``flag`` names a detail field that records whether the row moved: ``True`` when it moved
        with this row, ``False`` when another caller had already moved it, and ``None`` when the
        status write failed. The ERROR line logs it as ``"unknown"`` where the read-back cannot tell
        which: a row absent, unsealed or unreadable, or resolved on the interrupted path."""

        def detail(moved: bool | Literal["unknown"] | None) -> str:
            # A result json cannot encode must not raise here, before the status moves, after the
            # operation ran. That would strand the row 'executing'. "unknown" is for a log line
            # only, never a written row.
            return _audit_detail(fields if flag is None else {**fields, flag: moved})

        combined = AuditAppend(action, actor=approver, detail=detail(True), client=client)
        # Kept so a read-back can match this write by its status and this exact value.
        decided_at: float | None = None
        moved: bool | None
        try:
            decided_at = self._clock()
            moved = await self._store.decide_pending_approval(
                approval_id,
                status=status,
                approver=approver,
                decided_at=decided_at,
                from_status="executing",
                audit=combined,
            )
        except RowSealError:
            # The claimed row changed outside the store while the operation ran (BACKLOG #2592).
            # The store wrote nothing and will refuse the status alone too, so the row stays
            # 'executing'. The outcome row below is the record of what happened.
            await self._approval_seal_failed(approval_id)
            moved = None
        except Exception:  # noqa: BLE001 - the outcome stands; see the docstring
            log.exception(
                "approval %s: %s, but writing the '%s' status with its %s row failed; writing the "
                "status alone",
                approval_id,
                context,
                status,
                action,
            )
            moved = await self._settle_status_only(approval_id, status=status, approver=approver)
            if moved is False:
                # The likeliest cause: the combined write COMMITTED and only its reply was lost, so
                # its row is already in the log, and writing another would duplicate the outcome
                # with a false flag. A sibling sharing this claim owner can move the row instead,
                # so it is read back, as a request is (vault BACKLOG #3193 N1).
                landed = await self._read_back_request(approval_id)
                if (
                    isinstance(landed, ApprovalRow)
                    and decided_at is not None
                    and landed.status == status
                    and landed.decided_at == decided_at
                ):
                    log.error(
                        "approval %s: %s; reading the row back found it '%s', so the combined "
                        "write committed and no second %s row is written. Its off-box copy was "
                        "not written",
                        approval_id,
                        context,
                        status,
                        action,
                    )
                    # The store tees off-box only after a commit it saw succeed, so nothing else
                    # reports the gap, and the row is stored, so the page says only the copy is
                    # missing.
                    self._alert_offbox_copy_missing(approval_id, action)
                else:
                    # Only a row read back where this write could not have left it shows another
                    # caller moved it. Absent, unsealed or unread does not, nor a resolved row on
                    # the interrupted path: this write's own 'interrupted' may have committed and
                    # been resolved since.
                    moved_by_other = isinstance(landed, ApprovalRow) and not (
                        status == "interrupted" and landed.status in RESOLVE_OUTCOMES.values()
                    )
                    lost = detail(False if moved_by_other else "unknown")
                    log.error(
                        "approval %s: %s; the row was no longer 'executing' and reading it back "
                        "did not find this write's '%s' (read back: %s), so its %s row was not "
                        "written or its outcome is unknown. No row is written alone. Lost "
                        "detail: actor=%s detail=%s",
                        approval_id,
                        context,
                        status,
                        landed
                        if isinstance(landed, str)
                        else f"'{scrub_log_argument(landed.status)}' at {landed.decided_at}",
                        action,
                        scrub_log_argument(approver),
                        scrub_log_argument(lost),  # JSON, so the scrub leaves it as is
                    )
                    self._alert_lost_audit(approval_id, action)
                return
        else:
            if moved:
                return
            log.warning(
                "approval %s: %s, but the row was no longer 'executing', so it was not moved to "
                "'%s'",
                approval_id,
                context,
                status,
            )
        # The row has no audit row yet: it did not move with one. This is the only record left.
        await self._record_audit_soft(
            approval_id,
            action,
            actor=approver,
            detail=detail(moved),
            client=client,
            context=context,
        )

    async def _settle_status_only(
        self, approval_id: str, *, status: str, approver: str
    ) -> bool | None:
        """The status half of :meth:`_settle`, written alone. ``None`` when the write fails, which
        is logged; ``False`` says another caller moved the row first, so the two must differ."""
        try:
            return await self._store.decide_pending_approval(
                approval_id,
                status=status,
                approver=approver,
                decided_at=self._clock(),
                from_status="executing",
            )
        except RowSealError:
            await self._approval_seal_failed(approval_id)
            return None
        except Exception:  # noqa: BLE001 - the caller's outcome stands either way
            log.exception(
                "approval %s: writing the '%s' status alone failed too; the row may still read "
                "'executing'",
                approval_id,
                status,
            )
            return None

    async def _settle_cancelled_claim(
        self,
        claim: asyncio.Future[bool],
        approval_id: str,
        *,
        operation: str,
        approver: str,
        requester: str,
        client: str | None,
    ) -> None:
        """Settle a claim whose approve was cancelled before the executor started (BACKLOG #1562).

        If the claim committed, nothing ran, so the outcome is known: ``failed``, through the same
        compensation as a raising executor, with ``CancelledError`` as the recorded error type. If
        it did not commit, the row is still ``pending`` and there is nothing to settle."""
        try:
            claimed = await claim
        except RowSealError:
            # The store refused the claim and wrote nothing (BACKLOG #2592), so no audit row was
            # lost: report the failed seal, as the uncancelled path does.
            await self._approval_seal_failed(approval_id)
            return
        except Exception:  # noqa: BLE001 - the caller's cancellation is re-raised either way
            # "Most likely": a COMMIT can land with its reply lost, and then the row and its
            # approval.release_attempted row are both in the store, with nothing run. That row
            # reads 'executing' (vault BACKLOG #3193).
            log.exception(
                "approval %s: the approve was cancelled and its claim failed, so most likely its "
                "approval.release_attempted row was not written and nothing ran. If the COMMIT "
                "landed anyway, the request reads 'executing'",
                approval_id,
            )
            # The claim carries its audit row, so a failed claim lost that row too; page it, as
            # the uncancelled path does through _store_fault.
            self._alert_lost_audit(approval_id, "approval.release_attempted")
            return
        if claimed:
            await self._compensate_failed_execution(
                approval_id,
                operation=operation,
                approver=approver,
                requester=requester,
                error=asyncio.CancelledError(),
                client=client,
                stage="claim",
            )

    async def _record_interrupted_execution(
        self,
        approval_id: str,
        *,
        operation: str,
        approver: str,
        requester: str,
        client: str | None,
    ) -> None:
        """Move a cancelled release from ``executing`` to ``interrupted`` and audit it (BACKLOG #1562).

        ``interrupted`` means the outcome is unknown: the executor may have finished none, some or all
        of its effects. The audit row is ``approval.interrupted``, so the trail tells an operation that
        ran (``approval.approved``) apart from one that was cut off. Its ``recorded`` field says
        whether the row moved (:meth:`_settle`). The caller re-raises the cancellation, or the
        :class:`OperationInterrupted` that stands for one, either way."""
        await self._settle(
            approval_id,
            status="interrupted",
            action="approval.interrupted",
            approver=approver,
            fields={"approval_id": approval_id, "operation": operation, "requester": requester},
            flag="recorded",
            client=client,  # ADR 0150: the approver's address, matching this row's actor
            context="the release was cut off mid-run",
        )

    async def _record_audit_soft(
        self,
        approval_id: str,
        action: str,
        *,
        actor: str,
        detail: str,
        client: str | None,
        context: str,
        alert_key: str | None = None,
    ) -> None:
        """Write one of the gate's audit rows without letting a failed write raise.

        For a row whose answer stands whether or not it lands: a refusal, which runs nothing and
        leaves the request pending, or an outcome the gate has already settled. Before vault
        BACKLOG #2255 a failed write at the refusals turned a documented 409 into a raw 500. The
        loss is logged at ERROR with ``context`` and the detail, and paged. ``defects=()``: some
        callers run after the operation executed, and a defect raised there would skip the page
        and report an executed release as a 500 (vault BACKLOG #2260). ``alert_key`` overrides the
        page's key, as :meth:`_alert_lost_audit` says."""
        if not await write_audit_soft(
            lambda: self._store.record_audit(action, actor=actor, detail=detail, client=client),
            log=log,
            message="approval %s: %s, but its %s audit row failed. Lost detail: %s",
            # The detail names the requester. It is JSON, so the scrub leaves it byte-identical;
            # it is here for CodeQL py/log-injection, which cannot see that.
            args=lambda: (approval_id, context, action, scrub_log_argument(detail)),
            defects=(),
        ):
            self._alert_lost_audit(approval_id, action, key=alert_key)

    async def _requester_standing(
        self, requester_user_id: str, op: _Operation, params: Mapping[str, Any]
    ) -> str | None:
        """``None`` when the requester may still perform ``op`` on ``params``. Otherwise a closed-set
        reason slug for the audit row and the alert.

        Existence and the disabled flag come from the store row, not from the resolved identity. The
        resolver deliberately resolves a disabled user too (it also serves the permission inspector),
        so it cannot say "disabled" on its own."""
        authority = await self._requester_authority(requester_user_id, outage_is_503=True)
        return self._standing_of(authority, op, params)

    async def _requester_authority(
        self, requester_user_id: str, *, outage_is_503: bool
    ) -> Identity | str:
        """The requester's live identity, or the reason slug that refuses every operation they
        requested. The half of :meth:`_requester_standing` that reads the store, so the queue can
        read it once per requester.

        With ``outage_is_503`` a store fault on the account read is :meth:`_read`'s 503, as approve()
        answers it (BACKLOG #3157 item 1). Without it the fault is raised as it is: the queue
        degrades it to no prediction for that requester and logs it itself (BACKLOG #3189), so it
        must not spend :meth:`_read`'s throttle slot, which would silence approve()'s own ERROR."""

        async def read() -> tuple[UserRecord | None, bool]:
            # BACKLOG #5505: a requester row that does not parse (store.listed_users says which)
            # fails its integrity check, so the requester cannot be verified. Answered here,
            # before _read, which would call it an outage; never read as missing or disabled,
            # which nothing established.
            try:
                return await self._store.get_user(requester_user_id), False
            except RowSealError:
                return None, True

        user, unreadable = await (
            self._read(read(), what="the requester's account") if outage_is_503 else read()
        )
        if unreadable:
            return "requester_unverifiable"
        if user is None:
            return "requester_missing"
        if user.disabled:
            return "requester_disabled"
        if self._resolve_identity is None:
            return "requester_unverifiable"
        identity = await self._resolve_identity(requester_user_id)
        if identity is None:  # deleted between the two reads, or no auth service is bound
            return "requester_unverifiable"
        return identity

    @staticmethod
    def _standing_of(
        authority: Identity | str, op: _Operation, params: Mapping[str, Any]
    ) -> str | None:
        """:meth:`_requester_standing` from an already-read :meth:`_requester_authority`."""
        if isinstance(authority, str):
            return authority
        if not authority.has(op.permission):
            return "requester_lacks_permission"
        if op.in_scope is not None and not op.in_scope(authority, params):
            return "requester_out_of_scope"
        return None

    async def _refuse_stale_requester(
        self,
        approval_id: str,
        *,
        operation: _Operation,
        approver: str,
        requester: str,
        reason: str,
        client: str | None,
    ) -> None:
        """Audit and alert a release refused on the requester's standing. The audit row goes first:
        it is the durable record, and the alert is best-effort by the sink's own contract. A failed
        audit write does not stop the refusal or the alert (vault BACKLOG #2255)."""
        await self._record_audit_soft(
            approval_id,
            "approval.stale_requester",
            actor=approver,
            detail=json.dumps(
                {
                    "approval_id": approval_id,
                    "operation": operation.key,
                    "requester": requester,
                    "reason": reason,
                    "permission": operation.permission.value,
                }
            ),
            client=client,  # ADR 0150: the approver's address, matching this row's actor
            context="the release was refused",
        )
        try:
            self._alert_sink.approval_stale_requester(
                approval_id, operation=operation.key, reason=reason
            )
        except Exception:  # noqa: BLE001 - a sink that breaks its never-raise contract must not
            # turn the documented 409 into a 500. The audit row above is already attempted.
            log.exception("approval %s: the stale-requester alert failed to emit", approval_id)

    async def _refuse_ungated(
        self, approval_id: str, row: ApprovalRow, *, approver: str, client: str | None
    ) -> NoReturn:
        """Refuse a release whose operation dual control no longer gates, and say why.

        Either ``[approvals].enabled`` is now off, or the operation has left
        ``[approvals].operations``. The audit row is ``approval.no_longer_gated``, written soft like
        the other refusals: it runs nothing, so a lost row must not turn the 409 into a 500. The
        request stays ``pending``; the approver rejects it, or it expires."""
        operation = row.operation
        if not self._settings.enabled:
            reason, why = "approvals_disabled", "dual control is now off ([approvals].enabled)"
        else:
            reason, why = (
                "operation_not_gated",
                f"'{operation}' is no longer in [approvals].operations",
            )
        await self._record_audit_soft(
            approval_id,
            "approval.no_longer_gated",
            actor=approver,
            detail=json.dumps(
                {
                    "approval_id": approval_id,
                    "operation": operation,
                    "requester": row.requester,
                    "reason": reason,
                }
            ),
            client=client,  # ADR 0150: the approver's address, matching this row's actor
            context="the release was refused",
        )
        raise ApprovalError(
            409,
            f"{why}, so this held request can no longer be released. Reject it. If the operation "
            "is still needed, run it again: it now runs without a second approver",
        )

    def _alert_lost_audit(self, approval_id: str, action: str, *, key: str | None = None) -> None:
        """Page on an audit row the gate could not write (vault BACKLOG #2255).

        The caller logs the loss itself, with whatever detail it holds. This only raises the
        ``audit_write_failed`` alert, and is best effort by the sink's own contract. The key is
        ``approval:<id>`` unless ``key`` names another. A lost resolver flag passes
        ``approval:<id>:resolve``, so it cannot fold into a lost release flag (vault BACKLOG
        #3438)."""
        try:
            self._alert_sink.audit_write_failed(key or f"approval:{approval_id}", action=action)
        except Exception:  # noqa: BLE001 - a sink that breaks its never-raise contract
            log.exception("approval %s: the audit_write_failed alert failed to emit", approval_id)

    def _alert_offbox_copy_missing(self, approval_id: str, action: str) -> None:
        """Page on an audit row whose write the gate read back as committed, whose off-box copy
        was never sent (vault BACKLOG #3193 N1): ``audit_offbox_copy_missing``, keyed
        ``approval:<id>``, best effort as :meth:`_alert_lost_audit` is."""
        try:
            self._alert_sink.audit_offbox_copy_missing(f"approval:{approval_id}", action=action)
        except Exception:  # noqa: BLE001 - a sink that breaks its never-raise contract
            log.exception(
                "approval %s: the audit_offbox_copy_missing alert failed to emit", approval_id
            )

    async def _approver_changes(self, approver_user_id: str, requested_at: float) -> list[str]:
        """Which of the approver account's credential facts changed AFTER the request (BACKLOG #315
        limb b): a closed-set slug each for ``created_at``, ``password_changed_at`` and
        ``totp_enrolled_at``. Empty when none did, or when the account cannot be read.

        **Why this exists.** One Administrator can mint or take over a second approver account, and no
        check can prove two accounts are two people (docs/SECURITY.md, "Dual-control approval").
        ``created_at`` catches a minted account; the other two catch a takeover of an existing one,
        which writes no ``user.created`` row. The result only FLAGS the release. A refusal would stop
        only an attacker careless enough to mint AFTER the request, and would refuse an honest
        directory approver whose engine row is created at first sign-in.

        **What reads wrong.** ``requested_at`` is this gate's clock and the account stamps are the
        store writer's, so the clock skew described at the dwell floor shifts this comparison too.
        And a login that rehashes a password after an argon2 parameter change restamps
        ``password_changed_at``, so the first release by each approver after such a change is flagged
        with no credential change behind it.

        **It must not block a release.** A read failure is logged and reads as "nothing changed".

        :meth:`resolve_interrupted` runs it on the resolver too, against the same request time
        (BACKLOG #2125)."""
        try:
            user = await self._store.get_user(approver_user_id)
        except Exception:  # noqa: BLE001 - detection only; the release must not fail on it
            log.exception("could not read acting account %s to check it", approver_user_id)
            return []
        if user is None:
            return []
        # Strictly after: a stamp equal to requested_at is the same instant, not a later change.
        return [
            slug
            for slug, stamp in (
                ("account_created", user.created_at),
                ("password_changed", user.password_changed_at),
                ("totp_enrolled", user.totp_enrolled_at),
            )
            if stamp is not None and stamp > requested_at
        ]

    async def _flag_approver_provenance(
        self,
        approval_id: str,
        *,
        operation: str,
        actor: str,
        requester: str,
        changed: list[str],
        client: str | None,
        act: Literal["release", "resolve"],
    ) -> None:
        """Audit and alert a release, or a resolution, whose acting account changed after the
        request (:meth:`_approver_changes`). Best effort: the act has already happened.

        ``act`` is ``release`` for :meth:`approve` and ``resolve`` for :meth:`resolve_interrupted`
        (BACKLOG #2125). Both write the same audit action and raise the same alert type. One
        request can carry one of each, so the row's ``act`` field says which account it flags, and
        a resolve's alert is keyed ``approval:<id>:resolve``. Under the release's key it would fold
        into the release's open instance and fall inside its re-alert window, and page nobody. The
        page for a lost flag row uses the same key, for the same reason (vault BACKLOG #3438)."""
        key = f"approval:{approval_id}" if act == "release" else f"approval:{approval_id}:resolve"
        await self._record_audit_soft(
            approval_id,
            "approval.approver_provenance",
            actor=actor,
            detail=json.dumps(
                {
                    "approval_id": approval_id,
                    "operation": operation,
                    "requester": requester,
                    "changed": changed,
                    "act": act,
                }
            ),
            client=client,  # ADR 0150: the acting account's address, matching this row's actor
            context=(
                "the release went ahead" if act == "release" else "the resolution was recorded"
            ),
            alert_key=key,
        )
        try:
            self._alert_sink.approval_approver_provenance(
                key, operation=operation, changed=tuple(changed)
            )
        except Exception:  # noqa: BLE001 - a sink that breaks its never-raise contract
            log.exception("approval %s: the approver-provenance alert failed to emit", approval_id)

    async def _compensate_failed_execution(
        self,
        approval_id: str,
        *,
        operation: str,
        approver: str,
        requester: str,
        error: BaseException,
        client: str | None,
        stage: str = "execute",
    ) -> None:
        """Roll a released request that did not complete out of ``executing`` (ASVS 2.3.3).

        ``stage`` says where it stopped: ``execute`` when the executor raised, ``claim`` when the
        approve was cancelled while claiming and the executor never started (BACKLOG #1562).

        Best effort by construction (:meth:`_settle`): the caller re-raises the ORIGINAL error either
        way, so a store that is itself unreachable here must not mask the error that actually
        explains the failure. The ``executing`` guard means this can never clobber a row another
        caller rejected or expired, and a re-drive of the same failure moves nothing. The
        ``compensated`` field says whether the row moved."""
        await self._settle(
            approval_id,
            status="failed",
            action="approval.failed",
            approver=approver,
            fields={
                "approval_id": approval_id,
                "operation": operation,
                "requester": requester,
                # The type, never the message: an executor's exception text can carry
                # connection names, paths or params, and the audit log is not a PHI sink.
                "error": type(error).__name__,
                "stage": stage,
            },
            flag="compensated",
            client=client,
            context=f"the release did not complete (stage {stage})",
        )

    async def reject(
        self, approval_id: str, *, approver: str, client: str | None = None
    ) -> dict[str, Any]:
        """Decline a pending request without executing it (audited). Any ``approvals:approve`` holder
        may reject — including the requester cancelling their own.

        The move and its ``approval.rejected`` row are ONE write (vault BACKLOG #2255), so a
        rejected row always says who rejected it. If that write fails the call answers 503, pages
        ``audit_write_failed``, and the request stays pending: reject it again once the store
        accepts writes.

        A pending request that fails its integrity seal is rejected too (BACKLOG #3638; owner
        ruling 2026-10-26), by :meth:`_reject_seal_failed`, since nothing else would ever close
        it once ``[approvals].expiry_hours`` is 0. The read does not report it, because that
        method reports it once for each outcome of the write."""
        try:
            row = await self._require_pending(approval_id, report=False)
        except _SealRefusal as refusal:
            return await self._reject_seal_failed(
                approval_id, refusal.found, approver=approver, client=client
            )
        operation = row.operation
        moved = await self._decide_or_503(
            approval_id,
            what="rejection",
            retry="If the request still reads pending, reject it again once the store accepts writes",
            status="rejected",
            approver=approver,
            audit=AuditAppend(
                "approval.rejected",
                actor=approver,
                detail=json.dumps(
                    {
                        "approval_id": approval_id,
                        "operation": operation,
                        "requester": row.requester,
                    }
                ),
                client=client,  # ADR 0150: the rejecting approver's address
            ),
        )
        if not moved:
            raise ApprovalError(409, "request was already decided")
        return {
            "operation": operation,
            "requested_by": row.requester,
            "rejected_by": approver,
        }

    async def resolve_interrupted(
        self,
        approval_id: str,
        *,
        outcome: str,
        resolver: str,
        resolver_user_id: str,
        client: str | None = None,
    ) -> dict[str, Any]:
        """Record what happened to an ``interrupted`` release (BACKLOG #1562 part B).

        An interrupted release may have done none, some or all of its work, and only a person who has
        checked the operation's own effects can say which. ``outcome`` is that person's record:
        ``effects_applied`` or ``effects_not_applied`` (:data:`RESOLVE_OUTCOMES`). The row moves to
        the matching terminal status and an ``approval.resolved`` audit row names the resolver.

        **The operation is never run again.** This method never calls an executor. A blind re-run of
        an operation that may already have run is the failure the ``interrupted`` status exists to
        prevent; an operator who finds the effects missing requests the operation afresh, through the
        ordinary dual-control path.

        **Who may resolve (owner ruling 2026-09-26).** Any holder of ``approvals:approve`` with a
        fresh step-up (the route's gate), except the original requester. The refusal compares user
        ids, like the self-approval refusal in :meth:`approve` (BACKLOG #1540). The approver who
        released the request may resolve it.

        The row keeps the releasing approver in its ``approver`` column, because that column says who
        released it. The resolver is recorded only in the audit row.

        **A resolver whose account changed after the request is flagged, never refused (BACKLOG
        #2125).** The check is :meth:`_approver_changes`, run on the resolver as approve runs it on
        the approver. A flagged resolution writes ``approval.approver_provenance`` with ``act``
        ``resolve`` and raises the same alert. Seat decision under owner delegation 2026-10-08, not
        an owner ruling.

        **The move and its ``approval.resolved`` row are ONE write (vault BACKLOG #2255)**, so a
        resolved row always names its resolver and the outcome they recorded. If that write raises
        anything but a seal refusal, the call answers 503 and pages ``audit_write_failed``. A
        resolver who loses a race to another moves nothing and writes no row; the row's status, and
        the winner's ``approval.resolved``, say what won.

        The status write replaces ``decided_at``, so the audit row carries its earlier value as
        ``interrupted_at``.

        The write runs shielded, so a cancel cannot leave it half done."""
        status = RESOLVE_OUTCOMES.get(outcome)
        if status is None:
            raise ApprovalError(422, f"unknown outcome '{outcome}'")
        row = await self._load(
            approval_id,
            status="interrupted",
            wrong=lambda current: (
                f"request is {current}; only an interrupted request can be resolved"
            ),
        )
        _refuse_requester(row, resolver_user_id, noun="resolution", verb="resolve", done="resolved")
        # BACKLOG #2125 (docstring above): read before the write, as approve reads before its claim.
        changed = await self._approver_changes(resolver_user_id, row.requested_at)
        operation = row.operation
        requester = row.requester
        releaser = row.approver
        detail = json.dumps(
            {
                "approval_id": approval_id,
                "operation": operation,
                "requester": requester,
                "approver": releaser,
                "outcome": outcome,
                "status": status,
                "interrupted_at": row.decided_at,
            }
        )

        async def _resolve_then_flag() -> None:
            # One shielded unit: a resolution that raised (409, 503) is not flagged, and a cancel
            # cannot skip the flag of one that moved the row, as approve's `finally` cannot.
            # Accepted (vault BACKLOG #3438): a slow flag write can outlast a request timeout, and a
            # retry of the moved row then answers 409; the flag landing outranks a clean retry.
            await self._record_resolution(
                approval_id,
                status=status,
                releaser=releaser,
                resolver=resolver,
                detail=detail,
                client=client,
            )
            if changed:
                await self._flag_approver_provenance(
                    approval_id,
                    operation=operation,
                    actor=resolver,
                    requester=requester,
                    changed=changed,
                    client=client,
                    act="resolve",
                )

        await self._shielded(_resolve_then_flag(), approval_id)
        return {
            "operation": operation,
            "requested_by": requester,
            "approved_by": releaser,
            "resolved_by": resolver,
            "outcome": outcome,
            "status": status,
        }

    async def _record_resolution(
        self,
        approval_id: str,
        *,
        status: str,
        releaser: str | None,
        resolver: str,
        detail: str,
        client: str | None,
    ) -> None:
        """The guarded status write, with ``approval.resolved``, for :meth:`resolve_interrupted`."""
        # Guarded on 'interrupted', so two resolvers cannot both record an outcome. The releaser is
        # written back unchanged: the column says who released the request.
        moved = await self._decide_or_503(
            approval_id,
            what="resolution",
            retry=(
                "If the request still reads interrupted, resolve it again once the store accepts "
                "writes"
            ),
            status=status,
            approver=releaser,
            from_status="interrupted",
            audit=AuditAppend(
                "approval.resolved",
                actor=resolver,
                detail=detail,
                client=client,  # ADR 0150: the resolver's address, matching this row's actor
            ),
        )
        if not moved:
            raise ApprovalError(
                409, "request is no longer interrupted; another operator resolved it first"
            )

    # --- stranded 'executing' releases (BACKLOG #1562) -----------------------------------------------

    async def list_executing(self) -> list[dict[str, Any]]:
        """Releases still claimed as ``executing``, oldest claim first, up to the store read's
        cap, each with what :meth:`interrupt_stranded` would judge of its owner now (BACKLOG
        #1562).

        A release whose owner never returns stays ``executing``, and the restart reconcile only
        ever moves a process's own rows, so this is where an operator finds one. Params are left
        out: nothing here acts on them. A row that fails its seal is reported and left out, since
        nothing could move it anyway. The verdict is a reading, not a promise: the owner can stop
        or come back before an interrupt, which judges again."""
        await self._catch_up_reconcile()
        rows = await self._verified_rows(
            await self._read(self._store.list_executing_approvals(), what="the executing releases")
        )
        me = self.claim_owner
        heartbeats: dict[str, OwnerLiveness] = {}
        out: list[dict[str, Any]] = []
        for row in rows:
            liveness = await self._owner_liveness(row, heartbeats)
            out.append(
                {
                    "id": row.id,
                    "operation": row.operation,
                    "operation_label": self._label(row.operation),
                    "requester": row.requester,
                    "approver": row.approver,
                    "requested_at": row.requested_at,
                    "claimed_at": row.decided_at,
                    "claim_owner": row.claim_owner,
                    "this_process": row.claim_owner == me,
                    "liveness": liveness,
                    "interrupt": _interrupt_verdict(liveness),
                }
            )
        return out

    async def interrupt_stranded(
        self,
        approval_id: str,
        *,
        actor: str,
        actor_user_id: str,
        attest_owner_stopped: bool = False,
        client: str | None = None,
    ) -> dict[str, Any]:
        """Move a release stranded in ``executing`` to ``interrupted``, so it takes the ordinary
        resolve path (BACKLOG #1562). The owner-delegated decision of 2026-10-29
        (d20261029T205247402-81159c) rules what this does, in three tiers:

        - a release THIS process is running, or whose outcome it is still writing, is refused, 409;
        - a release a cluster node claimed (``node:<id>``) is refused while that node's heartbeat is
          fresh, 409, and when the heartbeats cannot be read, 503, or are not read by this engine,
          409. A lapsed heartbeat, or no such node, lets it move. A node whose ``node_id`` was not
          pinned comes back under a new id, so its old claims read as lapsed here;
        - any other owner, an engine shard (``shard:<id>``), a plain engine (``engine``), no owner
          at all, or one this gate does not recognise, is a name no heartbeat covers. It moves only
          on ``attest_owner_stopped``, the operator's word that the owning process is stopped,
          which the audit row records; without it, 409.

        It never runs the operation, and it moves only to ``interrupted``, never to an outcome:
        what the release did is still for an operator to record through
        :meth:`resolve_interrupted`. The move is guarded on ``executing`` and on the claim owner
        it judged, and its ``approval.interrupted`` row, against the operator, is in the SAME
        write, so a row that moved or changed owner since moves nothing and answers 409. A write
        fault answers 503 and pages ``audit_write_failed``. ``decided_at`` keeps the claim time.
        The route requires ``approvals:approve`` with a fresh step-up.

        **The original requester is refused, 403**, as :meth:`resolve_interrupted` refuses them,
        comparing user ids (BACKLOG #1540): an interrupt rests on the actor's word that the owner
        is stopped, and the resolve it leads to is closed to the requester for that reason. A row
        with no recorded requester id cannot be checked, so it is refused, 409."""
        row = await self._load(
            approval_id,
            status="executing",
            wrong=lambda current: (
                f"request is {current}; only an executing release can be interrupted here"
            ),
        )
        _refuse_requester(
            row, actor_user_id, noun="interruption", verb="interrupt", done="interrupted"
        )
        liveness = await self._owner_liveness(row, {})
        verdict = _interrupt_verdict(liveness)
        if verdict == "refused":
            raise ApprovalError(*_INTERRUPT_REFUSED[liveness])
        if verdict == "needs_attestation" and not attest_owner_stopped:
            raise ApprovalError(
                409,
                f"claim owner {scrub_log_argument(str(row.claim_owner))} has no heartbeat to "
                "read, so only an operator can say it is stopped. Check that no engine process "
                "under that name is running, then interrupt again with attest_owner_stopped",
            )
        detail = _audit_detail(
            _stranded_fields(
                row,
                "operator_interrupt",
                liveness=liveness,
                owner_stopped_attested=attest_owner_stopped,
            )
        )
        moved = await self._shielded(
            self._decide_or_503(
                approval_id,
                what="interrupt",
                retry="If the release still reads executing, interrupt it again",
                status="interrupted",
                approver=row.approver,
                from_status="executing",
                from_claim_owner=row.claim_owner,
                decided_at=_claim_time(row, self._clock),
                audit=AuditAppend(
                    "approval.interrupted", actor=actor, detail=detail, client=client
                ),
            ),
            approval_id,
        )
        if not moved:
            raise ApprovalError(
                409,
                "the release is no longer executing under the owner judged; list it again",
            )
        log.warning(
            "approval %s: interrupted by %s while 'executing' under claim owner %s (%s); it now "
            "waits for a resolve",
            approval_id,
            scrub_log_argument(actor),
            scrub_log_argument(str(row.claim_owner)),
            liveness,
        )
        return {
            "operation": row.operation,
            "requested_by": row.requester,
            "approved_by": row.approver,
            "claim_owner": row.claim_owner,
            "liveness": liveness,
            "status": "interrupted",
        }

    async def _owner_liveness(
        self, row: ApprovalRow, heartbeats: dict[str, OwnerLiveness]
    ) -> OwnerLiveness:
        """What :meth:`interrupt_stranded` judges of ``row``'s owner (its docstring has the
        tiers). ``heartbeats`` caches each node's verdict across one listing."""
        if _releasing_in_process(row.id):
            return "releasing_here"
        prefix, _, node_id = (row.claim_owner or "").partition(":")
        if prefix != "node" or not node_id:
            return "attestation_required"
        if node_id not in heartbeats:
            heartbeats[node_id] = await self._node_heartbeat(node_id)
        return heartbeats[node_id]

    async def _node_heartbeat(self, node_id: str) -> OwnerLiveness:
        """The heartbeat verdict on cluster node ``node_id``. A failed read is logged, throttled,
        and reads as unreadable, which refuses: an unread heartbeat may be a live one."""
        if self._node_liveness is None:
            return "owner_heartbeat_unavailable"
        try:
            fresh = await self._node_liveness(node_id)
        except _READ_DEFECTS:
            raise  # a defect, not an outage
        except Exception as exc:  # noqa: BLE001 - every coordinator backend raises its own type
            if self._read_faults_reported.due("the cluster heartbeats"):
                log.error("approvals: the cluster heartbeats could not be read", exc_info=exc)
            return "owner_heartbeat_unreadable"
        if fresh is None:
            return "owner_heartbeat_unavailable"
        return "owner_heartbeat_fresh" if fresh else "owner_heartbeat_lapsed"

    async def _decide_or_503(
        self,
        approval_id: str,
        *,
        what: str,
        retry: str,
        status: str,
        approver: str | None,
        audit: AuditAppend,
        from_status: str = "pending",
        from_claim_owner: ClaimOwnerGuard = ANY_CLAIM_OWNER,
        decided_at: float | None = None,
    ) -> bool:
        """``decide_pending_approval`` with its audit row in the same write, and a fault answered
        as 503 rather than a raw 500 (vault BACKLOG #2255). Used where nothing has run yet, so a
        refusal is the right answer. ``what`` names the decision in the log and the detail;
        ``retry`` tells the caller what to do once the store accepts writes. ``decided_at``
        defaults to now."""
        try:
            return await self._store.decide_pending_approval(
                approval_id,
                status=status,
                approver=approver,
                decided_at=self._clock() if decided_at is None else decided_at,
                from_status=from_status,
                audit=audit,
                from_claim_owner=from_claim_owner,
            )
        except RowSealError as exc:
            # The row changed outside the store after it was read (BACKLOG #2592). The store wrote
            # nothing, so the audit row was not lost: this is a refusal, not a fault.
            await self._approval_seal_failed(approval_id)
            raise ApprovalError(409, _SEAL_REFUSAL) from exc
        except Exception as exc:  # noqa: BLE001 - every store backend raises its own type
            raise self._store_fault(
                approval_id, exc, what=what, action=audit.action, retry=retry
            ) from exc

    def _store_fault(
        self, approval_id: str, exc: Exception, *, what: str, action: str, retry: str
    ) -> ApprovalError:
        """Log and page a fault on a status write made before anything ran, and return the 503
        that answers it (vault BACKLOG #2255). The status and its ``action`` audit row are one
        write, so usually neither landed. A COMMIT can land despite the error, and docs/SECURITY.md
        lists at least those cases. The store cannot say which of the two refused. So this pages
        ``audit_write_failed`` for any fault on that write, a pool timeout included: the row is
        most likely lost, whatever the cause. The ERROR line beside it carries the exception, not
        the row's detail. ``what`` names the decision in the log and the detail; ``retry`` tells
        the caller what to do."""
        log.error(
            "approval %s: the store failed to record the %s and its %s audit row",
            approval_id,
            what,
            action,
            exc_info=exc,
        )
        self._alert_lost_audit(approval_id, action)
        return ApprovalError(503, f"the store could not record this {what}. {retry}")

    async def _reject_seal_failed(
        self, approval_id: str, found: Any, *, approver: str, client: str | None
    ) -> dict[str, Any]:
        """Reject a ``pending`` request whose row failed its seal (BACKLOG #3638).

        One store write, :meth:`~messagefoundry.store.base.Store.reject_seal_failed_approval`,
        moves it to ``rejected`` under a tombstone seal and appends, in the SAME transaction, the
        ``integrity.authority_seal_failed`` row and ``approval.rejected``. Both are unthrottled: a
        reject is an operator's act on one request, not a read repeated by every page load. The
        ``integrity_drift`` alert is raised once the write has committed. It cannot join the
        transaction, because an alert sink is not a store; raised after, it never reports a
        rejection that rolled back. It goes under a subject of its own, one per request
        (:data:`~messagefoundry.pipeline.alerts.AUTHORITY_SEAL_REJECTED_SUBJECT`), so a report
        inside the notifier's cooldown cannot hold it back, and a reject counts once toward
        escalation. The write and the alert run as one shielded unit, so a cancelled caller cannot
        leave a committed rejection without its alert.

        The expiry is not tested, because ``expires_at`` is one of the unverified values. The
        store moves only a row it reads ``pending`` and failing that still carries the seal this
        read found. It compares only the status and the seal, so another column changed after this
        read, with the seal left alone, is tombstoned as it then stands. The tombstone overwrites
        the row's ``approver``, ``decided_at`` and seal, so the ``integrity.authority_seal_failed``
        row keeps them as this read found them, under ``prior``, for whoever investigates; the params are left in
        the row as found and are never copied. ``approval.rejected`` holds the id and
        ``seal_failed`` only. The answer names the stored operation and requester, unverified,
        for the caller's page.

        One reject writes one seal-failure row and raises one alert, so the gate's read does not
        report (BACKLOG #3638). A write that commits nothing has written no row, so each such
        outcome reports through :meth:`_approval_seal_failed` instead, throttled as a read's
        report is, inside the shielded unit (the Lander's decision of 2026-10-26). A row that
        moved, was settled or changed since the read answers 409. A store fault answers 503, logs
        and pages ``audit_write_failed`` for ``approval.rejected`` as any decision's fault does
        (:meth:`_store_fault`), before the report, whose own audit write may wait out a store
        timeout. A defect in the call (:data:`_READ_DEFECTS`) is raised as it is, so a bug is not
        answered as an outage to retry."""
        reason = (
            f"an {APPROVAL_KIND} request failed its integrity check and was rejected"
            f" (approval {scrub_log_argument(approval_id)})"
        )
        prior = {name: found[name] for name in ("approver", "decided_at", "seal")}
        audits = (
            AuditAppend(
                AUTHORITY_SEAL_FAILED_ACTION,
                actor="system",
                detail=_audit_detail(
                    {
                        "kind": APPROVAL_KIND,
                        "approval_id": approval_id,
                        "act": "reject",
                        "prior": prior,
                    }
                ),
                client=None,
            ),
            AuditAppend(
                "approval.rejected",
                actor=approver,
                detail=json.dumps({"approval_id": approval_id, "seal_failed": True}),
                client=client,  # ADR 0150: the rejecting approver's address
            ),
        )

        async def _write_then_alert() -> bool:
            try:
                moved = await self._store.reject_seal_failed_approval(
                    approval_id,
                    approver=approver,
                    decided_at=self._clock(),
                    seal_read=found["seal"],
                    audits=audits,
                )
            except _READ_DEFECTS:
                await self._approval_seal_failed(approval_id)
                raise  # a defect in the write path, not an outage
            except Exception as exc:  # noqa: BLE001 - every store backend raises its own type
                fault = self._store_fault(
                    approval_id,
                    exc,
                    what="rejection",
                    action="approval.rejected",
                    retry="If the request still reads pending, reject it again once the store "
                    "accepts writes",
                )
                await self._approval_seal_failed(approval_id)
                raise fault from exc
            if moved:
                log.warning("%s", reason)
                subject = f"{AUTHORITY_SEAL_REJECTED_SUBJECT}:{scrub_log_argument(approval_id)}"
                authority_seal_alert(self._alert_sink, subject=subject)(reason)
            else:
                await self._approval_seal_failed(approval_id)
            return moved

        moved = await self._shielded(_write_then_alert(), approval_id)
        if not moved:
            raise ApprovalError(409, "request was already decided, or changed since it was read")
        return {
            "operation": str(found["operation"]),
            "requested_by": str(found["requester"]),
            "rejected_by": approver,
        }

    async def _require_pending(self, approval_id: str, *, report: bool = True) -> ApprovalRow:
        row = await self._load(
            approval_id,
            status="pending",
            wrong=lambda current: f"request is already {current}",
            report=report,
        )
        if row.expires_at is not None and row.expires_at <= self._clock():
            raise ApprovalError(409, "request has expired")
        return row

    # --- the request loaders (BACKLOG #2592) -------------------------------------------------------

    async def _load(
        self, approval_id: str, *, status: str, wrong: Callable[[str], str], report: bool = True
    ) -> ApprovalRow:
        """The request ``approval_id`` names, in ``status``, its integrity seal checked. With
        :meth:`_verified_rows` and :meth:`_read_back_request`, which checks what it reads through
        :meth:`_verified`, the only readers of the store's request readers in this gate;
        ``tests/test_approval_seal.py`` holds that. Raises 404 for no such request, 409 with
        ``wrong(<its status>)`` for one in another status, and 409 for one that fails its seal,
        which is reported.

        The status is compared before the seal is checked. A decided row is acted on by nothing, so
        a stale click on one, or on one written before the seal, answers "already decided" rather
        than raising a tamper alarm. A status changed outside the store can only refuse here: a row
        that reads as wanted is still checked whole.

        The seal refusal is a :class:`_SealRefusal` carrying the row read, so :meth:`reject` can
        close it (BACKLOG #3638). ``report=False`` leaves the report to that caller, which then
        owes one on every path that does not end in its own (:meth:`_reject_seal_failed`)."""
        found = await self._read(
            self._store.get_pending_approval(approval_id), what="this approval request"
        )
        if found is None:
            raise ApprovalError(404, "no such approval request")
        if str(found["status"]) != status:
            raise ApprovalError(409, wrong(scrub_log_argument(str(found["status"]))))
        row = await self._verified(found, report=report)
        if row is None:
            raise _SealRefusal(found)
        return row

    async def _verified_rows(
        self, found: Iterable[Any], *, failed: list[Any] | None = None
    ) -> list[ApprovalRow]:
        """The rows of a request read whose seal holds, in order. Each one that fails is reported
        and left out; with ``failed``, it is also appended there as read, unchecked, for a caller
        that lists it flagged (BACKLOG #3639) and acts on none of its values."""
        out: list[ApprovalRow] = []
        for each in found:
            row = await self._verified(each)
            if row is not None:
                out.append(row)
            elif failed is not None:
                failed.append(each)
        return out

    async def _verified(self, found: Any, *, report: bool = True) -> ApprovalRow | None:
        """``found`` as a checked :class:`ApprovalRow`, or ``None`` when its seal fails, which is
        reported unless ``report`` is False. Its params and requester id are what a release acts on
        and what the self-approval refusal compares, so a row changed outside the store acts on
        nothing. A Vault transit Outage raises a 503 :class:`ApprovalError` instead, reported by
        :meth:`_approval_seal_outage` whatever ``report`` says: a page, and a best-effort,
        throttled audit row under the actor ``system``, which may not be written."""
        try:
            row = ApprovalRow.from_mapping(found)
        except RowSealError:
            if report:
                await self._approval_seal_failed(str(found["id"]))
            return None
        try:
            held = await approval_seal_ok_async(self._store.row_sealer(), row)
        except TransitSealUnverifiableError as exc:
            # ADR 0217 (a): Unverifiable denies like Forged, under its own audit action and page.
            if report:
                await self._approval_seal_unverifiable(row.id, exc)
            return None
        except TransitSealUnavailableError as exc:
            # ADR 0217, the Outage row: record no seal failure, page, start a best-effort,
            # throttled system row unless the check was unreachable, and answer 503 without
            # waiting on that row. A read-back after a write
            # or a release meets this too, so the text says only what was not checked, never what
            # was not done.
            self._approval_seal_outage(row.id, unreachable=exc.unreachable)
            raise ApprovalError(
                503,
                "an approval request's integrity seal could not be checked through Vault "
                "transit; try again later",
                headers={"Retry-After": str(TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS)},
            ) from exc
        if held:
            return row
        if report:
            await self._approval_seal_failed(row.id)
        return None

    async def _approval_seal_unverifiable(
        self, approval_id: str, exc: TransitSealUnverifiableError
    ) -> None:
        """Report a request whose seal Vault transit could not verify (ADR 0217 (a)), as
        :meth:`_approval_seal_failed` reports a Forged one: a WARNING, an
        :data:`AUTHORITY_SEAL_UNVERIFIABLE_ACTION` audit row carrying the triage versions, and a
        page through the store's :class:`~messagefoundry.store.row_seal.SealPager` under the row's
        capped Unverifiable subject. Throttled per request, on a throttle of its own so a report of
        one cause never holds back the other's (ADR 0217, *The four answers*). A failed audit
        write is logged and paged, not raised."""
        if not self._seal_unverifiable_reported.due(approval_id):
            return
        ref = scrub_log_argument(approval_id)
        reason = (
            f"an {APPROVAL_KIND} request's integrity seal could not be verified by Vault transit"
            f" and it acts on nothing (approval {ref})"
        )
        log.warning("%s", reason)
        # The page first, so an audit write that raises a defect cannot skip it.
        pager = getattr(self._store, "seal_pager", None)
        if callable(pager):
            pager().unverifiable(APPROVAL_KIND, approval_id, reason)
        await self._record_audit_soft(
            ref,
            AUTHORITY_SEAL_UNVERIFIABLE_ACTION,
            actor="system",
            detail=json.dumps(
                {
                    "kind": APPROVAL_KIND,
                    "approval_id": approval_id,
                    "stored_version": exc.stored_version,
                    "probe_version": exc.probe_version,
                }
            ),
            client=None,
            context="a request's integrity seal could not be verified",
        )

    def _approval_seal_outage(self, approval_id: str, *, unreachable: bool) -> None:
        """Report a Vault transit Outage met checking request ``approval_id``'s seal (ADR 0217,
        *The four answers*): a page under the shared ``authority-seal-transit`` subject, every
        time; a WARNING, throttled as :meth:`_read` throttles a store fault's, since the queue reads
        on every page load; and a best-effort, throttled
        :data:`APPROVAL_SEAL_CHECK_UNAVAILABLE_ACTION` row under the actor ``system``, which records
        no seal failure. The row names the request whose seal went unchecked, not who was refused
        or for what act, and is throttled per request: an attempt spends the slot whether or not it
        lands, so a Vault that stays down is not asked for an audit MAC on every page load. A
        failed audit write is logged and paged under its own key, not raised: during an Outage the
        append may fail too, and the 503 still stands.

        When ``unreachable`` (a connection error, a timeout, or a gateway or server timeout reply
        (HTTP 408 or 504), :attr:`TransitSealUnavailableError.unreachable`) the row is not tried,
        and is logged and paged as lost, so this refusal does not wait on an audit append or hold
        the store's writer lock for its MAC; its pages may still make Transit calls of their own
        (see :meth:`_alert_lost_audit`). Otherwise the write is started as a task the gate tracks
        in ``_inflight``, which :meth:`drain` waits for, and is not awaited: the 503 does not wait
        on it, and no caller, cancelled or not, can drop it with no record.

        The text names what was not checked and no outcome, and never says Vault did not answer:
        this check also runs on the gate's read-back after a write or a release
        (:meth:`_read_back_request`), where an operation may have run, and Vault may have answered
        with a refusal the probe could not clear (ADR 0217 (c) item 4)."""
        reason = (
            f"an {APPROVAL_KIND} request's integrity seal could not be checked through Vault"
            " transit, so nothing this check read from it is acted on"
        )
        if self._read_faults_reported.due("transit-outage"):
            log.warning("%s", reason)
        pager = getattr(self._store, "seal_pager", None)
        if callable(pager):
            pager().outage(reason)
        if not self._seal_outage_reported.due(approval_id):
            return
        ref = scrub_log_argument(approval_id)
        detail = json.dumps({"kind": APPROVAL_KIND, "approval_id": approval_id})
        context = "a request's integrity seal could not be checked through Vault transit"
        # Its own key, so a lost row of this best-effort kind cannot fold into, and throttle, the
        # page for a lost approval.requested or outcome row on the same request, which a read-back
        # after a failed write raises next (as approval:<id>:resolve is kept apart).
        alert_key = f"approval:{ref}:seal-check"
        if unreachable:
            # Under vault_transit the append's audit MAC is a Transit call made under the store's
            # writer lock, so against a Vault that the check could not reach it would hold that
            # lock until the same timeout again. The row is not tried: it is lost, and reported as
            # the gate reports any lost row.
            log.error(
                "approval %s: %s, but its %s audit row was not tried, since the Transit call "
                "failed at the connection level or timed out and the audit append's MAC goes "
                "through Transit. Lost detail: %s",
                ref,
                context,
                APPROVAL_SEAL_CHECK_UNAVAILABLE_ACTION,
                scrub_log_argument(detail),
            )
            self._alert_lost_audit(ref, APPROVAL_SEAL_CHECK_UNAVAILABLE_ACTION, key=alert_key)
            return
        # Started, not awaited, so the 503 does not wait on the append (on the restart reconcile's
        # path that wait would sit under _owner_lock). Tracked in _inflight, as _shielded tracks
        # its writes, so drain() waits for it and the loop's weak reference cannot drop it: the
        # write lands, or its failure is logged and paged by _record_audit_soft, or a cancel or
        # an escaped error is logged by _log_orphaned_write.
        task = asyncio.ensure_future(
            self._record_audit_soft(
                ref,
                APPROVAL_SEAL_CHECK_UNAVAILABLE_ACTION,
                actor="system",
                detail=detail,
                client=None,
                context=context,
                alert_key=alert_key,
            )
        )
        # The scrubbed id, as every log line here uses: drain() and the orphan log print it, and
        # it comes from a row whose seal went unchecked.
        self._inflight[task] = ref
        task.add_done_callback(self._forget)
        task.add_done_callback(lambda t: _log_orphaned_write(t, ref))

    async def _approval_seal_failed(self, approval_id: str) -> None:
        """Report a request whose row failed its integrity seal (BACKLOG #2592): a WARNING, an
        ``integrity.authority_seal_failed`` audit row and an ``integrity_drift`` alert, at most once
        per :data:`SEAL_FAILURE_REPORT_INTERVAL_SECONDS` per request, as the auth service reports
        the rows it checks. The report names the request by its id, never a row value. A failed
        audit write is logged and paged, not raised, so it does not turn a refusal into an error."""
        if not self._seal_failures_reported.due(approval_id):
            return
        # The id comes from the row that failed, so it is scrubbed before it reaches a log line or
        # an alert (CodeQL py/log-injection).
        ref = scrub_log_argument(approval_id)
        reason = (
            f"an {APPROVAL_KIND} request failed its integrity check and acts on nothing"
            f" (approval {ref})"
        )
        log.warning("%s", reason)
        await self._record_audit_soft(
            ref,
            AUTHORITY_SEAL_FAILED_ACTION,
            actor="system",
            detail=json.dumps({"kind": APPROVAL_KIND, "approval_id": approval_id}),
            client=None,
            context="a request failed its integrity seal",
        )
        authority_seal_alert(self._alert_sink)(reason)

    def _label(self, operation: str) -> str:
        op = self._ops.get(operation)
        return op.label if op is not None else operation
