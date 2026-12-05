# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Dry-run a wiring Registry against messages — pure routing/handling, no I/O.

Runs a message through an inbound connection's Router and Handler(s) exactly as the engine would,
but with **no store, connectors, network, or ACK** — capturing the routing decision, the disposition
(RECEIVED/UNROUTED/FILTERED/NOT_DEPLOYED/ERROR), and the payload each Handler *would* send. This
powers the IDE Test Bench and the ``dryrun`` CLI. The routing core (:func:`route_message`) is shared
with the live engine (:class:`~messagefoundry.pipeline.wiring_runner.RegistryRunner`) so both route
identically, and the pre-routing decode + guards are shared through
:mod:`messagefoundry.pipeline.ingress_guards` so both admit and refuse identically (BACKLOG #1689).
"""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, NamedTuple, Protocol, cast

from messagefoundry.author_output import runs_author_code
from messagefoundry.config.code_sets import CodeSetError, load_code_set
from messagefoundry.config.models import ConnectorType, ContentType
from messagefoundry.config.run_context import RunContext, run_contexts
from messagefoundry.config.wiring import (
    META_MAX_BYTES,
    META_MAX_KEYS,
    EnvRef,
    HandlerAccepts,
    HandlerFn,
    HandlerResult,
    InboundConnection,
    Registry,
    RouterFn,
    Send,
    SetMeta,
    SetState,
    StateValue,
    WiringError,
    accepts_verdict,
    check_router_names,
    exact_send,
    exact_set_meta,
    handler_item_fault,
    handler_result_items,
    recheck_state_value,
    send_text,
)
from messagefoundry.parsing import (
    HL7PeekError,
    Message,
    Peek,
    RawMessage,
    split_batch,
    summarize,
    validate,
)
from messagefoundry.parsing.peek import DEFAULT_MAX_MESSAGE_BYTES, PEEK_READ_FAULTS
from messagefoundry.parsing.split import _BOM, _BOM_BYTES, one_message_bytes
from messagefoundry.parsing.validate import warm_validation
from messagefoundry.pipeline._sandbox_codec import build_payload
from messagefoundry.pipeline.ingress_guards import (
    IngressGuardError,
    carry_binary_ingress,
    check_binary_size,
    decode_ingress,
    doc_ref_marker_refusal,
    peek_max_bytes,
    store_safe_raw,
    strict_validate_timeout,
    strict_validation_due,
)
from messagefoundry.pipeline.sandbox import SandboxMode, SandboxSession, run_sandboxed
from messagefoundry.redaction import safe_name
from messagefoundry.store import MessageStatus
from messagefoundry.store.metadata import encode_reference_value
from messagefoundry.store.reference_keys import (
    ReferenceSnapshotRefused,
    refuse_unstorable_reference_keys,
)

__all__ = [
    "DeliveryPreview",
    "StateOpPreview",
    "MetaOpPreview",
    "TransformOutcome",
    "RouteOutcome",
    "DryRunResult",
    "TraceHook",
    "route_message",
    "route_only",
    "transform_one",
    "disposition_for",
    "dry_run",
    "dry_run_reference_view",
    "select_inbound",
    "AmbiguousInboundError",
    "NoInboundError",
    "UnknownInboundError",
    "read_messages",
    "read_message_sets",
    "split_messages",
    "MAX_FIXTURE_FILE_BYTES",
    "fixture_cap",
    "read_fixture",
]

log = logging.getLogger(__name__)

#: Default largest fixture FILE ``dryrun`` and ``check`` will read (ASVS 5.1.1, BACKLOG #1127; the
#: IDE file pickers that feed this reader are listed in ``docs/CONNECTIONS.md``). It is the engine's
#: per-message ceiling. :func:`fixture_cap` raises it for a graph whose inbound sets a larger
#: ``max_message_bytes``, so a fixture the engine would admit is never refused by its own preview.
MAX_FIXTURE_FILE_BYTES = DEFAULT_MAX_MESSAGE_BYTES


def fixture_cap(registry: Registry | None = None) -> int:
    """The fixture-file cap for ``registry``: :data:`MAX_FIXTURE_FILE_BYTES`, or the largest
    per-inbound ``max_message_bytes`` when one is set higher (a streaming inbound, ADR 0105)."""
    caps = [MAX_FIXTURE_FILE_BYTES]
    if registry is not None:
        caps.extend(
            ic.max_message_bytes for ic in registry.inbound.values() if ic.max_message_bytes
        )
    return max(caps)


def read_fixture(
    path: Path, cap: int, *, advice: str = "split it into smaller fixture files"
) -> bytes:
    """``path``'s bytes, or ``ValueError`` when it is over ``cap`` or cannot be read.

    Refuses on the size the file reports before reading, then reads at most one byte past what is
    left of the cap, so an oversized file, or one that grows while it is read, never lands in memory
    whole. An unreadable path (a directory named ``*.hl7``, a permission error) is a ``ValueError``
    naming the file by its :func:`~messagefoundry.redaction.safe_name` label, so every caller reports
    it rather than raise a traceback. ``advice`` ends the over-cap message; ``check`` passes its own
    for a fixture's ``.expect`` sidecar."""
    too_big = f"{path} is over the {cap}-byte dry-run file cap; {advice}"
    try:
        with path.open("rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            if size > cap:
                raise ValueError(too_big)
            data = fh.read(size + 1)
            if len(data) > size:
                data += fh.read(cap + 1 - len(data))
    except OSError as exc:
        # Never the error's own text, which quotes the path: `check` writes this into a CI log,
        # and a fixture's folder or name can be built from a patient value (vault BACKLOG #3340).
        # A sidecar is named as one, since `.expect` is no suffix the label keeps.
        what = (
            f"the .expect sidecar of fixture {safe_name(path.stem)}"
            if path.suffix == ".expect"
            else f"fixture {safe_name(path.name)}"
        )
        raise ValueError(f"cannot read {what}: {exc.strerror or type(exc).__name__}") from exc
    if len(data) > cap:
        raise ValueError(too_big)
    return data


class TraceHook(Protocol):
    """An optional observer the traced dry-run (ADR 0072) passes in to wrap the Router/Handler call.

    When a ``tracer`` is supplied, :func:`route_only` / :func:`transform_one` invoke the Router/Handler
    **through** the hook instead of calling it directly, so the hook can install ``sys.settrace`` around
    exactly that call. The hook is a *pure observer* — it re-raises any exception, and
    ``trace_router``/``trace_handler`` return the callable's result unchanged — so the traced path is
    byte-identical to the default (``tracer=None``). ``trace_accepts`` returns the verdict as a bool,
    read through :func:`~messagefoundry.config.wiring.accepts_verdict` as the untraced path reads it,
    so a verdict that function refuses raises ``TypeError`` there too (BACKLOG #5514). The concrete
    implementation lives in :mod:`messagefoundry.pipeline.dryrun_trace`; this Protocol keeps ``dryrun``
    free of any dependency on it (one-way import)."""

    def trace_router(
        self, fn: RouterFn, name: str, payload: Message | RawMessage
    ) -> list[str] | str | None: ...

    def trace_handler(
        self, fn: HandlerFn, name: str, payload: Message | RawMessage
    ) -> HandlerResult: ...

    def trace_accepts(
        self, pred: HandlerAccepts, name: str, payload: Message | RawMessage
    ) -> bool: ...


def _handler_names(result: list[str] | str | None) -> list[str]:
    if result is None:
        return []
    return [result] if isinstance(result, str) else list(result)


def _partition(
    result: HandlerResult, hname: str
) -> tuple[list[Send], list[SetState], list[SetMeta]]:
    """Split a Handler's return into (deliveries, state writes, metadata writes) — ADR 0005 + ADR 0081.

    A Handler may return :class:`Send`\\ s, :class:`SetState`\\ s and/or :class:`SetMeta`\\ s — a single
    value, **any non-``str`` iterable** of them (list, tuple, set, generator — BACKLOG #341), or
    ``None``. ``Send``-only returns yield ``([...], [], [])`` — backward compatible. An EMPTY container
    (``[]`` / ``()`` / ``set()``) partitions to ``([], [], [])``, so the documented ``return []`` /
    ``return ()`` filter idiom keeps **filtering** — it neither delivers nor raises.

    :func:`~messagefoundry.config.wiring.handler_result_items` is the single materialization rule, and
    the sandbox child applies the SAME one, so ``[sandbox].mode`` never changes **which** ``Send``\\ s a
    Handler delivers. Order is the container's: an ordered one delivers in its order under either mode,
    while a ``set`` has no defined iteration order at all — see that function for why, and why the docs
    steer authors away from it.

    Anything else **raises** ``ValueError`` naming the handler and the offending type (BACKLOG #1687)
    rather than falling out of all three filters and vanishing — see
    :func:`~messagefoundry.config.wiring.handler_item_fault` for what that used to cost. The raise is
    deliberately the SAME shape as this function's caller already uses for an over-cap ``SetMeta`` bag
    and for a ``Send`` to an unknown outbound: a transform-time authoring error, post-ACK, so the
    transform stage routes it to the internal-error policy (ERROR / dead-letter, replayable, no NAK).
    The sandbox child applies that same shared rule, so it rejects exactly these values (ADR 0087)."""
    if result is None:
        return [], [], []
    materialized = handler_result_items(result)
    items: list[object] = [result] if materialized is None else materialized
    for item in items:
        fault = handler_item_fault(item)
        if fault is not None:
            raise ValueError(f"handler {hname!r} {fault}")
    sends = [it for it in items if isinstance(it, Send)]
    state_ops = [it for it in items if isinstance(it, SetState)]
    meta_ops = [it for it in items if isinstance(it, SetMeta)]
    return sends, state_ops, meta_ops


def _payload(raw: str | bytes, content_type: str) -> Message | RawMessage:
    """The object a Router/Handler receives (ADR 0004): a mutable HL7 :class:`Message` for ``hl7v2``,
    or a verbatim :class:`RawMessage` (``.raw``/``.text``/``.json()``) for any other ``content_type``.

    Each call yields a **fresh** object. For ``hl7v2`` that isolation is load-bearing: a Handler
    *mutates* its :class:`Message`, so every consumer must get its own parse (one parse per consumer
    was measured cheaper than parse-once-then-deep-copy when python-hl7 was the parser; not re-measured
    on the built-in parser, whose lazy split only makes a parse cheaper). A :class:`RawMessage` is read-only, so it is safe to *share* across consumers of the
    same message (see :func:`_shareable_payload`).

    The construction itself lives in :func:`~messagefoundry.pipeline._sandbox_codec.build_payload` so
    the sandbox worker child rebuilds the **same** object rather than a look-alike that could drift
    (the child must not import this module — it would pull ``messagefoundry.store`` into the sandboxed
    process, which the forbidden-import guard denies)."""
    return build_payload(raw, content_type)


def _shareable_payload(raw: str | bytes, content_type: str) -> Message | RawMessage | None:
    """A single payload object safe to reuse across a router + every handler of *one* message, or
    ``None`` when no such object exists and each consumer must build its own.

    A non-HL7 :class:`RawMessage` is treated as read-only *by convention* (a Router/Handler/predicate
    reads ``.raw``/``.text``/``.json()`` and returns a fresh output string; ``.raw`` is a plain writable
    attribute, so the contract is enforced by the no-mutation rule, not by the type), so one instance
    serves the whole fan-out — building it once avoids re-decoding/re-constructing it per handler on a
    high-fan-out non-HL7 feed. Because it IS shared, a consumer that broke the convention and mutated
    ``.raw`` would be visible to later consumers of the same message. An HL7 :class:`Message` is *mutable*
    (Handlers transform it in place), so it cannot be shared: this returns ``None`` and each consumer
    re-parses (the optimal isolation strategy — see :func:`_payload`).

    The object is :func:`build_payload`'s, the one construction every consumer and the sandbox child
    use, rather than a copy of its non-HL7 branch that could drift from it (BACKLOG #6819)."""
    if content_type == ContentType.HL7V2.value:
        return None
    return build_payload(raw, content_type)


#: The ``content_type`` values whose bodies are base64-carried bytes (ADR 0028), as strings, since
#: :func:`transform_one` takes the type by value and need not be handed a known one.
_BINARY_CONTENT_TYPE_VALUES = frozenset(ct.value for ct in ContentType if ct.is_binary)


def _carry_or_decode(raw: str | bytes, ic: InboundConnection) -> str:
    """``raw`` carried or decoded for ``ic``: base64-carried for a binary type, otherwise decoded
    with the declared charset and run through :func:`decode_ingress`'s post-decode checks
    (BACKLOG #1689). Raises :class:`IngressGuardError` for a body either refuses. These are not
    all of the listener's guards: at least the declared-type sniff, the HL7 peek, the HL7 size
    bound, strict validation, the doc-ref marker refusal and document detach do not run here."""
    return carry_binary_ingress(raw, ic) if ic.content_type.is_binary else decode_ingress(raw, ic)


def _listener_body(raw: str | bytes, ic: InboundConnection) -> str | bytes:
    """A ``bytes`` ``raw`` in the form the listener hands ``ic``'s Router (BACKLOG #6819).

    The live engine routes only a ``str``, and :func:`build_payload` decodes ``bytes`` as UTF-8
    (``Message.parse`` with replacement for HL7), so without this a DICOM or latin-1 body raised
    ``UnicodeDecodeError``, a binary body that was valid UTF-8 reached the Handler uncarried, and a
    latin-1 HL7 body reached it with its accented letters replaced. A ``str`` passes through
    unchanged, taken to be in routed form already."""
    if isinstance(raw, str):
        return raw
    return _carry_or_decode(raw, ic)


def _handler_body(raw: str | bytes, content_type: str) -> str:
    """A ``bytes`` ``raw`` in routed form for :func:`transform_one`, which has no inbound
    (BACKLOG #6819).

    A binary type's bytes need no charset, so they are size-bounded and base64-carried as
    :func:`carry_binary_ingress` carries them. A text type's bytes, HL7 included, need the
    inbound's charset, which does not reach this call, so they are refused with a ``TypeError``,
    the caller's fault rather than the body's, instead of decoded by a guess."""
    if isinstance(raw, str):
        return raw
    if content_type in _BINARY_CONTENT_TYPE_VALUES:
        check_binary_size(raw)
        return RawMessage.from_bytes(raw, content_type).raw
    raise TypeError(
        f"transform_one takes a {content_type!r} body as str: decoding bytes needs the inbound's "
        "charset, so decode them with decode_ingress, or call route_message"
    )


@dataclass(frozen=True)
class DeliveryPreview:
    """What a Handler would deliver (no send happens).

    ``to`` names a known **outbound** connection (the body is delivered there) **or** a **pass-through
    (PT) inbound** (ADR 0013, generalized) — an internal inbound whose own Router re-routes the body.
    ``is_passthrough`` distinguishes the two so the transform handoff produces an outbound row vs. a
    re-ingressed child INGRESS row on the PT channel; it defaults ``False`` so every existing outbound
    delivery is byte-identical."""

    to: str
    payload: str
    is_passthrough: bool = False
    # True when a live MLLP or TCP send would refuse this payload before any dial and dead-letter
    # the row (vault BACKLOG #2824); the refusal itself is in the result's ``error``.
    refused: bool = False


@dataclass(frozen=True)
class StateOpPreview:
    """A state write a Handler would declare (ADR 0005) — captured for the dry-run, applied nowhere.

    ``value`` is the would-be-stored value; it may carry PHI (e.g. an MRN→anon mapping), so the CLI
    gates it behind ``--show-phi`` exactly like a delivery payload."""

    namespace: str
    key: str
    value: Any


@dataclass(frozen=True)
class MetaOpPreview:
    """A per-message metadata write a Handler would declare (ADR 0081, BACKLOG #150) — captured for the
    dry-run, applied nowhere. Both members are message-derived in the general case (a Handler is free to
    build either from a field), so the CLI redacts **key and value alike** unless ``--show-phi`` is
    passed — the same gate, on the same two members, as a :class:`StateOpPreview`.

    The gate had nothing to gate until BACKLOG #1692: neither ``dry_run`` path passed ``meta_ops`` to
    its :class:`DryRunResult`, so the field was empty whatever a Handler declared, and the CLI printed
    no ``meta_ops`` key at all. This docstring asserted the gate throughout that window."""

    key: str
    value: str


class TransformOutcome(NamedTuple):
    """What one Handler run produced — the return of :func:`transform_one`.

    A tuple (not a dataclass) so the three engine call sites and the dry-run keep indexing/unpacking it
    like the ``(deliveries, state_ops, meta_ops)`` triple it grew from; ``declined`` is the 4th member.

    ``declined`` names — **one entry per declined** :class:`~messagefoundry.config.wiring.Send`, in Send
    order, duplicates kept — the destinations this Handler addressed that are present in the graph but
    **not deployed** (#233, ADR 0111). They are deliberately NOT in ``deliveries``: a
    :class:`DeliveryPreview` is what a caller turns into an outbound-stage row, so keeping the decline
    out of that list is what structurally prevents a row from ever queueing to a lane with no delivery
    worker. It is a SEPARATE list rather than a silent omission because a decline that no caller can see
    would be an accept-and-drop (CLAUDE.md §12) — the caller MUST record it (the live engine persists a
    per-destination event + the NOT_DEPLOYED disposition from it)."""

    deliveries: list[DeliveryPreview]
    state_ops: list[StateOpPreview]
    meta_ops: list[MetaOpPreview]
    declined: list[str]


def _accepted(
    registry: Registry,
    names: list[str],
    payload: Message | RawMessage,
    *,
    tracer: TraceHook | None,
    sandbox: SandboxSession | None,
    run_context: RunContext | None,
    origin: tuple[str | bytes, str] | None = None,
) -> list[str]:
    """Drop the handlers whose ``accepts=`` predicate declines this message (ADR 0084).

    A handler with no predicate is always kept, so this is identity on today's graphs. The predicates
    of one message all see the **same** ``payload`` object the Router just ran on — the point of the
    seam is to spend *zero* extra work at routing time, and a per-predicate re-parse would re-spend the
    very transactions it exists to recover.

    A predicate MUST NOT mutate the payload (the Router shares the object; mutation would make routing
    order-dependent — :data:`~messagefoundry.config.wiring.HandlerAccepts` states the contract). For an
    **HL7** feed a mutation additionally cannot LEAK downstream: :func:`route_message` shares nothing for
    HL7 (``_shareable_payload`` returns ``None``), so ``route_handoff`` carries the ORIGINAL RAW string
    and :func:`transform_one` re-parses each surviving handler a fresh :class:`Message`. For a **non-HL7**
    feed that structural isolation does NOT hold: ``_shareable_payload`` returns ONE writable
    :class:`RawMessage` shared across the router, every predicate, and every handler — a mutating
    predicate WOULD reach a downstream handler in dry-run (this is the same pre-existing sharing hazard a
    mutating Router has). So on non-HL7 the no-mutation contract is load-bearing, not merely advisory.

    The predicate call sits **bare** — deliberately. Wrapping it in ``except Exception: continue`` would
    turn a broken predicate into a silent decline: the handler quietly stops receiving messages with no
    ``ERROR``, no dead-letter, and no operator-visible disposition — an accept-and-drop (CLAUDE.md §12).
    A raise must propagate out of :func:`route_only` exactly as a Router raise does, into the caller's
    router-stage CONTENT error boundary (dead-letter / ``ERROR``; AC-4).
    """
    kept: list[str] = []
    for hname in names:
        pred = registry.handler_accepts.get(hname)
        if pred is None:
            kept.append(hname)
            continue
        if sandbox is not None and sandbox.mode is not SandboxMode.OFF:
            # ADR 0087 parity: the predicate is user code and must run under the SAME isolation as the
            # Router/Handler it sits beside. Evaluating it here in the parent would let a predicate
            # reach the imports and resources the sandbox exists to deny.
            verdict = bool(
                run_sandboxed(
                    pred,
                    payload,
                    phase="accepts",
                    name=hname,
                    run_context=run_context,
                    session=sandbox,
                    origin=origin,
                )
            )
        else:
            # One refusal for both in-process branches (BACKLOG #5514): an awaitable or iterator
            # verdict with no truth value of its own would read as True and accept every message,
            # so it raises here instead; :func:`accepts_verdict` states which verdicts. The
            # tracer applies it too, so it records no decline for a refused verdict; on its bool
            # this call is one compare.
            verdict = accepts_verdict(
                hname,
                pred(payload) if tracer is None else tracer.trace_accepts(pred, hname, payload),
            )
        if verdict:
            kept.append(hname)
    return kept


@dataclass(frozen=True)
class RouteOutcome:
    """The result of running a Router + its Handlers (without validation/disposition)."""

    handlers: list[str]  # handler names the Router selected ([] = routed nowhere)
    deliveries: list[DeliveryPreview]
    state_ops: list[StateOpPreview] = field(default_factory=list)  # declared writes (ADR 0005)
    meta_ops: list[MetaOpPreview] = field(default_factory=list)  # metadata writes (ADR 0081)
    # Sends addressed to a present-but-NOT-DEPLOYED connection (#233, ADR 0111) — declined, never
    # delivered. Defaulted, so every existing construction is unchanged. See TransformOutcome.declined.
    declined: list[str] = field(default_factory=list)

    @property
    def routed(self) -> bool:
        return bool(self.handlers)


def route_only(
    registry: Registry,
    ic: InboundConnection,
    raw: str | bytes,
    *,
    payload: Message | RawMessage | None = None,
    tracer: TraceHook | None = None,
    sandbox: SandboxSession | None = None,
    run_context: RunContext | None = None,
) -> list[str]:
    """Run ``ic``'s Router and return the handler name(s) it selected (``[]`` = routed nowhere).

    The **router half** of the split routing core (ADR 0001 Step B): it decides *which* handlers take
    the message but runs no transform. Every selected handler is validated to exist — a router naming
    an unknown handler (typo / renamed / removed handler) fails closed **here** (``ValueError``) rather
    than producing a routed-stage row no transform worker can run; on the live path the router worker
    dead-letters/NAK-equivalents it, and dry-run / ``messagefoundry check`` surface the bad name
    (review M-7). The live engine's router worker calls this; the combined :func:`route_message` does too.

    A selected handler that declared an ``accepts=`` predicate (ADR 0084) is then given the chance to
    **decline** the message — the returned list holds only the handlers that will actually take it, so
    a decline never materializes a routed row (0 transactions, not 2). See :func:`_accepted`.

    ``payload`` is an optional pre-built Router input: when given it is used **as-is** instead of
    parsing ``raw`` (a caller that already built the read-only :class:`RawMessage` — see
    :func:`_shareable_payload` — passes it to skip a redundant construct). The caller is responsible
    for the payload being a faithful, *isolated-where-mutable* view of ``raw``; ``None`` (the default)
    keeps the self-parsing behavior, so every existing call site is byte-identical.

    A ``bytes`` ``raw`` is self-parsed carried or decoded as the listener decodes it, and a body
    those guards refuse raises :class:`IngressGuardError` (BACKLOG #6819, :func:`_listener_body`).

    ``tracer`` (ADR 0072) is an optional observer: when given, the Router is invoked **through**
    ``tracer.trace_router`` (which installs ``sys.settrace`` around the call) instead of called directly.
    The hook returns the Router's result unchanged, so the routing decision is byte-identical.

    ``sandbox`` (ADR 0087) optionally isolates the Router in a subprocess: with ``None`` or
    ``mode=off`` the Router runs in-process byte-identically (and the ``tracer`` composes); with
    ``mode=subprocess`` the call is marshalled to the persistent worker (``run_context`` is marshalled
    with it) and a forbidden op / resource-cap / crash raises :class:`SandboxError` — the fail-closed
    handler-name validation below still runs **engine-side** on the returned result. The child also
    applies :func:`~messagefoundry.config.wiring.check_router_names` to a return holding a
    non-``str`` name, for the error text
    only (BACKLOG #5780); the engine-side check stays the control.
    """
    route = registry.routers[ic.router]
    # ADR 0087: only when WE derived the payload from `raw` may the sandbox child rebuild it from
    # (raw, content_type) — a caller-supplied `payload` (route_message's shared RawMessage; public
    # API) is described as the object it actually is, never assumed to equal _payload(raw, ct).
    derived = payload is None
    if payload is None:
        raw = _listener_body(raw, ic)  # also the body the sandbox child rebuilds from (#6819)
        payload = _payload(raw, ic.content_type.value)
    # Built only on the sandboxed branch (`_accepted` reads it only there too), so `mode=off` keeps
    # its "not even an allocation" promise rather than paying for a seam it never crosses.
    origin: tuple[str | bytes, str] | None = None
    raw_result: list[str] | str | None
    if sandbox is not None and sandbox.mode is not SandboxMode.OFF:
        if derived:
            origin = (raw, ic.content_type.value)
        raw_result = cast(
            "list[str] | str | None",
            run_sandboxed(
                route,
                payload,
                phase="router",
                name=ic.router,
                run_context=run_context,
                session=sandbox,
                origin=origin,
            ),
        )
    else:
        raw_result = (
            route(payload) if tracer is None else tracer.trace_router(route, ic.router, payload)
        )
    names = _handler_names(raw_result)
    check_router_names(registry.handlers, ic.router, names)
    # ADR 0084: give each selected handler that declared an `accepts=` predicate the chance to decline
    # BEFORE its routed row exists. Filtering HERE — in the shared routing core — rather than in the
    # router worker is what makes the seam total: all four consumers of route_only (the async live
    # router worker, the fused route twin, dry-run/`check`/Test Bench, and the traced dry-run) pick it
    # up, along with each one's disposition line and CONTENT error boundary, with no change to any of
    # them. A graph with no predicates early-outs on one dict truthiness check (AC-7: byte-identical).
    if not registry.handler_accepts:
        return names
    return _accepted(
        registry,
        names,
        payload,
        tracer=tracer,
        sandbox=sandbox,
        run_context=run_context,
        origin=origin,
    )


def transform_one(
    registry: Registry,
    hname: str,
    raw: str | bytes,
    content_type: str = ContentType.HL7V2.value,
    *,
    payload: Message | RawMessage | None = None,
    tracer: TraceHook | None = None,
    sandbox: SandboxSession | None = None,
    run_context: RunContext | None = None,
) -> TransformOutcome:
    """Run **one** Handler on its own freshly-built payload; return
    :class:`TransformOutcome` — ``(deliveries, state_ops, meta_ops, declined)``.

    The **transform half** of the split routing core (ADR 0001 Step B): a single handler, its own
    payload (a :class:`Message`, or a :class:`RawMessage` when ``content_type`` is non-HL7 — so one
    handler's transforms can't leak into another's), with every ``Send`` target validated against the
    outbound registry. An unknown outbound fails closed **here** (``ValueError``): an undeliverable
    target would otherwise enqueue an outbound row no worker drains (silent accept-and-strand). An
    inadmissible return value fails closed the same way — see :func:`_partition`.

    A ``Send`` naming a **present-but-not-deployed** connection (#233, ADR 0111) is **declined** here
    rather than delivered: it never becomes a :class:`DeliveryPreview`, so no caller can commit an
    outbound-stage row for it, and it lands in ``declined`` for the caller to record. This one seam is
    the whole enforcement point — it is shared by the split transform worker, the ADR-0057 inline
    fast-path, the ADR-0071 fused sync path, and dry-run / ``messagefoundry check`` / the Test Bench,
    exactly as ADR 0084's ``accepts=`` seam (:func:`_accepted`) covers all four consumers of the router
    half. It is keyed on the **registry flag** — a property of the graph, never of live runner state —
    because at-least-once (ADR 0001) requires a crash re-run to re-derive an *identical* delivery set.
    A declined ``Send``'s message is still encoded first, as the sandbox worker encodes it, so an
    ``encode()`` that raises or returns ``bytes`` fails the Handler whatever the target's flag
    (vault BACKLOG #5890).

    A Handler may also return :class:`~messagefoundry.config.wiring.SetState` ops (ADR 0005); they are
    split out (``state_ops``) and applied exactly-once by the store inside the transform handoff (the
    live transform worker passes them to ``transform_handoff(state_ops=...)``). The caller guarantees
    ``hname`` is registered (:func:`route_only` validated it); the live engine's transform worker calls
    this per routed-stage row. Run in process, each returned ``SetState`` value is checked again
    (:func:`~messagefoundry.config.wiring.recheck_state_value`), and a value the Handler made too deep
    or unserializable after building it raises ``WiringError`` naming the Handler.

    ``payload`` is an optional pre-built Handler input; ``None`` (the default) self-parses ``raw``, so
    every existing call site is byte-identical. **Only pass a payload that is safe for this handler to
    mutate in isolation** — a read-only :class:`RawMessage` (see :func:`_shareable_payload`) qualifies
    and may be shared across a message's handlers; a mutable HL7 :class:`Message` must *not* be reused
    across handlers (the caller passes ``None`` for HL7 so each handler re-parses its own).

    A ``bytes`` ``raw`` is base64-carried for a binary type, an oversize one raising
    :class:`IngressGuardError`; for a text type, HL7 included, it is a ``TypeError``, since no
    inbound names its charset here (BACKLOG #6819, :func:`_handler_body`).

    ``tracer`` (ADR 0072) is an optional observer: when given, the Handler is invoked **through**
    ``tracer.trace_handler`` (which installs ``sys.settrace`` around the call) instead of called
    directly. The hook returns the Handler's result unchanged, so the deliveries are byte-identical.
    """
    handle: HandlerFn = registry.handlers[hname]
    # See route_only: `origin` is passed only when this call derived the payload itself.
    derived = payload is None
    if payload is None:
        raw = _handler_body(raw, content_type)  # also the body the sandbox child rebuilds from
        payload = _payload(raw, content_type)
    raw_result: HandlerResult
    in_process = sandbox is None or sandbox.mode is SandboxMode.OFF
    if not in_process:
        raw_result = cast(
            "HandlerResult",
            run_sandboxed(
                handle,
                payload,
                phase="transform",
                name=hname,
                run_context=run_context,
                session=sandbox,
                origin=(raw, content_type) if derived else None,
            ),
        )
    else:
        raw_result = (
            handle(payload) if tracer is None else tracer.trace_handler(handle, hname, payload)
        )
    sends, ops, meta = _partition(raw_result, hname)
    # Every Send encoded first, whatever its target, as the sandbox worker does (wiring.send_text).
    # Only a Send and a SetMeta are made exact text here; a SetState keeps a str subclass.
    sends = [exact_send(send) for send in sends]
    if in_process:
        # Each SetState value again, after the Send encodes, in the sandbox worker's order: the
        # Handler can have deepened or changed a list or dict value after building the SetState.
        # This is the last check, not the last chance to change it: the outcome still holds the
        # live value, which the store encodes at the handoff, so code that changes it later still
        # reaches the store. Under a sandbox the worker ran the same check, and the SetState here
        # was rebuilt from the frame and validated by its own constructor, so it is not repeated.
        for op in ops:
            try:
                recheck_state_value(op.value)
            except WiringError as exc:
                refusal = str(exc)
            else:
                continue
            # Raised outside the handler, so nothing is chained; named like this function's other
            # refusals, as the sandbox's SandboxError names the Handler.
            raise WiringError(f"handler {hname!r} {refusal}")
    meta = [exact_set_meta(m) for m in meta]
    # Cap the handler's metadata contribution (ADR 0081): a runaway bag would bloat the encrypted
    # column. Over-cap is a transform-time code error → the transform worker dead-letters the row.
    if len(meta) > META_MAX_KEYS:
        raise ValueError(
            f"handler {hname!r} returned {len(meta)} SetMeta ops (> {META_MAX_KEYS} per message)"
        )
    meta_bytes = sum(len(m.key.encode()) + len(m.value.encode()) for m in meta)
    if meta_bytes > META_MAX_BYTES:
        raise ValueError(
            f"handler {hname!r} SetMeta payload is {meta_bytes} bytes (> {META_MAX_BYTES} per message)"
        )
    deliveries: list[DeliveryPreview] = []
    declined: list[str] = []
    for send in sends:
        # A Send.to names a known OUTBOUND (deliver there) OR a pass-through (PT) INBOUND (ADR 0013,
        # generalized — re-ingress the body through that internal inbound's own Router). Either fails
        # closed HERE if unknown: an undeliverable target would otherwise enqueue a row no worker drains
        # (silent accept-and-strand). A non-PT inbound is NOT a valid target (only an outbound or a PT).
        tic = registry.inbound.get(send.to)
        foreign_pt = registry.all_pt_inbound
        if tic is not None and tic.spec.type is ConnectorType.PT:
            is_pt, deployed = True, tic.deployed
        elif tic is None and foreign_pt is not None and send.to in foreign_pt:
            # Engine-sharded: a PT ANOTHER shard owns (vault BACKLOG #2755). `inbound` holds only this
            # shard's, so resolve against the pinned whole-config PT map. The child INGRESS row lands
            # in the unified store (ADR 0063) and the owning shard's router worker drains it.
            is_pt, deployed = True, foreign_pt[send.to]
        else:
            is_pt = False
            oc = registry.outbound.get(send.to)
            if oc is None:
                raise ValueError(
                    f"handler {hname!r} sent to unknown outbound/pass-through connection {send.to!r}"
                )
            deployed = oc.deployed
        if not deployed:
            # #233 (ADR 0111): present in the graph, NOT deployed. Skip the DeliveryPreview entirely —
            # the target has no delivery worker, so a row queued to it could only sit forever (and
            # buildup-alert on an intentional state). Recorded in `declined`, never silently dropped.
            declined.append(send.to)
            continue
        deliveries.append(
            DeliveryPreview(to=send.to, payload=send_text(send.message), is_passthrough=is_pt)
        )
    state_ops = [StateOpPreview(namespace=op.namespace, key=op.key, value=op.value) for op in ops]
    meta_ops = [MetaOpPreview(key=m.key, value=m.value) for m in meta]
    return TransformOutcome(deliveries, state_ops, meta_ops, declined)


#: The ``(set name, file path)`` pairs whose skip :func:`dry_run_reference_view` has already logged
#: in this process; the path too, so another config's set of the same name still logs. A test resets it.
_skipped_reference_sets_logged: set[tuple[str, str]] = set()
#: The same, for a set whose keys every store backend refuses (BACKLOG #6613).
_refused_reference_sets_logged: set[tuple[str, str]] = set()


class _PreviewReferenceSet(Mapping[str, Any]):
    """One reference set of a preview view: each value kept as the JSON text the store encodes it
    to, and decoded on every read, so every read returns its own copy, as a read of the live
    engine's reference cache does. A Handler that edits a value it read changes neither the set
    nor a later read of it, in this preview or another one given the same view (BACKLOG #6820)."""

    __slots__ = ("_encoded",)

    def __init__(self, encoded: dict[str, str]) -> None:
        self._encoded = encoded

    def __getitem__(self, key: str) -> Any:
        return json.loads(self._encoded[key])

    def __contains__(self, key: object) -> bool:
        return key in self._encoded

    def __iter__(self) -> Iterator[str]:
        return iter(self._encoded)

    def __len__(self) -> int:
        return len(self._encoded)


def dry_run_reference_view(registry: Registry) -> dict[str, Mapping[str, Any]]:
    """Best-effort preview of reference snapshots for a dry-run (ADR 0006): load each FILE-backed
    declaration with a literal path. DB-backed or ``env()``-path sets can't be materialized without a
    store/environment, so they're omitted (a read of one then raises, as a preview error).

    Each value goes through the JSON encoding the store applies, so a preview reads what the live
    engine's reference cache returns (BACKLOG #1174): a TOML date is an ISO string in both. Each
    read decodes its own copy, as the engine's does (:class:`_PreviewReferenceSet`). A
    set the store would refuse to encode is omitted, as the live sync would refuse to commit it. So is
    a set whose keys break a rule every store backend refuses (BACKLOG #6613), and a set whose file
    did not load (vault BACKLOG #3340). Each logs a warning naming it; the last two log once per set
    per process.

    Every call reads every file again. A caller previewing many messages against one graph, as
    ``check`` does, builds the view once and passes it to :func:`dry_run` as ``reference_view``
    (BACKLOG #6820)."""
    view: dict[str, Mapping[str, Any]] = {}
    for spec in registry.references.values():
        if spec.source.kind != "file":
            continue
        path = spec.source.settings.get("path")
        if not isinstance(path, str):  # an env() ref — unresolved in a pure dry-run
            continue
        try:
            rows = load_code_set(path)
            refuse_unstorable_reference_keys(spec.name, rows)
            view[spec.name] = _PreviewReferenceSet(
                {k: encode_reference_value(v) for k, v in rows.items()}
            )
        except ReferenceSnapshotRefused as exc:
            # BACKLOG #6613: every backend's write refuses this set, so the live sync never commits
            # this content. Its text names the set, the rule and key ordinals, never a key, as the
            # sync logs it. Once per set per process, as for a file that did not load below.
            if (spec.name, path) not in _refused_reference_sets_logged:
                _refused_reference_sets_logged.add((spec.name, path))
                log.warning("dry-run: reference set skipped: %s", exc)
            continue
        except CodeSetError:
            # A missing, malformed or unreadable file. Say so, or a later read of the set reports it
            # missing with nothing to say why. The set name only, never the loader's text: that can
            # quote a KEY (a duplicate one), which may be PHI for a patient-keyed set, and `check`
            # writes this line into a CI log. No cause either: a guess from the path (missing versus
            # malformed) misnames a permission or a directory. Once per set per process, since a
            # caller that passes no view reloads it for every message it previews.
            if (spec.name, path) not in _skipped_reference_sets_logged:
                _skipped_reference_sets_logged.add((spec.name, path))
                log.warning("dry-run: reference set %r skipped, its file did not load", spec.name)
            continue
        except TypeError:
            # The live sync would refuse to commit this set, so the preview omits it too; say why, or
            # a later read reports a missing set rather than an unencodable one. Names the set only.
            log.warning(
                "dry-run: reference set %r holds a value the store cannot encode", spec.name
            )
            continue
    return view


_SYSTEM_EXIT_CODE: Any = vars(SystemExit)["code"]  # the C slot's descriptor, for from_exit


class UserCodeCalledSysExit(Exception):
    """A Router, an ``accepts=`` predicate or a Handler raised ``SystemExit``, ``sys.exit()`` called
    at run time (vault BACKLOG #3134). The one definition, for the dry run and the live runner alike
    (vault BACKLOG #5105): it lives here because ``wiring_runner`` imports this module, which cannot
    import ``wiring_runner`` back, and ``wiring_runner`` re-exports it.

    **In a preview**, :func:`route_message` turns the ``SystemExit`` into this, so its callers'
    ``except Exception`` reports the message as ``ERROR`` rather than letting the exit leave
    ``dry_run`` and end ``messagefoundry check`` with whatever code the script passed, 0 included,
    which reads as a pass. It is raised outside the ``except`` that caught the exit, so the
    ``SystemExit``, and its text, is not on its ``__context__`` either.

    **In the live engine** it is converted at least where the engine runs that code in-process, so
    the message takes the internal-error policy as for any other raise. At ``[sandbox].mode``
    subprocess or isolated, the worker's ``_run_one`` converts at least a ``sys.exit()`` raised while
    the Router, predicate or Handler runs, a generator Router's body included, and reports this
    class's text as an error; the parent then raises ``SandboxError`` carrying it, and the worker
    serves the next message. At least one case is not converted: at ``mode=off``, a ``sys.exit()`` in
    the ``__str__`` of an exception user code raised, which the internal-error path renders on the
    event loop.

    **Why convert it at all:** a Router or Handler runs once per message, after the ACK, in a worker
    thread, and a ``SystemExit`` there is a script habit in one piece of logic, not a request to stop
    the engine. Left alone, asyncio re-raises it out of the event loop and every connection stops.
    (``config/wiring.py`` refuses an ``env()`` cast's ``SystemExit`` the same way, BACKLOG #5105.)
    Only ``SystemExit`` is converted, so a ``KeyboardInterrupt`` or ``CancelledError`` that Router
    or Handler code raises itself still escapes. A ``KeyboardInterrupt`` would still stop every
    connection, since in a worker thread it is no Ctrl+C. Converting it too is not done here.

    Redacted by construction: the text names an integer exit code and nothing else, since
    ``sys.exit("...")`` carries the author's text, which could quote a field. Named without a leading
    underscore because the name reaches operators, in a dead-letter reason and an alert detail."""

    @classmethod
    def from_exit(cls, exc: SystemExit) -> UserCodeCalledSysExit:
        # The base slot, not ``exc.code``: a SystemExit subclass can make ``code`` a property,
        # which is user code that could exit again inside the arm converting this exit.
        # A caller's isinstance() can be fooled by a faked ``__class__``; such an object has no
        # slot to read, so it names no code rather than raise inside the converting arm.
        is_exit = issubclass(type(exc), SystemExit)
        code: object = _SYSTEM_EXIT_CODE.__get__(exc, SystemExit) if is_exit else None
        named = ""
        # type() first, since isinstance() alone may read a user-defined ``__class__``; the
        # isinstance() after it only narrows for mypy. bool cannot be subclassed, so ``is`` will do.
        if issubclass(type(code), int) and isinstance(code, int) and type(code) is not bool:
            # int.__int__, not f"{code}" or int(code): an int subclass's own __format__, __str__ or
            # __int__ is user code, which could raise, exit again or print a field. The base slot
            # copies the plain value without calling any of them.
            try:
                named = f" with code {int.__int__(code)}"
            except ValueError:
                # Past sys.get_int_max_str_digits() an int will not convert to text, and this
                # must not raise: its callers convert a fault, they do not expect another.
                named = " with an integer code too long to print"
        return cls(f"Router or Handler code raised SystemExit{named} (sys.exit() at run time)")


def route_message(
    registry: Registry,
    ic: InboundConnection,
    raw: str | bytes,
    *,
    ingest_time: float | None = None,
    tracer: TraceHook | None = None,
    sandbox: SandboxSession | None = None,
    snapshot_on_send: bool = True,
    reference_view: Mapping[str, Mapping[str, Any]] | None = None,
) -> RouteOutcome:
    """Run ``ic``'s Router then the named Handlers; return what they selected and would send.

    ``ingest_time`` (epoch seconds) is the value a Handler's ``current_ingest_time()`` resolves to in
    this preview; the CLI passes ``time.time()`` so a now-defaulting transform previews realistically. It
    is ``None`` (the default) for a pure call, where ``current_ingest_time()`` returns ``None``.

    Convenience recomposition of :func:`route_only` + :func:`transform_one` for the dry-run / Test
    Bench / CLI preview, which want the whole routing outcome in one shot. The live **staged** engine
    instead runs the two halves at *separate* stages (router worker → transform worker), so it and the
    dry-run path route identically. Each handler still gets its own :class:`Message` (via
    :func:`transform_one`). Router/Handler exceptions propagate to the caller, a ``SystemExit`` as
    :class:`UserCodeCalledSysExit`.

    A ``bytes`` ``raw`` reaches the Router and every Handler carried or decoded as the listener
    decodes it, and a body those guards refuse raises :class:`IngressGuardError` before any runs
    or any reference file is read (BACKLOG #6819, :func:`_listener_body`).

    ``tracer`` (ADR 0072) is threaded to :func:`route_only` / :func:`transform_one` so the traced
    dry-run can observe each Router/Handler call; it is a pure observer, so the outcome is byte-identical.

    ``snapshot_on_send`` (ADR 0104) selects which posture the preview reproduces: ``True`` activates
    copy-on-Send so a divergent fan-out (mutate the same message between two ``Send``\\ s) previews
    per-destination bytes exactly as an engine with the flag enabled delivers them; ``False`` previews the
    pre-ADR-0104 last-write-collapse behaviour. This param defaults ``True``, as
    ``[pipeline].snapshot_on_send`` (flipped in BACKLOG #230) and the ``Engine`` keyword default do, so a
    caller on keyword defaults previews what an engine on keyword defaults delivers (BACKLOG #5794). The
    ``messagefoundry dryrun`` / ``check`` CLIs load the service settings best-effort and pass the resolved
    value here (falling back to the Settings-model default, ON, when none load — #230 P4); a
    programmatic caller or the Test Bench should likewise pass ``settings.pipeline.snapshot_on_send``
    where the site has set it.

    ``reference_view`` is the reference sets the preview reads, as
    :func:`dry_run_reference_view` builds them; a view built another way may share mutable
    values between previews, which this one does not. ``None``, the default, builds them from the graph
    on this call, reading every file-backed set again. A caller previewing many messages against
    one graph builds it once and passes it, so each file is read once (BACKLOG #6820). The previews
    then share one snapshot of each set, and each read of a value decodes its own copy, as a
    read of the live engine's reference cache does.
    """
    # Publish the graph's code sets so a call-time code_set(...) inside a Router/Handler resolves
    # during a dry-run / Test Bench / `messagefoundry check` preview (the loader only had them active
    # at import time). The live staged engine activates them in its workers; this mirrors it.
    #
    # State (ADR 0005): there is no store/cache in a dry-run, so publish an in-memory view that
    # *accumulates this run's own declared writes* — so a later handler's state_get(...) sees what an
    # earlier handler in the same simulated message declared (a self-consistent preview), mirroring how
    # the live cache would reflect committed writes. It is local to this call (no global side effect).
    sim_state: dict[tuple[str, str], StateValue] = {}
    raw = _listener_body(raw, ic)  # once, before the view and the fan-out (BACKLOG #6819)
    # Reference sets (ADR 0006): there is no store/sync in a dry-run, so use the caller's view, or
    # build a best-effort preview view from the graph's FILE-backed declarations (literal paths), so
    # a reference(...) read resolves
    # during `check`/Test Bench. DB-backed or env()-path sets can't be reached in a pure dry-run and are
    # simply absent (a read of one then raises, surfaced as that message's preview error).
    sim_reference = dry_run_reference_view(registry) if reference_view is None else reference_view
    deliveries: list[DeliveryPreview] = []
    state_ops: list[StateOpPreview] = []
    meta_ops: list[MetaOpPreview] = []
    declined: list[str] = []
    # Activate the same run-scoped providers the live engine uses (via the shared run_context registry),
    # so router + handlers resolve identically here and in the staged engine. Dry-run runs router and
    # transform in one block, so it uses the transform (superset) phase; it has no live environment, so
    # active_environment=None — current_environment() then returns None, exactly as when dry-run left the
    # environment unset. A provider that needs live infrastructure (db_lookup) refuses to run here.
    rc = RunContext(
        code_sets=registry.code_sets,
        reference_view=sim_reference,
        state_view=sim_state,
        active_environment=None,
        ingest_time=ingest_time,
        # #162: a dry-run/preview has no persisted message, so message_id stays None — the
        # unmapped-capture drain has no id to key by (and the default sink is None here anyway).
        snapshot_on_send=snapshot_on_send,  # ADR 0104: preview copy-on-Send unless the caller opts out
    )
    with run_contexts(rc, phase="transform"):
        ct = ic.content_type.value
        # Parse-once on the per-message fan-out: for a non-HL7 feed the payload is a read-only
        # RawMessage, so build it ONCE and reuse it for the router and every handler instead of
        # re-decoding/re-constructing it N+1 times. For HL7 this is None (Handlers mutate their
        # Message in place — see _shareable_payload — so each consumer re-parses its own, which is
        # also cheaper than parse-once-then-deep-copy). Value-identical either way.
        shared = _shareable_payload(raw, ct)
        # A SystemExit is converted, then raised after its handler ends, so the exit and the
        # author's text it carries are not chained onto the converted fault (UserCodeCalledSysExit).
        exited: UserCodeCalledSysExit | None = None
        try:
            names = route_only(
                registry, ic, raw, payload=shared, tracer=tracer, sandbox=sandbox, run_context=rc
            )
        except SystemExit as exc:
            exited = UserCodeCalledSysExit.from_exit(exc)
        if exited is not None:
            raise exited
        for hname in names:
            try:
                ds, ops, meta, skipped = transform_one(
                    registry,
                    hname,
                    raw,
                    ct,
                    payload=shared,
                    tracer=tracer,
                    sandbox=sandbox,
                    run_context=rc,
                )
            except SystemExit as exc:
                exited = UserCodeCalledSysExit.from_exit(exc)
            if exited is not None:
                raise exited
            deliveries.extend(ds)
            for op in ops:
                # Visible to subsequent handlers, in the JSON form the live sealed cache returns
                # (BACKLOG #1174): a tuple reads back as a list there, so it does here too.
                sim_state[(op.namespace, op.key)] = json.loads(json.dumps(op.value))
            state_ops.extend(ops)
            meta_ops.extend(meta)
            declined.extend(skipped)  # #233: Sends to a not-deployed connection (never delivered)
    return RouteOutcome(
        handlers=names,
        deliveries=deliveries,
        state_ops=state_ops,
        meta_ops=meta_ops,
        declined=declined,
    )


def disposition_for(outcome: RouteOutcome) -> MessageStatus:
    """Classify a routing outcome for the **dry-run / Test Bench preview**.

    A delivering outcome maps to ``RECEIVED`` — the preview's entry-state ("accepted; would route to
    ≥1 destination"), since a pure simulation can't know the eventual delivery result. The live staged
    engine records the post-router state differently for the same outcome: the ingress worker persists
    ``ROUTED`` (then ``PROCESSED`` once delivered), because ``RECEIVED`` now means "committed at ingress,
    awaiting routing." So this is a deliberate preview-vs-live difference, not a shared mapping — the
    live path does NOT call this function (see ``RegistryRunner._ingress_worker``).

    ``NOT_DEPLOYED`` separates a decline from an intentional filter (BACKLOG #1690). #233 ruled that
    the two must be distinguishable, and the live finalizer already keeps them apart; collapsing them
    here made the pre-deploy gate the one surface that could not say *"your handler ran, produced a
    Send, and the destination is not deployed"* — which reads as *"your filter dropped it"*, the one
    wrong conclusion an author acts on. A routed outcome with no deliveries is ``NOT_DEPLOYED`` when
    anything was declined and ``FILTERED`` only when nothing was: a handler that both filters one Send
    and has another declined still has a decline to report, so the decline wins."""
    if outcome.deliveries:
        return MessageStatus.RECEIVED
    if not outcome.routed:
        return MessageStatus.UNROUTED
    return MessageStatus.NOT_DEPLOYED if outcome.declined else MessageStatus.FILTERED


#: The settings each framing outbound's delivery check reads (vault BACKLOG #2824). A pure preview
#: has no environment values, so where one of them is an ``env()`` reference only the check that
#: reads none of them runs: the codec, charset or rewrite the rest would use is unknown here, and
#: a guess could refuse a payload the live send delivers.
_FRAME_CHECK_SETTINGS: dict[ConnectorType, tuple[str, ...]] = {
    ConnectorType.MLLP: ("encoding", "encoding_characters", "hl7_raw_separators"),
    ConnectorType.TCP: ("encoding", "framing", "start", "end", "trailer"),
}


def _frame_refusal(
    registry: Registry, delivery: DeliveryPreview, *, simulate_all_egress: bool = False
) -> str | None:
    """The refusal a live MLLP or TCP send would raise for ``delivery`` before any dial, or ``None``
    (vault BACKLOG #2824): a payload holding its frame's own start or end byte (ADR 0205 rule 1),
    more than one ``MSH`` segment (ADR 0209), a character its charset cannot encode, or, on MLLP, a
    payload its delimiter rewrite refuses (ADR 0206). The live destination raises each as a
    permanent :class:`~messagefoundry.transports.base.NegativeAckError`, and the delivery worker
    dead-letters the row.

    No connector is built: the check reads the outbound's settings as its constructor does
    (:func:`~messagefoundry.transports.mllp.check_mllp_frame`,
    :func:`~messagefoundry.transports.tcp.check_tcp_frame`). A batched MLLP outbound checks the
    member twice, as the live batch path refuses it: as it sits in the envelope, with no rewrite,
    then after the delimiter rewrite the send applies to the whole envelope. A shadow batch skips
    the second check, since live it never rewrites the envelope. A batch is shadow, as live
    resolves it, when the outbound's own ``simulate`` is set or ``simulate_all_egress``, the
    service's ``[shadow].simulate_all_egress``, is. Where a framing setting
    is an ``env()`` reference, only the more-than-one-``MSH`` refusal runs, since it reads no
    setting. A pass-through target, a non-framing outbound and a setting the constructor would
    refuse are not checked; the last fails ``check``'s connector build instead, so it is logged
    here at DEBUG, by class only. The refusal's text names the byte, its position or the rule,
    never the content, except a rewrite refusal, which can quote the payload as the live one does;
    :attr:`DryRunResult.error` is PHI for that reason."""
    if delivery.is_passthrough:
        return None
    oc = registry.outbound.get(delivery.to)
    if oc is None:
        return None
    keys = _FRAME_CHECK_SETTINGS.get(oc.spec.type)
    if keys is None:
        return None
    settings = oc.spec.settings
    # Imported here: the transports pull in the listener stack, which a preview of a graph with no
    # framing outbound never needs. In a try of their own, so an import fault falls back as any
    # other unexpected fault below does, while the except clauses below can still name
    # NegativeAckError.
    try:
        from messagefoundry.transports.base import NegativeAckError
        from messagefoundry.transports.framing import _refuse_more_than_one_message
        from messagefoundry.transports.mllp import check_mllp_frame
        from messagefoundry.transports.tcp import check_tcp_frame
    except Exception as exc:  # noqa: BLE001 - any fault falls back to no check
        log.warning(
            "dry-run: frame check of outbound %r raised %s; previewing the delivery unchecked",
            delivery.to,
            type(exc).__name__,
        )
        return None

    try:
        if any(isinstance(settings.get(key), EnvRef) for key in keys):
            _refuse_more_than_one_message(delivery.payload, oc.spec.type.value.upper())
        elif oc.spec.type is ConnectorType.MLLP:
            rewrites = settings.get("encoding_characters") is not None or bool(
                settings.get("hl7_raw_separators", False)
            )
            if oc.batch is not None:
                check_mllp_frame(settings, delivery.payload, rewrite=False)
            # A shadow (simulate) batch never rewrites the envelope, so live refuses no member for
            # the rewrite there, and neither does the preview. Shadow as live resolves it: the
            # outbound's own flag or the service-wide one (_resolve_simulate).
            shadow = bool(oc.simulate) or simulate_all_egress
            if oc.batch is None or (rewrites and not shadow):
                check_mllp_frame(settings, delivery.payload, rewrite=True)
        else:
            check_tcp_frame(settings, delivery.payload)
    except NegativeAckError as exc:
        return f"delivery to {delivery.to!r} refused: {exc}"
    except (ValueError, LookupError, TypeError) as exc:
        # LookupError and TypeError: an unusable `encoding` in a registry no load validated.
        log.debug(
            "dry-run: frame check of outbound %r skipped, its settings did not read (%s)",
            delivery.to,
            type(exc).__name__,
        )
    except Exception as exc:  # noqa: BLE001 - any other fault falls back to no check
        # A fault the frame check does not expect must not escape the preview and end a `check`
        # run; the delivery is previewed as it was before the check existed. The type only, since
        # the text can quote the payload.
        log.warning(
            "dry-run: frame check of outbound %r raised %s; previewing the delivery unchecked",
            delivery.to,
            type(exc).__name__,
        )
    return None


def _apply_frame_checks(
    registry: Registry, outcome: RouteOutcome, *, simulate_all_egress: bool = False
) -> tuple[RouteOutcome, MessageStatus, str | None]:
    """``outcome`` with each delivery a live MLLP or TCP send would refuse (:func:`_frame_refusal`)
    marked :attr:`DeliveryPreview.refused`, its preview disposition, and the refusals joined, or
    ``None`` when there are none (vault BACKLOG #2824). Live, a refused row dead-letters while its
    siblings still deliver, and the message ends ``ERROR``; so the siblings stay in the preview, and
    a refusal makes the disposition ``ERROR`` with this text as the result's ``error``. The refused
    delivery stays in the preview too, so its transformed payload can still be shown."""
    marked: list[DeliveryPreview] = []
    refusals: list[str] = []
    for delivery in outcome.deliveries:
        refusal = _frame_refusal(registry, delivery, simulate_all_egress=simulate_all_egress)
        if refusal is None:
            marked.append(delivery)
        else:
            marked.append(replace(delivery, refused=True))
            refusals.append(refusal)
    if not refusals:
        return outcome, disposition_for(outcome), None
    return replace(outcome, deliveries=marked), MessageStatus.ERROR, "; ".join(refusals)


@dataclass(frozen=True)
class DryRunResult:
    """Outcome of dry-running one message against an inbound connection."""

    inbound: str
    disposition: MessageStatus
    raw: str
    message_type: str | None = None
    control_id: str | None = None
    summary: str | None = None
    handlers: list[str] = field(default_factory=list)
    deliveries: list[DeliveryPreview] = field(default_factory=list)
    state_ops: list[StateOpPreview] = field(default_factory=list)  # declared writes (ADR 0005)
    meta_ops: list[MetaOpPreview] = field(default_factory=list)  # metadata writes (ADR 0081)
    # Destinations a Handler addressed that are present in the graph but NOT deployed (#233, ADR 0111).
    # Carried out of RouteOutcome so a caller can see WHY a routed run delivered nothing — dropping it
    # is what made a decline indistinguishable from a filter (BACKLOG #1690). Connection names, never
    # message content, so no --show-phi gate applies.
    declined: list[str] = field(default_factory=list)
    # **PHI. Every consumer that prints, logs or serves this must pass it through
    # `messagefoundry.redaction.safe_error` first** (BACKLOG #1668). It is built unredacted on purpose:
    # a consumer that holds a `--show-phi` opt-in has to still have the raw text to honor it, so
    # scrubbing here would close the leak by deleting the feature. Producers below include
    # `exc.reason`, `parse error:`, the joined strict-validation errors, the strict-validation timeout,
    # `router/handler error:` and `delivery to ... refused:` (vault BACKLOG #2824). `router/handler
    # error:` quotes a Router/Handler's own `raise` — `raise ValueError(f"bad MRN
    # {msg['PID-3']}")` is the commonest debugging idiom — and an MLLP rewrite refusal in the last
    # can quote the payload. The obligation lives here rather than in each
    # consumer's comment because a consumer added later reads the field, not the other consumers.
    error: str | None = None
    # True only when ``error`` is the strict-validation timeout, so a caller can tell that refusal
    # from every other ERROR without matching its text (BACKLOG #5107): ``check`` does not let a
    # timeout on its own satisfy a bare ERROR, since it says nothing about the message. Its rule,
    # with the exceptions, is in ``docs/ADOPTER-CI.md`` section 3.
    strict_timed_out: bool = False
    # The strict validator's own content refusal, on time or late (BACKLOG #5107). On time it is
    # ``error``; past the timeout ``error`` reports the timeout, as the listener would, and this
    # keeps the verdict the validate still returned. ``None`` when strict validation refused
    # nothing, or past the timeout passed or raised. **PHI, under the same obligation as
    # ``error``:** it is the joined hl7apy errors, which can quote the message.
    strict_refusal: str | None = None


class NoInboundError(ValueError):
    """:func:`select_inbound` found no inbound connection at all, so there is nothing to simulate."""


class UnknownInboundError(ValueError):
    """:func:`select_inbound` was given a name the config does not declare (a typo, or a rename)."""


class AmbiguousInboundError(ValueError):
    """:func:`select_inbound` found several inbound connections and was not told which to use."""


#: How many inbound names a selection error lists before it counts the rest. At the ADR 0052 scale
#: target a full list runs to tens of KB, printed on one console line and in one report cell.
_INBOUND_NAMES_SHOWN = 20


def _inbound_names(registry: Registry) -> str:
    """The config's inbound names for a selection error: sorted, capped, and the rest counted."""
    names = sorted(registry.inbound)
    shown = ", ".join(names[:_INBOUND_NAMES_SHOWN])
    hidden = len(names) - _INBOUND_NAMES_SHOWN
    return f"{shown} (+{hidden} more)" if hidden > 0 else shown  # checks.py's overflow wording


def select_inbound(registry: Registry, name: str | None = None) -> InboundConnection:
    """Pick which inbound connection (Router) to simulate; defaults to the sole one.

    **Three failures, three types (BACKLOG #1707),** so a caller can tell an operator's open choice
    (:class:`AmbiguousInboundError`) from a defect (:class:`UnknownInboundError`,
    :class:`NoInboundError`). Each is a ``ValueError``, so a caller catching that still works.

    The empty check runs first, even when a name is given: the missing name is a symptom there, and
    the empty config is the cause. ``load_config`` already refuses a config with no connection at
    all (BACKLOG #1648), but an outbound-only config still loads, so at least that shape reaches
    here."""
    if not registry.inbound:
        raise NoInboundError("config loaded no inbound connection, so there is nothing to simulate")
    if name is not None:
        try:
            return registry.inbound[name]
        except KeyError:
            raise UnknownInboundError(
                f"no such inbound connection: {name!r}; the config has: {_inbound_names(registry)}"
            ) from None
    if len(registry.inbound) == 1:
        return next(iter(registry.inbound.values()))
    raise AmbiguousInboundError(
        f"config has multiple inbound connections; choose one: {_inbound_names(registry)}"
    )


def _dry_run_raw(
    registry: Registry,
    ic: InboundConnection,
    raw: str | bytes,
    *,
    tracer: TraceHook | None = None,
    snapshot_on_send: bool = True,
    reference_view: Mapping[str, Mapping[str, Any]] | None = None,
    simulate_all_egress: bool = False,
) -> DryRunResult:
    """Dry-run a non-HL7 inbound (ADR 0004): no HL7 peek/validate; route the body as a RawMessage.

    The body reaches the Router/Handlers in the form the live listener would hand them, which splits on
    ``content_type.is_binary`` (BACKLOG #1689). A **binary** feed (BINARY, DICOM) is base64-carried
    verbatim via ADR 0028 and never text-decoded; a **text** feed is decoded with the connection's
    declared charset at ``errors="strict"``, NUL-guarded and size-bounded. The old single path decoded
    everything as strict UTF-8 outside any ``try``, so a DICOM fixture previewed a mangled body and a
    latin-1 one raised ``UnicodeDecodeError`` straight out of ``dry_run`` instead of reporting ERROR."""
    ct = ic.content_type.value
    try:
        body = _carry_or_decode(raw, ic)
    except IngressGuardError as exc:
        return DryRunResult(
            inbound=ic.name,
            disposition=MessageStatus.ERROR,
            raw=store_safe_raw(raw, ct),
            message_type=ct,
            error=exc.reason,
        )
    try:
        outcome = route_message(
            registry,
            ic,
            body,
            ingest_time=time.time(),
            tracer=tracer,
            snapshot_on_send=snapshot_on_send,
            reference_view=reference_view,
        )
    except Exception as exc:  # a router/handler script raised
        return DryRunResult(
            inbound=ic.name,
            disposition=MessageStatus.ERROR,
            raw=body,
            message_type=ct,
            error=f"router/handler error: {exc}",
        )
    outcome, disposition, frame_refused = _apply_frame_checks(
        registry, outcome, simulate_all_egress=simulate_all_egress
    )
    return DryRunResult(
        inbound=ic.name,
        disposition=disposition,
        raw=body,
        message_type=ct,
        handlers=outcome.handlers,
        deliveries=outcome.deliveries,
        state_ops=outcome.state_ops,
        meta_ops=outcome.meta_ops,
        declined=outcome.declined,
        error=frame_refused,
    )


class _StrictRefusal(NamedTuple):
    """A strict-validation refusal: the listener's text, whether it is the timeout, and the
    content refusal the validate returned, on time or late, if it returned one."""

    text: str
    timed_out: bool
    verdict: str | None


def _strict_validation_error(text: str, ic: InboundConnection) -> _StrictRefusal | None:
    """Strict-validate ``text`` under the listener's timeout; the refusal, or ``None`` if valid.

    The listener bounds the validate with ``asyncio.wait_for`` over ``asyncio.to_thread`` and refuses
    with ``strict-validation timed out after <N>s`` once the timeout
    :func:`~messagefoundry.pipeline.ingress_guards.strict_validate_timeout` resolves passes. This
    function is synchronous, so it validates **inline and measures**: when the validate took longer
    than that timeout, the result is the listener's text word for word (the parity test compares the
    two), whatever the validate returned or raised, since the listener had usually given up on it by
    then (the exception is below). A content refusal the late validate did return is kept beside
    that text as ``verdict``, so ``check`` can still count it (BACKLOG #5107). A
    validate inside the timeout reports as before: its own refusal, or its raise. With the backstop
    disabled (``strict_timeout_s <= 0``) nothing times out.

    **What inline loses against the listener, by design.** A slow fixture runs its full validate time
    instead of being abandoned at the timeout, and nothing here bounds that time: the size and
    segment caps checked before the parse bound how large a message reaches the validate, not how
    long it runs, so a validate that never returns hangs the dry run and ``messagefoundry check``
    with it (``docs/ADOPTER-CI.md`` section 5). And the listener's validates share the default
    executor's workers with concurrent traffic, so a saturated executor can push a fast validate
    past its timeout there, answered as temporary when no worker began it before the timeout
    fired; the preview validates one message at a time and does not model that. Nor does it model
    the listener's late-result recovery: a validate that began before the deadline and finished
    after it, but before the listener handled the timeout, is used there as if it had not timed out,
    while a dry run reports any validate past the timeout as timed out. And the preview's clock
    starts after :func:`~messagefoundry.parsing.validate.warm_validation`, so it does not count the
    process's cold ``hl7apy`` import or its choice-group probe, nor, when the warm-up can parse the
    body's MSH, the version's library or the structure's reference load (BACKLOG #5107), where the listener's clock counts them on the first
    validate of each after a start. Nor does the listener keep a late validate's content refusal,
    which the preview returns as ``verdict`` for ``check``. Below the timeout the verdict matches;
    at least the wall clock, the concurrency, that boundary case, a listener's first validate and
    a late verdict do not."""
    timeout = strict_validate_timeout(ic)
    if timeout is not None:
        warm_validation(text)
    started = time.monotonic()
    fault: Exception | None = None
    try:
        result = validate(text, expected_version=ic.validation.hl7_version)
    except Exception as exc:
        fault = exc
    # Measured before a fault is re-raised: the listener had given up by then, so it says timed out.
    if timeout is not None and time.monotonic() - started > timeout:
        if fault is not None:
            # The verdict is the timeout, so the fault is not raised, but it is not dropped silently
            # either (CLAUDE.md section 6). The class only: a validate error can quote the message.
            log.debug(
                "dry-run strict validation raised %s after its timeout; reported as timed out",
                type(fault).__name__,
            )
        # Kept beside the timeout, not in place of it: the listener would have answered the
        # timeout, but a refusal the validator did return says the content is invalid, which a
        # slow runner must not hide from ``check`` (BACKLOG #5107).
        late = None if fault is not None or result.ok else _refusal_text(result.errors)
        return _StrictRefusal(
            f"strict-validation timed out after {timeout}s", timed_out=True, verdict=late
        )
    if fault is not None:
        raise fault
    # On ``ok`` alone, as the listener refuses: a fault's text can be empty.
    if result.ok:
        return None
    refusal = _refusal_text(result.errors)
    return _StrictRefusal(refusal, timed_out=False, verdict=refusal)


def _refusal_text(errors: list[str]) -> str:
    """The listener's refusal text for a failed strict validate."""
    return "; ".join(errors)[:200]


@runs_author_code
def dry_run(
    registry: Registry,
    raw: str | bytes,
    *,
    inbound: str | None = None,
    tracer: TraceHook | None = None,
    snapshot_on_send: bool = True,
    reference_view: Mapping[str, Mapping[str, Any]] | None = None,
    simulate_all_egress: bool = False,
) -> DryRunResult:
    """Decode → guard → parse → (strict-validate) → route one message; return disposition + payloads.

    Mirrors the engine's disposition logic with **no side effects**.

    ``raw`` is preferably **bytes**: the decode is the connection's own (declared ``encoding``,
    ``errors="strict"``) and lives in :func:`~messagefoundry.pipeline.ingress_guards.decode_ingress`
    alongside the NUL and size guards the listener applies, so handing this function bytes is what
    makes the preview answer the question the engine will answer (BACKLOG #1689). A ``str`` is still
    accepted — the Test Bench and a programmatic caller hold text — and simply skips the charset guard,
    since there is nothing left to decode.

    Strict validation is measured against the connection's **timeout**: a validate that took longer
    is an ``ERROR`` result carrying the listener's text (:func:`_strict_validation_error`). It is not
    abandoned at the timeout as on the listener, so a slow fixture still takes its full validate time. **At least two
    live guards are deliberately not mirrored**, so a preview can differ from the engine on them:
    **document detach** (``async`` and side-effecting, so there is no honest pure mirror) and the
    **declared-type magic-byte sniff** on a non-HL7 body (``check`` sends each fixture to every
    inbound); the rationale for both is in :mod:`messagefoundry.pipeline.ingress_guards`.

    The delivery checks a live MLLP or TCP send runs before any dial are mirrored (vault BACKLOG
    #2824, :func:`_frame_refusal`): a payload one would refuse is ``ERROR``, its refusal in
    ``error``, and it stays in ``deliveries`` beside its siblings, marked
    :attr:`DeliveryPreview.refused`. ``simulate_all_egress`` is the service's
    ``[shadow].simulate_all_egress``, which with an outbound's own ``simulate`` decides, as live,
    whether a batch is shadow and so skips the envelope rewrite.

    ``tracer`` (ADR 0072) is an optional observer threaded to the routing core so the traced dry-run
    (:func:`messagefoundry.pipeline.dryrun_trace.trace_dry_run`) can capture the Router/Handler execution;
    it does not change the disposition or would-send payloads (byte-identical to ``tracer=None``).

    ``snapshot_on_send`` (ADR 0104) is threaded to :func:`route_message` — see its docstring. The library
    default is ``True``, as the engine's is (BACKLOG #5794); the CLI passes its resolved ``[pipeline].snapshot_on_send`` (#230).

    ``reference_view`` is threaded to :func:`route_message` too; ``check`` builds it once per
    graph and passes it for every fixture (BACKLOG #6820).

    **THIS FUNCTION TAKES NO ``sandbox`` ARGUMENT AND ALWAYS RUNS ROUTERS/HANDLERS IN-PROCESS.** It is
    therefore blind to ``[sandbox].mode``. That matches ``serve`` on the shipped default (``off``),
    and diverges from it at ``[sandbox].mode=subprocess``: ``messagefoundry check`` and
    ``messagefoundry dryrun`` do not preview the isolation such a site's engine applies;
    ``docs/CONFIGURATION.md``, section ``[sandbox]``, lists where they differ. That gap is stated
    rather than fixed, deliberately: the peer entry points :func:`route_only` / :func:`transform_one`
    below DO take ``sandbox=`` and honour it, so the seam exists — teaching the gate to spawn a worker
    child per inbound is its own change with its own cost.

    The live ``db_lookup``/``fhir_lookup`` bridges are not part of that gap. They have no runner here,
    so a Handler that reaches either and does not catch the error returns ``ERROR``.

    Under a CLI command whose stdout carries its result, a ``print()`` the Router or a Handler runs
    goes to stderr: :func:`~messagefoundry.author_output.runs_author_code` (vault BACKLOG #3474).
    """
    ic = select_inbound(registry, inbound)
    if ic.content_type is not ContentType.HL7V2:
        return _dry_run_raw(
            registry,
            ic,
            raw,
            tracer=tracer,
            snapshot_on_send=snapshot_on_send,
            reference_view=reference_view,
            simulate_all_egress=simulate_all_egress,
        )

    try:
        text = decode_ingress(raw, ic)
    except IngressGuardError as exc:
        return DryRunResult(
            inbound=ic.name,
            disposition=MessageStatus.ERROR,
            raw=store_safe_raw(raw, ic.content_type.value),
            error=exc.reason,
        )

    # The peek's field reads and the marker check sit inside the guard with the parse, under the
    # listener's PEEK_READ_FAULTS, so a parser fault in one is an ERROR naming its type alone, as the
    # listener records it, rather than an exception out of the preview (BACKLOG #6821, #1594).
    try:
        peek = Peek.parse(text, max_bytes=peek_max_bytes(ic))
        mt, cid, summ = peek.message_type, peek.control_id, (summarize(peek) or None)
        # The listener's marker refusal, at the same point after the parse (BACKLOG #5099).
        marker_refused = doc_ref_marker_refusal(peek, text)
    except HL7PeekError as exc:  # a ValueError, so it is caught before the faults below
        return DryRunResult(
            inbound=ic.name, disposition=MessageStatus.ERROR, raw=text, error=f"parse error: {exc}"
        )
    except PEEK_READ_FAULTS as exc:
        fault = f"parse error: peek read failed ({type(exc).__name__})"
        return DryRunResult(inbound=ic.name, disposition=MessageStatus.ERROR, raw=text, error=fault)

    if marker_refused is not None:
        return DryRunResult(
            inbound=ic.name,
            disposition=MessageStatus.ERROR,
            raw=text,
            message_type=mt,
            control_id=cid,
            summary=summ,
            error=marker_refused,
        )

    # strict_validation_due keeps the listener's header-only downgrade for a streaming body over its
    # threshold, so the preview never times a whole-body validate the engine does not run.
    if (
        strict_validation_due(ic, text)
        and (refused := _strict_validation_error(text, ic)) is not None
    ):
        return DryRunResult(
            inbound=ic.name,
            disposition=MessageStatus.ERROR,
            raw=text,
            message_type=mt,
            control_id=cid,
            summary=summ,
            error=refused.text,
            strict_timed_out=refused.timed_out,
            strict_refusal=refused.verdict,
        )

    try:
        outcome = route_message(
            registry,
            ic,
            text,
            ingest_time=time.time(),
            tracer=tracer,
            snapshot_on_send=snapshot_on_send,
            reference_view=reference_view,
        )
    except Exception as exc:  # a router/handler script raised
        return DryRunResult(
            inbound=ic.name,
            disposition=MessageStatus.ERROR,
            raw=text,
            message_type=mt,
            control_id=cid,
            summary=summ,
            error=f"router/handler error: {exc}",
        )

    # The live MLLP and TCP delivery checks (vault BACKLOG #2824): a payload a live send would
    # dead-letter reports ERROR here, rather than previewing as delivered.
    outcome, disposition, frame_refused = _apply_frame_checks(
        registry, outcome, simulate_all_egress=simulate_all_egress
    )
    return DryRunResult(
        inbound=ic.name,
        disposition=disposition,
        raw=text,
        message_type=mt,
        control_id=cid,
        summary=summ,
        handlers=outcome.handlers,
        deliveries=outcome.deliveries,
        state_ops=outcome.state_ops,
        meta_ops=outcome.meta_ops,
        declined=outcome.declined,
        error=frame_refused,
    )


#: The UTF-8 byte order mark as the latin-1 view spells it: three characters.
_LATIN1_BOM = _BOM_BYTES.decode("latin-1")


def split_messages(raw: bytes) -> list[bytes]:
    """Split a possibly-batched HL7 payload into individual messages on ``MSH`` boundaries — as BYTES.

    A real file connection delivers each ``MSH``-delimited message separately; mirror that so a
    dry-run / commit-check sees every message in a batch file, not just the first. Delegates to the
    shared :func:`messagefoundry.parsing.split.split_batch`.

    **Bytes in, bytes out** (BACKLOG #1689). Returning ``str`` meant this function had already decoded
    the fixture — tolerantly, as UTF-8 — before any inbound was in scope, so the connection's declared
    charset never got a chance to apply and a latin-1 byte reached the Router as U+FFFD. The decode
    belongs to the inbound, in :func:`dry_run`; this function's job is only to find the boundaries.

    It finds them on a **latin-1 view**, which is a total bijection between the 256 byte values and
    U+0000..U+00FF: ``\\rMSH`` in that view is exactly ``b"\\x0dMSH"`` in the bytes. So the split is
    charset-agnostic — correct for every ASCII-compatible encoding without being told which one — and
    each member re-encodes to the file's own bytes. A payload holding a **single** message returns the
    original bytes, as the File source hands a non-batch file off under a charset that writes ASCII
    as itself: less the bytes of any trailer lines that end it (BACKLOG #5806), and as the split
    read it when a byte order mark or an ``FHS``/``BHS`` header the parser refuses leads it. Only a
    batch, or such a message, pays the normalize (line endings collapsed to ``\\r``, the leading
    ``FHS``/``BHS`` lines and the trailer lines dropped), which is the same transformation that
    source applies to a batch.

    A UTF-16/32 payload has no ``b"\\x0dMSH"`` to find, so it comes back as one message and
    :func:`dry_run` decodes and parses it whole. That is narrower than the live File source, which
    decodes before splitting — and still strictly better than the UTF-8/``replace`` decode this
    replaced, which turned such a payload into mojibake before anything looked at it.

    UTF-8 byte order marks are spelled as the mark itself in the view, whatever the connection's
    charset, so the split reads past leading ones and splits where marks lead a later ``MSH``, as
    the live split of a UTF-8 decode does. That is a deliberate change by BACKLOG #5918: before
    it, only the whitespace and one byte order mark leading the file were stripped, so the dry run
    did not split where marks lead a later ``MSH``. The live remote-file source hands a file its
    byte scan passes over as its bytes, so where that scan and the split disagree the two differ.
    Under a single-byte charset the live sources keep the three bytes, so there the dry run is more
    lenient than the engine (ADR 0206).

    Under a charset such as cp932 or ``utf-8-sig``, which does not write ASCII as itself
    (:func:`~messagefoundry.parsing.split.one_message_bytes`), the live sources hand a one-message
    file whose text starts with ``MSH`` over whole, trailer lines included, while this view drops
    them.
    """
    # The view spells each UTF-8 mark as U+FEFF, so split_batch reads the marks exactly as the
    # live split reads the UTF-8 decode. A mark the split keeps is spelled back before the latin-1
    # encode.
    view = raw.decode("latin-1")
    marked = _LATIN1_BOM in view
    if marked:
        view = view.replace(_LATIN1_BOM, _BOM)
    messages = split_batch(view)
    if marked:
        messages = [m.replace(_BOM, _LATIN1_BOM) for m in messages]
    # A non-batch payload goes back as its bytes, less any trailer lines, as the File source hands
    # one off, unless the parser would refuse what leads it; that source then hands the message as
    # the split read it.
    if len(messages) == 1:
        return [one_message_bytes(raw, view, messages[0], "latin-1")]
    return [m.encode("latin-1") for m in messages]


def read_messages(paths: list[str], *, cap: int | None = None) -> list[tuple[str, str, bytes]]:
    """Resolve ``paths`` (files and/or directories) to ``(label, file_path, content)`` per message.

    Directories contribute their ``*.hl7`` files (sorted); batch files yield one entry per message
    (``"name [i]"``). Raises ``FileNotFoundError`` for a missing path and ``ValueError`` for a
    directory with no ``*.hl7`` files, or for a file over ``cap`` (default :func:`fixture_cap`) or
    unreadable.

    ``content`` is **bytes** — the fixture's own, undecoded (BACKLOG #1689). See
    :func:`split_messages` for why the decode cannot happen here: it belongs to the inbound a fixture
    is about to be run against, and this reader does not know which one that is.
    """
    limit = fixture_cap() if cap is None else cap
    out: list[tuple[str, str, bytes]] = []
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_dir():
            files = sorted(path.glob("*.hl7"))
            if not files:
                raise ValueError(f"no *.hl7 files in {path}")
        elif path.is_file():
            files = [path]
        else:
            raise FileNotFoundError(f"no such file or directory: {path}")
        for f in files:
            messages = split_messages(read_fixture(f, limit))
            if len(messages) == 1:
                out.append((f.name, str(f), messages[0]))
            else:
                out.extend((f"{f.name} [{i}]", str(f), m) for i, m in enumerate(messages, 1))
    return out


def read_message_sets(
    root: str | Path, inbound_names: Collection[str], *, cap: int | None = None
) -> list[tuple[str, str, bytes, str | None]]:
    """Like :func:`read_messages` but **recursive** and feed-aware, for ``messagefoundry check`` (#11).

    A fixture whose top-level subdirectory under ``root`` names an inbound connection
    (``root/IB_FOO/…``) is *pinned* to that inbound (its 4th tuple field is ``"IB_FOO"``), so it is
    dry-run only against that feed; a fixture directly under ``root``, or under a subdirectory that
    names no inbound, is *unmapped* (``None``) and the caller dry-runs it against **every** inbound —
    the all-×-all fallback. Returns ``(label, file_path, content, target_inbound | None)`` per message
    (a batch file yields one entry per message). A single-file ``root`` is one unmapped fixture.
    Raises ``FileNotFoundError`` for a missing ``root`` and ``ValueError`` for a file over
    ``cap`` (default :func:`fixture_cap`) or unreadable.

    ``content`` is **bytes**, for the reason :func:`read_messages` gives — and the cross-product is
    what makes it the only coherent contract here: ONE unmapped fixture is dry-run against EVERY
    deployed inbound, each with its own declared ``encoding``, so there is no single charset this
    function could decode with, and no single inbound it could be handed instead.
    """
    limit = fixture_cap() if cap is None else cap
    names = set(inbound_names)
    root_path = Path(root)
    pairs: list[tuple[Path, str | None]] = []
    if root_path.is_dir():
        for f in sorted(root_path.rglob("*.hl7")):
            parts = f.relative_to(root_path).parts
            # parts[0] is the top-level component under root: a feed name (pin) when it's a real
            # subdir matching an inbound, else the bare filename (a top-level fixture → unmapped).
            target = parts[0] if len(parts) >= 2 and parts[0] in names else None
            pairs.append((f, target))
    elif root_path.is_file():
        pairs.append((root_path, None))
    else:
        raise FileNotFoundError(f"no such file or directory: {root_path}")
    out: list[tuple[str, str, bytes, str | None]] = []
    for f, target in pairs:
        messages = split_messages(read_fixture(f, limit))
        if len(messages) == 1:
            out.append((f.name, str(f), messages[0], target))
        else:
            out.extend((f"{f.name} [{i}]", str(f), m, target) for i, m in enumerate(messages, 1))
    return out
