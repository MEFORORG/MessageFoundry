# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Traced dry-run: a ``sys.settrace`` observer around the Router/Handler run (ADR 0072).

This wraps the **existing** dry-run path (:func:`messagefoundry.pipeline.dryrun.dry_run`) with a
line-addressable execution tracer and emits a JSON trace: per Router/Handler invocation, the lines it
executed, the locals each line assigned, the ``msg[...]``/``msg.set(...)`` field writes on each line,
the routing decision / would-send outbounds, and — for a live ``db_lookup``/``fhir_lookup`` that a pure
dry-run cannot run — a ``live_lookup_skipped`` annotation. A handler the Router named but whose
``accepts=`` predicate declined (ADR 0084) never runs, so it is absent from ``handlers``; it is named in
``accepts_declined`` (and the predicate's own execution is traced as an ``"accepts"`` invocation) so an
author can see *why* it didn't. It is the data source for the #92 live-debug loop and #84
profiling/coverage.

**Additive + preview-only (do not break).** The tracer is a *pure observer*: it never mutates a frame's
locals, never swallows a Router/Handler exception, and never resumes a handler past a raised live-lookup
error. The dry-run it drives is byte-identical to an untraced :func:`dry_run` — disposition, routed-to,
and would-send outbounds are computed by the *same* :func:`~messagefoundry.pipeline.dryrun.route_message`
call path, with the tracer passed through as an optional hook (``tracer=None`` on every existing call
site keeps them unchanged).

**Capture semantics.**

* *Prev-tracer restore.* Each invocation saves ``prev = sys.gettrace()`` and restores it in a ``finally``
  — never ``sys.settrace(None)`` — so a surrounding ``coverage.py`` / ``pytest-cov`` tracer (whether it
  uses the legacy ``sys.settrace`` C tracer or PEP 669 ``sys.monitoring``) survives untouched.
* *Frame-scoped.* The global trace function line-traces **only** the exact Router/Handler frame (matched
  by code-object identity, so recursion / same-module helpers are not double-traced) and returns ``None``
  for every other frame.
* *Locals-diff attribution.* ``sys.settrace`` "line" events fire on line **entry**, so a value assigned
  on line *N* is first observed at the line event for *N+1*; each diff is attributed back to the
  **producing** line *N*.
* *Passive per-line timing (#84 profiling).* Each line event also carries a ``t`` field — the wall time
  (``time.perf_counter``) between this line's event and the next (or the return), attributed to the
  **producing** line just like the locals diff. It is a *passive read*: it never mutates a frame, gates
  nothing, and cannot change disposition / routed-to / would-send outbounds (byte-identical is
  preserved). Timings are **not PHI** — they are emitted regardless of ``show_phi`` — but, being
  ``sys.settrace``-based, they *include the tracer's own overhead*, so they are comparative (hot-line /
  hot-handler ranking), not absolute wall-clock.
* *Thread-locality.* ``sys.settrace`` is per-thread. The pure dry-run runs the Router/Handler
  **synchronously on the calling thread**, so the tracer is installed on that same thread; ``trace_ok``
  in the result verifies a non-empty trace was actually captured.
* *Lazy (generator) Router/Handler — declared, not silently under-reported.* A generator function's
  body does not run when it is called; it runs when something iterates the returned generator, which
  happens in ``_partition`` **after** this tracer has restored ``sys.settrace``. So that invocation
  legitimately records **no line events**, and ``_sends_from``/``_routed_from`` decline to consume the
  one-shot iterator (draining it here would leave ``_partition`` nothing to partition, making the
  *traced* run deliver 0 where the untraced run delivers N — a tracer that changed the disposition).
  The invocation therefore carries ``"lazy_result": true``: message-level ``sends``/``handlers`` stay
  byte-identical to the untraced run, and the consumer can say *"this body was not traced"* instead of
  rendering an apparently inert handler beside ``trace_ok: true`` (ADR 0072 §6 gate 1; the honest-
  degradation rule of ADR 0089 §4). **Handler half, wider (ADR 0072 amendment 2026-11-24, BACKLOG
  #6823):** a Handler's ``lazy_result`` marks any iterable return whose exact type is not
  ``list``/``tuple``/``set``/``frozenset`` (``str``/``bytes``/``bytearray`` aside). It means only that
  the per-invocation ``sends`` were not read; such a body may still carry line events.
* *Bounded capture.* An invocation keeps at most :data:`_MAX_EVENTS` line events and
  :data:`_MAX_WRITES` ``msg`` writes. Past either it carries ``"truncated": true``; past the second
  also ``"writes_truncated": true``, and later writes on every line are dropped (BACKLOG #6824).
* *Python 3.14.* The tracer only touches ``sys.settrace`` — it never installs a ``sys.monitoring`` tool
  — so it coexists with coverage tooling on either mechanism.

**PHI (CLAUDE.md §9).** Assigned-local values and ``msg``-write values are PHI. They serialize as
``"REDACTED"`` unless ``show_phi`` is set (the same gate as ``dryrun --show-phi``). Line numbers, local
*names*, outbound *names*, dispositions, and annotations carry no PHI. The trace is produced in-process /
to stdout — never written to a persisted file.
"""

from __future__ import annotations

import inspect
import math
import sys
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from time import perf_counter
from types import CodeType, FrameType
from typing import Any, cast

from messagefoundry.config.db_lookup import DbLookupError
from messagefoundry.config.fhir_lookup import FhirLookupError
from messagefoundry.config.wiring import (
    HandlerAccepts,
    HandlerFn,
    Payload,
    RouterFn,
    Send,
    accepts_verdict,
)
from messagefoundry.parsing.message import Message
from messagefoundry.pipeline.dryrun import dry_run
from messagefoundry.redaction import safe_error

__all__ = ["trace_dry_run"]

# A single pathological loop must not emit an unbounded trace; cap events per invocation (the rest is
# marked ``truncated``). A long string local / write value is likewise capped so a body can't be dumped
# in full even under --show-phi.
_MAX_EVENTS = 5000
# Message writes are capped per invocation on their own, because a helper the Handler calls is not
# line-traced: all its writes land on one Handler line, so the event cap alone never bounds them.
# Semantics: :meth:`_Recorder.record_write` (BACKLOG #6824).
_MAX_WRITES = 5000
_MAX_VALUE_LEN = 120


# --- value serialization (PHI-gated) -----------------------------------------


def _safe_value(value: object, show_phi: bool) -> Any:
    """A JSON-safe, PHI-gated rendering of a captured value.

    Without ``show_phi`` every value collapses to ``"REDACTED"`` (values are message-derived, hence PHI).
    With it, scalars pass through and any other object is ``repr``'d; both are length-capped so a full
    message body can never be dumped. A NaN/Infinity float becomes a tagged string and an over-cap int is
    truncated like a string, because ``json.dumps`` would otherwise write a token RFC 8259 rejects or,
    past the interpreter's int-to-str digit limit, raise (BACKLOG #6822). The numeric checks go by
    ``type()`` and call no hook a subclass defines, so the observer never runs user code there."""
    if not show_phi:
        return "REDACTED"
    if value is None or type(value) is bool:
        return value
    cls = type(value)
    if issubclass(cls, float) and isinstance(value, float):  # isinstance only narrows for mypy
        # math.isnan/isinf/copysign read the C double directly; a comparison would call __gt__.
        if math.isnan(value):
            return "<float: nan>"
        if math.isinf(value):
            return "<float: inf>" if math.copysign(1.0, value) > 0 else "<float: -inf>"
        return value
    if issubclass(cls, int):
        try:
            text = int.__repr__(value)
        except ValueError:  # past sys.get_int_max_str_digits(): json.dumps would raise the same
            return "<int: too large>"
        if len(text) <= _MAX_VALUE_LEN:
            return value
    elif isinstance(value, str):
        text = value
    else:
        try:
            text = repr(value)
        except Exception:  # noqa: BLE001 — a hostile __repr__ must not break the trace
            text = f"<{type(value).__name__}>"
    if len(text) > _MAX_VALUE_LEN:
        return text[:_MAX_VALUE_LEN] + "…(truncated)"
    return text


def _diff(now: dict[str, Any], before: dict[str, Any], show_phi: bool) -> dict[str, Any]:
    """Locals that were (re)bound between ``before`` and ``now`` — new names or rebinding to a different
    object (identity), so an unchanged parameter never shows up. Values are PHI-gated."""
    out: dict[str, Any] = {}
    for name, value in now.items():
        if name not in before or before[name] is not value:
            out[name] = _safe_value(value, show_phi)
    return out


def _safe_snapshot(frame: FrameType) -> dict[str, Any]:
    try:
        return dict(frame.f_locals)
    except Exception:  # noqa: BLE001 — never let snapshotting locals break execution
        return {}


def _sends_from(result: object) -> list[str]:
    """Outbound names in a Handler's raw return (``Send``/``SetState``/an iterable/``None``) — mirrors
    the ``Send`` half of :func:`messagefoundry.pipeline.dryrun._partition`, name-only (no payload = no
    PHI). It reports a subset of what that function delivers, never a substitute (ADR 0072 gate 1b).

    **It never walks a return it cannot prove re-iterable.** A generator Handler is
    reported as no sends rather than drained here, because this hook is a *pure observer* — exhausting
    the generator would leave ``_partition`` nothing to partition, so the traced run would deliver 0
    where the untraced run delivers N. Under-reporting is the only safe option; it is symmetric with
    :func:`_routed_from`'s long-standing gap for a generator Router, but on the Handler half **this
    change opened it**: before BACKLOG #341 a generator Handler delivered nothing at all, so reporting
    no sends was exact rather than a degradation. The caller marks the invocation ``lazy_result`` so
    the gap is declared to the consumer instead of read as an inert handler (ADR 0072 §6 gate 1).

    "Not an ``Iterator``" is not "safe to walk" either (BACKLOG #6823): see
    :data:`_ROUTED_CONTAINERS`. Only those exact builtin types are walked, since a subclass may
    override ``__iter__``; any other iterable is reported as no sends and declared by
    :func:`_handler_return_is_untraceable`. A re-iterable shape outside that set, such as a
    ``deque``, therefore under-reports too."""
    if result is None:
        return []
    if _is_exact_container(result):
        items: Iterable[object] = cast("Iterable[object]", result)
    elif _handler_return_is_untraceable(result):
        return []
    else:
        items = [result]  # a single value, as `handler_result_items` treats a non-iterable
    return [it.to for it in items if isinstance(it, Send)]


#: What ``handler_result_items`` treats as a single value although it is ``Iterable``. Kept in step
#: with that function's carve-out, which ``_partition`` applies.
_HANDLER_SINGLE_VALUES = (str, bytes, bytearray)


def _is_exact_container(result: object) -> bool:
    """True when ``result``'s exact type is one of :data:`_ROUTED_CONTAINERS`.

    Identity, not ``type(result) in ...``: membership compares with ``==``, which would run a user
    metaclass ``__eq__`` inside this observer."""
    t = type(result)
    return t is list or t is tuple or t is set or t is frozenset


def _handler_return_is_untraceable(result: object) -> bool:
    """True when :func:`_sends_from` declines to walk this Handler return, so the record is incomplete.

    Drives ``lazy_result`` for the Handler half: an ``Iterable`` that ``_partition`` materializes as
    a container and whose exact type is not in :data:`_ROUTED_CONTAINERS`. At least a generator, a
    custom single-pass iterable and a builtin-container subclass are such returns."""
    return (
        isinstance(result, Iterable)
        and not isinstance(result, _HANDLER_SINGLE_VALUES)
        and not _is_exact_container(result)
    )


#: Router-return containers this observer will walk: re-iterable, and walking one consumes nothing.
#:
#: An ALLOWLIST rather than ``isinstance(result, Iterable)``, and the difference is a real defect the
#: first cut of BACKLOG #1694 shipped. "Not an ``Iterator``" is not the same test as "safe to walk":
#: an object whose ``__iter__`` hands back a stored generator has no ``__next__``, so it is an
#: ``Iterable`` and not an ``Iterator`` -- and walking it here DRAINS it, leaving the real routing
#: nothing to materialise. The traced run then delivered 0 where the untraced run delivered 1, which
#: is exactly the pure-observer break the carve-out exists to prevent (ADR 0072 gate 1a).
#:
#: Everything outside this tuple is reported as no ``routed_to`` with ``lazy_result`` set: an honest
#: "not traced" rather than a silent "selected nothing".
_ROUTED_CONTAINERS = (list, tuple, set, frozenset)


def _router_return_is_untraceable(result: object) -> bool:
    """True when :func:`_routed_from` declines to walk this shape, so the record is incomplete.

    Drives ``lazy_result``. A generator is the familiar case; a single-pass custom iterable and a
    ``__getitem__``-only sequence are the ones the first cut missed, and missing them meant the one
    situation where the tracer actually broke the run was the one it failed to declare."""
    return result is not None and not isinstance(result, (str, *_ROUTED_CONTAINERS))


def _routed_from(result: object) -> list[str]:
    """Handler names in a Router's raw return. Reports a subset, never a substitute.

    ``str`` is one name, ``None`` is none, and the containers in :data:`_ROUTED_CONTAINERS` are
    walked. Reading only ``str`` and ``list`` made a tuple- or set-returning Router trace as an empty
    ``routed_to`` while it routed perfectly well, so the trace contradicted the run it was observing
    (BACKLOG #1694).

    **Elements are emitted only if they are already** ``str``. They are NOT coerced.
    :func:`messagefoundry.pipeline.dryrun._handler_names` passes elements through untouched, so
    ``str()`` here invents names the run never routed to: ``b"h"`` materialises to ``[104]`` for the
    real routing and would trace as ``['104']``, and a ``(str, Enum)`` member routes as ``'h'`` and
    would trace as ``'HName.H'``. ADR 0072 gate 1b lets this trace say LESS than the run did, never
    something different, so a non-``str`` element is dropped rather than stringified. Dropping it
    also keeps ``str()`` off objects whose ``__str__`` can raise -- one of those turned a delivering
    run into an ERROR under the first cut.

    A shape this declines to walk carries ``lazy_result`` -- see
    :func:`_router_return_is_untraceable`."""
    if result is None:
        return []
    if isinstance(result, str):
        return [result]
    if not isinstance(result, _ROUTED_CONTAINERS):
        return []
    return [name for name in result if isinstance(name, str)]


# --- per-invocation recorder -------------------------------------------------


class _Recorder:
    """Captures one Router / Handler / ``accepts=``-predicate invocation's execution trace."""

    def __init__(
        self, kind: str, name: str, fn: RouterFn | HandlerFn | HandlerAccepts, show_phi: bool
    ) -> None:
        self.kind = kind
        self.name = name
        self.show_phi = show_phi
        target = inspect.unwrap(
            fn
        )  # decorators register the raw fn today; unwrap is future-proofing
        self.target_code: CodeType | None = getattr(target, "__code__", None)
        self.module: str | None = getattr(fn, "__module__", None)
        self.filename: str | None = self.target_code.co_filename if self.target_code else None
        self.def_line: int | None = self.target_code.co_firstlineno if self.target_code else None
        self.events: list[dict[str, Any]] = []
        self.annotations: list[dict[str, Any]] = []
        self.sends: list[str] = []
        self.routed_to: list[str] = []
        self.truncated = False
        self.writes_truncated = False
        # The return was not walked, so this record's sends/routed_to are not measurable here. For a
        # generator the body has not run yet either, so there are no line events; a Handler's other
        # unwalked iterables (BACKLOG #6823) may still have them. See `record_return`.
        self.lazy_result = False
        # trace state
        self.frame: FrameType | None = None
        self._last_line: int | None = None
        # perf_counter of the last line event, to attribute per-line wall time (passive #84 timing)
        self._last_ts: float | None = None
        self._snap_before: dict[str, Any] = {}
        self._writes_by_line: dict[int, list[dict[str, Any]]] = {}
        self._write_count = 0  # writes kept, pending or emitted, against _MAX_WRITES

    # tracer callbacks ---------------------------------------------------------

    def on_call(self, frame: FrameType) -> None:
        self.frame = frame
        self._snap_before = _safe_snapshot(frame)
        self._last_line = None
        self._last_ts = None

    def _elapsed(self, now_ts: float) -> float:
        """Wall time attributed to the just-finished line (this event minus the previous one). The
        first line of a frame has no predecessor, so it is 0.0 rather than a bogus large delta."""
        return now_ts - self._last_ts if self._last_ts is not None else 0.0

    def on_line(self, frame: FrameType) -> None:
        now_ts = perf_counter()
        current = frame.f_lineno
        if self._last_line is not None:
            self._finalize(frame, self._last_line, self._elapsed(now_ts))
        self._last_line = current
        self._last_ts = now_ts

    def on_return(self, frame: FrameType) -> None:
        now_ts = perf_counter()
        if self._last_line is not None:
            self._finalize(frame, self._last_line, self._elapsed(now_ts))
            self._last_line = None

    # on an exception propagating out of the frame, the last executed line's effect is still worth
    # attributing; a trailing return event then finds _last_line cleared (no double emit).
    on_exception = on_return

    def _finalize(self, frame: FrameType, line: int, elapsed: float) -> None:
        if len(self.events) >= _MAX_EVENTS:
            self.truncated = True
            return
        now = _safe_snapshot(frame)
        assigned = _diff(now, self._snap_before, self.show_phi)
        self._snap_before = now
        # ``t`` (seconds on this line) is a passive, non-PHI timing read — always emitted (#84).
        event: dict[str, Any] = {"line": line, "event": "line", "assigned": assigned, "t": elapsed}
        writes = self._writes_by_line.pop(line, None)
        if writes:
            event["writes"] = writes
        self.events.append(event)

    # message-write capture (called from the patched Message.set) --------------

    def record_write(self, path: str, value: object) -> None:
        # Past the event cap no line is finalized, so a write kept then would only be held: a long
        # mutating loop would grow this recorder without bound (BACKLOG #6824). A write with no
        # latched frame is keyed to the def line, where a later finalize may still emit it (a
        # wrapper writing before a one-line target runs), so it is kept, against _MAX_WRITES.
        if len(self.events) >= _MAX_EVENTS:
            self.truncated = True
            return
        if self._write_count >= _MAX_WRITES:
            # Also `truncated`, so the record never reads as complete. The IDE reads only that key,
            # and only in its test bench, which shows its event-cap message (coverage may
            # under-report) even when only writes were capped. Its inline write views read neither
            # flag.
            self.writes_truncated = True
            self.truncated = True
            return
        self._write_count += 1
        line = self.frame.f_lineno if self.frame is not None else (self.def_line or 0)
        self._writes_by_line.setdefault(line, []).append(
            {"path": path, "value": _safe_value(value, self.show_phi)}
        )

    # terminal classification --------------------------------------------------

    def record_return(self, result: object) -> None:
        # A generator function returns WITHOUT running its body, so this record is structurally
        # incomplete (no line events, no measurable sends/routed_to) — declare that rather than let a
        # consumer read an empty record as "this handler did nothing". Set for BOTH halves: the Router
        # gap is long-standing, the Handler gap was opened by BACKLOG #341 widening `_partition` so a
        # generator Handler now delivers.
        if self.kind == "router":
            # Widen the declaration for the Router half: `_routed_from` walks an allowlist, so a
            # single-pass custom iterable or a `__getitem__`-only sequence is equally untraced and
            # must say so.
            self.lazy_result = isinstance(result, Iterator) or _router_return_is_untraceable(result)
            self.routed_to = _routed_from(result)
        elif self.kind == "handler":
            # The Handler half walks the exact types in the same allowlist (BACKLOG #6823), so a
            # single-pass custom iterable or container subclass is untraced, not "sent nothing". The
            # predicate also covers a generator, so the flag and `_sends_from` share one rule.
            self.lazy_result = _handler_return_is_untraceable(result)
            self.sends = _sends_from(result)
        # An "accepts" predicate (ADR 0084) returns a bool — it has neither routed_to nor sends, and its
        # verdict is reported at message level (`accepts_declined`). Named explicitly so it isn't quietly
        # coerced through the Handler branch (`_sends_from(True)` happens to yield [], but only by luck).

    def classify_live_lookup(self, exc: BaseException) -> None:
        """Add a ``live_lookup_skipped`` annotation for a terminal ``db_lookup``/``fhir_lookup`` raise.

        Walks the exception traceback (never resuming the handler) to name the call and the Handler line
        it was made on. The exception is re-raised by the caller, so disposition stays byte-identical."""
        call_name: str | None = None
        handler_line: int | None = None
        tb = exc.__traceback__
        while tb is not None:
            code = tb.tb_frame.f_code
            if code.co_name in ("db_lookup", "fhir_lookup"):
                call_name = code.co_name
            if self.target_code is not None and code is self.target_code:
                handler_line = tb.tb_lineno
            tb = tb.tb_next
        if call_name is None:  # fall back on the exception type if the frame name was inlined away
            call_name = "fhir_lookup" if isinstance(exc, FhirLookupError) else "db_lookup"
        self.annotations.append(
            {
                "line": handler_line if handler_line is not None else self.def_line,
                "kind": "live_lookup_skipped",
                "call": call_name,
            }
        )

    def to_dict(self, disposition: str) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "name": self.name,
            "module": self.module,
            "file": self.filename,
            "def_line": self.def_line,
            "events": self.events,
            "disposition": disposition,
            "sends": [{"outbound": o} for o in self.sends],
            "routed_to": self.routed_to,
            "annotations": self.annotations,
        }
        if self.truncated:
            out["truncated"] = True
        if self.writes_truncated:
            out["writes_truncated"] = True
        if self.lazy_result:
            out["lazy_result"] = True
        return out


# The recorder currently being traced, so the patched Message.set attributes a write to it. A contextvar
# (not a bare global) keeps it thread-/context-local; the pure dry-run runs one invocation at a time.
_active_recorder: ContextVar[_Recorder | None] = ContextVar(
    "mefor_dryrun_trace_recorder", default=None
)


def _make_global_trace(rec: _Recorder) -> Any:
    """A frame-scoped global trace function: line-trace ONLY ``rec``'s exact frame, ``None`` otherwise."""
    target_code = rec.target_code

    def _local(frame: FrameType, event: str, arg: Any) -> Any:
        if event == "line":
            rec.on_line(frame)
        elif event == "return":
            rec.on_return(frame)
        elif event == "exception":
            rec.on_exception(frame)
        return _local

    def _global(frame: FrameType, event: str, arg: Any) -> Any:
        # Trace only the outermost invocation of the exact target function (rec.frame is None until we
        # latch onto it); every other frame — helpers it calls, a recursive re-entry — returns None.
        if event == "call" and frame.f_code is target_code and rec.frame is None:
            rec.on_call(frame)
            return _local
        return None

    return _global


class _Tracer:
    """The trace hook passed into the dry-run: installs ``sys.settrace`` around each Router/Handler call.

    Satisfies :class:`messagefoundry.pipeline.dryrun.TraceHook` structurally."""

    def __init__(self, show_phi: bool) -> None:
        self.show_phi = show_phi
        self.invocations: list[_Recorder] = []
        # Handlers the Router selected but whose `accepts=` predicate declined (ADR 0084). Without this
        # the handler simply vanishes from `handlers` with no trace of WHY — the author's whole question.
        self.accepts_declined: list[str] = []

    def trace_router(self, fn: RouterFn, name: str, payload: Payload) -> Any:
        return self._run("router", fn, name, payload)

    def trace_handler(self, fn: HandlerFn, name: str, payload: Payload) -> Any:
        return self._run("handler", fn, name, payload)

    def trace_accepts(self, pred: HandlerAccepts, name: str, payload: Payload) -> bool:
        """Trace an ``accepts=`` predicate (ADR 0084) and record a decline. It returns the verdict as
        a bool, read by :func:`accepts_verdict` as the untraced path reads it, so the traced routing
        decision stays the same as the untraced one. A raise propagates. A verdict
        ``accepts_verdict`` refuses raises its ``TypeError`` here, before any decline is recorded
        (BACKLOG #5514)."""
        verdict = accepts_verdict(name, self._run("accepts", pred, name, payload))
        if not verdict:
            self.accepts_declined.append(name)
        return verdict

    def _run(
        self, kind: str, fn: RouterFn | HandlerFn | HandlerAccepts, name: str, payload: Payload
    ) -> Any:
        rec = _Recorder(kind, name, fn, self.show_phi)
        self.invocations.append(rec)
        prev = (
            sys.gettrace()
        )  # NEVER settrace(None) — restore whatever coverage/pytest-cov installed
        token = _active_recorder.set(rec)
        try:
            sys.settrace(_make_global_trace(rec))
            try:
                result = fn(payload)
            except (DbLookupError, FhirLookupError) as exc:
                # A live lookup can't run in a pure dry-run: classify + annotate, then RE-RAISE so the
                # disposition (ERROR) is byte-identical to an untraced run. Never swallowed / resumed.
                rec.classify_live_lookup(exc)
                raise
            rec.record_return(result)
            return result
        finally:
            sys.settrace(prev)
            _active_recorder.reset(token)


# --- Message write patch (msg[...] / msg.set(...) / msg.set_data(...) write capture) ----------------

# ``set``, ``set_data`` and ``__setitem__`` all write through ``Message._write``, so one patch there
# records each write once, with the value the Handler passed and never the escaped text set_data
# stores (ADR 0206).
_ORIG_MESSAGE_WRITE = Message._write


def _recording_write(
    self: Message,
    path: str,
    value: str,
    occurrence: int,
    repetition: int | None,
    *,
    as_data: bool,
) -> None:
    # Recorded before the write, so a write that raises still shows on the line that failed.
    rec = _active_recorder.get()
    if rec is not None:
        rec.record_write(path, value)
    _ORIG_MESSAGE_WRITE(self, path, value, occurrence, repetition, as_data=as_data)


# ``Message._write`` is class-global, so concurrent traces (one per thread) share one patch. A
# count under a lock installs it on the first entry and restores it on the last exit; without it
# the first trace to finish restored the original under the others, which then silently recorded
# no writes (BACKLOG #6825).
_patch_lock = threading.Lock()
_patch_holders = 0


@contextmanager
def _patched_message_writes() -> Iterator[None]:
    """Record ``msg.set(...)`` / ``msg[...] = ...`` / ``msg.set_data(...)`` writes for the active
    recorder, then restore the original method once no trace still needs it. A no-op passthrough
    whenever no recorder is active, so it never perturbs the mutation itself."""
    global _patch_holders
    held = False
    try:
        # Inside the try, which narrows the window in which an interrupt leaks the count; it does
        # not close it (between the increment and `held = True`, or in the release). A leaked count
        # leaves the patch installed for the life of the process.
        with _patch_lock:
            if _patch_holders == 0:
                Message._write = _recording_write  # type: ignore[method-assign]
            _patch_holders += 1
            held = True
        yield
    finally:
        if held:
            with _patch_lock:
                _patch_holders -= 1
                if _patch_holders == 0:
                    Message._write = _ORIG_MESSAGE_WRITE  # type: ignore[method-assign]


def trace_dry_run(
    registry: Any,
    raw: str | bytes,
    *,
    inbound: str | None = None,
    show_phi: bool = False,
    snapshot_on_send: bool = True,
    reference_view: Mapping[str, Mapping[str, Any]] | None = None,
    simulate_all_egress: bool = False,
) -> dict[str, Any]:
    """Dry-run ``raw`` against ``registry`` with the execution tracer installed; return the trace JSON.

    Byte-identical to :func:`messagefoundry.pipeline.dryrun.dry_run` in disposition / routed-to /
    would-send outbounds (it drives the same call path); adds a per-invocation execution trace. See the
    module docstring for the emitted shape and capture semantics.

    ``snapshot_on_send`` (ADR 0104) is passed straight through to the internal :func:`dry_run` so a
    traced preview runs under the same copy-on-Send posture as the plain one — without the passthrough,
    ``dryrun --trace`` would silently preview a different posture than plain ``dryrun`` and break the
    byte-identical contract above. The *library* default is ``True``, as the engine's is (BACKLOG #5794,
    ADR 0104 §8.1 as amended); the ``dryrun`` CLI passes its resolved
    ``[pipeline].snapshot_on_send`` to both paths (#230).

    ``reference_view`` is passed straight through too, as :func:`dry_run` takes it: ``None`` builds
    the reference sets on this call, and a caller tracing many messages against one graph builds
    :func:`~messagefoundry.pipeline.dryrun.dry_run_reference_view` once and passes it, so each file
    is read once (BACKLOG #6820).

    ``simulate_all_egress`` is passed straight through as well, for the same byte-identical reason:
    it is the service's ``[shadow].simulate_all_egress``, which the frame check reads (vault BACKLOG
    #2824)."""
    tracer = _Tracer(show_phi=show_phi)
    with _patched_message_writes():
        result = dry_run(
            registry,
            raw,
            inbound=inbound,
            tracer=tracer,
            snapshot_on_send=snapshot_on_send,
            reference_view=reference_view,
            simulate_all_egress=simulate_all_egress,
        )
    disposition = result.disposition.value
    return {
        "inbound": result.inbound,
        "disposition": disposition,
        "message_type": result.message_type,
        "control_id": result.control_id,
        # message-level routing outcome (the untraced dry-run's authoritative fields)
        "handlers": result.handlers,
        # Handlers the Router named but that declined at routing time via `accepts=` (ADR 0084). They
        # are absent from `handlers` by construction (no routed row was materialized), so naming them
        # here is the only way an author sees why a handler they expected to run didn't — the #92
        # live-debug question. Handler names carry no PHI, so this is not show_phi-gated.
        "accepts_declined": tracer.accepts_declined,
        "sends": [{"outbound": d.to} for d in result.deliveries],
        # The error carries the Router/Handler's own `raise`, which can quote field values, so it takes
        # the same show_phi gate as every captured local (BACKLOG #1668). `safe_error` rather than the
        # blanket "REDACTED" `_safe_value` applies: a traced run is read FOR that prose.
        "error": safe_error(result.error, show_phi=show_phi),
        # trace_ok verifies the tracer actually observed lines on the calling thread (thread-locality).
        "trace_ok": any(rec.events for rec in tracer.invocations),
        "invocations": [rec.to_dict(disposition) for rec in tracer.invocations],
    }
