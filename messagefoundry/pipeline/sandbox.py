# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Subprocess isolation for Routers/Handlers (ADR 0087, BACKLOG #197).

Routers and Handlers are admin-authored *pure* Python. In the engine's own address space sit the
service account's DEK, the tamper-evident audit chain, and every live socket. ASVS 15.2.5 wants a
hard isolation boundary between that trusted core and admin-supplied code; this module is the
**opt-in** boundary that closes the documented residual WP-L3-17.

**IT DOES NOT STOP CONFIG PYTHON EXECUTING IN THE ENGINE PROCESS.** The loader runs every ``*.py``
in the config directory in-process, as the service account, at every ``serve`` and every reload,
ungated by ``mode`` (:func:`messagefoundry.config.wiring.load_config`, whose own docstring says so).
This module governs where a Router's or Handler's *body* runs once the graph is built. Module top
level is out of its reach in either mode; the safe-source DACL gate still covers that.

**Modes (``[sandbox].mode``).**

* ``off`` (**the default**) — :func:`run_sandboxed` calls the Router/Handler **in-process**,
  byte-identically and with **zero** overhead (no subprocess, no marshalling, and no wall-clock cap
  either). The isolation seam is invisible. This is also the supported escape for a Handler that
  needs the live ``db_lookup``/``fhir_lookup`` bridges, which fail closed in the child — and note
  that ``[sandbox].mode`` is a single **engine-wide** setting
  (:meth:`messagefoundry.pipeline.engine.Engine.add_registry` renders ONE :class:`SandboxPolicy` for
  the whole graph, and a connection carries no per-connection sandbox field), so choosing ``off`` for
  one such Handler runs **every** Router and Handler in the process in-process.
* ``subprocess`` — the Router/Handler runs in a **persistent per-inbound
  worker subprocess** (:mod:`messagefoundry.pipeline._sandbox_worker`). The parent marshals
  ``(id, phase, name, payload, run_context)`` over a length-prefixed **non-executing** pipe codec
  (:mod:`messagefoundry.pipeline._sandbox_codec`); the worker looks the function up in **its own**
  freshly-loaded :class:`~messagefoundry.config.wiring.Registry`, re-establishes the run-scoped
  context providers (over the ENGINE's code-set tables, which arrive once in the boot frame — the
  child's own re-read of ``codesets/`` is never authoritative), runs the function, and describes its
  result back. The worker is *long-lived* (one child per inbound), never a per-message fork — a fork
  per message would destroy the throughput target.
* ``isolated`` (ADR 0147, vault BACKLOG #3131) — the ``subprocess`` worker, with a Handler's
  ``db_lookup``/``fhir_lookup`` brokered through the parent instead of refused: the worker writes a
  ``lookup`` frame mid-dispatch and the parent answers it with the runner the in-process path uses
  (:meth:`SandboxSession._serve_lookup`), refusing what :meth:`SandboxSession._lookup_refusal`
  lists. **No OS-level confinement yet:** ADR 0147's Landlock/seccomp and AppContainer limbs are
  unbuilt, so this mode confines exactly what ``subprocess`` does. Every check that means "runs in a
  worker" reads ``is not SandboxMode.OFF``, so this mode takes every worker branch.

**Both legs of the pipe are untrusted by contract.** The child runs exactly the code the sandbox
exists to distrust: while it lives, a grandchild it spawns inherits fd 1 (the response pipe) and can
write onto it. Killing the worker now reaps its whole process tree — a Windows
``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` job object, or a POSIX new-session process group killed with
``killpg`` (see :meth:`SandboxSession._kill`) — so no such grandchild lingers as an orphan past the
kill. That reap is best-effort process *hygiene*, not the trust control: a grandchild can still stage
a frame while the worker is alive, so the wire is **MFW2**, a closed-tag JSON+segment codec whose
decode path is ``json.loads`` plus ``bytes.decode`` and a literal tag match — it cannot name a type,
import a module, or reach ``__reduce__``. Nothing is pickled in either direction.

**Frames answer requests, never the other way round.** Each dispatch mints a fresh
:func:`secrets.token_hex` request id and binds the whole ``(id, phase, name)`` triple on the way back,
and :meth:`SandboxSession.dispatch` treats a frame that is queued *before* a request — or left over
*after* its answer — as fatal to that worker. Together those close the window in which a pre-staged
frame could be read as the NEXT dispatch's answer (for ``phase="accepts"``, a routing-verdict flip on a
message the attacker never saw: no ``ERROR``, no disposition anomaly). What they do **not** do is
confine one Handler from another *inside* a worker: code running a dispatch is handed that dispatch's
id, and it could just as easily rebind a sibling in the child's own registry. ``mode=off`` draws no such
line either — the boundary this seam draws is to the **engine**, not between admin functions.

**What isolation buys (and its honest limits).** The child is a *separate OS process*: even if the
admin code opens a socket or spins the CPU, it cannot touch the parent's DEK, audit chain, or
sockets — those objects are never constructed in the child (it loads the message *graph*, not the
store/crypto). Its environment is an allowlist, not the engine's own
(:mod:`messagefoundry.childenv`, which also says why that is not a boundary by itself).
On top of that address-space boundary the child adds defence-in-depth: a
forbidden-import guard (``socket``/store/crypto), a wall-clock cap enforced by the parent (plus a
POSIX memory cap when available), and a fail-closed refusal of the live
``db_lookup``/``fhir_lookup`` bridges at ``mode=subprocess`` (they re-enter the event loop, which a
process boundary breaks; ``mode=isolated`` forwards them over the pipe instead). The import guard is
**defence-in-depth only** — a module imported before it goes up keeps a live reference, so the
address-space boundary and the codec are the load-bearing controls.

**Fail-closed.** Any isolation denial — a forbidden import/op, a resource cap exceeded, a worker
crash, a rejected frame, or an unmarshallable payload/run-context — raises :class:`SandboxError`. The
caller (the router/transform worker) hands it, **post-ACK**, to the ``[delivery] internal_error``
policy via the existing ``_apply_router_internal_error`` / ``_apply_transform_internal_error`` paths:
``ERROR``/dead-letter under the default ``continue``; under ``stop`` the inbound's routing or
transform halts with a ``connection_stopped`` alert, and the head row is re-pended, or
dead-lettered once its attempts reach the retry cap. Never a NAK, never an accept-and-drop, never
a crashed connection.

**Engine-side validation stays engine-side.** The worker describes only the *shape* of the
Router/Handler return value; the fail-closed handler-name / outbound-name validation (see
:func:`messagefoundry.pipeline.dryrun.route_only` / ``transform_one``) runs in the parent on the
rebuilt result, so a compromised worker cannot smuggle an unknown destination past the graph. That
validation is now genuinely downstream of decoding: the decoder builds nothing but a closed set of
plain data types before it runs.

**Layering (CLAUDE.md §4).** This is a pure ``pipeline/`` library — no ``api/`` or ``console/``
imports. It depends only on ``config`` (the :class:`RunContext` shape), its own codec, and the stdlib.
"""

from __future__ import annotations

import collections
import contextvars
import enum
import logging
import os
import queue
import secrets
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Final, Literal

from messagefoundry import proctree
from messagefoundry.childenv import python_child_argv, worker_environment
from messagefoundry.config.code_sets import CodeSet
from messagefoundry.config.db_lookup import DbLookupError, db_lookup
from messagefoundry.config.db_lookup import is_available as db_lookup_available
from messagefoundry.config.fhir_lookup import FhirLookupError, fhir_lookup
from messagefoundry.config.fhir_lookup import is_available as fhir_lookup_available
from messagefoundry.config.run_context import RunContext
from messagefoundry.config.settings import EgressSettings, SandboxSettings
from messagefoundry.config.snapshot import ConfigSnapshot
from messagefoundry.controlchars import scrub_control_chars
from messagefoundry.pipeline import _sandbox_codec as codec
from messagefoundry.pipeline._sandbox_codec import GraphShape, SandboxCodecError, SandboxError
from messagefoundry.redaction import safe_exc

__all__ = [
    "SandboxMode",
    "KillCause",
    "SandboxError",
    "SandboxCodecError",
    "SandboxPhase",
    "SandboxPolicy",
    "SandboxSession",
    "SandboxSessionClosed",
    "SandboxWorkerRefused",
    "GraphShape",
    "graph_shape",
    "graph_differences",
    "undigested_graph_refusal",
    "run_sandboxed",
    "policy_from_settings",
    "DEFAULT_FORBIDDEN_MODULES",
    "WORKER_MODULE",
]

log = logging.getLogger(__name__)

#: The phases a dispatch names (BACKLOG #5780 item C). ``"accepts"`` is a dispatch phase only: the
#: worker runs a predicate under the run-context phase ``"router"``. Typed so strict mypy refuses a
#: misspelt phase at a call site; the worker and the codec still refuse an unknown one at run time.
SandboxPhase = Literal["router", "transform", "accepts"]

#: The worker module. :func:`messagefoundry.childenv.python_child_argv` builds the command line
#: that runs it, and says how the child imports the same ``messagefoundry`` build as the engine
#: without searching the working directory.
WORKER_MODULE = "messagefoundry.pipeline._sandbox_worker"

#: Top-level dotted module prefixes a sandboxed Router/Handler may not import. The address-space
#: boundary already denies reach to the parent's live objects; this guard makes the *intent* explicit
#: and fails an attempt loudly instead of letting the child open its own socket / re-init crypto.
#: ``messagefoundry`` itself is NOT blocked (the child needs ``messagefoundry.config`` /
#: ``messagefoundry.parsing`` to run the graph) — only its I/O- and secret-bearing subpackages.
DEFAULT_FORBIDDEN_MODULES: tuple[str, ...] = (
    "socket",
    "ssl",
    "asyncio",
    "multiprocessing",
    "messagefoundry.store",
    "messagefoundry.transports",
    "messagefoundry.auth",
    "messagefoundry.crypto",
    "messagefoundry.api",
    "cryptography",
)


class SandboxMode(str, enum.Enum):  # noqa: UP042
    """How a Router/Handler is executed relative to the engine process."""

    # OFF is the default and also the escape for a Handler needing live enrichment (see the module
    # docstring's mode bullets; [sandbox].mode is engine-wide, so that escape is too).
    OFF = "off"  # in-process, byte-identical, zero overhead (default)
    SUBPROCESS = "subprocess"  # persistent per-inbound worker child
    # The SUBPROCESS worker, with db_lookup/fhir_lookup brokered through the parent (ADR 0147). Every
    # check that means "runs in a worker" is `is not SandboxMode.OFF`, so this mode can never take an
    # in-process branch that only SUBPROCESS was excluded from (vault BACKLOG #3131).
    ISOLATED = "isolated"


class KillCause(str, enum.Enum):  # noqa: UP042
    """Why a :class:`SandboxSession` killed its worker: a closed set (vault BACKLOG #3135).

    A session records each kill: the last cause in :attr:`SandboxSession.last_kill_cause` and a
    count per cause in :attr:`SandboxSession.kill_counts`. Every kill but :attr:`GRAPH_MISMATCH`
    and :attr:`SHUTDOWN` writes one WARNING naming the inbound, the phase of the dispatch that
    killed the worker and this token, never any message content or exception text. The phase is the
    dispatch running when the kill happened, which for :attr:`UNSOLICITED_BEFORE` is not
    necessarily the code that wrote the frame. The kill's reap can write more lines, at least
    those :func:`_reap_process_tree` and :mod:`messagefoundry.proctree` write when a signal fails or
    the worker was already reaped.

    A reap that is not a kill records nothing, and writes no kill line. At least these are such
    reaps: closing a session whose worker is gone, the prior generation's reap at the top of a
    spawn (a worker that died between dispatches on its own), and the reap after a queued EOF from
    a worker that has exited, which only says the peer died, the check after an answer included
    unless the answer announced the exit (:attr:`MEMORY_CAP`). There are at least two exceptions,
    found by :meth:`SandboxSession._live_worker` before a request is written. A worker spawned in
    the dispatch that exits before its request is recorded as :attr:`EXITED_AFTER_BOOT`, because
    a feed whose workers keep doing so is a crash loop, not a peer that happened to die. A worker
    kept from an earlier dispatch that the check right before the write finds exited, by the
    process or by its queued EOF, is recorded as :attr:`CRASH`, with its WARNING, unless the
    engine read its EOF before the dispatch's first check began its last pass (vault BACKLOG #3135
    step 7; :meth:`SandboxSession._died_before_first_check` says when such a worker is still
    recorded). A queued EOF from a worker still running once the grace is spent is a
    :attr:`STDOUT_CLOSED` kill wherever it is found, as before.

    There is no CPU-cap cause: the engine sets no ``RLIMIT_CPU`` (engine PR 2133), and the wall
    cap is the bound. A request the codec cannot encode, or one over the frame cap, is refused before a
    byte is written and kills nothing, so it has no cause either."""

    #: The worker answered that it ran out of memory and exits, so it is reaped (vault BACKLOG #3133).
    MEMORY_CAP = "memory_cap"
    #: The worker loaded a graph that differs from the engine's. No WARNING here: the runner logs
    #: and raises the ``sandbox_worker_refused`` alert for this refusal, unless it finds the refusal
    #: overtaken (``RegistryRunner._sandboxed_dispatch`` says when, BACKLOG #6830), in which case it
    #: does neither and runs the message again. That kill writes no line of its own, though its
    #: reap can (see :meth:`SandboxSession._reap`); only the refused dispatch's own error, when it
    #: is not overtaken, reaches the runner's internal-error policy.
    GRAPH_MISMATCH = "graph_mismatch"
    #: The boot frame could not be written to the new worker.
    BOOT_WRITE = "boot_write"
    #: The worker did not answer its boot frame within ``startup_seconds``.
    STARTUP_TIMEOUT = "startup_timeout"
    #: The worker exited before it answered its boot frame.
    BOOT_EXIT = "boot_exit"
    #: A worker spawned for this dispatch answered its boot frame, then exited before its request
    #: was written. Recorded as it is reaped, so a worker that keeps dying at start leaves a cause.
    EXITED_AFTER_BOOT = "exited_after_boot"
    #: The worker's boot reply was not a valid frame.
    BOOT_REPLY_REJECTED = "boot_reply_rejected"
    #: The worker reported that its bootstrap failed.
    BOOT_FAILED = "boot_failed"
    #: The request frame could not be written: a broken pipe or a partial write.
    REQUEST_WRITE = "request_write"
    #: The dispatch ran past ``wall_seconds``.
    WALL_CAP = "wall_cap"
    #: The dispatch ran past ``wall_seconds`` counting the lookups the engine served for it.
    WALL_CAP_LOOKUPS = "wall_cap_lookups"
    #: The worker exited while a dispatch was running.
    CRASH = "crash"
    #: The worker's answer was forged, desynchronized or out of sequence, or its length header
    #: was over the frame cap.
    INVALID_FRAME = "invalid_frame"
    #: The engine itself failed while serving a brokered lookup (``mode=isolated``).
    LOOKUP_FAULT = "lookup_fault"
    #: The reply to a brokered lookup could not be written to the worker.
    LOOKUP_REPLY_WRITE = "lookup_reply_write"
    #: A frame no request asked for was waiting before a dispatch.
    UNSOLICITED_BEFORE = "unsolicited_before"
    #: A frame no request asked for was waiting after a dispatch's answer.
    UNSOLICITED_AFTER = "unsolicited_after"
    #: The worker closed its response pipe and was still running: EOF on fd 1 says every holder
    #: closed it, not that the worker exited (see :func:`_eof_cause_within`).
    STDOUT_CLOSED = "stdout_closed"
    #: The session was closed with a live worker, at engine stop or when a reload replaced it. An
    #: orderly stop, not a fault, so it logs at INFO rather than WARNING.
    SHUTDOWN = "shutdown"


#: The kill causes that write no WARNING of their own, because the runner already alerts on them.
_RUNNER_ALERTED: Final = frozenset({KillCause.GRAPH_MISMATCH})

#: A kill's line, and the line for a cause in :data:`_SELF_EXITS`.
_KILL_LINE: Final = "inbound %r: sandbox worker killed during %s (cause=%s)"
_SELF_EXIT_LINE: Final = "inbound %r: sandbox worker exited during %s (cause=%s)"
#: The causes recorded only once the worker is seen to have exited, so its WARNING says it exited
#: rather than that the engine killed it. The exit may still be a signal from outside the engine,
#: such as the kernel's OOM killer. A crash or a boot exit is recorded only when the worker exits
#: within the EOF grace (see :func:`_eof_cause_within`).
_SELF_EXITS: Final = frozenset({KillCause.BOOT_EXIT, KillCause.EXITED_AFTER_BOOT, KillCause.CRASH})

#: The cause of an unsolicited frame, by when it was found.
_UNSOLICITED: Final = {
    "before": KillCause.UNSOLICITED_BEFORE,
    "after": KillCause.UNSOLICITED_AFTER,
}


@dataclass(frozen=True)
class SandboxPolicy:
    """Resolved ``[sandbox]`` policy. Pure data so the caps travel to the worker.

    ``mode`` carries **no default here on purpose.** The one default lives in
    :class:`~messagefoundry.config.settings.SandboxSettings` (``"off"``); a second one on this
    dataclass would be free to contradict it silently. Every construction site already passes
    ``mode=`` explicitly.

    ``mode=off`` (the shipped default) is the zero-overhead, byte-identical parity mode.
    ``wall_seconds`` is the
    **authoritative** cap on every platform — the parent kills a worker that overruns it (so a
    pathological busy-loop Router/Handler can never wedge intake), and it is enforced **only** in
    a worker mode (``subprocess``, ``isolated``): the in-process path has no timeout at all. There is no ``RLIMIT_CPU``, so
    CPU that admin code spends outside a call has no bound (ADR 0087, amendment of 2026-10-07).
    ``mem_mb`` adds a POSIX memory backstop *inside* the child where the ``resource`` module exists
    (a no-op on Windows). On Linux it is headroom above the loaded graph: ``RLIMIT_DATA`` at the
    worker's ``VmData`` once ``load_snapshot`` has run, plus ``mem_mb``. Elsewhere on POSIX it is an
    absolute ``RLIMIT_AS`` cap. A call that hits it is reported as the memory cap, and its worker is
    recycled (ADR 0087, amendment of 2026-10-11). ``startup_seconds`` bounds the one-time child
    bootstrap (config load)."""

    mode: SandboxMode
    wall_seconds: float = 5.0
    mem_mb: int | None = 512
    startup_seconds: float = 30.0
    forbidden_modules: tuple[str, ...] = DEFAULT_FORBIDDEN_MODULES
    #: ``[sandbox].pass_environment``: the extra variable NAMES the worker is given. Settings load
    #: refuses the engine's own; this dataclass carries what it let through.
    pass_environment: tuple[str, ...] = ()
    #: ``[egress].allowed_db`` and ``[egress].allowed_http``, read only by the parent's lookup broker
    #: at ``mode=isolated`` (ADR 0147), which refuses a lookup while its list is empty
    #: (:meth:`SandboxSession._lookup_refusal`). The hosts themselves are checked where the in-process
    #: path checks them, when the lookup executors are built. Empty by default, so a policy built
    #: without them brokers nothing. Never sent to the worker.
    lookup_allowed_db: tuple[str, ...] = ()
    lookup_allowed_http: tuple[str, ...] = ()


def policy_from_settings(settings: SandboxSettings, egress: EgressSettings) -> SandboxPolicy:
    """The :class:`SandboxPolicy` the engine renders from ``[sandbox]`` and ``[egress]``.

    ``SandboxMode(settings.mode)`` raises ``ValueError`` on a mode it does not know, so a value
    that reached this point without the settings model's own check still refuses to start rather
    than being read as some other mode."""
    return SandboxPolicy(
        mode=SandboxMode(settings.mode),
        wall_seconds=settings.wall_seconds,
        mem_mb=settings.mem_mb,
        startup_seconds=settings.startup_seconds,
        pass_environment=settings.pass_environment,
        lookup_allowed_db=tuple(egress.allowed_db),
        lookup_allowed_http=tuple(egress.allowed_http),
    )


def graph_shape(registry: Any) -> GraphShape:
    """The :class:`GraphShape` of a loaded :class:`~messagefoundry.config.wiring.Registry`."""
    return GraphShape(
        bindings={name: connection.router for name, connection in registry.inbound.items()},
        inbound=registry.inbound_names(),
        routers=frozenset(registry.routers),
        handlers=frozenset(registry.handlers),
        accepts=frozenset(registry.handler_accepts),
        outbound=frozenset(registry.outbound),
        code_digest=registry.code_digest,
    )


#: How a refusal names a difference in the config modules' bytes alone.
_CONTENT_DIFFERS: Final = "config module content"

#: How a refusal names an engine graph that carries no config-module digest (BACKLOG #5334).
_ENGINE_UNDIGESTED: Final = (
    "the engine's graph was not loaded from a config directory (it has no digest to compare the "
    "worker's with)"
)

#: The remedy for :data:`_ENGINE_UNDIGESTED`, given at start and by a worker's refusal alike.
_UNDIGESTED_REMEDY: Final = (
    "Serve a graph loaded from the config directory, whose module digest a worker can be held to."
)


def undigested_graph_refusal(mode: SandboxMode) -> str:
    """The refusal for a worker mode serving a graph with no ``code_digest`` (BACKLOG #5334), in
    the cause-and-remedy words a worker's own refusal uses. The runner raises it when it is made,
    before a listener binds, so a misconfiguration fails at start rather than once per message
    after the ACK; :func:`graph_differences` keeps the same refusal as the backstop."""
    return f"[sandbox].mode={mode.value} cannot start: {_ENGINE_UNDIGESTED}. {_UNDIGESTED_REMEDY}"


#: The accessor each lookup kind names, for the broker's refusals and log lines.
_LOOKUP_FN: Final = {codec.LOOKUP_DB: "db_lookup", codec.LOOKUP_FHIR: "fhir_lookup"}

#: Longest error text the broker sends back to a worker. A lookup error can quote the connection
#: name the worker sent, and the worker chooses its length.
_LOOKUP_ERROR_CAP: Final = 2048


def _shown_name(name: str) -> str:
    """A connection name a worker sent, scrubbed and cut, for a refusal or a log line."""
    return scrub_control_chars(name)[:80]


def _bounded(text: str) -> str:
    return text if len(text) <= _LOOKUP_ERROR_CAP else text[:_LOOKUP_ERROR_CAP] + " [cut]"


#: How many names a refusal lists per side of one part of the graph.
_NAMES_SHOWN: Final = 3


def _shown(names: set[str] | frozenset[str]) -> str:
    """Up to :data:`_NAMES_SHOWN` names for an error text. Half of them come from the worker, so
    each is scrubbed and cut before it reaches a log line."""
    listed = [_shown_name(name) for name in sorted(names)[:_NAMES_SHOWN]]
    more = len(names) - len(listed)
    return ", ".join(listed) + (f" and {more} more" if more > 0 else "")


def graph_differences(engine: GraphShape, worker: GraphShape) -> list[str]:
    """How a worker's graph differs from the engine's, one entry per part that differs, in words
    an operator reads: the part, then the names only one side has.

    ``bindings`` is compared over the inbounds the ENGINE holds. An engine shard holds only its
    own, while its worker loads the whole config, so the worker's other bindings are not a
    difference. An engine graph with no ``code_digest`` is itself a difference (BACKLOG #5334): a
    load always records one, and a graph built in code cannot vouch for the worker's code. The runner
    refuses such a graph at start (:func:`undigested_graph_refusal`), so this is the backstop for a
    graph swapped in after it. Otherwise
    ``code_digest`` is compared: a config module whose
    bytes differ from the ones the engine loaded differs there even when every name is the same
    (vault BACKLOG #2724; since #2596 a worker runs the engine's snapshot, so this is a backstop). A worker of the same build with no digest could not read its own
    modules, so that is a difference too, never a pass."""
    found: list[str] = []
    sets = {
        "inbound connections": (engine.inbound, worker.inbound),
        "routers": (engine.routers, worker.routers),
        "handlers": (engine.handlers, worker.handlers),
        "accepts= predicates": (engine.accepts, worker.accepts),
        "outbound connections": (engine.outbound, worker.outbound),
    }
    for part, (ours, theirs) in sets.items():
        sides = [
            f"{side}: {_shown(names)}"
            for side, names in (("engine only", ours - theirs), ("worker only", theirs - ours))
            if names
        ]
        if sides:
            found.append(f"{part} ({'; '.join(sides)})")
    rebound = {
        name for name, router in engine.bindings.items() if worker.bindings.get(name) != router
    }
    if rebound:
        found.append(f"router bindings (of inbound: {_shown(rebound)})")
    # Plain comparison: both are public digests of the config's bytes, so there is nothing to time,
    # and the constant-time helper would add a crypto operation to this module's inventory.
    if engine.code_digest is None:
        # FAIL CLOSED (BACKLOG #5334). A load always records a digest, so an engine graph with
        # none was built in code, or by a path that lost it, and nothing can say the worker runs
        # the code it runs. Refused rather than given a digest read now from disk, which would
        # describe the directory, not the functions the engine holds.
        found.append(_ENGINE_UNDIGESTED)
    elif worker.code_digest != engine.code_digest:
        # The worker's digest is checked as hex by the codec, so it needs no scrub here.
        worker_side = (
            worker.code_digest[:12] if worker.code_digest else "none: it could not read them"
        )
        found.append(
            f"{_CONTENT_DIFFERS} (the engine loaded {engine.code_digest[:12]}, the worker loaded "
            f"{worker_side})"
        )
    return found


# --- length-prefixed framing over the worker pipe ----------------------------
# The OUTER frame only. The body's schema (and every type that may cross) lives in _sandbox_codec.

_LEN = struct.Struct(">I")
#: 64 MiB ceiling — a hostile frame length can't force a huge alloc. Sourced from the codec so the
#: outer framing and the body decoder's own header bound are the SAME number by construction.
_MAX_FRAME: Final = codec.MAX_FRAME


class _Eof:
    """The dead-peer sentinel the reader thread enqueues on EOF.

    A parent-PRIVATE singleton with **no wire representation**: the old ``{"__eof__": True}`` frame was
    structurally indistinguishable from one the child could forge, handing a compromised worker a free
    kill-and-respawn lever (which also reset its own state)."""

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return "<sandbox EOF>"


_EOF: Final = _Eof()


class _Oversize:
    """The sentinel the reader thread enqueues for a length header over the frame cap.

    Like :data:`_EOF`, parent-private with no wire form, and the reader stops after it. Unlike
    :data:`_EOF` it is not a dead peer: only a writer on fd 1 can produce the header, so the worker
    may still be alive: a dispatch kills it as an invalid frame, a boot as a rejected boot reply,
    and one queued between dispatches as an unsolicited write (vault BACKLOG #3135)."""

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return "<sandbox oversize frame>"


_OVERSIZE: Final = _Oversize()
_OVERSIZE_TEXT: Final = "its length is over the frame cap"


# --- child stderr relay (BACKLOG #343, ADR 0176) ------------------------------

#: One ``read(2)``. The child is spawned with ``bufsize=0``, so ``proc.stderr`` is RAW: this is the
#: syscall size, not a buffer fill, and a short read is normal. Sized well above the line cap so a
#: flooding child costs syscalls proportional to volume, not to line count.
_STDERR_READ: Final = 65536

#: Longest run held while waiting for a newline. A MEMORY bound on the parent, never a redaction: a
#: Handler can write megabytes with no terminator, and an unbounded carry lets the child size the
#: parent's heap. Reaching it splits one write across several DEBUG records and DISCARDS NOTHING --
#: which is exactly what distinguishes it from the per-line byte cap ADR 0176 rejected. That cap was
#: rejected for a reason specific to this payload: truncating an HL7 v2 message to its first N bytes
#: keeps MSH and PID -- the header and the patient identifiers -- and discards the clinically bulky
#: remainder, so it preserves precisely the most identifying part of the record. It is the worst
#: available redaction for this format, not merely a weak one.
_STDERR_LINE_CAP: Final = 8192

#: Floor between two stderr notice records for one worker generation. The notice is what an operator
#: at INFO gets INSTEAD of content, so it must not become the flood it reports. Lines inside a window
#: are COUNTED and carried by the next notice, so nothing is dropped silently.
_STDERR_NOTICE_SECONDS: Final = 60.0

#: How long :meth:`SandboxSession.close` waits for each drain thread. Bounded on purpose: a surviving
#: grandchild can hold the pipes open indefinitely, and this runs under the session lock.
_STDERR_JOIN_SECONDS: Final = 1.0

#: How long a reap waits for the killed worker to exit before it logs that it has not.
_REAP_WAIT_SECONDS: Final = 5.0


def _close_quietly(stream: Any) -> None:
    """Close a pipe end this side owns and no longer uses. A failed close changes nothing for the
    worker, so it is logged at DEBUG, by exception type only."""
    try:
        stream.close()
    except OSError as exc:
        log.debug("could not close a sandbox worker pipe (%s)", type(exc).__name__)


class _StderrRelay:
    """One worker GENERATION's stderr, turned into log records (BACKLOG #343, ADR 0176).

    Content at DEBUG and only DEBUG; at INFO and above an attributed, rate-limited notice carrying
    identity and a COUNT and no content. CLAUDE.md section 9 holds here **by construction** rather than
    by operator discipline: there is no call site at which child stderr content becomes a record above
    DEBUG, so no configuration, verbosity setting or error path can put a printed message body on a
    default-level log. The rejected per-line byte cap is recorded on :data:`_STDERR_LINE_CAP`.

    One instance per spawn, reachable only through its own daemon thread. A relay whose child was killed
    can still be draining that child's buffered output while the next generation runs, so every counter
    lives here rather than on the session: a respawn replaces the session's thread list and the stale
    relay goes with it, unable to write into the live generation's state -- the same stale-generation
    isolation the fresh :class:`queue.Queue` gives the frame reader. The notice budget therefore resets
    on respawn; accepted, because a respawn costs a full ``load_snapshot()``.

    PHI redaction is deliberately NOT re-implemented here. It is a property of the engine's log
    HANDLERS (:func:`~messagefoundry.logging_setup._install_phi_filters`), which this parent-side call
    site rides exactly like any other engine log record; a second call site would be the drift SDS-3.5
    warns about. Control-character scrubbing IS applied here, because "one child write is one log
    record" is this class's own framing contract and must not depend on how the host process configured
    logging (an embedded runner may carry plain handlers). The honest residual: in a host that never
    called ``configure_logging``, relayed DEBUG content reaches that host's handlers unredacted --
    exactly as any engine log line does, not a new exclusion. Identity is ``(inbound, pid,
    generation)``: pid alone is not unique, because an OS recycles pids and the whole design turns on a
    stale generation's relay coexisting with the live one."""

    __slots__ = ("_inbound", "_pid", "_gen", "_buf", "_pending", "_total", "_last_notice")

    def __init__(self, inbound: str, pid: int, generation: int) -> None:
        self._inbound = inbound
        self._pid = pid
        self._gen = generation
        self._buf = bytearray()
        self._pending = 0
        self._total = 0
        self._last_notice: float | None = None

    def run(self, stream: IO[bytes]) -> None:
        """Drain ``stream`` to EOF on a daemon thread. Never raises: an escaping exception would end
        the drain, and a pipe nobody drains blocks the child once the OS buffer fills."""
        try:
            while True:
                chunk = stream.read(_STDERR_READ)
                if not chunk:
                    break
                self.feed(chunk)
        except OSError:
            pass  # the pipe died with the worker; the kill path reports that, this thread does not
        finally:
            try:
                self.close()
            finally:
                # This thread is the stream's only reader, so it closes it once the drain ends,
                # rather than leave the descriptor to the collector (BACKLOG #6831).
                _close_quietly(stream)

    def feed(self, chunk: bytes) -> None:
        """Accumulate ``chunk`` and emit every complete line (or cap-length run) it completes."""
        self._buf.extend(chunk)
        while True:
            newline = self._buf.find(b"\n")
            # ``<=``, not ``<``: a terminator landing exactly ON the bound is a complete line of cap
            # length, not an over-length run. Splitting there instead would consume the bytes and leave
            # the newline to open the next pass, emitting a spurious empty record.
            if 0 <= newline <= _STDERR_LINE_CAP:
                line = bytes(self._buf[:newline])
                del self._buf[: newline + 1]
            elif len(self._buf) >= _STDERR_LINE_CAP:
                # No terminator within the bound: split rather than hold. Splitting mid-character is
                # why the decode below is `errors="replace"` and not strict.
                line = bytes(self._buf[:_STDERR_LINE_CAP])
                del self._buf[:_STDERR_LINE_CAP]
            else:
                return
            self._line(line)

    def close(self) -> None:
        """Flush a trailing unterminated write and force a final notice, so a child that exits
        mid-line is still both relayed and counted."""
        if self._buf:
            line = bytes(self._buf)
            self._buf.clear()
            self._line(line)
        self._notice(force=True)

    def _line(self, line: bytes) -> None:
        self._pending += 1
        self._total += 1
        self._notice(force=False)
        if not log.isEnabledFor(logging.DEBUG):
            # Section 9 rests on TWO independent facts, and this guard is only the second of them.
            # First: the sole call site carrying content is the ``log.debug`` below, so raising the
            # service level is the only way content becomes a record at all. Second: this guard, which
            # means the bytes never even become a `str` below DEBUG -- so the property survives an edit
            # that raises that call site, and no decode/scrub cost is paid on a flooding child. Both
            # were measured: breaking either alone still keeps a printed body off an INFO log.
            return
        # `errors="replace"`, never strict: a decode raise here would kill the drain and re-create the
        # deadlock this thread exists to prevent. Never latin-1 either -- it corrupts on NUL (CLAUDE.md
        # section 8).
        text = scrub_control_chars(line.removesuffix(b"\r").decode("utf-8", "replace"))
        log.debug(
            "sandbox stderr [%s pid %d gen %d]: %s", self._inbound, self._pid, self._gen, text
        )

    def _notice(self, *, force: bool) -> None:
        """Report THAT the child wrote to stderr -- identity and counts, never content.

        WARNING, not INFO: an operator running ``[logging].level = WARNING`` would never see an INFO
        notice, and a printing Handler would be completely invisible -- the accept-and-drop shape the
        count-and-log invariant forbids, reintroduced by the fix for it. Cry-wolf is answered by the
        throttle instead: one record per generation at first output, then at most one per window, and
        worker spawns are per-inbound-per-reload rather than per-message."""
        if self._pending == 0:
            return
        now = time.monotonic()
        throttled = (
            self._last_notice is not None and now - self._last_notice < _STDERR_NOTICE_SECONDS
        )
        if not force and throttled:
            return
        lines, self._pending = self._pending, 0
        self._last_notice = now
        log.warning(
            "sandbox worker wrote to stderr [%s pid %d gen %d]: %d line(s) since the last notice, "
            "%d total for this worker; content is relayed at DEBUG only (ADR 0176)",
            self._inbound,
            self._pid,
            self._gen,
            lines,
            self._total,
        )


#: How long a worker whose response pipe reached EOF gets to exit before it counts as still running.
#: A BUDGET per dispatch, shared by every EOF the dispatch meets, not a wait per EOF: the wait runs
#: under the session lock, and a dispatch can meet several EOFs (see
#: :data:`_LIVE_WORKER_EOF_RESPAWNS`). Once it is spent, a worker not already exited counts as
#: still running, but for :data:`_EOF_EXIT_FLOOR_SECONDS`.
_EOF_EXIT_GRACE_SECONDS: Final = 0.5
_EOF_EXIT_POLL_SECONDS: Final = 0.02
#: The wait every EOF gets even once the budget is spent: a dying worker closes its fds before it
#: is a zombie, so a lone instant check can land in that tail and read a crash as a closed pipe. A
#: dispatch meets at most a handful of EOFs, so its total wait stays bounded.
_EOF_EXIT_FLOOR_SECONDS: Final = 0.1

#: How many counted replacements a dispatch may make before its request is written; one more fails
#: the call. Not every replacement counts: at least a stray-frame retry and a kept worker the
#: first check finds exited do not, so a dispatch can boot more workers than this. The bound is
#: per dispatch, shared by both of its
#: :meth:`SandboxSession._live_worker` calls, so the call before the write does not restart it.
_LIVE_WORKER_EOF_RESPAWNS: Final = 2


def _has_exited(proc: subprocess.Popen[bytes]) -> bool:
    """Whether ``proc`` has exited, WITHOUT reaping it on POSIX.

    ``Popen.poll`` and ``wait`` reap an exited child. :func:`_reap_process_tree` would then take
    its already-reaped path, :func:`proctree.kill_reaped_leader_group`. That still reaches a group
    with a member left, since POSIX does not reuse the pid while the group has one, but once the
    group is empty and the pid reused it signals nothing and writes a WARNING. ``WNOWAIT`` leaves
    the zombie in place, holding the pid, so the reap takes the ordinary path,
    :func:`proctree.kill_process_group`, which reads the zombie's group by its pid. Linux allows
    that read; whether every other POSIX kernel does is not measured here. Windows has no such
    state to lose."""
    if sys.platform == "win32":
        return proc.poll() is not None
    return _posix_child_state(proc) != "running"


def _posix_child_state(proc: subprocess.Popen[bytes]) -> Literal["running", "zombie", "reaped"]:
    """``proc``'s state on POSIX, read with ``WNOWAIT`` so a zombie stays in place: ``running``,
    ``zombie`` (exited, and nobody has reaped it), or ``reaped``. A reap through ``Popen`` sets
    ``returncode``. A reap by anything else makes ``waitid`` raise ``ChildProcessError`` only while
    the pid names no child of this engine. Once such a reap is done and the worker's group and
    session have no member left, the pid is free, and the kernel may give it to a later child of
    this engine. At least a targeted ``waitpid`` on the worker's pid, any wait for any child
    (``os.wait``, ``waitpid(-1)``), and an ignored ``SIGCHLD`` are such reaps. The engine makes
    none of them on its own; code loaded into its process could, and once one misread has
    happened, the wait in :meth:`SandboxSession._reap` below is one too. ``waitid`` then reads that
    later child, and this returns its state as the worker's, ``running`` or ``zombie``.

    Every caller then takes that child for the worker. :func:`_reap_process_tree` signals it: its
    whole process group when it leads one, which another sandbox worker does, so the reap can kill
    another worker's group; otherwise the single-process fallback signals that one process, or
    reaps it if it has exited. :meth:`SandboxSession._reap` then waits on the pid and so can reap
    that child, taking its exit status from its own session. While that child is running,
    :func:`_has_exited`'s callers read a live worker where there is none, so at least a kill can
    be recorded under the wrong cause, or a shutdown kill recorded where only a reap was due."""
    if sys.platform == "win32":  # pragma: no cover - every caller returns first there
        raise AssertionError("_posix_child_state is POSIX only")
    if proc.returncode is not None:
        return "reaped"
    try:
        exited = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return "reaped"  # by something other than Popen
    return "running" if exited is None else "zombie"


def _eof_cause_within(
    proc: subprocess.Popen[bytes], exited: KillCause | None, grace: float
) -> KillCause | None:
    """The cause for a worker whose response pipe reached EOF: ``exited`` if it exits within
    ``grace`` seconds, else :attr:`KillCause.STDOUT_CLOSED`.

    EOF says every holder of fd 1 closed it, which a crash does and a running worker that closed
    its own fd 1 also does. Only the exit tells the two apart, and a crashing worker's exit may
    trail its pipe's close by a moment, hence the grace (vault BACKLOG #3135). The check never
    reaps the worker (see :func:`_has_exited`)."""
    deadline = time.monotonic() + grace
    while not _has_exited(proc):
        if time.monotonic() >= deadline:
            return KillCause.STDOUT_CLOSED
        time.sleep(_EOF_EXIT_POLL_SECONDS)
    return exited


def _unsolicited_error(when: str) -> SandboxError:
    return SandboxError(
        f"sandbox worker wrote an unsolicited response frame {when} a dispatch — "
        "the pipe is not trustworthy"
    )


def _write_frame(stream: Any, body: bytes) -> None:
    """Write one length-prefixed frame body. Raises on an over-cap frame (fail-closed) or a broken
    pipe; the caller maps either to :class:`SandboxError`."""
    if len(body) > _MAX_FRAME:
        raise SandboxError(f"sandbox frame too large: {len(body)} bytes")
    _write_all(stream, _LEN.pack(len(body)))
    _write_all(stream, body)
    stream.flush()


def _write_all(stream: Any, data: bytes) -> None:
    """Write every byte of ``data``. The parent's end of the worker pipe is unbuffered
    (``bufsize=0``), and a raw ``write`` may return a short count, as a large one interrupted by a
    signal can; dropping the remainder would hand the worker a torn frame."""
    view = memoryview(data)
    while view:
        written = stream.write(view)
        if not written:  # None is a non-blocking raw stream with no room; the pipes here block
            raise OSError("sandbox pipe accepted no bytes")
        view = view[written:]


def _read_exact(stream: Any, n: int) -> bytes | None:
    """Read exactly ``n`` bytes, or ``None`` on EOF (a closed/crashed peer)."""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_frame_bytes(stream: Any) -> bytes | None:
    """Read one length-prefixed frame **body**, or ``None`` on EOF / a dead peer. The child's
    reader; the parent's reader thread runs :func:`_read_frame_or_oversize` instead.

    Deliberately does **no** decoding, and neither does that one: the parent's reader thread's
    ``except`` catches only ``OSError`` — a rejection raised there would kill the reader silently and
    the dispatch would HANG to the wall cap instead of failing closed. Decoding happens on the
    dispatch thread, inside its existing ``try``."""
    body = _read_frame_or_oversize(stream)
    # A corrupt or hostile length reads as a dead peer here.
    return None if isinstance(body, _Oversize) else body


def _read_frame_or_oversize(stream: Any) -> bytes | _Oversize | None:
    """:func:`_read_frame_bytes`, but a length header over the cap returns :data:`_OVERSIZE`
    rather than ``None``, so the parent's reader can tell it from a closed pipe."""
    header = _read_exact(stream, _LEN.size)
    if header is None:
        return None
    (length,) = _LEN.unpack(header)
    if length > _MAX_FRAME:
        return _OVERSIZE
    return _read_exact(stream, length)


# --- process-tree reaping (Windows job object / POSIX process group) ----------
# A sandboxed Handler can spawn a grandchild that inherits fd 1 (the response pipe). Killing only the
# immediate worker would leave that grandchild alive, still holding the pipe and lingering as an
# orphan for the engine's lifetime. So the worker is spawned as its own process-group leader (POSIX)
# or assigned to a kill-on-close job object (Windows), and :meth:`SandboxSession._kill` reaps the
# whole tree. This is best-effort process hygiene, NOT the trust control — ADR 0087's codec, the
# per-dispatch ``secrets`` id, and the unsolicited-frame check are what keep a stray grandchild frame
# harmless — so a setup failure degrades to a single-process kill (logged) rather than wedging a feed.
# The job and group mechanics live in :mod:`messagefoundry.proctree`, shared with the DR takeover
# hook.


def _kill_single(proc: subprocess.Popen[bytes]) -> None:
    """Best-effort single-process kill (the reap fallback when no job/group is available)."""
    try:  # noqa: SIM105
        proc.kill()
    except OSError:
        pass


def _assign_kill_on_close_job(proc: subprocess.Popen[bytes]) -> int | None:
    """Assign ``proc`` to a fresh Windows job object whose whole tree dies when the job is terminated
    or its last handle closes; return the job handle (an int) to hold open for the worker's lifetime.

    Returns ``None`` off Windows or on ANY failure — the caller then degrades to a single-process
    kill and a lingering grandchild is a hygiene residual, not a trust hole (ADR 0087)."""
    if sys.platform != "win32":
        return None
    # `proc._handle` is the CreateProcess handle (full access); race-free vs PID reuse, unlike a
    # re-OpenProcess by pid. It is a private CPython attr not in typeshed, hence the ignore.
    handle = int(proc._handle)  # type: ignore[attr-defined,unused-ignore]
    return proctree.kill_on_close_job(handle, who="sandbox")


def _reap_process_tree(proc: subprocess.Popen[bytes], job: int | None, inbound: str) -> None:
    """Kill the worker AND every process it spawned, as far as can be done safely.

    Windows: terminate the kill-on-close job the worker was assigned to (falling back to a
    single-process kill when none was assigned). POSIX: ``SIGKILL`` the worker's own process group,
    which ``start_new_session=True`` made it the leader of. The first try is guarded on
    ``pgid == proc.pid`` so it signals only the group ``proc.pid`` leads and never the caller's
    (e.g. the engine/pytest group). That is the worker's own group unless the pid was freed by a
    reap elsewhere and reused, which :func:`_posix_child_state` describes. The two paragraphs below
    say when group ``proc.pid`` is signalled through the reuse-safe path instead, without that
    guard; that path never signals the caller's group either.

    A POSIX worker that :func:`_posix_child_state` reads as already reaped is the exception (vault
    BACKLOG #3135): its group is signalled only through :func:`proctree.kill_reaped_leader_group`,
    which sends nothing when the pid may name another process now or the signal fails. Then a
    WARNING names ``inbound``, and a process the worker started may survive. When the signal
    failed, :mod:`messagefoundry.proctree` has already written its own line, which names the group
    but not the inbound.

    A worker read as running or a zombie whose group the guarded kill sends nothing to, and does
    not find empty, takes the same reuse-safe signal next (vault BACKLOG #5314). The guarded kill
    reads the group by the pid, which fails once no live process has it: the worker was reaped
    after the state check, or is a zombie whose group the kernel will not read. A single-process
    kill would then reach nothing and leave every process the worker started running. The
    reuse-safe signal reaches the group only when the kernel refuses its read of the pid with
    ``ESRCH``. A kernel that refuses a zombie's group read with another error, such as ``EPERM``,
    refuses that read too, so the reuse-safe signal sends nothing and the group is not reached.
    That signal's own guard is a liveness read of the pid, not of its group, so it carries the same
    pid-reuse gap :func:`proctree.kill_reaped_leader_group` states, now for a reap in the moment
    after the state check too; a group the guarded kill found empty never takes it. Only when that
    signal also sends nothing and members may remain is a single-process kill tried, under a
    WARNING naming ``inbound``. It signals a worker still running and only reaps a zombie. For a
    worker already reaped it does nothing, unless the pid was given to another child of this
    engine in the meantime, which it then signals, or reaps if that child has exited: the limit
    :func:`_posix_child_state` states. The worker leads its own session, so it cannot leave its
    group; a live pid that leads no group here is such a reused pid.
    ``_kill_single`` swallows a failed signal, so the WARNING says the kill is tried, not done."""
    if sys.platform == "win32":
        if job is not None:
            proctree.terminate_job(job)
        else:
            _kill_single(proc)
        return
    # A running or zombie child's pid cannot have been given to another process, so both take the
    # guarded kill. A worker already reaped, by ``Popen``, by something else, or by the kernel under
    # ``SIGCHLD`` set to ``SIG_IGN``, skips it and takes only the reuse-safe signal below. That is
    # as far as the state check can tell; its pid-reuse limit is in :func:`_posix_child_state`.
    reaped = _posix_child_state(proc) == "reaped"
    if not reaped and proctree.kill_process_group(proc.pid) is not proctree.GroupKill.NOT_SENT:
        return  # signalled, or the group is empty: the reuse-safe signal's pid-reuse gap stays shut
    if proctree.kill_reaped_leader_group(proc.pid) is not None:
        return  # signalled, or the group is empty and nothing is left to kill
    if reaped:
        log.warning(
            "inbound %r: sandbox worker pid %d was already reaped and its process group could "
            "not be signalled safely, so a process the worker started may survive",
            inbound,
            proc.pid,
        )
        return
    log.warning(
        "inbound %r: the process group of sandbox worker pid %d could not be signalled, so only a "
        "kill of the worker itself is tried, and a process the worker started may survive",
        inbound,
        proc.pid,
    )
    _kill_single(proc)


# --- the persistent worker session (parent side) -----------------------------


class SandboxSessionClosed(SandboxError):
    """A dispatch reached a session that was already closed, so that dispatch did not run.

    It says nothing about the message: the engine closes a session when a reload replaces its worker,
    and a router or transform worker may have resolved that session just before. An earlier dispatch
    on the same session may have run (``route_only`` runs the Router, then each ``accepts=``
    predicate), which is safe to repeat because Routers are pure. The runner retries on a fresh
    session or re-pends the row, and never hands it to the ``[delivery] internal_error`` policy as
    a Router or Handler fault (vault BACKLOG #2772)."""


class SandboxWorkerRefused(SandboxError):
    """A worker was refused because the graph it loaded differs from the one the engine serves.

    ``first`` is True only on the spawn that compared the two graphs. A later dispatch for the same
    engine graph is refused from the session's cached refusal with ``first`` False, so the runner
    raises its ``sandbox_worker_refused`` alert once per refusal, not once per message (vault
    BACKLOG #2724, owner ruling 2026-10-16). ``content_only`` is True when the config modules'
    bytes are the only difference: the worker ran other bytes than the engine loaded, which a
    session sent the engine's snapshot cannot do (vault BACKLOG #2596). ``graph`` is
    the engine graph object the worker was compared with, a cached refusal's included (BACKLOG
    #6830: a hit matches by value), so the runner can tell a refusal against a
    graph it no longer serves. The defaults exist only so that a copy or an unpickle, which
    passes the message alone, still builds."""

    def __init__(
        self,
        message: str,
        *,
        first: bool = False,
        content_only: bool = False,
        graph: GraphShape | None = None,
    ) -> None:
        super().__init__(message)
        self.first = first
        self.content_only = content_only
        self.graph = graph


class SandboxSession:
    """A persistent per-inbound sandbox worker (the parent-side handle).

    One session owns at most one live child process. Calls are **serialized** (a persistent worker
    handles one request at a time), which matches the per-inbound router/transform worker cadence.
    The child is spawned lazily on first dispatch and **re-spawned** transparently if it has died.
    ``mode=off`` sessions never spawn anything — :meth:`dispatch` isn't called on them (the caller
    branches on :attr:`mode`)."""

    def __init__(
        self,
        policy: SandboxPolicy,
        *,
        inbound: str,
        config_dir: str | Path,
        env: str | None,
        graph: Callable[[], GraphShape] | None,
        code_sets: Mapping[str, CodeSet] | None = None,
        snapshot: ConfigSnapshot | None = None,
    ) -> None:
        self.policy = policy
        # The config bytes every worker of this session runs: the snapshot the engine's graph was
        # loaded from (vault BACKLOG #2596). Sent in the boot frame, so a worker, a respawned one
        # included, never reads the config directory and runs what the engine loaded, whatever is
        # on disk by then. ``None`` (a caller holding a graph built in code): the session reads
        # ``config_dir`` itself, once, with the load's trust check, at its first spawn, and every
        # later respawn reuses those bytes.
        self._snapshot = snapshot
        # How to read the graph the engine is serving NOW, which a worker's must match before it is
        # brought up. A callable, read at each spawn: a session can outlive a registry swap, and a
        # shape captured when the session was made would then be the wrong one to compare with.
        # Required, with no default, for the reason ``inbound`` is: a default would let a future
        # caller skip the comparison without saying so. ``None`` is an explicit "do not compare",
        # for a caller that holds no engine graph (a test, a benchmark).
        self._graph = graph
        # The last refusal, and the engine graph it was for. A mismatch cannot clear while that
        # graph is being served, so a later spawn for it is refused at once, without paying for an
        # interpreter start and a whole config load per message. The flag is ``content_only``.
        self._refused: tuple[GraphShape, str, bool] | None = None
        # Required, with no default, deliberately: this is what attributes a relayed stderr line to a
        # feed (ADR 0176), and a default would silently reinstate the unattributable relay for every
        # future caller. Parent-side only -- it is not marshalled, on the same rule as ``_env`` below.
        self._inbound = inbound
        self._config_dir = str(Path(config_dir))
        # Kept for the caller's signature (``engine.py`` resolves it into the config source and
        # ``wiring_runner._sandbox_for`` passes it here), but NOT marshalled: the worker loads only
        # the snapshot it is sent, and a dead field on the wire is a field nobody validates.
        self._env = env
        # The ENGINE's live code-set tables, sent once per spawn in the boot frame so the child serves
        # exactly what mode=off would rather than its own re-read of `codesets/` (see
        # codec.enc_code_sets). `None` = the caller published none, so the child keeps its own load.
        self._code_sets = code_sets
        self._proc: subprocess.Popen[bytes] | None = None
        # The Windows kill-on-close job handle the current worker is assigned to (``None`` on POSIX,
        # off Windows, or when the worker has no live job). Always tracks ``self._proc``: set right
        # after spawn, cleared by every ``_kill``. POSIX reaps via the worker's process group instead.
        self._job: int | None = None
        self._responses: queue.Queue[Any] = queue.Queue()
        # The current generation's drain threads (frames on fd 1, stderr on fd 2), joined ONLY on the
        # shutdown path -- see :meth:`close`.
        self._threads: list[threading.Thread] = []
        # Workers whose request pipe a lookup helper its dispatch gave up on still holds; that
        # helper closes it, not :meth:`_reap` (BACKLOG #6831).
        self._stdin_held: set[subprocess.Popen[bytes]] = set()
        # Monotonic per-session worker counter. Part of a relayed line's identity because a pid is NOT
        # a unique generation id: an OS recycles pids (aggressively on Windows), and a stale relay can
        # still be draining a killed child while the next one runs -- two generations' records would
        # then be byte-indistinguishable, which is the attribution defect this change exists to fix.
        self._generation = 0
        self._lock = threading.Lock()
        self._closed = False
        # Why this session last killed its worker, or ``None`` before the first kill, and how many
        # kills it has made per cause (vault BACKLOG #3135). Nothing in the engine reads them yet:
        # a per-lane kill budget would, and it is unbuilt.
        self.last_kill_cause: KillCause | None = None
        self.kill_counts: collections.Counter[KillCause] = collections.Counter()
        # What is left of the current dispatch's EOF grace (see _EOF_EXIT_GRACE_SECONDS); each
        # dispatch refills it.
        self._eof_grace_left = _EOF_EXIT_GRACE_SECONDS
        # Per dispatch, each reset by dispatch: whether it has spent its one retry on a stray frame
        # found before its request, how many workers it has replaced for exiting or closing their
        # pipe before their request, and the generation it started on (see _live_worker).
        self._stray_retried = False
        self._eof_respawns = 0
        self._dispatch_generation = self._generation
        # When the current dispatch's first _live_worker call began the pass that handed out its
        # worker, and when the current worker's frame reader read EOF on its response pipe (empty
        # until it does; a fresh list per spawn, so a stale reader's stamp lands in a list nothing
        # reads). Together they tell the second call whether a kept worker it finds dead died
        # before that pass (see _died_before_first_check).
        self._first_check_at = float("-inf")
        self._eof_at: list[float] = []
        # The [egress] lists whose empty-list refusal this session has logged.
        self._lookup_refusals_logged: set[str] = set()
        # Per (kind, connection), the completion event of the runner call running on it, removed by
        # that call when it returns: see _serve_lookup.
        self._running_lookups: dict[tuple[str, str], threading.Event] = {}
        self._running_lock = threading.Lock()

    @property
    def mode(self) -> SandboxMode:
        return self.policy.mode

    # -- lifecycle ------------------------------------------------------------

    def _spawn(self, phase: str = "spawn") -> None:
        """Launch the child and complete its bootstrap (config load + guard install). Fail-closed.

        ``phase`` is the dispatch phase the spawn serves, named in a kill's WARNING."""
        # A spawn replaces only a worker that is gone. Reaping a live one here would be a kill with
        # no cause and no line, so a second spawn over a running worker is refused instead.
        if self._proc is not None and not _has_exited(self._proc):
            raise SandboxError("sandbox worker is still running: a spawn replaces only a dead one")
        # Reap the prior generation FIRST. A worker that died on its own (the ``_live_worker``
        # respawn path) leaves its kill-on-close job handle in ``self._job``; overwriting it below
        # without reaping would leak the handle and let that dead worker's orphaned grandchild tree
        # survive. A no-op on the first spawn and whenever there is no proc.
        self._reap(self._proc)
        engine_graph = self._graph() if self._graph is not None else None
        # Compared by value: the cache means "the same graph", and a graph callable need not return
        # one object per graph (BACKLOG #6830). A hit only ever refuses, so it cannot let a
        # mismatched worker up. ``graph`` stays the object the worker was compared with.
        if self._refused is not None and self._refused[0] == engine_graph:
            raise SandboxWorkerRefused(
                self._refused[1],
                first=False,
                content_only=self._refused[2],
                graph=self._refused[0],
            )
        # NAMED, not inherited: an allowlist, so the engine's secrets are not in the child's
        # environment (vault BACKLOG #2587). No engine variable crosses. The config-source escape
        # and the enforcement dial that unlocks it (vault BACKLOG #2599) used to, because the child
        # ran ``load_config`` on the directory itself. Since vault BACKLOG #2596 the parent makes
        # that decision when it reads the snapshot, the boot frame carries the bytes it vetted, and
        # the child runs no trust check of its own, so nothing in it reads either. The operator's
        # ``[sandbox].pass_environment`` names cross.
        # At most one glibc malloc arena besides the main one, where the worker's memory cap is
        # RLIMIT_DATA. An arena keeps its peak writable size counted in VmData after its threads
        # exit, so with one per thread, the threads a Handler starts would spend [sandbox].mem_mb
        # for the worker's whole life (vault BACKLOG #3133 part 2). Ignored by other allocators. An
        # operator's own value, named in pass_environment, wins. Passed to the builder rather than
        # set on its result, which the spawn guard trusts only unwritten (vault BACKLOG #2724).
        arena = (
            {"MALLOC_ARENA_MAX": "2"}
            if self.policy.mem_mb is not None and sys.platform.startswith("linux")
            else {}
        )
        # The boot frame and the environment are built BEFORE the child exists, so a snapshot that
        # cannot be read (a session given none reads its directory here), a frame that cannot be
        # encoded or is over the frame cap, or a pass_environment name the builder refuses leaves no
        # live child, job handle or drain thread behind, and is a SandboxError like any other failed
        # spawn.
        try:
            boot = codec.encode_boot(
                snapshot=self._config_snapshot(),
                forbidden=self.policy.forbidden_modules,
                mem_mb=self.policy.mem_mb,
                code_sets=self._code_sets,
                broker=self.policy.mode is SandboxMode.ISOLATED,
            )
            if len(boot) > _MAX_FRAME:
                raise SandboxError(f"sandbox frame too large: {len(boot)} bytes")
            env = worker_environment(extra_names=self.policy.pass_environment, defaults=arena)
        except (OSError, ValueError, SandboxError) as exc:  # WiringError is a ValueError
            raise SandboxError(f"failed to bootstrap sandbox worker: {exc}") from exc
        # A fresh response queue per spawn so a prior (killed) worker's trailing EOF can't leak into
        # this generation's reads.
        self._responses = queue.Queue()
        self._eof_at = []
        self._generation += 1
        # Fixed argv (this interpreter + our own worker module), no shell, no
        # untrusted input in the command line — so B603 does not apply. ``start_new_session`` puts the
        # worker in its own POSIX process group so ``_kill`` can ``killpg`` its whole tree; it is a
        # POSIX-only ``setsid`` (False on Windows, where a job object does the reaping instead).
        proc = subprocess.Popen(  # nosec B603
            python_child_argv(WORKER_MODULE),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            # CAPTURED, not inherited (BACKLOG #343, ADR 0176): with ``stderr=None`` the child's stderr
            # WAS the engine's, so admin-authored Handler code wrote unframed, unattributed bytes --
            # including whole message bodies -- straight into the operator's log of record.
            stderr=subprocess.PIPE,
            bufsize=0,
            close_fds=True,
            start_new_session=sys.platform != "win32",
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        # BOTH drains start before anything that can raise between here and the boot frame write. For
        # fd 1 that ordering is pre-existing; for fd 2 it is a REQUIREMENT this change creates. A PIPE
        # nobody drains blocks its writer once the fixed OS buffer fills (tens of KiB), and the boot frame
        # below triggers ``load_snapshot()`` -- top-level admin config, the earliest untrusted code and
        # the first thing that can print. Undrained, every spawn would hang to ``startup_seconds`` and
        # report a startup timeout naming the wrong cause. Starting them before the job assignment also
        # closes the window in which that assignment raising would leave a live child with an undrained
        # pipe and no reaper. Per-generation state travels as THREAD ARGUMENTS, never off ``self``, so
        # a stale generation's drain cannot write into the live one's counters.
        gen = self._generation
        relay = _StderrRelay(self._inbound, proc.pid, gen)
        self._threads = [
            threading.Thread(
                target=self._reader_loop,
                args=(proc.stdout, self._responses, self._eof_at),
                name=f"mf-sandbox-frames-{self._inbound}-{gen}",
                daemon=True,
            ),
            threading.Thread(
                target=relay.run,
                args=(proc.stderr,),
                name=f"mf-sandbox-stderr-{self._inbound}-{gen}",
                daemon=True,
            ),
        ]
        for thread in self._threads:
            thread.start()
        # Assign the Windows kill-on-close job BEFORE the boot frame. The boot frame triggers
        # ``load_snapshot()``, which runs top-level admin config — the earliest untrusted code and the
        # first chance to spawn a grandchild. Until then the worker runs only its own code: it moves
        # the request pipe off fd 0 (_detach_request_pipe, which starts no process) and parks on its
        # first read of that pipe's private copy, so any process admin code later spawns is already
        # in the job. ``proc`` is not always the worker: on Windows, when ``sys.executable`` is a
        # virtual environment's ``python.exe`` launcher, ``proc`` is the launcher, and it starts
        # the real interpreter itself, possibly before this assignment. That interpreter still
        # landed in the job in every run measured (10 of 10 on an unloaded host, 2026-11-24), but
        # no ordering here guarantees it, and the owner's acceptance does not name that case. The
        # launcher's other residual, its second inheritable request-pipe handle, is stated with the
        # owner's acceptance of 2026-11-24 in ADR 0087's step 8 note on AC-10.
        self._job = _assign_kill_on_close_job(proc)
        try:
            _write_frame(proc.stdin, boot)
        except (OSError, SandboxError) as exc:
            self._kill(proc, KillCause.BOOT_WRITE, phase)
            raise SandboxError(f"failed to bootstrap sandbox worker: {exc}") from exc
        try:
            frame = self._responses.get(timeout=self.policy.startup_seconds)
        except queue.Empty:
            self._kill(proc, KillCause.STARTUP_TIMEOUT, phase)
            raise SandboxError(
                f"sandbox worker did not start within {self.policy.startup_seconds}s"
            ) from None
        if frame is _EOF:
            cause = self._eof_kill_cause(proc, KillCause.BOOT_EXIT)
            self._kill(proc, cause, phase)
            if cause is KillCause.STDOUT_CLOSED:
                raise SandboxError("sandbox worker closed its response pipe during bootstrap")
            raise SandboxError("sandbox worker exited during bootstrap")
        try:
            if frame is _OVERSIZE:
                raise SandboxCodecError(_OVERSIZE_TEXT)
            worker_graph, detail = codec.decode_boot_reply(frame)
        except SandboxError as exc:
            self._kill(proc, KillCause.BOOT_REPLY_REJECTED, phase)
            raise SandboxError(f"sandbox worker bootstrap frame was rejected: {exc}") from exc
        if worker_graph is None:
            self._kill(proc, KillCause.BOOT_FAILED, phase)
            raise SandboxError(f"sandbox worker bootstrap failed: {detail}")
        if engine_graph is not None:
            differing = graph_differences(engine_graph, worker_graph)
            if differing:
                # FAIL CLOSED. A worker that loaded a different graph would answer for this inbound
                # from that graph, and nothing in its answers would say so. No WARNING: the runner
                # raises the sandbox_worker_refused alert for this refusal.
                self._kill(proc, KillCause.GRAPH_MISMATCH, phase)
                # Module bytes alone differ only when the worker read its modules: a worker that
                # could not read them reports no digest, and that is not the same bytes.
                content_only = worker_graph.code_digest is not None and all(
                    d.startswith(_CONTENT_DIFFERS) for d in differing
                )
                # A worker runs the snapshot it is sent and never reads the directory (vault
                # BACKLOG #2596), so an edit on disk is not a cause any more, and a reload is no
                # remedy for a graph that differs by name.
                causes = (
                    "The worker ran other config module bytes than the engine loaded: reload the "
                    "config."
                    if content_only
                    else _UNDIGESTED_REMEDY
                    if engine_graph.code_digest is None
                    else "Config code most likely reads an environment variable the worker is "
                    "not given, because the worker runs the config again under an allowlisted "
                    "environment: name each such variable in [sandbox].pass_environment and "
                    "restart. Settings load refuses an engine variable there, any MEFOR_* name "
                    "among them, so config must read such a value under another name. Every "
                    "Router and Handler can read what is listed, so never list a secret."
                )
                # Short before the differences: a failed message's stored error keeps about the
                # first 200 characters of this, behind its stage prefix and the exception's type
                # name.
                refusal = (
                    f"sandbox worker for inbound {self._inbound!r} refused: its graph differs from "
                    f"the engine's. {'. '.join(differing)}. {causes}"
                )
                self._refused = (engine_graph, refusal, content_only)
                raise SandboxWorkerRefused(
                    refusal, first=True, content_only=content_only, graph=engine_graph
                )
        self._refused = None
        self._proc = proc

    def _config_snapshot(self) -> ConfigSnapshot:
        """The snapshot this session's workers run: the engine's, or, when the session was given
        none, one read here from ``config_dir`` once, under the load's own trust check, and kept, so
        a respawn reuses the same bytes. Called from the worker thread, never the event loop."""
        if self._snapshot is None:
            from messagefoundry.config.wiring import read_trusted_snapshot

            self._snapshot = read_trusted_snapshot(self._config_dir)
        return self._snapshot

    def _reader_loop(self, stdout: Any, sink: queue.Queue[Any], eof_at: list[float]) -> None:
        """Drain the child's stdout into ``sink`` — **framing only**, never decoding (see
        :func:`_read_frame_or_oversize`). Runs on a daemon thread; a fresh queue per spawn means a stale
        reader's writes are harmlessly ignored. Before it queues :data:`_EOF` it appends the time it
        read the EOF to ``eof_at``, which :meth:`_died_before_first_check` reads."""
        try:
            while True:
                body = _read_frame_or_oversize(stdout)
                if body is None:
                    eof_at.append(time.monotonic())
                    sink.put(_EOF)
                    return
                sink.put(body)
                if body is _OVERSIZE:
                    return  # the stream is out of step, so nothing after the header is a frame
        except OSError as exc:
            # Read as the peer being gone, as a clean EOF is. Stamped before the log line, so a
            # slow handler cannot delay the stamp _died_before_first_check reads. A reaped worker's
            # pipe reads EOF, not an error, so this branch is only an unusual reader fault, such as
            # EIO or a closed handle; it is logged at DEBUG, its level when it was added. The type
            # name only, since an OSError's text can name a path.
            eof_at.append(time.monotonic())
            log.debug(
                "inbound %r: sandbox frame reader stopped on %s, read as EOF",
                self._inbound,
                type(exc).__name__,
            )
            sink.put(_EOF)
        finally:
            # This thread is the stream's only reader, so it closes it on the way out rather than
            # leave the descriptor to the collector (BACKLOG #6831).
            _close_quietly(stdout)

    def _kill(self, proc: subprocess.Popen[bytes] | None, cause: KillCause, phase: str) -> None:
        """Kill ``proc`` for ``cause``: record the cause, write its WARNING, and reap the tree.

        The WARNING is built from the inbound, ``phase`` and the cause token alone, never from a
        message's content or an exception's text, which can carry it (CLAUDE.md section 9). A cause
        in :data:`_RUNNER_ALERTED` writes none, and :attr:`KillCause.SHUTDOWN` writes it at INFO.
        With no ``proc`` nothing is killed, so nothing is recorded. A reap that is not a kill calls
        :meth:`_reap` instead."""
        if proc is None:
            return
        self._record_kill(cause, phase)
        self._reap(proc)

    def _record_kill(self, cause: KillCause, phase: str) -> None:
        """Record a kill's cause and write its line, as :meth:`_kill` describes."""
        self.last_kill_cause = cause
        self.kill_counts[cause] += 1
        if cause not in _RUNNER_ALERTED:
            log.log(
                logging.INFO if cause is KillCause.SHUTDOWN else logging.WARNING,
                _SELF_EXIT_LINE if cause in _SELF_EXITS else _KILL_LINE,
                self._inbound,
                phase,
                cause.value,
            )

    def _eof_kill_cause(self, proc: subprocess.Popen[bytes], exited: KillCause) -> KillCause:
        """:meth:`_eof_cause` for a worker whose exit is itself a kill, ``exited``."""
        return self._eof_cause(proc, exited) or exited

    def _eof_cause(
        self, proc: subprocess.Popen[bytes], exited: KillCause | None
    ) -> KillCause | None:
        """:func:`_eof_cause_within`, waiting what is left of this dispatch's grace, or the floor
        once that is spent, and spending what it waits from the grace."""
        started = time.monotonic()
        try:
            grace = max(self._eof_grace_left, _EOF_EXIT_FLOOR_SECONDS)
            return _eof_cause_within(proc, exited, grace)
        finally:
            spent = time.monotonic() - started
            self._eof_grace_left = max(0.0, self._eof_grace_left - spent)

    def _reap(self, proc: subprocess.Popen[bytes] | None) -> None:
        """Reap ``proc``'s whole tree, recording no kill and writing no kill line (see
        :class:`KillCause`). The tree reap itself can still log (see :func:`_reap_process_tree`),
        and so can the wait for the worker to exit that follows it."""
        if proc is None:
            return
        # Reap the WHOLE tree, not just ``proc``: a grandchild the Handler spawned inherited fd 1 (the
        # response pipe) and would outlive a bare ``proc.kill()`` as an orphan still holding the pipe.
        # ``self._job`` is the current worker's kill-on-close job on Windows (``None`` on POSIX, where
        # the worker's process group is reaped instead). Clear it after — the handle is now closed.
        #
        # The same reap EOFs fd 2, so the stderr relay thread ends on its own here exactly as the frame
        # reader does. Neither thread is joined on THIS path (a respawn must not wait on a grandchild
        # that holds a pipe open, and this runs under the session lock), and neither of their pipes
        # is closed here: closing a file object under a mid-read thread raises ``ValueError``, which
        # is not what either drain's ``except OSError`` catches, so it would escape into
        # ``threading.excepthook``. Each drain closes its own stream as it ends (BACKLOG #6831). The
        # shutdown-only bounded join lives in :meth:`close`.
        _reap_process_tree(proc, self._job, self._inbound)
        self._job = None
        try:
            proc.wait(timeout=_REAP_WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            # Not swallowed (BACKLOG #6831): this engine stops waiting on a worker the tree reap
            # did not end in time. Identity only, no content.
            log.warning(
                "inbound %r: sandbox worker pid %d had not exited %.0fs after its process tree was "
                "reaped, and is not waited on further",
                self._inbound,
                proc.pid,
                _REAP_WAIT_SECONDS,
            )
        except OSError as exc:
            log.warning(
                "inbound %r: could not wait on sandbox worker pid %d (%s)",
                self._inbound,
                proc.pid,
                type(exc).__name__,
            )
        # The engine's end of the request pipe, closed here rather than left to the collector
        # (BACKLOG #6831). The thread holding the session lock writes it, and so does a lookup
        # helper while that thread waits on it. A helper its dispatch gave up on may still be inside
        # a write: that helper closes the pipe itself when it ends, because a close under another
        # thread's write can free the descriptor number for reuse before that write reaches the
        # kernel. Any other helper has ended before the reap.
        if proc.stdin is not None and proc not in self._stdin_held:
            _close_quietly(proc.stdin)
        if proc is self._proc:
            self._proc = None

    def close(self) -> None:
        """Stop the worker cleanly (idempotent). Safe to call from a shutdown path."""
        with self._lock:
            self._closed = True
            if self._proc is not None and _has_exited(self._proc):
                self._reap(self._proc)  # it died on its own: nothing is killed here
            else:
                self._kill(self._proc, KillCause.SHUTDOWN, "close")
            for thread in self._threads:
                # A bounded join, and ONLY on the shutdown path. The stderr relay LOGS, and a daemon
                # thread that logs can still be inside a handler's ``emit`` when ``logging.shutdown``
                # runs at exit -- writing to a closed stream, or holding a handler lock the atexit hook
                # then blocks on. An UNBOUNDED join would be wrong (a surviving grandchild holds the
                # pipes, and this runs under ``self._lock`` from ``asyncio.to_thread``), but a short one
                # lets the final flush land before the handlers close. The reap above EOFs both pipes,
                # so the usual cost is microseconds; the budget is spent only when a grandchild survived
                # it, and the runner closes sessions SEQUENTIALLY, so that ceiling is per inbound.
                # The respawn path in :meth:`_spawn` deliberately does not join at all.
                thread.join(timeout=_STDERR_JOIN_SECONDS)
            self._threads = []

    def _reject_unsolicited(
        self,
        proc: subprocess.Popen[bytes] | None,
        when: str,
        phase: str,
        *,
        announced_exit: KillCause | None = None,
    ) -> None:
        """Drop the worker if anything is pending that no outstanding request asked for.

        The protocol is strictly one request, one frame, so a FRAME queued **before** a dispatch or
        left over **after** its answer was written by something other than the call we made — a
        Handler writing straight to fd 1, or a grandchild that inherited it while the worker was
        alive. Letting such a frame sit in the queue is the whole exploit: the next dispatch would
        take it as its own answer. Drop the worker, and :meth:`_kill` reaps that grandchild along
        with the rest of the worker's tree, so it cannot keep writing to the pipe. A frame found
        **after** an answer fails the call of the message in hand, whose answer it makes untrustworthy.
        A frame found **before** a request is a different case since the owner's ruling of
        2026-11-09 (vault BACKLOG #3135 step 4): that message never reached the worker, so
        :meth:`_live_worker` retries it once on a fresh worker rather than raise; ADR 0187
        *Amendment B* lists at least the cases in which its call still fails. The frame never answers
        anything: the fresh worker has a fresh queue (see :meth:`_spawn`).

        **The justification is the protocol violation, NOT a claim that fd 1 is unreachable.** An
        earlier version of this docstring said the ADR 0176 stdout rebind meant "the text layer cannot
        reach fd 1 at all", so "there is no benign case to preserve". **Both were false, and this
        docstring is where a DESTRUCTIVE action is reasoned from, which is what made it worth
        correcting rather than softening.** Rebinding the *name* ``sys.stdout`` leaves the descriptor
        wide open: ``sys.__stdout__`` is still a text layer on fd 1 — its ``.buffer`` is the very
        ``BufferedWriter`` :func:`_sandbox_worker.main` captured as the frame writer — and
        ``os.write(1, ...)`` and ``open(1, "wb")`` reach it too. What the rebind actually removes is
        the *accidental* case (a bare ``print()`` in a Handler), which is worth having and is all it
        claims in ADR 0176 and in the worker's own bootstrap comment; asserting more here contradicted
        both, in the same change that wrote them.

        The action is unchanged and does not need the stronger claim: a frame no outstanding request
        asked for violates the one-request-one-frame protocol whether it was written deliberately or
        by accident, and the queue cannot tell the difference. Benign-but-unsolicited is still a frame
        the next dispatch would misread as its answer.

        :data:`_EOF` is the opposite case and must NOT be treated the same way. It is a parent-private
        singleton with no wire form (see :class:`_Eof`), so a worker cannot manufacture one — it
        carries no trust information at all, only "the peer is gone". Failing the call on it would be
        failing closed on a signal that proves nothing: a child that crashes in the instant *after*
        writing a correct, correlation-proven answer would fail a message it had already answered, and
        a child that died between dispatches would fail the next one instead of respawning
        transparently. Reap it and let the caller carry on.

        ``announced_exit`` is :meth:`_drop_unsolicited`'s."""
        if self._drop_unsolicited(proc, when, phase, announced_exit=announced_exit):
            raise _unsolicited_error(when)

    def _drop_unsolicited(
        self,
        proc: subprocess.Popen[bytes] | None,
        when: str,
        phase: str,
        *,
        exited: KillCause | None = None,
        announced_exit: KillCause | None = None,
    ) -> bool:
        """:meth:`_reject_unsolicited`'s check without the raise: True when a stray FRAME, or an
        over-cap length header, killed the worker. False when nothing was waiting or a queued EOF
        was found, which reaps the worker and may also record a kill, as below, so a False return
        does not say that nothing was recorded.

        A queued EOF is a kill as :attr:`KillCause.STDOUT_CLOSED` if the worker is still running
        once the grace is spent. If it has exited, it is recorded as ``exited``, or not at all when
        that is ``None``. ``announced_exit`` is for a worker that announced its own exit: its EOF
        is recorded as that cause with no grace, so a slow exit cannot hide it behind
        :attr:`KillCause.STDOUT_CLOSED`."""
        try:
            stray = self._responses.get_nowait()
        except queue.Empty:
            return False
        if stray is _EOF:
            if proc is None:
                cause = None
            elif announced_exit is not None:
                cause = announced_exit
            else:
                cause = self._eof_cause(proc, exited)
            if cause is None:
                self._reap(proc)  # the peer is already gone
            else:
                self._kill(proc, cause, phase)
            return False
        # A stray FRAME, or an over-cap length header, which only a writer on fd 1 produces either.
        self._kill(proc, _UNSOLICITED[when], phase)
        return True

    def _live_worker(self, phase: str, *, before_write: bool = False) -> subprocess.Popen[bytes]:
        """The session's worker — spawned or respawned as needed — on a pipe nothing is waiting on.

        The unsolicited check runs **after** the liveness check, not before: a killed worker's queue is
        discarded wholesale by :meth:`_spawn`, so its leftovers are neither reachable nor evidence
        about the *new* child. The check runs on every worker, a fresh one included, which can have
        written a stray frame or exited between its boot reply and this check. A leftover EOF
        reaps it (see :meth:`_reject_unsolicited`), so spawn once more rather
        than fail this message's call on a peer that merely died.

        A leftover FRAME kills the worker, and this message, which never reached it, is retried
        once on a fresh worker (owner ruling 2026-11-09, vault BACKLOG #3135 step 4). Every fresh
        worker is checked the same way, the one spawned after a leftover EOF included, and a second
        stray frame raises, so the retry happens at most once per dispatch. The spawns are bounded
        too: a worker that keeps exiting, or closing its pipe, before its request fails the call.
        ADR 0187 *Amendment B* lists at least the cases in which such a message's call fails.

        :meth:`dispatch` calls this twice, before it encodes the request and again right before it
        writes it (vault BACKLOG #3135 step 7). The one retry and the respawn bound are the
        dispatch's, shared by both calls, so the second call can neither retry a second time nor
        restart the bound.

        A worker spawned in this dispatch and found exited by this check is recorded as
        :attr:`KillCause.EXITED_AFTER_BOOT`, whether or not its EOF has reached the queue: the
        check asks the process too, the second call included, and it counts toward the bound. One
        whose EOF is queued and that is still running once the grace is spent is recorded as
        :attr:`KillCause.STDOUT_CLOSED` instead. At the second call (``before_write``), a worker
        kept from an earlier dispatch and found exited, or whose EOF is queued, is taken to have
        died during this dispatch, so it is recorded as :attr:`KillCause.CRASH`, or as
        :attr:`KillCause.STDOUT_CLOSED` when only its EOF is found and it is still running once the
        grace is spent, and counted, as it would have been had the request been written to it,
        unless :meth:`_died_before_first_check` says its pipe reached EOF before the first call
        began its last pass. Then, as at the first call, it died between dispatches and is handled as the first
        call handles such a worker: an exited one is replaced with no cause and not counted, and a
        queued EOF reaps it with no cause, or as :attr:`KillCause.STDOUT_CLOSED` if it is still
        running once the grace is spent, and is counted. The check cannot see an exit that
        comes after it, so a worker that exits as its request is written is recorded under another
        cause, such as
        :attr:`KillCause.REQUEST_WRITE` or :attr:`KillCause.CRASH`, and that message's call fails.

        Liveness is read with :func:`_has_exited`, which leaves a dead worker unreaped so the
        respawn's reap takes the ordinary group kill (see :func:`_has_exited`)."""
        while True:
            # Taken before this pass looks at the worker or the queue, so an EOF stamped before it
            # was read before the pass began: a death after it can never read as an earlier one.
            pass_started = time.monotonic()
            if self._proc is None or _has_exited(self._proc):
                booted = self._generation != self._dispatch_generation
                crashed = before_write and not self._died_before_first_check()
                if self._proc is not None and (booted or crashed):
                    # Died during this dispatch: a death to record and count, not a silent reap
                    # in _spawn.
                    died = KillCause.EXITED_AFTER_BOOT if booted else KillCause.CRASH
                    self._kill(self._proc, died, phase)
                    self._count_eof_respawn()
                self._spawn(phase)
            # Booted in this dispatch, by this call or by the dispatch's first one.
            fresh = self._generation != self._dispatch_generation
            exited: KillCause | None = None
            if fresh:
                exited = KillCause.EXITED_AFTER_BOOT
            elif before_write and not self._died_before_first_check():
                exited = KillCause.CRASH
            if self._drop_unsolicited(self._proc, "before", phase, exited=exited):
                if self._stray_retried:
                    raise _unsolicited_error("before")
                self._stray_retried = True
                continue
            proc = self._proc
            if proc is not None:
                # The queue says nothing about a fresh worker whose exit the reader has not yet
                # queued as an EOF, so ask the process itself, without reaping it.
                if not (fresh and _has_exited(proc)):
                    if not before_write:
                        self._first_check_at = pass_started
                    return proc
                self._kill(proc, KillCause.EXITED_AFTER_BOOT, phase)
            self._count_eof_respawn()

    def _died_before_first_check(self) -> bool:
        """Whether the current worker's frame reader read EOF on its response pipe before this
        dispatch's first :meth:`_live_worker` call began the pass that handed the worker out, so
        that a death the second call finds predates the request's encode. False when no EOF has
        been read yet, or it was read later.

        The reader stamps the EOF once its read returns, which is after the pipe closed, and the
        pass's time is taken before it looks at the worker, so a worker that dies during that pass
        or while the request is encoded never reads True. Its death is recorded when the second
        call finds it. When the first call itself finds it, through its queued EOF in that same
        pass, the first call handles it as it handles any kept worker: a silent reap with no cause
        recorded and no WARNING, or :attr:`KillCause.STDOUT_CLOSED` if the worker is still running
        once the grace is spent, and this method is never asked. A worker that
        died before the pass still reads False, and is recorded as a ``CRASH`` (or
        ``STDOUT_CLOSED``, as :meth:`_live_worker` says), when the reader read its EOF only after
        the pass began, for example because the reader thread was not scheduled until then, or read
        none because another holder kept the pipe open, such as a grandchild that inherited fd 1."""
        return bool(self._eof_at) and self._eof_at[0] < self._first_check_at

    def _count_eof_respawn(self) -> None:
        """Count one more worker this dispatch replaced for exiting, or closing its pipe, before its
        request, and fail the call once the bound is spent (see :meth:`_live_worker`)."""
        self._eof_respawns += 1
        if self._eof_respawns > _LIVE_WORKER_EOF_RESPAWNS:
            raise SandboxError(
                f"sandbox worker for inbound {self._inbound!r} kept exiting, or closing its "
                f"pipe, before its request: {self._eof_respawns} workers in a row"
            )

    # -- the lookup broker (mode=isolated, ADR 0147) ----------------------------

    def _await_answer(
        self, proc: subprocess.Popen[bytes], request_id: str, phase: str, name: str
    ) -> codec.Response:
        """The dispatch's ``ok``/``fail`` frame, after serving every ``lookup`` frame the worker
        writes before it at ``mode=isolated``. Any other mode decodes with
        :func:`codec.decode_response`, which refuses a ``lookup`` frame, so only an isolated session
        ever brokers a lookup and no worker can ask another session to.

        ``wall_seconds`` bounds the whole dispatch, the lookups the parent serves for it included
        (:meth:`_serve_bounded`), so the cap stays the bound it is at ``mode=subprocess`` and a feed
        whose lookups are slow needs a larger cap."""
        brokered = self.policy.mode is SandboxMode.ISOLATED
        deadline = time.monotonic() + self.policy.wall_seconds
        expected_seq = 1
        while True:
            try:
                frame = self._responses.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                # Wall cap exceeded — the authoritative resource bound on every platform. Kill the
                # runaway child (a busy-loop can't wedge intake) and fail closed.
                self._kill(proc, KillCause.WALL_CAP, phase)
                raise SandboxError(
                    f"sandbox {phase} {name!r} exceeded the {self.policy.wall_seconds}s wall cap"
                ) from None
            if frame is _EOF:
                cause = self._eof_kill_cause(proc, KillCause.CRASH)
                self._kill(proc, cause, phase)
                served = expected_seq - 1
                after = f", after {served} brokered lookup(s)" if served else ""
                what = "closed its response pipe" if cause is KillCause.STDOUT_CLOSED else "crashed"
                raise SandboxError(f"sandbox worker {what} while running {phase} {name!r}{after}")
            try:
                # Decoding happens HERE, on the dispatch thread, inside this try — not on the daemon
                # reader thread, where a rejection would be a silent reader death and a wall-cap hang.
                # Only a writer on fd 1 produces an over-cap header, so the worker may be alive:
                # an invalid frame, not a crash.
                if frame is _OVERSIZE:
                    raise SandboxCodecError(_OVERSIZE_TEXT)
                answer = (
                    codec.decode_answer(frame, request_id=request_id, phase=phase, name=name)
                    if brokered
                    else codec.decode_response(frame, request_id=request_id, phase=phase, name=name)
                )
                if isinstance(answer, codec.LookupRequest) and answer.seq != expected_seq:
                    raise SandboxCodecError(
                        f"sandbox lookup is out of sequence (expected {expected_seq})"
                    )
            except SandboxError as exc:
                # A desynchronized or forged frame: the worker's stream can no longer be trusted to
                # line up with our requests, so drop it and respawn on the next message.
                self._kill(proc, KillCause.INVALID_FRAME, phase)
                raise SandboxError(
                    f"sandbox {phase} {name!r} returned an invalid frame: {exc}"
                ) from exc
            if isinstance(answer, codec.Response):
                return answer
            expected_seq += 1
            if not self._serve_bounded(proc, request_id, phase, name, answer, deadline):
                self._kill(proc, KillCause.WALL_CAP_LOOKUPS, phase)
                raise SandboxError(
                    f"sandbox {phase} {name!r} exceeded the {self.policy.wall_seconds}s wall cap, "
                    "which counts the lookups the engine served for it"
                )

    def _serve_bounded(
        self,
        proc: subprocess.Popen[bytes],
        request_id: str,
        phase: str,
        name: str,
        lookup: codec.LookupRequest,
        deadline: float,
    ) -> bool:
        """Serve one lookup and write its reply, within the dispatch's wall cap; ``False`` if the
        cap ran out first, and the caller then kills the worker.

        Both halves run on a helper thread, because either can block past the cap while this thread
        holds the session lock, and a reload's ``close`` waits on that lock. The lookup can wait on
        its runner for the runner's own result timeout, longer than the default cap. The reply can
        be larger than the pipe's buffer, and a worker that sent a ``lookup`` frame and then stopped
        reading stdin would hold the write for good. The thread runs in a copy of this thread's
        context, so it sees the lookup runner the transform worker published. Killing the worker
        normally ends a blocked write. A broken pipe raises :class:`SandboxError` after the worker is
        killed.

        **Each lookup records itself per connection while its runner runs** (:meth:`_serve_lookup`
        registers it, and says what a later lookup on that connection then does). The record is the
        lookup half's completion, not the thread's: a reply write that never ends cannot keep the
        connection marked busy.

        **An unexpected fault in the engine fails the dispatch at once,** with a fixed cause and the
        worker killed, rather than leave the worker waiting for a reply until the cap. The helper logs
        it by exception type only, never its text, which could carry message content, and it does so
        even when the cap has already cut the helper off."""
        assert proc.stdin is not None
        stdin = proc.stdin
        failure: list[BaseException] = []
        fault: list[BaseException] = []
        # Set by this thread the moment it gives up on the helper. The helper checks it, with the
        # deadline, before it registers and calls the runner, and checks it alone before it writes.
        abandoned = threading.Event()

        def report(exc: BaseException) -> None:
            fault.append(exc)
            log.error(
                "inbound %r: the engine failed while serving a brokered lookup for %s %r (%s)",
                self._inbound,
                phase,
                name,
                type(exc).__name__,
            )

        def serve() -> None:
            try:
                reply = self._lookup_reply(request_id, phase, name, lookup, deadline, abandoned)
            except Exception as exc:  # noqa: BLE001 — logged by type, failed by the dispatch thread
                report(exc)
                return
            if abandoned.is_set():
                return  # the worker is being killed; nothing reads this reply
            try:
                _write_frame(stdin, reply)
            except (OSError, ValueError, SandboxError) as exc:  # ValueError: a pipe closed under it
                failure.append(exc)
            except Exception as exc:  # noqa: BLE001 — logged by type, failed by the dispatch thread
                report(exc)

        # Who closes the request pipe is decided under this lock (see :meth:`_reap`): the helper
        # if its dispatch gave up on it before it ended, and the reap otherwise.
        handoff = threading.Lock()
        ended = False

        def serve_then_release() -> None:
            nonlocal ended
            try:
                serve()
            finally:
                with handoff:
                    ended = True
                    if abandoned.is_set():
                        _close_quietly(stdin)
                        self._stdin_held.discard(proc)

        context = contextvars.copy_context()
        helper = threading.Thread(
            target=context.run,
            args=(serve_then_release,),
            name=f"mf-sandbox-lookup-{self._inbound}",
            daemon=True,
        )
        helper.start()
        helper.join(max(0.0, deadline - time.monotonic()))
        if helper.is_alive():
            with handoff:
                if not ended:
                    self._stdin_held.add(proc)
                abandoned.set()
            return False
        if fault:
            self._kill(proc, KillCause.LOOKUP_FAULT, phase)
            raise SandboxError(
                f"sandbox {phase} {name!r} failed while serving its worker's lookup: an "
                "unexpected engine error, logged by type"
            )
        if failure:
            self._kill(proc, KillCause.LOOKUP_REPLY_WRITE, phase)
            raise SandboxError(f"could not answer the sandbox worker's lookup: {failure[0]}")
        return True

    def _lookup_reply(
        self,
        request_id: str,
        phase: str,
        name: str,
        lookup: codec.LookupRequest,
        deadline: float,
        abandoned: threading.Event,
    ) -> bytes:
        """The ``lookupok``/``lookupfail`` frame answering one ``lookup``. A result that cannot cross
        is a ``lookupfail`` the worker can report."""
        ok, result, error = self._serve_lookup(phase, lookup, deadline, abandoned)
        fn = _LOOKUP_FN[lookup.kind]
        if ok:
            try:
                body = codec.encode_lookup_ok(
                    request_id=request_id, phase=phase, name=name, seq=lookup.seq, result=result
                )
            except SandboxError as exc:
                # At least a column type outside the closed grammar, such as a UUID.
                error = f"{fn} result cannot cross the sandbox: {exc}"
            else:
                if len(body) <= _MAX_FRAME:
                    return body
                error = f"{fn} result is larger than a sandbox frame ({len(body)} bytes)"
        return codec.encode_lookup_fail(
            request_id=request_id, phase=phase, name=name, seq=lookup.seq, error=error
        )

    def _serve_lookup(
        self,
        phase: str,
        lookup: codec.LookupRequest,
        deadline: float,
        abandoned: threading.Event,
    ) -> tuple[bool, object, str]:
        """Answer one brokered lookup in the parent: ``(ok, result, error)``.

        The answer comes from the same ``db_lookup``/``fhir_lookup`` accessor a Handler calls at
        ``mode=off``, in this dispatch's context, so it resolves the runner the transform worker
        published for this transform and nothing else (ADR 0147 AC-2). Where none is published, as on
        a Router, in a dry run, on the inline fast path or in a graph that declares no lookup, the call
        raises exactly what it raises at ``mode=off``, and it is made before any refusal of the
        broker's own, so that is the error the Handler sees. The executor behind the runner was built
        against ``[egress]`` and runs its own statement test and row ceiling, so each applies here as
        in-process. The slice-B seam: a broker-only check of a lookup's own arguments goes between the
        refusals below and the call.

        **One runner call at a time per connection.** Under ``_running_lock``, a lookup registers its
        own completion event for its connection, then calls the runner, and removes the record when
        the runner returns. A later lookup on that connection can only meet one the wall cap cut off,
        since a session serves one dispatch at a time. It waits on that record by the rule
        ``docs/CONFIGURATION.md`` states (section ``[sandbox]``, *``mode="isolated"``*), and is
        refused if it still runs then. Every runner call is recorded, so a connection never has two in
        one session (a reload replaces the session; ``docs/CONFIGURATION.md`` states the limits).
        **A helper does not call the runner once its dispatch is over:** it checks ``abandoned`` and
        the deadline just before it registers. That is a check, not a fence. A helper that passed it
        an instant before the dispatch gave up still calls the runner, and that call is recorded and
        holds the connection like any other."""
        is_db = lookup.kind == codec.LOOKUP_DB
        available = db_lookup_available() if is_db else fhir_lookup_available()
        refusal = self._lookup_refusal(phase, lookup) if available else None
        if refusal is not None:
            return False, None, refusal
        key = (lookup.kind, lookup.connection)
        done = threading.Event()
        if available:
            margin = min(2.0, self.policy.wall_seconds / 4)
            while True:
                with self._running_lock:
                    if abandoned.is_set() or time.monotonic() >= deadline:
                        # The dispatch is over: its worker is being killed and nobody waits.
                        return (
                            False,
                            None,
                            f"{_LOOKUP_FN[lookup.kind]}: the call's wall cap ran out",
                        )
                    current = self._running_lookups.get(key)
                    if current is None:
                        self._running_lookups[key] = done
                        break
                if not current.wait(max(0.0, deadline - margin - time.monotonic())):
                    return False, None, self._busy_refusal(lookup)
        try:
            if is_db:
                return True, db_lookup(lookup.connection, lookup.target, lookup.params), ""
            return True, fhir_lookup(lookup.connection, lookup.target, lookup.params), ""
        except (DbLookupError, FhirLookupError) as exc:
            # PHI-free by both types' contract: a connection name and a routing-safe reason.
            return False, None, _bounded(str(exc))
        except Exception as exc:  # noqa: BLE001 — the worker waits on this reply; report, never raise
            return False, None, f"{_LOOKUP_FN[lookup.kind]} failed: {safe_exc(exc)}"
        finally:
            if available:
                with self._running_lock:
                    if self._running_lookups.get(key) is done:
                        del self._running_lookups[key]
                done.set()

    @staticmethod
    def _busy_refusal(lookup: codec.LookupRequest) -> str:
        fn = _LOOKUP_FN[lookup.kind]
        return (
            # Short, scope first: a failed message's stored error keeps about the first 200
            # characters of this.
            f"{fn}({_shown_name(lookup.connection)!r}) refused: this inbound's sandbox session "
            "runs one lookup per connection, and one the wall cap cut off is still running "
            "(ADR 0147)"
        )

    def _lookup_refusal(self, phase: str, lookup: codec.LookupRequest) -> str | None:
        """Why the parent refuses a brokered lookup outright, or ``None`` to serve it.

        A lookup is answered only for a Handler, so one bound to a Router or an ``accepts=`` dispatch
        is refused even if a worker sends it; the child has no lookup runner in those phases either.
        And one whose ``[egress]`` list is empty is refused, under the ruling ``docs/CONFIGURATION.md``
        states in section ``[sandbox]``, *``mode="isolated"``* (vault BACKLOG #3131). The first such
        refusal per session and list logs a WARNING."""
        fn = _LOOKUP_FN[lookup.kind]
        shown = _shown_name(lookup.connection)
        if phase != "transform":
            return (
                f"{fn}({shown!r}) is unavailable here — the engine answers a brokered lookup only "
                "for a Handler, never for a Router or an accepts= predicate (ADR 0147)"
            )
        if lookup.kind == codec.LOOKUP_DB:
            allowed, key = self.policy.lookup_allowed_db, "allowed_db"
        else:
            allowed, key = self.policy.lookup_allowed_http, "allowed_http"
        if allowed:
            return None
        if key not in self._lookup_refusals_logged:
            # Keyed by the list, whatever connection a worker names, so it holds at most two entries.
            self._lookup_refusals_logged.add(key)
            log.warning(
                "inbound %r: a brokered %s on %r was refused: [egress].%s is empty "
                "([sandbox].mode=isolated, ADR 0147)",
                self._inbound,
                fn,
                shown,
                key,
            )
        return (
            f"{fn}({shown!r}) refused: [egress].{key} is empty, and [sandbox].mode=isolated "
            "brokers a lookup only to a host that list names (ADR 0147)"
        )

    # -- dispatch -------------------------------------------------------------

    def dispatch(
        self,
        phase: SandboxPhase,
        name: str,
        payload: object,
        run_context: RunContext,
        *,
        origin: tuple[str | bytes, str] | None = None,
    ) -> object:
        """Run ``name`` on ``payload`` in the worker; return its rebuilt result.

        ``phase`` is ``"router"``, ``"transform"``, or ``"accepts"`` (ADR 0084) — for ``"accepts"``,
        ``name`` keys the HANDLER whose predicate is being run and the worker re-establishes the ROUTER
        run-context phase (a predicate is a router-stage peek). ``origin`` is the ``(raw,
        content_type)`` the caller derived ``payload`` from, when it did; the child then rebuilds a
        byte-faithful object with the identical constructor. Serialized against concurrent callers. Any
        isolation fault (crash / timeout / denial / codec rejection) raises :class:`SandboxError`;
        a plain, still-alive worker survives a *denied* call so the next message reuses it. The one
        thing it does **not** survive is writing a frame nobody asked for
        (see :meth:`_reject_unsolicited`) — that is a lost worker, and a failed call when the
        frame is found after its answer; one waiting before the request is retried once instead."""
        with self._lock:
            if self._closed:
                raise SandboxSessionClosed("sandbox session is closed")
            # A FRESH unpredictable id per dispatch, not a counter: the worker learns it only when it
            # reads this request frame, so nothing it ran before can know it. A derivable id (a
            # per-spawn nonce plus a sequence) let the code running dispatch N compute N+1's and
            # pre-stage its answer.
            request_id = secrets.token_hex(16)
            self._eof_grace_left = _EOF_EXIT_GRACE_SECONDS
            self._stray_retried = False
            self._eof_respawns = 0
            self._dispatch_generation = self._generation
            # Resolved FIRST, so a session with a cached graph refusal refuses at once rather than
            # encode each message (a reference view can be large) only to refuse it.
            proc = self._live_worker(phase)
            assert proc.stdin is not None
            # Encoded and size-checked outside the write's try: a payload or run-context outside the
            # closed grammar, or a frame over the cap, is refused with no byte written, so the worker
            # is still in step and is kept (vault BACKLOG #3135). Only this message fails. An OSError
            # raised while encoding is wrapped the same way: it, too, comes before any byte is
            # written, and an unwrapped one would escape this method's SandboxError contract.
            try:
                request = codec.encode_request(
                    request_id=request_id,
                    phase=phase,
                    name=name,
                    payload=payload,
                    origin=origin,
                    run_context=run_context,
                )
                if len(request) > _MAX_FRAME:
                    raise SandboxError(f"sandbox frame too large: {len(request)} bytes")
            except (OSError, SandboxError) as exc:
                raise SandboxError(f"failed to marshal sandbox {phase} {name!r}: {exc}") from exc
            # The check again, right before the write (vault BACKLOG #3135 step 7): a frame queued
            # while the request was encoded would otherwise be read in this call's answer slot and
            # fail a message that never reached the worker. Found here, it is the same case as at
            # the first call and shares its one retry. Only a frame the reader has already queued is
            # found, so this narrows the AC-10 window by the time the request takes to encode; it
            # does not close it. A worker found exited here, or whose EOF is queued, is replaced as
            # _live_worker says.
            proc = self._live_worker(phase, before_write=True)
            assert proc.stdin is not None
            try:
                _write_frame(proc.stdin, request)
            except (OSError, SandboxError) as exc:
                # A broken pipe or a partial write: the worker may hold part of a frame, so fail
                # closed and reset it.
                self._kill(proc, KillCause.REQUEST_WRITE, phase)
                raise SandboxError(f"failed to send sandbox {phase} {name!r}: {exc}") from exc
            resp = self._await_answer(proc, request_id, phase, name)
            # One request, one frame: a second FRAME already queued means the worker is writing frames
            # nobody asked for, so this answer is not trustworthy either. (A queued EOF is only a dead
            # peer — it reaps the worker and leaves this proven answer standing.) A worker that
            # answered with the memory cap exits after that reply, so its EOF is the memory cap
            # whenever it lands, never a closed pipe (vault BACKLOG #3135).
            memory = not resp.ok and resp.kind == codec.FAIL_MEMORY
            self._reject_unsolicited(
                proc, "after", phase, announced_exit=KillCause.MEMORY_CAP if memory else None
            )
            if not resp.ok:
                if memory:
                    # Reap it now, so the next dispatch starts a fresh one rather than writing to a
                    # worker on its way out (vault BACKLOG #3133), unless its EOF was already queued
                    # and the check above killed it for this cause, so one death counts once.
                    if proc is self._proc:
                        self._kill(proc, KillCause.MEMORY_CAP, phase)
                    # The worker's text names the cap it set, or says it set none.
                    raise SandboxError(
                        f"sandbox {phase} {name!r} ran out of memory, and its worker was "
                        f"recycled: {resp.error}"
                    )
                verdict = "denied" if resp.kind == "denied" else "failed"
                raise SandboxError(f"sandbox {verdict} {phase} {name!r}: {resp.error}")
            return resp.result


def run_sandboxed(
    fn: Callable[[Any], Any],
    payload: object,
    *,
    phase: SandboxPhase,
    name: str,
    run_context: RunContext | None,
    session: SandboxSession | None,
    origin: tuple[str | bytes, str] | None = None,
) -> object:
    """Run ``fn`` on ``payload`` under the isolation policy of ``session`` and return its result.

    With ``session is None`` or ``session.mode is OFF`` this is exactly ``fn(payload)`` — in-process,
    byte-identical, zero overhead (the parity default); nothing above that branch touches ``payload``,
    ``origin``, or the codec. In every other mode (``subprocess``, ``isolated``) the call is
    marshalled to the persistent worker via :meth:`SandboxSession.dispatch`, enforcing the
    forbidden-import / resource caps and raising :class:`SandboxError` on any violation.

    ``origin`` is the ``(raw, content_type)`` the caller built ``payload`` from — pass it **only** when
    the caller derived the payload itself, so the child can rebuild it byte-faithfully; ``None`` makes
    the codec describe the caller's actual object instead."""
    if session is None or session.mode is SandboxMode.OFF:
        return fn(payload)
    rc = run_context if run_context is not None else RunContext()
    return session.dispatch(phase, name, payload, rc, origin=origin)
