# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Process-level last-resort error handling (ASVS 16.5.4).

Per-request (the API catch-all 500) and per-lane (the pipeline workers + framed listeners) handlers
already exist; this adds the **process** backstop. Any asyncio task/callback exception that nothing
awaited, any uncaught main-thread exception, and any exception that escapes a **non-main thread's**
``run()``, is routed through :func:`~messagefoundry.redaction.safe_exc` to the log — so a
genuinely-unhandled error can never escape as a raw traceback (which could quote a PHI-bearing
argument) or die silently. It only fires for otherwise-unhandled errors; normal flow is untouched.

The four hooks are separate stdlib surfaces and installing one does not cover another: the asyncio
loop handler sees only loop tasks/callbacks, ``sys.excepthook`` only the main thread,
``threading.excepthook`` only the others, and ``sys.unraisablehook`` only an exception Python had
nowhere to raise, such as one from a ``__del__`` or a collected generator's ``finally``.
"""

from __future__ import annotations

import atexit
import logging
import os
import queue
import sys
import threading
from types import TracebackType
from typing import TYPE_CHECKING, Any

from messagefoundry.redaction import safe_exc

if TYPE_CHECKING:  # annotations only -- see the runtime note on install_loop_exception_handler
    import asyncio
    from collections.abc import Coroutine
    from concurrent.futures import ThreadPoolExecutor

_log = logging.getLogger("messagefoundry.last_resort")


def _handle_loop_exception(loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
    """asyncio loop exception handler: log an otherwise-unhandled task/callback error, PHI-redacted."""
    exc = context.get("exception")
    where = str(context.get("message") or "unhandled asyncio exception")
    if isinstance(exc, BaseException):
        _log.error("last-resort: %s (%s)", safe_exc(exc), where)
    else:
        _log.error("last-resort: %s", where)


def install_loop_exception_handler(loop: asyncio.AbstractEventLoop | None = None) -> None:
    """Route otherwise-unhandled asyncio task/callback exceptions through ``safe_exc`` → the log.
    Call from within the running loop (the serving lifespan does this at startup).

    ``asyncio`` IS IMPORTED HERE, NOT AT MODULE SCOPE, AND THAT IS A COST DECISION. Since BACKLOG
    #1674 the CLI installs the sync and thread hooks from ``main()`` for **every** subcommand, so
    importing this module is now on the fast introspection path (``validate``, and the toolkit's
    ``hl7schema`` and ``lens schema``) that ``__main__``'s docstring promises to keep cheap. The package root does not
    load ``asyncio``, so at module scope it was a net-new import. Measured on Windows/3.14 against a
    documented 335-399 ms budget for those subcommands, marginal cost of importing this module with
    the root already loaded: **30.3 / 31.8 / 40.2 ms at module scope, 0.46 / 0.47 / 0.48 ms here**
    (1 module added instead of the whole ``asyncio`` tree). ``threading`` is already loaded by the
    root, so that half was always free; this half was not.

    MEASURE THIS WITH WARM BYTECODE. The first import after editing this file recompiles it and read
    31.2 ms -- indistinguishable from the regression this removes, and it is an artifact of the edit.

    THE LOOP FUNCTIONS DO NOT RUN ONLY UNDER ``serve`` ANY MORE. This text used to say they did.
    Since BACKLOG #1789, :func:`run_guarded` runs every other loop the engine starts: at least a
    dozen CLI subcommands and the library entry points they call. So the lazy import matters twice.
    Importing this module stays cheap, and ``asyncio`` loads only when a loop is about to start,
    which means the caller needs ``asyncio`` anyway.
    """
    import asyncio

    (loop or asyncio.get_running_loop()).set_exception_handler(_handle_loop_exception)


def run_guarded[T](
    coro: Coroutine[Any, Any, T], *, default_executor: ThreadPoolExecutor | None = None
) -> T:
    """``asyncio.run(coro)``, with :func:`_handle_loop_exception` installed on the loop it creates.

    ``default_executor``, when given, becomes that loop's default executor before it runs anything,
    so ``asyncio.run``'s closing wait for it is whatever its ``shutdown`` waits: ``supervise`` passes
    one that bounds the wait (BACKLOG #5894).

    Use this for EVERY event loop the engine starts, except the one uvicorn owns (BACKLOG #1789).
    That loop gets the handler from the API lifespan. Any other loop would otherwise report a task
    exception nothing awaited through the stdlib default, which prints the raw exception text. That
    includes loops started while ``serve`` runs: the scheduled backup's full restore-verify opens a
    nested loop in a worker thread, and the lifespan's handler does not reach it.

    The handler is set in the ``loop_factory``, before the loop runs anything, so no task can raise
    first. It could not be hoisted to ``main()`` the way the sync and thread hooks were (#1674): it
    is per loop, and no loop exists there yet. ``tests/test_last_resort.py`` fails on at least the
    common ways to start a loop directly under ``messagefoundry/``: ``asyncio.run``, an aliased
    ``asyncio``, ``Runner``, ``new_event_loop`` and ``run_until_complete``. It is a syntax check, so
    it cannot see every spelling. ``asyncio`` is imported here for the cost reason given on
    :func:`install_loop_exception_handler`."""
    import asyncio

    def _loop_with_handler() -> asyncio.AbstractEventLoop:
        loop = asyncio.new_event_loop()
        install_loop_exception_handler(loop)
        if default_executor is not None:
            loop.set_default_executor(default_executor)
        return loop

    return asyncio.run(coro, loop_factory=_loop_with_handler)


def _excepthook(
    exc_type: type[BaseException], exc: BaseException, tb: TracebackType | None
) -> None:
    """``sys.excepthook``: log an uncaught main-thread exception PHI-redacted, never a raw traceback."""
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc, tb)  # Ctrl-C is a clean interrupt, not an error to redact
        return
    report_uncaught(exc)


def report_uncaught(exc: BaseException) -> str:
    """Log ``exc`` as an uncaught exception, PHI-redacted, and return the redacted text.

    This is the one rendering of an uncaught exception. :func:`_excepthook` uses it, and so does the
    CLI's dispatch-level catch in ``messagefoundry.__main__.main`` (BACKLOG #1863). That catch has to
    stop the exception reaching ``sys.excepthook``, so it could not print a ``--json`` error object
    otherwise. Sharing this function keeps the stderr line identical either way, and hands the
    caller the SAME redacted text for stdout. A caller must never format the exception itself: its
    message can quote a PHI-bearing value (ASVS 16.5.4)."""
    text = safe_exc(exc)
    _log.critical("last-resort: uncaught exception: %s", text)
    return text


def install_excepthook() -> None:
    """Replace ``sys.excepthook`` so an uncaught main-thread exception is logged PHI-redacted instead of
    printed as a raw traceback (which could quote a PHI-bearing value) to stderr."""
    sys.excepthook = _excepthook


def _thread_excepthook(args: threading.ExceptHookArgs) -> None:
    """``threading.excepthook``: log an exception that escaped a **non-main thread's** ``run()``
    PHI-redacted, instead of letting the stdlib default print a raw traceback to stderr.

    ``sys.excepthook`` does not cover this — the interpreter routes a thread's escaping exception to
    ``threading.excepthook`` and nowhere else — so the redaction guarantee already in force on the main
    thread must be installed a second time to reach the others (BACKLOG #1055).

    The concrete engine threads include **at least** the sandbox session's two per-worker daemon
    drains — the raw stdout frame reader (``SandboxSession._reader_loop``) and the stderr relay
    (``_StderrRelay.run``, ADR 0176) — each of whose ``except`` clauses catches only ``OSError`` by
    design; anything else escapes ``run()`` and lands here, and the bytes either one was mid-read on
    are message-derived. Both threads are named for their pipe, their inbound and their worker
    generation, so ``args.thread.name`` below identifies which one died. ``SystemExit`` is ignored as the
    stdlib default ignores it — a thread calling ``sys.exit()`` is a clean exit, not an error to
    report.
    """
    if args.exc_value is None or issubclass(args.exc_type, SystemExit):
        return
    where = args.thread.name if args.thread is not None else "<unknown>"
    _log.critical(
        "last-resort: uncaught exception in thread %r: %s", where, safe_exc(args.exc_value)
    )


def install_thread_excepthook() -> None:
    """Replace ``threading.excepthook`` so an exception escaping a non-main thread is logged
    PHI-redacted instead of printed as a raw traceback to stderr."""
    threading.excepthook = _thread_excepthook


#: Reports the unraisable hook has rendered and not yet logged, or an Event a flush waits on. A
#: ``SimpleQueue``, because its ``put`` is documented as reentrant: the hook can run on any thread,
#: at any point, including inside code that holds a lock (BACKLOG #4035).
_unraisable_reports: queue.SimpleQueue[tuple[str, str] | threading.Event] = queue.SimpleQueue()
_reporter_lock = threading.Lock()
_reporter: threading.Thread | None = None


def _where(unraisable: sys.UnraisableHookArgs) -> str:
    """Where an unraisable exception was raised: the innermost frame's qualified function name, file
    name and line. That is code, never data. Python passes ``object=None`` for a ``__del__``, a
    generator's ``finally`` and a weakref callback, and puts the place in ``err_msg``, which can
    hold an object's ``repr``, so the traceback is read instead."""
    tb = unraisable.exc_traceback
    if tb is not None:
        while tb.tb_next is not None:
            tb = tb.tb_next
        code = tb.tb_frame.f_code
        return f"{code.co_qualname} ({os.path.basename(code.co_filename)}:{tb.tb_lineno})"
    owner = unraisable.object
    return "<unknown>" if owner is None else f"an object of type {type(owner).__qualname__}"


def _log_unraisable(where: str, text: str) -> None:
    _log.error("last-resort: unraisable exception in %r: %s", where, text)


def _report_unraisables() -> None:
    """The reporter thread's loop: log each report, and set each flush's Event once those ahead of
    it are logged."""
    while True:
        item = _unraisable_reports.get()
        if isinstance(item, threading.Event):
            item.set()
        else:
            _log_unraisable(*item)


def _reporter_running() -> bool:
    # False in a child made by fork, where the thread object survives but the thread does not.
    return _reporter is not None and _reporter.is_alive()


def _flush_unraisable_reports(timeout: float = 2.0) -> None:
    """Log every report still queued. Registered with ``atexit``, so a report made just before the
    process ends is not lost with the daemon reporter. Where the reporter is gone, the reports are
    logged on this thread."""
    if _reporter_running():
        done = threading.Event()
        _unraisable_reports.put(done)
        if done.wait(timeout):
            return
    while True:
        try:
            item = _unraisable_reports.get_nowait()
        except queue.Empty:
            return
        if isinstance(item, threading.Event):
            item.set()
        else:
            _log_unraisable(*item)


def _start_unraisable_reporter() -> None:
    global _reporter
    with _reporter_lock:
        if _reporter_running():
            return
        _reporter = threading.Thread(
            target=_report_unraisables, name="messagefoundry-unraisable-reporter", daemon=True
        )
        _reporter.start()
        atexit.unregister(_flush_unraisable_reports)
        atexit.register(_flush_unraisable_reports)


def _unraisablehook(unraisable: sys.UnraisableHookArgs) -> None:
    """``sys.unraisablehook``: report an exception Python could not raise, PHI-redacted (BACKLOG
    #4035).

    Python sends here an exception it has nowhere to raise: one from a ``__del__``, from a
    generator's ``finally`` run when the generator is collected, from a weakref callback, or from an
    audit hook. The stdlib default writes the exception's text and traceback to stderr, and either
    can quote a value the code was holding. A refused ``accepts=`` verdict's ``finally`` is one such
    case (``config.wiring.accepts_verdict``). This keeps the type and the redacted text from
    :func:`safe_exc`, and names the place by :func:`_where`, never by ``err_msg`` or an object's
    ``repr``, which is author code and can render a field value.

    IT DOES NOT LOG ON THE CALLING THREAD. Python calls it wherever a collection or a decref lands,
    which can be inside code holding a lock that is not reentrant, such as a ``queue.Queue``'s in
    the log forwarder. A log call from there could wait on its own thread forever. So it renders,
    queues the report on a ``SimpleQueue`` and returns, and a daemon thread logs it, as
    :mod:`messagefoundry.remotedebug` does for its refusals. Only where that thread is not running,
    as in a child made by ``fork``, does it log here. It never raises: a failure to render the
    exception leaves its type name alone, since a raise from here would reach the stdlib default.

    Like the default, this reports and returns, so the exception is still ignored. A
    ``MemoryError``, ``SystemExit`` or ``KeyboardInterrupt`` that arrives here is reported and does
    not end the process."""
    exc_type = unraisable.exc_type
    try:
        exc = unraisable.exc_value
        text = safe_exc(exc) if exc is not None else exc_type.__name__
        where = _where(unraisable)
    except Exception:  # noqa: BLE001 - never-raise: see the docstring
        text = f"{getattr(exc_type, '__name__', '<unknown type>')} (its text could not be rendered)"
        where = "<unknown>"
    if _reporter_running():
        _unraisable_reports.put((where, text))
    else:
        _log_unraisable(where, text)


def install_unraisablehook() -> None:
    """Route an unraisable exception through :func:`_unraisablehook` in place of the stdlib default.

    It replaces only the stdlib default, ``sys.__unraisablehook__``. A hook anyone else put in, such
    as a test runner's or an embedding host's, is left alone, and so is this one when it is already
    in. The remote-debug guard's quiet wrapper goes on at import of ``messagefoundry.__main__``,
    before :func:`run_cli <messagefoundry.cli_common.run_cli>` runs, and it hands every report but
    its own refusal to the hook it wraps. So where it stands, the default beneath it is replaced,
    through :func:`messagefoundry.remotedebug.put_beneath_quiet_wrapper`, and the wrapper stays in
    front. That module is read from ``sys.modules`` rather than imported: where nothing loaded it,
    no wrapper of it can stand, and the tray, which does not import it, pays nothing for it. The
    reporter thread the hook logs from starts here."""
    if sys.unraisablehook is sys.__unraisablehook__:
        _start_unraisable_reporter()
        sys.unraisablehook = _unraisablehook
        return
    remotedebug = sys.modules.get("messagefoundry.remotedebug")
    if remotedebug is not None and remotedebug.put_beneath_quiet_wrapper(_unraisablehook):
        _start_unraisable_reporter()


def install_process_hooks() -> None:
    """Install the three process-wide last-resort hooks: ``sys.excepthook``, ``threading.excepthook``
    and ``sys.unraisablehook``.

    :func:`run_cli <messagefoundry.cli_common.run_cli>` calls this for every command line. So does
    each shipped process that does not go through it: at least the sandbox worker child, the
    supervisor's config-preflight child and the tray (BACKLOG #4035). The loop handler is per loop
    and is installed by :func:`run_guarded` and the API lifespan instead. The three are looked up on
    this module at call time, so a test that patches one of them here still reaches this call."""
    install_excepthook()
    install_thread_excepthook()
    install_unraisablehook()
