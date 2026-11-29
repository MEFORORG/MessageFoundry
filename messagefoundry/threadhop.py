# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A worker-thread hop that still runs when the default executor refuses it.

:func:`to_thread_or_loop` is :func:`asyncio.to_thread` for a hop whose work must still happen
when the loop's default executor cannot run it: shut down, a broken pool, or no thread it could
start. A reload's rollback is the case it exists for. A refused hop there used to abort the
rollback before the previous graph's inbounds were back up, and a refused hop in the forward
reload failed a reload the graph could have taken (BACKLOG #5755, items 3 to 5).

A refused hop runs on a thread of its own, so it stays off the loop. Only when that thread's
start raises a ``RuntimeError`` does it run on the loop, which blocks the loop for as long as the
work takes, and work that waits on the loop itself, such as a DICOM listener's shutdown joining a
connection thread that is committing through the loop, then stalls until that wait times out.
Either fallback is logged at WARNING every time. Any other fault starting the thread, at least a
``MemoryError``, is not caught here and logs no such WARNING: the hop can fail, run its work on
a thread that began anyway, or strand its caller with the work never run, and docs/SECURITY.md,
at the refused-executor hop list, says when. It is not for author or embedder code, or anything
whose result changes with the thread it runs on. The runner's connector builds have their own
copy of the executor half of this, which also closes what a cancelled build made
(``_build_off_loop`` in :mod:`messagefoundry.pipeline.wiring_runner`), and runs a refused build
on a thread of its own, and on the loop when that thread's start raises, whether or not the
thread began, unless a thread that began has already taken the build.

**Keep this a leaf.** It imports the stdlib and :mod:`messagefoundry.redaction` only, so
``transports/``, ``auth/`` and ``pipeline/`` can all import it."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import functools
import logging
import threading
from collections.abc import Callable
from contextlib import suppress

from messagefoundry.redaction import safe_exc

__all__ = ["to_thread_or_loop"]

log = logging.getLogger(__name__)


async def to_thread_or_loop[**P, T](
    what: str, func: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
) -> T:
    """``func(*args, **kwargs)`` in the default executor, in a copy of the caller's context, as
    :func:`asyncio.to_thread` runs it, or, when the executor never began it, on a thread of its
    own, or on the event loop when that thread's start raises a ``RuntimeError``.
    ``what`` names the hop in the WARNING; it comes first so ``kwargs`` stay ``func``'s own.

    The executor never began it when it refused the work at submit with a ``RuntimeError``, or
    cancelled or failed it with an ``Exception`` while it was queued, for example in
    ``shutdown(cancel_futures=True)``. ``func`` then runs as the
    fallback, with a WARNING naming ``what``, where it runs and the executor's fault, and its own
    result or refusal is the answer. ``func`` never began in those cases, so the fallback never runs
    it twice. A fallback thread whose start raises something other than a ``RuntimeError``, at least
    a ``MemoryError``, gets no such WARNING. Its outcomes include at least: the hop fails with
    ``func`` never run; the hop fails while a thread that began anyway still runs ``func``, so a
    caller that retries it can run it twice; ``func`` never runs and the caller is stranded; or a
    thread that began anyway runs ``func`` and answers the caller. docs/SECURITY.md, at the
    refused-executor hop list, says when. When a pool queued the work and then raised a
    ``RuntimeError`` at submit, failing to start a thread for it, the work is cancelled first, so a
    later dequeue runs nothing, or, if a worker already took it, its own outcome is awaited. Any
    other exception at submit, at least a ``MemoryError`` from the pool's own thread start, fails
    the hop: no fallback runs and the queued work is not cancelled, so a worker that takes it
    later may still run it, with nothing left to take the result. Work queued behind a busy or hung
    pool has not been refused, so the caller waits for it.

    A cancellation of the caller cancels work still queued, so it never runs. Work already
    running, in the executor or on a thread of its own, finishes there, as with
    :func:`asyncio.to_thread`. The thread of its own is a daemon, so a hop still running when the
    interpreter exits does not hold the exit. A fault in the WARNING itself, such as a raising log
    filter, never stops or strands the work (:func:`_warn_refused`)."""
    loop = asyncio.get_running_loop()
    context = contextvars.copy_context()
    call = functools.partial(func, *args, **kwargs)

    def runner(into: concurrent.futures.Future[T]) -> Callable[[], None]:
        def run() -> None:
            if not into.set_running_or_notify_cancel():
                return  # cancelled while queued: it never runs
            try:
                value = context.run(call)
            except BaseException as exc:  # noqa: BLE001 - handed to the awaiting caller
                into.set_exception(exc)
            else:
                into.set_result(value)

        return run

    result: concurrent.futures.Future[T] = concurrent.futures.Future()
    run = runner(result)

    def settle(queued: asyncio.Future[None]) -> None:
        # Work the executor cancelled or failed before run() began leaves ``result`` pending; run
        # it now, so the caller is not left waiting, except where the thread start raises other
        # than a RuntimeError before its thread began, which strands the caller (docs/SECURITY.md,
        # the refused-executor hop list). The fault is read even when ``result`` is done, so
        # asyncio never logs it as an exception nobody retrieved.
        fault = None if queued.cancelled() else queued.exception()
        if result.done():
            return
        if fault is not None and not isinstance(fault, Exception):
            result.set_exception(fault)  # a BaseException that is not an Exception passes through
            return
        started = _start_own_thread(run)
        try:
            _warn_refused(loop, what, fault, on_loop=not started)
        finally:
            if not started:
                run()

    # What the caller awaits, and whether the work runs on the loop here instead.
    awaited: concurrent.futures.Future[T] = result
    on_loop = False
    try:
        queued = loop.run_in_executor(None, run)
    except RuntimeError as exc:  # the executor was shut down, or its pool is broken
        if not result.cancel():
            # A worker already took it, so its own outcome is the answer, awaited below.
            _warn_refused(loop, what, exc, taken=True)
        else:
            awaited = concurrent.futures.Future()
            on_loop = not _start_own_thread(runner(awaited))
            _warn_refused(loop, what, exc, on_loop=on_loop)
    else:
        queued.add_done_callback(settle)
    # Outside the handler, so a refusal ``func`` raises does not carry the executor's fault as
    # its context.
    if on_loop:
        return context.run(call)
    return await asyncio.wrap_future(awaited, loop=loop)


def _start_own_thread(run: Callable[[], None]) -> bool:
    """Start ``run`` on a daemon thread of its own; ``False`` when the start raises a
    ``RuntimeError``. Any other fault from the start, at least a ``MemoryError``, raises."""
    try:
        threading.Thread(target=run, name="threadhop-fallback", daemon=True).start()
    except RuntimeError:
        return False
    return True


def _warn_refused(
    loop: asyncio.AbstractEventLoop,
    what: str,
    fault: BaseException | None,
    *,
    taken: bool = False,
    on_loop: bool = False,
) -> None:
    """Log the WARNING :func:`to_thread_or_loop` gives for an executor ``fault`` (``None`` for a
    cancellation) that met ``what``: where it runs instead, or, when ``taken``, that a worker
    already took it and its own outcome stands.

    It never raises an Exception. A fault in it goes to ``loop``'s exception handler, naming the
    executor's fault by type alone, so the executor's text is not logged unredacted."""
    try:
        cause = f"the executor cancelled the {what}" if fault is None else safe_exc(fault)
        if taken:
            log.warning(
                "the executor failed after a worker took the %s; its own outcome stands: %s",
                what,
                cause,
            )
        else:
            log.warning(
                "the executor never began the %s, so it runs %s: %s",
                what,
                "on the event loop, since no thread could start"
                if on_loop
                else "on its own thread",
                cause,
            )
    except Exception as log_fault:  # noqa: BLE001 - reported to the loop's handler below
        log_fault.__suppress_context__ = True
        kind = "a cancellation" if fault is None else type(fault).__name__
        with suppress(Exception):
            loop.call_exception_handler(
                {
                    "message": f"the WARNING about the {what} failed to log; the executor's "
                    f"fault: {kind}",
                    "exception": log_fault,
                }
            )
