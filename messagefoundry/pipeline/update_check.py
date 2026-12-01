# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""No-network MessageFoundry version-update check (#30, ADR 0026 §1).

The MVP — and the only thing built — is a passive, **zero-egress** "pinned-vs-current" diff: it compares
the running :data:`messagefoundry.__version__` against the version recorded in the **installed
distribution metadata** (``importlib.metadata.version("messagefoundry")``). No PyPI call, no DNS, no
socket — the comparison reads metadata already present in the install. The result (``current_version`` /
``pinned_version`` / a derived ``update_available`` bool) carries **only version strings** — no message
content, no dependency list, no host data.

:class:`UpdateCheckRunner` clones the established background-monitor pattern of
:class:`~messagefoundry.pipeline.cert_expiry.CertExpiryRunner` /
:class:`~messagefoundry.pipeline.retention.RetentionRunner`: a small, engine-owned, cooperatively-
cancellable task whose loop awaits ``run_once``, one async pass, on each interval (the loop only
governs cadence); tests await the same pass with an injected ``pinned_source``. On a diff it raises
one advisory ``update_available`` AlertSink event and stores the latest result so the ``/status``
field can read it. The live-egress path (ADR 0026 §2) is **not** built here.

The metadata read is file I/O, so ``run_once`` runs it in the runner's own one-thread pool, never on
the event loop, and a read that fails keeps the previous result (BACKLOG #6836).

Engine-side and dependency-light (stdlib + the alert/version/redaction seams only), so it never pulls
the API or console into the engine and adds no new dependency.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from importlib import metadata

from messagefoundry import __version__
from messagefoundry.config.settings import UpdateCheckSettings
from messagefoundry.pipeline.alerts import AlertSink, LoggingAlertSink
from messagefoundry.redaction import safe_exc

__all__ = ["UpdateCheckResult", "UpdateCheckRunner", "compare_versions"]

log = logging.getLogger(__name__)

#: The package whose version is compared (the running engine), used as the alert/"connection" label.
PACKAGE_NAME = "messagefoundry"

#: How long :meth:`UpdateCheckRunner.stop` waits for a running metadata read to end. A read blocked on
#: a stalled disk or share can outlast it; stop then logs that and returns.
_STOP_WAIT_SECONDS = 1.0
#: How long a metadata read may run before it is logged as possibly blocked, and again each time.
_SLOW_PASS_SECONDS = 300.0


def _log_abandoned_failure(work: asyncio.Future[str | None]) -> None:
    """Log the error an abandoned read ended with, which nothing else reads."""
    if not work.cancelled() and (exc := work.exception()) is not None:
        log.warning("update check's abandoned metadata read failed (%s)", safe_exc(exc))


@dataclass(frozen=True)
class UpdateCheckResult:
    """The outcome of one no-network version diff (#30). Carries only version strings (no PHI)."""

    current_version: str
    pinned_version: str | None  # None when the installed-distribution metadata can't be read
    update_available: bool


def _parse_release(version: str) -> tuple[int, ...]:
    """Parse the numeric *release* segment of a PEP 440-ish version into an int tuple for ordering.

    Stdlib-only (no ``packaging`` dependency, per ADR 0026 §1): split on a pre-release/build separator
    (``-``/``+``/``a``/``b``/``rc``/dev marker) and read the leading dotted numeric part. Non-numeric or
    empty components are treated as 0, so a malformed version sorts low rather than raising. This is a
    deliberately tolerant comparator: it orders the release tuple (``0.2.9`` < ``0.3.0``) and ignores
    pre-release ordering — adequate for "is the running build older than the pinned one"."""
    # Cut at the first character that begins a non-release segment (epoch is rare; ignored).
    head = version.strip()
    for sep in ("+", "-"):
        head = head.split(sep, 1)[0]
    # Stop the release run at the first non-(digit|dot) char (e.g. the 'a'/'b'/'rc'/'.dev' marker).
    release_chars: list[str] = []
    for ch in head:
        if ch.isdigit() or ch == ".":
            release_chars.append(ch)
        else:
            break
    parts = "".join(release_chars).split(".")
    out: list[int] = []
    for part in parts:
        try:
            out.append(int(part))
        except ValueError:
            out.append(0)
    return tuple(out) or (0,)


def compare_versions(current: str, pinned: str) -> int:
    """Return -1/0/1 for ``current`` <, ==, or > ``pinned`` by release tuple (stdlib-only).

    Shorter tuples are right-padded with zeros so ``0.2`` == ``0.2.0``. Tolerant of malformed input
    (a bad component sorts as 0) so the diff never raises on an odd version string."""
    cur, pin = _parse_release(current), _parse_release(pinned)
    width = max(len(cur), len(pin))
    cur += (0,) * (width - len(cur))
    pin += (0,) * (width - len(pin))
    if cur < pin:
        return -1
    if cur > pin:
        return 1
    return 0


def installed_pinned_version() -> str | None:
    """The version this install pins, from the installed distribution metadata (zero egress).

    Returns ``None`` in a source/checkout run where ``messagefoundry`` isn't installed as a distribution
    (no metadata) — the diff then reports ``update_available=False`` (nothing to compare against).

    A file read: it can block on a slow disk or share, so the runner calls it in its own thread. It
    raises when the metadata is there but cannot be read, at least a ``UnicodeDecodeError`` (a
    :class:`ValueError`) for an undecodable ``METADATA``, measured on Python 3.14, and an
    :class:`OSError` the stdlib's reader does not suppress; :meth:`UpdateCheckRunner.run_once`
    catches both and keeps its previous result (BACKLOG #6836)."""
    try:
        return metadata.version(PACKAGE_NAME)
    except metadata.PackageNotFoundError:
        return None


class UpdateCheckRunner:
    """Periodically runs the no-network version diff and raises an ``update_available`` alert when the
    running build is older than the installed/pinned one. Construct with the ``[update_check]`` settings;
    call :meth:`start`/:meth:`stop` for the supervised loop, or await :meth:`run_once` for one pass,
    the same async pass the loop runs, its metadata read in the runner's own thread (tests inject
    ``pinned_source``). :attr:`latest` exposes the most recent result for the ``/status`` field."""

    def __init__(
        self,
        settings: UpdateCheckSettings,
        *,
        alert_sink: AlertSink | None = None,
        clock: Callable[[], float] = time.time,
        current_version: str = __version__,
        pinned_source: Callable[[], str | None] = installed_pinned_version,
    ) -> None:
        self._settings = settings
        # Default to the logging sink so an available update is at least visible without a notifier.
        self._alert_sink: AlertSink = alert_sink or LoggingAlertSink()
        self._clock = clock
        self._current_version = current_version
        # Injected so tests can drive the "pinned" side without an install (and a future live mode can
        # swap in a hardened, env-clamped egress source — ADR 0026 §2 — without touching the loop).
        self._pinned_source = pinned_source
        self._latest: UpdateCheckResult | None = None
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        # The metadata read's own one-thread pool, as CertExpiryRunner keeps one (vault BACKLOG
        # #5885), so a read blocked on a stalled disk or share holds none of the default executor's
        # workers, which the rest of the engine shares. Made on first use and shut down by stop().
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None
        # The running read, so stop() can wait for it, within _STOP_WAIT_SECONDS.
        self._work: asyncio.Future[str | None] | None = None

    @property
    def enabled(self) -> bool:
        """True when ``[update_check].enabled``. When False, :meth:`start` spawns no task and
        :attr:`latest` stays ``None`` (no ``/status`` field, no alert) — off-switch byte-identical."""
        return self._settings.enabled

    @property
    def latest(self) -> UpdateCheckResult | None:
        """The most recent :class:`UpdateCheckResult`, or ``None`` before the first pass / when disabled.
        Read by the ``/status`` endpoint to surface the additive update field."""
        return self._latest

    # --- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        """Spawn the supervised diff loop (no-op when disabled)."""
        if self._task is not None:
            return
        if not self.enabled:
            log.debug("update check disabled ([update_check].enabled=false); not starting")
            return
        self._stop.clear()
        # The loop's first pass runs at once, so /status has a result without waiting a full
        # interval. It runs in the task, not here: its metadata read is file I/O, and start() is
        # called on the event loop by Engine.start, which a failed read must not abort (BACKLOG
        # #6836).
        self._task = asyncio.create_task(self._run())
        log.info(
            "update check enabled (no-network local diff; every %gs)",
            self._settings.check_interval_seconds,
        )

    async def stop(self) -> None:
        """Signal the loop, await its exit, then wait for a running metadata read (idempotent).

        A read blocked on a stalled disk or share outlasts the :data:`_STOP_WAIT_SECONDS` wait: stop
        logs it and returns, as :meth:`CertExpiryRunner.stop
        <messagefoundry.pipeline.cert_expiry.CertExpiryRunner.stop>` does. That thread is a pool
        worker, which the interpreter joins at exit, so a read that never returns holds the process's
        exit, not this stop.

        A cancel of this stop is absorbed, in both waits, as it was before the read moved off the
        loop: Engine.stop awaits this stop outside its guarded teardown, so a cancel passed on here
        would skip the store close that follows."""
        self._stop.set()
        task, self._task = self._task, None
        work, self._work = self._work, None
        # Taken now, so a start() during the wait below makes a fresh pool rather than queue behind
        # this one, and a cancelled stop still shuts it down.
        executor, self._executor = self._executor, None
        try:
            if task is not None:
                task.cancel()
                try:  # noqa: SIM105
                    await task
                except asyncio.CancelledError:
                    pass  # the loop's own cancel, or this stop's, absorbed as the docstring says
            if work is not None and not work.done():
                started = asyncio.get_running_loop().time()
                try:  # noqa: SIM105
                    await asyncio.wait({work}, timeout=_STOP_WAIT_SECONDS)
                except asyncio.CancelledError:
                    pass  # absorbed as the docstring says; the pool is still shut down below
                if not work.done():
                    # The time actually waited, which a cancel cuts short of _STOP_WAIT_SECONDS.
                    log.warning(
                        "update check still reading the installed version metadata %.3gs after "
                        "stop; it ends with that read",
                        asyncio.get_running_loop().time() - started,
                    )
        finally:
            if executor is not None:
                executor.shutdown(wait=False, cancel_futures=True)

    async def _run(self) -> None:
        # One isolated pass per interval, the first at once; an error in a pass is logged and the loop
        # continues (a version diff must never take the engine down). Cooperatively cancellable via
        # _stop.
        while not self._stop.is_set():
            try:
                await self.run_once()
            except Exception:
                log.exception("update check failed; will retry next interval")
            await self._sleep(self._settings.check_interval_seconds)

    async def _sleep(self, delay: float) -> None:
        """Sleep up to ``delay``, waking immediately on stop (so shutdown isn't held by the interval)."""
        try:  # noqa: SIM105
            await asyncio.wait_for(self._stop.wait(), delay)
        except TimeoutError:
            pass

    # --- one pass ------------------------------------------------------------

    async def run_once(self) -> UpdateCheckResult | None:
        """Run the no-network diff once: compare the running version against the installed/pinned one,
        store the result for ``/status``, and emit a single ``update_available`` alert when the running
        build is older. The loop and a direct caller both run this one pass, so no path reads the
        metadata on the event loop: the read runs in the runner's own thread, and the comparison, the
        stored result and the alert on the loop. Pure of side effects beyond the (best-effort) alert +
        the stored result. Never raises on a sink error.

        A read that fails with :class:`OSError` or :class:`ValueError`, or that finds no version after
        an earlier pass found one, is logged and the previous result is kept and returned, so a read
        that fails for a moment does not clear a known update (BACKLOG #6836); before any pass has
        succeeded that is ``None``."""
        try:
            pinned = await self._read_pinned()
        except (OSError, ValueError) as exc:
            log.warning(
                "update check could not read the installed version metadata (%s); keeping the "
                "previous result until the next pass",
                safe_exc(exc),
            )
            return self._latest
        if pinned is None and self._latest is not None and self._latest.pinned_version is not None:
            # The stdlib reader returns None, rather than raise, for a METADATA it cannot read
            # (a PermissionError, as under a scanner's lock) or that is missing mid-upgrade. After a
            # pin was seen, None is such a read, not a source checkout, so it keeps the known result.
            log.warning(
                "update check found no installed version metadata where it read %s before; "
                "keeping the previous result until the next pass",
                self._latest.pinned_version,
            )
            return self._latest
        update_available = pinned is not None and (
            compare_versions(self._current_version, pinned) < 0
        )
        result = UpdateCheckResult(
            current_version=self._current_version,
            pinned_version=pinned,
            update_available=update_available,
        )
        self._latest = result
        if update_available and pinned is not None:
            # The sink contract is never-raise, but be defensive — an alert failure must not abort the
            # pass that produced it (and the /status field stays authoritative regardless).
            try:
                self._alert_sink.update_available(
                    PACKAGE_NAME,
                    current_version=self._current_version,
                    pinned_version=pinned,
                )
            except Exception:
                log.warning("update_available alert sink failed", exc_info=True)
        return result

    async def _read_pinned(self) -> str | None:
        """Call the pinned source in the runner's own thread and return what it returned.

        Awaited with :func:`asyncio.wait` rather than directly, so a cancelled pass leaves the read
        running for :meth:`stop` to wait on, instead of marking it done while its thread still
        reads."""
        loop = asyncio.get_running_loop()
        # As asyncio.to_thread does, so the thread logs under the pass's context.
        context = contextvars.copy_context()
        work: asyncio.Future[str | None] = loop.run_in_executor(
            self._pool(), context.run, self._pinned_source
        )
        self._work = work
        started = loop.time()
        try:
            while not work.done():
                await asyncio.wait({work}, timeout=_SLOW_PASS_SECONDS)
                if not work.done():
                    # A read blocked on a stalled disk or share would otherwise stop the check
                    # without a word, and /status would keep serving the last result.
                    log.error(
                        "update check still reading the installed version metadata after %gs: the "
                        "read may be blocked, and no later pass runs until it returns",
                        loop.time() - started,
                    )
            return work.result()
        except asyncio.CancelledError:
            # Nobody reads the abandoned read's outcome, so it is logged here if it raised.
            work.add_done_callback(_log_abandoned_failure)
            raise
        finally:
            if work.done() and self._work is work:
                self._work = None

    def _pool(self) -> concurrent.futures.ThreadPoolExecutor:
        """The runner's one-thread pool, made on first use."""
        if self._executor is None:
            self._executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="update-check"
            )
        return self._executor
