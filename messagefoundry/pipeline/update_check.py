# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""No-network MessageFoundry version-update check (#30, ADR 0026 §1).

The MVP — and the only thing built — is a passive, **zero-egress** "pinned-vs-current" diff: it compares
the running :data:`messagefoundry.__version__` against the version recorded in the **installed
distribution metadata** (the ``Version`` of ``importlib.metadata.metadata("messagefoundry")``). No PyPI call, no DNS, no
socket — the comparison reads metadata already present in the install. The result (``current_version`` /
``pinned_version`` / a derived ``update_available`` bool) carries **only version strings** — no message
content, no dependency list, no host data.

:class:`UpdateCheckRunner` clones the established background-monitor pattern of
:class:`~messagefoundry.pipeline.cert_expiry.CertExpiryRunner` /
:class:`~messagefoundry.pipeline.retention.RetentionRunner`: a small, engine-owned, cooperatively-
cancellable task whose ``run_once`` is the one pass, which the loop and any caller await (the loop only
governs cadence). The pass reads the metadata in the runner's own one-thread pool, since the read scans
the import path's directories, and diffs the result on the loop (vault BACKLOG #6836). On a
diff it raises one advisory ``update_available`` AlertSink event and stores the latest result so the
``/status`` field can read it. The live-egress path (ADR 0026 §2) is **not** built here.

Engine-side and dependency-light (stdlib + the alert/version seams only), so it never pulls the API or
console into the engine and adds no new dependency.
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

__all__ = [
    "PinnedVersionUnreadable",
    "UpdateCheckResult",
    "UpdateCheckRunner",
    "compare_versions",
]

log = logging.getLogger(__name__)

#: The package whose version is compared (the running engine), used as the alert/"connection" label.
PACKAGE_NAME = "messagefoundry"
#: How long :meth:`UpdateCheckRunner.stop` waits for a metadata read still running in the runner's
#: thread. A read blocked on a stalled file system can outlast it; stop then logs that and returns.
_STOP_WAIT_SECONDS = 1.0


class PinnedVersionUnreadable(Exception):
    """The installed distribution metadata exists but no version could be read from it (vault
    BACKLOG #6836). The message names the cause through ``safe_exc`` and carries no file content."""


class _ReadCancelledAtStop(Exception):
    """A read :meth:`UpdateCheckRunner.stop` cancelled while it was still queued, so it never ran."""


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

    Raises :class:`PinnedVersionUnreadable` at least when the metadata cannot be read, so the runner
    can keep its previous result rather than clear a known update (vault BACKLOG #6836):
    ``importlib.metadata`` suppresses some read errors, at least ``PermissionError``, and reads such a
    file as empty, so it then names no version; others escape it, at least another ``OSError`` and,
    for a METADATA file that is not UTF-8, ``UnicodeDecodeError``, a ``ValueError``. An error of any
    other kind still propagates; the supervised loop logs it. ``importlib.metadata`` also reads an
    import-path directory it cannot list as one holding no distribution, so such a failure returns
    ``None`` rather than raising, and the runner then records ``pinned_version=None``. The ``Version`` is read with ``.get`` rather than through ``metadata.version``, which for a
    METADATA file with no ``Version`` returns ``None`` with a DeprecationWarning that it will become
    a ``KeyError``, and raises that warning where warnings are errors."""
    cause: str | None = None
    try:
        package = metadata.metadata(PACKAGE_NAME)
    except metadata.PackageNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        cause = safe_exc(exc)
    else:
        pinned = package.get("Version")
        if isinstance(pinned, str):
            return pinned
    # Raised outside the handler, so no exception chain holds the caught error: a
    # UnicodeDecodeError keeps the whole METADATA file on ``.object`` (BACKLOG #1796).
    if cause is not None:
        raise PinnedVersionUnreadable(f"could not read the installed version metadata ({cause})")
    raise PinnedVersionUnreadable(
        "the installed version metadata names no version, or could not be read"
    )


def _log_abandoned_failure(work: asyncio.Future[str | None]) -> None:
    """Log the error an abandoned read's thread ended with, which nothing else reads."""
    if not work.cancelled() and (exc := work.exception()) is not None:
        log.warning(
            "update check: a metadata read whose pass was cancelled failed (%s)", safe_exc(exc)
        )


class UpdateCheckRunner:
    """Periodically runs the no-network version diff and raises an ``update_available`` alert when the
    running build is older than the installed/pinned one. Construct with the ``[update_check]`` settings;
    call :meth:`start`/:meth:`stop` for the supervised loop, or await :meth:`run_once` for a single
    pass (tests); :meth:`stop` also shuts down the pool a lone :meth:`run_once` made.
    :attr:`latest` exposes the most recent result for the ``/status`` field."""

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
        # Vault BACKLOG #6836: the read's own one-thread pool, as CertExpiryRunner keeps, so a read
        # blocked on a stalled share holds none of the default executor's workers, which the rest of
        # the engine shares. Made on first use and shut down by stop().
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None
        # The reads not yet ended, so stop() can wait a bounded time for them.
        self._works: set[asyncio.Future[str | None]] = set()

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
        # The first pass runs at once inside the task, so /status has a result without waiting a full
        # interval, and the metadata read is neither on the event loop nor able to fail engine start
        # (vault BACKLOG #6836).
        self._task = asyncio.create_task(self._run())
        log.info(
            "update check enabled (no-network local diff; every %gs)",
            self._settings.check_interval_seconds,
        )

    async def stop(self) -> None:
        """Signal the loop, await its exit, then wait for a running read to end (idempotent).

        The pool is shut down first, which cancels a read still queued in it; a read already
        running in the runner's thread is then waited for up to :data:`_STOP_WAIT_SECONDS` (vault
        BACKLOG #6836). A read blocked on a stalled file system outlasts that wait: stop logs it and
        returns; the loop's pass is cancelled, so it applies nothing from that read, though a direct
        :meth:`run_once` caller's pass still applies its own read when it ends. That thread is a
        pool worker, which the interpreter joins at exit, so a read that never returns holds the
        process's exit, not this stop. A :meth:`run_once` after the last stop makes a pool that
        only another stop shuts down."""
        self._stop.set()
        task, self._task = self._task, None
        works, self._works = self._works, set()
        # Taken now, so a start() during the wait below makes a fresh pool rather than queue behind
        # this one.
        executor, self._executor = self._executor, None
        if executor is not None:
            # Before the wait, so the wait covers only a read that is running, never a queued one.
            executor.shutdown(wait=False, cancel_futures=True)
        if task is not None:
            task.cancel()
            try:  # noqa: SIM105
                await task
            except asyncio.CancelledError:
                pass
        running = {work for work in works if not work.done()}
        if running:
            await asyncio.wait(running, timeout=_STOP_WAIT_SECONDS)
            if not all(work.done() for work in running):
                log.warning(
                    "update check still reading the installed version metadata %gs after "
                    "stop; stop returns without it",
                    _STOP_WAIT_SECONDS,
                )

    async def _run(self) -> None:
        # One isolated pass at once, then one per interval; an error in a pass is logged and the loop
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

    async def run_once(self) -> UpdateCheckResult:
        """Run the no-network diff once: compare the running version against the installed/pinned one,
        store the result for ``/status``, and emit a single ``update_available`` alert when the running
        build is older. The one pass the supervised loop and every caller await: the metadata read runs
        in the runner's own thread, never on the event loop, and the diff and alert run back on the
        loop (vault BACKLOG #6836). A read that raises :class:`PinnedVersionUnreadable` is logged and
        keeps the previous result, so a transient read failure does not clear a known update; with
        no previous result it records ``pinned_version=None``. A kept result is not marked as kept
        on ``/status``, and raises no alert again. A read that :meth:`stop` cancelled before it ran
        stores nothing and returns the previous result, or with none an unstored
        ``pinned_version=None`` result. Side effects beyond the (best-effort) alert and the stored
        result: the first call makes the runner's one-thread pool, which :meth:`stop` shuts down.
        Never raises on a sink error."""
        try:
            pinned = await self._read_pinned()
        except _ReadCancelledAtStop:
            return self._latest or UpdateCheckResult(
                current_version=self._current_version, pinned_version=None, update_available=False
            )
        except PinnedVersionUnreadable as exc:
            previous = self._latest
            if previous is not None:
                log.warning("update check: %s; keeping the previous result", exc)
                return previous
            log.warning("update check: %s", exc)
            pinned = None
        return self._apply(pinned)

    async def _read_pinned(self) -> str | None:
        """Read the pinned version in the runner's own thread, as CertExpiryRunner reads its files.

        A cancel while the thread runs leaves the read to end on its own; :meth:`stop` waits a
        bounded time for it, and its failure, which nothing else reads, is logged if the loop is
        still running when it ends. A read still queued when :meth:`stop` shuts the pool down never
        runs, and raises :class:`_ReadCancelledAtStop` rather than a ``CancelledError`` into a
        caller nobody cancelled."""
        loop = asyncio.get_running_loop()
        # As asyncio.to_thread does, so the thread logs under the pass's context.
        context = contextvars.copy_context()
        work = loop.run_in_executor(self._pool(), context.run, self._pinned_source)
        self._works.add(work)
        # A read that ended needs no waiting for, so it is not kept until the next stop.
        work.add_done_callback(self._works.discard)
        try:
            await asyncio.wait({work})
        except asyncio.CancelledError:
            work.add_done_callback(_log_abandoned_failure)
            raise
        if work.cancelled():
            raise _ReadCancelledAtStop
        return work.result()

    def _pool(self) -> concurrent.futures.ThreadPoolExecutor:
        """The runner's one-thread pool, made on first use (vault BACKLOG #6836)."""
        if self._executor is None:
            self._executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="update-check"
            )
        return self._executor

    def _apply(self, pinned: str | None) -> UpdateCheckResult:
        """Diff the running version against ``pinned``, store the result, and alert on drift."""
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
