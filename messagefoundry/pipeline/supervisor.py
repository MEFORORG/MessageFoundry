# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Subprocess supervisor for L3 multi-process sharding.

``messagefoundry supervise`` discovers the shard ids declared in a config dir (see
:mod:`messagefoundry.pipeline.sharding`) and spawns ONE ``messagefoundry serve --shard <id>``
subprocess per shard, each on its own API port (``<base>+offset``). More than one engine shard must
share ONE server-DB store (ADR 0063, :func:`~messagefoundry.pipeline.sharding.require_unified_store`),
so the per-shard ``--db`` path (``<stem>_<id>.db``, the SQLite ``[store].path``) is not read by any
store a multi-shard fleet can run on; a single shard keeps the bare base path. It then **monitors**
the children on the asyncio loop, **restarts** any that exit unexpectedly, and on a shutdown signal
**stops them all cleanly**: ask, wait ``terminate_grace`` seconds, then force whatever is still
running.

Restarts back off (vault BACKLOG #2773). A child that exits within ``stable_uptime`` seconds of its
start is a FAST exit: each one in a row doubles the delay before the next launch, from
``restart_backoff_initial`` up to ``restart_backoff_max``, and ``crash_loop_limit`` of them in a row
trip the crash-loop breaker for THAT shard: it is not relaunched again, the ERROR line names it and
its exit history, and it stays listed in :attr:`Supervisor.crash_looped`. The other shards keep
running, so one shard's start-up failure is not a fleet outage (a crash in one supervised task stays
isolated). Of the crash-loop outcomes, only every engine shard having tripped makes ``supervise`` return
non-zero (1); ``supervise`` returns 3 when it returns with :attr:`Supervisor.drain_failure` set
(:func:`supervise` lists every code). The supervisor has
no store and so no alert store; the ERROR log is its alert, and its CRL reload's only sink logs
(:func:`_supervisor_crl_alert_sink`). A child that ran for ``stable_uptime``
resets both. Without this a start-up failure neither config load reproduces (a
store that cannot be reached, a port in use, a ``serve`` gate refusing) would relaunch in a tight
loop, each pass a full interpreter start and config load.

Why a supervisor (and not just N hand-run ``serve`` commands): an operator tags connections with a
shard name and runs one command; the supervisor turns the shard discovery into a fixed, reproducible
set of subprocess invocations (deterministic db file + port per shard), keeps the set alive, and
tears it down together. A single (default) shard yields a single subprocess — identical behaviour to
a plain ``serve``, so sharding is opt-in and invisible until used.

Concurrency: every child is an :class:`asyncio.subprocess.Process`; the supervise loop is pure
asyncio (no blocking the loop, cooperative cancellation). Each shard has a watcher task that races
its child's exit against the stop event and relaunches on a crash, so either :meth:`Supervisor.stop`
or a cancellation ends the watchers and the supervisor then drains the children.

Deferred (noted for follow-up, not built here): per-shard structured logging aggregation and
graceful in-flight drain on restart.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import math
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import wait as wait_for_futures
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from messagefoundry import proctree
from messagefoundry.childenv import engine_environment, python_child_argv
from messagefoundry.config.settings import StoreBackend
from messagefoundry.config.wiring import Registry, load_config
from messagefoundry.controlchars import scrub_control_chars
from messagefoundry.pipeline import _config_preflight
from messagefoundry.pipeline.sharding import (
    join_shard_names,
    require_converging_transform_state,
    require_unified_store,
    shard_ids,
)
from messagefoundry.store.base import backend_converges_transform_state

if TYPE_CHECKING:
    from messagefoundry.pipeline.alerts import AlertSink
    from messagefoundry.pipeline.crl_reload import CrlReloadRunner

logger = logging.getLogger(__name__)

#: How long (seconds) to wait for a child to exit after a terminate() before escalating to kill().
DEFAULT_TERMINATE_GRACE = 10.0

#: How long (seconds) ``supervise``'s loop waits at teardown for its worker-thread calls
#: (:class:`TeardownBoundedExecutor`, BACKLOG #5894). Its own knob, not ``terminate_grace``.
TEARDOWN_JOIN_TIMEOUT = 10.0

#: Restart backoff (vault BACKLOG #2773): the delay before relaunching after the first fast exit, and
#: the cap the doubling stops at. Ten fast exits in a row span about four minutes of retrying.
DEFAULT_RESTART_BACKOFF_INITIAL = 1.0
DEFAULT_RESTART_BACKOFF_MAX = 60.0
#: A child that ran at least this long (seconds) was not crash-looping: its exit resets the backoff.
DEFAULT_STABLE_UPTIME = 60.0
#: This many fast exits in a row trip the crash-loop breaker, and the shard is not relaunched again.
DEFAULT_CRASH_LOOP_LIMIT = 10


@dataclass(frozen=True)
class ShardSpec:
    """The fixed launch parameters for one shard's subprocess.

    ``db_path`` and ``port`` are derived deterministically from the supervisor's merged
    ``[store].path`` and ``[api].port`` (which ``--db`` and ``--base-port`` override) so a restart
    re-attaches to the SAME store and re-binds the SAME API port. ``argv`` is the full command
    line: :func:`messagefoundry.childenv.python_child_argv` for ``messagefoundry``, then
    ``serve ...``. That function says how the shard imports this build without searching the
    working directory.
    """

    shard: str
    db_path: str
    port: int
    argv: tuple[str, ...]


def base_names_no_stem(db_base: str) -> bool:
    """Whether ``db_base``, as written, is empty, ends in a ``.`` or ``..`` part, or names only a
    drive, root or share, so it has no stem for each engine shard's ``<stem>_<shard>`` name
    (BACKLOG #5817). On Windows a backslash also separates parts. A trailing separator after a real
    name is not one of these: pathlib drops it, and the name before it is the stem.

    A drive, root or share (``C:/``, ``C:``, ``/``, ``//srv/share/``) is tested through pathlib's
    own empty ``name``, the case in which ``Path.with_name`` raises a ``ValueError`` that quotes the
    path; testing it here lets the caller refuse it with the value withheld instead."""
    if db_base == "":
        return True
    parts = re.split(r"[\\/]", db_base) if os.name == "nt" else db_base.split("/")
    last = next((part for part in reversed(parts) if part), "")
    return last in ("", ".", "..") or Path(db_base).name == ""


def _shard_db_path(db_base: str, shard: str, *, single: bool) -> str:
    """Per-shard SQLite file: ``<stem>_<shard><suffix>`` (e.g. ``mefor_a.db``).

    A single default shard keeps the bare base path (so a non-sharded deployment's db file name is
    unchanged), making ``supervise`` on an untagged config byte-identical to ``serve --db <base>``.
    """
    if single:
        return db_base
    if base_names_no_stem(db_base):
        # A server store's [store].path may name a directory, and with --db no longer defaulted
        # that path is the base (BACKLOG #5817). "", a last part of "." or "..", or a bare drive,
        # root or share has no stem to derive each engine shard's name from, so several engine
        # shards are refused, before Path.with_name could raise an error quoting the path. A
        # trailing separator after a real name ("state/") still derives from that name.
        raise ValueError(
            "--db or [store].path is empty, ends in a '.' or '..' part, or names only a drive, "
            "root or share (value withheld); several engine shards each derive their file name "
            "from its last part, so name a file, e.g. 'messagefoundry.db'"
        )
    p = Path(db_base)
    return str(p.with_name(f"{p.stem}_{shard}{p.suffix}"))


def build_shard_specs(
    shard_list: Sequence[str],
    *,
    config: str,
    db_base: str,
    base_port: int,
    env: str | None = None,
    service_config: str | None = None,
    project_root: str | None = None,
    extra_serve_args: Sequence[str] = (),
    python_executable: str | None = None,
) -> list[ShardSpec]:
    """Derive a deterministic :class:`ShardSpec` per shard (db file + port + argv).

    Ports are assigned ``base_port + i`` in the SORTED shard order, so the mapping is stable across
    runs (a given shard always gets the same port). A single default shard keeps ``base_port`` and
    the bare ``db_base`` so it matches a plain ``serve``. ``python_executable`` defaults to
    :data:`sys.executable` (the same interpreter, so the child shares this venv).
    """
    ordered = sorted(shard_list)
    single = len(ordered) <= 1
    # A single engine shard binds base_port as `serve` binds [api].port, 0 included. Several count
    # up from it, so 0 (one ephemeral port, then 1, 2, ...) or a last port past 65535 names no
    # port each can bind; refused here rather than left to crash-loop.
    lowest = 0 if single else 1
    if not lowest <= base_port <= 65536 - max(len(ordered), 1):
        raise ValueError(
            f"API port {base_port} gives {len(ordered)} engine shard(s) ports "
            f"{base_port}..{base_port + len(ordered) - 1}; each needs a port from {lowest} to "
            "65535"
        )
    specs: list[ShardSpec] = []
    for i, shard in enumerate(ordered):
        port = base_port + i
        db_path = _shard_db_path(db_base, shard, single=single)
        argv = [
            *python_child_argv("messagefoundry", executable=python_executable),
            "serve",
            "--config",
            config,
            "--shard",
            shard,
            # One token: a store path from [store].path or MEFOR_STORE_PATH may start with "-",
            # which as a separate token argparse would take for an option (BACKLOG #5817).
            f"--db={db_path}",
            "--port",
            str(port),
        ]
        if env is not None:
            argv += ["--env", env]
        if service_config is not None:
            argv += ["--service-config", service_config]
        if project_root is not None:
            # Anchor each shard's environments/<env>.toml resolution. By default that resolves against
            # the child's CWD (config/environments.py), so a spawned `serve --env <e>` can miss the env
            # value file; forwarding --project-root makes `supervise --env <e>` resolve it consistently.
            argv += ["--project-root", project_root]
        argv += list(extra_serve_args)
        specs.append(ShardSpec(shard=shard, db_path=db_path, port=port, argv=tuple(argv)))
    return specs


def discover_shard_specs(
    config: str,
    *,
    store_backend: StoreBackend,
    db_base: str,
    base_port: int,
    env: str | None = None,
    service_config: str | None = None,
    project_root: str | None = None,
    extra_serve_args: Sequence[str] = (),
    python_executable: str | None = None,
    registry_guard: Callable[[Registry], None] | None = None,
) -> list[ShardSpec]:
    """Load the config, discover its shard ids, and build a :class:`ShardSpec` per shard.

    Raises ``WiringError``/``FileNotFoundError`` from :func:`load_config` if the config is invalid,
    and ``ValueError`` if the graph declares no inbound connections (nothing to supervise), or if a
    ``>1``-shard config is on SQLite (the no-split-store guard — see :func:`require_unified_store`)
    or on a store that cannot converge transform state (:func:`require_converging_transform_state`).

    ``registry_guard`` is called with the whole graph after those checks, and refuses it by raising
    ``WiringError``. It is for a refusal each engine shard would make of that same graph, so the
    fleet refuses once instead of restarting engine shards that cannot start (vault BACKLOG
    #2368).
    """
    registry = load_config(config)
    ids = shard_ids(registry)
    if not ids:
        raise ValueError(
            f"config {config!r} declares no inbound connections — nothing to supervise"
        )
    # No-split-store guard (ADR 0063): >1 shard on SQLite would fan the message store into one file per
    # shard. Refuse it here — a sharded deployment must share ONE unified server-DB store.
    require_unified_store(store_backend, ids)
    # BACKLOG #5984: each engine shard would refuse this graph over a store that cannot converge
    # transform state, so the fleet refuses once rather than restarting engine shards that cannot start.
    require_converging_transform_state(
        store_backend, ids, converges=lambda: backend_converges_transform_state(store_backend)
    )
    if registry_guard is not None:
        registry_guard(registry)
    return build_shard_specs(
        ids,
        config=config,
        db_base=db_base,
        base_port=base_port,
        env=env,
        service_config=service_config,
        project_root=project_root,
        extra_serve_args=extra_serve_args,
        python_executable=python_executable,
    )


#: The module the pre-flight child runs, and how long (seconds) it may take to load the config.
_PREFLIGHT_MODULE = _config_preflight.__name__
PREFLIGHT_SECONDS = 120.0
#: How long (seconds) an ended pre-flight child is waited for before it is left behind.
_PREFLIGHT_EXIT_WAIT = 5.0


async def _end_preflight_child(process: asyncio.subprocess.Process) -> None:
    """Kill the pre-flight child and reap it, within :data:`_PREFLIGHT_EXIT_WAIT` seconds.

    A child that has already exited makes ``kill()`` raise :class:`ProcessLookupError`, and a refused
    kill raises :class:`OSError`; neither replaces the caller's own outcome. The wait is bounded so a
    child that a refused kill left running cannot hang the supervisor's start or its shutdown."""
    try:
        process.kill()
    except ProcessLookupError:
        logger.debug("pre-flight child %s had already exited when it was to be killed", process.pid)
    except OSError as exc:  # a refusal, or a handle already gone
        logger.warning("pre-flight child %s: could not kill it (%s)", process.pid, exc)
    try:
        await asyncio.wait_for(process.wait(), timeout=_PREFLIGHT_EXIT_WAIT)
    except TimeoutError:
        logger.warning(
            "pre-flight child %s did not exit in %.0fs and is left behind",
            process.pid,
            _PREFLIGHT_EXIT_WAIT,
        )


async def preflight_shard_config(config: str) -> str | None:
    """Load ``config`` once in a child that has an engine shard's import path. ``None`` means it
    loaded; otherwise the text says why an engine shard could not load it.

    The supervisor's own discovery loads the config in THIS process, where ``python -m`` put the
    working directory on the import path. An engine shard does not search the working directory
    (:func:`messagefoundry.childenv.python_child_argv`). So a config that imports a helper from
    there loads here and fails in every engine shard, and one that fails is restarted. Loading it
    under the engine shard's rule first makes that one refusal, before any of them exists."""
    process = await asyncio.create_subprocess_exec(
        *python_child_argv(_PREFLIGHT_MODULE),
        config,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
        env=engine_environment(),
    )
    try:
        _out, err = await asyncio.wait_for(process.communicate(), timeout=PREFLIGHT_SECONDS)
    except TimeoutError:
        await _end_preflight_child(process)
        return (
            f"config {config!r} did not finish loading under an engine shard's import path "
            f"within {PREFLIGHT_SECONDS:g}s; no engine shard was started"
        )
    except (asyncio.CancelledError, Exception):
        # A cancellation (a shutdown signal during the pre-flight) or any other error from the wait
        # would otherwise leave the child loading the config with nobody to end or reap it
        # (BACKLOG #6835). Not BaseException: a coroutine being closed (GeneratorExit) cannot await.
        await _end_preflight_child(process)
        raise
    if process.returncode == 0:
        return None
    lines = [line for line in err.decode("utf-8", "replace").splitlines() if line.strip()]
    # One line, the child's own summary: the exception and its message, never a traceback.
    said = scrub_control_chars(lines[-1])[:300] if lines else f"exit {process.returncode}"
    refusal = (
        f"config {config!r} loads in the supervisor but not in an engine shard ({said}); "
        "no engine shard was started."
    )
    if process.returncode == _config_preflight.EXIT_IMPORT:
        refusal += (
            " An engine shard does not search the working directory for imports. A config helper "
            "must be "
            "a `_`-prefixed file beside the config, or an installed package."
        )
    return refusal


#: A callable that launches a child for a spec and returns the process. Injectable so tests can swap a
#: real ``serve`` for a fast, deterministic stub child (no full engine, Windows-safe).
SpawnFn = Callable[["ShardSpec"], Awaitable["asyncio.subprocess.Process"]]


#: The kill-on-close job each Windows engine shard runs in, keyed by its process (BACKLOG #5978).
#: Holding the handle here is what ties the engine shard's lifetime to the supervisor's: when the
#: supervisor process ends by any route, a hard kill or a service manager's forced stop included,
#: Windows closes the handle and ends at least the engine shard and the processes it started in
#: its own tree. Work handed to a process outside that tree escapes, as
#: :mod:`messagefoundry.proctree` says: this is process hygiene, not a trust control. The supervisor
#: removes an entry, and clears its limit, once it sees the engine shard has exited
#: (:func:`_release_shard_job`).
_SHARD_JOBS: dict[asyncio.subprocess.Process, int] = {}

#: How long a failed Windows launch waits for the unresumed child it killed to exit.
_UNRESUMED_EXIT_WAIT = 5.0


async def _default_spawn(spec: ShardSpec) -> asyncio.subprocess.Process:
    """Launch one shard subprocess from its argv (inherits stdout/stderr → NSSM/console).

    On Windows the child goes into its OWN process group. That is what makes a *cooperative* stop
    deliverable at all: ``Process.terminate()`` there is ``TerminateProcess`` — a force with no
    request before it — so the supervisor asks with a ``CTRL_BREAK`` console event instead, and
    ``GenerateConsoleCtrlEvent`` can only be aimed at a process GROUP. Without the flag the child
    shares the console's group and the event would reach every process on that console, the sender
    included. POSIX needs no flag: ``terminate()`` is already SIGTERM.

    The new group also stops the console's own Ctrl-C from reaching the child, which is why
    :meth:`Supervisor._request_stop` has to deliver the break explicitly on every shutdown path.

    On Windows the child also starts suspended and is put in a kill-on-close job before it runs
    (:func:`messagefoundry.proctree.resume_into_job`), so it ends with the supervisor process while
    it is running, however that process ends (BACKLOG #5978, :data:`_SHARD_JOBS`). Without the job a
    supervisor that was hard-killed, or force-stopped by a service manager whose stop timed out,
    would leave its engine shards running, holding their ports and the store. The cost is accepted:
    such a death also ends what a running engine shard started, at least a DR release hook it left
    running on purpose. A job that cannot be set up is logged and the engine shard still runs,
    without that guarantee. A child that cannot be resumed is killed and the launch raises
    :class:`OSError`; under ``restart`` that counts as a fast exit. **POSIX has no counterpart
    here:** a supervisor that is ``SIGKILL``-ed there still leaves its engine shards running.

    The child is a whole engine, so it gets the whole environment, secrets included, and gets it
    by name (:func:`messagefoundry.childenv.engine_environment`, vault BACKLOG #2587).
    """
    env = engine_environment()
    if sys.platform != "win32":
        return await asyncio.create_subprocess_exec(*spec.argv, env=env)
    process = await asyncio.create_subprocess_exec(
        *spec.argv,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | proctree.ADOPT_CREATIONFLAGS,
        env=env,
    )
    try:
        job = proctree.resume_into_job(process.pid, who=f"engine shard {spec.shard!r}")
    except BaseException:
        # Suspended, it would never run; ending it here keeps a failed launch from leaving it behind.
        # resume_into_job may already have ended it through its job, and killing a process that is
        # still exiting is refused, so either refusal leaves the resume error as the one raised.
        try:
            process.kill()
        except ProcessLookupError:
            pass
        except OSError as exc:  # a refusal, or a handle already gone
            logger.warning(
                "engine shard %r: could not kill its unresumed process (%s)", spec.shard, exc
            )
        # Bounded: a refused kill with no job to end it leaves a suspended process that never
        # exits, and an unbounded wait would hang this launch and the shutdown behind it.
        try:
            await asyncio.wait_for(process.wait(), timeout=_UNRESUMED_EXIT_WAIT)
        except TimeoutError:
            logger.warning(
                "engine shard %r: its unresumed process %s did not exit in %.0fs and is left"
                " behind",
                spec.shard,
                process.pid,
                _UNRESUMED_EXIT_WAIT,
            )
        raise
    if job is not None:
        _SHARD_JOBS[process] = job
    return process


def _release_shard_job(process: asyncio.subprocess.Process) -> None:
    """Close the kill-on-close job of an engine shard ``process`` that has exited, leaving alive
    whatever it started (:func:`messagefoundry.proctree.release_job`). A no-op for a process with
    no job.

    Released rather than ended: what an engine shard leaves running on purpose, such as a DR
    release hook, outlives the engine shard's own exit as it did before the job existed. Only the
    supervisor's death while the engine shard runs ends it."""
    job = _SHARD_JOBS.pop(process, None)
    if job is not None:
        proctree.release_job(job)


class ShardDrainError(RuntimeError):
    """The shutdown drain may have left at least one engine shard's child running: a child the
    force could not end, or a launch still running ``terminate_grace`` seconds after the drain
    cancelled it, whose child may or may not exist.

    :func:`supervise` maps it to exit code 3, apart from the crash-loop code 1."""


@dataclass
class _Child:
    spec: ShardSpec
    process: asyncio.subprocess.Process


@dataclass
class Supervisor:
    """Spawns, monitors, restarts and stops one engine subprocess per shard.

    Inject ``spawn`` for tests (default: launch a real ``serve``). ``restart`` controls whether an
    unexpectedly-exited child is relaunched (the operator runtime sets it True; a one-shot smoke may
    set it False). ``terminate_grace`` is the seconds to wait after the stop request before forcing
    the child. It also bounds a launch still in flight at shutdown: the drain gives it that long to
    return, then cancels it and gives it that long again.

    The restart backoff and crash-loop breaker are the module docstring's; their knobs are
    ``restart_backoff_initial``, ``restart_backoff_max``, ``stable_uptime`` and
    ``crash_loop_limit``. ``clock`` (monotonic seconds) times each child's uptime and ``sleep``
    waits out a delay; both are injectable so a test can run a crash loop without real time.
    """

    specs: Sequence[ShardSpec]
    spawn: SpawnFn = _default_spawn
    restart: bool = True
    terminate_grace: float = DEFAULT_TERMINATE_GRACE
    restart_backoff_initial: float = DEFAULT_RESTART_BACKOFF_INITIAL
    restart_backoff_max: float = DEFAULT_RESTART_BACKOFF_MAX
    stable_uptime: float = DEFAULT_STABLE_UPTIME
    crash_loop_limit: int = DEFAULT_CRASH_LOOP_LIMIT
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    _children: dict[str, _Child] = field(default_factory=dict, init=False)
    _stopping: asyncio.Event = field(default_factory=asyncio.Event, init=False)
    #: Every launch not yet returned to its watcher, with its spec. This is the launches' strong
    #: reference; the drain awaits whatever is still here (:meth:`_settle_launches`).
    _launches: dict[asyncio.Future[asyncio.subprocess.Process], ShardSpec] = field(
        default_factory=dict, init=False
    )
    #: Per-shard restart counters, exposed for tests and observability.
    restarts: dict[str, int] = field(default_factory=dict, init=False)
    #: Shards that tripped the crash-loop breaker in the current :meth:`run`: down, and not relaunched.
    crash_looped: set[str] = field(default_factory=set, init=False)
    #: Set by :meth:`_terminate_all` when the current :meth:`run`'s drain may have left an engine
    #: shard's child running. With a child or a launch live, it sets it before its first await and
    #: settles it at the end, so a drain cut short inside :meth:`_terminate_all` reads as failed.
    #: A drain cancelled earlier, during :meth:`_drain`'s wait for the watchers, leaves it ``None``
    #: with no child asked to stop. :func:`supervise` maps it to exit 3.
    drain_failure: ShardDrainError | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        # Each of these would switch the protection off quietly: a limit of 0 trips on the first
        # exit even after a long stable run, a NaN or infinite limit never trips, a stable_uptime of
        # 0 or less (or NaN) never counts an exit as fast, and a delay of 0 or less relaunches at once.
        if not (isinstance(self.crash_loop_limit, int) and self.crash_loop_limit >= 1):
            raise ValueError(
                f"crash_loop_limit must be an integer >= 1, got {self.crash_loop_limit!r}"
            )
        # terminate_grace also bounds the wait after a kill, so it must be finite to bound it.
        for knob in (
            "restart_backoff_initial",
            "restart_backoff_max",
            "stable_uptime",
            "terminate_grace",
        ):
            value = getattr(self, knob)
            if not (math.isfinite(value) and value > 0):
                raise ValueError(f"{knob} must be a finite number of seconds > 0, got {value!r}")

    async def run(self) -> None:
        """Spawn every shard, then watch them until cancelled or :meth:`stop` is called.

        Each shard runs under its own watcher task that relaunches it on an unexpected exit (when
        ``restart``). A cancellation, a watcher that raised, and :meth:`stop` once the watchers
        return all drain every child the same way. A launch in flight does not hold a watcher up:
        each races the stop, and the drain settles the launches itself, within twice
        ``terminate_grace``. A drain whose :meth:`_terminate_all` finishes having found a child it
        may have left running (one the force could not end, or a launch that outlived its
        cancellation) raises :class:`ShardDrainError`, and :attr:`drain_failure` records that
        outcome. It outranks the other outcomes, except at least these: a fatal BaseException a
        watcher raised propagates instead, chained to it when the drain finished; a fatal
        BaseException a launch raised during the drain propagates instead, chained to it; and a
        cancellation of the drain's own task raises ``CancelledError``, unless a watcher raised a
        fatal BaseException, which propagates. Cancelled inside :meth:`_terminate_all`, the drain
        leaves its placeholder :attr:`drain_failure` set; cancelled earlier, during
        :meth:`_drain`'s wait for the watchers, it leaves :attr:`drain_failure` ``None`` with no
        child asked to stop.

        Refuses to start, with ``RuntimeError``, while a launch an earlier run stranded is still
        pending: this run's drain would otherwise report that launch as its own.
        """
        if any(not launch.done() for launch in self._launches):
            raise RuntimeError(
                "a launch stranded by an earlier run is still pending; not starting another run"
            )
        self._launches.clear()
        # Cleared at the start, as on main: a stop made while no run was active does not end
        # this one. A shutdown signal that lands before this run's first step is
        # :func:`_run_supervisor`'s to honour, which it does by cancelling the unstarted task.
        self._stopping.clear()
        self.crash_looped.clear()
        self.drain_failure = None
        watchers = [
            asyncio.create_task(self._watch(spec), name=f"shard:{spec.shard}")
            for spec in self.specs
        ]
        # Cooperative shutdown, a stop, or one watcher raised: every route drains every child
        # before ``run`` ends. A cancellation of ``run``'s own task during the drain is absorbed
        # rather than cutting it short, and is raised once the drain is done. A cancellation of
        # the drain's own task is not absorbed (:func:`_finish_despite_cancel`).
        raised: BaseException | None = None
        try:
            await asyncio.gather(*watchers)
        except BaseException as exc:
            raised = exc
        self._stopping.set()
        for w in watchers:
            w.cancel()
        drain, cancelled = await _finish_despite_cancel(self._drain(watchers, raised))
        fatal = raised is not None and not isinstance(raised, (Exception, asyncio.CancelledError))
        if drain.cancelled():
            # The drain's own task was cancelled, at least by ``asyncio.run``'s teardown. A fatal
            # exit (SystemExit, KeyboardInterrupt) a watcher raised is not replaced by that.
            if fatal:
                assert raised is not None
                raise raised
            if isinstance(raised, Exception):
                logger.error(
                    "supervise: an engine shard watcher failed before the drain was cancelled",
                    exc_info=raised,
                )
            raise asyncio.CancelledError
        if (failure := drain.exception()) is not None:
            if fatal:
                assert raised is not None
                # A fatal exit a watcher raised is not replaced by the drain's failure either.
                logger.error("supervise: the drain also failed: %s", failure)
                raise raised from failure
            # A failed drain may have left a child running, which outranks ``raised``.
            if isinstance(raised, Exception):
                logger.error(
                    "supervise: an engine shard watcher failed before the drain failed",
                    exc_info=raised,
                )
            raise failure
        if raised is None:
            if cancelled:
                raise asyncio.CancelledError
            return
        if cancelled and isinstance(raised, Exception):
            # A cancellation from outside is owed to the caller. A fatal BaseException
            # (SystemExit, KeyboardInterrupt) is never replaced by it.
            logger.error(
                "supervise: the supervisor was cancelled while draining after an engine shard "
                "watcher failed: %r",
                raised,
            )
            raise asyncio.CancelledError from raised
        raise raised

    async def _drain(
        self, watchers: Sequence[asyncio.Task[None]], raised: BaseException | None
    ) -> None:
        """Wait for the stopped watchers to return, then stop every child.

        A watcher failure other than ``raised``, the one ``run`` goes on to raise, is logged here,
        since nothing else reads it."""
        for result in await asyncio.gather(*watchers, return_exceptions=True):
            if isinstance(result, Exception) and result is not raised:
                logger.error("supervise: an engine shard watcher also failed: %r", result)
        await self._terminate_all()

    async def _watch(self, spec: ShardSpec) -> None:
        """Keep one shard alive: spawn it, await exit OR a stop request, relaunch on a crash after
        the backoff, and give up once the crash-loop breaker trips.

        The wait races the child's exit against ``_stopping``, so :meth:`stop` alone ends this
        watcher — awaiting the exit on its own left ``run``'s ``gather`` blocked until something
        cancelled it, and the event woke nobody. The backoff delay races it the same way.

        Under ``restart``, a launch that raises ``OSError`` (no memory for a process, no file
        handles, the interpreter missing mid-upgrade) counts as a fast exit, so it backs off and trips
        the breaker like any other start-up failure rather than ending the whole supervisor.

        A tripped breaker ends THIS watcher only; the sibling shards keep running, so one shard's
        bad start-up is not a fleet outage. The cost is accepted: the lanes that shard owns have no
        consumer, and their rows queue durably until the supervisor is restarted. That is at least
        its outbound lanes (ADR 0073, one static owner per lane) and the pass-through and loopback
        inbounds a sibling shard produces into (vault BACKLOG #2755). The ERROR line is what says so.
        """
        # The exits in the current run of fast ones, as "rc after Ns", for the ERROR line.
        history: list[str] = []
        while not self._stopping.is_set():
            started = self.clock()
            try:
                process = await self._launch(spec)
            except OSError as exc:
                if not self.restart:
                    raise
                rc: int | str = f"launch failed ({exc})"
            else:
                if process is None:
                    return  # shutdown mid-launch -- the drain settles the launch
                exit_rc = await self._unless_stopped(process.wait())
                if exit_rc is None:
                    return  # shutdown — leave the child for _terminate_all to drain
                _release_shard_job(process)
                rc = exit_rc
                if not self.restart:
                    logger.info("shard %r exited rc=%s (restart disabled)", spec.shard, rc)
                    return
            if self._stopping.is_set():
                return  # a launch that failed during shutdown is not a crash
            uptime = self.clock() - started
            if uptime < self.stable_uptime:
                history.append(f"rc={rc} after {uptime:.1f}s")
            else:
                history.clear()
            fast_exits = len(history)
            if fast_exits >= self.crash_loop_limit:
                self.crash_looped.add(spec.shard)
                alive = len(self.specs) - len(self.crash_looped)
                logger.error(
                    "shard %r exited %d times in a row, each within %gs of starting (%s): crash "
                    "loop, not restarting this shard again; %d other shard(s) still running, and "
                    "the lanes it owns queue until the supervisor is restarted.",
                    spec.shard,
                    fast_exits,
                    self.stable_uptime,
                    "; ".join(history),
                    alive,
                )
                return
            # The exponent is capped so a very large crash_loop_limit cannot overflow the float
            # before min() caps the delay; 2**32 seconds is past any restart_backoff_max anyway.
            delay = min(
                self.restart_backoff_max,
                self.restart_backoff_initial * float(2 ** min(max(fast_exits - 1, 0), 32)),
            )
            logger.warning(
                "shard %r exited rc=%s after %.1fs; restarting in %gs (restart #%d)",
                spec.shard,
                rc,
                uptime,
                delay,
                self.restarts.get(spec.shard, 0) + 1,
            )
            if delay > 0:
                await self._unless_stopped(self.sleep(delay))
            if self._stopping.is_set():
                return
            # Counted once the delay is over, so a stop during it does not record a restart that
            # never ran.
            self.restarts[spec.shard] = self.restarts.get(spec.shard, 0) + 1

    async def _launch(self, spec: ShardSpec) -> asyncio.subprocess.Process | None:
        """Spawn ``spec``'s child and register it for :meth:`_terminate_all`; ``None`` on a stop.

        The launch races the stop request, and neither a stop nor this watcher's cancellation
        cancels it: a launch's child can exist before its await returns, and asyncio's own launch
        kills that child when cancelled mid-spawn, which skips the graceful stop. So a launch still
        in flight at shutdown stays in :attr:`_launches`, which holds the only reference to it,
        and :meth:`_settle_launches` finishes it."""
        launch = asyncio.ensure_future(self.spawn(spec))
        self._launches[launch] = spec
        stopping = asyncio.ensure_future(self._stopping.wait())
        try:
            await asyncio.wait({launch, stopping}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            stopping.cancel()
        if not launch.done():
            return None
        return self._adopt(launch)

    def _adopt(
        self, launch: asyncio.Future[asyncio.subprocess.Process]
    ) -> asyncio.subprocess.Process:
        """Take a finished launch out of :attr:`_launches` and register the child it returned.

        Raises what the launch raised."""
        spec = self._launches.pop(launch)
        process = launch.result()
        self._children[spec.shard] = _Child(spec, process)
        logger.info("engine shard %r started (pid=%s, port=%d)", spec.shard, process.pid, spec.port)
        return process

    async def _unless_stopped[T](self, aw: Awaitable[T]) -> T | None:
        """Await ``aw`` unless a stop request comes first: its result, or ``None`` on a stop.

        Both waits are cancelled on EVERY exit path, the caller's own cancellation included, so
        neither outlives the call — no abandoned cleanup task, no shield. ``aw`` finishing with an
        exception raises it here rather than leaving it unretrieved."""
        task = asyncio.ensure_future(aw)
        stopping = asyncio.ensure_future(self._stopping.wait())
        try:
            await asyncio.wait({task, stopping}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            task.cancel()
            stopping.cancel()
        if self._stopping.is_set():
            if task.done() and not task.cancelled():
                task.exception()  # retrieved, so a failure racing the stop is not logged as lost
            return None
        return task.result()

    def stop(self) -> None:
        """Signal a cooperative shutdown (idempotent). The watchers stop relaunching and return, so
        the running :meth:`run` drains the children itself — no cancellation needed. A launch in
        flight does not hold its watcher up; the drain bounds it (:meth:`_settle_launches`). A stop
        made while no run is active does not carry into the next one: :meth:`run` clears it when
        it starts. Safe to call from a loop signal handler (``add_signal_handler``), not from a raw ``signal.signal`` one,
        which must hand it to the loop with ``call_soon_threadsafe``. :func:`supervise`'s
        shutdown-signal handlers call it, so a second signal during the drain only repeats the
        request (BACKLOG #5894)."""
        self._stopping.set()

    def _request_stop(self, child: _Child) -> None:
        """Ask one child to stop — the request half of request, wait, force.

        POSIX: ``terminate()`` is SIGTERM, already a request. Windows: ``terminate()`` is
        ``TerminateProcess``, so the request is a ``CTRL_BREAK`` aimed at the child's own process
        group. The send is gated on ``spawn is _default_spawn`` because that is the only launch here
        that sets ``CREATE_NEW_PROCESS_GROUP`` — an injected spawn's child shares the console's group,
        where the event would reach every process on that console, this one included. A refused break
        falls through to the force rather than leaving the child running.
        """
        if sys.platform == "win32" and self.spawn is _default_spawn:
            try:
                os.kill(child.process.pid, signal.CTRL_BREAK_EVENT)
            except OSError as exc:
                logger.warning(
                    "shard %r: CTRL_BREAK refused (%s) — forcing instead", child.spec.shard, exc
                )
            else:
                return
        try:  # noqa: SIM105
            child.process.terminate()
        except ProcessLookupError:
            pass  # already gone

    def _ask_to_stop(self, child: _Child) -> None:
        """:meth:`_request_stop`, logging a failure; the force after the grace still runs."""
        try:
            self._request_stop(child)
        except Exception as exc:  # noqa: BLE001 -- logged; the kill after the grace still runs
            logger.error(
                "engine shard %r: the stop request failed (%r) -- forcing after the grace",
                child.spec.shard,
                exc,
            )

    async def _settle_launches(
        self, live: list[_Child], stranded: list[BaseException], fatal: list[BaseException]
    ) -> None:
        """Finish every launch still in flight, so none outlives the drain unreported.

        Each gets ``terminate_grace`` to return, uncancelled; a child it returns is asked to stop
        and joins ``live``, drained like the rest. A launch still running then is cancelled and
        gets ``terminate_grace`` again. A child it returns after the cancel is killed and waited
        for, since its graceful stop's window is over. A launch still running after that is added
        to ``stranded``: its child may exist, and nothing here can end the launch. A launch that
        raised a fatal BaseException is stranded too, and the exception goes to ``fatal`` for the
        caller to raise once every child is drained."""
        if not self._launches:
            return
        done, pending = await asyncio.wait(set(self._launches), timeout=self.terminate_grace)
        for launch in done:
            if (child := self._settled_child(launch, stranded, fatal)) is not None:
                self._ask_to_stop(child)
                live.append(child)
        if not pending:
            return
        for launch in pending:
            launch.cancel()
        done, pending = await asyncio.wait(pending, timeout=self.terminate_grace)
        for launch in done:
            if (child := self._settled_child(launch, stranded, fatal)) is not None:
                logger.error(
                    "engine shard %r: the launch returned pid=%s after it was cancelled; killing it",
                    child.spec.shard,
                    child.process.pid,
                )
                await self._force_and_release(child, stranded)
        for launch in pending:
            shard = self._launches[launch].shard
            message = (
                f"engine shard {shard!r}: the launch was still running {self.terminate_grace:g}s "
                "after it was cancelled at shutdown; a child may remain"
            )
            logger.error("%s", message)
            stranded.append(RuntimeError(message))

    def _settled_child(
        self,
        launch: asyncio.Future[asyncio.subprocess.Process],
        stranded: list[BaseException],
        fatal: list[BaseException],
    ) -> _Child | None:
        """The child a launch that finished during the drain returned, or ``None``, logged, when
        it returned none. Never raises, so one launch cannot cut the drain of the rest short: a
        fatal BaseException goes to ``fatal``, and its launch to ``stranded``."""
        shard = self._launches[launch].shard
        try:
            self._adopt(launch)
        except asyncio.CancelledError:
            logger.info("engine shard %r: the launch honoured its cancellation", shard)
            return None
        except OSError as exc:
            logger.warning("engine shard %r: launch failed during shutdown (%s)", shard, exc)
            return None
        except Exception as exc:  # noqa: BLE001 -- logged; the drain goes on
            logger.error("engine shard %r: launch raised during shutdown: %r", shard, exc)
            return None
        except BaseException as exc:  # noqa: BLE001 -- raised once every child is drained
            message = (
                f"engine shard {shard!r}: the launch raised {exc!r} during shutdown; a child may "
                "remain"
            )
            logger.error("%s", message)
            stranded.append(RuntimeError(message))
            fatal.append(exc)
            return None
        return self._children[shard]

    async def _force(self, child: _Child, stranded: list[BaseException]) -> None:
        """Kill ``child`` and wait for it, adding to ``stranded`` if it may still be running."""
        try:
            child.process.kill()
        except ProcessLookupError:
            return
        except Exception as exc:  # noqa: BLE001 -- raised once every child is tried
            logger.error("engine shard %r: the kill failed: %r", child.spec.shard, exc)
            stranded.append(exc)
            return
        # Bounded, because the drain absorbs shutdown signals: a child that outlives even the kill
        # would otherwise hold the supervisor up with nothing able to end it.
        try:
            await asyncio.wait_for(child.process.wait(), timeout=self.terminate_grace)
        except TimeoutError:
            message = (
                f"engine shard {child.spec.shard!r} (pid={child.process.pid}) still "
                f"running {self.terminate_grace:.0f}s after the kill"
            )
            logger.error("%s; leaving it", message)
            stranded.append(RuntimeError(message))

    async def _force_and_release(self, child: _Child, stranded: list[BaseException]) -> None:
        """:meth:`_force`, then release the engine shard's job once it is gone (BACKLOG #5978).

        A child that may still be running keeps its job, so the supervisor's own exit still ends
        it."""
        mine: list[BaseException] = []
        await self._force(child, mine)
        stranded.extend(mine)
        if not mine:
            _release_shard_job(child.process)

    async def _drain_child(self, child: _Child, stranded: list[BaseException]) -> None:
        """Wait ``terminate_grace`` for one asked child, then force it; release its job once it
        is gone."""
        try:
            await asyncio.wait_for(child.process.wait(), timeout=self.terminate_grace)
        except TimeoutError:
            logger.warning(
                "engine shard %r did not exit in %.0fs — killing",
                child.spec.shard,
                self.terminate_grace,
            )
            await self._force_and_release(child, stranded)
        else:
            _release_shard_job(child.process)

    async def _terminate_all(self) -> None:
        """Ask every live child to stop, settle the launches in flight, then force what is still
        running after ``terminate_grace``.

        The stop requests go out first, so a launch in flight does not delay them. One child's
        failure does not stop the rest being drained. A refused request falls through to the
        force; a child that may still be running is raised once every child has been tried, so
        ``run`` does not end as a clean shutdown with it still running. The comment on
        :attr:`drain_failure` says when this sets and settles it. A fatal BaseException a launch
        raised is raised last, chained to the drain's failure.

        The children wait out the grace together, so a drain takes one grace period however many
        hang, rather than one per hung child (BACKLOG #5978). A child already gone has its job
        released first."""
        live = [c for c in self._children.values() if c.process.returncode is None]
        for child in self._children.values():
            if child.process.returncode is not None:
                _release_shard_job(child.process)
        if live or self._launches:
            self.drain_failure = ShardDrainError(
                "the shutdown drain did not finish; an engine shard child may still be running"
            )
        stranded: list[BaseException] = []
        for child in live:
            self._ask_to_stop(child)
        # A launch's own strandings go after the kill failures, so the error's cause names a real
        # kill failure when there is one.
        launch_stranded: list[BaseException] = []
        fatal: list[BaseException] = []
        await self._settle_launches(live, launch_stranded, fatal)
        results = await asyncio.gather(
            *(self._drain_child(child, stranded) for child in live), return_exceptions=True
        )
        for child, result in zip(live, results, strict=True):
            # One drain that fails does not stop the others; its child may still be running.
            if isinstance(result, Exception):
                logger.error("engine shard %r: drain failed (%r)", child.spec.shard, result)
                stranded.append(result)
            elif isinstance(result, BaseException):
                fatal.append(result)
        stranded.extend(launch_stranded)
        failure: ShardDrainError | None = None
        if stranded:
            failure = ShardDrainError(
                f"{len(stranded)} engine shard child(ren) may still be running: {stranded[0]}"
            )
            failure.__cause__ = stranded[0]
        self.drain_failure = failure
        if fatal:
            raise fatal[0] from failure
        if failure is not None:
            raise failure


async def _finish_despite_cancel[T](aw: Awaitable[T]) -> tuple[asyncio.Future[T], bool]:
    """Await ``aw`` to completion however often the caller is cancelled meanwhile.

    Returns the future, which the caller reads, and whether a cancellation arrived. The caller
    owes that cancellation: it raises it once its own cleanup is done. This never cancels ``aw``,
    so cancelling the CALLER cannot cut a drain short. A cancel aimed at ``aw``'s own task is not
    absorbed, as when ``asyncio.run``'s teardown cancels every task."""
    fut = asyncio.ensure_future(aw)
    cancelled = False
    while not fut.done():
        try:
            await asyncio.wait({fut})
        except asyncio.CancelledError:
            cancelled = True
    return fut, cancelled


async def supervise(
    config: str,
    *,
    store_backend: StoreBackend,
    db_base: str,
    base_port: int,
    env: str | None = None,
    service_config: str | None = None,
    project_root: str | None = None,
    extra_serve_args: Sequence[str] = (),
    install_signal_handlers: bool = True,
    registry_guard: Callable[[Registry], None] | None = None,
    crl_max_reloads: int | None = None,
) -> int:
    """Discover shards from ``config`` and run a :class:`Supervisor` until interrupted.

    Installs SIGINT/SIGTERM handlers (when ``install_signal_handlers``) that trigger a clean drain.
    Runs while any engine shard is alive. Returns 0 on a clean shutdown, 1 when every engine shard
    tripped the crash-loop breaker, 2 on a config/discovery error, which includes a graph
    ``registry_guard`` refuses (:func:`discover_shard_specs`), and 3 when
    :attr:`Supervisor.drain_failure` is set, which outranks 0 and 1. Known limit: the BACKLOG
    #5894 notes in ADR 0037 (``docs/adr/0037-multi-process-sharding-l3.md``), the newest of which
    amends the older, list at least the cases that can leave a child running with no exit 3, or
    report exit 3 and still wait at teardown.

    While the engine shards run, a :class:`~messagefoundry.pipeline.crl_reload.CrlReloadRunner`
    applies a replaced CRL file to this process's own TLS contexts, as an engine process's runner
    does to its own (BACKLOG #3314). The one that matters is the supervisor's off-box log
    forwarder: without the runner, a collector certificate revoked after the start would have
    stayed trusted by that forwarder until a restart. The reload changes the context, so the
    revocation is refused at the forwarder's NEXT handshake; a connection it already holds is not
    cut, and keeps sending until it fails and the forwarder reconnects. ``crl_max_reloads`` is
    ``[cert_monitor].crl_max_reloads``, and ``None`` takes the runner's default. There is no alert
    store here, so a refused reload raises no ``[alerts]`` alert: it is a ``WARNING`` line in the
    supervisor's own log (:func:`_supervisor_crl_alert_sink`).

    Stopping the runner waits for a pass in flight, for at most its stop timeout. A shutdown
    signal in that window cuts the wait (:func:`_stop_crl_reload`). The process can still wait at
    exit for the abandoned pass's worker thread.
    """
    from messagefoundry.config.wiring import WiringError

    try:
        # Off the event loop: discovery runs every config module's top-level code, as a reload's
        # load does, and the registry guard reads files, such as each connection key file's access
        # list (BACKLOG #3402).
        specs = await asyncio.to_thread(
            discover_shard_specs,
            config,
            store_backend=store_backend,
            db_base=db_base,
            base_port=base_port,
            env=env,
            service_config=service_config,
            project_root=project_root,
            extra_serve_args=extra_serve_args,
            registry_guard=registry_guard,
        )
    except (WiringError, FileNotFoundError, ValueError) as exc:
        logger.error("supervise: %s", exc)
        return 2
    refusal = await preflight_shard_config(config)
    if refusal is not None:
        logger.error("supervise: %s", refusal)
        return 2

    logger.info(
        "supervising %d shard(s): %s",
        len(specs),
        ", ".join(f"{s.shard}->:{s.port}" for s in specs),
    )
    supervisor = Supervisor(specs)
    from messagefoundry.pipeline.crl_reload import MAX_RELOADS, CrlReloadRunner

    crl_reload = CrlReloadRunner(
        max_reloads=MAX_RELOADS if crl_max_reloads is None else crl_max_reloads,
        node="supervisor",
        alert_sink=_supervisor_crl_alert_sink(),
    )
    crl_reload.start()
    # One set of shutdown handlers spans both phases, so a signal between them is not left to
    # ``asyncio.run``'s own handler, which would cancel this task and lose the exit code. They are
    # installed inside the try, so an install that raises still stops the started CRL runner.
    route = _ShutdownRoute()
    restore: list[Callable[[], None]] = []
    try:
        try:
            if install_signal_handlers:
                _install_shutdown_handlers(route.fire, restore)
            return await _run_supervisor(supervisor, specs, install_signal_handlers, route=route)
        finally:
            await _stop_crl_reload(crl_reload, install_signal_handlers, route=route)
    finally:
        _undo_all(restore)


#: Appended to the supervisor's refused-reload line, whose shared detail speaks of "the engine".
SUPERVISOR_CRL_REFUSED_NOTE = (
    "This line comes from the supervise process, which raises no [alerts] alert. Here, "
    '"the engine" above means the supervise process, and "the engine log" its own log.'
)


def _supervisor_crl_alert_sink() -> AlertSink:
    """The supervisor runner's alert sink: the default logging sink, with a refused reload's line
    saying which process wrote it and what its remedy's "engine" means here (BACKLOG #3314)."""
    from messagefoundry.pipeline.alerts import LoggingAlertSink, crl_reload_refused_detail

    class _SupervisorCrlAlertSink(LoggingAlertSink):
        def crl_reload_refused(
            self,
            name: str,
            *,
            path: str,
            remedy_class: str,
            stale_contexts: int,
            remedy: str,
            start_refuses: bool = False,
        ) -> None:
            logger.warning(
                "ALERT crl_reload_refused: %r CRL file %s: %s %s",
                name,
                path,
                crl_reload_refused_detail(
                    remedy_class=remedy_class,
                    stale_contexts=stale_contexts,
                    remedy=remedy,
                    start_refuses=start_refuses,
                ),
                SUPERVISOR_CRL_REFUSED_NOTE,
            )

    return _SupervisorCrlAlertSink()


async def _stop_crl_reload(
    crl_reload: CrlReloadRunner,
    install_signal_handlers: bool,
    *,
    route: _ShutdownRoute | None = None,
) -> None:
    """Stop ``crl_reload``, and let a shutdown signal cut the wait.

    Without this a signal sent while a pass hangs would do nothing until the stop timeout ran out.
    Here a shutdown signal that arrives once the stop has begun cancels it instead, which abandons
    the pass; each such signal is logged. One the loop delivers before the stop's first step is
    logged and dropped, not acted on: at least one held since the supervisor returned, and one
    already queued on the loop when this began. It asked for the shutdown already under way, and
    cancelling the stop before its first step would skip the runner's stop altogether; a further
    signal cuts the wait. ``route`` is the one :func:`supervise` installed for both phases; without
    it, this installs its own handlers (:func:`_install_shutdown_handlers`) when
    ``install_signal_handlers``. What a signal during ``asyncio.run``'s teardown does is stated in
    ADR 0037's BACKLOG #5894 notes. A cut skips the runner's stop-time resolve of the alerts it
    still has open. Where the handlers are installed, a signal that arrives once the runner has
    abandoned the pass, while it waits for the pass's cancel to land, is absorbed by the runner,
    which resolves as usual, and no WARNING is logged here. The abandoned pass's worker thread
    cannot be cancelled: the process can still wait at exit for that thread to return, as the
    runner's :meth:`stop` says."""
    started = False

    async def stop_runner() -> None:
        nonlocal started
        started = True
        await crl_reload.stop()

    stop = asyncio.ensure_future(stop_runner())

    def cut() -> bool:
        if not started:
            logger.info(
                "supervise: shutdown signal before the CRL reload's stop began; the stop runs, "
                "and a further signal cuts it"
            )
            return True
        # The runner may absorb the cancel, as the docstring says; the WARNING below is the
        # record of a cut that happened.
        logger.info("supervise: shutdown signal while the CRL reload stops; asking to cut the wait")
        stop.cancel()
        return True

    phase = _ShutdownRoute() if route is None else route
    restore: list[Callable[[], None]] = []
    try:
        _install_own_handlers(route, phase, install_signal_handlers, restore)
        phase.enter(cut, replay=False)
        await asyncio.wait({stop})
    except asyncio.CancelledError:
        stop.cancel()
        raise
    except Exception:
        # An install that raised: the runner's stop still runs, uncut, before the error goes on.
        # A cancellation of that wait cancels the stop too, so none is left orphaned.
        try:
            await asyncio.wait({stop})
        except asyncio.CancelledError:
            stop.cancel()
            raise
        # The install's error is the one that goes on, so the stop's own is retrieved and
        # logged here, by type, rather than left for the loop to report as never retrieved.
        failure = None if stop.cancelled() else stop.exception()
        if failure is not None:
            logger.warning(
                "supervise: the CRL reload's stop failed after a shutdown-handler install "
                "failed: %s",
                type(failure).__name__,
            )
        raise
    except BaseException:
        stop.cancel()
        raise
    finally:
        phase.leave()
        _undo_all(restore)
    if stop.cancelled():
        logger.warning(
            "supervise: a shutdown signal cut the wait for the CRL reload to stop; any pass in "
            "flight is abandoned, and a refused-reload alert it left open is not resolved"
        )
        return
    stop.result()


async def _run_supervisor(
    supervisor: Supervisor,
    specs: Sequence[ShardSpec],
    install_signal_handlers: bool,
    *,
    route: _ShutdownRoute | None = None,
) -> int:
    """Run ``supervisor`` until it returns, and return :func:`supervise`'s code. A shutdown signal
    asks it to stop; it returns once its drain ends. One that lands before the run task's first
    step also cancels that unstarted task, as ``request_stop`` below says. Every signal is logged,
    and none after the first changes anything: no count of them ends the process sooner (BACKLOG
    #5894, decided under the owner's delegation of 2026-11-29), because each wait in the drain is
    already bounded by ``terminate_grace``.

    A cancellation of the task running this, such as a ``wait_for`` timeout, is the caller's: once
    the supervisor's drain ends, it is raised, not turned into a code. A failed drain outranks it
    and returns 3, as :meth:`Supervisor.run` ranks the two. Returning 3 withdraws no cancel
    request, so a scope around this still reads each one pending. Once ``asyncio.run``'s own
    SIGINT handler for this loop has taken a Ctrl-C, at least with ``install_signal_handlers``
    False on the main thread, a cancellation is read as a shutdown and returns a code: that
    handler turns a Ctrl-C into a cancellation of its main task, which reaches this one too when
    the main task awaits it.

    ``route`` is the one :func:`supervise` installed for both phases; without it, this installs its
    own handlers when ``install_signal_handlers``."""
    runner: asyncio.Task[None] | None = None
    first_signal: float | None = None
    caller_cancel: asyncio.CancelledError | None = None
    started = False
    # The cancel requests already pending on entry are not this call's: at least an outer scope's
    # that is still unwinding, or one a task swallowed earlier without withdrawing it (as BACKLOG
    # #5004). Only requests made since are read as the caller's.
    current = asyncio.current_task()
    assert current is not None
    baseline = current.cancelling()

    async def run_supervisor() -> None:
        nonlocal started
        started = True
        await supervisor.run()

    def request_stop() -> bool:
        nonlocal first_signal
        if runner is None or runner.done():
            # The supervisor has returned, and the signal is the next phase's. (``runner`` is
            # never None here: this phase is entered only once it exists.)
            return False
        # The request first, so nothing the log lines below do can lose it.
        supervisor.stop()
        if not started:
            # run() clears a stop when it starts, so one made before its first step would be
            # lost. Cancelling the unstarted task ends it before it launches anything, as on
            # main, where every signal cancelled it.
            runner.cancel()
        now = time.monotonic()
        if first_signal is None:
            first_signal = now
            logger.info(
                "supervise: shutdown signal; draining the engine shards, each of the drain's "
                "waits bounded by terminate_grace (%gs), so the whole drain can take several",
                supervisor.terminate_grace,
            )
        else:
            logger.info(
                "supervise: shutdown signal while draining; the stop has run %.1fs and continues, "
                "each of its waits bounded by terminate_grace (%gs); further signals change "
                "nothing",
                now - first_signal,
                supervisor.terminate_grace,
            )
        return True

    # A shutdown signal only asks the supervisor to stop, and never cancels a task that has
    # started; one that has not is cancelled, as request_stop says. A cancellation
    # can cut the drain short: on Windows a second Ctrl-C under ``asyncio.run``'s own handler
    # raises KeyboardInterrupt out of the loop, whose teardown cancels the drain's own task,
    # leaving a child running and losing exit 3 (BACKLOG #5894). A stop request repeats harmlessly.
    # The handlers go in inside the try, so one that raises still has the undos already made run.
    phase = _ShutdownRoute() if route is None else route
    restore: list[Callable[[], None]] = []
    # The drain's outcome is read from the supervisor, not from how run() ended.
    try:
        _install_own_handlers(route, phase, install_signal_handlers, restore)
        runner = asyncio.create_task(run_supervisor(), name="supervisor")
        phase.enter(request_stop)
        await runner
    except asyncio.CancelledError as exc:
        if isinstance(exc.__cause__, Exception) and supervisor.drain_failure is None:
            # run() raises this when it was cancelled from outside while it drained after a
            # watcher failed. The failure still is one, as it is without the cancellation.
            raise exc.__cause__ from exc
        if (
            current.cancelling() > baseline
            and supervisor.drain_failure is None
            and not _ctrl_c_cancelled_this_loop()
        ):
            # The caller's own cancellation, not a shutdown this returns a code for. It is raised
            # once the closing lines below are logged. Once asyncio.run's own SIGINT handler has
            # taken a Ctrl-C on this loop, the Ctrl-C arrives as a cancellation like this one, so
            # it is read as a shutdown.
            caller_cancel = exc
        else:
            logger.info("supervise: shutting down")
    except ShardDrainError:
        pass
    except KeyboardInterrupt:
        # At least a watcher's KeyboardInterrupt.
        if runner is None:
            raise
        runner.cancel()
        await asyncio.gather(runner, return_exceptions=True)
    except SystemExit:
        if supervisor.drain_failure is None:
            raise
    finally:
        phase.leave()
        if route is None:
            phase.close()
        _undo_all(restore)
    drain_failure = supervisor.drain_failure
    # run() returns on its own only once every watcher has. With every shard tripped, the whole
    # fleet is down, which is not a clean shutdown.
    if len(supervisor.crash_looped) == len(specs):
        logger.error(
            "supervise: every engine shard tripped the crash-loop breaker (%s); the whole fleet is "
            "down",
            join_shard_names(supervisor.crash_looped),
        )
    elif supervisor.crash_looped:
        logger.error(
            "supervise: stopped with engine shard(s) %s down after a crash loop",
            join_shard_names(supervisor.crash_looped),
        )
    if drain_failure is not None:
        logger.error(
            "supervise: the shutdown drain failed: %s; a process may be stranded", drain_failure
        )
        return 3
    if caller_cancel is not None:
        raise caller_cancel
    return 1 if len(supervisor.crash_looped) == len(specs) else 0


class _ShutdownRoute:
    """Where a shutdown signal goes: the phase that is running. When the running one declines it
    (its ``target`` returns False), the signal is held for the next phase to :meth:`enter`, which
    acts on it when ``replay`` and otherwise drops it, logged; one still held when the route is
    closed (:meth:`close`) is logged there. One that arrives with no phase running is logged and
    changes nothing: at least on POSIX after both phases have ended, where the loop handlers stay
    installed through ``asyncio.run``'s teardown. On Windows the handlers are removed once
    :func:`supervise` returns, so a later Ctrl-C reaches this only if it was queued before."""

    def __init__(self) -> None:
        self._target: Callable[[], bool] | None = None
        self._held = 0

    def fire(self) -> None:
        if self._target is None:
            logger.info(
                "supervise: shutdown signal after the supervisor stopped; the exit already under "
                "way continues"
            )
        elif not self._target():
            self._held += 1

    def enter(self, target: Callable[[], bool], *, replay: bool = True) -> None:
        self._target = target
        held, self._held = self._held, 0
        if not held:
            return
        if replay:
            self.fire()
        else:
            logger.info(
                "supervise: %d shutdown signal(s) after the engine shards stopped; the shutdown "
                "already under way continues",
                held,
            )

    def leave(self) -> None:
        self._target = None

    def close(self) -> None:
        """End the route: a signal still held is logged, since no phase will take it."""
        self._target = None
        held, self._held = self._held, 0
        if held:
            logger.info(
                "supervise: %d shutdown signal(s) after the engine shards stopped; the shutdown "
                "already under way continues",
                held,
            )


def _install_own_handlers(
    route: _ShutdownRoute | None,
    phase: _ShutdownRoute,
    install_signal_handlers: bool,
    restore: list[Callable[[], None]],
) -> None:
    """Give ``phase`` handlers of its own when :func:`supervise` gave no ``route`` and
    ``install_signal_handlers`` asks for them. Called inside the caller's try, so an install that
    raises still has the undos already in ``restore`` run."""
    if route is None and install_signal_handlers:
        _install_shutdown_handlers(phase.fire, restore)


def _install_shutdown_handlers(
    callback: Callable[[], None], undo: list[Callable[[], None]]
) -> None:
    """Make every shutdown signal call ``callback`` on the loop, and append to ``undo`` what to
    run once the phase it serves ends (:func:`_undo_all`). Each undo is appended as soon as its
    handler is in, so one that raises leaves the caller the undos already made.

    Where the loop takes signal handlers, as on POSIX, they go through it, and stay installed until
    the loop closes, so a late signal still reaches ``callback``. Where it does not, as on Windows,
    a plain ``signal.signal`` handler replaces the process's own, ``asyncio.run``'s SIGINT handler
    included, and hands ``callback`` to the loop thread-safely; its undo puts the previous handler
    back. A signal that cannot be given a handler, at least off the main thread, is logged at
    WARNING and keeps whatever handler the process already has."""
    loop = asyncio.get_running_loop()

    def on_os_signal(signum: int, frame: object) -> None:
        loop.call_soon_threadsafe(callback)

    for sig in _shutdown_signals():
        try:
            loop.add_signal_handler(sig, callback)
            continue
        except NotImplementedError:
            pass
        except (ValueError, RuntimeError, OSError) as exc:
            logger.warning("supervise: no shutdown handler for %s: %s", sig.name, exc)
            continue
        try:
            previous = signal.signal(sig, on_os_signal)
        except (ValueError, OSError) as exc:
            logger.warning("supervise: no shutdown handler for %s: %s", sig.name, exc)
            continue
        undo.append(functools.partial(_restore_signal, sig, on_os_signal, previous))


def _ctrl_c_cancelled_this_loop() -> bool:
    """Whether SIGINT's handler is ``asyncio.run``'s own (an :class:`asyncio.Runner`'s) for the
    running loop, and has taken a Ctrl-C, which it turns into a cancellation of its main task."""
    handler = signal.getsignal(signal.SIGINT)
    if not isinstance(handler, functools.partial):
        return False
    runner = getattr(handler.func, "__self__", None)
    main_task = handler.keywords.get("main_task")
    if not isinstance(runner, asyncio.Runner) or not isinstance(main_task, asyncio.Future):
        return False
    if main_task.get_loop() is not asyncio.get_running_loop():
        return False
    # CPython's count of the Ctrl-Cs the runner took. Where it cannot be read, a cancellation is
    # read as one, the result every cancellation had before BACKLOG #5894.
    count = getattr(runner, "_interrupt_count", 1)
    return not isinstance(count, int) or count > 0


def _undo_all(undos: Sequence[Callable[[], None]]) -> None:
    """Run every undo :func:`_install_shutdown_handlers` appended. One that fails is logged, and
    the rest still run."""
    for undo in undos:
        try:
            undo()
        except (ValueError, OSError, TypeError) as exc:
            logger.warning("supervise: could not restore a signal handler: %s", exc)


def _restore_signal(
    sig: signal.Signals, ours: Callable[[int, object], None], previous: object
) -> None:
    """Put back ``previous`` for ``sig``, unless something replaced ``ours`` since. ``previous``
    is ``None`` when the old handler was not installed from Python. That cannot be put back, so
    the default action is, rather than leave ``ours`` pointing at a loop about to close."""
    if signal.getsignal(sig) is ours:
        signal.signal(sig, signal.SIG_DFL if previous is None else previous)  # type: ignore[arg-type]


class TeardownBoundedExecutor(ThreadPoolExecutor):
    """A default executor for ``supervise``'s loop whose ``shutdown(wait=True)`` waits at most
    ``join_timeout`` seconds for the calls still running (BACKLOG #5894).

    ``asyncio.run`` ends by shutting the loop's default executor down, and waits up to 300 s for
    it. Under ``supervise`` a call still running there is at least an abandoned CRL pass or a
    discovery that outlived a cancel, and its worker thread cannot be cancelled. On POSIX the
    supervisor's loop signal handlers swallow SIGINT and SIGTERM all that time. With this
    executor the wait ends after ``join_timeout``, logged at WARNING, and the loop closes.

    Known limit: the interpreter's own exit still joins every pool worker thread with no
    timeout, so a call that never returns still holds the process after this. Only killing the
    process bounds that."""

    def __init__(self, join_timeout: float = TEARDOWN_JOIN_TIMEOUT) -> None:
        if not (math.isfinite(join_timeout) and join_timeout >= 0):
            raise ValueError(
                f"join_timeout must be a finite number of seconds >= 0, got {join_timeout!r}"
            )
        super().__init__(thread_name_prefix="asyncio")
        self.join_timeout = join_timeout
        self._calls_lock = threading.Lock()
        self._calls: set[Future[Any]] = set()

    def submit[**P, T](self, fn: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs) -> Future[T]:
        future = super().submit(fn, *args, **kwargs)
        with self._calls_lock:
            self._calls.add(future)
        # Added after the set, so a call already finished is discarded at once rather than kept.
        future.add_done_callback(self._settled)
        return future

    def _settled(self, future: Future[Any]) -> None:
        with self._calls_lock:
            self._calls.discard(future)

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        super().shutdown(wait=False, cancel_futures=cancel_futures)
        if not wait:
            return
        with self._calls_lock:
            running = set(self._calls)
        _, unfinished = wait_for_futures(running, timeout=self.join_timeout)
        if unfinished:
            logger.warning(
                "supervise: %d worker-thread call(s) still running %gs after the shutdown began; "
                "the loop closes without them, and the process still waits for them at exit",
                len(unfinished),
                self.join_timeout,
            )


def _shutdown_signals() -> tuple[signal.Signals, ...]:
    """The OS signals that trigger a clean supervisor shutdown. Windows defines SIGTERM too, but
    only a ``raise`` inside the process sends it there."""
    sigs = [signal.SIGINT]
    term = getattr(signal, "SIGTERM", None)
    if term is not None:
        sigs.append(term)
    return tuple(sigs)
