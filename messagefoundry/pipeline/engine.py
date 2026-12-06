# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The engine: owns the store and supervises the code-first :class:`RegistryRunner`.

This is the object the API layer (and tests) drive. It opens the durable store, recovers
any deliveries left ``inflight`` by a previous crash, and runs the wired Connection/Router/
Handler graph.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol, cast, runtime_checkable

from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS
from messagefoundry.auth.trust_anchors import LaneAnchorCheck
from messagefoundry.config.environments import SnapshotEnvValuesProvider
from messagefoundry.config.models import (
    AckAfter,
    BuildupThreshold,
    InternalErrorPolicy,
    OrderingMode,
    Priority,
    RetryPolicy,
    SaturationThreshold,
    StallThreshold,
)
from messagefoundry.config.settings import (
    BackupSettings,
    CertMonitorSettings,
    ClusterSettings,
    DrSettings,
    EgressSettings,
    ReferenceSettings,
    RetentionSettings,
    SandboxSettings,
    SecretRotationSettings,
    SecurityEnforcement,
    ShadowSettings,
    StoreBackend,
    StoreSettings,
    UpdateCheckSettings,
    engine_owned_dirs,
)
from messagefoundry.config.snapshot import ConfigSnapshot
from messagefoundry.config.tls_policy import HopPosture, TrustAnchorPolicy
from messagefoundry.config.wiring import (
    API_LISTENER_LABEL,
    Registry,
    WiringError,
    assert_trusted_start_paths,
    connector_secret_env_values,
    guarding_with_env_values,
    load_config,
    read_trusted_snapshot,
)
from messagefoundry.controlchars import scrub_log_argument
from messagefoundry.engine_secrets import SecretsDirectoryError
from messagefoundry.pipeline.alerts import (
    AlertSink,
    LoggingAlertSink,
    authority_seal_page,
    cell_tag_failure_forwarder,
    store_cipher_refusal_forwarder,
)
from messagefoundry.pipeline.cert_expiry import CertExpiryRunner, MonitoredCert, certs_from_registry
from messagefoundry.pipeline.cluster import (
    ClusterCoordinator,
    NullCoordinator,
    demote_stop_budget,
)
from messagefoundry.pipeline.config_convergence import ConfigConvergenceRunner
from messagefoundry.pipeline.crl_reload import CrlReloadRunner
from messagefoundry.pipeline.dr import (
    DrCoordinator,
    DrProfileGraphStopped,
    DrProfileNotLeading,
    warn_unset_pass_environment,
)
from messagefoundry.pipeline.dr_backup import BackupRunner
from messagefoundry.pipeline.gcm_invocations import GcmInvocationRunner
from messagefoundry.pipeline.intake_bound import IntakeBoundMonitor
from messagefoundry.pipeline.leader_tasks import LeaderMaintenanceRunner
from messagefoundry.pipeline.log_forward_watch import LogForwardWatch
from messagefoundry.pipeline.path_confine import confine, lexical_roots
from messagefoundry.pipeline.reference_sync import ReferenceSyncRunner
from messagefoundry.pipeline.refused_body import RefusedBodyAllowance, RefusedBodyPolicy
from messagefoundry.pipeline.remote_debug_watch import (
    STOP_FLOOR_SECONDS,
    RemoteDebugRefusalWatch,
    StopDeadline,
)
from messagefoundry.pipeline.retention import RetentionRunner
from messagefoundry.pipeline.secret_rotation import (
    MonitoredSecret,
    SecretRotationRunner,
    SecretStamp,
    enforce_secret_expiry,
    enforce_store_key_expiry,
    held_env_secret_values,
    reconcile_rotation_meta,
    secrets_from_settings_and_stamps,
)
from messagefoundry.pipeline.sharding import (
    join_shard_names,
    owned_destination_set,
    require_converging_transform_state,
)
from messagefoundry.pipeline.state_convergence import (
    StateConvergenceRunner,
    alert_state_cache_failure,
)
from messagefoundry.pipeline.update_check import UpdateCheckResult, UpdateCheckRunner
from messagefoundry.pipeline.wiring_runner import (
    FhirLookupAnchorPass,
    RegistryRunner,
    RunnerLeaseLostError,
    RunnerNotRunningError,
    TeardownReason,
    check_pt_backend_supported,
    check_reference_backend_supported,
    refuse_reference_hop_flags,
)
from messagefoundry.redaction import safe_exc
from messagefoundry.store import MessageStore, SecretRotationMetaStore, Store
from messagefoundry.store.base import sealed_read_errors, store_connect_errors
from messagefoundry.store.crypto import Cipher
from messagefoundry.store.row_seal import TransitPoolLease, probe_row_sealer_at_start
from messagefoundry.store.store import (
    REINGRESS_TARGET_PREFIX,
    AuditAnchorError,
    AuditAppend,
    ConnectionMetrics,
    DestinationMetrics,
    InboundMetrics,
    InjectAudit,
    MessageOrigin,
    OperatorAudit,
    OwnedLanes,
    ReingressOutcome,
    ResendKeyRecord,
    ResendOutcome,
    audit_chain_rolled,
    parse_audit_anchor,
    read_audit_anchor_file,
)
from messagefoundry.store.transit_attestation import enforce_transit_bound_attestation
from messagefoundry.threadhop import to_thread_or_loop
from messagefoundry.transports.base import IntakeGate

__all__ = [
    "ApprovedConfig",
    "ConfigDigestMismatch",
    "ConfigDigestUnavailable",
    "ConfigRefusedBeforeApprovalCheck",
    "ConfigReloadDenied",
    "ConnectionFlagNotRecorded",
    "Engine",
    "ReloadOutcome",
    "ReloadStepFailure",
]

log = logging.getLogger(__name__)

#: How long stop waits for alert-instance writes already scheduled before it closes the store
#: (BACKLOG #2272). Short: a write that has not landed by then is logged and lost, as before.
_ALERT_STATE_DRAIN_SECONDS = 5.0

#: How long stop waits for config writes whose callers were cancelled (BACKLOG #2623), so their
#: audit rows reach the store before it closes. Short, for the same reason as above. Only when no
#: drain ran first: the managed API lifespan runs one under its shutdown budget (BACKLOG #3191), and
#: stop then waits only :data:`_CONFIG_WRITE_LATE_DRAIN_SECONDS`.
_CONFIG_WRITE_DRAIN_SECONDS = 5.0

#: How long stop waits for a config write the lifespan's drain left running. Within the share of
#: the shutdown budget the API reserves for stop (``_ENGINE_STOP_RESERVE_SECONDS`` in
#: ``api/app.py``), and spent only while such a write is still running.
_CONFIG_WRITE_LATE_DRAIN_SECONDS = 1.0

#: How long stop waits for the graph supervisor to exit on its own, an in-flight reconcile
#: included, before it cancels it and waits for the cancel to land. A stop budget does not
#: shorten it (:class:`_StopBudget`).
_GRAPH_SUPERVISOR_STOP_SECONDS = 10.0

#: Under a stop budget (BACKLOG #3191, :class:`_StopBudget`): the least any budgeted wait is given,
#: however little of the budget is left.
_STOP_WAIT_FLOOR_SECONDS = 0.1
#: Under a stop budget: what an earlier budgeted wait keeps back for each later one, so the
#: retention runner's or the CRL runner's wait alone does not cut a later wait, such as the
#: remote-debug watch's last audit pass or the alert-state drain, to the floor. The unbudgeted
#: steps between them can still spend it, and then those waits get the floor.
#: tests/test_engine_stop_budget.py sums it against the engine's reserve.
_STOP_WAIT_SHARE_SECONDS = 0.3
#: Under a stop budget: what is kept back for the store's close, which no budget cuts, since a
#: store left open keeps a non-daemon worker thread alive (BACKLOG #2087). An estimate, not a bound.
_STOP_CLOSE_ALLOWANCE_SECONDS = 0.5
#: How long stop waits, after the store closes, for Transit calls still running on the seal and
#: bulk pools (BACKLOG #3929). Under a stop budget it gets what is left, at least the floor. A call
#: still running then is left to finish, so the stop does not wait out a whole bulk walk.
_TRANSIT_POOL_DRAIN_SECONDS = 2.0
#: Where another engine process shares the store, the startup attachment sweep reclaims only a
#: refcount-0 attachment older than this, by its writer's clock (BACKLOG #5615). An ingest's put and
#: its incref commit take seconds; the margin also covers clock skew between nodes.
_SHARED_STORE_SWEEP_GRACE_SECONDS = 3600.0


class _StopBudget:
    """What each of :meth:`Engine.stop`'s budgeted waits may spend (BACKLOG #3191).

    The budgeted waits are the retention runner's stop (BACKLOG #6526), the CRL reload runner's
    stop, the remote-debug refusal watch's stop, the alert-state drain and, after the store closes,
    the Transit pools' drain (BACKLOG #3929). With no budget each
    keeps its fixed bound. Under one, a wait gets the shorter of its fixed bound and what is left
    of the budget once the time kept for the steps after it is taken out, and never less than
    :data:`_STOP_WAIT_FLOOR_SECONDS` unless its fixed bound is less. So a wait is shortened only
    when its fixed bound would run into the time kept for the later steps. The budget ends the
    wait, not what follows it: a wait that runs out does what it does at its fixed bound. The CRL
    runner's wait then cancels the pass it waited for and waits for that cancel to land with no
    bound, as before. The graph supervisor's wait and the other stop
    steps are not budgeted, so they can still run past the budget."""

    def __init__(self, seconds: float | None) -> None:
        self._deadline = None if seconds is None else asyncio.get_running_loop().time() + seconds

    def wait(self, fixed: float, *, kept: float) -> float:
        """The bound for a wait whose fixed bound is ``fixed``, with ``kept`` seconds held back for
        the steps after it."""
        if self._deadline is None:
            return fixed
        left = self._deadline - asyncio.get_running_loop().time() - kept
        return min(fixed, max(_STOP_WAIT_FLOOR_SECONDS, left))

    def deadline(self, *, kept: float) -> StopDeadline | None:
        """The event-loop time a wait that splits its own share must end by, with ``kept``
        seconds held back for the steps after it; None with no budget."""
        return None if self._deadline is None else StopDeadline(self._deadline - kept)


class _StopSteps:
    """The guard :meth:`Engine.stop` runs each of its steps under (BACKLOG #8190).

    Each step has its own guard. A failed or cancelled step does not by itself skip the rest,
    except in at least the cases below. A failed or cancelled barrier skips every later step and
    the close. A cancel of the stop is told apart from a CancelledError a step leaked from a task
    of its own by the stopping task's cancel count: a CancelledError is a cancel of the stop when
    the count is above both its value at the stop's entry and its value when the stop last took a
    cancel, whichever step took delivery of it. A cancel requested before the stop and not yet
    delivered is delivered and held by :meth:`take_a_pending_cancel`, before the first step, and
    counts as taken in the first step that runs, where it would otherwise have been delivered,
    or as one in the graph stop when no step runs before it. Delivered early, it does not cut that
    first step's own wait, as one delivered in it would. A cancel of the stop is held, and
    raised by :meth:`finish` in place of any ordinary error, which is then logged; one that a step
    swallowed is raised too, since the count still shows it. A leaked CancelledError
    is a step failure like any other, except at least where a cancel of the stop that a step
    swallowed came before it: the count then cannot tell them apart, and the leak is read as the
    stop's cancel. The first failure is held and raised by :meth:`finish`, and logged when it
    happens, with its traceback, when it is an ordinary Exception; a later one is logged when it
    happens, unless it replaces the held one, which is then logged again. A SystemExit,
    KeyboardInterrupt or other BaseException that is not an Exception replaces a held ordinary
    error, is never replaced, and is raised in place of a cancel.

    A cancel of the stop that a step before the graph stop let out marks the stop as leaving,
    unless the step was given ``leaves_on_cancel=False``, and so does one requested before the
    stop whose first step is such a step, whether that step would have let it out or swallowed
    it. A cancel a step swallowed does not: the graph stop and the close run, and a wedged
    inbound then holds the stop. :meth:`leave_before_graph_stop`, called where the graph stop
    would begin, raises as :meth:`finish` orders it when the stop is leaving or a step before it
    held a BaseException that is not an Exception, so that stop is never begun or waited on and
    the store is left open.

    A ``barrier`` step is one whose failure or cancel leaves the graph possibly still live: the
    registry runner's stop raises before it cancels the drain side's workers (ADR 0157 Amendment
    B). The stop then raises at once, as :meth:`finish` orders it, so the coordinator is not
    deregistered and the store is not closed under a live graph: a held SystemExit or
    KeyboardInterrupt first, then a cancel of the stop, then the barrier's own failure, which
    replaces an earlier ordinary one. GeneratorExit is not caught either, so a stop coroutine that
    is being closed runs no further step; a held failure or cancel is logged then."""

    def __init__(self) -> None:
        self._task = asyncio.current_task()
        # Read at entry: a cancel the caller took before calling stop() is not the stop's, and one
        # a step swallowed still counts at the end.
        self._baseline = self._cancels()
        # The count when the stop last took a cancel: a CancelledError with the count no higher
        # was requested by nobody since, so a step leaked it.
        self._taken = self._baseline
        self._cancel: asyncio.CancelledError | None = None
        # Whether a step that leaves on a cancel let one of the stop out, or was the first step
        # after a cancel requested before the stop.
        self._leaves = False
        # A cancel taken before the first step, not yet counted against a step.
        self._pending_unplaced = False
        self._failure: BaseException | None = None
        self._failure_label = ""

    def _cancels(self) -> int:
        return 0 if self._task is None else self._task.cancelling()

    async def take_a_pending_cancel(self) -> None:
        """Deliver and hold a cancel requested before the stop and not yet delivered, so the step
        it would otherwise reach does not take it for a leak, or swallow it. With the count at
        zero none can be pending and this does not suspend; above zero it costs one turn of the
        event loop."""
        if self._baseline == 0:
            return
        try:
            await asyncio.sleep(0)
        except asyncio.CancelledError as exc:
            self._cancel, self._taken = exc, self._cancels()
            self._pending_unplaced = True

    def leave_before_graph_stop(self) -> None:
        """Called where the graph stop would begin: raise, as :meth:`finish` orders it, if a step
        held a BaseException that is not an Exception, such as SystemExit or KeyboardInterrupt,
        if a step that leaves on a cancel let one out,
        or if a cancel taken before the first step is still unplaced, since the graph stop would
        then be the step to take it."""
        if self._exiting or self._leaves or self._pending_unplaced:
            self.finish()

    @property
    def _exiting(self) -> bool:
        """Whether the held failure is not an Exception, such as SystemExit or KeyboardInterrupt,
        and so is raised before all else."""
        return self._failure is not None and not isinstance(self._failure, Exception)

    @contextlib.contextmanager
    def step(
        self, label: str, *, barrier: bool = False, leaves_on_cancel: bool = True
    ) -> Iterator[None]:
        if self._pending_unplaced:
            self._pending_unplaced = False
            self._leaves = self._leaves or leaves_on_cancel
        try:
            yield
        except GeneratorExit:
            if self._failure is not None:
                log.error(
                    "the engine stop was closed during step %r; the failure held from step %r is "
                    "dropped: %s",
                    label,
                    self._failure_label,
                    safe_exc(self._failure),
                )
            if self._cancel is not None or self._cancels() > self._baseline:
                log.error(
                    "the engine stop was closed during step %r; its held cancel is dropped", label
                )
            raise
        except asyncio.CancelledError as exc:
            if self._cancels() > self._taken:
                self._cancel, self._taken = self._cancel or exc, self._cancels()
                self._leaves = self._leaves or leaves_on_cancel
            else:
                leaked = RuntimeError(
                    f"engine stop step {label!r} ended cancelled, though the stop was not cancelled"
                )
                leaked.__cause__ = exc
                self._hold(label, leaked, replaces=barrier)
            if barrier:
                self.finish()
        except BaseException as exc:  # noqa: BLE001 - held, and raised once every step has run
            self._hold(label, exc, replaces=barrier or not isinstance(exc, Exception))
            if barrier:
                self.finish()

    def _hold(self, label: str, exc: BaseException, *, replaces: bool) -> None:
        """Hold ``exc`` as the failure to raise. The first failure is held, and logged when it
        happens, with its traceback, when it is an ordinary Exception, so a process killed in a
        later step still leaves it in the log; an exit request is not logged as a failure. A
        failure already held is kept, and ``exc`` is logged in its place, unless ``replaces`` is
        true and the held one is an ordinary Exception; then ``exc`` is held and the one it
        replaces is logged. So a held SystemExit or KeyboardInterrupt is never replaced: a later
        step's failure is logged, and :meth:`finish` raises the held one."""
        held, held_label = self._failure, self._failure_label
        if held is None or (replaces and isinstance(held, Exception)):
            self._failure, self._failure_label = exc, label
            if held is None:
                if isinstance(exc, Exception):
                    # On the handlers logging_setup configures, exc_info is rendered through
                    # safe_traceback; a handler without that guard renders it raw.
                    log.error("engine stop step %r failed: %s", label, safe_exc(exc), exc_info=exc)
                return
            exc, label = held, held_label
        # safe_exc, as the registry runner renders an inbound stop's failure: no traceback.
        log.error(
            "engine stop step %r failed; another stop failure is raised in its place: %s",
            label,
            safe_exc(exc),
        )

    def finish(self) -> None:
        """Raise what the steps left: SystemExit or KeyboardInterrupt first, then a cancel of the
        stop, then the held failure."""
        failure = self._failure
        if self._exiting and failure is not None:
            raise failure
        if self._cancel is not None or self._cancels() > self._baseline:
            if failure is not None:
                # The cancel replaces this error: said here, the error itself was logged when it
                # was held.
                log.error(
                    "engine stop step %r failed; the stop's cancel is raised in its place: %s",
                    self._failure_label,
                    safe_exc(failure),
                )
            raise self._cancel if self._cancel is not None else asyncio.CancelledError()
        if failure is not None:
            raise failure


#: How long a connection flag toggle waits for the lock, then again for the store (BACKLOG #2623). A
#: write normally takes milliseconds, so this is a stuck or saturated store. Well under the API's
#: 120 s request deadline (``api/request_timeout.py``), so the caller hears the toggle's own refusal
#: and the console shows its page, not the deadline's JSON. It bounds the wait for the engine's
#: write lock and then, afresh, the store call, so a toggle's wall-clock ceiling is about two of
#: these plus the unwind below. A toggle still queued behind a stuck one at this bound is refused,
#: having written nothing. If the stuck one gives way first, the queued one reaches the store and
#: can be cut off there in turn, and its change may still land. Time in the queue never cuts off a
#: store call that would have finished. This bound covers nothing before those two waits: the auth gate writes first, so a
#: store stopped outright can still meet that deadline there. A refusal in the store call comes once
#: that call has unwound, which a stalled store can stretch past this, by ``_ROLLBACK_TIMEOUT`` on
#: SQLite. It sits inside the tracked write, so it also ends a write whose caller has gone. Read at
#: call time.
CONNECTION_FLAG_WRITE_TIMEOUT_SECONDS = 10.0

#: How long a DR release waits for the staged queue to drain before it hands back anyway, leaving
#: the rest queued (vault BACKLOG #2752). Kept well under the API's 120 s request deadline
#: (``api/request_timeout.py``) with room for the release hook's default 30 s bound and the
#: listener stops before it, so in the default configuration the caller who asked for the release
#: is the one told how it ended. The release itself outlives a caller the deadline cuts off
#: (``api/outlive.py``), so this bound decides what the caller hears, never whether the hand-back
#: completes. ``tests/test_dr_outlive_deadline.py`` pins the ordering.
DR_RELEASE_DRAIN_TIMEOUT_SECONDS = 60.0


class ConfigReloadDenied(Exception):
    """A /config/reload target lies outside the allowed reload roots (RCE guard).

    The API maps this to 403. Because the loader executes Python from the target directory, a
    reload may only load from the server's startup ``--config`` dir or an explicitly configured
    ``config_reload_roots`` entry — never an arbitrary client-supplied path."""


class ConfigDirUnreadable(Exception):
    """A reload target that could not be resolved or listed for a reason other than its being
    missing, such as a parent the service account cannot traverse or a directory it cannot list. :meth:`Engine.reload_detail` and
    :meth:`Engine.reload_target_approval` raise it before anything is read or swapped, so the reload
    routes and the dual-control release refuse and audit it like any other refusal. The cause is
    logged at WARNING where it is raised; the message names no path."""

    def __init__(self) -> None:
        super().__init__("the config directory could not be resolved or listed")


class ConfigDigestMismatch(Exception):
    """A released reload's config is not the config its approval named (vault BACKLOG #2596).

    :meth:`Engine.reload_detail` raises it before anything is swapped. ``approved`` is the digest
    the release is bound to, or ``None``, which no config matches; ``current`` is the digest of
    the directory now, or ``None`` when it could not be read. Both are content digests, never file
    content. ``value_file`` is True when the two digests match and the environment value file is
    not the one the approval bound, which neither digest covers."""

    def __init__(
        self, approved: str | None, current: str | None, *, value_file: bool = False
    ) -> None:
        super().__init__("the config on disk is not the config this reload's approval named")
        self.approved = approved
        self.current = current
        self.value_file = value_file


class ConfigDigestUnavailable(Exception):
    """The digest of a gated reload's config could not be taken (vault BACKLOG #2596). At release
    nothing can then be checked against the approval, and at request there is nothing for an
    approval to name, so no hold is filed. The cause is logged at WARNING where the digest failed;
    ``approved`` is the digest the hold captured, or ``None`` at request time. Raised before
    anything is swapped."""

    def __init__(self, approved: str | None) -> None:
        super().__init__(
            "the config's digest could not be taken"
            + ("" if approved is None else " to check it against its approval")
        )
        self.approved = approved


class ConfigRefusedBeforeApprovalCheck(WiringError):
    """A released reload refused as a ``WiringError`` before its snapshot's digest was checked
    against its approval (vault BACKLOG #2596): at least by the settings preflight, or by the
    config source's trust check, which stats paths and reads no contents. It keeps the refusal's
    message, cause and traceback, so it is audited with the reason that refusal gets. ``approved``
    is the digest the hold captured, or ``None``, so the audit row can name the approval the
    refusal stopped."""

    def __init__(self, refusal: WiringError, approved: str | None) -> None:
        super().__init__(str(refusal))
        self.approved = approved


class ConnectionFlagNotRecorded(Exception):
    """A flag toggle the store did not confirm (BACKLOG #2623). The flag and its audit row are one
    transaction, so they land together or not at all, and a failed statement leaves neither. A
    commit whose answer was lost may have landed both, and one cut off at
    :data:`CONNECTION_FLAG_WRITE_TIMEOUT_SECONDS` may land after this is raised, so nothing here
    says which. A row that lands that way is in the audit chain but not the off-box tee
    (``store.store.AuditedWrite``). A toggle refused while it queued behind another wrote nothing,
    but the one it queued behind may still land, so it gets this same refusal. The API answers
    503: the store, not the request, is at fault.

    While the store stays open, that bound is what cuts a write off. A request deadline or a
    shutdown ends only its caller's wait, so that caller never gets this.
    :meth:`Engine.set_connection_flag` says what happens to the write."""


def _log_abandoned_config_write(task: asyncio.Task[None]) -> None:
    """Log how a config write ended after its caller was cancelled, since nobody else reads it.

    Reading the error here also marks it retrieved, so asyncio does not report it again."""
    if task.cancelled():
        log.warning("config write cancelled after its caller had gone")
        return
    exc = task.exception()
    if exc is not None:
        log.warning("config write failed after its caller had gone: %s", safe_exc(exc))


@dataclass(frozen=True, slots=True)
class ApprovedConfig:
    """The config a dual-control approval released, which :meth:`Engine.reload_detail` binds a
    reload to (vault BACKLOG #2596, step 3). ``fingerprint`` is the digest the release is bound
    to; a reload bound to ``None`` refuses every config.

    ``value_file`` binds the environment value file the engine reads from outside the config
    directory, which ``fingerprint`` leaves out because that digest is published unkeyed: the
    :func:`~messagefoundry.store.crypto.config_value_file_mac` record the hold captured, as its
    params stored it, so any value. ``None`` when it captured none, because the engine read no such
    file or the store holds no in-process key (:func:`_require_approved` says what each means)."""

    fingerprint: str | None
    value_file: object = None


#: Every way reading a value file fails that an engine refuses as a bad config rather than a
#: fault, for a reload (:meth:`Engine.reload_detail`, whose comment says why each is here) and a
#: start (:meth:`Engine.apply_start_env_values`).
_VALUE_READ_ERRORS = (ValueError, TypeError, RecursionError, OSError)


def _vetted_start_values(
    provider: SnapshotEnvValuesProvider, snapshot: ConfigSnapshot
) -> Mapping[str, Any] | None:
    """:meth:`Engine.apply_start_env_values`'s worker-thread body: ``provider``'s values from
    ``snapshot``, or ``None`` for a value file the snapshot does not cover.

    The start's load read ``environments/`` before any vet. ``from_snapshot`` vets the value file
    and its folder before it parses those bytes, and the file is then read once more, after that
    vet: only where it holds the bytes the snapshot read are they applied, so they are the bytes
    of a file the vet passed, read after it, as the build's own read was (vault BACKLOG #2596).
    An edit since the load is refused rather than applied unvetted or left unnamed."""
    read = provider.from_snapshot(snapshot)
    value_file = provider.value_file
    if (
        read is not None
        and value_file is not None
        and not snapshot.holds_value_file_now(value_file)
    ):
        raise WiringError(
            f"environment value file {value_file} changed after the start's config load read it, "
            "so the start applies none of it; start again"
        )
    return read


def _require_approved(
    snapshot: ConfigSnapshot | None, approval: ApprovedConfig, cipher: Cipher
) -> None:
    """Raise unless ``snapshot`` is the config ``approval`` names: :class:`ConfigDigestMismatch`
    when the approval named no digest, the digests differ, or the value file is not the one it
    bound; :class:`ConfigDigestUnavailable` when no snapshot could be read now (``None``).

    The value file the snapshot holds from outside the config directory is checked against
    :attr:`ApprovedConfig.value_file` under ``cipher``'s keyring, so a hold filed before a store key
    rotation still verifies while the retired key stays configured. A hold that bound none while
    the snapshot holds one is refused, except on a store with no in-process key, where none can be
    bound: there the release goes on, as before the value file was read into the snapshot, and a
    WARNING says so. A binding no key in the keyring checks is :class:`ConfigDigestUnavailable`,
    not a change (vault BACKLOG #2596)."""
    from messagefoundry.config.fingerprint import (
        fingerprint_matches,
        snapshot_fingerprint,
        value_file_material,
    )
    from messagefoundry.store.crypto import verify_config_value_file_mac

    current = None if snapshot is None else snapshot_fingerprint(snapshot)
    if approval.fingerprint is None:
        raise ConfigDigestMismatch(None, current)
    if snapshot is None or current is None:
        raise ConfigDigestUnavailable(approval.fingerprint)
    if not fingerprint_matches(current, approval.fingerprint):
        raise ConfigDigestMismatch(approval.fingerprint, current)
    try:
        material = value_file_material(snapshot)
    except ValueError as exc:
        log.warning("the environment value file could not be checked: %s", safe_exc(exc))
        raise ConfigDigestUnavailable(approval.fingerprint) from exc
    held = approval.value_file
    if material is None and held is None:
        return
    if material is not None and held is None and cipher.audit_mac_key() is None:
        log.warning(
            "the environment value file %s is not bound to this reload's approval: the store "
            "holds no in-process key to bind it under, so an edit to it since the request is "
            "not refused",
            scrub_log_argument(str(snapshot.value_file)),
        )
        return
    if material is None or held is None:
        raise ConfigDigestMismatch(approval.fingerprint, current, value_file=True)
    verified = verify_config_value_file_mac(cipher, material, held)
    if verified is None:
        # Not a change: a binding no key in this store's keyring checks, such as one taken under
        # a retired key since dropped, or a record of another shape. Refused, never let through.
        log.warning(
            "the environment value file binding of this reload's approval could not be checked: "
            "it names no key this store holds, or is not a binding this release reads"
        )
        raise ConfigDigestUnavailable(approval.fingerprint)
    if not verified:
        raise ConfigDigestMismatch(approval.fingerprint, current, value_file=True)


@dataclass(frozen=True, slots=True)
class ReloadStepFailure:
    """One named step of a config reload that did not complete, with a PHI-free reason.

    ``step`` is a stable machine-readable label (``config_fingerprint``, ``reference_sync``,
    ``cluster_propagate``, ``outbound_close``); ``detail`` is a
    :func:`~messagefoundry.redaction.safe_exc` rendering, so it carries the exception type and a
    redacted message and never a message body."""

    step: str
    detail: str


def _dr_profile_not_leading() -> DrProfileNotLeading:
    """The DR profile step's lease refusal (BACKLOG #5906), in its own words: a follower's graph
    has already stopped, and a DR activation is not a reload to retry on the leader."""
    return DrProfileNotLeading(
        "this node does not hold the cluster lease, so the DR profile step applied nothing"
    )


def _outbound_close_failure(close_failures: Sequence[tuple[str, str]]) -> ReloadStepFailure:
    """The ``outbound_close`` step for the connectors a reload replaced or retired and could not
    close, as ``(outbound name, reason)`` pairs from :meth:`RegistryRunner.reload` (engine PR 2815,
    BACKLOG #5755)."""
    return ReloadStepFailure(
        "outbound_close",
        "; ".join(f"outbound {name!r}: {detail}" for name, detail in close_failures),
    )


@dataclass(frozen=True, slots=True)
class ReloadOutcome:
    """What a :meth:`Engine.reload_detail` call actually did, so the report matches the engine.

    Three situations a caller must be able to tell apart, because they call for different operator
    action:

    * **The reload did not happen.** The call RAISES (at least ``ConfigReloadDenied``,
      ``ConfigDirMissing``, ``ConfigDirUnreadable``, ``ConfigDigestMismatch``,
      ``ConfigDigestUnavailable``, ``WiringError``, or a connector build failure) and returns no
      outcome at all. The previously
      live graph is untouched, so the operator fixes the config and retries.
    * **The reload happened cleanly.** ``applied`` is True and ``failures`` is empty.
    * **The reload happened and a follow-on step failed.** ``applied`` is True and ``failures``
      names each step, once each (``outbound_close`` names every lane in its ``detail``). The NEW
      graph is live. Reporting outright failure here would describe an
      engine that does not exist, and reporting plain success would hide a step an operator has to
      go finish by hand -- so the partial outcome is its own answer (ASVS 2.3.3, BACKLOG #1111).

    A dry run applies nothing, so it reports ``applied`` False with no failures.

    ``directory`` is the resolved directory this call loaded, applied or not. A dry run's audit row
    reads it here, because :attr:`Engine.last_reload_dir` moves only on an applied reload.

    ``fingerprint`` is the ADR 0041 D1 digest an applied reload took of ``directory`` before its
    swap, or ``None`` when it could not take one (and always for a dry run). The reload's audit row
    reads it here rather than off :attr:`Engine.loaded_config_fingerprint`: a second reload can swap
    the graph again before the first one's row is written (vault BACKLOG #2257).

    ``config_version`` is the shared cluster config version this reload applied: the one an
    operator reload bumped the cluster to, or the one a convergence reload converged on. Both rows
    carry it, so a follower's row names the operator act it followed (vault BACKLOG #3109). It is
    ``None`` at least on a single node, on a dry run, when the bump failed, and on any
    ``propagate=False`` reload until :meth:`Engine._converge_reload` sets it.

    ``initiator_digest`` is, on a convergence reload, the digest the initiating node stored with
    ``config_version`` when it bumped it (:func:`~messagefoundry.config.fingerprint.shared_digest_of`
    reads it), so the row can set the operator's bytes beside this node's own ``fingerprint`` (vault
    BACKLOG #3109). What pairs it with the version is the stamp the bump stores beside it
    (:func:`~messagefoundry.pipeline.cluster.stamped_config_digest`) and the coordinator's
    version-equality check
    (:meth:`~messagefoundry.pipeline.cluster.ClusterCoordinator.config_digest_cached`). ``None``
    when not known: on every other reload, when the initiator stored none, when the cache had
    already moved on to a later bump, or when what was stored is not a digest.

    ``restart_required`` names each settings trust anchor the settings preflight found changed on
    disk since its consumer loaded it. The reload checked the new file but does not apply it, so
    those take a restart (BACKLOG #2185, #3015). ``None`` means not checked: a dry run skips the
    preflight. An empty tuple means no anchor the preflight reports on changed, including when no
    preflight is configured. That is narrower than "no restart needed": ``docs/SECURITY.md``, *What
    a reload's ``restart_required`` list covers*, says what it leaves out."""

    registry: Registry
    applied: bool
    directory: Path
    failures: tuple[ReloadStepFailure, ...] = ()
    fingerprint: Mapping[str, object] | None = None
    config_version: int | None = None
    initiator_digest: Mapping[str, object] | None = None
    restart_required: tuple[str, ...] | None = None
    #: The ``env()`` values an applied reload swapped in with ``registry``, so an audit row reads
    #: that graph's loosenings against the values it builds with, whatever the runner holds by then
    #: (vault BACKLOG #3814). ``None`` for a dry run. They include secret values, so they are kept
    #: out of the repr and of equality.
    env_values: Mapping[str, Any] | None = field(default=None, repr=False, compare=False)

    @property
    def degraded(self) -> bool:
        """True when the graph swapped but at least one follow-on step did not complete."""
        return self.applied and bool(self.failures)

    @property
    def failed_steps(self) -> list[str]:
        """The names of the follow-on steps in :attr:`failures`, as a reload's answer and its audit
        row report them."""
        return [f.step for f in self.failures]


@runtime_checkable
class _SupportsDemoteHook(Protocol):
    """The OPTIONAL demotion edge-trigger capability (ADR 0157 Inc 5).

    Deliberately NOT part of :class:`ClusterCoordinator`: that Protocol is ``@runtime_checkable`` and a
    standalone test stand-in isinstance-checks against it, so widening it is a multi-site enumeration —
    the exact defect class this avoids. A coordinator without the hook simply keeps the poll-only path,
    which is correct, just up to one ``_graph_reconcile_interval`` slower.

    Note what the compile-time Protocol guard in ``cluster_sqlserver.py`` can and cannot do: it asserts
    that coordinator is assignable to ``ClusterCoordinator``, which does NOT include this hook — so
    omitting the SQL Server twin would still type-check. The only real backstops are the tests that pin
    both shipped coordinators against this Protocol and fire both edges.
    """

    def set_on_demote(self, callback: Callable[[], None] | None) -> None: ...


class Engine:
    def __init__(
        self,
        store: Store,
        *,
        poll_interval: float = 0.25,
        max_correlation_depth: int = 8,
        per_lane_wake: bool = False,  # B12 (ADR 0061): per-lane wake events; default-OFF singleton wake
        claim_mode: str = "pooled",  # ADR 0066/#744: "pooled" (default) | "per_lane" (byte-identical opt-out)
        pooled_claimers_per_stage: int = 1,
        pooled_sweep_interval: float = 0.25,
        pooled_claim_lane_chunk: int = 256,
        pooled_max_processing_lanes: int = 256,
        infra_fault_policy: str = "stop",
        infra_fault_stop_after: int = 10,
        infra_fault_backoff_cap: float = 60.0,
        credential_fault_policy: str = "stop",  # #109 (ADR 0095): partner account-lockout protection
        schedule_tick_seconds: float = 30.0,  # #147 (ADR 0095): active-window scheduler tick
        fuse_thread_hops: bool = False,  # ADR 0071 B5: SQL-Server-only thread-hop fusion (default-OFF)
        pooled_fusing_workers: int = 8,
        # Both default as PipelineSettings does, so an embedder on keyword defaults runs as serve
        # does (BACKLOG #5794).
        batch_handoff_statements: bool = True,  # ADR 0075: SQL-Server-only per-hop batching (default-ON)
        snapshot_on_send: bool = True,  # ADR 0104: copy-on-Send at Send construction (default-ON)
        connection_events: bool = True,
        response_sent_default: bool = True,
        audit_verify_on_start: bool = False,
        audit_anchor_file: str | Path | None = None,
        config_dir: str | Path | None = None,
        config_reload_roots: Sequence[str | Path] = (),
        inbound_bind_host: str = "127.0.0.1",
        allow_insecure_bind: bool = False,
        delivery_defaults: RetryPolicy | None = None,
        ordering_default: OrderingMode | None = None,
        internal_error_default: InternalErrorPolicy | None = None,
        buildup_default: BuildupThreshold | None = None,
        stall_default: StallThreshold | None = None,
        saturation_default: SaturationThreshold | None = None,
        ack_after_default: AckAfter | None = None,
        stream_inflight_budget_bytes: int = 0,  # #149 ADR 0105: streaming-detach concurrency budget ([inbound])
        max_staged_depth: int = 0,  # BACKLOG #290 slice 2: [inbound] staged-backlog intake pause (0=off)
        # vault BACKLOG #2608: [inbound].refused_body_*
        refused_body: RefusedBodyPolicy | None = None,
        priority_default: Priority | None = None,
        alert_sink: AlertSink | None = None,
        retention_settings: RetentionSettings | None = None,
        cert_monitor_settings: CertMonitorSettings | None = None,
        secret_rotation_settings: SecretRotationSettings | None = None,
        security_enforcement: SecurityEnforcement | None = None,
        update_check_settings: UpdateCheckSettings | None = None,
        backup_settings: BackupSettings | None = None,
        dr_settings: DrSettings | None = None,
        store_settings: StoreSettings | None = None,
        engine_version: str = "",
        api_tls_cert_file: str | None = None,
        api_tls_client_cert_files: Sequence[str] = (),
        settings_monitored_files: Sequence[MonitoredCert] = (),
        api_listener: tuple[str, int] | None = None,
        reference_settings: ReferenceSettings | None = None,
        egress_settings: EgressSettings,
        hop_posture: HopPosture | None = None,
        trust_anchor_policy: TrustAnchorPolicy | None = None,
        shadow_settings: ShadowSettings | None = None,
        active_environment: str | None = None,
        env_values: Mapping[str, Any] | None = None,
        env_values_provider: Callable[[], Mapping[str, Any]] | None = None,
        coordinator: ClusterCoordinator | None = None,
        cluster_settings: ClusterSettings | None = None,
        registry_filter: Callable[[Registry], Registry] | None = None,
        registry_guard: Callable[[Registry], None] | None = None,
        sandbox_settings: SandboxSettings | None = None,
        log_dir: str | None = None,
        registry_preflight: Callable[[Registry, Mapping[str, Any]], Awaitable[None]] | None = None,
        settings_preflight: Callable[[], Awaitable[tuple[str, ...]]] | None = None,
        lane_anchor_check: LaneAnchorCheck | None = None,
        owned_settings: Sequence[object] = (),
    ) -> None:
        self.store = store
        # Settings models this engine is not otherwise handed ([auth], [security], [tls], ...), read
        # only for the directories they name, which the `.processed` archive sweep must never reach
        # (BACKLOG #1188, engine_owned_dirs).
        self._owned_settings = tuple(owned_settings)
        # [sandbox] opt-in Router/Handler subprocess isolation (ADR 0087, #197). None → the
        # SandboxSettings defaults (mode=off, byte-identical). Rendered into a SandboxPolicy passed to
        # every runner this engine builds; read ONCE here (a /config/reload does NOT re-read it —
        # restart to change).
        self._sandbox_settings = sandbox_settings or SandboxSettings()
        # L3 multi-process sharding (messagefoundry/pipeline/sharding.py): an optional pure transform
        # applied to EVERY loaded graph — at startup (add_registry, applied by the caller) and on each
        # reload here — so a `serve --shard X` process keeps owning only shard X's inbounds across
        # reloads. None = identity (the whole graph, unchanged default).
        self._registry_filter = registry_filter
        # An optional refusal over every graph this engine is about to run, called at the first load
        # (by the managed app) and on every reload, dry runs included, before anything is swapped and
        # before the shard filter, so it sees the whole graph. It raises WiringError to refuse. `serve` passes the opt-in
        # [security].require_nonstatic_credentials gate here (BACKLOG #1182); None = no guard.
        self._registry_guard = registry_guard
        # An optional async check over every graph this engine is about to RUN: the first load (by the
        # managed app) and every real reload, after the shard filter, before the swap. Dry runs skip
        # it, because it writes audit rows. It gets the graph and this instance's env() values and
        # raises WiringError to refuse. `serve` passes the per-connection trust-anchor preflight here
        # (BACKLOG #1142, slice 3), preceded by the connection key-file check (BACKLOG #3402); None =
        # no preflight. A DR activation runs it too, over the running graph (_dr_preflight).
        self._registry_preflight = registry_preflight
        # vault BACKLOG #2371, ADR 0031 as amended 2026-10-06: the dialling-CA check the runner
        # awaits for each lane it builds, at start, at an operator start and before a reload. Since
        # vault BACKLOG #3582 the runner awaits it for each FhirLookup too, at start, before a
        # reload and inside a DR activation's bounded preflight. `serve` passes it; None = no
        # check. Not handed to a dry-run checker, which builds nothing live; a first load's
        # throwaway checker carries it for its lookup check (_check_runner).
        self._lane_anchor_check = lane_anchor_check
        # An optional async check run first on EVERY real reload, whoever starts it: the reload route,
        # a held reload a second approver releases, cluster convergence, and the DR profile reload.
        # Dry runs skip it, because it writes audit rows. It raises WiringError to refuse, and
        # otherwise returns the settings a restart must apply (BACKLOG #3015). `serve` passes the
        # settings trust-anchor preflight here (BACKLOG #2034). It is a callback because
        # those anchors are known to the API layer, which this package must never import. None = none.
        self._settings_preflight = settings_preflight
        # Cluster coordination seam (Track B Step 3). None → the no-op NullCoordinator, so single-node
        # (SQLite and single-node Postgres) is byte-identical: is_leader() is always True and
        # start()/stop() do nothing. A DbCoordinator (built by build_coordinator on an enabled [cluster]
        # Postgres store) registers the node + heartbeats and (Step 4) elects a leader for active-passive
        # HA — exactly one node drains the graph. Threaded into every runner this engine builds.
        self._coordinator: ClusterCoordinator = coordinator or NullCoordinator()
        # [cluster] knobs (Track B Step 4). Only reclaim_interval_seconds is read here (the cadence of
        # the leader's lease-reclaim sweep); the rest drive build_coordinator upstream. None → the
        # ClusterSettings() defaults, which is fine because the leader sweep only spawns when the
        # coordinator reclaims inflight rows (i.e. a DbCoordinator), never for the single-node default.
        self._cluster_settings = cluster_settings or ClusterSettings()
        self._leader_maintenance: LeaderMaintenanceRunner | None = None
        # Config-reload convergence (Track B Step 6). Spawned ONLY in clustered mode (is_clustered()),
        # so single-node never pays for it. _applied_config_version is the shared config version this
        # node has applied; seeded to the coordinator's current version (so a fresh node doesn't
        # self-reload) and advanced when this node bumps (operator reload) or converges (follower
        # reload). The node that bumps advances it itself, so its own convergence loop sees no change.
        # The seed is taken before the first load when the caller runs seed_config_version, else at
        # start(); _config_version_seeded says which (vault BACKLOG #3076).
        self._config_convergence: ConfigConvergenceRunner | None = None
        self._applied_config_version: int = 0
        self._config_version_seeded = False
        # Transform-state read-through convergence (Track B Step 6b). Spawned ONLY where another process
        # shares a converging store (_start_state_convergence), so a lone process never pays for it.
        # Each tick it read-throughs any namespace a sibling process wrote/purged into this process's
        # _state_cache (off the hot path, so state_get stays a pure sync dict lookup). Mirrors
        # _config_convergence's lifecycle.
        self._state_convergence: StateConvergenceRunner | None = None
        # The active environment name ([ai].environment / serve --env), passed to every runner this
        # engine builds so a Handler's current_environment() resolves to it (per-face transform logic).
        self._active_environment = active_environment
        self._poll_interval = poll_interval
        # [pipeline] re-ingress loop-prevention cap (ADR 0013 Increment 2); every runner inherits it.
        self._max_correlation_depth = max_correlation_depth
        self._per_lane_wake = per_lane_wake  # B12 (ADR 0061)
        # Pooled per-stage claimers (ADR 0066). Reliability-core + read ONCE here; every runner this
        # engine builds inherits them (a /config/reload never re-reads claim_mode — restart to change,
        # exactly like per_lane_wake). claim_mode="pooled" (the default since #744) builds the per-stage
        # StageDispatchers; the "per_lane" opt-out is byte-identical to the pre-ADR-0066 topology and
        # constructs zero pooled objects in the runner.
        self._claim_mode = claim_mode
        self._pooled_claimers_per_stage = pooled_claimers_per_stage
        self._pooled_sweep_interval = pooled_sweep_interval
        self._pooled_claim_lane_chunk = pooled_claim_lane_chunk
        self._pooled_max_processing_lanes = pooled_max_processing_lanes
        # Pooled T17 infra-fault bound (ADR 0070); every runner this engine builds inherits it.
        self._infra_fault_policy = infra_fault_policy
        self._infra_fault_stop_after = infra_fault_stop_after
        self._infra_fault_backoff_cap = infra_fault_backoff_cap
        # #109/#147 (ADR 0095): credential-fault lane policy + active-window scheduler tick; each runner
        # this engine builds inherits both.
        self._credential_fault_policy = credential_fault_policy
        self._schedule_tick_seconds = schedule_tick_seconds
        # ADR 0071 B5 thread-hop fusion (SQL-Server-only, default-OFF); every runner inherits it. Read
        # ONCE here — a /config/reload never re-reads it (restart to change, exactly like claim_mode).
        self._fuse_thread_hops = fuse_thread_hops
        self._fusing_workers = pooled_fusing_workers
        # ADR 0075 per-hop SQL statement batching (SQL-Server-only, default-ON); every runner inherits
        # it. Read ONCE here — a /config/reload never re-reads it (restart to change, like fuse_thread_hops).
        self._batch_handoff_statements = batch_handoff_statements
        # ADR 0104 copy-on-Send (default-ON); every runner inherits it. Read ONCE here — a /config/reload
        # never re-reads it (restart to change, exactly like fuse_thread_hops).
        self._snapshot_on_send = snapshot_on_send
        # [diagnostics] Corepoint-style event log (#46); every runner inherits these master switches.
        self._connection_events = connection_events
        self._response_sent_default = response_sent_default
        # [integrity].audit_verify_on_start (#190): re-walk the tamper-evident audit chain once at
        # start. ALERT-ONLY — a break logs WARNING + fires the AlertSink, where one is configured,
        # but NEVER crashes startup.
        # The anchor read it arms can (see _load_audit_anchor).
        self._audit_verify_on_start = audit_verify_on_start
        # [integrity].audit_anchor_file (#328): the COUNT:HEAD anchor the startup walk compares against,
        # as a PREFIX (`audit_prefix_verdict`) rather than as the CLI's exact seal — see
        # _load_audit_anchor. None/"" → the walk stays the bare walk, blind to a truncated tail.
        self._audit_anchor_file: Path | None = (
            Path(audit_anchor_file) if audit_anchor_file else None
        )
        # Where the runner reports operational alerts; None → the runner's default logging sink.
        self._alert_sink = alert_sink
        # [retention] enforcement. None (embedding/tests) → no retention task; the runner itself is a
        # no-op when nothing is configured, so passing default settings is also safe.
        self._retention_settings = retention_settings
        self._retention_runner: RetentionRunner | None = None
        # The configured `[logging].log_dir`, handed to the RetentionRunner for application-log-file
        # retention (#120). None (embedding/tests, or stdout-only) → the app-log sweep is a no-op.
        self._log_dir = log_dir
        # [cert_monitor] TLS-cert expiry monitor (Q5c). None (embedding/tests) → no monitor task. The
        # set of certs to watch is derived at scan time from the [api] TLS cert + the wired graph's MLLP
        # certs (read live, so a reload that adds/removes a TLS connection is picked up).
        self._cert_monitor_settings = cert_monitor_settings
        self._api_tls_cert_file = api_tls_cert_file
        # ASVS 6.4.5: operator-held copies of INBOUND service callers' client certs. Certs the engine
        # verifies rather than presents, so the served-cert enumeration cannot see them; watching them by
        # file is what catches a caller whose cert expires while it has stopped connecting.
        self._api_tls_client_cert_files = tuple(api_tls_client_cert_files)
        # BACKLOG #299: the CRL files the service settings configure (crls_from_settings), mostly for
        # OUTBOUND hops. No connection carries them, so the registry scan cannot see them, and a stale
        # one would otherwise stay silent until the next context build failed. Vault BACKLOG #2223: the
        # serve path passes monitored_files_from_settings here, which adds the certificate settings
        # (certs_from_settings) as kind="cert" rows.
        self._settings_monitored_files = tuple(settings_monitored_files)
        # The engine's own API listener (host, port), reserved so no inbound listener can steal it (it
        # would collide with uvicorn at bind). None (embedding/tests with no API socket) → nothing
        # reserved. Rendered into the (label, host, port) tuples every runner consults for port-conflict
        # detection at build_check/start. See RegistryRunner.reserved_bindings.
        self._reserved_bindings: tuple[tuple[str, str, int], ...] = (
            ((API_LISTENER_LABEL, api_listener[0], api_listener[1]),)
            if api_listener is not None
            else ()
        )
        self._cert_expiry_runner: CertExpiryRunner | None = None
        self._crl_reload_runner: CrlReloadRunner | None = None
        self._log_forward_watch: LogForwardWatch | None = None
        self._remote_debug_watch: RemoteDebugRefusalWatch | None = None
        self._gcm_invocation_runner: GcmInvocationRunner | None = None
        # The store cipher whose unmarked-value refusals this engine forwards as an alert (BACKLOG
        # #1169); None until start() arms it, and again after stop() disarms it.
        self._cipher_refusal_armed: Any = None
        self._seal_page_disarm: Callable[[], None] | None = None
        # [secret_rotation] secret-rotation reminder (#195b, ADR 0019 §5) — the secret-side twin of
        # cert_monitor. None (embedding/tests) → no reminder task; a no-op when warn_days=0 or nothing is
        # tracked. The tracked-secret set is derived at scan time from [secret_rotation] so a reload is
        # reflected. PHI-free: it reads rotation DATES only, never a secret value.
        self._secret_rotation_settings = secret_rotation_settings
        self._secret_rotation_runner: SecretRotationRunner | None = None
        # [security].enforcement dial (ADR 0148) — the ASVS 13.3.4 ENFORCE escalation reads it to decide
        # whether a DEK past max_age + grace escalates its rotation alert at restart. Default ENFORCE (the
        # secure default) when not supplied (embedding/tests).
        self._security_enforcement = security_enforcement or SecurityEnforcement.ENFORCE
        # Reconciled secret-rotation stamps (ASVS 13.3.4): fingerprint/tracked-since/last-rotated per
        # tracked class, populated once at start() from store meta. NON-SECRET (keyed-MAC + dates only).
        self._secret_rotation_stamps: dict[str, SecretStamp] = {}
        # [update_check] no-network version diff (#30, ADR 0026). None (embedding/tests) → no task. A
        # maintenance task like cert_monitor: independent of the message graph, surviving reloads, a no-op
        # when disabled. Its latest result feeds the additive /status `update` field.
        self._update_check_settings = update_check_settings
        self._update_check_runner: UpdateCheckRunner | None = None
        # [backup] turnkey DR backup (ADR 0049, #60). None (embedding/tests) → no backup task; the runner
        # itself is a no-op when disabled or on-demand-only. It needs the StoreSettings (the KeyProvider
        # KEY SOURCE for the .mfbak archive) + the config dir (bundled into the archive) + a version string
        # (manifest metadata). A leader-only WRITE singleton (writes audit rows + the shared archive dir +
        # prunes keep-N), so it is coordinator-gated like retention.
        self._backup_settings = backup_settings
        self._store_settings = store_settings
        # ADR 0058 batch-claim on the INGRESS/ROUTED FIFO claim path. Threaded into every runner this
        # engine builds. None store_settings (embedding/tests) → 1 (OFF, byte-identical single claim).
        self._fifo_claim_batch = (
            store_settings.fifo_claim_batch if store_settings is not None else 1
        )
        self._engine_version = engine_version
        self._backup_runner: BackupRunner | None = None
        # [dr] third-tier DR standby coordinator (#61, ADR 0048). Built lazily on first access (it needs
        # the store + StoreSettings — the cold-seed KeyProvider seam — both present here). Owns the
        # manual, audited activate/release: cold-seed restore-verify (fail-closed) → new audit-chain
        # segment → acquire-VIP-or-abort → serve under the DR run-profile. None until first accessed.
        self._dr_coordinator: DrCoordinator | None = None
        # [reference] enforcement (ADR 0006). None (embedding/tests) → default settings; the reference
        # sync runner is a no-op when the graph declares no reference sets.
        self._reference_settings = reference_settings
        self._reference_runner: ReferenceSyncRunner | None = None
        # Fail-closed outbound destination allowlist (WP-11c); passed to every runner this engine builds
        # (and the reload dry-run checker), so a denied destination is refused at start + on reload.
        self._egress_settings = egress_settings
        # #200 (ADR 0092): the instance's derived security posture (PHI? production?), passed to every
        # RegistryRunner this engine builds (and the reload dry-run checker) so the connector-construction
        # gate keys each cell's posture-keyed insecure-hop refusal on this config's posture. None → a cell
        # fail-closes (treats the hop as prod-PHI); serve derives it from [ai] and passes it in.
        self._hop_posture = hop_posture
        # #190 (ADR 0093): the instance [tls] client trust-anchor policy, passed to every RegistryRunner
        # this engine builds so the internal-outbound TLS context builders resolve the same org
        # internal-CA anchor. None → the default system/no-op policy (byte-identical).
        self._trust_anchor_policy = trust_anchor_policy
        # [shadow] parallel-run egress suppression (#15); simulate_all_egress is threaded into every
        # runner this engine builds so a shadow instance suppresses all delivery. None → defaults (off).
        self._shadow_settings = shadow_settings or ShadowSettings()
        # The interface inbound listeners bind to; every runner this engine builds inherits it.
        self._inbound_bind_host = inbound_bind_host
        # The serve --allow-insecure-bind dev escape; every runner inherits it for the §0 exposed-gate.
        self._allow_insecure_bind = allow_insecure_bind
        # Global [delivery] defaults (retry + ordering + internal-error action + buildup thresholds);
        # every runner inherits them. A connection's own retry=/ordering=/internal_error=/buildup= wins.
        self._delivery_defaults = delivery_defaults
        self._ordering_default = ordering_default
        self._internal_error_default = internal_error_default
        self._buildup_default = buildup_default
        self._stall_default = stall_default
        # Global [delivery] saturation (rising-backlog derivative) threshold default (#93); every runner
        # inherits it. None → the runner's own SaturationThreshold() (OFF) — deny-by-default.
        self._saturation_default = saturation_default
        # Global [inbound] ACK-timing default (ADR 0001); every runner inherits it.
        self._ack_after_default = ack_after_default
        # #149 (ADR 0105 Phase 1a) [inbound].stream_inflight_budget_bytes; every runner inherits it.
        self._stream_inflight_budget_bytes = stream_inflight_budget_bytes
        # BACKLOG #290 slice 2: ONE intake gate for the whole process, created here so every runner a
        # reload builds injects the same object into its sources. The monitor that holds and releases
        # it starts in start(). [inbound].max_staged_depth is opt-in (0 = off); the disk floor comes
        # from [retention].min_free_disk_mb, so it is off when no retention settings are passed.
        self._intake_gate = IntakeGate()
        self._max_staged_depth = max_staged_depth
        # Vault BACKLOG #2608: ONE refused-body allowance for the process, created here for the same
        # reason as the gate above: every runner a reload builds shares it, so a reload does not
        # refill an allowance a reject flood spent. None takes the shipped defaults; it has no off.
        self._refused_body_allowance = RefusedBodyAllowance(refused_body)
        self._intake_monitor: IntakeBoundMonitor | None = None
        # DR run-profile (#61, ADR 0048). The global [delivery].priority default a connection inherits
        # when it declares no priority= (every runner inherits it). The DR run-profile THRESHOLD is
        # active only once POST /dr/activate has promoted this DR box: then the runner binds only
        # connections whose resolved tier rank >= dr.priority_threshold. A non-DR deployment (the
        # default) passes dr_threshold=None to the runner → no filtering, byte-identical to before.
        # Held so reload re-applies the same threshold. A DR box that is not activated passes
        # dr_standby instead, and binds no inbound listener until it is (vault BACKLOG #3140).
        self._priority_default = priority_default
        self._dr_settings = dr_settings or DrSettings()
        if self._dr_settings.enabled and (
            self._dr_settings.takeover_hook or self._dr_settings.release_hook
        ):
            # At construction, not only when a hook runs, which on a DR box is during the disaster.
            warn_unset_pass_environment(self._dr_settings.pass_environment)
        # Whether the engine runs under the DR run-profile (#61, ADR 0048). Always False at
        # construction: no configuration brings a box up active, so every activation runs the
        # seed verification, takeover hook and audit row of POST /dr/activate (BACKLOG #5965).
        # Flipped True by the DR coordinator on a successful POST /dr/activate (which then reloads
        # the graph so the run-profile filter applies) and back False on POST /dr/release. A runner
        # takes dr_threshold from _dr_run_threshold() when it is built, and _set_dr_active hands a
        # running one the new value on each flip (#3067).
        self._dr_active = False
        # Whether an activation's reload has completed, so the run-profile is applied and not only
        # latched; :meth:`_dr_backup_paused` reads it (vault BACKLOG #5712).
        self._dr_profile_applied = False
        # This instance's environment values (DEV/PROD), shared with every runner the engine builds —
        # so env() references in a reloaded graph resolve against THIS environment (and a missing
        # value is refused here, on this engine, not on the box the graph was authored on). The
        # optional provider is re-invoked on each reload so a promote picks up edited values files
        # without a restart (review M-23); without it the values are static (embedding/tests).
        self._env_values_provider = env_values_provider
        initial = env_values_provider() if env_values_provider is not None else env_values
        self._env_values: dict[str, Any] = dict(initial or {})
        self._registry_runner: RegistryRunner | None = None
        # Runners a failed single-node first load cleared while they still held out a source whose
        # stop failed (BACKLOG #4684): the next first load adopts those sources, and stop() retries
        # whatever is left, so a listener that may still be live is never out of reach.
        self._held_out_runners: list[RegistryRunner] = []
        # Active-passive graph supervisor (Workstream A1). In CLUSTERED mode the wired graph (listeners
        # + workers) runs ONLY while this node holds leadership: this task polls leadership and
        # starts/stops the graph on acquire/lose, so a standby stays warm without binding listeners or
        # processing. NEVER spawned single-node (NullCoordinator is always leader, so the graph is
        # brought up directly at start() — byte-identical). The lock serializes reconciles; the event
        # stops the loop. NOTE the hard guarantee against concurrent double-processing of any given row
        # is NOT this gate — it is the store's per-row leases (a standby's reclaim only takes EXPIRED
        # leases, so it can never claim a row the old leader still holds; Track B Step 2). This gate
        # promptly stops a demoted/fenced node from accepting NEW inbound work and initiating NEW
        # processing; the poll interval is bounded (at start()) to keep that stop prompt.
        self._graph_supervisor: asyncio.Task[None] | None = None
        self._graph_stop = asyncio.Event()
        # ADR 0157 Inc 5: set by the coordinator's demotion edge so the supervisor reconciles at
        # once instead of waiting out a whole poll interval. _graph_stop stays the loop-exit latch.
        self._graph_wake = asyncio.Event()
        self._graph_lock = asyncio.Lock()
        # Serializes a reload's first load, which yields in its build check before add_registry:
        # unserialized, two overlapping first loads both installed and started a runner, and the
        # first was orphaned (engine PR 2815). reload_detail says what the second one does.
        self._first_load_lock = asyncio.Lock()
        # Set as stop() begins. A first load reads it under _first_load_lock once its build check
        # returns, so a stop that found no runner to stop is not followed by one starting.
        self._stopping = False
        self._graph_reconcile_interval = 1.0
        # The config writes started and not finished: today the connection flag's store write
        # (BACKLOG #2623), the one write this engine tracks. A caller that is cancelled stops
        # waiting but leaves its write running, so drain_config_writes waits for these, bounded,
        # before the store closes, or the flag and its row could not land.
        self._config_writes: set[asyncio.Task[None]] = set()
        # Set by drain_config_writes before it waits for them; a write that arrives after that, or
        # gets the lock below after that, is refused.
        self._config_writes_closed = False
        # Serializes those writes in this process, each held by its tracked task, so a write whose
        # caller has gone keeps it. asyncio.Lock wakes waiters in arrival order, so the last toggle
        # lands last. set_connection_flag's docstring says what keeps the flag and its row in step.
        self._config_write_lock = asyncio.Lock()
        # Background store-pool pre-warm (Workstream A — failover drain): fired on graph start/promotion
        # AFTER the on-promotion recovery, so it never competes with recovery for the pool. At most one is
        # in flight (a re-promotion cancels the prior one — see _fire_pool_warm); tracked only so stop()
        # can cancel it. Best-effort and self-releasing; a no-op on SQLite (no pool) and when
        # [store].warm_pool is off.
        self._warm_pool_task: asyncio.Task[None] | None = None
        # Set when start() runs; the "since" for since-engine-start metric counts.
        self.started_at: float = 0.0
        # Console stats-reset baselines (in-memory; dropped on restart, like the counts they offset).
        # When an operator resets a connection's dashboard stats, we snapshot its current cumulative
        # counters here; the connections view subtracts the snapshot so the visible read/errored/
        # written/dead zero out without touching any message rows (the PHI/audit record). Keyed by
        # channel_id (inbound) and (channel_id, destination) (outbound). See reset_stats().
        self._inbound_stat_offsets: dict[str, tuple[int, int]] = {}  # cid -> (read, errored)
        self._outbound_stat_offsets: dict[
            tuple[str, str], tuple[int, int]
        ] = {}  # key -> (written, dead)
        # The startup config dir is the default reload target and an implicit allowed root.
        self.config_dir: Path | None = Path(config_dir).resolve() if config_dir else None
        roots = [Path(r).resolve() for r in config_reload_roots]
        if self.config_dir is not None:
            roots.append(self.config_dir)
        # Empty => unconstrained (embedding/tests). The served path always sets config_dir.
        self._reload_roots: tuple[Path, ...] = tuple(dict.fromkeys(roots))
        # The same roots as text, for the first line of pipeline/path_confine.py. Each root is kept
        # as configured AND as resolved, so a request may spell a root either way when they differ,
        # and so the engine's own reloads, which pass the resolved startup dir, always pass.
        configured = [*config_reload_roots, *([config_dir] if config_dir else [])]
        self._reload_roots_lexical = lexical_roots([*configured, *self._reload_roots])
        # The directory the most recent APPLIED reload loaded from (resolved). At least the provenance
        # drift check and a DR activation (vault BACKLOG #2840) trust it to name where the running
        # graph came from, so a dry run or a failed reload never moves it (vault BACKLOG #2598).
        self.last_reload_dir: Path | None = None
        # ADR 0041 D1 (config provenance, item C): the content fingerprint + best-effort git commit of
        # the graph currently loaded, captured at the start's first load (capture_start_provenance,
        # vault BACKLOG #2597) and at each successful non-dry-run reload. None before either, or when
        # fingerprinting failed. Read by GET /config/provenance to report the running commit
        # and detect on-disk DRIFT. Holds only a one-way hash + a commit sha — never resolved env values.
        self.loaded_config_fingerprint: dict[str, object] | None = None
        # vault BACKLOG #3076: writes the config_reload audit row for a cluster convergence reload,
        # which has no route to write one. The API sets it, since the row builder lives there and the
        # engine never imports the API. None (embedding, tests) writes no row.
        self.convergence_reload_audit: Callable[[ReloadOutcome], Awaitable[None]] | None = None
        # Vault BACKLOG #2613: runs once stop() has stopped the graph, with the store still open. The
        # API sets it, for an unpinned cluster node's posture alert. None (embedding, tests) runs
        # nothing.
        self.on_graph_stopped: Callable[[], None] | None = None
        # vault BACKLOG #3109: the same for a convergence reload that raised, called with the fault,
        # the shared version it was converging on, and the set of rows already written for that
        # version. The runner retries that version every tick; the writer skips a row the set
        # holds and adds one that lands, so each kind of row is written once per version.
        # _convergence_failures is that version and its set, dropped when the version changes or
        # converges.
        self.convergence_reload_failed: (
            Callable[[Exception, int, set[str]], Awaitable[None]] | None
        ) = None
        self._convergence_failures: tuple[int, set[str]] | None = None
        # vault BACKLOG #3109: the shared version whose stored initiator's digest was last logged
        # as unreadable, so a version the runner retries every tick logs it once.
        self._initiator_digest_warned: int | None = None
        # This engine's hold on the process-wide Transit pools (BACKLOG #3929), released once the
        # stop reaches the store's close. Taken last, so a constructor that raises leaks none.
        self._store_close_reached = False
        self._transit_pool_lease = TransitPoolLease()

    def _engine_owned_dirs(self) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
        """The engine's own directories and trees for the ``.processed`` sweep's guard (BACKLOG
        #1188), from every settings model this engine holds plus the paths it was handed directly."""
        return engine_owned_dirs(
            (
                *self._owned_settings,
                self._retention_settings,
                self._cert_monitor_settings,
                self._secret_rotation_settings,
                self._update_check_settings,
                self._backup_settings,
                self._store_settings,
                self._dr_settings,
                self._sandbox_settings,
                self._reference_settings,
                self._shadow_settings,
            ),
            dirs=(self.config_dir,),
            trees=(self._log_dir,),
            files=(
                self._api_tls_cert_file,
                self._audit_anchor_file,
                *self._api_tls_client_cert_files,
            ),
        )

    @classmethod
    async def create(
        cls,
        db_path: str | Path,
        *,
        poll_interval: float = 0.25,
        max_correlation_depth: int = 8,
        per_lane_wake: bool = False,  # B12 (ADR 0061): per-lane wake events; default-OFF singleton wake
        claim_mode: str = "pooled",  # ADR 0066/#744: "pooled" (default) | "per_lane" (byte-identical opt-out)
        pooled_claimers_per_stage: int = 1,
        pooled_sweep_interval: float = 0.25,
        pooled_claim_lane_chunk: int = 256,
        pooled_max_processing_lanes: int = 256,
        infra_fault_policy: str = "stop",
        infra_fault_stop_after: int = 10,
        infra_fault_backoff_cap: float = 60.0,
        credential_fault_policy: str = "stop",  # #109 (ADR 0095)
        schedule_tick_seconds: float = 30.0,  # #147 (ADR 0095)
        fuse_thread_hops: bool = False,  # ADR 0071 B5
        pooled_fusing_workers: int = 8,
        batch_handoff_statements: bool = True,  # ADR 0075 (BACKLOG #5794: as PipelineSettings)
        snapshot_on_send: bool = True,  # ADR 0104 (BACKLOG #5794: as PipelineSettings)
        connection_events: bool = True,
        response_sent_default: bool = True,
        audit_verify_on_start: bool = False,
        audit_anchor_file: str | Path | None = None,
        synchronous: str = "NORMAL",
        config_dir: str | Path | None = None,
        config_reload_roots: Sequence[str | Path] = (),
        inbound_bind_host: str = "127.0.0.1",
        allow_insecure_bind: bool = False,
        delivery_defaults: RetryPolicy | None = None,
        ordering_default: OrderingMode | None = None,
        internal_error_default: InternalErrorPolicy | None = None,
        buildup_default: BuildupThreshold | None = None,
        stall_default: StallThreshold | None = None,
        saturation_default: SaturationThreshold | None = None,
        ack_after_default: AckAfter | None = None,
        stream_inflight_budget_bytes: int = 0,  # #149 ADR 0105
        max_staged_depth: int = 0,  # BACKLOG #290 slice 2
        refused_body: RefusedBodyPolicy | None = None,  # vault BACKLOG #2608
        alert_sink: AlertSink | None = None,
        retention_settings: RetentionSettings | None = None,
        cert_monitor_settings: CertMonitorSettings | None = None,
        secret_rotation_settings: SecretRotationSettings | None = None,
        update_check_settings: UpdateCheckSettings | None = None,
        api_tls_cert_file: str | None = None,
        api_tls_client_cert_files: Sequence[str] = (),
        settings_monitored_files: Sequence[MonitoredCert] = (),
        api_listener: tuple[str, int] | None = None,
        reference_settings: ReferenceSettings | None = None,
        egress_settings: EgressSettings,
        hop_posture: HopPosture | None = None,
        trust_anchor_policy: TrustAnchorPolicy | None = None,
        shadow_settings: ShadowSettings | None = None,
        active_environment: str | None = None,
        env_values: Mapping[str, Any] | None = None,
        env_values_provider: Callable[[], Mapping[str, Any]] | None = None,
        coordinator: ClusterCoordinator | None = None,
        cluster_settings: ClusterSettings | None = None,
        registry_filter: Callable[[Registry], Registry] | None = None,
        registry_guard: Callable[[Registry], None] | None = None,
    ) -> Engine:
        """Open a SQLite-backed engine from a path (convenience for tests/embedding). The service
        path goes through :func:`~messagefoundry.store.open_store` (backend-agnostic). The SQLite
        convenience path leaves ``coordinator`` unset → the no-op :class:`NullCoordinator`
        (single-node), so it is byte-identical to before this seam."""
        store = await MessageStore.open(db_path, synchronous=synchronous)
        return cls(
            store,
            poll_interval=poll_interval,
            max_correlation_depth=max_correlation_depth,
            per_lane_wake=per_lane_wake,
            claim_mode=claim_mode,
            pooled_claimers_per_stage=pooled_claimers_per_stage,
            pooled_sweep_interval=pooled_sweep_interval,
            pooled_claim_lane_chunk=pooled_claim_lane_chunk,
            pooled_max_processing_lanes=pooled_max_processing_lanes,
            infra_fault_policy=infra_fault_policy,
            infra_fault_stop_after=infra_fault_stop_after,
            infra_fault_backoff_cap=infra_fault_backoff_cap,
            credential_fault_policy=credential_fault_policy,
            schedule_tick_seconds=schedule_tick_seconds,
            fuse_thread_hops=fuse_thread_hops,
            pooled_fusing_workers=pooled_fusing_workers,
            batch_handoff_statements=batch_handoff_statements,
            snapshot_on_send=snapshot_on_send,
            connection_events=connection_events,
            response_sent_default=response_sent_default,
            audit_verify_on_start=audit_verify_on_start,
            audit_anchor_file=audit_anchor_file,
            config_dir=config_dir,
            config_reload_roots=config_reload_roots,
            inbound_bind_host=inbound_bind_host,
            allow_insecure_bind=allow_insecure_bind,
            delivery_defaults=delivery_defaults,
            ordering_default=ordering_default,
            internal_error_default=internal_error_default,
            buildup_default=buildup_default,
            stall_default=stall_default,
            saturation_default=saturation_default,
            ack_after_default=ack_after_default,
            stream_inflight_budget_bytes=stream_inflight_budget_bytes,
            max_staged_depth=max_staged_depth,
            refused_body=refused_body,
            alert_sink=alert_sink,
            retention_settings=retention_settings,
            cert_monitor_settings=cert_monitor_settings,
            secret_rotation_settings=secret_rotation_settings,
            update_check_settings=update_check_settings,
            api_tls_cert_file=api_tls_cert_file,
            api_tls_client_cert_files=api_tls_client_cert_files,
            settings_monitored_files=settings_monitored_files,
            api_listener=api_listener,
            reference_settings=reference_settings,
            egress_settings=egress_settings,
            hop_posture=hop_posture,
            trust_anchor_policy=trust_anchor_policy,
            shadow_settings=shadow_settings,
            active_environment=active_environment,
            env_values=env_values,
            env_values_provider=env_values_provider,
            coordinator=coordinator,
            cluster_settings=cluster_settings,
            registry_filter=registry_filter,
            registry_guard=registry_guard,
        )

    # --- code-first wiring ---------------------------------------------------

    def _dr_run_threshold(self) -> Priority | None:
        """The DR run-profile threshold for the runner (#61, ADR 0048): ``[dr].priority_threshold`` when
        the engine is running under the DR profile (``_dr_active``), else ``None`` (no DR filtering — a
        normal deployment is byte-identical). Read at every runner construction (start + reload) so the
        threshold is consistently applied across reloads."""
        return self._dr_settings.priority_threshold if self._dr_active else None

    def _dr_standby_threshold(self) -> Priority | None:
        """``[dr].priority_threshold`` on a DR standby that is not activated, else ``None``. The
        runner binds no inbound listener while it is set (vault BACKLOG #3140), because ADR 0048's
        load balancer moves the VIP to the node that answers. It judges the listeners an
        activation would bind, so a reload here refuses what that activation would refuse."""
        # Without store settings there is no coordinator (dr_coordinator), so nothing could
        # activate the box; parking its intake for good would leave it dead, not passive.
        if self._dr_settings.enabled and not self._dr_active and self._store_settings is not None:
            return self._dr_settings.priority_threshold
        return None

    def _dr_backup_paused(self) -> bool:
        """Whether the backup runner must skip its pass (vault BACKLOG #5712; the reason is at
        :class:`~messagefoundry.pipeline.dr_backup.BackupRunner`'s ``dr_paused``): on a passive DR
        standby, and during an activation until its reload has completed. Once applied, only
        where :meth:`_dr_activated_backup_paused` says so. Applied implies latched, since every
        flip of the latch to False clears it."""
        if not self._dr_settings.enabled:
            return False
        return not self._dr_profile_applied or self._dr_activated_backup_paused()

    def _dr_activated_backup_paused(self) -> bool:
        """Whether an activated DR box still runs no backup pass: only a server-DB box with
        ``[dr].restore_token`` set (BACKLOG #5965; owner ruling 2026-11-26, decision
        d20261126T095342812-893e1d). Its own ``dr_backup`` row would become the latest anchor the
        restore-token check compares, so a later re-activation of the same restore would be
        refused as a stale vintage. No other box runs that check, so it keeps backing up."""
        return bool(self._dr_settings.restore_token) and self.store.backend in (
            StoreBackend.POSTGRES,
            StoreBackend.SQLSERVER,
        )

    @property
    def dr_active(self) -> bool:
        """Whether the engine is running under the DR run-profile, which only ``POST /dr/activate``
        turns on (#61, ADR 0048; BACKLOG #5965)."""
        return self._dr_active

    @property
    def dr_activation_failures(self) -> tuple[str, ...]:
        """The steps the DR activation that made this box active left unfinished, such as
        ``outbound_close``, for ``GET /dr/status`` (engine PR 2815). Empty while the run-profile is
        off, and when no coordinator has been built; reading it never builds one."""
        coord = self._dr_coordinator
        if coord is None or not self._dr_active:
            return ()
        return coord.activation_failures

    @property
    def dr_settings(self) -> DrSettings:
        """The resolved ``[dr]`` settings (#61, ADR 0048) — read by the DR coordinator + the API."""
        return self._dr_settings

    @property
    def dr_coordinator(self) -> DrCoordinator | None:
        """The manual DR promotion/fail-back coordinator (#61, ADR 0048), or ``None`` when this is not a
        DR box (``[dr].enabled`` is false) or the store settings were not supplied (embedding/tests with
        no KeyProvider seam — the cold seed can't be verified). Built lazily on first access; the API
        ``POST /dr/activate`` / ``/dr/release`` endpoints drive it. Building it reads no file; see
        :meth:`_dr_config_fingerprint`."""
        if self._dr_coordinator is None:
            if not self._dr_settings.enabled or self._store_settings is None:
                return None
            self._dr_coordinator = DrCoordinator(
                self.store,
                self._dr_settings,
                store_settings=self._store_settings,
                # BACKLOG #5965: each engine shard's dr.activate, dr.release and dr.stay_passive
                # rows name it.
                instance=lambda: self.instance_identity,
                activate_profile=self._dr_activate_profile,
                deactivate_profile=self._dr_release_drain,
                profile_provenance=self._dr_config_drift,
                after_release=self._dr_release_cleanup,
                config_fingerprint_provider=self._dr_config_fingerprint,
                alert_sink=self._alert_sink,
                owned_lanes=self._owned_lanes,  # ADR 0073: scoped activation recovery when sharded
                hop_posture=self._hop_posture,
                not_leading=self._dr_not_leading,
            )
        return self._dr_coordinator

    def _lease_lost(self) -> bool:
        """Whether the runner reads this node as lease-lost (BACKLOG #5906), read at each call
        since the engine's runner is set only once its graph is first added."""
        rr = self._registry_runner
        return rr is not None and rr.lease_lost

    def _dr_not_leading(self) -> bool:
        """Whether a DR activation must refuse here (BACKLOG #5906): the runner reads this node as
        lease-lost, or it is a cluster follower, whose graph is down and whose store recovery
        would re-pend the leader's in-flight rows. A single node always leads."""
        return self._lease_lost() or not self._coordinator.is_leader()

    async def _dr_config_fingerprint(self) -> str | None:
        """The config digest a DR activation's seed marker records, or ``None`` when there is none.

        It is :attr:`loaded_config_fingerprint`, the digest of the graph the engine is running,
        because that is the graph :meth:`_dr_activate_profile` applies (vault BACKLOG #3067). It
        reads no file, so building the coordinator reads none either, and a config dir that has
        gone or holds a file name that is not UTF-8 cannot fail the marker (vault BACKLOG #2839).
        ``None`` when the running graph took no digest, such as when its bundle could not be
        read."""
        loaded = self.loaded_config_fingerprint
        digest = loaded.get("fingerprint") if loaded else None
        return digest if isinstance(digest, str) else None

    def _set_dr_active(self, active: bool) -> None:
        """Latch the DR run-profile and hand the running runner the matching threshold.

        The runner takes its threshold at construction and reads it on every start and reload, so
        a flip of the latch alone parked nothing on a running box (vault BACKLOG #3067). Every
        runtime flip goes through here, so the two cannot disagree. It binds and unbinds nothing:
        the next reload does. A release hands the runner the passive standby's threshold, so that
        reload binds no listener (vault BACKLOG #3140)."""
        self._dr_active = active
        if not active:
            self._dr_profile_applied = False
        if self._registry_runner is not None:
            self._registry_runner.set_dr_threshold(
                self._dr_run_threshold(), standby=self._dr_standby_threshold()
            )

    async def _dr_activate_profile(self) -> dict[str, str]:
        """Engine callback the DR coordinator runs to BEGIN serving under the DR run-profile (#61, ADR
        0048 step 4): latch the run-profile ON, hand the runner the threshold, and re-apply the
        running graph so the runner binds only connections at/above ``[dr].priority_threshold`` (the
        rest report ``status:"filtered"``). A reload (not a cold start) so a passive box, which binds
        no listener (vault BACKLOG #3140), binds the critical set in place, with in-flight rows
        preserved (the reload is quiesce-and-swap). The coordinator then reads the ``dr.activate`` row's provenance fields
        from :meth:`_dr_config_drift`.

        It runs :meth:`preflight_registry` over the running graph and never :meth:`guard_registry`
        (vault BACKLOG #2184, engine PR 2070). The preflight reads anchor files, which can change
        after the graph loaded. Skipping the guard is safe only while every guard in the
        chain reads just the graph and the startup settings, because neither input has changed.
        The two ``serve`` chains today do: the static-credential guard and, since vault BACKLOG
        #2368, the per-connection keep-forever retention guard. A guard that reads anything else
        would need to run here, which is why the connection key-file check (BACKLOG #3402), which
        reads each key file's access list, is a preflight and not a guard. The chain already judged
        this graph when it loaded, through :meth:`reload_detail` or the managed app's first load,
        over the whole graph and before the shard filter. On an engine-shard process ``rr.registry`` is the
        filtered graph, so a guard here would judge less than that load did. A graph an embedder
        hands to :meth:`add_registry` meets neither check at load. That is a fact about embedding,
        and an activation is not where it changes.

        Returns each follow-on step that did not complete, as ``{step: detail}``. The coordinator
        puts the step labels on its result and the ``dr.activate`` row; the detail is in the server
        log. Today the one step is ``outbound_close``, as :meth:`reload_detail` reports it: a
        connector the reload replaced and could not close. The profile is live then, so it is
        reported rather than raised (engine PR 2815, Lander hold 6698688363 item 3)."""
        was_active = self._dr_active
        rr = self._registry_runner
        # What an operator had bound before this call, which a failed activation does not unbind.
        # It does not bind again one the attempt's own reload had parked.
        listening = rr.listening_inbounds() if rr is not None else frozenset()
        # Whether the graph ran when the profile step began, so the reload refuses one that has
        # stopped since, rather than binding nothing on a box recorded active (BACKLOG #5906).
        was_running = rr is not None and rr.running
        # Re-apply the graph the runner holds in memory, not a config dir read from disk. The running
        # graph is what the operator last applied, through whatever approval that reload needed, so
        # an activation must not swap in bytes edited since then with no second person, nor the
        # startup dir's older graph (vault BACKLOG #2840). It also applies nothing from the config
        # dir, so a dir on a share at the failed site cannot refuse it after the takeover hook moved
        # the VIP. The settings and registry preflights are the checks reload_detail runs before a
        # swap: the trust anchors, which read anchor files and write audit rows, and in `serve` the
        # connection key files (BACKLOG #3402). They refuse before anything changes. The graph
        # guard is not repeated; the docstring says why. Nor is the env-values re-read: the values are the ones the runner holds. rr.reload still runs
        # build_check, so the egress and exposure gates still run. The threshold goes to the runner
        # after the preflights and before the reload, which is where the runner re-evaluates every
        # connection. rr.reload() re-applies whichever graph is current once it holds the reload
        # lock, so an operator reload that lands first is re-evaluated rather than reverted. A local
        # DR decision is never a cluster-wide config bump.
        close_failures: tuple[tuple[str, str], ...] = ()
        if self._dr_not_leading():
            # BACKLOG #5906: before the preflight reads the anchors and writes their rows, as
            # reload_detail refuses first. The coordinator's test, not the runner's alone: a node
            # demoted during the takeover hook has a stopped runner, whose reload would answer
            # with nothing bound. Nothing is changed yet, so nothing is rolled back.
            raise _dr_profile_not_leading()
        try:
            lookups: FhirLookupAnchorPass | None = None
            if rr is not None:
                lookups = await self._dr_preflight(rr.registry)
            self._set_dr_active(True)
            if rr is not None:
                # The lookup CA check the preflight ran inside its bound is not run again here
                # (vault BACKLOG #3094, #3582), unless a reload landed first and changed the graph.
                # The reload's build check and executor build still load each lookup CA file,
                # with no bound, as a lane's build loads its own.
                # require_running: a demotion whose Engine._stop_graph finishes during the
                # preflight, or while the reload waits on its lock, leaves the graph stopped. The
                # runner refuses that under its lock, before it changes anything (BACKLOG #5906).
                close_failures = await rr.reload(
                    fhir_lookup_anchors=lookups, require_running=was_running
                )
        except BaseException as exc:
            # A refused reload (BACKLOG #2034: a settings trust anchor, say) applied no DR profile,
            # so the latch and the runner's threshold go back too. Left set, the next operator
            # reload would park the feeds below the threshold on a box the DR coordinator reports
            # as not active. BaseException, not Exception (vault BACKLOG #2751): a cancelled reload
            # rolls its intake back to the previous graph (RegistryRunner.reload), so the latch has
            # to follow it there too.
            # BACKLOG #5906: read before the awaits below, so a lease regained or lost while they
            # run does not change which refusal the abort names.
            not_leading = isinstance(exc, RunnerNotRunningError) and self._dr_not_leading()
            self._set_dr_active(was_active)
            standby = self._dr_standby_threshold()
            if rr is not None and standby is not None:
                # The box is passive again, so it must answer on nothing (vault BACKLOG #3263).
                # At least two paths left a listener bound here. A reload that committed and was then
                # cancelled had bound the critical set. And an operator reload already running
                # when the latch flipped bound that set under the new threshold, before this
                # call's own reload was refused. The park takes the reload lock, so it also
                # waits out such a reload that is still binding. The outbound sessions the
                # attempt opened are closed too, as after a release. A second cancellation
                # stops this, which is the caller insisting, as in the runner's reload rollback.
                # The marks this park sets are abandoned, so a stop of it cut by a cancel, which
                # logs at WARNING only, is recorded failed with its alert here, even when the
                # park itself is cut.
                parked: set[str] = set()
                try:
                    await rr.park_intake(
                        standby, keep=listening, unbind_past_failure=True, marked=parked
                    )
                except Exception:
                    log.exception(
                        "DR activation failed, and unbinding the listeners it had bound failed "
                        "too; stop or restart each inbound left bound, which retries its stop"
                    )
                finally:
                    rr.alert_held_out_park_stops(parked)
                try:
                    await rr.close_passive_connectors()
                except Exception:
                    log.exception(
                        "DR activation failed, and closing the outbound sessions it had opened "
                        "failed too; POST /config/reload closes them"
                    )
            if isinstance(exc, RunnerLeaseLostError) or not_leading:
                # BACKLOG #5906: the DR coordinator's own type, so its abort row can name the
                # lease without importing the runner.
                raise _dr_profile_not_leading() from exc
            if isinstance(exc, RunnerNotRunningError):
                # A graph stopped on a node that still leads: its own DR type, for the same
                # reason, so the abort does not say a bind failed (BACKLOG #5906).
                raise DrProfileGraphStopped(
                    "this engine's graph is not running, so the DR profile step applied nothing"
                ) from exc
            raise
        # Only now may a backup pass run: the latch flipped before the reload, which can still
        # fail and roll it back (vault BACKLOG #5712).
        self._dr_profile_applied = True
        runner = self._backup_runner
        if (
            runner is not None
            and runner.enabled
            and runner.scheduled
            and self._dr_activated_backup_paused()
        ):
            # Once per activation (BACKLOG #5965): the runner itself skips each pass silently.
            log.warning(
                "DR backup: scheduled passes are paused while this server-DB box is activated, "
                "because [dr].restore_token is set and this box's own backup row would become "
                "the newest anchor that token check compares, refusing a later re-activation of "
                "the same restore. "
                "No config-only archive of this box is written meanwhile, and the database "
                "itself stays the DBA's to back up; the `messagefoundry backup` command still "
                "writes one, and its row then becomes the token check's newest anchor"
            )
        if not close_failures:
            return {}
        failure = _outbound_close_failure(close_failures)
        return {failure.step: failure.detail}

    async def _dr_preflight(self, registry: Registry) -> FhirLookupAnchorPass | None:
        """The settings and registry preflights a DR activation runs before its reload, bounded by
        ``[dr].takeover_timeout_seconds`` (vault BACKLOG #3094, item 3), and the runner's check
        of each ``FhirLookup`` CA, under the same bound (vault BACKLOG #3582).

        They read trust-anchor files, which may sit on a share at the failed site, and they run
        under the coordinator's lock, so with no bound a share that stops answering held every
        later activate and release too. A timeout cancels them and raises ``TimeoutError``, which
        the caller rolls back like any refusal. Returns the lookup check's pass, ``None`` with no
        runner, which the caller hands to the reload so it runs no lookup CA check again. The reload
        that follows is not bounded here, and still reads each lane CA it checks with no bound.
        Cancelling it partway rolls back a takeover the VIP has already moved for, and the runner
        gives each lane's first build its own isolation (ADR 0048, the vault BACKLOG #3263
        amendment).

        The cancel frees the lock, not the read. A read blocked on a share that does not answer
        sits in a default-executor thread, which a cancel cannot stop, so that thread may stay
        stuck. Each retry against the same dead share can strand one more, and enough of them
        could use up the default executor.

        It tells the coordinator while it runs (:meth:`DrCoordinator.note_profile_preflight`), so
        an abort here says the preflight stopped the activation and makes no claim that a listener
        was bound (vault BACKLOG #3094)."""
        coord = self._dr_coordinator
        if coord is not None:
            coord.note_profile_preflight(True)
        timeout = self._dr_settings.takeover_timeout_seconds
        bound = asyncio.timeout(timeout)
        lookups: FhirLookupAnchorPass | None = None
        try:
            async with bound:
                await self.preflight_settings()
                await self.preflight_registry(registry)
                rr = self._registry_runner
                if rr is not None:
                    # Vault BACKLOG #3582: the FhirLookup CAs moved out of the registry preflight
                    # into the runner, and are read here so they stay under this bound.
                    lookups = await rr.refuse_on_fhir_lookup_anchors(registry)
        except TimeoutError as exc:
            if not bound.expired():
                raise  # a TimeoutError from inside the preflight is its own error
            raise TimeoutError(
                f"the activation preflight did not answer within {timeout:g}s"
            ) from exc
        if coord is not None:
            coord.note_profile_preflight(False)
        return lookups

    async def _dr_config_drift(self) -> dict[str, object]:
        """The provenance fields a DR activation records: the activated graph's digest, and whether
        :attr:`running_config_dir` on disk still matches it.

        An activation applies the running graph and not the disk (:meth:`_dr_activate_profile`), so
        a difference is recorded and logged at WARNING rather than applied. ``POST /config/reload``
        applies it, under that route's own approval gate. This is deliberately not a
        ``config_changed`` alert, whose contract is a START loading different bytes. The digest is
        taken off the event loop and bounded by ``[dr].takeover_timeout_seconds``. A directory that
        has gone, cannot be read or does not answer in time is recorded as ``unreadable``. It runs
        after the graph is live, so nothing it raises may fail the activation: the coordinator
        would then record an abort, and report the box as not active, while it serves the profile.
        With no digest of the running graph there is nothing to compare, and the verdict is
        ``unknown``. Two digests match only over the same files
        (:func:`~messagefoundry.config.fingerprint.same_digest`). What either left out is recorded
        as ``disk_config_left_out``, because the verdict says nothing about those files (vault
        BACKLOG #3765). The log line carries digests and the directory path, never config
        content."""
        from messagefoundry.config.fingerprint import (
            DigestCoverage,
            describe_left_out,
            digest_coverage,
            left_out_of,
            same_digest,
        )

        running = digest_coverage(self.loaded_config_fingerprint)
        activated = running.fold if running is not None else None
        fields: dict[str, object] = {"config_fingerprint": activated}
        if running is not None and running.left_out:
            fields["disk_config_left_out"] = left_out_of(running)
        directory = self.running_config_dir
        if directory is None:
            return fields
        reason: str | None
        disk: DigestCoverage | None = None
        try:
            async with asyncio.timeout(self._dr_settings.takeover_timeout_seconds):
                if not await asyncio.to_thread(directory.is_dir):
                    reason = "the directory is not there"
                else:
                    bundle, reason = await self.fingerprint_bundle(directory)
                    disk = digest_coverage(bundle)
        except TimeoutError:
            reason = f"no answer within {self._dr_settings.takeover_timeout_seconds:g}s"
        except Exception as exc:
            # Broad on purpose, and logged below: fingerprint_bundle lets anything but OSError and
            # ValueError through, and this record must not undo an activation that has applied.
            reason = safe_exc(exc)
        if disk is None:
            fields["disk_config"] = "unreadable"
            fields["disk_config_error"] = reason or "no digest was taken"
            log.warning(
                "DR activation applied the running graph; its config dir %s could not be read to "
                "compare with it: %s",
                directory,
                fields["disk_config_error"],
            )
            return fields
        left_out = left_out_of(running, disk)
        if left_out:
            fields["disk_config_left_out"] = left_out
        if running is None:
            fields["disk_config"] = "unknown"
            fields["disk_config_fingerprint"] = disk.fold
            return fields
        if same_digest(running, disk):
            fields["disk_config"] = "matches"
            return fields
        fields["disk_config"] = "differs"
        fields["disk_config_fingerprint"] = disk.fold
        log.warning(
            "DR activation applied the running graph (config fingerprint %s), and did not apply the "
            "config dir %s, which now differs on disk (fingerprint %s, left out: %s). POST "
            "/config/reload applies it, under that route's approval gate.",
            activated,
            directory,
            disk.fold,
            scrub_log_argument(describe_left_out(left_out)) or "nothing",
        )
        return fields

    async def _dr_release_drain(self) -> dict[str, object]:
        """Engine callback the DR coordinator runs to FAIL BACK (#61, ADR 0048): unbind all inbound
        listeners (stop accepting new intake), drain the staged queue (every drainable NOT-DONE row
        delivered or dead-lettered), then latch the run-profile OFF and clear the runner's threshold
        (vault BACKLOG #3067). The box is then passive, so the runner parks every outbound at once
        and a later reload starts none (vault BACKLOG #3262). Within the DR store
        at-least-once + idempotency make the drain safe; cross-store reconciliation is
        operator-verified per the runbook. Returns only once intake is unbound and the drain has
        ended (no dual-accept window).

        Returns the fields for the ``dr.release`` row: ``depth_left``, the staged-queue depth left
        when the drain ended (vault BACKLOG #2752, finding D-V1); ``held_on_parked_outbounds``, the
        part of it held on outbounds the engine parks; and ``drained``, whether every OTHER row
        drained (vault BACKLOG #3067). The coordinator records them rather than claiming a drain.

        If any step fails, the coordinator keeps the box active, so the runner's DR thresholds
        come back and its inbound markers are written again under them (vault BACKLOG #3140).
        That parks at least each feed below the threshold that the release stopped and left
        down, even one an operator had started. The listeners at or above the threshold that the park unbound stay
        down until a reload, their schedule window or an alert rule's restart binds them again;
        a reload skips an ``auto_start = false`` one."""
        rr = self._registry_runner
        if rr is None:
            # No graph, so nothing to unbind, no worker to drain with and no parked outbound.
            depth = await self.store.in_pipeline_depth()
            self._set_dr_active(False)
            return {"depth_left": depth, "drained": depth == 0, "held_on_parked_outbounds": 0}
        # Unbind every listener, as a passive standby, so neither the scheduler nor an alert rule
        # can bind one while the drain runs (vault BACKLOG #3140). The threshold stays, so the
        # outbounds the profile parks hold their rows through the drain.
        standby = self._dr_settings.priority_threshold
        before = rr.dr_intake_state()
        marked: set[str] = set()
        try:
            await rr.park_intake(standby, marked=marked)
            rr.notify_work()  # wake every stage so the workers drain the residual backlog promptly
            depth, held = await self._drain_pipeline()
            # Again, for a listener an operator started during the drain: none is bound on return.
            await rr.park_intake(standby, marked=marked)
        except BaseException:
            # The coordinator keeps the box active, so the runner leaves the standby with it. The
            # profile's markers are written again from the graph as it is now, so the feeds below
            # the threshold stay parked, and the next reload binds the auto-start ones at or above it.
            # The marks the park's failed stops set are cleared, so an alert rule may restart one.
            rr.restore_dr_intake(before, frozenset(marked))
            raise
        # No await from here to the return, so nothing can cut in between the latch going off
        # and the coordinator recording the hand-back. The coordinator closes the connectors after
        # it tries to write that row, whether or not the write lands (:meth:`_dr_release_cleanup`):
        # a cancellation in the close used to leave the engine passive beside a coordinator that
        # stayed active (vault BACKLOG #3263).
        self._set_dr_active(False)
        return {"depth_left": depth, "drained": depth <= held, "held_on_parked_outbounds": held}

    async def _dr_release_cleanup(self) -> None:
        """What a completed release still owes, run by the DR coordinator after it tries to write
        the ``dr.release`` row, whether or not that write lands: close the connector of each
        parked outbound, so the released box holds
        no session open to a partner the primary must reach (vault BACKLOG #3262). A no-op once
        the box is active again."""
        rr = self._registry_runner
        if rr is not None:
            await rr.close_passive_connectors()

    async def _drain_pipeline(
        self, *, timeout: float | None = None, poll: float = 0.1
    ) -> tuple[int, int]:
        """Wait until the staged queue is drained — the fail-back hand-back gate (#61, ADR 0048).

        Returns ``(depth, held)``: the NOT-DONE rows left across ingress/routed/outbound/response when the
        wait ended, and how many of them are PENDING on outbounds the engine parks
        (:meth:`RegistryRunner.engine_parked_outbounds`, the DR run-profile's among them). Held
        rows cannot drain here, so the wait ends once ``depth <= held`` rather than sitting out its
        whole bound on them (vault BACKLOG #3067). Bounded by ``timeout`` (default
        :data:`DR_RELEASE_DRAIN_TIMEOUT_SECONDS`, read at call time) of wall time on the monotonic
        clock, the queries included (vault BACKLOG #2752), so a permanently-stuck row (a
        retry-forever head against a dead peer) doesn't hang the release forever; on timeout the
        remaining rows stay queued + replayable, and the runbook reconciliation accounts for them."""
        bound = DR_RELEASE_DRAIN_TIMEOUT_SECONDS if timeout is None else timeout
        deadline = time.monotonic() + bound
        while True:
            # The held count is read on both sides of the depth and the smaller one is used. A row
            # that becomes held between the reads (a fan-out to parked outbounds) or stops being
            # held (a purge) then reads as not drained for one more poll, never as drained early.
            held_before = await self._held_on_parked_outbounds()
            depth = await self.store.in_pipeline_depth()
            held = await self._held_on_parked_outbounds()
            if depth <= min(held_before, held) or time.monotonic() >= deadline:
                break
            await asyncio.sleep(poll)
        if depth > held:
            log.warning(
                "DR release: staged queue not fully drained within %.0fs; %d row(s) stay queued + "
                "replayable (the fail-back reconciliation runbook accounts for them)",
                bound,
                depth - held,
            )
        return depth, held

    async def _held_on_parked_outbounds(self) -> int:
        """The PENDING rows on outbounds the engine parks (vault BACKLOG #3067)."""
        rr = self._registry_runner
        if rr is None:
            return 0
        held = 0
        for name in rr.engine_parked_outbounds():
            held += (await self.store.pending_depth(name))[0]
        return held

    def _check_runner(
        self, registry: Registry, *, lane_anchor_check: LaneAnchorCheck | None = None
    ) -> RegistryRunner:
        """A throwaway runner for a build check of ``registry``, carrying the same bind host,
        egress, posture and env values a real reload would, and never installed or started: a dry
        run checks with it when no runner is live, and the first load checks with it before
        :meth:`add_registry` installs the runner it starts. Only the first load passes
        ``lane_anchor_check``, for its FhirLookup CA check (vault BACKLOG #3582): that check
        writes audit rows, which a dry run never does."""
        return RegistryRunner(
            registry,
            self.store,
            poll_interval=self._poll_interval,
            fifo_claim_batch=self._fifo_claim_batch,
            inbound_bind_host=self._inbound_bind_host,
            reserved_bindings=self._reserved_bindings,
            # build_check now runs the inbound exposure gates (vault BACKLOG #2622 item 1), so
            # the throwaway checker needs the engine's escape or a dry run refuses what a real
            # reload accepts.
            allow_insecure_bind=self._allow_insecure_bind,
            delivery_defaults=self._delivery_defaults,
            ordering_default=self._ordering_default,
            internal_error_default=self._internal_error_default,
            buildup_default=self._buildup_default,
            stall_default=self._stall_default,
            saturation_default=self._saturation_default,
            ack_after_default=self._ack_after_default,
            stream_inflight_budget_bytes=self._stream_inflight_budget_bytes,
            priority_default=self._priority_default,
            dr_threshold=self._dr_run_threshold(),
            dr_standby=self._dr_standby_threshold(),
            alert_sink=self._alert_sink,
            egress=self._egress_settings,
            hop_posture=self._hop_posture,
            trust_anchor_policy=self._trust_anchor_policy,
            simulate_all=self._shadow_settings.simulate_all_egress,
            env_values=self._env_values,
            coordinator=self._coordinator,
            lane_anchor_check=lane_anchor_check,
        )

    def _refuse_shard_universe_change(self, registry: Registry) -> None:
        """Raise ``WiringError`` when ``registry``, already shard-filtered, names a different
        engine-shard set from the running graph's. A no-op with no running graph or no filter."""
        rr = self._registry_runner
        if self._registry_filter is None or rr is None:
            return
        running = rr.registry
        if registry.all_shard_ids != running.all_shard_ids:
            # ADR 0073: outbound-lane ownership is a pure function of the shard universe, and a
            # reload is a PER-PROCESS operation with no fleet coordination — accepting a changed
            # universe here would leave this shard claiming by a NEW map while siblings claim by
            # the OLD one: some lanes get two concurrent consumers (per-lane FIFO inversion),
            # others get none (ACKed messages stall with no alert). Fail closed instead.
            old, new = running.all_shard_ids, registry.all_shard_ids
            old_ids = join_shard_names(old) if old else "<single>"
            new_ids = join_shard_names(new) if new else "<single>"
            raise WiringError(
                f"reload changes the engine-shard set ({old_ids} -> {new_ids}) — outbound-lane "
                "ownership (ADR 0073) is pinned to the engine-shard universe, so an engine-shard "
                "set change requires a coordinated full-fleet restart (stop supervise, apply the "
                "config, start), not a per-engine-shard reload. With more than one engine shard, "
                "that start is refused over any store but Postgres (docs/CONFIGURATION.md, "
                "BACKLOG #5984)"
            )

    def _refuse_non_converging_engine_shards(self, registry: Registry) -> None:
        """Raise ``WiringError`` when ``registry`` is one engine shard of a multi-shard config and
        this store cannot converge transform state (BACKLOG #5984, decision
        d20261129T034300086-774279). A no-op for one engine. A reload cannot otherwise reach a
        sharded graph: :meth:`_refuse_shard_universe_change` refuses any change to
        ``all_shard_ids``, ``None`` included. Over SQLite, ``serve --shard`` refuses earlier, through
        ``require_unified_store``."""
        if registry.all_shard_ids is None:
            return
        try:
            require_converging_transform_state(
                self.store.backend,
                registry.all_shard_ids,
                # getattr, as _start_state_convergence reads it: a store without the flag is refused
                # with this WiringError, not an AttributeError.
                converges=lambda: bool(getattr(self.store, "converges_transform_state", False)),
            )
        except ValueError as exc:
            raise WiringError(str(exc)) from exc

    async def _first_load(self, registry: Registry, env_values: dict[str, Any]) -> RegistryRunner:
        """Install and start the runner for ``registry`` on an engine with none, for
        :meth:`reload_detail`, which holds ``_first_load_lock`` across this call. On a cluster it
        starts only on the leader, under the graph supervisor (BACKLOG #5743)."""
        if self._stopping:
            raise RuntimeError("the engine is stopping, so the first load started no runner")
        # Bad connector -> WiringError (422), before any start. The check awaits a worker thread,
        # so it runs on a runner that is not installed yet: installed first, a concurrent reload
        # could take it, unstarted, as the live runner in that window. On a single node nothing
        # yields between add_registry below and the start taking the runner's reload lock. On a
        # cluster the leader's bring-up yields first, so _start_graph reads the stop again.
        checker = self._check_runner(registry, lane_anchor_check=self._lane_anchor_check)
        # Vault BACKLOG #3582: a lookup its CA check fails is isolated, as at a start, and a CA
        # the build could not load is met as a trust anchor first. The
        # build check leaves such a lookup out, and the start below is handed what this check
        # found, so it isolates the lookup and runs no lookup CA check again.
        refused = await checker.check_fhir_lookup_anchors(registry, env_values)
        checked = registry
        if refused:
            kept = {n: s for n, s in registry.fhir_lookups.items() if n not in refused}
            checked = replace(registry, fhir_lookups=kept)
        await checker.build_check_off_loop(checked, env_values)
        # A stop that began during the check found no runner to stop, so none may start now
        # (engine PR 2815, Lander hold 6698688363 item 4). Nothing yields from here to add_registry.
        if self._stopping:
            raise RuntimeError("the engine is stopping, so the first load started no runner")
        previous_env_values, self._env_values = self._env_values, env_values
        runner: RegistryRunner | None = None
        try:
            runner = self.add_registry(registry)
            # A source an earlier failed first load held out may still be listening, so this start
            # retries its stop rather than binding over it (BACKLOG #4684).
            for prior in self._held_out_runners:
                runner.adopt_held_out(prior)
            self._held_out_runners = [p for p in self._held_out_runners if p.has_residual_state]
            # That check warned for this graph, so this start does not (vault BACKLOG #2910),
            # except for a lookup it left out, which the start warns for (vault BACKLOG #3582).
            if self._coordinator.is_clustered():
                # BACKLOG #5743: only the leader runs the graph, through the same gating, epoch
                # push and supervisor a clustered start with a graph gets. A standby keeps the
                # runner installed and unstarted until it is promoted.
                await self._supervise_graph(
                    warn_query_credentials=False, fhir_lookup_refused=refused
                )
                if self._stopping and not (runner.running or runner.has_residual_state):
                    raise RuntimeError(
                        "the engine is stopping, so the first load started no runner"
                    )
            else:
                await runner.start(warn_query_credentials=False, fhir_lookup_refused=refused)
        except Exception:
            if (
                self._coordinator.is_clustered()
                and runner is not None
                and (runner.running or runner.has_residual_state)
            ):
                # A demotion teardown mid-bring-up can raise with listeners still bound (ADR
                # 0157 D7). Cleared, they would be out of engine.stop()'s reach, so the runner
                # stays installed, under the supervisor, whose residual-state branch tears a
                # standby's graph down (BACKLOG #5743).
                self._spawn_graph_supervisor_loop()
                raise
            # Don't leave a half-started runner: a later reload would take the "runner exists"
            # path and no-op the start, wedging intake. Clear it so a retry re-enters cleanly.
            # Exception only: RegistryRunner.start() does not tear itself down on a cancellation,
            # so clearing the reference then would orphan a running runner that engine.stop()
            # could no longer reach. A source the failed start held out after its stop failed may
            # still be listening, so its runner stays in reach of the next load and of stop()
            # (BACKLOG #4684).
            if runner is not None and runner.has_residual_state:
                self._held_out_runners.append(runner)
            self._registry_runner = None
            self._env_values = previous_env_values
            raise
        return runner

    def add_registry(self, registry: Registry) -> RegistryRunner:
        """Run a code-first Connection/Router/Handler graph (one runner for the whole graph).

        Raises ``WiringError`` for an engine shard of a multi-shard config over a store that cannot
        converge transform state (:meth:`_refuse_non_converging_engine_shards`)."""
        # BACKLOG #5984: before a runner exists. At start the lifespan calls this after its
        # guard_registry, its shard filter and its preflight_registry, so those run first. A reload
        # checks earlier: right after its guard_registry and its shard filter, and before its
        # preflight, so its dry run and a first load refuse before the preflight runs.
        self._refuse_non_converging_engine_shards(registry)
        # ADR 0087 (#197): render [sandbox] into the runner's policy + the (config_dir, env) source a
        # subprocess worker uses to re-load the graph. mode=off (the default) makes _sandbox_for a
        # no-op — byte-identical, no child ever spawned; mode=subprocess or mode=isolated spawns one
        # persistent worker child per inbound that dispatches. ONE policy for the WHOLE graph: [sandbox] is engine-wide
        # and no connection carries a per-connection sandbox field, so the mode chosen here governs
        # every Router and Handler in this process.
        from messagefoundry.pipeline.sandbox import policy_from_settings

        # mode=isolated also reads [egress]: its lookup broker refuses a lookup whose list is empty.
        sandbox_policy = policy_from_settings(self._sandbox_settings, self._egress_settings)
        sandbox_config_source = (
            str(self.config_dir) if self.config_dir is not None else None,
            self._active_environment,
        )
        runner = RegistryRunner(
            registry,
            self.store,
            poll_interval=self._poll_interval,
            fifo_claim_batch=self._fifo_claim_batch,
            inbound_bind_host=self._inbound_bind_host,
            reserved_bindings=self._reserved_bindings,
            allow_insecure_bind=self._allow_insecure_bind,
            delivery_defaults=self._delivery_defaults,
            ordering_default=self._ordering_default,
            internal_error_default=self._internal_error_default,
            buildup_default=self._buildup_default,
            stall_default=self._stall_default,
            saturation_default=self._saturation_default,
            ack_after_default=self._ack_after_default,
            stream_inflight_budget_bytes=self._stream_inflight_budget_bytes,
            intake_gate=self._intake_gate,
            refused_body_allowance=self._refused_body_allowance,
            priority_default=self._priority_default,
            dr_threshold=self._dr_run_threshold(),
            dr_standby=self._dr_standby_threshold(),
            alert_sink=self._alert_sink,
            egress=self._egress_settings,
            hop_posture=self._hop_posture,
            trust_anchor_policy=self._trust_anchor_policy,
            lane_anchor_check=self._lane_anchor_check,
            simulate_all=self._shadow_settings.simulate_all_egress,
            env_values=self._env_values,
            active_environment=self._active_environment,
            coordinator=self._coordinator,
            max_correlation_depth=self._max_correlation_depth,
            per_lane_wake=self._per_lane_wake,
            claim_mode=self._claim_mode,
            pooled_claimers_per_stage=self._pooled_claimers_per_stage,
            pooled_sweep_interval=self._pooled_sweep_interval,
            pooled_claim_lane_chunk=self._pooled_claim_lane_chunk,
            pooled_max_processing_lanes=self._pooled_max_processing_lanes,
            infra_fault_policy=self._infra_fault_policy,
            infra_fault_stop_after=self._infra_fault_stop_after,
            infra_fault_backoff_cap=self._infra_fault_backoff_cap,
            credential_fault_policy=self._credential_fault_policy,
            schedule_tick=self._schedule_tick_seconds,
            fuse_thread_hops=self._fuse_thread_hops,
            pooled_fusing_workers=self._fusing_workers,
            batch_handoff_statements=self._batch_handoff_statements,
            snapshot_on_send=self._snapshot_on_send,
            connection_events=self._connection_events,
            response_sent_default=self._response_sent_default,
            sandbox_policy=sandbox_policy,
            sandbox_config_source=sandbox_config_source,
        )
        self._registry_runner = runner
        return runner

    @property
    def registry_runner(self) -> RegistryRunner | None:
        return self._registry_runner

    @property
    def update_check_result(self) -> UpdateCheckResult | None:
        """The latest no-network version-diff result (#30, ADR 0026), or ``None`` when [update_check]
        is disabled / no pass has run yet. Read by the ``/status`` endpoint to surface the additive
        ``update`` field — version strings only, no PHI."""
        runner = self._update_check_runner
        return runner.latest if runner is not None else None

    def _monitored_certs(self) -> list[MonitoredCert]:
        """The files the expiry monitor watches right now: what :func:`certs_from_registry` returns
        for the live registry (so a config reload of the graph is reflected) and the ``[api]`` cert
        and service-caller certs fixed at construction, then the settings-level CRL and pin files
        (BACKLOG #299, vault #2223), also fixed for the process. Passed to the
        :class:`CertExpiryRunner` as its cert source so each scan reflects the current graph."""
        registry = self._registry_runner.registry if self._registry_runner is not None else None
        certs = certs_from_registry(
            registry, self._api_tls_cert_file, self._api_tls_client_cert_files
        )
        certs.extend(self._settings_monitored_files)
        return certs

    def _tracked_secrets(self) -> list[MonitoredSecret]:
        """The long-lived secrets whose rotation age the engine tracks right now: the DEK (operator date
        when set, else the auto-detected tracked-since / rotation stamp) + each reconciled non-DEK class
        (ASVS 13.3.4). Read live off ``[secret_rotation]`` + the stamps reconciled at start, so a config
        reload is reflected. Passed to the :class:`SecretRotationRunner` as its secret source. PHI-free:
        rotation dates + identifiers only, never a secret value."""
        if self._secret_rotation_settings is None:
            return []
        return secrets_from_settings_and_stamps(
            self._secret_rotation_settings, self._secret_rotation_stamps
        )

    async def _expiry_enforced_held_ids(self) -> frozenset[str]:
        """The secret-class ids the engine holds AND fingerprints right now, for the opt-in non-DEK
        expiry refusal (BACKLOG #1932). Empty without an opt-in, off ENFORCE, or on a store that cannot
        fingerprint (keyless, ``vault_transit``, or no rotation-meta slice), where a missing stamp is
        the ordinary state. Ids only; the values read to find them are dropped here and never
        persisted or logged. Called OUTSIDE the reconcile's
        blanket handler, so a failure here refuses the start: that is the fail-closed direction, and it
        can only happen for an operator who opted in. A secrets directory that cannot be read raises
        its own ``SecretsDirectoryError`` here, which refuses the start naming the file (vault
        BACKLOG #2595); the read runs in a worker thread, off the event loop."""
        settings = self._secret_rotation_settings
        if settings is None or not settings.enforce_secret_expiry_classes:
            return frozenset()
        if self._security_enforcement is not SecurityEnforcement.ENFORCE:
            return frozenset()
        if (
            not isinstance(self.store, SecretRotationMetaStore)
            or self.store.secret_rotation_cipher() is None
        ):
            # Keyless, or `vault_transit`, where fingerprinting stays off (BACKLOG #3472; whether it
            # should start is vault BACKLOG #3473), or a store with no rotation-meta slice, which
            # this line used to pass over in silence (BACKLOG #6690): no secret is
            # fingerprinted, so no class can carry an age and the opt-in cannot fire. Say so rather
            # than let an operator believe the listed classes refuse. BACKLOG #2320: this line used
            # to say those classes "only alert", but reconcile_rotation_meta stamps a non-DEK class
            # only under a sealing cipher, so here no class has a stamp and the reminder runner
            # never sees one. They do not alert either, and the line must say so.
            log.warning(
                "[secret_rotation].enforce_secret_expiry_classes is set but this store does not "
                "fingerprint secrets (keyless; vault_transit, which keeps the store key out of "
                "this process; or a store that keeps no rotation stamps). The engine tracks no rotation age for the non-DEK secret classes "
                "here, so those classes neither refuse nor alert: no secret_rotation alert fires "
                "for them on this store"
            )
            return frozenset()
        held = await asyncio.to_thread(held_env_secret_values)
        return frozenset(held) | frozenset(self._connector_secret_env_values())

    def _connector_secret_env_values(self) -> dict[str, str]:
        """The per-Connection ``env()`` credential VALUES the wired graph holds right now, keyed by their
        env-value key (a NON-SECRET id), for the ASVS-13.3.4 rotation fingerprinter (passed as
        ``reconcile_rotation_meta``'s ``extra_values`` so a connector credential is keyed-MAC'd exactly
        like the fixed ``MEFOR_*`` classes). Read live off the registry + this instance's env values;
        empty until a graph is wired. Values are returned transiently to be MAC'd — never persisted or
        logged."""
        registry = self._registry_runner.registry if self._registry_runner is not None else None
        if registry is None:
            return {}
        return connector_secret_env_values(registry, self._env_values)

    @property
    def coordinator(self) -> ClusterCoordinator:
        """The cluster coordinator (NullCoordinator single-node, DbCoordinator clustered) — Track B
        Step 7. A public accessor so the observability API reads membership/leadership through the
        contract instead of reaching the private ``_coordinator`` attribute."""
        return self._coordinator

    # --- reference sets (ADR 0006) -------------------------------------------

    def _make_reference_runner(self) -> ReferenceSyncRunner:
        """Build the reference sync runner; its specs and its env() values are read **live**, so a
        reload's swapped declarations, and a value it adds or rotates, are picked up without
        rebuilding it (vault BACKLOG #5698).

        The specs and values are the last COMMITTED graph's, with its generation, so a pass during
        a reload never loads a graph or values that reload can still refuse, and never pairs one
        graph's specs with the other's values (BACKLOG #5892)."""
        return ReferenceSyncRunner(
            self.store,
            lambda: (
                self._registry_runner.committed_graph()[1].references.values()
                if self._registry_runner is not None
                else []
            ),
            self._reference_settings or ReferenceSettings(),
            graph_generation=lambda: (
                self._registry_runner.committed_graph()[0]
                if self._registry_runner is not None
                else None
            ),
            env_values=self._committed_reference_values,
            egress=self._egress_settings,
            alert_sink=self._alert_sink,
            # Track B Step 6: gate materialize-from-source on the leader; every node still converges its
            # read cache from the shared snapshot. NullCoordinator (single-node) is always leader, so
            # this materializes from source every pass exactly as before.
            coordinator=self._coordinator,
            # Vault BACKLOG #2354 handed the sync this posture for its hop cells. Since vault BACKLOG
            # #3533 item 2 none of them reads it: the weakened-TLS refusal holds at every posture.
            hop_posture=self._hop_posture,
        )

    def _committed_reference_values(self) -> Mapping[str, Any]:
        # A committed reload's values, which reach self._env_values only once reload returns.
        runner = self._registry_runner
        values = None if runner is None else runner.committed_graph()[2]
        return self._env_values if values is None else values

    async def _reconcile_reference_sync(self, *, startup: bool) -> None:
        """Ensure the reference runner exists, materialize the declared sets, and (re-)arm the loop.

        Called at :meth:`start` and after every successful :meth:`reload`, so: a set added by a reload
        materializes **immediately** (not only on the next refresh tick), a graph that goes from zero
        reference sets to ≥1 across a reload actually starts the loop, and an engine started without a
        graph then loaded via reload still gets a runner. ``start()`` is idempotent (a no-op when the
        loop is already up). The pre-sync runs on a reload unconditionally (so a new set resolves on the
        next message); at startup it honors ``[reference].sync_on_startup``. A sync failure is isolated
        per-set (last-good kept) and never blocks start/reload.

        No sync begins, and the loop is not started, once :meth:`stop` has begun: it stops the loop,
        so a reload a stop overtakes must not start it again against a store being closed (engine
        PR 2815, Lander hold 6702318430 item C). A sync already under way is not cut short; the
        stop is read again after it, before the start."""
        if self._stopping:
            return
        if self._reference_runner is None:
            self._reference_runner = self._make_reference_runner()
        if not startup or (self._reference_settings or ReferenceSettings()).sync_on_startup:
            await self._reference_runner.sync_all()
        if self._stopping:
            return
        self._reference_runner.start()

    # --- lifecycle -----------------------------------------------------------

    @property
    def instance_identity(self) -> str | None:
        """Which engine process this is, among those sharing one store: ``node:<node_id>`` on a
        cluster node, ``shard:<id>`` on an engine shard of a multi-shard config (the same shard id
        :meth:`_owned_lanes` scopes recovery by), and ``None`` for a lone engine that owns its store.

        A cluster node's id is the same after a restart only when ``[cluster].node_id`` is pinned.
        The shard id is known once the engine holds its graph (:meth:`start` or ``add_registry``).
        Read by the approval gate to mark the releases it claims (BACKLOG #1562), and by the intake
        monitor (BACKLOG #2272) and the log forwarder watch (BACKLOG #2612) to name this process in
        their alert subjects."""
        if self._coordinator.is_clustered():
            return f"node:{self._coordinator.node_id}"
        runner = self._registry_runner
        if runner is not None and runner.registry.shard_id is not None:
            return f"shard:{runner.registry.shard_id}"
        return None

    @property
    def filters_its_graph(self) -> bool:
        """Whether this engine filters each graph it loads down to one engine shard's (``serve
        --shard``). Until such an engine holds its graph, :attr:`instance_identity` cannot name
        it; an engine without a filter is never an engine shard. Read by the approval gate's claim
        owner (BACKLOG #3252)."""
        return self._registry_filter is not None

    def _shares_transform_state(self) -> bool:
        """Whether another engine process writes transform state to this store: a cluster node, or an
        engine shard of a multi-shard config (BACKLOG #5984). Each process holds its own state cache,
        so a write in one reaches the others only through ``converge_state_cache``. It is the test
        :attr:`instance_identity` names the process by.

        It cannot see several plain ``serve`` processes (no cluster, no ``--shard``) over one store:
        each reads ``False`` here, so none converges, on any backend, Postgres included, and none
        warns.

        Convergence lags where it runs. ``StateConvergenceRunner`` makes a pass, then waits
        ``[cluster].heartbeat_seconds`` (default 10, and used with clustering off too) before the
        next. A ``state_get`` can miss a sibling's write at least until a later pass succeeds. A
        failed pass keeps the old cache. If its own process writes the same namespace during a pass,
        that pass can keep an old value or a removed key. Such a write can also put an older value
        back after a pass. Either can repeat, so the lag has no upper limit. Postgres engine shards
        under ``supervise`` converge transform state, with that lag; more than one engine shard over
        any other store is refused."""
        return self.instance_identity is not None

    def _start_state_convergence(self) -> None:
        """Spawn the transform-state read-through loop (Track B Step 6b) where another process shares
        the store, and only over a backend whose ``converge_state_cache`` really converges. Elsewhere it
        warns once instead, so no log line announces a convergence the store does not perform (BACKLOG
        #5984). That warning is a cluster node's: an engine shard over such a store never gets here,
        since :meth:`_refuse_non_converging_engine_shards` refuses its graph. Reuses the cluster
        heartbeat interval (owner decision) and the engine's alert sink."""
        if not self._shares_transform_state():
            return
        if not getattr(self.store, "converges_transform_state", False):
            log.warning(
                "transform state does not converge across the processes sharing this store: the "
                "%s backend has no state read-through, so a state_get on one cluster node does not "
                "see state another process wrote until it restarts; an active-passive promotion "
                "re-reads it whole",
                type(self.store).__name__,
            )
            return
        self._state_convergence = StateConvergenceRunner(
            converge=self.store.converge_state_cache,
            interval_seconds=self._cluster_settings.heartbeat_seconds,
            alert_sink=self._alert_sink,
        )
        self._state_convergence.start()

    def _owned_lanes(self) -> OwnedLanes | None:
        """The ADR 0073 ownership scope for crash recovery — ``None`` (recover globally) unless this
        process runs a SHARDED registry (a >1-shard config filtered by ``--shard``). Channel-keyed
        lanes (ingress/routed/response) are the filtered inbound map; outbound lanes are the
        rendezvous-owned subset of the registry's destinations. Residue in lanes outside this scope
        belongs to a live sibling shard (recovered on ITS restart) or to a removed lane (the
        dead-letter sweeps in ``_start_graph`` handle those)."""
        runner = self._registry_runner
        if runner is None:
            return None
        registry = runner.registry
        if registry.shard_id is None or registry.all_shard_ids is None:
            return None
        return OwnedLanes(
            channels=frozenset(registry.inbound),
            destinations=owned_destination_set(registry, registry.shard_id, registry.all_shard_ids),
        )

    async def _load_audit_anchor(self) -> tuple[int, str] | None:
        """Read ``[integrity].audit_anchor_file`` into the ``(count, head)`` the prefix comparator takes,
        or ``None`` — having logged why — when it cannot be used (BACKLOG #328).

        IT CONSUMES THE ANCHOR AS A PREFIX, NOT AS THE CLI'S EXACT SEAL, and that is the whole reason a
        startup setting can hold one at all. ``audit-verify --expected-anchor`` compares the chain's
        CURRENT head, so it diverges on the next appended row; a running engine writes audit rows, so a
        startup check built on the exact seal would alarm on essentially every restart. ``expected_prefix``
        asks instead whether the recorded state was ever true and the chain has only GROWN since, which
        survives restarts while still catching the two things #328 is about — a truncated tail and a
        mid-chain rewrite. A stale anchor therefore stays VALID here; it just witnesses less.

        **It CAN raise, and so fail startup.** The read catches only ``OSError`` and
        ``UnicodeDecodeError``, so anything else the reader raises escapes: at least a path carrying
        a NUL character raises ``ValueError`` out of this method and out of :meth:`start`, before
        any walk runs, so no audit check runs and the engine does not start (pinned by
        ``test_startup_anchor_nul_path_raises_value_error``). This docstring states it for the
        code, and the other code comments point here; the ``audit_anchor_file`` row in
        docs/CONFIGURATION.md states it for operators. Change the two together.

        For the faults it does catch it never fires the tamper alert. A missing or unreadable
        anchor, or one :func:`~messagefoundry.store.store.parse_audit_anchor` refuses, is a CONFIG
        fault, and routing it to ``integrity_drift`` would manufacture a tamper alarm out of input
        handling, and worse here than on the CLI, because an alarm that fires on a typo is an alarm
        operators learn to ignore. It logs a WARNING naming the file and the reason, and the caller
        runs the bare walk: the chain is still checked as far as it can be, and the operator is
        told, in the same line, that the truncation half did not run. The parser refuses at least a
        malformed count, but passes a ``vault:v`` head through unchecked, so a malformed one is not
        caught here and is compared; :func:`~messagefoundry.store.store._audit_head_shape` states
        what that costs.

        The read goes through ``asyncio.to_thread`` like every other file the engine touches, so a slow or
        hung filesystem cannot block the loop during startup."""
        path = self._audit_anchor_file
        if path is None:
            return None
        try:
            # The reader is shared with `audit-verify --expected-anchor-file`: same encoding handling,
            # same byte bound, same first-line rule. It raises UnicodeDecodeError (which subclasses
            # ValueError, NOT OSError) on a UTF-16 file, so both are caught here.
            raw = await asyncio.to_thread(read_audit_anchor_file, path)
        except (OSError, UnicodeDecodeError) as exc:
            log.warning(
                "[integrity].audit_anchor_file %s could not be read (%s) — the startup audit check "
                "runs as a bare walk, which cannot see a truncated tail; write the file with "
                "'messagefoundry audit-anchor'",
                path,
                safe_exc(exc),
            )
            return None
        try:
            anchor = parse_audit_anchor(raw)
        except AuditAnchorError as exc:
            # `.reason`, NOT `str(exc)`: the full refusal quotes the offending text back, and this log
            # is a persistent service log NSSM captures to disk. The file most likely to be here by
            # mistake is whatever the path was typo'd onto -- a key file, a config, a captured message.
            # The operator still learns WHAT was wrong and WHICH file; they do not get its contents
            # published beside it. The reader's byte bound is the other half of that control.
            log.warning(
                "[integrity].audit_anchor_file %s does not hold a usable anchor (%s) — the startup "
                "audit check runs as a bare walk, which cannot see a truncated tail",
                path,
                exc.reason,
            )
            return None
        if anchor[0] == 0:
            # A ZERO-COUNT ANCHOR WITNESSES NOTHING, AND PASSING IT ON WOULD ALARM FOREVER. `0:` is the
            # anchor of an EMPTY log, and it is a legal, documented thing for an operator to have taken
            # on a fresh instance. But the comparator captures the head AT row `exp_count` while walking,
            # and the walk's position counter is only ever >= 1 -- so row 0 is "never reached", `head_ok`
            # is False, and an intact chain is reported as `truncated or rewritten` on EVERY start.
            # Measured on an intact 3-row log. Refusing it here is honest in both directions: the claim
            # "at row 0 the head was empty" is true of every chain ever, so it could detect nothing even
            # if it compared cleanly, and saying so beats a green that checked nothing.
            log.warning(
                "[integrity].audit_anchor_file %s holds '0:', the anchor of an EMPTY log — it can "
                "witness nothing, so the startup audit check runs as a bare walk. Re-run "
                "'messagefoundry audit-anchor' against the quiesced store to take a real one",
                path,
            )
            return None
        return anchor

    async def _verify_audit_chain_on_start(self) -> None:
        """Startup audit-chain tamper check (#190-E), ALERT-ONLY: a broken chain logs a WARNING and
        fires the AlertSink, where one is configured, but NEVER crashes startup — refusing to boot
        on a tripped tamper alarm would be a self-inflicted DoS, and the alarm may itself be a false
        positive (e.g. keyed store opened without the DEK). Reuses the ``integrity_drift`` alert
        channel (the existing in-place-tamper signal). It swallows every error the walk raises.
        :meth:`_load_audit_anchor` runs outside that handler and can raise; its docstring says what.

        With ``[integrity].audit_anchor_file`` set it also passes that anchor as ``expected_prefix``, which
        is what lets the walk see a TRUNCATED TAIL — the walk alone cannot, because deleting the newest
        rows leaves a prefix that still chains cleanly (BACKLOG #328).

        **The two failures are reported as DIFFERENT alert subjects, deliberately.** A broken chain names
        a row an operator can go and read; a truncated tail names rows that are no longer there to read,
        and points at the anchor's custodian rather than at the database. They also want separate
        throttling — ``integrity_drift``'s subject is its re-alert and rule-matching key, so folding both
        into ``"audit-chain"`` would let whichever fired first silence the other for a cooldown.

        **THEY ARE NOT INDEPENDENT, AND A ``"audit-chain"`` ALERT DOES NOT MEAN THE TAIL IS INTACT.**
        ``verify_audit_chain`` returns on the chain break BEFORE the prefix comparator runs, so when a
        row is edited AND the tail is cut — the likeliest real shape, an edit plus its cover-up — only
        the break is reported and the truncation is never named. The verdict's ``prefix_break`` flag
        separates the two, but lifting this needs the walk to run the comparator past a break too;
        it is not done here. Read a break as *"at least* a break"."""
        expected_prefix = await self._load_audit_anchor()
        try:
            verdict = await self.store.verify_audit_chain(expected_prefix=expected_prefix)
        except Exception as exc:  # never let a verify failure crash startup
            log.warning("startup audit-chain verification could not run: %s", safe_exc(exc))
            return
        ok, msg = verdict
        # Say what the pass COVERED beside the verdict: an anchored pass and a bare one read identically
        # otherwise, and only one of them has ruled out a truncated tail.
        coverage = (
            f"anchored against {self._audit_anchor_file}"
            if expected_prefix is not None
            else "bare walk — no usable [integrity].audit_anchor_file, so a truncated tail would "
            "NOT be detected"
        )
        if ok:
            log.info("startup audit-chain verification: %s (%s)", msg, coverage)
            return
        reason = msg or "audit chain verification failed"
        if getattr(verdict, "key_unavailable", False):
            # Vault BACKLOG #2725: unlike `audit-verify`'s exit 4, this stays a chain-break alert.
            # An engine holds no key only under the audited keyless opt-out, where a chain whose
            # first row names a key is the anomaly, and "not checked" would let a forged genesis row
            # silence this alert for every other edit. The store's text tells an operator to
            # re-run with the engine's settings, which from inside the engine says nothing, so the
            # alert carries its own.
            reason = (
                "audit chain broken: its first row names a store key, but this engine holds none. "
                "An engine runs with no key only under the audited keyless opt-out, where a chain "
                "never names one: either the chain was altered, or the engine lost its key"
            )
        # The flag, never the message text (vault BACKLOG #3054, item 11). Read as `key_unavailable`
        # is, so a store returning a plain (ok, message) pair files a chain break, never fails start.
        truncated = bool(getattr(verdict, "prefix_break", False))
        subject = "audit-chain-truncated" if truncated else "audit-chain"
        log.warning(
            "startup audit-chain verification FAILED (alert-only, %s): %s",
            "truncated or rewritten tail" if truncated else "chain break",
            reason,
        )
        if self._alert_sink is not None:
            try:
                self._alert_sink.integrity_drift(subject, reason=reason, drift_count=1)
            except Exception:  # an alert-sink failure must never break startup
                log.warning("audit-chain integrity alert could not be delivered")

    def _arm_cipher_refusal_alert(self) -> None:
        """Forward every unmarked-value refusal by the store cipher to the AlertSink (BACKLOG #1169).

        A keyed store refuses a non-blank unmarked value in a cipher column: a stripped marker or a
        planted row. The read site contains the ``CipherError`` -- a claim dead-letters the row -- but
        the store cannot reach the AlertSink, so the refusal would otherwise reach nobody but the log.
        Reuses the ``integrity_drift`` channel the audit-chain tamper check uses, under its own
        ``store-cipher`` subject so it throttles and routes independently of that check.

        Tolerant of a store without ``cipher()`` and of a cipher without the hook (keyless, or a test
        double), exactly like the GCM runner's refill hook. With no configured sink it falls back to
        the logging sink, as that runner does. The serve path also arms a hook BEFORE the store opens
        (``api/app.py``), so a refusal that blocks the open alerts too; this one replaces it for the
        engine's lifetime. The forwarder hops onto the loop when a decrypt ran on another thread."""
        getter = getattr(self.store, "cipher", None)
        cipher = getter() if callable(getter) else None
        setter = getattr(cipher, "set_refusal_hook", None)
        if not callable(setter):
            return
        sink = self._alert_sink if self._alert_sink is not None else LoggingAlertSink()
        setter(store_cipher_refusal_forwarder(sink, asyncio.get_running_loop()))
        # BACKLOG #2593: a queue row whose payload fails its own tag is dead-lettered by the store,
        # which reaches this sink the same way, through the cipher.
        tag_setter = getattr(cipher, "set_tag_failure_hook", None)
        if callable(tag_setter):
            tag_setter(cell_tag_failure_forwarder(sink, asyncio.get_running_loop()))
        self._cipher_refusal_armed = cipher

    def _disarm_cipher_refusal_alert(self) -> None:
        cipher = self._cipher_refusal_armed
        self._cipher_refusal_armed = None
        setter = getattr(cipher, "set_refusal_hook", None)
        if callable(setter):
            setter(None)
        tag_setter = getattr(cipher, "set_tag_failure_hook", None)
        if callable(tag_setter):
            tag_setter(None)

    def _arm_seal_page(self) -> None:
        """Arm the store's seal page on the AlertSink, or the logging sink with none configured
        (decision d20261109T200352805-599b24 on ADR 0217, item 5), so a revoke an engine runs pages
        whether or not the serve lifespan armed one too. Tolerant of a store without
        ``seal_pager()`` (a test double). :meth:`_disarm_seal_page` removes only this registration,
        so the lifespan's own stays armed."""
        getter = getattr(self.store, "seal_pager", None)
        pager = getter() if callable(getter) else None
        if pager is None or self._seal_page_disarm is not None:
            return
        sink = self._alert_sink if self._alert_sink is not None else LoggingAlertSink()
        self._seal_page_disarm = pager.arm(authority_seal_page(sink))

    def _disarm_seal_page(self) -> None:
        disarm, self._seal_page_disarm = self._seal_page_disarm, None
        if disarm is not None:
            disarm()

    async def start(self) -> None:
        """Recover crashed in-flight rows (every stage), dead-letter outbound rows for removed
        outbounds, then start the wired graph."""
        self.started_at = time.time()
        # Before anything reads the store, so a refusal during recovery alerts too (BACKLOG #1169).
        self._arm_cipher_refusal_alert()
        self._arm_seal_page()
        # BACKLOG #2337 (owner rulings 2026-10-07): on `vault_transit` the engine counts no AES-GCM
        # invocations, so a recorded, audited operator attestation must name the configured Transit
        # data key. It refuses under enforce and warns otherwise. First, before recovery or any
        # listener, so a refused start has touched nothing; outside any handler, so it propagates
        # out of start() and aborts the lifespan.
        await enforce_transit_bound_attestation(
            self.store,
            self.store.cipher_info().transit_key_name,
            enforcement=self._security_enforcement,
        )
        # ADR 0217 slice 1b-iii (owner ruling 2026-11-07): a Transit row sealer proves it can hmac
        # and verify under the audit key. A failed probe refuses the start, failing closed, before
        # recovery or any listener, on every backend. The managed lifespan probes earlier too,
        # before its restore and auth service touch an authority row; this one covers an engine
        # started without that lifespan.
        await probe_row_sealer_at_start(self.store.row_sealer())
        # BACKLOG #5615: an expired store key, or an opted-in secret the graph held at start, is
        # refused here, before recovery, before leadership is contended and before any listener
        # binds, on every node. A graph a later first load brings is not checked here.
        await self._reconcile_and_refuse_secret_expiry()
        # All-stages recovery: returns any row a crash left `inflight` — ingress rows mid-route and
        # outbound rows mid-delivery alike — to `pending` so the staged workers re-claim them
        # (staged pipeline, ADR 0001). The handoff/delivery transactions make the re-run idempotent.
        if not self._coordinator.reclaims_inflight():
            # Single-node (SQLite / single-node Postgres): the unconditional reset is immediate self-
            # recovery of this node's own crash residue — today's behavior, byte-identical. Sharded
            # (ADR 0073): scope recovery to THIS shard's lanes so a restarting shard never re-pends a
            # live sibling shard's in-flight rows on the shared unified store.
            owned = self._owned_lanes()
            recovered = await self.store.reset_stale_inflight(owned=owned)
            if owned is not None:
                log.info(
                    "engine shard startup recovery: %d in-flight row(s) re-pended across %d "
                    "owned channel lane(s) + %d owned destination lane(s); rows outside this "
                    "engine shard's lanes were deliberately left for their owning engine shard",
                    recovered,
                    len(owned.channels),
                    len(owned.destinations),
                )
        # else clustered (Track B Step 4): the leader's periodic reclaim_expired_leases sweep (started
        # below) recovers expired-lease rows; the unconditional reset ignores leases and would steal a
        # live sibling's in-flight rows, so it must NOT run here.
        # #149 / ADR 0105 Phase 0: reclaim orphaned streaming-attachment storage (refcount-0 + header-less
        # incomplete-write chunks) so no detached-document PHI accumulates at rest. Runs alongside the
        # startup crash recovery above, guarded by the capability flag. Content-addressed and
        # refcount-scoped, not lane-scoped.
        # BACKLOG #5615: an ingest puts its attachment at refcount 0 and increfs it only in its later
        # ingress commit, so where another engine process shares the store (a cluster node, or an
        # engine shard) a refcount-0 attachment may be a sibling's mid-ingest one. There the sweep
        # takes only those created more than _SHARED_STORE_SWEEP_GRACE_SECONDS ago.
        if getattr(self.store, "supports_streaming_attachments", False):
            try:
                if self._shares_transform_state() or self.filters_its_graph:
                    reclaimed = await self.store.sweep_orphan_attachments(
                        older_than=time.time() - _SHARED_STORE_SWEEP_GRACE_SECONDS
                    )
                else:
                    reclaimed = await self.store.sweep_orphan_attachments()
                if reclaimed:
                    log.info(
                        "startup attachment sweep reclaimed %d orphaned attachment(s)", reclaimed
                    )
            except (
                Exception
            ) as exc:  # a sweep failure must never block startup (best-effort hygiene)
                log.warning("startup attachment sweep failed: %s", safe_exc(exc))
        # #190-E: optional startup audit-chain tamper check. ALERT-ONLY for a failed verdict, but
        # the anchor read can still fail startup (see _load_audit_anchor); runs after recovery so
        # the chain is walked in its post-recovery state.
        if self._audit_verify_on_start:
            await self._verify_audit_chain_on_start()
        elif self._audit_anchor_file is not None:
            # An anchor configured behind a check that never runs is a control that exists only on paper:
            # the operator did the work of holding a witness and gets none of the detection, with nothing
            # else anywhere reporting it (#328). Name both keys, because the fix is to set the OTHER one.
            log.warning(
                "[integrity].audit_anchor_file is set (%s) but [integrity].audit_verify_on_start is "
                "false, so the anchor is never read and a truncated audit tail would go undetected — "
                "set audit_verify_on_start = true to arm it",
                self._audit_anchor_file,
            )
        # Bring cluster membership + leader election up BEFORE the workers run, so the node's heartbeat
        # is registered and leadership is contended the moment it starts processing (Track B Step 3/4).
        # NullCoordinator (the single-node default) is a no-op here, so this line is free for SQLite /
        # single-node Postgres.
        await self._coordinator.start()
        # Track B Step 6b: where another process shares the store, turn ON the store's per-namespace
        # state-version bumping BEFORE the workers (hence transform_handoff) start, so the very first
        # state write bumps and a sibling's convergence loop can see it. That is a cluster, and since
        # BACKLOG #5984 an engine shard of a multi-shard config too, which runs the NullCoordinator over
        # the same unified store. A lone process never calls this, so no state_version rows are written
        # and the backend stays byte-identical.
        if self._shares_transform_state():
            self.store.enable_state_convergence()
        # BACKLOG #290 slice 2: the runtime intake pause. Store-level like retention, so it survives
        # reloads, and NOT leader-gated: whichever node runs the graph pauses its own listeners
        # against the one shared backlog. Built and measured ONCE here, BEFORE the graph comes up, so
        # a restart onto a backlog already over the bound binds its listeners paused rather than
        # reading until the first tick. With the depth bound off and no disk floor, its task only
        # sweeps stale intake alerts, and only when a sink is wired (BACKLOG #3269).
        if self._intake_monitor is None:
            self._intake_monitor = IntakeBoundMonitor(
                self.store,
                self._intake_gate,
                max_staged_depth=self._max_staged_depth,
                min_free_disk_mb=(
                    self._retention_settings.min_free_disk_mb
                    if self._retention_settings is not None
                    else 0
                ),
                # Slice 3: intake_paused / intake_resumed. None (no notifier) raises nothing: the
                # monitor's own log lines already record each pause.
                alert_sink=self._alert_sink,
                # BACKLOG #2272 defects 4 to 6: each process names itself in its alert subjects, so
                # it raises and clears only its own pause. An unpinned cluster node gets a new id on
                # every start, so it clears its own alerts at stop; nothing could clear them later.
                # Read once: serve hands the engine its graph before start, so a shard id is known
                # here, and a reload re-applies the same shard filter, so the identity does not move.
                node=self.instance_identity,
                resolve_on_stop=(
                    self._coordinator.is_clustered() and not self._cluster_settings.node_id
                ),
            )
            # Always measured once, even with both bounds off: a bound that is off reports itself
            # clear, which resolves a pause alert an earlier run left open (slice 3).
            await self._intake_monitor.check_once()
            self._intake_monitor.start()
        if self._registry_runner is not None:
            # Fail loud (not at the first received message) if the configured store can't run the
            # staged ingress pipeline: the inbound path unconditionally calls store.enqueue_ingress,
            # so a FUTURE backend whose enqueue_ingress/handoff is a NotImplementedError stub would
            # otherwise wedge every inbound at runtime with no ACK/NAK. All three shipped backends
            # (SQLite, Postgres, SQL Server) set supports_ingest_stage=True, so this is the fail-closed
            # allow-list guard for a staging-incapable backend, not a live restriction. It fails loud on
            # EVERY node (leader or standby) — a misconfigured backend should refuse at startup, not
            # only when this node is promoted.
            if not getattr(self.store, "supports_ingest_stage", True):
                raise RuntimeError(
                    "the configured store backend does not support the staged ingress pipeline "
                    "(ADR 0001) — SQLite, Postgres, and SQL Server all do"
                )
            # Fail-fast (not at the first Handler Send into a PT connector) if the wired graph contains a
            # pass-through (PT) inbound but the configured backend doesn't implement PT re-ingress (the
            # `pt_deliveries` branch of transform_handoff). PT is ALLOW-LISTED to backends that opt in via
            # `supports_pt_reingress` (SQLite, Postgres, SQL Server today): any future backend that hasn't
            # implemented the branch is rejected here, before any inbound listener binds,
            # so the runtime NotImplementedError (after the inbound is already ACKed) can never surface.
            self._check_pt_backend_supported()
            # Fail-fast (not per-message, post-ACK, forever) if the graph declares a reference set but the
            # backend has no ADR 0006 snapshot store to materialize it into. This MUST run before
            # _start_graph below: that path calls _reconcile_reference_sync(startup=True) -> sync_all() ->
            # write_reference_snapshot, which is exactly what detonates on such a backend. Like the
            # supports_ingest_stage check it fires on EVERY node (leader or standby) — which also covers
            # the clustered branch, where the reference runner starts on every node before leadership.
            self._check_reference_backend_supported()
            # Vault BACKLOG #3139: serve runs no build check, so a reference set's raw hop flag is
            # refused here, before any sync, rather than surfacing later as a failed sync, and so
            # is a non-bool literal on a boolean source setting (vault BACKLOG #3234).
            refuse_reference_hop_flags(self._registry_runner.registry)
            if not self._coordinator.is_clustered():
                # SINGLE-NODE (NullCoordinator, always leader): bring the graph up now, exactly as
                # before — byte-identical. The config-drift sweeps + reference materialize + listener
                # bring-up live in _start_graph (shared with the clustered leader path).
                await self._start_graph()
            else:
                # CLUSTERED (active-passive, Workstream A1): the graph runs ONLY on the leader, so do
                # NOT bring it up here — the graph supervisor (spawned at the end of start()) starts it
                # when this node acquires leadership and stops it on loss. A standby stays warm without
                # binding listeners or running workers. Start the reference-sync loop on EVERY node now
                # so a follower converges its read cache from the leader's snapshot (the leader also
                # materializes before listeners in _start_graph). Idempotent: _start_graph re-ensures it.
                if self._reference_runner is None:
                    self._reference_runner = self._make_reference_runner()
                self._reference_runner.start()
        # Retention/purge is independent of the message graph (a store-level maintenance task), so it
        # runs whether or not a graph is wired and survives config reloads. Per-connection windows come
        # from the live graph, so the loop is spawned even when nothing is configured yet, and idles
        # until a reload sets one (BACKLOG #6804); a pass runs only while something is set. It is
        # gated on the coordinator: single-node always leads.
        if self._retention_settings is not None:
            engine_dirs, engine_trees = self._engine_owned_dirs()
            self._retention_runner = RetentionRunner(
                self.store,
                self._retention_settings,
                alert_sink=self._alert_sink,
                coordinator=self._coordinator,
                # Per-connection retention overrides (#34, ADR 0027) are read from the LIVE registry each
                # pass — a lambda over the registry_runner so a config reload (which swaps the runner's
                # registry) takes effect on the next pass, without the runner importing the engine.
                registry_source=lambda: (
                    self._registry_runner.registry if self._registry_runner is not None else None
                ),
                # [logging].log_dir for application-log-file retention (#120); None → sweep no-ops.
                log_dir=self._log_dir,
                # The bound File inbounds whose `.processed` archive processed_archive_days ages out
                # (BACKLOG #1188), read live each pass for the same reason as registry_source.
                archive_source=lambda: (
                    self._registry_runner.processed_archives()
                    if self._registry_runner is not None
                    else ()
                ),
                # Every inbound's watch and `.error` directories on every engine shard, and every
                # File outbound's target directory, bound or not, which that sweep must never reach
                # (BACKLOG #1188).
                guard_source=lambda: (
                    self._registry_runner.archive_guard_dirs()
                    if self._registry_runner is not None
                    else ()
                ),
                # And the engine's own directories and trees (store, keys, TLS pair, config, backup
                # destination, log directory), read once from the settings (BACKLOG #1188).
                engine_dirs=engine_dirs,
                engine_trees=engine_trees,
            )
            self._retention_runner.start()
        # [backup] turnkey DR backup (ADR 0049, #60) — a maintenance task like retention: independent of
        # the message graph, surviving reloads, a no-op when disabled or on-demand-only. A leader-only
        # WRITE singleton (writes audit rows + the shared archive dir + prunes keep-N), so it is
        # coordinator-gated: in a cluster only the leader backs up the shared destination. It needs the
        # StoreSettings (the KeyProvider KEY SOURCE) — without it (embedding/tests) no backup task runs.
        if (
            self._backup_settings is not None
            and self._backup_settings.enabled
            and self._store_settings is not None
        ):
            self._backup_runner = BackupRunner(
                self.store,
                self._backup_settings,
                store_settings=self._store_settings,
                config_dir=lambda: self.running_config_dir,
                engine_version=self._engine_version,
                instance=self._active_environment or "",
                alert_sink=self._alert_sink,
                coordinator=self._coordinator,
                hop_posture=self._hop_posture,
                # Read at each pass (vault BACKLOG #5712).
                dr_paused=self._dr_backup_paused,
            )
            self._backup_runner.start()
        # BACKLOG #5965 (owner ruling 2026-11-25): a box this identity last activated comes back up
        # passive and stays so, and says so loudly. Never an activation: POST /dr/activate is the
        # only one. Not leader-gated: each engine shard reads its own rows and alerts on its own.
        dr = self.dr_coordinator
        if dr is not None:
            await dr.check_restarted_passive()
        # [cert_monitor] TLS-cert expiry monitor (Q5c) — a maintenance task like retention, independent
        # of the message graph and surviving reloads; a no-op when warn_days=0. NOT leader-gated: certs
        # are node-local files, so each node alerts on its own (the per-cert realert throttle bounds
        # spam). The served-cert set is recomputed each scan from the live registry + [api] cert.
        if self._cert_monitor_settings is not None:
            self._cert_expiry_runner = CertExpiryRunner(
                self._monitored_certs,
                self._cert_monitor_settings,
                alert_sink=self._alert_sink,
                # BACKLOG #299: a CRL a live hop loaded from a path no row names still gets judged.
                watch_unlisted_held_crls=True,
            )
            self._cert_expiry_runner.start()
        # BACKLOG #2612: page when the off-box log forwarder is absent, losing records or not
        # sending. NOT leader-gated, for the certificate monitor's reason: the forwarder is this
        # process's own, so a standby and every engine shard watches its own.
        if self._log_forward_watch is None:
            # The process names itself in the alert key, as the intake monitor does (BACKLOG
            # #2272): otherwise every process on the store shares one alert row per kind, and the
            # row cannot say which process lost its forwarder. Read once, for that monitor's reason.
            self._log_forward_watch = LogForwardWatch(
                alert_sink=self._alert_sink, node=self.instance_identity
            )
            self._log_forward_watch.start()
        # BACKLOG #299: apply a replaced CRL file to the running hops that hold the old copy. Not
        # gated on [cert_monitor]: turning the expiry alert off must not also stop a revocation
        # reaching a running hop. Not leader-gated: each process holds its own TLS contexts. Its cap
        # is a [cert_monitor] setting all the same, read whatever warn_days is. Vault BACKLOG #2904:
        # it raises crl_reload_refused for a file it refuses, and names this process in the alert
        # key, as the intake monitor does, because each process holds its own contexts.
        self._crl_reload_runner = CrlReloadRunner(
            max_reloads=(self._cert_monitor_settings or CertMonitorSettings()).crl_max_reloads,
            alert_sink=self._alert_sink,
            node=self.instance_identity,
        )
        self._crl_reload_runner.start()
        # Vault BACKLOG #2742: write one audit row and raise one alert for the scripts the
        # remote-debugging guard refused since the last pass. Not leader-gated: the count is this
        # process's own, so a standby reports its own too, and names itself in the alert key as
        # the intake monitor does. Of the commands, only `serve` builds an engine. The count moves
        # only where the guard is in the process: wherever `messagefoundry.__main__` is imported,
        # the API's create_app runs, or install_remote_debug_guard is called
        # (docs/SECURITY-LOOSENING.md).
        if self._remote_debug_watch is None:
            self._remote_debug_watch = RemoteDebugRefusalWatch(
                self.store, alert_sink=self._alert_sink, node=self.instance_identity
            )
            self._remote_debug_watch.start()
        # ASVS 11.3.4: checkpoint the store cipher's PERSISTED per-key AES-GCM invocation reserve and
        # alarm at 2**31 (half the fail-closed 2**32 birthday ceiling). A no-op when the store carries no
        # bounded cipher (keyless / `vault_transit`). NOT leader-gated and NOT settings-gated: every
        # process spends its own reserved blocks, so every process must refill its own, and the bound is
        # a correctness control rather than an operator preference.
        self._gcm_invocation_runner = GcmInvocationRunner(self.store, alert_sink=self._alert_sink)
        self._gcm_invocation_runner.start()
        # [secret_rotation] secret-rotation reminder (#195b, ADR 0019 §5; widened in ASVS 13.3.4 / #282) —
        # a maintenance task like cert_monitor: independent of the message graph, surviving reloads, a
        # no-op when warn_days=0 or nothing is tracked. NOT leader-gated: it reads node-local config +
        # fingerprints and the per-secret realert throttle bounds any alert spam, so each node may run it.
        if self._secret_rotation_settings is not None:
            self._secret_rotation_runner = SecretRotationRunner(
                self._tracked_secrets,
                self._secret_rotation_settings,
                alert_sink=self._alert_sink,
            )
            self._secret_rotation_runner.start()
        # [update_check] no-network version diff (#30, ADR 0026) — a maintenance task like cert_monitor:
        # independent of the message graph, surviving reloads, a no-op when disabled. NOT leader-gated:
        # it reads node-local metadata, writes no store rows, and only reports drift (the per-package
        # realert throttle bounds any alert spam), so each node may run it. Its latest result feeds the
        # additive /status `update` field.
        if self._update_check_settings is not None:
            self._update_check_runner = UpdateCheckRunner(
                self._update_check_settings,
                alert_sink=self._alert_sink,
            )
            self._update_check_runner.start()
        # Leader lease-reclaim sweep (Track B Step 4) — only in clustered mode (reclaims_inflight()),
        # so single-node / SQLite never spawns it. It is itself leader-gated each pass, so a follower's
        # runner ticks but no-ops; the current leader recovers crashed nodes' expired-lease rows.
        if self._coordinator.reclaims_inflight() and hasattr(self.store, "reclaim_expired_leases"):
            # Postgres active-passive: the leader's per-row lease reclaim recovers a crashed/fenced prior
            # leader's EXPIRED-lease rows (the standby never claims while a live leader holds the lease).
            self._leader_maintenance = LeaderMaintenanceRunner(
                self.store,  # type: ignore[arg-type]  # reclaim_expired_leases guarded above (Postgres)
                self._coordinator,
                interval_seconds=self._cluster_settings.reclaim_interval_seconds,
                # WS-C: reclaimed rows re-pend while the workers sleep on the long per-lane-wake
                # backstop — nudge every stage so they re-claim promptly. Lazy read (the runner is
                # (re)built by _start_graph after this); recovery never depends on the nudge (the
                # backstop bounds a missed one to added latency).
                on_reclaimed=lambda: (
                    self._registry_runner.notify_work()
                    if self._registry_runner is not None
                    else None
                ),
            )
            self._leader_maintenance.start()
        # else (SQL Server active-passive): no per-row leases, so there is no reclaim sweep — failover
        # recovery is the on-promotion reset_stale_inflight in _start_graph. Do NOT justify that by "the
        # old leader self-fenced before its lease expired, so it can't steal from a live processor": the
        # fence only stops the node REPORTING leader, not working (see _check_fence, which flips a bool
        # and cancels nothing), so the two can overlap. The reset is correct for a different reason — it
        # errs toward a DUPLICATE, which at-least-once permits, rather than a STRAND, which it forbids.
        #
        # Consequence worth knowing: this is SQL Server's ONLY in-flight recovery. reclaim_expired_leases
        # is defined on the Postgres store alone, and the sweep below is gated on hasattr(), so a row left
        # INFLIGHT here OUTSIDE a promotion (e.g. the deliberate teardown path in stage_dispatcher, which
        # leaves a cancelled prefix INFLIGHT for exactly this recovery) has nothing periodic to reclaim it
        # and is stranded until the next promotion or restart. Postgres bounds the same case at roughly
        # reclaim_interval + lease_ttl. Tracked in ADR 0157.
        # Config-reload convergence (Track B Step 6) — only in clustered mode (is_clustered()), so
        # single-node / SQLite never spawns it. Seed the applied version to the coordinator's CURRENT
        # shared version BEFORE the loop starts, so a fresh node does not immediately self-reload (it is
        # already in sync with whatever reloads happened before it joined); then poll the cached version
        # each tick and reload this node's own config dir when it falls behind. A seed taken before
        # the first load (seed_config_version) stands, so a bump that landed after that load is
        # still ahead of it and converged on (vault BACKLOG #3076).
        if self._coordinator.is_clustered():
            if not self._config_version_seeded:
                self._applied_config_version = await self._coordinator.config_version()
            self._config_convergence = ConfigConvergenceRunner(
                self._coordinator,
                applied_version=lambda: self._applied_config_version,
                set_applied_version=self._set_applied_config_version,
                reload=self._converge_reload,
                interval_seconds=self._cluster_settings.heartbeat_seconds,
                # BACKLOG #5906: a lease-lost node refuses every pass until its graph stops.
                refusals=(RunnerLeaseLostError,),
            )
            self._config_convergence.start()
        self._start_state_convergence()
        # Active-passive graph supervisor (Workstream A1) — spawned LAST (after _leader_maintenance
        # exists, so the on-promotion reclaim can fire) and ONLY in clustered mode with a wired graph.
        # It polls leadership and starts/stops the graph so only the leader binds listeners + runs
        # workers. The poll interval is kept short (relative to the fence/TTL margin) so a demoted/fenced
        # node stops accepting + initiating new work promptly; concurrent double-processing of a given
        # row is independently prevented by the store's per-row leases (see __init__). Single-node
        # never spawns it (the graph is already running, brought up directly above).
        if self._coordinator.is_clustered() and self._registry_runner is not None:
            await self._supervise_graph()

    # --- active-passive graph gating (Workstream A1/A3/A4) -------------------

    async def _supervise_graph(
        self,
        *,
        warn_query_credentials: bool = True,
        fhir_lookup_refused: Mapping[str, Exception] | None = None,
    ) -> None:
        """Put a clustered engine's installed runner under leader gating: arm the supervisor, bring
        the graph up now if this node leads, and spawn the supervisor loop. From :meth:`start`, and
        from a clustered first load (BACKLOG #5743), which before this started its runner directly
        on every node. The two keywords reach the runner's start, as :meth:`_start_graph` says."""
        ttl = self._cluster_settings.leader_lease_ttl_seconds
        fence = self._cluster_settings.leader_fence_timeout_seconds
        # Stay comfortably inside the (ttl - fence) margin and never slower than ~1s.
        self._graph_reconcile_interval = max(0.1, min(1.0, (ttl - fence) / 3.0))
        self._graph_stop.clear()
        self._graph_wake.clear()
        # ADR 0157 Inc 5: register the demotion edge-trigger if this coordinator supports it.
        # An isinstance gate rather than hasattr, and a test pins that BOTH shipped coordinators
        # satisfy the Protocol — otherwise the capability degrades to the poll path SILENTLY,
        # which is the defect class the ADR itself criticises elsewhere.
        if isinstance(self._coordinator, _SupportsDemoteHook):
            self._coordinator.set_on_demote(self._on_demote_edge)
        else:
            log.info(
                "engine: coordinator has no demotion edge-trigger; graph teardown follows the "
                "%.2fs poll instead",
                self._graph_reconcile_interval,
            )
        # Reconcile ONCE synchronously before the loop: if this node is already the leader (it
        # acquired the lease on coordinator.start()'s first tick, or in tests a stand-in reports
        # leader immediately), the graph comes up during start() rather than a poll-interval later.
        # A real DbCoordinator is usually not-yet-leader here (the lease is acquired asynchronously),
        # so this is a no-op and the supervisor brings the graph up on promotion.
        await self._reconcile_graph(
            warn_query_credentials=warn_query_credentials,
            fhir_lookup_refused=fhir_lookup_refused,
        )
        self._spawn_graph_supervisor_loop()

    def _spawn_graph_supervisor_loop(self) -> None:
        """Spawn the supervisor loop, at most one. Not once a stop has begun: that stop has passed
        its supervisor step, so a task spawned now would outlive it."""
        if self._stopping or self._graph_supervisor is not None:
            return
        self._graph_supervisor = asyncio.create_task(self._graph_supervisor_loop())

    def _check_pt_backend_supported(self) -> None:
        """Gate the start-time graph through the SINGLE source of truth for the PT-backend allow-list
        (:func:`check_pt_backend_supported`) — the same gate the reload + dry-run paths reach via
        :meth:`RegistryRunner.build_check`. Reject a graph with a pass-through (PT) inbound on a
        backend that doesn't implement PT re-ingress, BEFORE any inbound listener accepts a message,
        so the runtime NotImplementedError (after the inbound was already ACKed) can never surface.
        No-op when there is no wired graph; the helper is a no-op on a PT-supporting backend (SQLite)
        or a graph with no PT inbound, so the SQLite path is byte-identical."""
        if self._registry_runner is None:
            return
        check_pt_backend_supported(self._registry_runner.registry, self.store)

    def _check_reference_backend_supported(self) -> None:
        """Gate the start-time graph through the SINGLE source of truth for the reference-set backend
        allow-list (:func:`check_reference_backend_supported`) — the same gate the reload + dry-run paths
        reach via :meth:`RegistryRunner.build_check`. Reject a graph declaring an ADR 0006
        ``Reference(...)`` on a backend with no snapshot store, BEFORE the startup sync tries to write
        one and before any handler's ``reference(...)`` read can raise post-ACK. No-op when there is no
        wired graph, no declared set, or a supporting backend — all three shipped backends support
        reference sets (SQL Server since BACKLOG #235), so today this guards future backends."""
        if self._registry_runner is None:
            return
        check_reference_backend_supported(self._registry_runner.registry, self.store)

    async def _reconcile_and_refuse_secret_expiry(self) -> None:
        """Reconcile the [secret_rotation] stamps and run the expiry refusals. :meth:`start` calls it
        before the coordinator starts and before any listener binds (BACKLOG #5615); run after the
        graph, a refused start had already accepted traffic. A no-op without ``[secret_rotation]``.

        A store that does not keep the stamps (no :class:`SecretRotationMetaStore` slice) skips the
        reconcile and still runs the refusals, over empty stamps (BACKLOG #6690); before, it skipped
        the refusals too. Its store key's age is then undetermined, which under ENFORCE refuses a
        keyed store's start unless ``store_key_last_rotated`` holds a date no more than
        ``store_key_max_age_days`` plus ``enforce_grace_days`` days before today, or the operator
        sets the escape ``enforce_store_key_expiry = false``, a loosening the boot posture names.
        That date is all the engine checks: it cannot verify that the date is the key's real
        rotation date, so a wrong date recorded there would clear the refusal too.
        ``rotate-key`` records no date on such a store, so a rotation clears the refusal only once
        its day is recorded in that setting, the date a start reads. It fingerprints nothing, so
        an opted-in class cannot fire there, as on a keyless store, and
        :meth:`_expiry_enforced_held_ids` says so."""
        if self._secret_rotation_settings is None:
            return
        keeps_stamps = isinstance(self.store, SecretRotationMetaStore)
        if keeps_stamps:
            await self._reconcile_rotation_stamps(
                cast(SecretRotationMetaStore, self.store), self._secret_rotation_settings
            )
        else:
            log.warning(
                "[secret_rotation] is configured but this store does not keep [secret_rotation] "
                "stamps, so the engine records no rotation date or fingerprint for any secret "
                "here, and `messagefoundry rotate-key` records no date either. Under "
                "[security].enforcement=enforce the engine refuses to start on a store key held in "
                "this process unless [secret_rotation].store_key_last_rotated holds a date no more "
                "than store_key_max_age_days plus enforce_grace_days days before today, or "
                "[secret_rotation].enforce_store_key_expiry = false accepts the risk (a LOOSENING, "
                "named in the boot posture read-out). The engine checks only that date and cannot "
                "verify it is the key's real rotation date, so a wrong date would clear the "
                "refusal. After a rotation, record its day in "
                "[secret_rotation].store_key_last_rotated"
            )
        # ASVS 13.3.4 / BACKLOG #1004 — the DEK's CALENDAR expiry refusal, and its placement is
        # the control. It sits OUTSIDE the `except Exception` in `_reconcile_rotation_stamps` ON
        # PURPOSE: that handler's entire body is a log call, so a refusal raised beneath it would
        # be logged and stepped over, and the engine would start normally on an expired key. A
        # gate a handler swallows is a traceback, not a control. From here it propagates out of
        # Engine.start() and aborts the ASGI lifespan.
        #
        # It also covers the SECOND-ORDER swallow: when the reconcile fails, or a store without
        # the slice never ran one, the stamps stay empty, so a gate written to read them would
        # silently not fire. An undetermined age REFUSES rather than reading as a young one (the
        # item's ruling). `cipher_info()` is re-read rather than hoisted so the reconcile's own
        # guarded call keeps its behaviour; if it were to fail here the engine refuses to start,
        # which is the fail-closed direction.
        enforce_store_key_expiry(
            self._secret_rotation_settings,
            self._secret_rotation_stamps,
            enforcement=self._security_enforcement,
            dek_key_id=self.store.cipher_info().active_key_id,
            alert_sink=self._alert_sink,
            stamps_kept=keeps_stamps,
        )
        # BACKLOG #1932 — the same refusal for the NON-DEK classes the operator opted into
        # [secret_rotation].enforce_secret_expiry_classes, sited here for the same reason. It is a
        # no-op on the shipped default (an empty opt-in), and `_expiry_enforced_held_ids`
        # computes nothing in that case, so a default config's start is unchanged.
        enforce_secret_expiry(
            self._secret_rotation_settings,
            self._secret_rotation_stamps,
            enforcement=self._security_enforcement,
            held=await self._expiry_enforced_held_ids(),
            alert_sink=self._alert_sink,
        )

    async def _reconcile_rotation_stamps(
        self, store: SecretRotationMetaStore, settings: SecretRotationSettings
    ) -> None:
        """Reconcile the persisted [secret_rotation] stamps into ``_secret_rotation_stamps``. A
        failure is logged and leaves the stamps as they were; a secrets directory the engine must not
        use is raised."""
        # Reconcile the NON-SECRET fingerprint/tracked-since stamps once at start (ASVS 13.3.4): the
        # DEK is tracked live-by-default off a persisted key-id stamp; each held connector/AD/SMTP/
        # Vault/OIDC secret is fingerprinted with a keyed MAC sealed as a store-cipher cell
        # (BACKLOG #3472) so a change auto-detects a rotation; and the ENFORCE escalation fires
        # here (at restart) for a DEK past max_age + grace.
        # The upserts are idempotent (keyed-MAC + dates only, never a value). All three shipped
        # backends (SQLite, SQL Server, Postgres) implement the narrow SecretRotationMetaStore
        # (#1186), so the caller's isinstance gate engages on each.
        try:
            self._secret_rotation_stamps = await reconcile_rotation_meta(
                store,
                settings,
                dek_key_id=self.store.cipher_info().active_key_id,
                enforcement=self._security_enforcement,
                alert_sink=self._alert_sink,
                # Per-Connection env() connector credentials resolved from the live graph, so
                # they ride the SAME keyed-MAC fingerprint mechanism as the fixed MEFOR_* classes
                # (ASVS 13.3.4). Read transiently to be MAC'd — never persisted or logged.
                extra_values=self._connector_secret_env_values(),
                # BACKLOG #4942: a changed key the keyed audit chain has not rolled to is
                # held, not stamped. The open already settled the chain; no I/O here.
                audit_rolled=audit_chain_rolled(self.store),
            )
        except SecretsDirectoryError:
            # Vault BACKLOG #2595: not a reconcile fault but a secrets directory or file the
            # engine must not use. Refused as what it is, naming the file: logged and stepped
            # over by the arm below, it would leave the stamps empty and resurface as an
            # undetermined DEK age under ENFORCE, pointing the operator at the wrong key.
            raise
        except Exception:
            # A reconcile failure must never take the engine down — the runner still works off the
            # operator-configured dates (empty stamps). Logged, not raised.
            log.exception("secret-rotation stamp reconcile failed; continuing with config dates")

    async def _start_graph(
        self,
        *,
        warn_query_credentials: bool = True,
        fhir_lookup_refused: Mapping[str, Exception] | None = None,
    ) -> None:
        """Bring the wired graph up: (A4) recover the prior leader's stranded in-flight rows + lane
        leases on promotion, (A3) dead-letter rows whose outbound/handler left the config, materialize
        reference sets, then start the listeners + workers. In a cluster this runs ONLY on the leader and
        is (re)invoked on each leadership acquire; single-node runs it once at startup. Idempotent
        against the runner's own ``running`` guard. The two keywords go to
        :meth:`RegistryRunner.start`, for a first load that has run the build check already."""
        if self._registry_runner is None:
            return
        # H1 FENCING TOKEN. Push THIS node's held leader epoch (+ the lease row to validate it against)
        # into the store BEFORE any worker drains, so every FIFO claim this node makes as leader carries
        # the fence. The engine reads it from the coordinator and pushes it down (the store never imports
        # the coordinator — ARCH-6 one-way dependency). On the single-node NullCoordinator current_epoch()
        # is None, so this is the byte-identical no-op (the guard stays disabled). A superseded ex-leader
        # whose graph is being (re)started will hold a now-stale epoch; the store rejects its claims.
        self.store.set_leader_epoch(
            self._coordinator.current_epoch(), lease_key=self._coordinator.lease_key()
        )
        # A4 — on promotion (clustered Postgres), recover the prior leader's stranded in-flight rows
        # IMMEDIATELY (owner-scoped, lease-blind), instead of waiting out the ~[store].lease_ttl_seconds
        # per-row lease TTL — which was the dominant failover-recovery delay (#293: ~60s on PG vs ~7s on
        # SQL Server). This brings Postgres to parity with the SQL Server reset_stale_inflight path; the
        # periodic, lease-GATED sweep keeps running in the background (recovers a crashed prior leader's
        # expired-lease residue / tolerates clock skew). Single-node has no leader maintenance
        # (_leader_maintenance is None), and its own crash residue was already recovered by the
        # unconditional reset_stale_inflight in start().
        if self._leader_maintenance is not None:
            await self._leader_maintenance.recover_on_promotion()
        elif self._coordinator.is_clustered():
            # Active-passive without per-row leases (SQL Server): on promotion, re-pend the prior
            # leader's in-flight rows. Note what justifies this and what does not. The prior leader
            # self-fenced and its leadership lease expired before this node could acquire — but that
            # ordering only means it stopped REPORTING itself leader, not that it stopped working: the
            # margin is short by the renew round trip plus a fence tick, and graph teardown is not
            # budgeted against the remainder. This reset is also owner-BLIND (WHERE status/stage only),
            # so unlike the Postgres path it cannot even scope itself to the prior leader's rows.
            # It is correct anyway, for the same directional reason as recover_inflight_on_promotion:
            # re-pending a row whose sender is still winding down risks a DUPLICATE (permitted by
            # at-least-once, absorbed by idempotent outbounds), while not re-pending it risks a STRAND
            # (forbidden). Erring toward duplication is the invariant-safe direction.
            # (Single-node NullCoordinator is_clustered() is False, so this never runs there; its boot
            # residue was already recovered by the unconditional reset_stale_inflight in start().)
            await self.store.reset_stale_inflight()
        if self._coordinator.is_clustered() and not getattr(
            self.store, "converges_transform_state", False
        ):
            # BACKLOG #5984: this backend cannot converge transform state while it runs, and a standby
            # warmed its cache at open, so it would serve state as of its own start while the prior
            # leader went on writing. Re-read it whole here, before the workers start. A write the
            # prior leader commits after this read, while it winds down, is still missed.
            #
            # A failed re-read must not stop the bring-up. Raising here would abort _start_graph
            # while this node holds the lease, and the supervisor would retry the whole start every
            # poll with no graph running anywhere. The re-read fails closed and keeps the cache it
            # already holds, so the node serves that, and the WARNING and an alert say so. Nothing
            # retries the re-read before the next promotion or restart. A cipher failure on a state
            # row is caught here too; the next open-time warm still fails closed on that row.
            #
            # The catch takes the store layer's refusal sets, sealed_read_errors() plus
            # store_connect_errors(). Together they hold at least RuntimeError (so StoreKeylessError
            # and StoreAcquireTimeout too), OSError, ValueError, sqlite3.DatabaseError, asyncpg's
            # PostgresError, InterfaceError and InternalClientError, pyodbc's DatabaseError,
            # CipherError, and pyodbc's Error root, which a deadlock victim raises; the asyncpg and
            # pyodbc entries are there only when that driver is installed. An AUDIT_WRITE_DEFECTS
            # type is re-raised first, so it propagates, and so does any type outside the sets. A
            # bug that raises any other type in the sets reads as a refusal here. As the convergence
            # pass does (state_convergence.py), the log and the alert carry the
            # exception CLASS only: a decrypt failure's text can carry a PHI-bearing key.
            try:
                await self.store.reload_state_cache()
            except AUDIT_WRITE_DEFECTS:
                raise
            except (*sealed_read_errors(), *store_connect_errors()) as exc:
                kind = type(exc).__name__
                log.warning(
                    "engine: re-reading transform state on promotion failed (%s); this node serves "
                    "the state cache it already holds, which may miss the prior leader's later "
                    "writes",
                    kind,
                )
                alert_state_cache_failure(
                    self._alert_sink, f"state cache re-read on promotion failed ({kind})"
                )
        # A3 — dead-letter OUTBOUND/ROUTED rows whose destination/handler left the config (no worker
        # would ever drain them). Now part of graph bring-up, so in a cluster ONLY the leader (the one
        # node that runs the graph) sweeps — a restarting standby never dead-letters the primary's
        # in-flight rows (the hazard the old unconditional placement carried). Single-node is unchanged
        # (it always runs the graph). Keyed off THIS node's registry, so clustered nodes must still run
        # identical config (a coordinated, not rolling, restart for config changes).
        await self.store.dead_letter_missing_destinations(
            set(self._registry_runner.registry.outbound)
        )
        await self.store.dead_letter_missing_handlers(set(self._registry_runner.registry.handlers))
        # A3c — the third lane key. Ingress, routed and response rows key on `channel_id`, and the
        # pooled lane provider for those stages is the live registry's inbound set, so a removed
        # inbound's rows are never claimed, never swept by the two sweeps above (which key on the
        # other two columns), and invisible to the buildup and stall alerts (they ask pending_depth
        # about registry lanes only). Before this they sat pending forever with no disposition at all
        # — an ACKed message stuck "in progress" for the life of the store, which count-and-log
        # forbids. Keyed off `inbound_names()`, NOT `registry.inbound`: under engine sharding the
        # latter is only THIS shard's slice, and the store is unified, so it would kill every sibling
        # shard's live rows. As with the two sweeps above, clustered/sharded nodes must run identical
        # config (a coordinated, not rolling, restart for config changes).
        await self.store.dead_letter_missing_inbounds(
            set(self._registry_runner.registry.inbound_names())
        )
        # Reference sets (ADR 0006): materialize declared sets BEFORE listeners accept (a transform's
        # reference(...) resolves on the first message), then keep the periodic loop running (idempotent
        # — already started on every node in start() for clustered followers to converge). Leader-gated
        # materialize inside the runner; a sync failure is isolated per-set and never blocks intake.
        await self._reconcile_reference_sync(startup=True)
        # Pre-warm the store pool in the BACKGROUND now that the on-promotion recovery above is done (so
        # the warm never competes with recover_on_promotion/reset_stale_inflight for the pool) and just
        # before the workers start — the delivery burst it actually targets. Fire-and-forget so it never
        # blocks bring-up; a no-op on SQLite or when [store].warm_pool is off.
        await self._fire_pool_warm()
        if self._stopping:
            # A stop that began during the bring-up above may already have stopped this runner,
            # so it must not start now (BACKLOG #5743). Nothing yields from here to the start.
            raise RuntimeError("the engine is stopping, so the graph was not started")
        await self._registry_runner.start(
            warn_query_credentials=warn_query_credentials,
            fhir_lookup_refused=fhir_lookup_refused,
        )
        log.info("engine graph started — this node is processing")

    async def _fire_pool_warm(self) -> None:
        """(Re)fire the best-effort background store-pool warm-up. ``_start_graph`` re-runs on every
        leadership acquire, so cancel any warm still in flight from a prior term FIRST — otherwise a
        promote→demote→re-promote flap would orphan it from ``stop()``'s cancel and let two warms contend
        for the pool (up to ``2*(maxsize-1)`` connections, starving the very recovery this speeds up). The
        guard keeps at most one warm alive and guarantees ``stop()`` can always reach it. Named for
        diagnosability. A no-op on SQLite / when ``[store].warm_pool`` is off (the store's ``warm_pool``
        returns immediately)."""
        if self._warm_pool_task is not None and not self._warm_pool_task.done():
            self._warm_pool_task.cancel()
            await asyncio.gather(self._warm_pool_task, return_exceptions=True)
        self._warm_pool_task = asyncio.create_task(self.store.warm_pool(), name="store-pool-warm")

    def _on_demote_edge(self) -> None:
        """Coordinator demotion edge (ADR 0157 Inc 5). Synchronous, never-raise, PURE IN-MEMORY.

        It deliberately does NOT set the runner's ``_stop``: that would halt every dispatcher while
        ``_running`` is still True, and a promote -> demote -> re-promote flap would then leave
        ``_reconcile_graph``'s bring-up branch facing a graph whose workers had already exited. Halting
        egress at the fence edge is already the pre-send bail's job.
        """
        try:
            self._graph_wake.set()
        except Exception:  # pragma: no cover - defensive; must never break the coordinator's fence
            log.warning("engine: demotion edge wake failed", exc_info=True)

    async def _stop_graph(self) -> None:
        """Tear the graph down on loss of leadership: stop the listeners + workers so a demoted node
        stops binding/processing. The reference-sync loop and the self-gated maintenance/convergence
        loops keep running (a follower still converges its caches), so only the runner is stopped."""
        if self._registry_runner is not None:
            # ADR 0157 C6: demotion bounds the worker and dispatcher quiesce, the source stops and
            # the wait on the destination and lookup-executor closes (BACKLOG #6782). Other steps
            # remain unbounded, at least the dispatcher stop, which runs before the source stops,
            # the executor shutdown and the sandbox close, so do NOT describe this as 'the
            # demotion teardown is bounded'. RegistryRunner._teardown_body states how.
            budget, _headroom = demote_stop_budget(
                lease_ttl_seconds=self._cluster_settings.leader_lease_ttl_seconds,
                fence_timeout_seconds=self._cluster_settings.leader_fence_timeout_seconds,
            )
            await self._registry_runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=budget)
        # ADR 0157 C4 — do NOT clear the held epoch here.
        #
        # The store OMITS the guard string ENTIRELY when the epoch is None, so `set_leader_epoch(None)`
        # means NO FENCE, not "a safe null token". Clearing it on demotion therefore DISARMS the guard at
        # exactly the moment a superseded ex-leader may still be mid-teardown and mid-write. A RETAINED
        # stale epoch is what fails closed on every claim and rejects every terminal resolve.
        #
        # Safe because _start_graph pushes current_epoch() unconditionally on promotion AND
        # _reconcile_graph re-stamps it on every leader+running pass (below), and no non-graph path
        # resolves a CLAIMED row — the operator paths are PENDING/DEAD/DONE-scoped.
        #
        # Cross-backend: on Postgres (ADR 0157 Inc 1) and on SQL Server (Inc 3) every claim path and
        # every terminal resolve is fenced, so a retained stale epoch stops a demoted node claiming any
        # lane, FIFO or UNORDERED. The residual that passes on both is the same-process re-promotion the
        # ADR's Consequences name: only a per-claim token closes that.
        #
        # PINNED INVARIANT, not tidiness: restoring the clear looks like cleanup and silently disarms the
        # fence. Pinned by test_engine_pushes_leader_epoch_into_store_on_promotion in
        # tests/test_cluster_graph_gating.py, which asserts no (None, None) push ever happens.
        log.info("engine graph stopped — this node is now standby")

    async def _reconcile_graph(
        self,
        *,
        warn_query_credentials: bool = True,
        fhir_lookup_refused: Mapping[str, Exception] | None = None,
    ) -> None:
        """Align the running graph with this node's leadership: start it on becoming leader, stop it on
        losing leadership. Serialized by ``_graph_lock`` so overlapping triggers can't double act.
        The two keywords reach :meth:`_start_graph`."""
        if self._registry_runner is None:
            return
        async with self._graph_lock:
            running = self._registry_runner.running
            if self._coordinator.is_leader() and not running:
                await self._start_graph(
                    warn_query_credentials=warn_query_credentials,
                    fhir_lookup_refused=fhir_lookup_refused,
                )
                # Leadership can be lost DURING the (potentially slow) bring-up — a fence mid-start. If
                # so, tear straight back down within the same lock so a demoted node never keeps the
                # graph running for a whole extra poll cycle.
                if not self._coordinator.is_leader():
                    await self._stop_graph()
            elif self._coordinator.is_leader() and running:
                # ADR 0157 D2 — RE-STAMP the held epoch. _start_graph is the ONLY other push site, so a
                # slow bring-up that spans demote -> foreign takeover -> re-acquire lands here with the
                # store holding a STALE epoch and NEITHER of the other branches ever matching again.
                # Before C5 that half-worked (claim_ready was unfenced); with C5 it is a live leader that
                # claims NOTHING, silently, with no exception and no alert. Pure in-memory and
                # idempotent; bounds staleness to one poll. is_leader() implies current_epoch() is
                # non-None: _maintain_leadership sets _is_leader True only after _claim_or_renew_lease
                # refreshed _leader_epoch, with no await in between (cluster.py:935 -> :861).
                self.store.set_leader_epoch(
                    self._coordinator.current_epoch(), lease_key=self._coordinator.lease_key()
                )
            elif not self._coordinator.is_leader() and (
                running or self._registry_runner.has_residual_state
            ):
                # ADR 0157 D7: `running` alone is not enough once _teardown_unsafe clears _running in a
                # finally — a raised or cancelled teardown leaves live listeners bound on a standby with
                # no branch that would ever converge them.
                await self._stop_graph()

    async def _graph_supervisor_loop(self) -> None:
        """Active-passive graph supervisor (Workstream A1): poll leadership and start/stop the graph so
        only the leader binds listeners + runs workers. Polled at ``_graph_reconcile_interval`` (kept
        short so a demotion/fence promptly stops this node accepting + initiating new work; the row/lane
        leases independently prevent concurrent double-processing of a given row). Clustered only;
        cooperatively stopped via ``_graph_stop`` (the loop wakes on it and exits between reconciles)."""
        while not self._graph_stop.is_set():
            # Consume the edge BEFORE reconciling, not after: a fence landing DURING a slow reconcile
            # must wake the NEXT pass rather than being swallowed by a clear() that runs after it.
            self._graph_wake.clear()
            try:
                await self._reconcile_graph()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("engine graph supervisor reconcile failed; will retry")
            try:  # noqa: SIM105
                # Wake on the demotion edge OR the poll interval. Engine.stop() sets both latches, so a
                # shutdown exits here cooperatively instead of being cancelled by its own timeout.
                await asyncio.wait_for(
                    self._graph_wake.wait(), timeout=self._graph_reconcile_interval
                )
            except TimeoutError:
                pass

    def _set_applied_config_version(self, version: int) -> None:
        """Setter the convergence runner calls after a successful follower reload (Track B Step 6)."""
        self._applied_config_version = version

    async def seed_config_version(self) -> None:
        """Seed the applied config version from the shared one, BEFORE the first load reads the
        config dir (vault BACKLOG #3076). A no-op on a single node.

        Seeded at :meth:`start` instead, after the load, a sibling's bump in between was read as
        already applied, so this node kept the bytes it loaded before that reload and never
        converged. Seeded first, such a bump is ahead of the seed, and the convergence loop reloads.
        A bump that lands between this read and the load costs one redundant reload of the same
        bytes, which is the safe side. That reload writes its own ``config_reload`` row, and when it
        lands before the start's ``config_loaded`` row, that row is marked superseded; it keeps its
        ``loosenings``, read off the start's own graph (vault BACKLOG #3109). The next start then
        compares against the reload's row.
        A failed read is logged and leaves :meth:`start` to seed, as it did before; it never refuses
        a start that the old order allowed."""
        if not self._coordinator.is_clustered():
            return
        try:
            self._applied_config_version = await self._coordinator.config_version()
        except Exception as exc:  # noqa: BLE001 - start() retries the read and raises there
            log.warning(
                "cluster: the config version could not be read before the first load (%s); it is "
                "seeded at start instead, so a reload a sibling applies in between is not converged on",
                safe_exc(exc),
            )
            return
        self._config_version_seeded = True

    async def _converge_reload(self, version: int) -> None:
        """Re-read THIS node's own startup config dir to converge on shared config ``version``, a
        cluster reload (Track B Step 6).

        Non-propagating (``propagate=False``): this is convergence, not initiation, so it must NOT bump
        the shared version token again (or nodes would chase each other's reloads). Passing ``None``
        reloads the startup ``--config`` dir.

        The swap then writes its own ``config_reload`` row through :attr:`convergence_reload_audit`
        (vault BACKLOG #3076), as an operator reload does, carrying ``version`` (vault BACKLOG #3109).
        Without it, the store's newest baseline named the graph this node ran before converging, so a
        later start compared against the wrong digest. A fault in that writer is logged and goes no
        further: the graph has swapped, and a raise would make the runner retry a reload that already
        ran. A reload that raises is passed to :attr:`convergence_reload_failed` with the rows
        already written for ``version``, and then re-raised, so the runner still retries it.

        The row also carries the initiating node's digest for ``version``, read from the
        coordinator's cache before anything here awaits (vault BACKLOG #3109). The runner read
        ``version`` from that cache with no await since, so the two come from one read of the
        shared row; read after the reload, a refresh could have moved the cache to a later bump."""
        initiator_digest = self._initiator_digest(version)
        try:
            if self._lease_lost():
                # BACKLOG #5906: refused before reload_detail, which would refuse it too but only
                # after its target check, since this pass is retried every interval.
                raise RunnerLeaseLostError.for_reload()
            outcome = await self.reload_detail(propagate=False)
        except Exception as exc:
            hook = self.convergence_reload_failed
            if hook is not None:
                if self._convergence_failures is None or self._convergence_failures[0] != version:
                    self._convergence_failures = (version, set())
                try:
                    await hook(exc, version, self._convergence_failures[1])
                except Exception:  # noqa: BLE001 - the reload's own fault is the one to raise
                    log.exception("cluster: a convergence reload failed, and so did its audit")
            raise
        # A version that failed and then converged is reported again if it ever fails again.
        self._convergence_failures = None
        outcome = replace(outcome, config_version=version, initiator_digest=initiator_digest)
        if self.convergence_reload_audit is None:
            return
        try:
            await self.convergence_reload_audit(outcome)
        except Exception:  # noqa: BLE001 - see the docstring; the API's writer already logs its own
            log.exception("cluster: the convergence reload swapped the graph, but its audit failed")

    def _initiator_digest(self, version: int) -> Mapping[str, object] | None:
        """The initiating node's digest stored with shared config ``version``, as a convergence row
        names it, or ``None`` when it is not known (vault BACKLOG #3109).

        The digest is an advisory field on the row, so no fault in reading it reaches the reload: a
        stored value that is not a digest, or a coordinator that raises, reads as unknown. Either is
        logged at WARNING once per version, since the runner retries a failing version every tick;
        a raise is logged with its traceback, as it is a fault in this code rather than in the row."""
        from messagefoundry.config.fingerprint import shared_digest_of

        fault: str | None = None
        error: Exception | None = None
        try:
            stored = self._coordinator.config_digest_cached(version)
            digest = shared_digest_of(stored)
            if stored is not None and digest is None:
                fault = "is not a digest"
        except Exception as exc:  # noqa: BLE001 - see the docstring
            digest, fault, error = None, f"could not be read ({type(exc).__name__})", exc
        if fault is not None and self._initiator_digest_warned != version:
            self._initiator_digest_warned = version
            log.warning(
                "cluster: the initiator's digest stored with shared config version %d %s, so it "
                "reads as unknown",
                version,
                fault,
                exc_info=error,
            )
        return digest

    async def set_connection_flag(
        self,
        name: str,
        *,
        direction: str,
        flagged: bool,
        actor: str | None,
        client: str | None,
    ) -> None:
        """Set the operator's "object of interest" flag on a connection (#131, BACKLOG #2623).

        The store holds the flag, so a toggle runs no config module, needs no write access to the
        config directory, moves no config digest and reaches every node of a cluster. The flag and
        its ``connection_flag_set`` audit row, under ``actor`` and ``client``, commit together.

        The flag drives no engine path: the dashboard rows are its one reader, and it is not on the
        :class:`Registry`, so it cannot refuse a start or a reload. It does feed the console's
        Flagged-only filter, and select-all honours that filter, so a database writer could shape a
        bulk action's target set. An operator still presses Go, and the owner accepted that reach on
        2026-11-01; ADR 0007's amendment of 2026-10-31 records what bounds it.
        ``tests/test_connection_flag_readers.py`` fails on a new reader it can see, because a value
        that drives an engine path would need the seal this one was decided without.

        ``direction`` is ``"inbound"`` / ``"outbound"`` (it disambiguates a name declared as both).
        Raises :class:`WiringError`, which the route answers with a 409, when the running graph has
        no such connection: the name has to be a real one, because the store would take any text.
        It raises the same once :meth:`drain_config_writes` has begun, including to a toggle that
        reaches the lock below after that. Raises :class:`ConnectionFlagNotRecorded` when the store
        call fails at any point, a cut-off at :data:`CONNECTION_FLAG_WRITE_TIMEOUT_SECONDS`
        included, and when the wait for that lock passes the same bound, behind a stuck toggle or
        during a drain. The wait and the store call each get the bound in full.

        The write runs as a tracked task the caller only waits on, so a caller cancelled from then
        on (a request deadline, a client that went away, a shutdown) stops waiting and does not stop
        the write, queued or running. The bound still holds it, and :meth:`drain_config_writes`
        waits for it, for a bounded time, before the store closes; a write still running then may
        not land.

        That task holds the engine's write lock across the store call, so this process's toggles
        reach the store one at a time, in arrival order. What keeps the flag matching the newest
        ``connection_flag_set`` row is the store, across engine shards and cluster nodes too, and
        for a commit that outlives its store call
        (:meth:`~messagefoundry.store.base.QueueStore.set_connection_flag`)."""
        if direction not in ("inbound", "outbound"):
            raise WiringError("connection flag direction must be 'inbound' or 'outbound'")
        live = self._registry_runner
        graph = live.registry if live is not None else None
        # inbound_names(), not .inbound: an engine shard's view holds only its own inbounds, and the
        # store it writes is the one every engine shard shares.
        if graph is None or name not in (
            graph.inbound_names() if direction == "inbound" else graph.outbound
        ):
            raise WiringError(f"the running graph has no {direction} connection {name!r}")
        # No await between this and the task joining the set, so a drain either sees the task or
        # this refuses it.
        stopping = "the engine is stopping, so a connection flag cannot be set"
        if self._config_writes_closed:
            raise WiringError(stopping)
        audit = AuditAppend(
            "connection_flag_set",
            actor=actor,
            # As the other per-connection rows do, so an inbound's row sits beside its channel's.
            channel_id=name if direction == "inbound" else None,
            detail=json.dumps(
                {
                    "connection": name,
                    "direction": direction,
                    "flagged": flagged,
                    "node": self._coordinator.node_id,
                }
            ),
            client=client,
        )

        async def _write() -> None:
            bound = CONNECTION_FLAG_WRITE_TIMEOUT_SECONDS
            deadline = asyncio.timeout(bound)
            started = False
            try:
                async with deadline, self._config_write_lock:
                    # The drain saw this task, but it may give up on it and close the store.
                    if self._config_writes_closed:
                        raise WiringError(stopping)
                    started = True
                    # The store call gets the whole bound: cut off for time spent queueing, a
                    # write that would have finished becomes one that may land late.
                    deadline.reschedule(asyncio.get_running_loop().time() + bound)
                    await self.store.set_connection_flag(
                        name, direction, flagged=flagged, audit=audit
                    )
            except WiringError:
                raise
            except Exception as exc:
                if deadline.expired() and not started:
                    log.error(
                        "a connection flag change waited %g s behind another and was not started "
                        "(%s %s)",
                        bound,
                        direction,
                        name,
                    )
                elif deadline.expired():
                    # Cancelling the wait does not stop a commit already handed to the store.
                    log.error(
                        "the store did not confirm a connection flag change within %g s (%s %s), "
                        "and it may still land: %s",
                        bound,
                        direction,
                        name,
                        safe_exc(exc),
                    )
                else:
                    log.error(
                        "the store did not confirm a connection flag change (%s %s): %s",
                        direction,
                        name,
                        safe_exc(exc),
                    )
                raise ConnectionFlagNotRecorded(
                    "the store did not confirm this toggle, so the flag may or may not have "
                    "changed. Read it before you repeat the toggle. If this keeps failing, the "
                    "engine log names the cause"
                ) from exc

        # asyncio.wait rather than asyncio.shield, as approvals._outlive_caller does: a shield
        # reports a failure after its caller has gone to the loop's handler with a raw traceback,
        # where this retrieves it and logs it rendered by safe_exc.
        task = asyncio.ensure_future(_write())
        self._config_writes.add(task)
        task.add_done_callback(self._config_writes.discard)
        try:
            await asyncio.wait((task,))
        except asyncio.CancelledError:
            task.add_done_callback(_log_abandoned_config_write)
            raise
        task.result()

    async def drain_config_writes(self, timeout: float) -> None:
        """Refuse every later config write, then wait up to ``timeout`` for the running ones.

        A write whose caller was cancelled is still running, and it needs the store (BACKLOG
        #2623). One still running past ``timeout`` is logged, and it is lost if the store closes
        before it lands. The gate closes first, so a toggle that arrives from then on is refused
        rather than started as a write this drain never saw, and one still queued for the lock is
        refused when it gets the lock, or raises :class:`ConnectionFlagNotRecorded` if its wait for
        the lock runs out first. Waiting never cancels a write. The managed API lifespan calls it
        under its shutdown budget (BACKLOG #3191), and :meth:`stop` calls it again, so a write that
        drain left running gets one more short wait."""
        self._config_writes_closed = True
        if not self._config_writes:
            return
        _done, pending = await asyncio.wait(set(self._config_writes), timeout=timeout)
        if pending:
            log.warning(
                "%d connection flag write(s) still running or queued at shutdown; each change and "
                "its audit row land together or not at all",
                len(pending),
            )

    @property
    def running_config_dir(self) -> Path | None:
        """The directory the running graph came from: the last applied reload's, else the startup
        ``--config`` dir. Readers include at least the provenance drift check and a DR activation's
        disk drift check (vault BACKLOG #3067).
        A DR activation does not reload it: it re-applies the running graph."""
        return self.last_reload_dir or self.config_dir

    async def fingerprint_bundle(
        self, path: Path, snapshot: ConfigSnapshot | None = None
    ) -> tuple[dict[str, object] | None, str | None]:
        """The ADR 0041 D1 content fingerprint of ``path``, or ``(None, reason)`` when it cannot be read.

        With ``snapshot``, the digest is of that snapshot, the bytes a load read and ran, and
        ``path`` is read only for the advisory VCS head (vault BACKLOG #2596).

        The one best-effort rule for every load: the start, an applied reload and a dry run all call
        it, so a bundle one of them tolerates cannot make another refuse (vault BACKLOG #2597).
        OSError and ValueError are caught. A VCS head that cannot be read, is not UTF-8, or is not an
        object id no longer raises either: since vault BACKLOG #5325 it reads as unknown provenance
        and ``git_head`` is left out (BACKLOG #8269). Anything else, such as an ImportError of the
        fingerprint module, still raises. The reason is a :func:`safe_exc` rendering, logged here
        at WARNING."""
        if snapshot is not None:
            return await asyncio.to_thread(self.fingerprint_bundle_blocking, path, snapshot)
        return await asyncio.to_thread(self.fingerprint_bundle_blocking, path)

    def _value_file(self) -> Path | None:
        """The value file this engine's provider reads, wherever ``[environments].base_dir`` puts
        it, which a reload's snapshot holds and a dual-control hold binds; ADR 0041's 2026-11-03
        amendment says how (vault BACKLOG #2596). ``None`` for a provider that names none, or no
        provider."""
        provider = self._env_values_provider
        if isinstance(provider, SnapshotEnvValuesProvider):
            return provider.value_file
        return None

    def fingerprint_bundle_blocking(
        self, path: Path, snapshot: ConfigSnapshot | None = None
    ) -> tuple[dict[str, object] | None, str | None]:
        """:meth:`fingerprint_bundle`'s worker-thread body. A direct call to the fold, so the crypto
        inventory scanner, which does not follow ``asyncio.to_thread``, keeps the hash on its record."""
        from messagefoundry.config.fingerprint import config_fingerprint_detail

        try:
            # A direct call, so the crypto inventory scanner, which follows a call it can see,
            # keeps the hash on its record.
            if snapshot is not None:
                return config_fingerprint_detail(path, snapshot=snapshot), None
            return config_fingerprint_detail(path), None
        except (OSError, ValueError) as exc:
            reason = safe_exc(exc)
            log.warning("config fingerprint failed for %s: %s", path, reason)
            return None, reason

    async def reload_target_approval(self, config_dir: str | Path | None) -> ApprovedConfig:
        """What a held reload of ``config_dir`` binds: the content digest of the directory it would
        load, and the keyed binding of the value file this engine reads from outside it
        (:meth:`_approval_of`).

        A held reload's params carry both, and the release passes them back to
        :meth:`reload_detail` in an :class:`ApprovedConfig` (vault BACKLOG #2596). The target is
        found by :meth:`_existing_reload_target`, as a reload finds it, so a path outside the reload
        roots is never read. Every refusal propagates, so a hold that release can only refuse is
        never filed: a missing directory, including one gone by the time the digest reads it
        (:class:`ConfigDirMissing`), one that cannot be resolved (:class:`ConfigDirUnreadable`),
        and one holding a folder or file the digest covers that cannot be read
        (:class:`ConfigDigestUnavailable`, the cause logged at WARNING)."""
        path = await self._existing_reload_target(config_dir)
        snapshot = await self._content_snapshot(path)
        if snapshot is None:
            raise ConfigDigestUnavailable(None)
        return await to_thread_or_loop("config approval check", self._approval_of, snapshot)

    def _approval_of(self, snapshot: ConfigSnapshot) -> ApprovedConfig:
        """What a hold binds of ``snapshot``: its published content digest, which leaves the value
        file out, and :func:`~messagefoundry.store.crypto.config_value_file_mac` of the value file
        it holds from outside the config directory, so a reader of the hold's params cannot test a
        guess of a value in it without the store key (vault BACKLOG #2596). No binding on a store
        with no in-process key; :func:`_require_approved` says what a release does then. Direct
        calls, so the crypto inventory scanner keeps the hash and the MAC on its record."""
        from messagefoundry.config.fingerprint import snapshot_fingerprint, value_file_material
        from messagefoundry.store.crypto import config_value_file_mac

        try:
            material = value_file_material(snapshot)
        except ValueError as exc:
            log.warning("the environment value file could not be bound: %s", safe_exc(exc))
            raise ConfigDigestUnavailable(None) from exc
        binding = None if material is None else config_value_file_mac(self.store.cipher(), material)
        if material is not None and binding is None:
            # At the hold too, not only at its release, so the log says so before an approver
            # acts on it.
            log.warning(
                "the environment value file %s is not bound to this reload's approval: the store "
                "holds no in-process key to bind it under, so an edit to it before the release "
                "will not be refused",
                scrub_log_argument(str(snapshot.value_file)),
            )
        return ApprovedConfig(snapshot_fingerprint(snapshot), binding)

    async def _content_snapshot(self, path: Path) -> ConfigSnapshot | None:
        """``path`` read strictly, with the value file this engine reads from outside it
        (:meth:`_value_file`), for an approval to bind or a release to check, or ``None`` when it
        cannot be read. It fails closed: a file or folder it covers that cannot be read gives
        ``None``, not the rest, and a directory that is gone, or whose name no directory can have,
        when the read first lists it raises :class:`ConfigDirMissing`. One removed after that
        listing reads as the files still found (vault BACKLOG #2596).

        Not :meth:`fingerprint_bundle`, whose detail is lost whole when only its advisory VCS head
        cannot be read. An approval binds content, so that failure must not refuse a release. That
        one also stays best-effort, skipping what it cannot read, because it records provenance and
        refuses nothing."""
        return await to_thread_or_loop(
            "config directory read", self._content_snapshot_blocking, path, self._value_file()
        )

    @staticmethod
    def _content_snapshot_blocking(
        path: Path, value_file: Path | None = None
    ) -> ConfigSnapshot | None:
        """:meth:`_content_snapshot` on a worker thread."""
        from messagefoundry.config.snapshot import (
            ConfigDirMissing,
            read_config_snapshot,
            with_value_file,
        )

        try:
            snapshot = read_config_snapshot(path, strict=True)
            return with_value_file(snapshot, value_file, strict=True)
        except ConfigDirMissing:
            # The directory itself is gone: a missing directory, as a reload of one is, and not an
            # unreadable bundle. A file that vanished from a present one is the latter.
            raise
        except (OSError, ValueError) as exc:
            # The path can come from a client's config_dir, so it is scrubbed for CodeQL
            # py/log-injection as the reload refusal logs scrub theirs.
            log.warning(
                "config content digest failed for %s (environment value file %s): %s",
                scrub_log_argument(str(path)),
                scrub_log_argument(str(value_file)) if value_file is not None else "none",
                safe_exc(exc),
            )
            return None

    async def _reload_snapshot(self, path: Path) -> ConfigSnapshot | None:
        """The one read of ``path`` a reload runs, after the load's trust check, read strictly so
        its digest covers every file the fingerprint names (vault BACKLOG #2596). ``None`` when a
        file or folder cannot be read, logged at WARNING as :meth:`_content_snapshot` logs it. A
        missing directory raises :class:`ConfigDirMissing`, and a refused source ``WiringError``.

        The value file this engine reads (:meth:`_value_file`) is read into the snapshot too,
        wherever ``[environments].base_dir`` puts it, after the same trust check a value read
        makes, of the file, its folder and the links an open of it follows
        (:func:`~messagefoundry.config.wiring.assert_trusted_start_paths`). That check runs
        before the config directory is read, so a value file in its ``environments/`` folder is
        vetted before its bytes are read too (vault BACKLOG #6654 item 5). So a released
        reload checks those bytes against its approval's binding (:func:`_require_approved`), and
        the provider parses them rather than the file as it is later. A file that is
        not there is held as none, unless the trust check refuses it first, as it does where the
        open finds no file but the walk of its links reaches one; one that cannot be read raises
        ``WiringError`` naming it, so a
        reload, gated or not, never falls back to reading it from disk for that fault. A config
        directory that cannot be read whole still returns ``None``, as above, and then an ungated
        reload reads the values from disk."""
        return await to_thread_or_loop(
            "config directory read", self._reload_snapshot_blocking, path, self._value_file()
        )

    @staticmethod
    def _reload_snapshot_blocking(
        path: Path, value_file: Path | None = None
    ) -> ConfigSnapshot | None:
        from messagefoundry.config.snapshot import ConfigDirMissing, with_value_file

        if value_file is not None:
            # Vetted before anything is read, as the config directory is, with the links an open of
            # it follows (assert_trusted_start_paths): the bytes read here are the ones a reload
            # applies, in the config directory's environments/ folder too (vault BACKLOG #2596,
            # #6654 item 5).
            assert_trusted_start_paths(
                [value_file],
                lead="refusing to read environment values from",
                folders=[value_file.parent],
            )
        try:
            snapshot = read_trusted_snapshot(path, strict=True)
        except ConfigDirMissing:
            raise
        except OSError as exc:
            # The path can come from a client's config_dir, so it is scrubbed for CodeQL
            # py/log-injection as the reload refusal logs scrub theirs.
            log.warning(
                "config content digest failed for %s: %s. The reload's snapshot could not be "
                "read whole, so a released reload is refused. Any other reload reads the "
                "directory again and refuses any file the load reads that it cannot read, every "
                "*.py module and helper included; only the environments folder and its files "
                "are left out, and the environment value file is read from disk",
                scrub_log_argument(str(path)),
                safe_exc(exc),
            )
            return None
        if value_file is None or snapshot.covers_environment_file(value_file):
            return snapshot
        refusal: str | None = None
        try:
            return with_value_file(snapshot, value_file, strict=True)
        except (OSError, ValueError) as exc:
            # A fault, never absence, which with_value_file holds as no file. Refused rather than
            # read again from disk, where the same fault can read as no file and env() defaults
            # apply, under a digest of bytes from another read. ValueError: a name no snapshot
            # can hold.
            refusal = safe_exc(exc)
        raise WiringError(
            f"could not read the environment value file {value_file} into the reload's "
            f"snapshot, so the reload is refused and the live graph is unchanged: {refusal}"
        )

    async def _existing_reload_target(self, config_dir: str | Path | None) -> Path:
        """The directory a reload of ``config_dir`` loads: resolved and confined by
        :meth:`_resolve_reload_target`, and refused with :class:`ConfigDirMissing` (a
        ``FileNotFoundError``) when it is not a directory or no directory can have its name
        (``is_missing_directory``), or
        :class:`ConfigDirUnreadable` when resolving or listing it raises another ``OSError``.
        Off the event loop: the resolve opens the target and each parent, and a slow
        volume would otherwise stall every listener for as long as that takes (vault BACKLOG
        #2581). A default executor that refuses the hop runs it on a thread of its own, or on
        the loop when that thread's start raises a ``RuntimeError``, with a WARNING, rather than
        failing the reload (BACKLOG #5755, item 5); docs/SECURITY.md, at the refused-executor
        hop list, says what another fault starting the thread does."""
        return await to_thread_or_loop(
            "config reload target check", self._existing_reload_target_blocking, config_dir
        )

    def _existing_reload_target_blocking(self, config_dir: str | Path | None) -> Path:
        """:meth:`_existing_reload_target` on a worker thread, in one hop."""
        from messagefoundry.config.fingerprint import ConfigDirMissing, is_missing_directory

        try:
            path = self._resolve_reload_target(config_dir)
            # List it, not is_dir: is_dir answers False for a target it cannot stat, which would
            # report a parent the service account cannot traverse as a missing directory, and a
            # directory that can be stat'ed but not listed loads as an empty graph, because glob
            # swallows the listing error.
            with os.scandir(path):
                pass
        except OSError as exc:
            # Gone, not a directory, or a name or path the filesystem refuses, such as ``sub?`` on
            # Windows. The resolve's errors are judged by the same rule.
            missing = is_missing_directory(exc)
            if not missing:
                # Not a missing directory: a parent the service account cannot traverse, say, or a
                # directory it cannot list. Refused as its own case, so the routes and the
                # dual-control release audit it rather than answering a 500 with no row, or
                # invalid_config for an empty listing. The error can carry a client's config_dir,
                # so it is scrubbed for py/log-injection.
                log.warning(
                    "config reload target could not be resolved or listed: %s",
                    scrub_log_argument(safe_exc(exc)),
                )
                raise ConfigDirUnreadable() from exc
        else:
            missing = False
        if missing:
            # Outside the handler, so the error it replaces does not ride __context__. Its own
            # type, so the routes map only this to not_found. A plain FileNotFoundError, such as
            # one a runner start raises, is audited as reason reload_fault, as every other reload
            # fault is (BACKLOG #3157).
            raise ConfigDirMissing(f"config directory not found: {config_dir}")
        return path

    async def capture_start_provenance(self) -> str | None:
        """Take the provenance baseline for the graph a start loaded from :attr:`config_dir`.

        The start's first load is the lifespan's, not :meth:`reload_detail`, so without this call
        :attr:`loaded_config_fingerprint` stayed ``None`` until the first reload and ``GET
        /config/provenance`` could not see drift after a plain start (vault BACKLOG #2597). The
        digest is of the snapshot that load ran, as a reload's is, so an edit or a file lock after
        the load's read cannot reach it (vault BACKLOG #2944, #3765). Off a snapshot, only a file
        the load does not read, in ``environments/``, can be left out of it, and it holds that
        folder as the load read it. Where the start's own value file sits in that folder and the
        load read it, the managed app's start parsed its values from those bytes
        (:meth:`apply_start_env_values`), so the digest names the value-file bytes the start
        applied; one the load could not read is left out, and the folder's other files are folded
        and not parsed. A value file anywhere but that folder is parsed as values from no start
        snapshot, even one inside the config directory under another ``[environments].dir``, so the
        digest does not name it as the values the start applied; at least one in ``codesets/`` can
        still be loaded and folded, as a code-set table. The directory is read for the advisory VCS
        head alone.

        A running graph that carries no snapshot gets none of that: the digest is of the directory
        as it is now, so any covered file can be left out and a later edit can reach it. A digest
        that cannot be taken leaves the baseline ``None`` and the start goes on. Returns the failure
        reason, or ``None`` when the digest was taken or there is no config dir."""
        if self.config_dir is None:
            return None
        rr = self._registry_runner
        snapshot = rr.registry.config_snapshot if rr is not None else None
        self.loaded_config_fingerprint, reason = await self.fingerprint_bundle(
            self.config_dir, snapshot
        )
        return reason

    async def apply_start_env_values(self, registry: Registry) -> None:
        """Parse the start's environment values from the snapshot its first load read, as
        :meth:`reload_detail` does for a reload (vault BACKLOG #2596, step 6).

        The engine read its values from disk when it was built, before any snapshot existed. A value
        file in the config directory's ``environments/`` folder is in the load's snapshot, which is
        what the start's ``config_loaded`` digest folds (:meth:`capture_start_provenance`), so those
        bytes replace that read: an edit between the build and the load is then both applied and
        named. A value file anywhere but that folder, one inside the config directory under another
        ``[environments].dir`` included, is parsed as values from no start snapshot, so the values
        read at the build stand; at least one in ``codesets/`` can still be loaded and folded, as a
        code-set table. So do they where the load's snapshot could not read the value file, as
        under an antivirus lock: the digest then leaves the file out, or the folder holding it, and
        names it as such. A no-op with no snapshot or no
        :class:`~messagefoundry.config.environments.SnapshotEnvValuesProvider`; another provider's
        values stay the build's, a limit docs/SECURITY.md records.

        The load read the folder before anything vetted it, so the provider vets the value file
        and its folder first, and the start then reads the file again and applies the snapshot's
        bytes only where that read, after the vet, holds the same bytes
        (:func:`_vetted_start_values`). The values the start applies are then a vetted file's
        bytes, as the build's vet-then-read gave them.

        The managed app's start calls it after the load and before :meth:`guard_registry`, so the
        guard, the preflight and the runner judge and run the values the digest names, and only
        before the graph is added: a runner holds its own values. Raises ``WiringError`` for at
        least a value file that cannot be parsed, one created, removed or edited since the load
        read it, and a vet of the file or its folder that refuses, the folder's even where the
        value file is absent, but not where the load could not read the value file or list its
        folder: the snapshot then leaves the value file out
        (:meth:`ConfigSnapshot.left_out_environment_file`), and the start returns before any vet."""
        if self._registry_runner is not None:
            raise RuntimeError("a start's environment values are applied before its graph runs")
        provider = self._env_values_provider
        snapshot = registry.config_snapshot
        if snapshot is None or not isinstance(provider, SnapshotEnvValuesProvider):
            return
        value_file = provider.value_file
        refusal: str | None = None
        try:
            if value_file is not None and await asyncio.to_thread(
                snapshot.left_out_environment_file, value_file
            ):
                # A path only, never a value.
                log.warning(
                    "environment value file %s could not be read into the start's config "
                    "snapshot; the start applies the values read when the engine was built",
                    scrub_log_argument(str(value_file)),
                )
                return
            # None for a value file outside the snapshot, as in the default layout.
            read = await asyncio.to_thread(_vetted_start_values, provider, snapshot)
            if read is not None:
                self._env_values = dict(read)
        except WiringError:
            raise
        except _VALUE_READ_ERRORS as exc:
            refusal = safe_exc(exc)
        if refusal is not None:
            # After the handler, so the caught error rides neither __cause__ nor __context__: a
            # TOMLDecodeError keeps the whole value file on .doc (BACKLOG #2307).
            raise WiringError(
                f"could not read this environment's values from the start's config snapshot: {refusal}"
            )

    def guard_registry(
        self, registry: Registry, env_values: Mapping[str, Any] | None = None
    ) -> None:
        """Run the engine's registry guard over ``registry``; raises ``WiringError`` to refuse it.

        ``env_values`` defaults to the engine's own; :meth:`reload_detail` passes the values it has
        read but not yet applied, as it does to :meth:`preflight_registry`. The guard reads them
        through :func:`~messagefoundry.config.wiring.guarded_env_values`, so a guard that resolves
        an ``env()`` setting judges the values this graph will run with.

        A no-op when no guard was configured. Public because the managed app calls it on the first
        load, which reaches ``add_registry`` directly rather than through :meth:`reload_detail`."""
        if self._registry_guard is not None:
            values = self._env_values if env_values is None else env_values
            with guarding_with_env_values(values):
                self._registry_guard(registry)

    async def preflight_registry(
        self, registry: Registry, env_values: Mapping[str, Any] | None = None
    ) -> None:
        """Run the engine's registry preflight over ``registry``; raises ``WiringError`` to refuse it.

        ``env_values`` defaults to the engine's own; :meth:`reload_detail` passes the values it has
        read but not yet applied. A no-op when none was configured. Public for the same reason as
        :meth:`guard_registry`: the managed app's first load reaches ``add_registry`` directly."""
        if self._registry_preflight is not None:
            values = self._env_values if env_values is None else env_values
            await self._registry_preflight(registry, values)

    async def preflight_settings(self) -> tuple[str, ...]:
        """Run the engine's settings preflight; raises ``WiringError`` to refuse. Returns the
        settings whose changed anchor takes a restart, which :attr:`ReloadOutcome.restart_required`
        carries (BACKLOG #3015). A no-op returning ``()`` when none was configured.
        :meth:`reload_detail` runs it on every real reload, and a DR activation runs it before it
        re-applies the running graph and ignores the return (BACKLOG #2034, vault BACKLOG #3067)."""
        if self._settings_preflight is None:
            return ()
        return await self._settings_preflight()

    async def reload(
        self,
        config_dir: str | Path | None = None,
        *,
        dry_run: bool = False,
        propagate: bool = False,
    ) -> Registry:
        """The graph now live -- or, for a dry run, the graph that *would* go live.

        A thin projection of :meth:`reload_detail` for callers that only need the Registry. It
        DISCARDS the partial-outcome report, so a clean apply and an apply whose follow-on step
        failed both come back as a plain return here. A caller that has to tell those apart --
        anything that reports the result to an operator -- calls :meth:`reload_detail` instead."""
        outcome = await self.reload_detail(config_dir, dry_run=dry_run, propagate=propagate)
        return outcome.registry

    async def reload_detail(
        self,
        config_dir: str | Path | None = None,
        *,
        dry_run: bool = False,
        propagate: bool = False,
        approval: ApprovedConfig | None = None,
    ) -> ReloadOutcome:
        """Load the code-first graph from ``config_dir`` and apply it to the running engine.

        Returns a :class:`ReloadOutcome` saying what actually happened: whether the graph swapped,
        and which follow-on steps did not complete. Read that class for the three situations a
        caller must tell apart; the short version is that a raise means nothing was applied and a
        return with a non-empty ``failures`` means the new graph IS live.

        ``config_dir`` defaults to the server's startup ``--config`` dir. Any explicit value must
        resolve **within** an allowed reload root (the startup dir + ``config_reload_roots``);
        otherwise :class:`ConfigReloadDenied` is raised — the loader executes Python, so an
        arbitrary client path must never be honoured. The resolved directory is recorded on
        :attr:`last_reload_dir` only once a non-dry-run reload has swapped the graph; every outcome
        also carries it as :attr:`ReloadOutcome.directory`.

        Validates first (a bad config raises before anything is swapped, so the running graph is
        left untouched), then atomically swaps via the runner's quiesce-and-swap reload. If the
        engine was started without a graph, this loads and starts one.

        Everything that CAN be done before the swap is done before the swap, because a step that
        raises there fails honestly: nothing was applied. Only two steps cannot move -- reference-set
        reconciliation reads its specs off the LIVE registry, and the cluster version bump announces
        a config this node has already taken -- so those two run after the swap and report as
        ``failures`` rather than as a failed reload. The swap itself reports one more,
        ``outbound_close``: an outbound connector it replaced and could not close.

        ``dry_run`` performs the full validation **against this instance's environment** — it loads
        the graph and build-checks every connector, which resolves the graph's ``env()`` references
        against *this* engine's values, so a key the target environment doesn't define fails here —
        then returns **without swapping** the live graph. This is the promote pre-flight: it answers
        "will this graph go live cleanly on THIS environment?" without touching running traffic.

        ``propagate`` (Track B Step 6): on a SUCCESSFUL non-dry-run apply in a clustered deployment,
        bump the shared ``cluster_config`` version token so every OTHER node's convergence loop reloads
        its own (identically-deployed) config dir. The OPERATOR-initiated path (``/config/reload``)
        passes ``propagate=True``; the per-node convergence reload passes ``False`` (convergence, not
        initiation — bumping there would make nodes chase each other). A dry_run never bumps, and
        single-node (``is_clustered()`` False) never bumps. The initiator advances its OWN applied
        version right after bumping, so its convergence loop sees no change and does not re-reload.

        **The directory is read once** (vault BACKLOG #2596, step 1): :meth:`_reload_snapshot`
        reads it, after the load's trust check, into a snapshot; ``load_config`` compiles and
        parses those bytes and nothing else, so no ``__pycache__`` file runs; and the audit digest
        is the digest of the same snapshot. An edit on disk after that read changes nothing this
        reload runs or records.

        ``approval`` binds the reload to the digest a dual-control approval named (vault BACKLOG
        #2596, step 3; :meth:`reload_target_approval` took it at request time). The snapshot's digest
        is checked against it before ``load_config`` runs any config module, and the load then runs
        that snapshot, so the bytes checked are the bytes that run. A miss raises
        :class:`ConfigDigestMismatch`, or :class:`ConfigDigestUnavailable` when a file or folder
        cannot be read, with nothing swapped; a directory gone since the resolve gives
        :class:`ConfigDirMissing`. ``None`` binds nothing: an ungated reload, a convergence reload
        and a dry run pass none. The digest covers what :mod:`messagefoundry.config.fingerprint`
        hashes and no more, and the value file outside the config directory is checked against the
        approval's keyed binding instead (:func:`_require_approved`). A
        :class:`~messagefoundry.config.environments.SnapshotEnvValuesProvider` reads its value file
        from the snapshot too, in the snapshot's ``environments/`` folder or wherever
        ``[environments].base_dir`` puts it (:meth:`_reload_snapshot`); after
        any other read of the values from disk, a released reload takes the digest again and
        refuses a change the same way.

        Raises ``ConfigReloadDenied`` (path outside the allowed roots), ``ConfigDirMissing``
        (missing dir; a ``FileNotFoundError`` subclass, which the callers map to not_found),
        ``ConfigDirUnreadable`` (a dir that cannot be resolved),
        ``ConfigDigestMismatch`` (not the approved bytes), ``ConfigDigestUnavailable``
        (no digest to check) or ``WiringError`` (invalid / empty config / unresolved env value / a
        config directory or environment value file this reload could not read), or the runner's
        ``RunnerLeaseLostError`` (a cluster node that lost its lease while its graph runs, BACKLOG
        #5906; an ungated non-dry-run reload refuses it right after the target check, before the
        preflights and the load) — the caller maps these to HTTP errors.
        Every one of them is raised BEFORE the swap, so a raise from this method always means the
        live graph is the one that was already running. A reload applies the environment values it
        re-read only with the swap, a refused or rolled-back swap puts the old ones back, and a dry
        run never applies them, so a raise of one of these leaves the running values as they were.
        Any other ``Exception`` is not a refusal. It is a fault inside the reload, at least a bare
        ``FileNotFoundError`` or a ``PermissionError`` from a first load's runner start or from the
        swap. One from the swap is raised after its rollback, and one from a step after the swap
        committed leaves the new graph live. The API reload routes audit such a fault with reason
        ``reload_fault`` and answer a generic error (BACKLOG #3157). A cancellation is not one of the refusals either,
        and is never audited as a fault: one that lands after the swap committed keeps the new
        values, and so does one during a first load's runner start.
        """
        failures: list[ReloadStepFailure] = []
        restart_required: tuple[str, ...] = ()
        if not dry_run and approval is None and self._lease_lost():
            # BACKLOG #5906: the runner would refuse this reload once it holds its lock. Refused
            # here, before the settings preflight reads the anchors and the load runs the config
            # modules, for the inline route; convergence refuses before it calls this method, and
            # this read backs that one. The target check still runs first, so
            # a directory outside the reload roots is still refused and audited as denied. A dry
            # run swaps nothing, so it still runs. A released reload is left to the gate's
            # before-claim check and the runner's, so its refusal still follows its digest check.
            await self._existing_reload_target(config_dir)
            raise RunnerLeaseLostError.for_reload()
        try:
            if not dry_run:
                # First, so every reload route refuses a bad settings anchor at the point the
                # reload route used to, before anything is read or swapped (BACKLOG #2034).
                restart_required = await self.preflight_settings()
            path = await self._existing_reload_target(config_dir)
            # The one read of the directory this reload runs (vault BACKLOG #2596): load_config
            # compiles and parses these bytes and nothing else, the audit digest is theirs, and an
            # approval is checked against them before any of them runs. None when a file cannot be
            # read, which is logged; an ungated reload then lets load_config read and refuse it.
            snapshot = await self._reload_snapshot(path)
        except WiringError as exc:
            if approval is None:
                raise
            # A released reload refused before its digest check: marked, so its audit row can say
            # the check was not reached rather than read as a refusal of the approved bytes. The
            # cause is kept, so a trust-anchor or store refusal is audited as it was.
            raise ConfigRefusedBeforeApprovalCheck(exc, approval.fingerprint).with_traceback(
                exc.__traceback__
            ) from exc.__cause__
        if approval is not None:
            # Before load_config, which runs every config module's top-level code, so bytes
            # changed since the request are refused before they run. An edit after this read
            # changes nothing: the load runs this snapshot.
            await to_thread_or_loop(
                "config approval check", _require_approved, snapshot, approval, self.store.cipher()
            )
        # The values this reload resolves env() against. A real reload applies them only at the
        # swap, so a refusal leaves the running graph's values as they were (vault BACKLOG #2596).
        env_values = self._env_values
        # Re-gather this environment's values so a reload/promote picks up edited environments/<env>.toml
        # (or MEFOR_VALUE_* changes) without a restart — otherwise the WiringError telling the operator
        # to add a missing value would never clear (review M-23).
        provider = self._env_values_provider
        if provider is not None:
            # Guard the provider. On the CLI path it is tomllib.load over environments/<env>.toml, and
            # for an embedder it is arbitrary caller code, so an unreadable value file raised straight
            # out of the reload: TOMLDecodeError is a ValueError, not a WiringError, so POST
            # /config/reload answered 500 with NO config_reload_failed audit row (BACKLOG #1652).
            # Re-raise as WiringError, which puts it in the same audited 422 arm as every other bad
            # config. This runs BEFORE the swap either way, so the live graph is untouched. The CLI
            # provider wraps its own read and names the value file; this covers an embedder-supplied
            # provider, and it covers every caller that reaches reload_detail (the route, the
            # dual-control release executor, the cluster convergence loop). A DR activation does not
            # reach it: it re-applies the running graph (vault BACKLOG #3067).
            refusal: str | None = None
            # Vault BACKLOG #2596: the approval covers environments/*.toml under the config
            # directory in its digest, and the provider's own value file wherever it is
            # (_value_file) in its keyed binding, so a SnapshotEnvValuesProvider is handed the
            # snapshot and parses the bytes the approval names. Where it cannot, and for any other
            # provider, the values are read from disk after the check, and a released reload
            # checks again.
            read: Mapping[str, Any] | None = None
            reads_snapshot = False
            try:
                # Off the event loop: the CLI provider reads the value file and, before that, its
                # owner and access list (vault BACKLOG #2626), like every other file the engine reads.
                # Into a local: the running values change only at the swap (vault BACKLOG #2596).
                if snapshot is not None and isinstance(provider, SnapshotEnvValuesProvider):
                    read = await asyncio.to_thread(provider.from_snapshot, snapshot)
                    if read is None and provider.value_file is not None:
                        # A path only, never a value. The engine reads the provider's value file
                        # into the snapshot, so this fires only where it could not. A WARNING: the
                        # release then rests on a second digest, which samples.
                        log.warning(
                            "environment value file %s is outside the config snapshot; the reload "
                            "reads it from disk",
                            scrub_log_argument(str(provider.value_file)),
                        )
                reads_snapshot = read is not None
                if read is None:  # no snapshot, or one that cannot vouch for the value file
                    read = await asyncio.to_thread(provider)
                env_values = dict(read)
            except WiringError:
                # Already a wiring failure that names its own source. Re-raise unwrapped rather than
                # nesting the same sentence twice.
                raise
            except _VALUE_READ_ERRORS as exc:
                # The tuple is specific rather than a blanket Exception (section 6), and each entry is
                # a MEASURED escape, not a guess. ValueError covers tomllib.TOMLDecodeError and
                # UnicodeDecodeError (the CLI shapes). RecursionError covers a deeply nested value
                # file -- measured on 3.14, `a = ` + 600 `[` makes tomllib recurse past the limit, and
                # RecursionError derives from RuntimeError, so without it the whole point of the guard
                # fails on real TOML input. TypeError is the embedder shape: dict(None) and dict(5)
                # raise TypeError while dict(["a"]) raises ValueError, so without it two adjacent
                # provider bugs get opposite handling, one audited at 422 and the other the unaudited
                # 500 that #1652 is about. Together these are every way READING A VALUE FILE fails. An
                # embedder provider that raises something else (KeyError, RuntimeError) is a bug in
                # the host application rather than a bad value file, and a 500 is the honest signal
                # for it -- widening to Exception would relabel the host's bug as the operator's
                # config being invalid.
                refusal = safe_exc(exc)
            if refusal is not None:
                # Raised AFTER the handler, so the caught error rides neither __cause__ nor
                # __context__ (BACKLOG #2307): a TOMLDecodeError keeps the whole value file on .doc,
                # credentials included. `from None` would still leave it on __context__.
                raise WiringError(
                    "could not re-read this environment's values for the reload, so the live graph "
                    f"is unchanged: {refusal}"
                )
            if approval is not None and not reads_snapshot:
                # A provider not handed the snapshot may have read a value file the digest covers
                # from disk after the check, so the release checks the directory again now, and
                # refuses an edit made in between rather than apply values nobody approved.
                await to_thread_or_loop(
                    "config approval check",
                    _require_approved,
                    await self._content_snapshot(path),
                    approval,
                    self.store.cipher(),
                )
        # Off the event loop: load_config executes user config modules (arbitrary, potentially
        # heavy imports), which would otherwise stall every listener mid-reload (review low-3).
        # WiringError on a bad config. With a snapshot, a released reload's load failure is a
        # failure of the approved bytes themselves, so it is a bad config and not an edit.
        # With no snapshot (one could not be read strictly), load_config reads its own and refuses
        # a file it needs but cannot read.
        registry = await asyncio.to_thread(load_config, path, snapshot=snapshot)
        fingerprint: dict[str, object] | None = None
        if not dry_run:
            # ADR 0041 D1 (config provenance, item C): fingerprint the bundle right after the load
            # and BEFORE the swap. The digest is a pure, offline fold over the directory's file
            # BYTES (config/fingerprint.py) and never reads the live graph, so taking it here is
            # meaning-preserving and keeps the window to the bytes load_config read small. A
            # failure the OSError guard never covered (an ImportError on the local import, say)
            # aborts the reload while the OLD graph is still live. The value is ASSIGNED only after
            # the swap. Still best-effort: an unreadable bundle leaves provenance unknown rather
            # than refusing an otherwise-applicable config, and is recorded as a step failure so the
            # caller is not told the reload was clean when GET /config/provenance reports nothing.
            # The digest of the snapshot the load ran (vault BACKLOG #2596), so a released
            # reload's row names the approved digest by construction, and the row names the bytes
            # that ran rather than a later read of the directory.
            fingerprint, fingerprint_failure = await self.fingerprint_bundle(
                path, registry.config_snapshot
            )
            if fingerprint_failure is not None:
                failures.append(ReloadStepFailure("config_fingerprint", fingerprint_failure))
        # Before the shard filter, so a guard judges the WHOLE graph: an engine-shard process then
        # reaches the same verdict as its siblings, over one shared config (BACKLOG #1182).
        self.guard_registry(registry, env_values)
        if self._registry_filter is not None:
            # Re-apply this process's shard filter so a reload keeps owning only its shard's inbounds
            # (outbound/routers/handlers stay shared). Pure + cheap (sharding.filter_registry_for_shard).
            registry = self._registry_filter(registry)
            self._refuse_shard_universe_change(registry)
            self._refuse_non_converging_engine_shards(registry)
        # KEPT, and NOT redundant with the load-time rule (BACKLOG #1648). `load_config` above now
        # refuses an empty graph inside `Registry.validate`, but that fires BEFORE
        # `self._registry_filter` — so on a `serve --shard X` process the filter can empty a graph the
        # load-time rule has already passed. The reachable shape is a config declaring inbounds on
        # other shards and no outbound at all (the filter keeps outbound connections, so it can only
        # empty a graph that had none). Deleting this copy would let such a reload swap in an empty
        # graph with no refusal; tests/test_config_reload_outcome.py pins that. Same predicate as the
        # load-time rule, deliberately — and READ FROM IT (`Registry.declares_no_connections`), so a
        # later widening cannot land in the loader and silently skip the one moment this copy covers.
        # The MESSAGE still differs on purpose: this site can name the directory, which the loader's
        # rule cannot.
        if registry.declares_no_connections:
            raise WiringError(
                f"config directory {config_dir!r} declares no connections — "
                "refusing to reload to an empty graph"
            )
        runner = self._registry_runner
        if not dry_run:
            # The graph this process will run, so after the shard filter. Before anything is swapped,
            # so a refusal leaves the live graph as it was (BACKLOG #1142, slice 3).
            await self.preflight_registry(registry, env_values)
        if dry_run:
            # Validate against THIS environment without swapping: build-check every connector (which
            # resolves env() refs against this instance's values and raises on a missing key or bad
            # spec), then discard. Reuse the live runner if present; else a throwaway one carrying the
            # same bind host + env values, so the check sees exactly what a real reload would.
            checker = runner or self._check_runner(registry)
            # The values it re-read are checked, never applied: a dry run changes nothing live.
            await checker.build_check_off_loop(registry, env_values)
            return ReloadOutcome(registry=registry, applied=False, directory=path)
        # Every check has passed, so the values go live with the graph, and a refused swap keeps
        # the old values with the old graph (vault BACKLOG #2596).
        first_load = False
        close_failures: tuple[tuple[str, str], ...] = ()
        # Taken by every applied reload, and held across a first load until its runner has
        # started or been cleared, so the runner read here is never one a first load is still
        # starting. A first load that held it before this reload may have installed the runner
        # this graph then applies to as a reload, so the shard set is checked against that one.
        async with self._first_load_lock:
            runner = self._registry_runner
            if runner is None:
                first_load = True
                runner = await self._first_load(registry, env_values)
            else:
                self._refuse_shard_universe_change(registry)
        if not first_load:
            try:
                # The runner swaps the values under its reload lock and restores them on a rollback.
                close_failures = await runner.reload(registry, env_values)
            finally:
                # Whatever the runner holds now, committed or rolled back, cancelled or not.
                self._env_values = runner.env_values
        # ---- THE NEW GRAPH IS LIVE FROM HERE (BACKLOG #1111, ASVS 2.3.3) --------------------------
        # Nothing below can put the old graph back: the runner owns the new registry and the old one
        # is gone, and the swap is not a store transaction that could roll back. So a failure below is
        # reported as a PARTIAL outcome, never as a failed reload. Telling the caller the reload
        # failed while the new graph serves traffic would be a false report, and reporting plain
        # success would hide a step an operator still has to finish by hand.
        # Provenance is now the NEW bundle's (the digest was taken above, before the swap), and so is
        # the directory it came from. Set together and only here (vault BACKLOG #2598).
        self.loaded_config_fingerprint = fingerprint
        self.last_reload_dir = path
        # A connector the swap replaced and could not close: the new one is live, so it is a step
        # an operator may still have to finish, not a failed reload (engine PR 2815).
        if close_failures:
            failures.append(_outbound_close_failure(close_failures))
        # The retention loop re-reads the live graph each interval. wake() ends its sleep only when
        # it is idle, so a window this reload set is enforced at once if the loop was idle, and
        # otherwise on its next scheduled pass (BACKLOG #6804). It only sets an event.
        if self._retention_runner is not None:
            self._retention_runner.wake()
        # Reference sets (ADR 0006): re-arm + materialize after the swap, so a reference set added by
        # this reload syncs immediately (resolves on the next message, not only after the refresh
        # interval) and a 0->N change actually starts the loop. Idempotent when nothing changed.
        # CANNOT move before the swap: the runner reads its specs off the committed graph
        # (see _make_reference_runner), so pre-swap it would materialize the OLD graph's sets and a
        # reload that ADDS a set would leave it unarmed.
        try:
            await self._reconcile_reference_sync(startup=False)
        except Exception as exc:
            # Broad on purpose: this reaches a reference source (network/DB) and the coordinator, so
            # the failure surface is open-ended. Logged and reported, never swallowed. Per-set source
            # failures are already isolated inside sync_all (last-good kept); what lands here is the
            # arm/converge machinery, which leaves the sets stale but the graph correct.
            log.warning("reference sync after reload failed for %s: %s", path, safe_exc(exc))
            failures.append(ReloadStepFailure("reference_sync", safe_exc(exc)))
        # Config-reload convergence (Track B Step 6): only the OPERATOR-initiated path propagates. Bump
        # the shared version so other nodes converge, and advance THIS node's applied version to the new
        # value so its own convergence loop sees no change (feedback-avoidance — the initiator does not
        # re-reload). A no-op on single-node (is_clustered() False). The per-node convergence reload
        # passes propagate=False and so never bumps (it would otherwise make nodes chase each other).
        # CANNOT move before the swap either: the bump TELLS every other node to converge, so bumping
        # first would announce a config this node had not applied, and a swap that then failed would
        # leave the cluster converging on a graph the initiator never took.
        config_version: int | None = None
        if propagate and self._coordinator.is_clustered():
            from messagefoundry.config.fingerprint import digest_coverage, shared_digest_text

            # The bump stores this node's digest with the new version, so a follower's
            # convergence row can name the operator's bytes beside its own (vault BACKLOG #3109).
            try:
                digest_text = shared_digest_text(fingerprint)
                unshared = digest_text is None and digest_coverage(fingerprint) is not None
            except Exception as exc:  # noqa: BLE001 - past the swap, an advisory fault fails no reload
                log.warning(
                    "cluster: this reload's digest could not be prepared to share (%s), so it is "
                    "shared as unknown",
                    type(exc).__name__,
                    exc_info=exc,
                )
                digest_text, unshared = None, False
            try:
                config_version = await self._coordinator.bump_config_version(digest=digest_text)
            except Exception as exc:
                # This node IS running the new graph; only the cluster-wide announcement is missing, so
                # the other nodes stay on the old config until the next bump or an operator reload
                # there. That is a partial apply across the cluster, not a failed one here.
                log.warning("cluster config-version bump after reload failed: %s", safe_exc(exc))
                failures.append(ReloadStepFailure("cluster_propagate", safe_exc(exc)))
            else:
                self._applied_config_version = config_version
                if unshared:
                    # Said here, since a follower reads the NULL as "the initiator took none".
                    log.warning(
                        "cluster: this reload's digest is not in a shape another node can "
                        "compare, or is too long to share, so the version bump stored it as unknown"
                    )
        if failures:
            log.warning(
                "config reload APPLIED with %d incomplete follow-on step(s): %s",
                len(failures),
                ", ".join(f.step for f in failures),
            )
        return ReloadOutcome(
            registry=registry,
            applied=True,
            directory=path,
            failures=tuple(failures),
            fingerprint=fingerprint,
            config_version=config_version,
            restart_required=restart_required,
            # The values this reload applied, not copied again. On a first load, or with no
            # provider, this is the engine's own dict, which nothing changes in place: a reload
            # rebinds it.
            env_values=env_values,
        )

    def _resolve_reload_target(self, config_dir: str | Path | None) -> Path:
        """Resolve the reload target and enforce the allow-list (see :class:`ConfigReloadDenied`).

        :func:`~messagefoundry.pipeline.path_confine.confine` judges the text of ``config_dir``
        first, with no filesystem call on it, then resolves. One error for either refusal."""
        if config_dir is None:
            if self.config_dir is None:
                raise WiringError("no config directory configured; pass one to reload")
            return self.config_dir
        if not self._reload_roots:
            return Path(config_dir).resolve()
        path = confine(
            config_dir,
            lexical=self._reload_roots_lexical,
            resolved=self._reload_roots,
            what="/config/reload path",
        )
        if path is None:
            # Don't echo the rejected path back to the client (info disclosure); confine logged it.
            raise ConfigReloadDenied("config directory is not an allowed reload root")
        return path

    # The operator mutations below take a REQUIRED ``audit``: the operator's audit row commits in the
    # mutation's own transaction, so a crash cannot keep the change and lose who made it (BACKLOG
    # #2624). Required, so a caller of these wrappers must say what it records. Purge has no wrapper:
    # the API calls ``store.cancel_queued`` directly, where ``audit`` is required too (vault BACKLOG
    # #3217).
    async def replay(self, message_id: str, *, audit: OperatorAudit[int]) -> int:
        """Re-queue every delivery for a message and wake the delivery workers."""
        requeued = await self.store.replay(message_id, audit=audit)
        if self._registry_runner is not None and self._registry_runner.running:
            self._registry_runner.notify_work()
        return requeued

    async def prior_resend(
        self, idempotency_key: str, *, message_id: str, to: str | None
    ) -> ResendKeyRecord | None:
        """The record of an already-run request this key repeats, or ``None``.

        A repeat is the SAME request under the same key: a resend of ``message_id`` to the outbound
        ``to``, or, with ``to=None``, an edit-and-resubmit re-ingress of ``message_id``. An unused key
        and a key used for a different request (the store's 409 conflict) both answer ``None``, so
        a caller treats them as a new request. Read-only, and it queues nothing: the web console
        asks it before it demands a step-up proof, so a double-submit answers "already resent"
        instead of sending the operator to re-authenticate (vault BACKLOG #2625)."""
        record = await self.store.get_resend_record(idempotency_key)
        if record is None or record.message_id != message_id:
            return None
        if to is None:
            return record if record.to_destination.startswith(REINGRESS_TARGET_PREFIX) else None
        return record if record.to_destination == to else None

    async def resend(
        self,
        message_id: str,
        *,
        to: str,
        idempotency_key: str,
        source: str | None = None,
        audit: OperatorAudit[ResendOutcome],
    ) -> ResendOutcome:
        """Resend a message's stored transformed body to an ALTERNATE outbound ``to`` (ADR 0090), then
        wake the alternate lane's delivery worker. The store performs the FIFO-safe, idempotent insert
        (:meth:`QueueStore.resend_to`); this only adds the ``notify_work`` wake so the new tail row is
        picked up promptly. Target validation (registered/owned/running) + RBAC are the API's job."""
        outcome = await self.store.resend_to(
            message_id=message_id, to=to, idempotency_key=idempotency_key, from_=source, audit=audit
        )
        if (
            outcome.status == "resent"
            and self._registry_runner is not None
            and self._registry_runner.running
        ):
            self._registry_runner.notify_work()
        return outcome

    async def edit_resend_reroute(
        self,
        message_id: str,
        *,
        raw: str,
        idempotency_key: str,
        audit: OperatorAudit[ReingressOutcome],
        actor: str,
    ) -> ReingressOutcome:
        """Edit-and-resubmit RE-ROUTE (ADR 0090 §9, BACKLOG #153): re-ingress an EDITED body as a fresh
        correlated ``RECEIVED`` message on the ORIGIN's channel, then wake the workers so the router
        drains the new ingress row promptly. The store (:meth:`QueueStore.reingress`) does the idempotent,
        original-immutable, correlated insert; RBAC + step-up are the API's job, and so are the origin
        inbound's ingress guards (BACKLOG #1911). The original message row is never written. ``actor``
        is the operator, recorded as the child's ``origin_actor`` (vault BACKLOG #2615)."""
        outcome = await self.store.reingress(
            origin_message_id=message_id,
            raw=raw,
            idempotency_key=idempotency_key,
            audit=audit,
            actor=actor,
        )
        if (
            outcome.status == "resubmitted"
            and self._registry_runner is not None
            and self._registry_runner.running
        ):
            self._registry_runner.notify_work()
        return outcome

    async def inject_message(
        self,
        *,
        channel_id: str,
        raw: str,
        source_type: str = "upload",
        metadata: str | None = None,
        audit: InjectAudit,
        actor: str,
    ) -> str:
        """Inject a fresh ``RECEIVED`` message onto ``channel_id``'s **ingress** stage — the DISTINCT
        inject path for the offline uploaded-logs resend (BACKLOG #125, ADR 0134). It reuses the exact
        primitive the live listener uses (:meth:`QueueStore.enqueue_ingress`), so the injected message
        flows the normal router→transform→outbound pipeline as a genuine receipt (count-and-log intact).

        This is deliberately **not** :meth:`edit_resend_reroute`/``reingress``: that presupposes an
        origin ``messages`` row (for its channel + correlation), which an uploaded, never-ingested file
        has none of. ``enqueue_ingress`` takes the target inbound channel **directly**. Target
        validation (registered/running), RBAC and the target inbound's ingress guards (BACKLOG
        #1911) are the API's job. The API also builds the ``audit`` row that commits with the message
        (BACKLOG #2624). It is an :data:`~messagefoundry.store.store.InjectAudit`, which always
        builds a row, as the store requires of an inject (BACKLOG #6589). Returns the new message
        id. The message's origin is ``operator_upload`` with ``actor`` as its acting user (vault
        BACKLOG #2615). The row records the control id, type and summary, less any value over the
        bounds of :meth:`RegistryRunner.ingress_fields_for`, which apply the narrowest backend's
        column widths on every backend (BACKLOG #5707). With no runner they stay ``None``."""
        runner = self._registry_runner
        control_id, message_type, summary = (
            (None, None, None)
            if runner is None
            else await runner.ingress_fields_for(channel_id, raw)
        )
        mid = await self.store.enqueue_ingress(
            channel_id=channel_id,
            raw=raw,
            control_id=control_id,
            message_type=message_type,
            summary=summary,
            source_type=source_type,
            metadata=metadata,
            audit=audit,
            origin=MessageOrigin.OPERATOR_UPLOAD,
            origin_actor=actor,
        )
        if self._registry_runner is not None and self._registry_runner.running:
            self._registry_runner.notify_work()
        return mid

    async def edit_resend_direct(
        self,
        message_id: str,
        *,
        to: str,
        raw: str,
        idempotency_key: str,
        audit: OperatorAudit[ResendOutcome],
        actor: str,
    ) -> ResendOutcome:
        """Edit-and-resubmit DIRECT power-path (ADR 0090 §9, BACKLOG #153): deliver an EDITED body
        straight to a chosen alternate outbound ``to`` (reusing #123's :meth:`QueueStore.resend_to` with
        a ``body_override``), then wake the alternate lane. Target validation + RBAC are the API's job,
        and so are the engine-wide ingress guards (BACKLOG #1911); the origin row is only read, never
        written."""
        outcome = await self.store.resend_to(
            message_id=message_id,
            to=to,
            idempotency_key=idempotency_key,
            body_override=raw,
            audit=audit,
            actor=actor,
        )
        if (
            outcome.status == "resent"
            and self._registry_runner is not None
            and self._registry_runner.running
        ):
            self._registry_runner.notify_work()
        return outcome

    async def replay_dead(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        audit: OperatorAudit[int],
    ) -> int:
        """Re-queue dead-lettered deliveries (optionally scoped) and wake the delivery workers."""
        requeued = await self.store.replay_dead(
            channel_id=channel_id, destination_name=destination_name, audit=audit
        )
        if requeued and self._registry_runner is not None and self._registry_runner.running:
            self._registry_runner.notify_work()
        return requeued

    # --- connections-dashboard stats (in-memory reset baselines) -------------

    async def connection_metrics_view(
        self, *, now: float | None = None, rate_window: float = 60.0
    ) -> ConnectionMetrics:
        """Per-connection metrics for the dashboard with operator stats-resets applied. The cumulative
        counters (inbound read/errored, outbound written/dead) have their reset baseline subtracted
        (clamped at ``>= 0``); live gauges (queue depth, ages, last-seen) pass through untouched. With
        no resets active this returns the store metrics verbatim, so the dashboard is byte-identical to
        before this feature."""
        metrics = await self.store.connection_metrics(
            since=self.started_at, now=now, rate_window=rate_window
        )
        if not self._inbound_stat_offsets and not self._outbound_stat_offsets:
            return metrics  # fast path: nothing reset
        inbound = {cid: self._apply_inbound_offset(cid, m) for cid, m in metrics.inbound.items()}
        destinations = {
            key: self._apply_outbound_offset(key, m) for key, m in metrics.destinations.items()
        }
        return ConnectionMetrics(inbound=inbound, destinations=destinations)

    def _apply_inbound_offset(self, channel_id: str, m: InboundMetrics) -> InboundMetrics:
        off = self._inbound_stat_offsets.get(channel_id)
        if off is None:
            return m
        read0, errored0 = off
        return replace(m, read=max(0, m.read - read0), errored=max(0, m.errored - errored0))

    def _apply_outbound_offset(
        self, key: tuple[str, str], m: DestinationMetrics
    ) -> DestinationMetrics:
        off = self._outbound_stat_offsets.get(key)
        if off is None:
            return m
        written0, dead0 = off
        return replace(m, written=max(0, m.written - written0), dead=max(0, m.dead - dead0))

    async def reset_stats(
        self,
        *,
        all_connections: bool = False,
        inbound: Sequence[str] = (),
        outbound: Sequence[tuple[str, str]] = (),
        now: float | None = None,
    ) -> int:
        """Move the connections-dashboard "count from" mark to now for the targeted connections so the
        visible cumulative counters (inbound read/errored, outbound written/dead) zero out. Implemented
        as an in-memory snapshot of the current counts — message rows are never touched, and the
        Prometheus ``/metrics`` counters (which must stay monotonic) are untouched too. ``all_connections``
        resets every connection that has carried traffic. Returns the number of endpoints reset.

        A connection with no traffic yet snapshots to ``(0, 0)``, which is correct: everything it sees
        from here on arrives after the reset. Re-resetting overwrites the snapshot with the live counts,
        so it re-zeroes."""
        # Snapshot the RAW store counts (no offsets) so a re-reset captures the live cumulative value.
        metrics = await self.store.connection_metrics(since=self.started_at, now=now)
        count = 0
        if all_connections:
            for cid, m in metrics.inbound.items():
                self._inbound_stat_offsets[cid] = (m.read, m.errored)
                count += 1
            for key, dm in metrics.destinations.items():
                self._outbound_stat_offsets[key] = (dm.written, dm.dead)
                count += 1
            return count
        for cid in inbound:
            im = metrics.inbound.get(cid)
            self._inbound_stat_offsets[cid] = (im.read, im.errored) if im is not None else (0, 0)
            count += 1
        for key in outbound:
            dmet = metrics.destinations.get(key)
            self._outbound_stat_offsets[key] = (
                (dmet.written, dmet.dead) if dmet is not None else (0, 0)
            )
            count += 1
        return count

    async def stop(self, *, budget_seconds: float | None = None) -> None:
        """Stop the retention task + the wired graph, then close the store.

        ``budget_seconds`` is the time the managed API lifespan hands this stop, a share of NSSM's
        graceful-stop window (BACKLOG #3191). It bounds the waits :class:`_StopBudget` names and no
        others. With none, every wait keeps its fixed bound.

        A tight budget can cut those waits to :data:`_STOP_WAIT_FLOOR_SECONDS` and lose the work
        they wait for (the owner ruled on 2026-11-22 that the budget wins).
        docs/SERVICE.md, *Start / stop / status*, says what each cut loses.

        Each step runs under :class:`_StopSteps`, and so do the alert sink's drain lookup and the
        coordinator's demote-hook check, which run that object's own code. So a step that raises
        or is cancelled does not skip the next step, and what the steps raised is raised once the
        close has run, with at least these exceptions, each of which raises before the close:

        - where there is a registry runner, a cancel of this stop that a step before the graph
          stop let out, other than the retention runner's stop; one requested before this stop
          was called whose first step is such a step, whether that step would let it out or
          swallow it (delivered early, it does not cut that step's own wait), or that reaches the
          graph stop with no step before it; and a SystemExit, KeyboardInterrupt or other
          BaseException that is not an Exception, from any step before the graph stop. This stop
          raises it where the graph stop would begin, without beginning it or waiting on it, and
          leaves the store open, as such a cancel or exit that escaped an early step did before
          BACKLOG #8190. The steps before that point still run;
        - the registry runner's stop failing or being cancelled, which may leave the graph live;
        - the stop coroutine being closed mid-step.

        A cancel a step swallowed, a cancel in the retention runner's stop, and one requested
        before this stop whose first step is that stop are held: the graph stop and the close
        run, so a wedged inbound then holds this stop, and the cancel is raised after the close.
        Before BACKLOG #8190 the retention runner's cancel was held the same way, and a cancel
        an early step swallowed was lost once the graph stop and the close had run.

        A cancel requested before this stop is called and not yet delivered is a cancel of it, as
        one requested during it is, even when a step would swallow it; one the caller already took
        is not.

        Last, once the store's close has run or raised, this engine's lease on the Transit pools
        is released, once (BACKLOG #3929). A stop that ends before it reaches the close, for any
        of the reasons above, keeps the lease, since the store and the graph may still be using
        the pools; a later stop that reaches the close releases it. It waits for the pools'
        running calls only when the steps ended or raised an ordinary error; a cancel,
        KeyboardInterrupt or SystemExit gets no wait."""
        budget = _StopBudget(budget_seconds)
        waits = False
        try:
            await self._stop_steps(budget)
            waits = True
        except Exception:
            waits = True
            raise
        finally:
            if self._store_close_reached:
                drain = budget.wait(_TRANSIT_POOL_DRAIN_SECONDS, kept=0.0) if waits else 0.0
                await self.release_transit_pools(drain)

    async def release_transit_pools(self, timeout: float) -> None:
        """Release this engine's lease on the Transit pools, once; later calls do nothing. Where it
        was the last lease, the pools are shut down and their running calls waited for up to
        ``timeout`` seconds, after which they are left to finish (BACKLOG #3929). The failed-start
        unwind, which never stops the engine, calls this too."""
        try:
            drained = await self._transit_pool_lease.release(timeout)
        except RuntimeError:  # a join thread that could not start; logged, the stop goes on
            log.exception("the Transit call pools did not shut down cleanly")
            return
        if not drained and timeout > 0:
            log.warning(
                "Transit calls were still running when the engine stopped; the process exit "
                "waits for them to finish"
            )

    async def _stop_steps(self, budget: _StopBudget) -> None:
        """:meth:`stop`'s steps, up to and including the store's close."""
        log.info("engine stopping")
        self._stopping = True
        # Kept back, at each budgeted wait, for the waits after it and the store's close: each
        # later budgeted wait its share, the watch's cancel wait its floor, and the config-write
        # drain the bound it will use, or nothing when the gate is closed and no write runs.
        if self._config_writes_closed and not self._config_writes:
            config_kept = 0.0
        elif self._config_writes_closed:
            config_kept = _CONFIG_WRITE_LATE_DRAIN_SECONDS
        else:
            config_kept = _CONFIG_WRITE_DRAIN_SECONDS
        alert_kept = _STOP_CLOSE_ALLOWANCE_SECONDS
        watch_kept = alert_kept + _STOP_WAIT_SHARE_SECONDS + config_kept
        crl_kept = watch_kept + _STOP_WAIT_SHARE_SECONDS + STOP_FLOOR_SECONDS
        retention_kept = crl_kept + _STOP_WAIT_SHARE_SECONDS
        # Every step below runs under its own guard (BACKLOG #8190); Engine.stop's docstring says
        # what the guard holds and the cases that end the stop before the store's close.
        steps = _StopSteps()
        # Quiesce the active-passive graph supervisor FIRST (Workstream A1) so it can't reconcile (and
        # re-start the graph) while we tear down. A no-op single-node (never spawned). Cooperative: set
        # the stop event and let any in-flight reconcile finish under the lock (so we never abandon a
        # half-started graph), falling back to cancel only if a reconcile hangs past the timeout. The
        # stop budget does not shorten that timeout (BACKLOG #3191). The graph itself is then stopped
        # by the registry_runner.stop() below, as before.
        supervisor = self._graph_supervisor
        if supervisor is not None:
            self._graph_stop.set()
            # Paired with _graph_stop: the loop now waits on _graph_wake, so without this the
            # supervisor would sit out its poll interval and be CANCELLED by the wait_for below
            # rather than exiting cooperatively.
            self._graph_wake.set()
            self._graph_supervisor = None
        # After the supervisor is told to stop, so the loop turn this may take cannot let it
        # begin a reconcile.
        await steps.take_a_pending_cancel()
        if supervisor is not None:
            with steps.step("graph supervisor"):
                try:
                    await asyncio.wait_for(supervisor, timeout=_GRAPH_SUPERVISOR_STOP_SECONDS)
                except TimeoutError:
                    # wait_for already cancelled the task on timeout; absorb its cancellation.
                    await asyncio.gather(supervisor, return_exceptions=True)
        if self._retention_runner is not None:
            retention = self._retention_runner
            # BACKLOG #6526: the retention stop passes a cancel of this stop on once its own
            # bounded wait ends; the guard holds it until the store has closed, and the graph
            # stop still runs, as before BACKLOG #8190.
            with steps.step("retention runner", leaves_on_cancel=False):
                await retention.stop(
                    timeout=budget.wait(retention.stop_timeout_seconds, kept=retention_kept)
                )
        if self._backup_runner is not None:
            with steps.step("backup runner"):
                await self._backup_runner.stop()
        if self._cert_expiry_runner is not None:
            with steps.step("certificate expiry runner"):
                await self._cert_expiry_runner.stop()
        if self._crl_reload_runner is not None:
            crl = self._crl_reload_runner
            with steps.step("CRL reload runner"):
                await crl.stop(timeout=budget.wait(crl.stop_timeout_seconds, kept=crl_kept))
                self._crl_reload_runner = None
        if self._log_forward_watch is not None:
            with steps.step("log forwarding watch"):
                await self._log_forward_watch.stop()
                self._log_forward_watch = None
        if self._secret_rotation_runner is not None:
            with steps.step("secret rotation runner"):
                await self._secret_rotation_runner.stop()
        if self._update_check_runner is not None:
            with steps.step("update check runner"):
                await self._update_check_runner.stop()
        # Stop the leader sweep before deregistering membership (it consults the coordinator's gate, so
        # it must quiesce while the coordinator is still up). A no-op when single-node (never spawned).
        if self._leader_maintenance is not None:
            with steps.step("leader maintenance"):
                await self._leader_maintenance.stop()
        # Stop the config-convergence loop before the coordinator (it polls the coordinator's cached
        # version). A no-op when single-node (never spawned).
        if self._config_convergence is not None:
            with steps.step("config convergence"):
                await self._config_convergence.stop()
        # Stop the transform-state convergence loop before the coordinator/pool tear down (it polls the
        # store). A no-op when single-node (never spawned). (Track B Step 6b.)
        if self._state_convergence is not None:
            with steps.step("state convergence"):
                await self._state_convergence.stop()
                self._state_convergence = None
        if self._reference_runner is not None:
            with steps.step("reference sync runner"):
                await self._reference_runner.stop()
        held_out, self._held_out_runners = self._held_out_runners, []
        for prior in held_out:
            # A failed first load's held-out source (BACKLOG #4684): retry its stop. A failure is
            # logged, not raised, so it does not keep the live graph below from stopping.
            try:
                await prior.stop()
            except Exception as exc:
                log.warning("a held-out inbound stop failed again at shutdown: %s", safe_exc(exc))
        if self._registry_runner is not None:
            # Ends the stop here, before the graph stop, in the cases _StopSteps names, so a
            # wedged inbound cannot hold it; the store is left open.
            steps.leave_before_graph_stop()
            # A barrier: a stop that fails or is cancelled raises before the graph's workers are
            # cancelled, so its listener may still be live. Nothing below may run then: not the
            # gate's release, the GCM settle or the coordinator's deregistration, and not the
            # store's close (ADR 0157 Amendment B).
            with steps.step("registry runner", barrier=True):
                await self._registry_runner.stop()
        # After the graph, so the listeners are already closed when the monitor opens the gate on its
        # way out; stopping it first would let a paused listener read again during shutdown. The
        # monitor passes a cancel of this stop on once its gate is open (BACKLOG #3269).
        if self._intake_monitor is not None:
            monitor, self._intake_monitor = self._intake_monitor, None
            with steps.step("intake monitor"):
                await monitor.stop()
        # Vault BACKLOG #2613: after the graph, so a clear raised here does not say a graph that is
        # still serving has gone, and ahead of the alert-state drain, which gives its write a chance.
        if self.on_graph_stopped is not None:
            with steps.step("graph-stopped callback"):
                try:
                    self.on_graph_stopped()
                except Exception as exc:  # noqa: BLE001 - a stop must go on to close the store
                    log.warning("a graph-stopped callback failed: %s", type(exc).__name__)
        # Vault BACKLOG #2742: after the graph, so a script refused during the drain is still
        # reported by the watch's last pass. That pass may write an audit row and raise an alert,
        # so it runs while the store is open, and ahead of the alert-state drain at the end.
        if self._remote_debug_watch is not None:
            with steps.step("remote-debug refusal watch"):
                await self._remote_debug_watch.stop(deadline=budget.deadline(kept=watch_kept))
                self._remote_debug_watch = None
        # Settle the GCM invocation bound only AFTER the message graph has quiesced. stop() spends the
        # unused remainder of this process's reserved block and unhooks the refill signal, so anything
        # that encrypts after it runs is charged against no reservation with no checkpointer left to
        # refill one. The registry runner is what drives those encrypts, so settling ahead of it would
        # silently under-count every write performed during the shutdown drain.
        if self._gcm_invocation_runner is not None:
            with steps.step("GCM invocation runner"):
                await self._gcm_invocation_runner.stop()
                self._gcm_invocation_runner = None
        with steps.step("cipher refusal alert"):
            self._disarm_cipher_refusal_alert()
        with steps.step("seal page"):
            self._disarm_seal_page()
        # Deregister cluster membership after the runner has quiesced but before the store closes (the
        # coordinator marks its node left over the same pool). stop() is idempotent and safe even if
        # start() raised (then there's just nothing to cancel). NullCoordinator is a no-op.
        # ADR 0157 Inc 5: drop the edge-trigger BEFORE stopping the coordinator, so a clean
        # step-down cannot fire a wake into a supervisor that is already gone.
        with steps.step("coordinator demote hook"):
            if isinstance(self._coordinator, _SupportsDemoteHook):
                self._coordinator.set_on_demote(None)
        with steps.step("coordinator"):
            await self._coordinator.stop()
        # Cancel the background pool warm-up if still running (best-effort; the store is about to close).
        # It releases any connections it holds in its own finally, but at shutdown the pool closes anyway.
        if self._warm_pool_task is not None:
            with steps.step("pool warm-up"):
                self._warm_pool_task.cancel()
                await asyncio.gather(self._warm_pool_task, return_exceptions=True)
                self._warm_pool_task = None
        # A config write whose caller was cancelled is still running, and its row needs the store
        # (BACKLOG #2623). Under the managed API lifespan a drain has already run, bounded by its
        # shutdown budget (BACKLOG #3191), and closed the gate. A write it left running gets only
        # the short late wait here, inside this step's reserve; with none running it costs nothing.
        # A caller whose shutdown ran no drain gets the fixed bound.
        with steps.step("config write drain"):
            await self.drain_config_writes(
                _CONFIG_WRITE_LATE_DRAIN_SECONDS
                if self._config_writes_closed
                else _CONFIG_WRITE_DRAIN_SECONDS
            )
        # Clears raised on the way out are background writes: an unpinned cluster node's intake
        # alerts (BACKLOG #2272) and the coordinator's leadership release. Give them a bounded chance
        # to land before the store closes. Last, so it covers every stop step above.
        # The lookup runs the sink's own code, so it is inside the step.
        with steps.step("alert-state drain"):
            drain = getattr(self._alert_sink, "drain_state", None)
            if drain is not None:
                await drain(budget.wait(_ALERT_STATE_DRAIN_SECONDS, kept=alert_kept))
        self._store_close_reached = True  # stop() releases the Transit pool lease from here on
        with steps.step("store close"):
            await self.store.close()
        steps.finish()
