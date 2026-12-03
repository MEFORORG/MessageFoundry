# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Backend-agnostic store interface + construction seam.

The engine and API depend on the store **protocols**, not on a concrete backend, so adding a new
backend (SQL Server, Postgres, …) only means implementing these methods and registering it in
:func:`open_store`. Today the sole backend is the SQLite :class:`~messagefoundry.store.store.MessageStore`.

The contract is **segregated by concern** so each consumer depends only on the slice it uses
(interface segregation — see docs/ARCHITECTURE.md §"Architectural standard"):

* :class:`QueueStore` — the message inbox/outbox lifecycle + reads + store health. The engine,
  the :class:`~messagefoundry.pipeline.wiring_runner.RegistryRunner`, and the message routes use this.
* :class:`AuditStore` — the audit log + PHI-view trail.
* :class:`AuthStore` — users, roles, sessions, AD-group maps. Only :class:`AuthService` uses this,
  and it can no longer reach the queue/message methods.
* :class:`Store` — the composite a backend implements and :func:`open_store` returns.

Read methods return :class:`Row` — a minimal protocol (key access + ``keys()``) satisfied by both
``aiosqlite.Row`` and a plain ``dict``, so a non-SQLite backend can return its own row mapping without
the callers caring.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import sys
import threading
import weakref
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Collection,
    Iterable,
    Mapping,
    Sequence,
)
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from functools import cache, partial
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol, runtime_checkable

from messagefoundry.config.models import RetryPolicy
from messagefoundry.config.settings import (
    KEYLESS_REFUSED_BY_NO_OPT_OUT,
    SqliteSync,
    StoreBackend,
    StoreSettings,
)
from messagefoundry.config.tls_policy import (
    _VAULT_HOP_MODULE,
    HopPosture,
    InsecureHopRefused,
    is_vault_hop_refusal,
)
from messagefoundry.custody_posture import HOST_KEY_PROVIDER
from messagefoundry.exception_origin import exception_chain
from messagefoundry.redaction import prints_a_codec_error
from messagefoundry.secrets_dpapi import DpapiError, DpapiUnavailable
from messagefoundry.store.audit_exclusion import AuditExclusion
from messagefoundry.store.content_search import (
    DEFAULT_SCAN_LIMIT,
    MAX_SCAN_LIMIT,
    ContentSearchError,
    SearchSpec,
    SearchTarget,
    make_spec,
)
from messagefoundry.store.crypto import (
    MARKER_PREFIX,
    RETIRED_WITHOUT_ACTIVE,
    RETIRED_WITHOUT_ACTIVE_TRANSIT,
    AuditMacFn,
    Cipher,
    CipherError,
    CipherInfo,
    UnmarkedRefusalHook,
    make_cipher,
)
from messagefoundry.store.document_strip import StripResult
from messagefoundry.store.keyprovider import KeyProviderError, _split_retired, resolve_key_provider
from messagefoundry.store.pool_metrics import PoolStatus
from messagefoundry.store.privilege import (
    StorePrivilegeReport,
    probe_failure,
    sqlite_not_applicable,
)
from messagefoundry.store.queue_tag import ClaimRef, RependReport
from messagefoundry.store.row_seal import AnyRowSealer, ResealOutcome
from messagefoundry.store.store import (
    ANY_CLAIM_OWNER,
    OPEN_STORE_HOOK,
    OPEN_STORE_PIN,
    OPEN_STORE_PIN_CHECK,
    UPLOAD_RESERVATION_STALE_AFTER,
    AdMap,
    AdminGrant,
    AdminHolderTest,
    AdminRemoval,
    AlertGeneration,
    AlertInstance,
    AlertSummary,
    AuditAppend,
    AuditVerdict,
    CapturedResponse,
    ChannelScopeSource,
    ClaimedHeads,
    ClaimOwnerGuard,
    ClaimProcStatus,
    ConnectionEvent,
    ConnectionEventWrite,
    ConnectionMetrics,
    DbStatus,
    DeadLetterPurge,
    EnrolmentCodeOutcome,
    FailOutcome,
    FederatedUnbind,
    InjectAudit,
    LatencyHistogram,
    LockoutCounter,
    LockoutIncrement,
    LoginSuccessAnswer,
    MessageOrigin,
    MessageSearchResult,
    MessageStatus,
    MessageStore,
    OperatorAudit,
    OutboxItem,
    OwnedLanes,
    PasskeyCounts,
    PendingFactorAnchor,
    PinCheck,
    ReingressOriginMissing,
    ReingressOutcome,
    ReplyWaitState,
    ResendError,
    ResendKeyConflict,
    ResendKeyRecord,
    ResendOriginMetadataUnreadable,
    ResendOutcome,
    ResendSourceAmbiguous,
    ResendSourceEmpty,
    ResendSourceNotFound,
    RestoreRecord,
    RevokeResult,
    RoleGrant,
    SessionRecord,
    SignCountAnswer,
    Stage,
    StoreCreateBatchFailedBeforeKeyUse,
    StorePin,
    StreamingAttachmentsUnsupported,
    TotpUsable,
    UserRecord,
    WebAuthnCredential,
    WorkerDeathOutcome,
    minting_open,
    note_audit_chain_read,
)

log = logging.getLogger(__name__)

if TYPE_CHECKING:  # pragma: no cover - typing only; both carry an optional driver, imported lazily
    from messagefoundry.store.cipher_cells import CipherCellSource
    from messagefoundry.store.custody import HostBlob
    from messagefoundry.store.postgres import PostgresStore
    from messagefoundry.store.sqlserver import SqlServerStore

__all__ = [
    "ATTACHMENT_CONTENT_TYPE_MAX",
    "AdminStore",
    "AuditStore",
    "AuthStore",
    "CONNECTION_FLAG_LOCK_TIMEOUT_SECONDS",
    "ConnectionFlagLockTimeout",
    "ContentSearchError",
    "DbaDelegatedError",
    "DEFAULT_SCAN_LIMIT",
    "MAX_SCAN_LIMIT",
    "MessageSearchResult",
    "OwnedLanes",
    "ServerCipherWalk",
    "PoolStatus",
    "QueueStore",
    "ReingressOriginMissing",
    "ReingressOutcome",
    "ResendError",
    "ResendKeyConflict",
    "ResendKeyRecord",
    "ResendOriginMetadataUnreadable",
    "ResendOutcome",
    "ResendSourceAmbiguous",
    "ResendSourceEmpty",
    "ResendSourceNotFound",
    "RestoreRecord",
    "RevokeResult",
    "Row",
    "SearchSpec",
    "SearchTarget",
    "Store",
    "StoreLifecycle",
    "KEY_NAMED_UNRESOLVED",
    "KeylessAuditChainRefused",
    "SCHEMA_SEED_FILTERS",
    "StoreNotFoundError",
    "TableCensusIncomplete",
    "StreamingAttachmentsUnsupported",
    "PROVISION_SCHEMA_COMMAND",
    "SchemaDdlLockTimeout",
    "SchemaLockTimeout",
    "SchemaNotProvisionedError",
    "SchemaProvisionResult",
    "StoreGrantsMissingError",
    "backend_converges_transform_state",
    "backend_supports_reference_sets",
    "check_walk_identifiers",
    "make_spec",
    "open_cipher_walk_probe",
    "open_store",
    "probe_store_privileges",
    "server_store_schema_found_anywhere",
    "provision_store_schema",
    "seed_filter_clause",
    "sqlite_settings",
    "store_driver_errors",
    "warm_pool_connections",
    "warm_pool_target",
    "pool_over_provisioned_warning",
    "POOL_SIZE_OPTIMUM",
    "POOL_SIZE_CLIFF",
    "UPLOAD_RESERVATION_STALE_AFTER",
]


class DbaDelegatedError(RuntimeError):
    """A store operation that is **DBA-delegated** for the server-DB backends (BACKLOG #52) was invoked
    on a ``postgres``/``sqlserver`` store — today only :meth:`Store.snapshot_to` (ADR 0049 DR backup).
    DB-tier backup / restore / PITR on those backends is owned by infra (``pg_dump`` / Always On), not
    reimplemented in the engine, so the snapshot raises this rather than producing a half-baked copy. The
    BackupRunner / ``backup`` CLI catch it and fall back to a config-only backup (or skip) per
    ``[backup].config_only_on_server_db``."""


class TableCensusIncomplete(RuntimeError):
    """:meth:`Store.table_occupancy` could not show that it lists every table in the store's
    schema: on SQL Server the login does not hold ``VIEW DEFINITION`` on that schema, or the
    server did not answer whether it does, so ``sys.tables`` may hide a table that holds rows. The
    text names the schema and the grant that clears it, never a row."""


#: The row a schema build seeds into each table before anything uses the store, as a filter that
#: matches every OTHER row: :meth:`Store.table_occupancy` reads such a table as held only when a
#: row past its seed exists. ``global_session_epoch`` is seeded with its one row at epoch 0; a
#: revoke-all raises it, which is state a mint must not take over. A constant fragment, the same
#: on all three backends, never built from input.
SCHEMA_SEED_FILTERS: Final[Mapping[str, str]] = MappingProxyType(
    {"global_session_epoch": "NOT (id = 1 AND epoch = 0)"}
)


def seed_filter_clause(table: str) -> str:
    """The ``WHERE`` clause a census probe of ``table`` appends, from :data:`SCHEMA_SEED_FILTERS`
    by exact name, or nothing. Each backend's :meth:`Store.table_occupancy` calls this one."""
    seed = SCHEMA_SEED_FILTERS.get(table)
    return "" if seed is None else f" WHERE {seed}"


class ReferenceKeyCollision(ValueError):
    """Two keys of one reference snapshot differ only by trailing spaces, which SQL Server compares
    as equal (BACKLOG #4917), so its ``write_reference_snapshot`` refuses before the transaction.

    The message holds the set name and the two keys' ordinals, never a key or a hash of one, so
    ``reference_sync`` logs it whole where it logs any other source error by class name only."""


class Row(Protocol):
    """A read result: key access + ``keys()`` (satisfied by ``aiosqlite.Row`` and ``dict``)."""

    def __getitem__(self, key: str) -> Any: ...
    def keys(self) -> Iterable[str]: ...


class StoreLifecycle(Protocol):
    """Open-store handle basics shared by every backend."""

    path: str

    #: Which configured backend this handle is (``StoreSettings.backend``). Self-describing so a
    #: capability gate (e.g. the PT allow-list in ``Engine.start``) can name the backend in its error
    #: without re-threading ``StoreSettings`` through the engine.
    backend: StoreBackend

    async def close(self) -> None: ...

    async def snapshot_to(self, dest_path: str | Path, *, method: str = "vacuum_into") -> None:
        """Produce a **consistent single-file snapshot** of the store at ``dest_path`` (ADR 0049 DR
        backup) — never a raw file copy under WAL. **SQLite only**: on the server-DB backends
        (postgres/sqlserver) this raises :class:`DbaDelegatedError` (DB-tier backup is DBA-delegated,
        #52). ``method`` is ``"vacuum_into"`` (default — ``VACUUM INTO``, a defragmented copy) or
        ``"online_backup"`` (the SQLite Online Backup API, a page-for-page copy). Neither holds the store
        write lock for the copy (BACKLOG #1937); the SQLite ``MessageStore.snapshot_to`` docstring says
        what the copy still costs.

        The snapshot is **point-in-time consistent and non-mutating**: it first checkpoints the WAL, then
        copies the DB **as it is** — it never claims, mutates, resets, completes, or dead-letters a
        staged-queue row, and never touches the leader lease or audit chain (the reliability +
        count-and-log invariants hold; on restore, the startup ``reset_stale_inflight`` + pure-stage
        replay recover any in-flight rows). Runs OFF the event loop (a worker thread), like the store's
        other long PRAGMA work, so it never blocks asyncio. The resulting file has no ``-wal``/``-shm``
        sidecars to reconcile."""
        ...


class QueueStore(StoreLifecycle, Protocol):
    """The durable message inbox/outbox queue — the contract the engine + message routes use.

    Covers the transactional write path, the per-destination delivery worker, recovery/replay, the
    read helpers the API/console render, and store-health/metrics. Deliberately excludes auth and the
    audit log so a queue consumer cannot reach them.
    """

    #: Whether this backend implements the staged ingress pipeline (``enqueue_ingress``/``handoff``).
    #: ``False`` backends are rejected at engine start rather than trapping the first received message in
    #: a ``NotImplementedError``. Today SQLite, Postgres, and SQL Server all set this ``True`` (each ships
    #: the full staged pipeline); the flag guards a future staging-incapable backend.
    supports_ingest_stage: bool

    #: Whether this backend can capture request/response replies (ADR 0013: the ``response`` table +
    #: :meth:`complete_with_response`). ``True`` on SQLite/Postgres/SQL Server; a backend returning
    #: ``False`` makes the runner reject a capturing outbound at start (fail-closed) rather than drop
    #: captures.
    supports_response_capture: bool

    #: Whether this backend implements pass-through (PT) re-ingress — the ``pt_deliveries`` branch of
    #: :meth:`transform_handoff` (ConnectorType.PT, ADR 0013 generalized). **Allow-list semantics:**
    #: ``False`` by default (this base + any future backend), but SQLite, Postgres, and SQL Server ALL
    #: set it ``True`` today — each ships the ``pt_deliveries`` branch. A future backend that has not
    #: implemented that branch leaves the base default and has its graph rejected at startup: the engine
    #: rejects a graph containing a PT inbound on any ``False`` backend (see :meth:`Engine.start`), so a
    #: Handler ``Send`` into a PT connector can never reach the unimplemented ``transform_handoff``
    #: branch at runtime.
    supports_pt_reingress: bool = False

    #: Whether this backend ships the synchronous fused-handoff twins (``route_handoff_sync`` /
    #: ``transform_handoff_sync`` + a dedicated synchronous connection source) that let a fused worker-
    #: thread hop collapse a multi-statement handoff into ONE executor completion (ADR 0071 B5). The
    #: profiled wall is aioodbc's per-statement thread crossing, so this is ``True`` **only** on the
    #: SQL Server backend; Postgres (asyncpg is loop-native — nothing to fuse) and SQLite (its handoff
    #: lock is loop-affine) keep the async path by construction and leave this ``False``. A future
    #: fused-hop dispatcher gates on this flag before taking the sync path.
    supports_fused_sync_handoff: bool = False

    #: Whether :meth:`converge_state_cache` really pulls another process's transform-state writes into
    #: this handle's cache (BACKLOG #5984). ``True`` only on Postgres, the one backend with the
    #: per-namespace ``state_version`` bump. SQLite and SQL Server leave it ``False``: their converge is
    #: a no-op, so the engine never starts a ``StateConvergenceRunner`` over them. A cluster node over
    #: one warns that transform state does not converge, rather than announcing a convergence nothing
    #: performs, and a config with more than one engine shard over one is refused at start.
    converges_transform_state: bool = False

    #: Whether this backend ships the streaming-attachment substrate (#149, ADR 0105): the
    #: ``attachment`` + ``attachment_chunk`` + ``message_attachment`` tables and :meth:`put_attachment` /
    #: :meth:`read_attachment` / :meth:`attachments_for` / :meth:`attachment_incref` /
    #: :meth:`attachment_decref` / :meth:`sweep_orphan_attachments`. ``True`` on SQLite, Postgres, and
    #: SQL Server (all three ship the substrate after Phase 4); a backend that leaves it ``False`` has its
    #: streaming ops raise :class:`~messagefoundry.store.store.StreamingAttachmentsUnsupported`, so a
    #: streaming connection targeting it fails clearly rather than silently degrading.
    supports_streaming_attachments: bool = False

    #: Whether this backend implements the ADR 0006 reference-set snapshot store: the ``reference`` +
    #: ``reference_version`` tables behind :meth:`reference_view` / :meth:`write_reference_snapshot` /
    #: :meth:`converge_reference_cache`. **Allow-list semantics** like :attr:`supports_pt_reingress`:
    #: ``False`` by default (this base + any future backend), ``True`` on all three shipped backends —
    #: SQLite (the reference implementation), Postgres (ported), and SQL Server (ported at parity,
    #: BACKLOG #235). A graph declaring at least one ``Reference(...)`` is REFUSED fail-closed on a
    #: ``False`` backend at ``messagefoundry check``, at engine start, and on reload/promote, so a
    #: Handler's ``reference(...)`` read can never raise per-message — post-ACK, forever — on a backend
    #: that could never materialize the set.
    supports_reference_sets: bool = False

    #: A1 live cost counters (always-on, additive; surfaced via ``/stats``). ``committed_txns`` = durable
    #: **write**-path transactions committed on this handle — the *committed transactions per message*
    #: currency ADR 0051 sizes capacity on (``3 + 2H + 2N`` per ingress message).
    #:
    #: **This is the CANONICAL definition of H and N. Every other site links here rather than restating
    #: it** (CLAUDE.md SDS-3.5 — state a load-bearing fact once). ``H`` = the routed rows the Router
    #: materializes: one per handler it SELECTS, after any ``accepts=`` decline (ADR 0084). ``N`` = the
    #: **outbound ROWS** the handlers' transforms emit — one per ``Send`` — **not** the number of
    #: distinct outbound connections addressed. Two ``Send``s aimed at the SAME outbound cost the same
    #: 2 transactions each as two aimed at different ones, because every outbound row is claimed in its
    #: own transaction and resolved in its own, and a shared destination shares neither. So one handler
    #: emitting two ``Send``s to one outbound is ``N = 2`` (9 txn/msg), never ``N = 1`` (7). That
    #: reading is settled by execution through the real ``RegistryRunner`` in
    #: ``tests/test_runner_txn_cost_model.py`` (BACKLOG #1736), which also records why the DEFAULT
    #: pooled claimer reads slightly above the model on a multi-message run: its claim commit is per
    #: ``claim_fifo_heads`` SWEEP, not per row.
    #:
    #: Read-snapshot-release commits (e.g. the RCSI hygiene commit a SQL Server read
    #: needs, or SQLite's read-pool ``COMMIT``) are excluded, so the counter stays the write currency the
    #: cost model validates rather than a superset that also counts every live lookup.
    #: ``body_copies`` = raw/payload body strings durably written (the ``2 + H + N`` per-message
    #: amplification), counted store-once-aware where a backend dedups an identical fan-out body. Both
    #: start at 0 and only grow; incrementing them is a bare int add at the existing commit / body-write
    #: sites (no new lock, no commit-boundary change). Fully wired on SQLite + SQL Server; the Postgres
    #: handle exposes them at 0 for protocol / ``/stats`` uniformity (its ``async with conn.transaction()``
    #: commit idiom is a separate wiring pass). Consumers read them with ``getattr(store, name, 0)`` so an
    #: older engine without the fields degrades gracefully.
    committed_txns: int
    body_copies: int

    #: ``fenced_writes`` = TERMINAL queue resolves REJECTED by the H1 leader-epoch fence since store open
    #: (ADR 0157 C3). Additive and monotone like the two above, read the same ``getattr(store, name, 0)``
    #: way. Postgres (Inc 1) and SQL Server (Inc 3) fence their terminal resolves and count here; the
    #: single-node SQLite handle exposes it at a permanent 0 for protocol / ``/stats`` uniformity. A
    #: non-zero value means a superseded ex-leader tried to resolve a row the current leader owns and was
    #: stopped — the split-brain signal an operator actually wants paged on.
    fenced_writes: int

    # --- write path ----------------------------------------------------------
    async def enqueue_message(
        self,
        *,
        channel_id: str,
        raw: str,
        deliveries: Sequence[tuple[str, str]],
        control_id: str | None = None,
        message_type: str | None = None,
        source_type: str | None = None,
        summary: str | None = None,
        metadata: str | None = None,
        now: float | None = None,
    ) -> str: ...

    async def record_received(
        self,
        *,
        channel_id: str,
        raw: str,
        status: MessageStatus,
        error: str | None = None,
        control_id: str | None = None,
        message_type: str | None = None,
        source_type: str | None = None,
        summary: str | None = None,
        metadata: str | None = None,
        now: float | None = None,
    ) -> str: ...

    async def enqueue_ingress(
        self,
        *,
        channel_id: str,
        raw: str,
        control_id: str | None = None,
        message_type: str | None = None,
        source_type: str | None = None,
        summary: str | None = None,
        metadata: str | None = None,
        attachment_refs: Sequence[str] | None = None,
        now: float | None = None,
        audit: InjectAudit | None = None,
        origin: MessageOrigin = MessageOrigin.PARTNER,
        origin_actor: str | None = None,
    ) -> str:
        """Durably persist a freshly-received raw message to the ingress stage (status ``RECEIVED`` +
        one ``stage='ingress'`` queue row) in one transaction — the staged pipeline's ACK-on-receipt
        boundary. The inbound may be ACKed once this returns. Returns the message id.

        ``attachment_refs`` (#149, ADR 0105 Phase 1a) are the content addresses of documents the ingress
        detach lifted into the attachment substrate; each distinct ref is increffed in the SAME
        transaction as the skeleton row (the two-object commit). Only a backend whose
        :attr:`supports_streaming_attachments` is True ever receives a non-empty value.

        ``audit`` is for an operator's inject only (BACKLOG #2624): its row, built from the new
        message id, commits in the same transaction. A live receipt passes none. It stays optional
        in the type because this one method is both paths, so nothing at the type level holds a
        direct caller here. The runtime refusals of ``audit``, ``origin`` and ``origin_actor`` are
        stated once, on ``store.require_ingress_audit`` (BACKLOG #5071, #6589), with the limit that
        it keys on ``origin``. The engine's inject,
        :meth:`~messagefoundry.pipeline.Engine.inject_message`, requires its audit.

        ``origin`` and ``origin_actor`` fill the plain ``messages.origin`` pair (vault BACKLOG #2615).
        A live receipt keeps the default, ``partner``; an operator's inject names itself and the user."""
        ...

    async def handoff(
        self,
        *,
        ingress_id: str,
        message_id: str,
        channel_id: str,
        deliveries: Sequence[tuple[str, str]],
        disposition: MessageStatus,
        now: float | None = None,
    ) -> bool:
        """Advance a message from ingress to outbound in one transaction (claim→produce→complete):
        consume the in-flight ingress row, insert one outbound row per delivery, set the post-router
        ``disposition`` (``ROUTED``/``FILTERED``/``UNROUTED``). Idempotent against worker restart —
        returns ``False`` (a no-op) if the ingress row was already consumed by a prior run. The Step-A
        combined router+transform primitive; the split pipeline uses :meth:`route_handoff` +
        :meth:`transform_handoff` instead.

        **LIVE for the ADR 0057 inline fast-path** (re-activated under ADR 0001 Step B for eligible
        single-handler, all-deliver, no-lookup messages). Unlike :meth:`transform_handoff` it does NOT
        run the finalizer, so it **must not be called with empty ``deliveries``** — a zero-delivery
        message would set the disposition but produce no outbound row, leaving it non-terminal forever
        (it would never reach ``FILTERED``). The caller (``_router_worker``) enforces this: a filtering
        handler takes the split path instead (ADR 0057 guardrail G2)."""
        ...

    async def route_handoff(
        self,
        *,
        ingress_id: str,
        message_id: str,
        channel_id: str,
        handlers: Sequence[tuple[str, str]],
        disposition: MessageStatus,
        now: float | None = None,
    ) -> bool:
        """Advance a message from the ingress stage to the **routed** stage in one transaction (the
        router half of the split pipeline, ADR 0001 Step B): consume the in-flight ingress row, insert
        one ``stage='routed'`` row per selected handler (each ``(handler_name, raw_payload)``), set the
        intermediate ``disposition`` (``ROUTED`` with handlers, ``UNROUTED`` with none). Idempotent
        against worker restart — ``False`` if the ingress row was already consumed."""
        ...

    async def transform_handoff(
        self,
        *,
        routed_id: str,
        message_id: str,
        channel_id: str,
        deliveries: Sequence[tuple[str, str]],
        state_ops: Sequence[tuple[str, str, Any]] = (),
        pt_deliveries: Sequence[tuple[str, str]] = (),
        meta_ops: Sequence[tuple[str, str]] = (),
        declined: Sequence[str] = (),
        correlation_depth_cap: int = 8,
        now: float | None = None,
    ) -> bool:
        """Advance one handler assignment from the **routed** stage to outbound in one transaction (the
        transform half of the split pipeline, ADR 0001 Step B): consume the in-flight routed row,
        insert one outbound row per delivery, **apply each declared state write** (``state_ops``:
        ``(namespace, key, value)`` upserts, ADR 0005), and let the finalizer recompute the terminal
        disposition (this method never writes ``messages.status`` directly). The state writes commit
        atomically with the outbound rows, so a crash before commit leaves no state and a re-run applies
        them exactly-once (preserving the pure-re-run invariant). Idempotent against worker restart —
        ``False`` if the routed row was already consumed.

        ``declined`` (#233, ADR 0111) names the destinations of each ``Send`` the transform addressed
        that is present in the graph but **not deployed** — one entry per declined Send. Each is
        recorded as a per-destination ``not_deployed`` ``message_events`` row **in this same
        transaction**, before the finalizer runs, so it is both the count-and-log record of the skipped
        leg and the persisted signal the finalizer uses to emit ``NOT_DEPLOYED`` (rather than
        ``FILTERED``) for a message whose every delivery was declined. Empty ``declined`` is
        byte-identical to the pre-feature path.

        ``pt_deliveries`` (ADR 0013, generalized) are ``(pass_through_inbound_name, body)`` Sends into an
        internal pass-through inbound: each produces a new INGRESS-stage child message on the PT channel
        **in this same transaction** (re-routed by the PT inbound's own router), bounded by
        ``correlation_depth_cap``. Empty ``pt_deliveries`` is byte-identical to the pre-feature path."""
        ...

    def state_view(self) -> Mapping[tuple[str, str], Any]:
        """A read-only view of the engine-maintained transform-state read-through cache (ADR 0005):
        ``{(namespace, key): decoded_value}``. The runner publishes it around each router/transform run
        so a Handler's synchronous ``state_get(...)`` resolves. Reflects writes as they commit.

        Every shipped backend holds the cache SEALED (BACKLOG #1174,
        :mod:`messagefoundry.store.sealed_cache`): a read decrypts one value and returns a fresh copy.
        Take a frozen copy with :func:`~messagefoundry.store.sealed_cache.point_in_time`; ``dict(view)``
        would decrypt every entry."""
        ...

    # --- reference sets (ADR 0006 Tier 1) ------------------------------------
    def reference_view(self) -> Mapping[str, Mapping[str, Any]]:
        """A read-only view of the active reference snapshots (ADR 0006): ``{name: {key: value}}``. The
        runner publishes it around each router/transform run so ``reference("name").get(key)`` resolves.
        Swaps in a new snapshot only after a sync commits."""
        ...

    async def write_reference_snapshot(
        self, *, name: str, version: str, rows: Mapping[str, Any]
    ) -> None:
        """Materialize a new reference snapshot for ``name`` and atomically make it active (ADR 0006):
        one transaction replaces the set's rows and flips the active version; the read cache swaps only
        after commit, so a failed sync leaves the last-good snapshot live."""
        ...

    async def converge_reference_cache(self) -> list[str]:
        """Refresh this node's in-process reference read cache from the shared store (Track B Step 6).

        The follower read-through: re-loads any set whose authoritative active version (in the shared
        store) is newer than the version currently reflected in this handle's cache, **without**
        re-reading the external source. Returns the names of the sets actually refreshed (``[]`` when
        nothing changed). Multi-node Postgres implements it for real; single-node backends (SQLite,
        SQL Server) return ``[]`` (a single node is the sole writer, so its cache is always current)."""
        ...

    async def converge_state_cache(self) -> list[str]:
        """Refresh this node's in-process transform-STATE read cache from the shared store (Track B
        Step 6b).

        The follower read-through for ADR 0005 state: re-reads any namespace whose per-namespace version
        (in the shared store) is newer than the version currently reflected in this handle's cache, so a
        sibling node's state write reaches every node. Returns the namespace names actually refreshed
        (``[]`` when nothing changed). Postgres implements it for real. SQLite (the sole writer, so its
        cache is always current) and SQL Server (which has no per-namespace state version, so it cannot
        read through, even under HA) return ``[]``; :attr:`converges_transform_state` says which."""
        ...

    def enable_state_convergence(self) -> None:
        """Turn on per-namespace state-version bumping for cross-node convergence (Track B Step 6b). The
        engine calls this only where another process shares the store, a cluster
        (``coordinator.is_clustered()``) or an engine shard of a multi-shard config, BEFORE workers
        start, so a sibling's :meth:`converge_state_cache` sees every write. Single-node never calls it → no version
        writes → byte-identical. A no-op on backends without cross-node convergence (SQLite, SQL Server)."""
        ...

    async def reload_state_cache(self) -> None:
        """Re-read this handle's whole transform-state cache from the shared ``state`` table (BACKLOG
        #5984). The engine calls it on an active-passive promotion (SQL Server HA), before the graph's
        workers start, so a promoted standby does not serve the state it loaded at open while the prior
        leader went on writing. SQL Server implements it for real. SQLite (the sole writer) and Postgres
        (which converges continuously through :meth:`converge_state_cache`) make it a no-op. If it
        raises a store read or cipher error, the engine logs a WARNING, alerts, and starts the graph
        on the state cache it already holds, so an implementation must leave that cache in place
        when it raises."""
        ...

    # --- delivery worker path ------------------------------------------------
    async def claim_ready(
        self,
        limit: int = 10,
        now: float | None = None,
        *,
        stage: str = Stage.OUTBOUND.value,
        channel_id: str | None = None,
        destination_name: str | None = None,
        held_out: list[ClaimRef] | None = None,
    ) -> list[OutboxItem]: ...

    async def claim_next_fifo(
        self,
        name: str,
        now: float | None = None,
        *,
        stage: str = Stage.OUTBOUND.value,
        held_out: list[ClaimRef] | None = None,
    ) -> OutboxItem | None:
        """Claim the single oldest *due* pending row for one lane at ``stage`` (strict FIFO; the head
        blocks the lane while it backs off). The lane key is stage-aware: ``destination_name`` for
        outbound, ``channel_id`` for ingress. Per-lane ordering is **seq-only** (ADR 0059): the row's
        monotonic insert counter — SQLite ``rowid``, SQL Server ``BIGINT IDENTITY``, Postgres
        ``BIGSERIAL`` — which the DB assigns in insert-commit order, so with one serial writer per lane it
        IS receive order, with zero wall-clock dependence. ``created_at`` is an ingest-time (ADR 0009) /
        metrics column, no longer an ordering key (and no longer per-lane-clamped). ``None`` when nothing
        is pending or the head isn't due.

        **A head the claim cannot open** is settled after the claim commits, and the call returns
        ``None``. A cipher refusal of the row itself is dead-lettered standalone (a queue tag
        failure is also audited and alerted, BACKLOG #2593). A failure that is not the row's
        (BACKLOG #5735) is not dead-lettered: at least a key service that gave no verdict, a failed
        read of the store (SQLite), and a dead-letter write that fails. The row is set aside, back
        to ``pending`` with ``attempts`` undone and ``next_attempt_at`` five seconds past the fault
        (:meth:`reschedule_claimed`), and is retried no sooner than that, for as long as the
        failure lasts, with no cap and no alert of its own. A tag failure whose dead-letter write
        failed is still alerted, and its audit row attempted. Any other error, an engine bug
        (:data:`~messagefoundry.store.queue_tag.PROGRAMMING_ERRORS`) or an error that is neither a
        cipher error nor a store read error, is the engine's fault and never a verdict on the
        message: the row is set aside the same way and logged at ERROR with its traceback, on every
        backend (BACKLOG #5723 decisions C1 and C2,
        :func:`~messagefoundry.store.queue_tag.classify_open_failure`). :meth:`claim_ready` and
        :meth:`claim_next_fifo_batch` settle a row the same way.

        **The claim stamp and the held refs (BACKLOG #5723 design M1 and M3).** Every per-lane
        claim (this one, :meth:`claim_ready`, :meth:`claim_next_fifo_batch`) writes ``updated_at``
        as a stamp unique within the store instance (``max(now, nextafter(last stamp))``), and its
        items carry it as ``claim_stamp``. Right after its commit it writes each claimed row's ref,
        ``(id, stamp)``, into ``held_out``. The one error that can escape its open step is a
        set-aside write that failed, or that the leader-epoch or owner guard refused for a row
        still under the claim's stamp (``fenced``); the claim then writes nothing more,
        empties the opened bodies its frames hold, and raises that error with no cause or context.
        A set-aside row in flight under another claim's stamp (``unaccounted``) is left to that
        claim and logged at WARNING by id; the claim does not raise for it and returns the rows it
        opened, which on a FIFO claim are the rows ahead of the first row it set aside.
        Only then does the holder owe the refs: it puts the rows back from ``held_out``
        (:meth:`repend_held`). When the claim returns, ``held_out`` still names every claimed row,
        the returned items' rows among them, which are now the caller's to deliver; a holder must
        not re-pend those. With ``held_out`` ``None`` the rows stay ``inflight`` until
        ``reset_stale_inflight`` (or, on Postgres, a lease reclaim). Every per-lane claim the
        runner makes passes a list, and its fault arm re-pends an escaped claim's refs while it
        holds the lane (the runner's holder, design M4; ``RegistryRunner._HeldRows``). A
        cancellation leaves them ``inflight``.

        On the Postgres backend (active-passive HA) the claim also reclaims this lane's stranded head —
        a crashed/fenced prior leader's expired-lease ``inflight`` row — in the same transaction before
        the head SELECT, so per-lane FIFO order survives failover. SQLite/SQL Server are single active
        node and have no such residue."""
        ...

    async def claim_next_fifo_batch(
        self,
        name: str,
        now: float | None = None,
        *,
        stage: str,
        limit: int,
        held_out: list[ClaimRef] | None = None,
    ) -> list[OutboxItem]:
        """Claim the **contiguous DUE head-prefix** (up to ``limit`` rows) for one lane at ``stage`` in
        ONE commit — the batched cousin of :meth:`claim_next_fifo` (ADR 0058). It takes the ``limit``
        oldest pending rows of the lane in ``seq`` (``rowid`` on SQLite) order — seq-only per-lane FIFO
        (ADR 0059) — **stopping at the first
        not-due (``next_attempt_at > now``) or producer-locked head** (never skipping past it),
        bumping ``attempts+1`` on each claimed row and flipping them to ``inflight`` in the one claim
        commit, then releasing all locks before returning the list.

        Ordered oldest-first; the caller processes the list strictly in that order, one route/transform +
        one separate-commit handoff per row (so a crash mid-batch re-pends only the still-inflight tail,
        recovered in order by :meth:`reset_stale_inflight` — a pure re-run). An empty list is exactly
        :meth:`claim_next_fifo` returning ``None`` (head not due / nothing pending → the lane blocks). A
        not-due/locked head therefore **truncates the prefix**; it is never reached past (strict per-lane
        FIFO, #285). **INGRESS/ROUTED lanes only** — the outbound/delivery claim is never batched (its
        in-claim skip-and-complete dedup must stay atomic), so callers pass an ingress/routed ``stage``.

        Per-backend: SQLite claims under its single-writer lock (no row locks; the lone writer is the
        no-skip guarantee); Postgres uses an inner ``FOR UPDATE`` (no ``SKIP LOCKED`` — a locked head
        blocks) over the lane's oldest pending rows, then an outer window that truncates at the first
        not-due row, after the same-txn stranded-head reclaim; SQL Server uses ``TOP(@limit) WITH
        (UPDLOCK, ROWLOCK)`` (no ``READPAST`` — a locked head blocks) with a contiguous-due-prefix
        cutoff CTE (its ``LOCK_ESCALATION=DISABLE`` + ``ROWLOCK`` + bounded ``limit`` keep it to N row
        locks, no escalation). Default OFF: ``[store].fifo_claim_batch == 1`` means the workers call the
        single claim and this is never invoked.

        A row it cannot open is settled as :meth:`claim_next_fifo` says. A row set aside takes every
        later row of the claimed prefix with it, so the list stops before it and the lane never
        delivers past it (BACKLOG #5735)."""
        ...

    async def claim_fifo_heads(
        self,
        stage: str,
        lanes: Sequence[str],
        now: float | None = None,
        *,
        per_lane_limit: int = 1,
    ) -> ClaimedHeads:
        """Claim, in ONE transaction, at most the **contiguous DUE head-prefix** (up to
        ``per_lane_limit`` rows) of EACH requested lane at ``stage`` — the pooled-claimer multi-lane
        primitive (ADR 0066 §3). Where the per-lane claims (:meth:`claim_next_fifo` /
        :meth:`claim_next_fifo_batch`) deliberately BLOCK on a producer-locked head, this claim
        **never waits on a row lock** — the mandate's inversion, so a shared claimer connection is
        never pinned in a lock-wait across hundreds of sibling lanes. Those per-lane claims (and
        :meth:`claim_ready`) are **untouched** — ``per_lane`` mode keeps calling them.

        **Probe-then-claim, head-pinned (the #285 inversion, ADR 0066 §3.2).** Per lane: a
        NON-locking snapshot read discovers the min-seq PENDING rows *regardless of due-ness* (never
        "min seq among due", which would skip a backing-off head); the prefix is cut at the first
        not-due row (a not-due HEAD empties the lane — head-of-line blocking preserved, identical to
        the single claim's ``None``); a lock-probe confined to exactly the discovered ID set skips
        (never waits on) locked rows; then only the longest surviving prefix **anchored at the
        discovered head** is claimed. A locked/vanished HEAD therefore yields an **EMPTY lane —
        never ``[N+1, ...]``** (the #285 trap), and the server backends name that lane in
        ``ClaimedHeads.head_skipped`` so the EMPTY is not read as "no work" (BACKLOG #1270); a
        mid-prefix gap truncates the kept prefix before it.
        Rows outside the kept prefixes are **never UPDATEd** — their ``attempts`` stay untouched by
        construction (no release step, no G6 inflation under a wedged head). On SQLite the
        process-wide lock totally orders producers and claimers, so the locked-head case is
        unobservable and the lock itself is the no-skip guarantee.

        Returned items carry **post-increment ``attempts``** (the G6 ceiling reads them), seq-
        ascending per lane. The H1 ``epoch_guard`` applies to the probe AND the claim UPDATE, so a
        fenced ex-leader claims 0 rows across all lanes in one shot (fail-closed on a missing lease).

        **OUTBOUND/RESPONSE are hard-1:** ``per_lane_limit`` is clamped to 1 there (H2 atomicity +
        single-outstanding-head retry semantics — exactly as ADR 0058 excludes them from batching).
        The **H2 skip-and-complete** runs per claimed outbound row in the SAME claim transaction,
        code-identical to :meth:`claim_next_fifo`'s: an already-delivered re-pended head is completed
        DONE in place (never returned, never re-sent) and its lane is reported in
        ``ClaimedHeads.rearm`` so the caller re-queues it immediately. Decryption happens after
        commit; an undecryptable row is dead-lettered standalone and dropped, and a lane whose whole
        claimed prefix was consumed (H2/poison) also joins ``rearm``. A row that could not be opened
        for a reason that is not the row (BACKLOG #5735) is returned, with every later row of its
        lane, as an item whose ``open_fault`` is set and whose ``payload`` is empty and must not be
        read: the caller treats it as an infra fault at that item (ADR 0070 T17). The claim writes
        nothing for it, except where the row failed its queue tag and the dead-letter write then
        failed: that tag failure is still alerted, and its audit row attempted. An engine error at
        a row (BACKLOG #5723 decisions C1 and C2) is returned the same way, for that lane only,
        with ``open_fault`` a :class:`~messagefoundry.store.queue_tag.ClaimEngineFault`, and logged
        at ERROR; every other lane is returned as normal. An ``Exception`` that still escapes the
        decode releases every claimed row back to ``pending`` before it is re-raised with no cause
        or context, and with no opened body left in the claim's frames; a cancellation leaves them
        ``inflight`` (``queue_tag.release_unreturned`` says why).

        **The lane set is always explicit** (the caller's ready-lane subset, registry-intersected).
        There is deliberately no all-lanes-of-stage claim form: disjoint-inbound sharding runs
        multiple engines against ONE shared store (ADR 0063), so an unscoped claim would steal the
        sibling shard's heads — shard safety is a today requirement. Lanes are de-duplicated
        preserving request order and **clamped to a per-backend chunk** (500 on the server backends,
        200 on SQLite to bound the lock hold); the caller covers the remainder with a second call.
        An empty ``lanes`` returns an empty result without touching the store. On the Postgres
        backend the lane-array stranded-lease reclaim (the multi-lane twin of the single claim's)
        runs FIRST in the same transaction, so failover FIFO is preserved per lane."""
        ...

    async def list_fifo_lanes(
        self,
        stage: str,
        now: float | None = None,
        *,
        limit: int = 4096,
        after: str | None = None,
    ) -> list[tuple[str, float]]:
        """Read-only lane discovery for the pooled dispatcher's clock-driven sweep (ADR 0066 §3.6):
        every lane with >=1 PENDING row at ``stage``, paired with its **HEAD row's** (seq-min pending
        row's) ``next_attempt_at`` — no locks, no writes, O(distinct lanes) index seeks.

        Returning the HEAD's due time (never ``MIN(next_attempt_at)``) is load-bearing: it keeps the
        sweep head-of-line-aware (a lane whose head is backing off reports the head's due time, never
        a due tail row's — no empty-claim churn) and lets the dispatcher arm **exact** retry timers
        for re-pends this runner never performed (H2 re-pend, PG lease reclaim, replay, a sibling
        node's ``mark_failed``). ``limit`` + ``after`` (a resume-strictly-after-lane cursor; lanes
        are returned in ascending lane order) bound pathological universes. Results are store-wide
        at ``stage`` — the caller intersects with its own registry lanes (the shard filter, ADR 0066
        §4.4). ``now`` is accepted for signature parity with the claims; the result does not depend
        on it (due-ness is the caller's judgment against the returned head times)."""
        ...

    async def release_claimed(self, ids: Sequence[str], now: float | None = None) -> None:
        """Return **never-dispatched** INFLIGHT rows to ``pending``, undoing exactly the claim's
        ``attempts`` increment (ADR 0066 §3.1): ``attempts = attempts - 1`` (floored at 0
        defensively), ``next_attempt_at`` **UNCHANGED** (a release is not a failure — no backoff),
        owner/lease cleared, ``updated_at = now``. FIFO-neutral: ``seq`` is never re-minted, so the
        released rows are reconsidered as the lane's head in their original order. The pooled lane
        task calls this on the unprocessed tail when it parks/stops mid-prefix, so tail ``attempts``
        never inflate (rows are never processed out of order and never burn retries they didn't
        use). Rows not currently ``inflight`` (already re-pended / dead / done / unknown ids) are
        left untouched — idempotent. Chunked <=500 ids per statement."""
        ...

    async def repend_held(
        self, refs: Sequence[ClaimRef], *, until: float, now: float | None = None
    ) -> RependReport:
        """Put back the rows a holder claimed, each only while it is still ``inflight`` under its
        own ref's stamp (BACKLOG #5723 design M2): ``status`` pending, ``attempts`` undone once
        (floored at 0), ``next_attempt_at = until`` for every re-pended row, owner and lease
        cleared, ``updated_at = now``. ``seq`` is never re-minted, so the rows keep their lane
        position. On Postgres a row must also still be owned by this node. On Postgres and SQL
        Server, while an epoch is held, the FAIL-OPEN terminal-resolve guard applies, not the
        claims' fail-closed one: a missing lease row lets the write land, and only a newer epoch
        declines it (``fenced``). One transaction, chunked by bound variables.

        It then reads every id the write did not match and returns a :class:`RependReport` sorting
        each ref: ``matched``, ``settled``, ``other_node`` (Postgres only), ``unaccounted`` or
        ``fenced``. A list mixing refs from several claims is safe, since each ref carries its own
        stamp. A write that committed and then raised is safe to retry: its rows read as
        ``settled`` then. The pooled T17 writes do not use this; they keep
        :meth:`reschedule_claimed` and :meth:`release_claimed`, guarded on status only."""
        ...

    async def reschedule_claimed(
        self, ids: Sequence[str], next_attempt_at: float, now: float | None = None
    ) -> None:
        """Re-pend never-dispatched INFLIGHT rows to ``pending`` with a **durable backoff** — the
        pooled T17 machinery-fault head path (ADR 0070 fix A). The per-lane claims' set-aside goes
        through :meth:`repend_held` instead (BACKLOG #5723). Identical to :meth:`release_claimed`'s
        claim-increment undo (``attempts = MAX(attempts - 1, 0)``, ``status`` inflight→pending,
        owner/lease cleared, ``updated_at = now``) but sets ``next_attempt_at`` to the supplied
        **backoff deadline** instead of leaving it unchanged. This is the whole point of fix A: a plain
        release leaves the faulting head **past-due**, so the ~0.25 s sweep re-readies it and a broken
        dependency is re-claimed ~4×/s (an escalation-less spin); a reschedule dates the head into the
        future, so :meth:`list_fifo_lanes` reports it **not-due** and the dispatcher arms an exact
        re-claim timer, collapsing the spin to the backoff cadence. FIFO-neutral (``seq``/rowid is
        never re-minted, so the rescheduled head keeps its position). Guarded ``status='inflight'`` so
        an already-resolved row (dead-lettered / re-pended / done / unknown id) is left untouched —
        idempotent. Never touches the retry/``attempts`` ledger beyond undoing the claim's +1, so the
        G6 poison ceiling is unaffected (a T17 fault is *not* the message's fault). Chunked <=500 ids
        per statement, one commit for the call. The per-lane claims also call it, to set aside a row
        they could not open for a reason that is not the row (BACKLOG #5735; see
        :meth:`claim_next_fifo`)."""
        ...

    def set_leader_epoch(self, epoch: int | None, *, lease_key: str | None = None) -> None:
        """Push this node's currently-held **leader epoch** (the H1 fencing token) into the store so a
        superseded ex-leader can be fenced **inside** the existing statement's own transaction.

        The engine calls this on **promotion** — and re-stamps it on every leader+running reconcile pass
        (ADR 0157 D2) — reading the value from the cluster coordinator
        (:meth:`ClusterCoordinator.current_epoch` / :meth:`ClusterCoordinator.lease_key`) and pushing it
        here, so the **store never imports the coordinator** (the one-way ARCH-6 dependency direction).

        ``epoch=None`` **OMITS THE GUARD ENTIRELY** — it means *no fence*, not "a safe null token", and
        the emitted SQL is then character-identical to pre-H1. That is why demotion deliberately does
        **not** clear it (ADR 0157 C4): clearing on demotion would disarm the guard at precisely the
        moment a superseded ex-leader is most likely to still be writing.

        With a non-``None`` epoch the server-DB backends splice a ``leader_lease.leader_epoch``
        comparison. Which statements carry it, and with which polarity, differs by backend — see
        :meth:`ClusterCoordinator.current_epoch` for the authoritative scope. It is **not** a general
        write fence.

        Cheap + synchronous (it only stamps cached state — no DB round-trip). A **no-op on SQLite**
        (single active node — no second writer to fence)."""
        ...

    async def warm_pool(self) -> None:
        """Pre-establish pooled connections so a connection-burst — notably the post-promotion delivery
        workers in active-passive HA — does not pay cold connects (TCP + TLS + login) on the hot path.
        It is a **recovery/drain optimization, not intake**: the inbound listener binds before this
        matters, so the engine fires it as a **background task** on graph start/promotion and never
        blocks listener bring-up on it.

        **Best-effort and safe by construction:** it leaves headroom below the pool maximum so a
        concurrent startup caller is never starved while connections are held, never strands a pooled
        connection (every connection it acquires is released even on timeout/cancellation), and never
        raises. A **no-op on SQLite** (a single connection — there is no pool to warm). The server
        backends share :func:`warm_pool_connections`."""
        ...

    async def require_rcsi_for_pooled(self) -> None:
        """Fail closed if this backend cannot guarantee the pooled claim's snapshot-read semantics
        (ADR 0066 §3.3). **Default: a no-op** — SQLite's process-wide lock totally orders producers
        and claimers (§3.5) and Postgres uses plain MVCC snapshots (§3.4), so neither has anything to
        verify. Only the SQL Server backend overrides it to hard-verify ``READ_COMMITTED_SNAPSHOT`` is
        ON and raise a :class:`RuntimeError` (with the DBA remediation statement) when it is OFF. The
        runner ``await``s this unconditionally at pooled ``start()`` so no ``isinstance`` reach is
        needed, and a raise always fails that start closed."""
        return None

    async def mark_done(
        self, outbox_id: str, now: float | None = None, *, reply_dropped: str | None = None
    ) -> bool:
        """Mark one delivered outbound row ``DONE``, with its ``delivered`` event, in one
        transaction. ``reply_dropped``, when given, is the detail of a ``reply_dropped`` event
        written in the same transaction: the partner answered 2xx and its reply body was over the
        byte bound and dropped (vault BACKLOG #3040 item 5). It carries the status and the bound,
        never a byte of the reply. Returns ``True`` when this call wrote the ``DONE`` flip and its
        events, and ``False`` when it wrote nothing: a vanished row, or a write the H1 fence rolled
        back (vault BACKLOG #3040 item 2). It does not check the row's status first, so a row some
        other writer already made ``DONE`` is written again and returns ``True``."""
        ...

    async def mark_batch_done(self, outbox_ids: Sequence[str], now: float | None = None) -> None:
        """Complete N delivered outbound rows in **one transaction** — the batch counterpart of
        :meth:`mark_done` (ADR 0082 / BACKLOG #134). All N were delivered by a single ``BHS``…``BTS``
        envelope send, so they flip ``DONE`` together: each writes its H2 idempotency-ledger row and
        ``delivered`` event, and the finalizer runs **once per distinct ``message_id``**. A vanished
        member is an idempotent per-row no-op. Atomic — a crash before commit rolls all N back to
        ``INFLIGHT`` and :meth:`reset_stale_inflight` recovers them in ``seq`` order for a byte-identical
        re-send."""
        ...

    async def complete_with_response(
        self,
        outbox_id: str,
        *,
        body: str,
        outcome: str,
        detail: str | None = None,
        response_headers: Mapping[str, str] | None = None,
        reingress_to: str | None = None,
        now: float | None = None,
    ) -> None:
        """Mark one outbound row delivered **and** persist the partner's captured reply (ADR 0013) in
        one atomic transaction — :meth:`mark_done` plus an immutable ``response`` row keyed
        ``(message_id, destination_name, response_seq)``. The delivery worker calls **exactly one** of
        this or :meth:`mark_done` per successful delivery (the capture XOR). The ``response`` table is
        invisible to disposition (the finalizer scans ``queue`` only), so a captured delivery finalizes
        ``PROCESSED`` exactly as a one-way one does. A row already ``DONE`` writes nothing and logs a
        WARNING (BACKLOG #5752), so a second completion never mints a second reply or re-ingress
        child; a vanished row writes nothing either. Neither case is reported to the caller.

        When ``reingress_to`` is set (Increment 2), the same transaction *also* inserts a drainable
        ``Stage.RESPONSE`` work-row on the named loopback inbound's lane (a token referencing the
        artifact) so the reply is re-ingressed; ``None`` is byte-identical to Increment 1 (no work-row).

        ``response_headers`` (BACKLOG #154) is the connector's captured **allow-listed** HTTP response
        headers; ``None``/empty stores ``NULL`` (byte-identical). It is JSON-encoded and encrypted at
        rest exactly like ``detail``, and surfaced back through :meth:`correlate_response` as
        :attr:`CapturedResponse.headers` (so a re-ingressed Handler reads it via
        ``response_get(dest).headers``). The store does not scrub it, because a scrub would rewrite
        the values a Handler reads back; ``docs/PHI.md`` section 3 says what covers it (BACKLOG
        #2984).

        ``detail`` is scrubbed and bounded by ``safe_text(detail, limit=200)`` before the cipher on
        every backend, as :meth:`record_ack_sent` does for its row (BACKLOG #2984)."""
        ...

    async def correlate_response(self, message_id: str) -> list[CapturedResponse]:
        """Every captured reply for ``message_id`` (ADR 0013), ordered by destination then
        ``response_seq`` (latest seq per destination = the authoritative reply). The PHI read surface
        behind the audited, body-gated ``GET /messages/{id}/responses`` route. Also returns the inbound
        ``ack_sent`` rows (ADR 0021): they sort under a sentinel synthetic ``destination_name`` disjoint
        from every real destination, so the outbound per-destination authoritative-reply ordering is
        unaffected."""
        ...

    async def record_ack_sent(
        self,
        *,
        message_id: str,
        inbound_name: str,
        ack_body: str | None,
        ack_code: str,
        ack_phase: str,
        outcome: str,
        detail: str | None = None,
        now: float | None = None,
    ) -> None:
        """Record the ACK/NAK MessageFoundry **returned** to an inbound sender — Corepoint's "Response
        Sent" (ADR 0021 §§1-6) — as an immutable ``kind='ack_sent'`` row on the ``response`` table,
        keyed to ``message_id`` under a sentinel synthetic ``destination_name`` (``\\x1fack:<inbound>``)
        provably disjoint from every outbound destination.

        Captured **synchronously** after the ingress commit, so it is finalizer-invisible (``response``
        is not a ``queue`` stage) and never NAKs the sender. **PHI fail-safe** (#120): a NAK passes
        ``ack_body=None`` → ``body`` is always ``NULL`` (the AE/AR frame quotes the offending field
        value); an AA ``ack_body`` is stored **only when the store is encrypted**, else ``body`` is
        ``NULL`` — so default-on capture never forces raw ACK PHI onto an unencrypted store. ``detail``
        is the ``safe_text``-scrubbed, bounded reason (encrypted). ``ack_code``/``ack_phase`` are non-PHI
        plaintext disposition metadata."""
        ...

    async def ingress_handoff(
        self,
        *,
        response_row_id: str,
        loopback_channel_id: str,
        correlation_depth_cap: int,
        control_id: str | None,
        message_type: str | None,
        summary: str | None,
        peek_failed: bool = False,
        peek_error: str | None = None,
        refused_raw: str | None = None,
        refused_metadata: Mapping[str, Any] | None = None,
        now: float | None = None,
    ) -> bool:
        """Consume one INFLIGHT ``Stage.RESPONSE`` work-row and produce the re-ingressed message+ingress
        row in one transaction (ADR 0013 Increment 2) — the re-ingress edge. A guarded ``DELETE`` of the
        work-row is the exactly-once commit, so a committed run is an idempotent no-op (``False``). The
        re-ingress worker peeks the loopback body and passes the derived metadata in. ``peek_error`` is
        the ERROR reason a ``peek_failed`` child records; ``None`` keeps the HL7-peek wording (BACKLOG
        #1914 passes the oversize reason). It must carry no byte of the body.

        ``refused_raw`` and ``refused_metadata`` are what the refused-body allowance decided to store
        for a ``peek_failed`` child (vault BACKLOG #4796): its ``raw`` in place of the whole reply,
        and keys merged into its engine-internal metadata. ``None`` stores the whole reply and adds
        nothing, as before. Both are ignored unless ``peek_failed``. Neither moves the child's
        content-addressed id, which still hashes the whole reply. Returns ``True`` if this call
        performed the handoff.

        **What a failed open or seal does (BACKLOG #5727).** A key service that gave no verdict, on
        any open or seal in the transaction, raises
        :class:`~messagefoundry.store.queue_tag.QueueOpenFault` with no cause or context, never a
        raw :class:`~messagefoundry.store.crypto.CipherError`; the transaction rolls back and the
        token stays claimed for its caller to re-pend. A reply or origin metadata cell that does
        not open for a reason that is the cell's, and origin metadata that does not parse, are
        dead-lettered: the token is consumed with its reference kept, so a replay can retry it once
        the cause is fixed. A token reference that does not open, or fails its tag, is dead-lettered
        the same way. Any other cipher error is raised as it is, at least the encrypt's invocation
        ceiling and an engine fault on the reply cell such as an ``AADComponentError``; the
        re-ingress step replaces what escapes with a fault that has no chain, named by its type and
        a cipher error's own text, before it reaches a log."""
        ...

    async def response_body_for_work_row(self, response_row_id: str) -> str | None:
        """The decrypted artifact body a ``Stage.RESPONSE`` work-row references (ADR 0013 Increment 2) —
        read by the re-ingress worker to HL7-peek the reply (in ``pipeline/``) before
        :meth:`ingress_handoff`. ``None`` if the row is gone or its reference is malformed. ``""``
        if the artifact row is missing, its body was erased, or the reply was empty: the peek needs
        no more, and :meth:`ingress_handoff` tells those three apart itself (BACKLOG #4996). A
        work-row whose ``payload`` fails its own queue tag is audited and alerted, then raises
        :class:`~messagefoundry.store.queue_tag.QueueTagError` (BACKLOG #5982)."""
        ...

    async def mark_failed(
        self, outbox_id: str, error: str, retry: RetryPolicy, now: float | None = None
    ) -> FailOutcome:
        """Reschedule one outbox row with exponential backoff, or dead-letter it once a finite
        ``max_attempts`` is exhausted. Returns a :class:`FailOutcome` read inside the write (vault
        BACKLOG #3211). Its ``retry_at`` is the row's new ``next_attempt_at`` (epoch seconds) on the
        retry branch: the runner arms a per-lane retry wake at that time (WS-C: with the long idle
        backstop, the retry re-claim no longer rides a short poll). Its ``dead`` is 1 when this call
        dead-lettered the row, and it names the row with the attempts the store read there. A row
        that no longer exists returns an empty outcome, and so does a final write the H1 fence
        rolled back.

        The retry branch re-pends a row only while it is ``inflight`` or ``pending`` (ADR 0157
        Amendment A, BACKLOG #2078, #2348, widened by owner ruling 2026-09-29). So a row a lease sweep
        or another writer already re-pended still takes this attempt's backoff, ``failed`` event and
        ``last_error``. A row some other writer already made DONE, DEAD or CANCELLED is left exactly
        as it is, and no ``failed`` event is written. The call still returns the retry time on that
        miss; an early wake claims nothing. The DEAD branch leaves a row already DONE, DEAD or
        CANCELLED as it is, and returns an empty outcome (ADR 0157 Amendment C, vault BACKLOG #4607
        step 6). It still dead-letters a PENDING row, which C2's lease-sweep case needs."""
        ...

    async def record_worker_death(
        self, outbox_id: str, cap: int, error: str, now: float | None = None
    ) -> WorkerDeathOutcome:
        """Count one death of the stage worker that was processing ``outbox_id``, and dead-letter
        the row once its count reaches ``cap`` (vault BACKLOG #4607 step 6; owner ruling 2026-11-04,
        "Yes, dead-letter it"). A death is a ``BaseException`` that is not an ``Exception``, ending
        the worker; the runner decides that, and never counts a cancellation, ``GeneratorExit``,
        ``KeyboardInterrupt`` or ``SystemExit``, nor a group none of whose members is a death.

        One transaction. It raises the row's ``worker_deaths`` by one only while the row is
        unresolved, ``inflight`` or ``pending`` (a Postgres lease sweep may have re-pended it before
        the death), and reads the count that increment left. Nothing else writes that column but a
        replay, which resets it with ``attempts``: no claim raises it, and no release, reschedule or
        ``reset_stale_inflight`` lowers it. So a batch tail claimed beside a dying row is never
        counted, and the count survives a restart. Below ``cap`` that is the whole write: the row
        stays as a death leaves it, and ``updated_at`` is untouched. At ``cap`` or above the same
        transaction dead-letters the row as :meth:`dead_letter_now` does, a ``dead`` event
        written and its message finalized. A row already DONE, DEAD or CANCELLED is never
        changed: the increment matches only an unresolved row and holds it locked until the
        commit (ADR 0157 Amendment C). On Postgres and SQL Server that dead-letter takes the
        fail-open resolve fence (ADR 0157 C1, C2); a fenced rejection rolls the whole transaction
        back, increment included, and re-pends a row still in flight (C3). The count loses that
        death and nothing raises it again, though the runner's ERROR line and the fence's WARNING
        and ``fenced_writes`` count still record it. So a row whose dead-letter is fenced needs
        more deaths than ``cap`` before a dead-letter lands.

        "Every time" therefore means across passes that each claimed the row anew: after a restart,
        or a Postgres lease reclaim, or, on a lane a per_lane worker drains, a respawn: the runner
        re-pends the rows the dead worker held before its replacement claims, so the row is
        re-claimed in the same process. A pooled serializer is not respawned, so on a pooled lane
        the row is re-claimed only after a restart or a lease sweep. A resolved row is not counted,
        and the empty
        :class:`WorkerDeathOutcome` comes back."""
        ...

    async def dead_letter_now(self, outbox_id: str, error: str, now: float | None = None) -> bool:
        """Force one outbox row terminal (``DEAD``) immediately — **fail-fast**, no retry consumed
        and no backoff. For deliveries that can never succeed as-is and must not hold the FIFO lane:
        a permanent partner reject (``AR``), an internal/code error under the error-and-continue
        policy, or an undecryptable payload. Replayable via the dead-letter API like any dead row.
        Contrast :meth:`mark_failed`, which reschedules with backoff (and only dead-letters once a
        finite ``max_attempts`` is exhausted).

        The row is read under a lock, and one already ``done``, ``dead`` or ``cancelled`` is left as
        it is, so a late failure never turns a delivered row DEAD and its message ERROR (ADR 0157
        Amendment D, BACKLOG #5724). Returns whether this call wrote the row: ``False`` for a
        resolved or vanished row, and for a write the H1 fence rolled back."""
        ...

    async def mark_batch_failed(
        self,
        outbox_ids: Sequence[str],
        error: str,
        retry: RetryPolicy,
        now: float | None = None,
    ) -> FailOutcome:
        """Re-pend (or dead-letter) N outbound rows that FAILED **as a unit** — the batch counterpart of
        :meth:`mark_failed` (ADR 0082). One disposition, decided from the head member's attempts and
        applied identically to every member, so all N re-pend to the same ``next_attempt_at`` (re-claimed
        as the identical contiguous prefix — strict FIFO preserved) or all dead-letter together. The
        head is the first member still open (the first present when every member is resolved), and
        the returned :class:`FailOutcome` names it, with
        the shared ``next_attempt_at`` as ``retry_at`` when rescheduled and the members written DEAD
        as ``dead``. An empty or wholly vanished batch returns an empty outcome, and so does a final
        write the H1 fence rolled back. On the
        retry branch a terminal member (neither ``inflight`` nor ``pending``) is skipped, event and
        all, as in
        :meth:`mark_failed`, and the shared retry time is returned even when every member was
        skipped. On the DEAD branch a member already ``done``, ``dead`` or ``cancelled`` is skipped
        the same way and is not counted in ``dead`` (ADR 0157 Amendment D)."""
        ...

    async def dead_letter_batch(
        self, outbox_ids: Sequence[str], error: str, now: float | None = None
    ) -> int:
        """Force N outbound rows terminal (``DEAD``) in one transaction — the batch counterpart of
        :meth:`dead_letter_now` (ADR 0082 ratified decision #1). A **permanent** envelope reject
        dead-letters all N together (atomic, no retry consumed); the operator replays the batch. A
        member already ``done``, ``dead`` or ``cancelled`` keeps its state, as in
        :meth:`dead_letter_now`. Returns how many rows this call wrote: 0 when none was open, or
        when the H1 fence rolled the write back."""
        ...

    # --- recovery / replay ---------------------------------------------------
    async def pending_depth(
        self, name: str, *, stage: str = Stage.OUTBOUND.value
    ) -> tuple[int, float | None]:
        """Backlog shape for one lane at ``stage``: ``(pending_count, oldest_created_at)`` — the number
        of rows still waiting and the enqueue time of the oldest (``None`` when empty). Lane key is
        stage-aware (``destination_name`` outbound, ``channel_id`` ingress). The workers use this to
        raise a ``queue_buildup`` alert when a lane stops draining. Cheap: a single COUNT + MIN."""
        ...

    async def inflight_by_lane(self, *, stage: str) -> dict[str, tuple[int, float]]:
        """The in-flight sibling of :meth:`pending_depth`, for every lane at ``stage`` at once
        (BACKLOG #1611 part B): ``{lane: (inflight_count, oldest_claimed_at)}``, with only lanes
        that hold an ``inflight`` row present.

        ``oldest_claimed_at`` is the smallest ``updated_at`` among the lane's in-flight rows. Every
        claim path writes ``updated_at`` in the statement that flips a row to ``inflight``, and
        nothing rewrites it while the row stays in flight, so it is the claim time.

        An in-flight row is invisible to :meth:`pending_depth`, so a row stranded by a fault between
        its claim and its handoff used to read as a healthy lane. The runner's in-flight watch now
        reads this age and pages the strand. This read recovers nothing: the row stays in flight until
        one of the store's existing recovery paths re-pends it, at least :meth:`reset_stale_inflight`
        at a restart. Lane key is stage-aware, as in :meth:`pending_depth`. One grouped read per
        stage: in-flight rows are bounded by what is being worked, so the result is small."""
        ...

    async def reply_wait_state(self, message_id: str, destination_name: str) -> ReplyWaitState:
        """Metadata-only state for one synchronous-reply wait tick (ADR 0154 D3): the message's own
        status, the awaited destination's outbound row states, and the highest committed
        ``response_seq`` for it.

        The inbound HTTP listener's sync-reply path polls this while a caller is blocked, so it must
        stay cheap and must decrypt **nothing** — see :class:`ReplyWaitState`, which also documents
        why the message status is returned alongside the rows rather than the rows being read alone.
        Returning ``latest_response_seq`` rather than the body is what keeps a tick metadata-only:
        the reply is fetched once, through :meth:`correlate_response`, after a row is proven
        committed."""
        ...

    async def reset_stale_inflight(
        self,
        now: float | None = None,
        *,
        stage: str | None = None,
        owned: OwnedLanes | None = None,
    ) -> int:
        """Return ``inflight`` rows (claimed before a crash) to ``pending``. ``stage=None`` (default)
        recovers every stage in one pass — the right startup behavior; pass a stage to scope it.

        ``owned=None`` (default) is the unconditional single-node recovery. Pass :class:`OwnedLanes`
        to scope recovery to the caller's config-graph lanes (ADR 0073): each stage is filtered by
        its lane key (``channel_id`` for ingress/routed/response, ``destination_name`` for
        outbound), so an engine shard restarting against a shared unified store recovers exactly its
        own crash residue and never re-pends a live sibling shard's in-flight rows. An empty owned
        set matches nothing for the stages it scopes."""
        ...

    async def dead_letter_missing_destinations(
        self, valid_names: set[str], now: float | None = None
    ) -> int: ...

    async def dead_letter_missing_handlers(
        self, valid_names: set[str], now: float | None = None
    ) -> int:
        """Dead-letter non-terminal **routed** rows whose ``handler_name`` left the registry (a removed
        handler no transform worker can run). The routed-stage parallel of
        :meth:`dead_letter_missing_destinations`; call once at startup. Returns the rows killed."""
        ...

    async def dead_letter_missing_inbounds(
        self, valid_names: set[str], now: float | None = None
    ) -> int:
        """Dead-letter non-terminal **channel-keyed** rows (ingress, routed, response) whose
        ``channel_id`` left the registry — a removed inbound for which no router, transform or
        re-ingress worker is spawned and whose lane no dispatcher claims. The third startup sweep
        beside :meth:`dead_letter_missing_destinations` and :meth:`dead_letter_missing_handlers`;
        call once at startup. ``valid_names`` is the WHOLE deployment's inbound names (an engine
        shard's own ``registry.inbound`` is only its slice). Returns the rows killed."""
        ...

    # --- process-in-place dedup ledger (ADR 0129, BACKLOG #142) --------------
    async def is_file_processed(self, *, channel_id: str, file_key: str) -> bool:
        """True iff the leave-in-place (``after_read='leave'``) source ``channel_id`` already ingested
        the file whose **HASHED** ``file_key`` is given. ``file_key`` is a derived id (sha256 of the
        file's path-relative-to-root + mtime/size) — **never** a cleartext path (which can embed an MRN).
        A single PK lookup on the ``processed_files`` table (HASHES/IDS-ONLY, stored in the clear, never
        logged at INFO+). Implemented on SQLite, Postgres, and SQL Server at parity."""
        ...

    async def has_untagged_processed_file(self, *, channel_id: str) -> bool:
        """True iff ``channel_id``'s ledger still holds a ``file_key`` with no scheme tag: a row
        written before BACKLOG #3424, which no release now writes. The runner asks so it can stop
        looking a file up under its bare digest once the age prune has removed the last such row."""
        ...

    async def record_processed_file(
        self, *, channel_id: str, file_key: str, now: float | None = None
    ) -> None:
        """Record that source ``channel_id`` has ingested the file identified by the HASHED ``file_key``
        — called **after** a successful emit, with the **file** (not each split message) as the dedup
        unit. Idempotent on the ``(channel_id, file_key)`` PK, so a crash-re-run is a no-op (the ledger
        is a pure side record, invisible to the finalizer). No body/PHI is ever passed here."""
        ...

    async def prune_processed_files(
        self, *, channel_id: str, older_than: float, keep_last: int, now: float | None = None
    ) -> int:
        """Bound the dedup ledger for one connection: delete rows recorded before ``older_than`` and any
        surplus beyond the newest ``keep_last``. Returns the number deleted. A re-poll of a
        pruned-then-re-seen file simply re-ingests it (a bounded duplicate — at-least-once)."""
        ...

    # --- streaming attachments (#149, ADR 0105 Phase 0) ----------------------
    async def put_attachment(self, chunks: Iterable[str], content_type: str) -> str:
        """Store a detached very-large document as content-addressed, per-chunk-sealed rows and return
        its ``ref`` (the sha256 of the verbatim concatenated plaintext). Identical content **dedups** to
        the same ref. The fresh attachment sits at ``refcount=0`` until the caller increfs (Phase 1).
        Raises :class:`~messagefoundry.store.store.StreamingAttachmentsUnsupported` on a backend whose
        :attr:`supports_streaming_attachments` is ``False``."""
        ...

    def read_attachment(self, ref: str) -> AsyncIterator[str]:
        """Yield the detached document's chunks back as decrypted plaintext in ``seq`` order — the exact
        verbatim slices that were put (Approach B: concatenating them reconstructs the OBX-5.5 value
        byte-for-byte). Raises :class:`KeyError` if the attachment does not exist."""
        ...

    async def attachments_for(
        self, message_id: str, *, include_inherited: bool = False
    ) -> Sequence[Row]:
        """The distinct attachments a single message holds — the operator read surface (#149, ADR 0105
        Phase 3b). One row per ``message_attachment`` linkage JOINed to its ``attachment`` header,
        carrying ``attachment_id`` (the sha256 content address), ``content_type``, and ``total_bytes``.
        **Metadata only — no chunk ciphertext is read or decrypted** (the bulky bytes ride
        :meth:`read_attachment`), so this stays cheap enough for the message-detail view. Returns ``[]``
        for a message with no detached document (or on a backend without the substrate).

        A link a child message inherited from its parent (BACKLOG #5099) is left out unless
        ``include_inherited`` is set, which only delivery's handle binding does. It grants no
        download through the child. Retention still releases it, as it releases any link, by
        reading the linkage itself rather than through this method."""
        ...

    async def attachment_incref(self, ref: str) -> None:
        """Add one live reference to an attachment (store-once refcount). Raises :class:`KeyError` if the
        attachment does not exist."""
        ...

    async def attachment_decref(self, ref: str) -> None:
        """Drop one reference and GC the attachment + all its chunks at refcount 0. Clamped at 0;
        tolerant of a missing ref (idempotent)."""
        ...

    async def sweep_orphan_attachments(self, *, older_than: float | None = None) -> int:
        """Reclaim orphaned attachment storage at startup (refcount-0 **and** header-less/incomplete
        chunks) so no PHI chunk accumulates at rest. Call once where :meth:`reset_stale_inflight` runs.
        Returns the number of attachments reclaimed.

        ``older_than`` (epoch seconds) reclaims only a refcount-0 attachment created before it. A
        process that shares the store with another passes it, because a sibling's ingest puts the
        attachment at refcount 0 and increfs it only in its later ingress commit (BACKLOG #5615).
        ``None`` reclaims every refcount-0 attachment."""
        ...

    async def release_message_attachments(self, message_id: str) -> None:
        """Release (decref + delete the linkage rows for) every attachment a single message holds, in one
        transaction (#149, ADR 0105 Phase 3a). Idempotent — a re-run finds the join rows gone and decrefs
        nothing, so a shared attachment a sibling message still references never underflows/GCs early.
        :meth:`purge_message_bodies` releases the whole eligible set via the same seam. Raises
        :class:`~messagefoundry.store.store.StreamingAttachmentsUnsupported` on a backend whose
        :attr:`supports_streaming_attachments` is ``False``."""
        ...

    # The operator mutations. Each takes a REQUIRED ``audit`` that builds the operator's audit row
    # from the result, and the row commits in the mutation's own transaction (BACKLOG #2624,
    # OperatorAudit). Required with no default, so a typed caller cannot run one and record nothing
    # by leaving the argument out, and each backend raises TypeError, before any write, on an
    # explicit ``None`` or anything not callable (BACKLOG #5069). ``enqueue_ingress`` keeps an
    # optional ``audit`` because it is also the live receipt path; see its docstring for what holds
    # the operator inject there. An ``OperatorAudit`` may still RETURN ``None`` for a result that
    # changed nothing, which records nothing; for a result that changed the store, a ``None``
    # return raises inside the transaction. Both are decided on ``store.OperatorAudit``.
    async def replay(
        self,
        message_id: str,
        now: float | None = None,
        *,
        audit: OperatorAudit[int],
    ) -> int: ...

    async def get_resend_record(self, resend_key: str) -> ResendKeyRecord | None: ...

    async def resend_to(
        self,
        *,
        message_id: str,
        to: str,
        idempotency_key: str,
        from_: str | None = None,
        body_override: str | None = None,
        now: float | None = None,
        audit: OperatorAudit[ResendOutcome],
        actor: str | None = None,
    ) -> ResendOutcome: ...

    async def reingress(
        self,
        *,
        origin_message_id: str,
        raw: str,
        idempotency_key: str,
        now: float | None = None,
        audit: OperatorAudit[ReingressOutcome],
        actor: str | None = None,
    ) -> ReingressOutcome: ...

    async def replay_dead(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        now: float | None = None,
        audit: OperatorAudit[int],
    ) -> int: ...

    async def cancel_queued(
        self,
        channel_id: str | None,
        destination_name: str,
        *,
        top_only: bool = False,
        now: float | None = None,
        audit: OperatorAudit[int],
    ) -> int:
        """``audit`` is REQUIRED (vault BACKLOG #3217), so every caller has to say what the purge
        records, and the row it returns commits in the cancel's own transaction. An
        :data:`OperatorAudit` may return ``None`` only for a purge that cancelled no row, which then
        records nothing; for one that cancelled a row, a ``None`` raises :class:`TypeError` inside
        the transaction (BACKLOG #5069). The API's purge paths both return a ``connection_purge``
        row for every call."""
        ...

    # --- read helpers (API / console) ----------------------------------------
    # Row sequences are returned as Sequence[Row] (covariant) so a backend may return its own row
    # type (e.g. aiosqlite.Row) — list[Row] would be invariant and reject that.
    async def get_message(self, message_id: str) -> dict[str, Any] | None: ...

    async def message_channel_id(self, message_id: str) -> str | None:
        """The message's ``channel_id``, or ``None`` when no such message exists. Plaintext only:
        it opens no cell, so a by-id read can check the caller's channel scope before
        :meth:`get_message` decrypts anything (BACKLOG #5969, #5981)."""
        ...

    async def message_metadata_json(self, message_id: str) -> str | None:
        """The message's **decrypted** ``metadata`` JSON (ADR 0081), or ``None`` when absent/unknown.

        A lightweight read for the delivery worker's per-message dynamic HTTP headers (#68): it decrypts
        ONLY the small metadata column, never the raw PHI body ``get_message`` would. Returns the full
        metadata object (engine-internal + ``user`` keys); the caller extracts the ``user`` bag with
        :func:`~messagefoundry.store.metadata.user_metadata`."""
        ...

    # ``allowed_channels`` is a REQUIRED keyword on every read below that takes it (BACKLOG #2627).
    # ``None`` still means every channel, but a caller must now write it, so a route that forgets the
    # scope fails mypy rather than reading the whole estate. Engine-internal callers pass ``None``.
    async def list_messages(
        self,
        *,
        channel_id: str | None = None,
        status: str | None = None,
        message_type: str | None = None,
        control_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
        allowed_channels: Sequence[str] | None,
        received_from: float | None = None,
        received_to: float | None = None,
    ) -> Sequence[Row]: ...

    async def count_messages(
        self,
        *,
        channel_id: str | None = None,
        status: str | None = None,
        message_type: str | None = None,
        control_id: str | None = None,
        allowed_channels: Sequence[str] | None,
        received_from: float | None = None,
        received_to: float | None = None,
    ) -> int: ...

    async def search_messages(
        self,
        spec: SearchSpec,
        *,
        channel_id: str | None = None,
        status: str | None = None,
        message_type: str | None = None,
        control_id: str | None = None,
        limit: int = 50,
        allowed_channels: Sequence[str] | None,
    ) -> MessageSearchResult:
        """Scan-and-decrypt content search (ADR 0046 #51): metadata pre-filter in SQL, then decrypt +
        match each candidate body in memory off the event loop — the only mechanism that works while the
        store cipher is on (the at-rest bytes are per-row random-nonced AES-GCM ciphertext). What the
        scan cap bounds (rows held in memory, since BACKLOG #2068) is stated once, on
        ``MessageStore.search_messages``."""
        ...

    async def list_dead(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
        allowed_channels: Sequence[str] | None,
    ) -> Sequence[Row]: ...

    async def count_dead(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        allowed_channels: Sequence[str] | None,
    ) -> int: ...

    async def list_replay_targets(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        allowed_channels: Sequence[str] | None,
    ) -> list[tuple[str, str]]:
        """The distinct ``(channel_id, destination_name)`` pairs for which :meth:`replay_dead`
        would re-queue at least one row, sorted, under the :meth:`count_dead` filters and
        ``allowed_channels`` scope. So a dead row whose body retention erased, or a pass-through
        marker, names no pair: replay skips both. ``GET /dead-letters`` returns this set as
        ``DeadLetterList.replay_targets`` (BACKLOG #1743 step 2)."""
        ...

    async def outbox_for(self, message_id: str) -> Sequence[Row]: ...

    async def outbox_payloads_for(self, message_id: str) -> Sequence[Row]:
        """Like :meth:`outbox_for` but the rows also carry the **decrypted transformed ``payload``**
        (PHI body) per destination — the #14 parity-comparison read path. Kept separate from
        :meth:`outbox_for` so the metadata-only message-detail view never decrypts bodies; the API
        gates this on ``MESSAGES_VIEW_RAW`` and audits every access."""
        ...

    async def events_for(self, message_id: str) -> Sequence[Row]: ...

    # --- connection events (Corepoint-style transport/lifecycle log, #46) -----
    async def record_message_event(
        self,
        message_id: str,
        event: str,
        *,
        destination: str | None = None,
        detail: str | None = None,
        now: float | None = None,
    ) -> None:
        """Append one ``message_events`` row with a caller-supplied kind (ADR 0154 D8).

        Lives on this protocol rather than :class:`AuditStore` because ``message_events`` is the
        per-message **disposition timeline** — queue-domain, the sibling of
        :meth:`record_connection_event` — not the tamper-evident ``audit_log``. That placement is also
        what lets ``pipeline/`` reach it through the store it already holds, with no cast.

        Before this there was **no** public message-event writer: ``_event`` is private to each
        backend and only ever called inside a store-owned transaction, so neither ``pipeline/`` nor
        ``transports/`` could record a disposition event at all.

        ``event`` is validated against :data:`MESSAGE_EVENT_KINDS` at runtime — the static
        literal-call-site guard in ``tests/test_phi_logging_inventory.py`` AST-walks for a *constant*
        first argument and therefore cannot see a kind forwarded through here."""
        ...

    async def record_connection_event(
        self,
        *,
        connection: str,
        transport: str,
        direction: str,
        kind: str,
        peer_host: str | None = None,
        message_id: str | None = None,
        reason: str | None = None,
        now: float | None = None,
    ) -> None:
        """Append one **metadata-only** connection event to the ``connection_event`` log (#46): a
        listener's lifecycle and pre-ingress refusals, a poll source's rejects, and the outbound lane
        transitions. ``kind`` must be one of
        :data:`messagefoundry.connection_events.CONNECTION_EVENT_KINDS`, the one vocabulary the
        connectors, this store and the web console's filter share; an undeclared kind raises
        :class:`ValueError` on every backend (BACKLOG #1624).

        It is a **pure observer**: a single short INSERT in its own transaction, touching no ``queue``
        row and calling no finalizer, so it can never pin a message's disposition or inflate received
        counts (``connection_event`` is invisible to ``_maybe_finalize_message``, which scans ``queue``
        only). ``message_id`` is a nullable, **non-FK** correlation hint (set only for outbound lane
        events). ``reason`` is ``safe_text``-scrubbed (#120) and encrypted at rest on every backend; the
        raw frame / message body is **never** passed here. The caller (runner) wraps every emit
        fail-soft, so a store error here can never wedge a listener or delivery lane."""
        ...

    async def record_connection_events(self, events: Sequence[ConnectionEventWrite]) -> None:
        """Append a burst of connection events in **one** transaction (BACKLOG #1731), each row
        scrubbed, sealed and AAD-bound exactly as :meth:`record_connection_event` does it. The runner's
        drainer calls this with whatever was already queued, so the cost is one commit per burst
        rather than one per event. All-or-nothing: a failure writes none of the burst. An empty
        sequence writes nothing.

        All-or-nothing is a TRANSACTION guarantee and nothing more: a caller that would rather keep
        the writable rows of a refused burst has to re-submit them itself, one at a time. What such
        a caller then does with the rows that still fail is its own policy, not this method's."""
        ...

    async def list_connection_events(
        self,
        *,
        connection: str | None = None,
        kinds: Sequence[str] | None = None,
        since: float | None = None,
        limit: int = 100,
        offset: int = 0,
        before_id: int | None = None,
        allowed_channels: Sequence[str] | None,
    ) -> list[ConnectionEvent]:
        """Read connection events newest-first, optionally filtered by ``connection``, an ``kinds``
        allow-set, and a ``since`` timestamp. ``reason`` is decrypted at the boundary. The read accessor
        for the engine ``GET /events`` route + the console "Event Log" page; runs on the
        lockfree read path. ``limit`` is clamped server-side. ``offset`` skips that many rows of the
        same filtered, scoped, ordered set (BACKLOG #2438); :meth:`connection_event_extent` is its
        total. ``before_id`` keeps only rows whose ``id`` is below it. The order is by ``ts``, but an
        ``id`` is assigned on insert, so pinning ``before_id`` holds a pager to one snapshot even
        when a burst flush inserts an older ``ts`` among the rows already paged. On Postgres and SQL
        Server with more than one writer the pin is close and not exact: an id is assigned at
        insert but seen at commit, so a slower transaction can commit an id below the pin after
        the first page counted.

        ``allowed_channels`` applies the same per-channel RBAC scope as :meth:`list_dead` /
        :meth:`list_messages`: ``None`` = all channels (no restriction); a set restricts the read to
        **inbound**-direction events whose ``connection`` is in the allow-set, and **excludes every
        outbound-direction event** (an outbound spans channels, so a channel-scoped caller must not see
        shared-outbound topology — the same boundary ``connection_metadata``/``test``/``purge`` enforce);
        an empty set matches nothing."""
        ...

    async def connection_event_extent(
        self,
        *,
        connection: str | None = None,
        kinds: Sequence[str] | None = None,
        since: float | None = None,
        before_id: int | None = None,
        allowed_channels: Sequence[str] | None,
    ) -> tuple[int, int]:
        """``(total, newest id)`` of the set :meth:`list_connection_events` pages through for the
        same filters, ``before_id`` and ``allowed_channels`` scope, with no ``limit`` or ``offset``
        (BACKLOG #2438). The newest id is 0 for an empty set. One query, so the pager's snapshot
        and its total come from one read."""
        ...

    # --- operator alert-state (resolvable alert instances, ADR 0044 #56) ------
    async def upsert_alert_instance(
        self,
        *,
        event_type: str,
        connection: str,
        severity: str,
        reason: str | None = None,
        escalation_tier: int = 0,
        now: float | None = None,
        raised_by: str | None = None,
    ) -> None:
        """Record/fold one operator-alert occurrence into a resolvable ``alert_instance`` (ADR 0044),
        de-duped on ADR 0014's ``(event_type, connection)`` throttle key: if a live (``open`` or
        ``acknowledged``) instance for the key exists, bump ``last_seen`` + ``count`` (refresh
        ``severity``/``reason``; an acknowledged instance stays acknowledged); otherwise insert a fresh
        ``open`` row. ``escalation_tier`` (#81, ADR 0133) is the notifier's occurrence-driven escalation
        level for this fire — persisted **monotonic** within an open instance (``MAX``), reset on reopen.

        A **pure observer** (like :meth:`record_connection_event`): a single short upsert in its own
        transaction, touching no ``queue`` row and calling no finalizer, so it can never pin a message's
        disposition. ``reason`` is ``safe_text``-scrubbed (#120) and encrypted at rest on every backend;
        no message body is ever passed here. The caller (the ``_emit`` chokepoint) wraps it fail-soft, so
        a store error here can never wedge a delivery worker.

        ``raised_by`` names the writer of this raise, stored on the instance as its newest raiser
        (BACKLOG #4916): the notifier passes its per-process random id, and
        :meth:`resolve_alert_instances_fenced` reads it."""
        ...

    async def list_active_alert_instances(
        self,
        *,
        limit: int = 200,
        allowed_channels: Sequence[str] | None,
        suspended_until_after: float | None = None,
    ) -> list[AlertInstance]:
        """Read **open + acknowledged** alert instances newest-``last_seen`` first — the read accessor for
        the ``GET /alerts/active`` route. Runs on the lockfree read path; ``limit`` clamped server-side.
        ``allowed_channels`` applies the same per-channel RBAC scope as :meth:`list_connection_events`
        (``None`` = all; a set restricts to instances whose ``connection`` is in the allow-set).
        ``suspended_until_after`` set reads only those whose ``suspended_until`` is later than it, so the
        notifier's suspend prime is not crowded out by unsuspended rows (vault BACKLOG #3100 item 14)."""
        ...

    async def summarize_active_alert_instances(
        self, *, allowed_channels: Sequence[str] | None
    ) -> AlertSummary:
        """The count + worst severity of **open + acknowledged** instances across the WHOLE of the
        caller's scope (BACKLOG #1564) — the nav alert bell's read, which a page of rows cannot answer.

        Same active predicate and same ``allowed_channels`` scope as
        :meth:`list_active_alert_instances`, so the aggregate can never report an alert the caller may
        not read. It takes no ``limit`` by design; see :class:`AlertSummary` for why a bounded one was
        the defect, and for why severity is maximised by RANK in SQL and never by name. Lockfree read.
        """
        ...

    async def set_connection_flag(
        self,
        connection: str,
        direction: str,
        *,
        flagged: bool,
        audit: AuditAppend,
        now: float | None = None,
    ) -> None:
        """Set or clear the operator's object-of-interest flag on ``connection`` in ``direction``
        (BACKLOG #2623), with ``audit`` appended in the same transaction, so a failed append changes
        nothing. Setting a flag already set, or clearing one that is not, still appends the row: the
        audit log records what the operator asked for.

        Two calls, from any process on the store, run one after the other: a server backend takes
        its audit lock before the flag statement and holds it to the commit, and SQLite has one
        writer. So the flag matches the newest row a call appended, unless something outside the
        store writes the table (ADR 0007, amendment of 2026-10-31).

        On a server backend each lock wait the flag statement makes on the table is bounded at
        :data:`CONNECTION_FLAG_LOCK_TIMEOUT_SECONDS`, since the audit lock is held while it waits.
        Past it the call raises :class:`ConnectionFlagLockTimeout`, with nothing written, once the
        transaction has rolled back and released the audit lock. Where that rollback fails, the
        connection is discarded instead, and the audit lock is held until the server ends that
        session. The constant's comment says what the bound covers, and ADR 0007, amendment of
        2026-10-31, at least what it does not."""
        ...

    async def list_connection_flags(self) -> set[tuple[str, str]]:
        """Every ``(connection, direction)`` holding the flag (BACKLOG #2623).

        The dashboard rows are the one reader, and ``tests/test_connection_flag_readers.py`` fails on
        a second it can see. No engine path acts on a row, so nothing here checks one against the
        graph: a row that names no connection matches no dashboard row."""
        ...

    # The four operator alert mutations below take a REQUIRED ``audit`` (vault BACKLOG #3217). The
    # row is appended in the mutation's own transaction, and only when the change applied, so a
    # failed append changes nothing and an unknown or resolved id writes no row.
    async def ack_alert_instance(
        self, alert_id: int, *, actor: str, audit: AuditAppend, now: float | None = None
    ) -> bool:
        """Acknowledge a live instance (``open``/``acknowledged`` → ``acknowledged``), recording
        ``acked_by``/``acked_at``. Idempotent. Returns ``True`` iff a non-resolved instance with this id
        existed (so the API 404s a resolved/unknown id)."""
        ...

    async def resolve_alert_instance(
        self, alert_id: int, *, audit: AuditAppend, now: float | None = None
    ) -> bool:
        """Resolve a live instance (``open``/``acknowledged`` → ``resolved``), recording ``resolved_at``.
        Returns ``True`` iff a non-resolved instance with this id existed."""
        ...

    async def resolve_alert_instances_for(
        self, *, event_type: str, connection: str, now: float | None = None
    ) -> int:
        """Auto-resolve the live instance(s) for a ``(event_type, connection)`` key on the inverse
        lifecycle signal (e.g. ``connection_restored``). Returns the count resolved."""
        ...

    async def open_alert_generations(
        self, *, event_type: str, connection: str | None = None
    ) -> list[AlertGeneration]:
        """The live (``open`` or ``acknowledged``) instances of ``event_type``, for one
        ``connection`` or for every one, as :class:`AlertGeneration` pairs (BACKLOG #3269). Lockfree
        read; no reason cell is read."""
        ...

    async def resolve_alert_instances_fenced(
        self,
        *,
        event_type: str,
        connection: str,
        raised_by: str,
        seen: AlertGeneration | None,
        now: float | None = None,
    ) -> int:
        """Auto-resolve the key's live instance only when its newest raise is one the resolving
        writer had seen or wrote itself (BACKLOG #4916): it is the instance ``seen`` names, at most
        ``seen.count`` raises in, or its newest raise carries ``raised_by``. A raise another writer
        wrote after ``seen`` was read keeps it open. Returns the count resolved. No clock is
        compared."""
        ...

    async def resolve_alert_generation(
        self, *, alert_id: int, through_count: int, now: float | None = None
    ) -> int:
        """Resolve instance ``alert_id`` only while it is live and its ``count`` is at most
        ``through_count`` (BACKLOG #3269). Returns 1 when it resolved, 0 when the row was already
        resolved, unknown, or has taken a raise since its generation was read. No clock is compared,
        so a raise from another process that lands first keeps the row open whatever its clock."""
        ...

    async def suspend_alert_instance(
        self, alert_id: int, *, until: float, audit: AuditAppend, now: float | None = None
    ) -> AlertInstance | None:
        """Windowed suspend (#143, ADR 0044 amendment): set ``suspended_until`` on a live instance so its
        NOTIFICATIONS are muted until that epoch. **Notification-only** — status/count/visibility are
        untouched (the open condition stays on the dashboard; only the notify is muted for the window).
        Returns the updated instance (for the API echo + seeding the sink's suspend cache), or ``None``
        if the id is unknown or already resolved."""
        ...

    async def resume_alert_instance(
        self, alert_id: int, *, audit: AuditAppend, now: float | None = None
    ) -> AlertInstance | None:
        """Clear a windowed suspend (#143) so re-alerts resume immediately. Idempotent. Returns the
        updated instance, or ``None`` if unknown / already resolved."""
        ...

    async def get_alert_instance(
        self, alert_id: int, *, allowed_channels: Sequence[str] | None
    ) -> AlertInstance | None:
        """Read one alert instance by id (any status), RBAC-scoped like
        :meth:`list_active_alert_instances` — the API echo after an ack/resolve. ``None`` if unknown or
        outside the caller's channels."""
        ...

    async def count_open_alerts_by_connection(self) -> dict[str, int]:
        """The **open** (not acknowledged, not resolved) instance count per ``connection`` — backs
        ``ConnectionRow.alerts_active`` (ADR 0044 D4). Lockfree read."""
        ...

    async def purge_alert_instances(self, *, older_than: float, now: float | None = None) -> int:
        """Age-DELETE **resolved** instances whose ``resolved_at`` predates ``older_than`` (ADR 0044 D5
        retention) — metadata-only, never an open/acknowledged instance. Returns the number purged."""
        ...

    async def stats(self) -> dict[str, int]: ...

    async def in_pipeline_depth(self) -> int:
        """Count of NOT-DONE rows (status ``pending``|``inflight``) across **every** stage
        (ingress + routed + outbound + response, the last a captured reply that still owes its
        re-ingress, BACKLOG #5670) — a whole-pipeline drain gauge, vs :meth:`stats` which sees only
        the outbound stage. Lets a consumer tell a true drain from a stalled router/transform."""
        ...

    async def staged_intake_depth(self, *, limit: int | None = None) -> int:
        """Count of NOT-DONE rows (``pending``|``inflight``) at the **ingress and routed** stages only,
        across every lane of this ONE store -- the staged backlog the ``[inbound].max_staged_depth``
        intake pause bounds (BACKLOG #290, slice 2). The outbound stage is left out on purpose: one
        partner's down destination must not pause intake for every other feed. Store-global, so every
        engine shard sharing a unified store reads the same number.

        ``limit`` caps the count: the result is ``min(count, limit)``, and the read stops scanning at
        ``limit`` rows. The pause only needs to know "over the bound or not", and an uncapped COUNT
        would cost the most exactly when the backlog is largest."""
        ...

    # --- at-rest key rotation (PHI.md §3, ASVS 11.2.2) -----------------------
    async def reencrypt_to_active(self, *, batch: int = 500) -> int: ...

    async def recheck_reseal_outcome(self) -> ResealOutcome:
        """Read the re-sealed tables again, as :meth:`reseal_outcome` then returns them; store.py's
        ``MessageStore.recheck_reseal_outcome`` states the contract (vault BACKLOG #5635)."""
        ...

    def reseal_outcome(self) -> ResealOutcome:
        """What the last :meth:`reencrypt_to_active` left sealed under a key other than the active
        one: the user, role, approval and directory-map seals its re-seal passes did not move
        (vault BACKLOG #5635). A side result, so ``reencrypt_to_active`` keeps its count; empty
        before one has run, and always empty on a store with no in-process seal key."""
        ...

    # --- per-key AES-GCM invocation bound (ASVS 11.3.4) ----------------------
    async def add_cipher_invocations(self, key_id: str, count: int) -> int:
        """Atomically add ``count`` invocations to ``key_id``'s persisted total; return the new total.

        The one accounting primitive behind the persisted per-key AES-GCM invocation bound: block
        reservations, the close-time settlement, and the DR backup codec's post-run aggregate all go
        through it. Atomic, so every process sharing this one unified store — engine shards,
        ``[cluster]`` HA nodes, an offline ``rotate-key`` — charges the same row. See
        :mod:`messagefoundry.store.gcm_bound`."""
        ...

    async def cipher_invocations(self, key_id: str) -> int:
        """``key_id``'s persisted cumulative invocation total (0 when the key has no row yet)."""
        ...

    async def checkpoint_cipher_invocations(self, *, settle: bool = False) -> int | None:
        """Reconcile the live cipher's spend against its persisted reserve; return the cumulative total,
        or ``None`` when the store's cipher carries no bound (identity / ``vault_transit``). See
        :func:`messagefoundry.store.gcm_bound.checkpoint_invocations`."""
        ...

    # --- cross-process upload-quota reservation (ASVS 2.3.4) -----------------
    async def reserve_upload_quota(
        self,
        uploader_id: str,
        reservation_id: str,
        *,
        size_bytes: int,
        max_files: int,
        max_total_bytes: int,
        stale_after: float = UPLOAD_RESERVATION_STALE_AFTER,
    ) -> bool:
        """Atomically reserve ONE in-flight upload slot for ``uploader_id``, named
        ``reservation_id``; return whether it applied. The cross-process half of the per-uploader
        upload quota, and not the whole decision: the caller decides after reserving, from
        :meth:`upload_quota_in_flight` plus a fresh disk scan (BACKLOG #1941).

        **Why the store owns this.** ``UploadStore._quota_lock`` is an ``asyncio.Lock``, so it is
        per-event-loop and therefore per-process. Engine sharding is the built, shipped, default
        scaling axis and nothing partitions ``uploads_dir`` per shard, so N shards over one directory
        hold N independent locks and each can overshoot the budget by one file. Every shard sits on
        the ONE unified store (ADR 0063 — and ``require_unified_store`` makes a server DB mandatory
        past one engine shard), so these rows are authoritative for all of them.

        **What is counted here, and what is not.** The files already ON DISK are counted by the
        caller's sidecar scan, which is uncached and therefore already fleet-visible. The gap this
        closes is only the uploads IN FLIGHT on other shards — reserved but not yet landed, so
        invisible to any scan. The caller passes its remaining HEADROOM (cap minus what its scan
        observed) as ``max_files`` / ``max_total_bytes``; the store holds only the in-flight rows.

        **One row per reservation (vault BACKLOG #3180).** The reserve applies only if the
        uploader's live reservations plus this one fit inside the headroom; otherwise nothing is
        written and this returns ``False``. A headroom that cannot fit one slot is refused before
        the store is touched. The caller mints ``reservation_id``, so it can pay the slot back with
        :meth:`release_upload_quota` even when it never learned whether the reserve committed.

        ``stale_after`` bounds a leak: a process killed between reserve and release never releases.
        Before the add, every reservation of this uploader whose own clock is older than
        ``stale_after`` seconds is deleted. Each reservation has its own clock, which only its own
        reserve and :meth:`touch_upload_quota` move, so a leaked slot is reclaimed once its window
        passes however active the uploader stays. Which clock "now" is, per backend, is stated in
        ``messagefoundry.uploads.UploadQuotaError`` (BACKLOG #3256). A live save keeps its slot by
        touching it (BACKLOG #2648). When the reclaim does take a live slot, it can only restore the pre-ledger
        behaviour (an overshoot bounded by the number of concurrent writers), never something
        worse."""
        ...

    async def release_upload_quota(self, *, uploader_id: str, reservation_id: str) -> None:
        """Pay back ``uploader_id``'s reservation ``reservation_id`` by deleting its row (vault
        BACKLOG #3180).

        Idempotent, and it touches no other reservation, so it is safe after a reserve whose outcome
        is unknown: a reserve that never committed leaves no row, and this deletes nothing. A row
        held by another uploader is left alone. The caller names the uploader, as it does to
        :meth:`reserve_upload_quota`, so a backend that serializes per uploader takes that lock
        without first reading the row to learn whose it is (vault BACKLOG #3740 item 10)."""
        ...

    async def touch_upload_quota(self, reservation_id: str) -> None:
        """Move the reservation's clock to now, never backwards, so a slow save keeps its slot past
        ``stale_after`` (BACKLOG #2648). A no-op once the reservation is released or reclaimed.
        Never backwards, so a touch after the clock is stepped back cannot make a reservation look
        older than its last stamp. Which clock "now" is, per backend, is stated in
        ``messagefoundry.uploads.UploadQuotaError`` (BACKLOG #3256)."""
        ...

    async def upload_quota_in_flight(self, uploader_id: str) -> tuple[int, int]:
        """``(files, bytes)`` currently reserved in flight for ``uploader_id``, as stored; ``(0, 0)``
        when the uploader has no reservation. A plain read that writes nothing.

        The caller reserves, THEN reads this, THEN scans the disk (BACKLOG #1941). That order is what
        makes the cross-shard quota hold; ``messagefoundry.uploads.UploadQuotaError`` carries the
        argument. Read raw on purpose, with no staleness filter: dropping a reservation here could
        only let an upload through, never refuse one."""
        ...

    # --- retention / purge + maintenance (PHI.md §8) -------------------------
    async def purge_message_bodies(
        self,
        *,
        older_than: float,
        now: float | None = None,
        connection_cutoffs: Mapping[str, float] | None = None,
    ) -> int:
        """Null PHI message bodies received before ``older_than`` (keeping the message ROW — the Mirth
        Data-Pruner pattern — while blanking its PHI columns, ``metadata`` included, ASVS 14.2.7).
        ``connection_cutoffs`` (#34, ADR 0027) optionally overrides the cutoff per ``channel_id``
        (``float('-inf')`` = keep forever); default empty ⇒ a single global cutoff, byte-identical to
        the prior behaviour. Returns the number purged."""
        ...

    async def strip_embedded_documents(
        self,
        *,
        older_than: float,
        now: float | None = None,
        connection_cutoffs: Mapping[str, float] | None = None,
        min_bytes: int = 0,
        content_types: Mapping[str, str] | None = None,
    ) -> StripResult:
        """Strip bulky base64 embedded documents from stored message bodies **in place** (#47, ADR 0042):
        replace each ``mfb64:v1:`` carriage value / HL7 OBX-5 ED embed with a small self-describing
        tombstone (size + content-type + pruned ts) via the codec, keep the surrounding message
        byte-stable + parseable, and set the message's ``documents_pruned`` flag. Eligibility mirrors
        :meth:`purge_message_bodies` (per-connection-or-global cutoff AND not in-flight); ``min_bytes``
        skips a sub-threshold embed; ``content_types`` (channel_id -> declared content_type) labels a
        bare-mfb64 tombstone. Idempotent (an already-tombstoned body is skipped). Returns a
        :class:`StripResult` (counts + bytes reclaimed; no message content).

        Every backend runs it through :func:`~messagefoundry.store.document_strip.run_strip_pass`
        (BACKLOG #5651); its module docstring states the batching and the write-back guard, and
        what the guard does and does not cover on each backend."""
        ...

    async def purge_dead_letters(
        self,
        *,
        older_than: float,
        now: float | None = None,
        connection_cutoffs: Mapping[str, float] | None = None,
    ) -> DeadLetterPurge:
        """Null dead-lettered bodies updated before ``older_than`` (their own window), at **every
        stage** — a dead ``ingress``/``routed`` row carries the full raw body and is reached here
        (#1188, ASVS 14.2.7), not only a dead ``outbound`` row. ``connection_cutoffs`` (#34, ADR 0027)
        optionally overrides the cutoff per ``destination_name`` (``float('-inf')`` = keep forever);
        default empty ⇒ a single global cutoff. A row with a NULL ``destination_name`` (ingress, routed,
        response) always takes the global window. Returns a :class:`DeadLetterPurge` (BACKLOG
        #4996)."""
        ...

    async def purge_state(self, *, older_than: float, now: float | None = None) -> int:
        """Delete transform-state entries (ADR 0005) last written before ``older_than`` (age-based
        retention). Returns the number purged. Off unless ``[retention].state_max_age_days`` is set.

        The cutoff premise (BACKLOG #5734): the retention runner passes ``older_than`` at least a whole
        day back (it calls this only when the integer ``state_max_age_days`` is above zero), so it lies
        well behind every state write in flight, and such a write's row is newer than the cutoff and
        survives the DELETE. The PostgreSQL and SQL Server backends rest one thing on that premise:
        keeping cached a key published while the pass runs. A caller passing a cutoff near the present
        could leave a cached value whose row the DELETE removed."""
        ...

    async def purge_connection_events(self, *, older_than: float, now: float | None = None) -> int:
        """Delete connection-event rows (#46) older than ``older_than`` (age-based — they are metadata
        with no body to null and no FK). Returns the number purged. Driven by the
        ``[retention].connection_event_retention_hours`` override, else the message-body window."""
        ...

    async def purge_search_presets(self, *, older_than: float, now: float | None = None) -> int:
        """Delete saved-search presets (ADR 0136) last edited **or used** before ``older_than``.

        The stored ``criteria`` is the operator's own content/``field_value`` needle — PHI-shaped by
        construction (PHI.md §2, PL-2) and encrypted at rest — so it needs a window like every other
        PHI tier (ASVS 14.2.7). The whole ROW is deleted rather than blanked: a preset's entire payload
        IS its criteria, so nulling would leave the console listing a recallable-but-broken preset. It
        backs no count and carries no disposition, so count-and-log does not reach it (the same
        reasoning that already permits :meth:`purge_state` / :meth:`purge_connection_events` to delete).

        Keys on **last-USED** (#306, amending ADR 0136 / ADR 0027): the cutoff is compared against the
        LATER of ``updated_at`` (written by :meth:`upsert_search_preset`) and ``last_used_at`` (written
        by :meth:`get_search_preset`), so a preset an operator runs daily but never re-saves is kept.
        The greatest-of-two is null-safe on every backend — a row that predates the column
        (``last_used_at`` NULL) still ages out on ``updated_at`` alone. Returns the number purged. Off
        unless ``[retention].search_preset_days`` is set."""
        ...

    async def purge_reference_snapshots(
        self, *, older_than: float, declared: Collection[str], now: float | None = None
    ) -> int:
        """Delete ORPHANED reference snapshots — sets no longer declared in config — synced before
        ``older_than``. Returns the number of ``reference`` rows deleted.

        ``reference.value`` is a versioned lookup snapshot (ADR 0006) and can hold patient-keyed rows,
        so PHI.md §2 classifies it **PL-2**. Before ASVS 14.2.7 it had **no purge path at all**: a set
        dropped from config left its fully-decryptable snapshot in the store indefinitely, replaced only
        by the next sync's build-new-then-flip — which never comes for a set nobody declares any more.

        **Orphan-scoped by design, and that limit must be stated rather than glossed.** A set that IS
        declared is never touched however old its ``synced_at``, because its snapshot is live data the
        engine serves. So the normal case — a wired set holding live PHI — is still purged by nothing.
        That is an honest residual, not a closed cell; do not let a classification table describe this as
        `rides <window>`, which would machine-bless a false claim.

        **``declared`` must be non-empty and implementations MUST reject an empty one.** An empty
        collection reads as "every set is abandoned", so a caller that loaded a registry declaring zero
        reference sets — a subset ``--config``, a per-team split, a harness redirect pointed at the real
        DB — would wipe every snapshot in the store. Absence-based guards fail open by construction, so
        this one is positive-signal: an empty ``declared`` is a programming error, not an instruction.
        Worse, ``ReferenceSyncRunner`` deliberately does **not** advance ``synced_at`` when a source
        fetch fails, so the victim would be precisely the last-good snapshot of a still-wired set whose
        source is merely down.

        **Eligibility must be re-asserted INSIDE the delete statement**, not read first and trusted. The
        caller computes ``declared`` outside any store lock, so a config reload can commit a fresh
        patient-keyed snapshot between the decision and the delete; a purge that then fires deletes live
        data and the set goes present-but-empty, returning ``None`` from ``reference(name).get(k)``
        silently. Do not assume any backend's own locking closes this — the race is at the caller level
        on all three.

        **The ``reference_version`` pointer row SURVIVES.** Deleting it is invisible to
        :meth:`converge_reference_cache`, which only adds/updates names present in a fresh read, so a
        cluster follower would keep serving the purged PHI from RAM forever. Keeping the pointer costs a
        row and makes the set read as present-but-empty; that trade is deliberate and recorded."""
        ...

    async def wal_checkpoint(self) -> bool | None:
        """Truncate the SQLite ``-wal`` file. ``True`` when no ``-wal`` frames remain (an in-memory
        or non-WAL SQLite store has none), ``False`` when the checkpoint could not finish (vault
        BACKLOG #2619), and ``None`` on a server backend, whose method is a no-op."""
        ...

    async def vacuum(self) -> None: ...

    # --- at-rest posture (M5) -------------------------------------------------
    def cipher_info(self) -> CipherInfo:
        """The **non-secret** at-rest cipher posture (M5): whether encryption is on and, if so, the
        active key's **fingerprint** (``active_key_id``) — never key bytes. The public accessor the M5
        ``GET /security/posture`` route reads instead of reaching a backend's private ``_cipher``."""
        ...

    def cipher(self) -> Cipher:
        """This store's **live** at-rest cipher instance.

        For a caller that must encrypt/decrypt under the store's DEK from OUTSIDE the store — today only
        the ADR 0134 uploaded-logs :class:`~messagefoundry.uploads.UploadStore`. It must share THIS
        instance rather than build a second one from the same key material: the AES-GCM invocation bound
        (ASVS 11.3.4) is per-instance state, so a second instance would neither charge the key's
        persisted ``cipher_meta`` row nor see the fleet cumulative — it would keep encrypting under a key
        this cipher has already fail-closed on at 2**32. ``build_store_cipher`` remains for the
        store-LESS construction path (tests / embedding with no engine), where there is no bound to share.

        Holding the object is not itself a secret exposure: it exposes no key bytes (the DEK is zeroized
        at construction; only the one-way fingerprint and OpenSSL's internal copy survive)."""
        ...

    # --- store health / metrics ----------------------------------------------
    async def db_status(self) -> DbStatus: ...

    async def table_occupancy(self) -> Mapping[str, bool]:
        """The store's own tables, read from the database's catalog rather than from this build's
        DDL, mapped to whether each holds a row. A table in :data:`SCHEMA_SEED_FILTERS` reads as
        held only when it holds a row past the one a schema build seeds. Names are exactly as the
        catalog stores them.

        Which tables: on SQLite, the main schema's tables in ``sqlite_master`` less virtual
        tables (whose module may not be loaded here) and SQLite's own ``sqlite_*``; a virtual
        table's shadow tables are ordinary tables there and count. On Postgres, the ordinary and
        partitioned tables in the schema of the store's own ``schema_meta`` (as ``search_path``
        resolves it), less the tables an extension owns (PostGIS's ``spatial_ref_sys``). On SQL
        Server, the tables in the schema of the store's own ``schema_meta`` (as ``OBJECT_ID``
        resolves it), less those SQL Server ships and external ones. On both server backends no
        ``schema_meta`` means no tables.

        What it cannot see, at least: rows a row-level security policy (Postgres) or a security
        policy filter (SQL Server) hides from this login, which read as empty and raise nothing;
        and on SQL Server a table whose metadata the login may not see, which ``sys.tables`` does
        not list. SQL Server alone raises :class:`TableCensusIncomplete` unless the login holds
        ``VIEW DEFINITION`` on the whole schema. That grant lists a table a table-level ``DENY``
        of ``SELECT`` covers, which then fails its probe; it does not show that no table-level
        ``DENY`` of ``VIEW DEFINITION``, or of a permission that covers it such as ``CONTROL``,
        hides one. SQLite and Postgres make no such check. A listed table that
        cannot be read raises the driver's error. Existence only: no cell is read except the two
        plaintext integers a seed filter compares (``global_session_epoch.id`` and ``.epoch``),
        so an open under a throwaway key decrypts nothing (vault BACKLOG #3411)."""
        ...

    def pool_status(self) -> PoolStatus | None:
        """A read-only snapshot of this backend's connection pool, or ``None`` on a backend with no
        pool (SQLite). The **server-only** observability surface behind ``/status``'s additive ``pool``
        field (B11): the PRIMARY ``acquire_wait`` percentiles (the connection-scale wall — they grow
        monotonically with worker contention once the pool saturates) plus a secondary size/idle
        occupancy boolean. Synchronous + cheap (it reads the live pool's size/idle accessors + a
        snapshot of the in-process acquire-wait histogram — no DB round-trip), and additive: an older
        client deserializes ``/status`` unchanged because the field defaults ``None``. Returns ``None``
        on SQLite (no pool)."""
        ...

    def claim_proc_status(self) -> ClaimProcStatus | None:
        """The ADR 0114 sub-lever A stored-procedure-claim startup-gate verdict, or ``None`` when
        this backend has no such lever (AC-6: SQL Server is the only one that reads its flag, whose
        literal name this module therefore does not write) or that flag is off. AC-7's **degraded
        gauge** — the surface an operator can actually see the degraded
        state on (``/status``, ``/metrics``, the console store panel); before it existed the whole
        signal was one WARNING at ``open()``. Synchronous + free (three attributes the gate recorded
        once at open — no DB round-trip), read-only, and additive: the ``/status`` field defaults
        ``None``, so an older client deserializes it unchanged."""
        ...

    async def integrity_check(self) -> tuple[bool, str]: ...

    async def connection_metrics(
        self, *, since: float, now: float | None = None, rate_window: float = 60.0
    ) -> ConnectionMetrics:
        """Per-channel inbound and per-(channel_id, destination_name) outbound aggregates for the
        connections dashboard. A pass-through marker is not a delivery, so it is in no destination's
        aggregate (BACKLOG #5614)."""
        ...

    async def delivery_latency_histogram(
        self, *, buckets: Sequence[float], now: float | None = None
    ) -> Sequence[LatencyHistogram]:
        """Per-(channel_id, destination_name) delivery-latency histogram over outbound rows that
        reached status='done'. Latency = updated_at - created_at (seconds), clamped to >= 0 (clock-
        skew guard). bucket_counts are CUMULATIVE (Prometheus le semantics). Read-only; runs off the
        event loop. A pass-through marker is not a delivery and is excluded, as it is from
        :meth:`connection_metrics`' destinations (BACKLOG #5614)."""
        ...


class AuditStore(Protocol):
    """The audit log + PHI-view trail (tamper-evident hash chain)."""

    async def record_view(
        self, message_id: str, *, actor: str | None = None, now: float | None = None
    ) -> None: ...

    async def record_audit(
        self,
        action: str,
        *,
        actor: str | None = None,
        channel_id: str | None = None,
        detail: str | None = None,
        client: str | None = None,
        now: float | None = None,
    ) -> None:
        """Append a general audit row (the PHI-access + admin-action trail).

        ``client`` is the caller's network address (ADR 0150) — the "from where" an incident responder
        needs to trace an action to a host. It is threaded EXPLICITLY from the request: API callers pass
        ``client_ip(request)``; engine-internal writes (background workers, ``system`` actions) omit it
        and the column is NULL. NULL means "no client was in scope", never "unknown" — an ambient
        carrier (ContextVar) was rejected precisely because it inherits into ``asyncio.create_task``
        workers and would stamp an unrelated operator's address onto ``system`` rows.

        The address is inside the tamper-evident hash chain, as one of the fixed, typed fields each
        row's digest covers, so NULL and an empty address are different rows -- see
        :func:`~messagefoundry.store.store.audit_row_hash`."""
        ...

    async def recent_audit_of(self, actions: Sequence[str], *, limit: int) -> list[dict[str, Any]]:
        """Up to ``limit`` newest audit rows whose ``action`` is one of ``actions``, newest first, each
        a dict of ``id``, ``ts``, ``actor``, ``action`` and ``detail``; empty when none match or
        ``actions`` is empty.

        The start reads its config baseline through this (vault BACKLOG #2597): one seek per action
        on the ``(action, id)`` index, so it stays cheap on a long chain, and enough rows that a row
        the start cannot use can be passed over for an older one. Every value is a bound
        parameter."""
        ...

    async def list_audit(
        self,
        *,
        limit: int = 50,
        actor: str | None = None,
        action: str | None = None,
        since: float | None = None,
        until: float | None = None,
        exclude: AuditExclusion | None = None,
        before_id: int | None = None,
        offset: int = 0,
    ) -> Sequence[Row]:
        """Most-recent-first audit entries, optionally scoped (BACKLOG #170).

        ``exclude`` leaves rows out inside the query, before ``limit`` and ``offset`` (BACKLOG
        #1131, #2438): an API read by a caller without ``users:manage`` passes the lock rows here.
        Internal readers pass nothing and see every row. Excluding first is what keeps a page from
        skipping or repeating a row, and what makes :meth:`count_audit` the total a reader can page.

        The optional filters — ``actor`` (exact identity), ``action`` (exact event type), and an
        inclusive time window ``since <= ts <= until`` (``ts`` is the epoch-float audit column on
        every backend) — are ANDed. Every value is passed as a bound parameter (never interpolated),
        so an attacker-influenced filter can never inject SQL. Ordering, ``limit``, and the hash-chain
        read semantics are unchanged; passing no filter is byte-identical to the limit-only query.

        ``before_id`` is a keyset cursor (vault BACKLOG #2776): only rows whose ``id`` is below it.
        A reader pages the trail newest first by passing the last ``id`` of one page as the next
        page's ``before_id``, so it never holds more than one page; ``GET /audit/export`` does this.
        ``offset`` skips that many rows of the filtered set instead, for a numbered pager (BACKLOG
        #2438); ``GET /audit`` and the console's ``/ui/audit`` page this way.
        """
        ...

    async def count_audit(
        self,
        *,
        limit: int | None,
        actor: str | None = None,
        action: str | None = None,
        since: float | None = None,
        until: float | None = None,
        exclude: AuditExclusion | None = None,
        before_id: int | None = None,
    ) -> int:
        """How many rows :meth:`list_audit` would return for the same arguments, counted in the
        database rather than read (vault BACKLOG #2776). ``GET /audit/export`` records it in its
        ``audit.export`` row before the body, when its first page alone cannot settle the count.
        ``limit=None`` counts every matching row, the total a paged reader compares its window
        against (BACKLOG #2438)."""
        ...

    async def security_events_for_user(
        self, username: str, *, limit: int = 100, offset: int = 0, until: float | None = None
    ) -> Sequence[Row]:
        """``username``'s own ``auth.*`` rows (``ts``, ``action``, ``detail``), newest first.
        ``offset`` pages them, and ``until`` keeps only rows whose ``ts`` is at most it, so a pager
        that passes its first page's newest ``ts`` reads one snapshot while new rows arrive
        (BACKLOG #2438). The pin is a ``ts`` and not an ``id`` because an ``audit_log`` id is
        global: the gap between two of a user's ids would count every other account's rows.
        Rows older than the account's own ``created_at`` are left out, and so is every row when no
        account holds ``username``, because ``actor`` is a reusable name (BACKLOG #1152)."""
        ...

    async def count_security_events_for_user(
        self, username: str, *, until: float | None = None
    ) -> int:
        """How many rows :meth:`security_events_for_user` pages through for ``username`` and the
        same ``until``, with no ``limit`` or ``offset`` (BACKLOG #2438)."""
        ...

    async def create_pending_approval(
        self,
        *,
        approval_id: str,
        operation: str,
        params: str,
        requester: str,
        requester_user_id: str,
        requested_at: float,
        expires_at: float | None,
        audit: AuditAppend | None = None,
        on_repeat: Callable[[str], AuditAppend] | None = None,
    ) -> str:
        """Persist a high-value action awaiting a distinct second approver (dual-control, 2.3.5).
        Returns the id of the row that holds the request: ``approval_id``, or an open request's id
        when ``on_repeat`` joins this one to it.

        ``audit``, when given, is appended to the audit chain in the SAME transaction as the INSERT,
        so the request and its ``approval.requested`` row commit or roll back together, then teed
        off-box (vault BACKLOG #2255). Its timestamp is the store's own clock.

        ``on_repeat``, when given, makes a repeat file nothing (vault BACKLOG #2445). If an OPEN
        request matches -- the same ``operation``, the same ``params`` text, the same
        ``requester_user_id``, still ``pending`` and unexpired at ``requested_at`` -- no row is
        inserted, ``audit`` is not written, and ``on_repeat(<that request's id>)`` is appended
        instead, in the same transaction; that id is returned. The oldest match wins. The check and
        the insert are one serialized step on every backend, so two concurrent repeats file one
        request between them. The match includes the requester because the requester of record is
        whose authority the release re-checks; ``ApprovalGate.guard`` says more.

        ``requester_user_id`` is the **authorization key** and ``requester`` is the display label
        (BACKLOG #1540). :meth:`~messagefoundry.api.approvals.ApprovalGate.approve` is the source of
        record for why the name cannot serve as the key; this is the store-side contract that follows
        from it, and every backend's schema comment points here rather than restating it:

        * ``requester_user_id`` is **required on every call**. No caller legitimately lacks it, and a
          row written without one can never be approved.
        * The column is declared **nullable** on all three backends, so the ``ALTER`` lands on a
          pre-existing table. It is **not** backfilled: after a rename the stored name may belong to
          somebody else, so resolving it to an id would key the refusal on the wrong person -- the
          exact error the column exists to remove.
        * A NULL is therefore refused **fail closed** at approve time, never fallen back from.

        **The row is sealed (BACKLOG #2592).** It is written through one helper per backend, with an
        integrity seal over every column. A repeat joins only an open request whose seal holds; a
        match that fails is logged and the request is filed on its own."""
        ...

    async def get_pending_approval(self, approval_id: str) -> Row | None:
        """One request with every column, its seal included, or ``None``. Unchecked:
        ``ApprovalGate`` checks the seal where it reads a request (BACKLOG #2592)."""
        ...

    async def list_pending_approvals(self, *, now: float, limit: int = 100) -> Sequence[Row]:
        """Open (``pending``, unexpired) requests, newest first. Each row projects at least ``id``,
        ``operation``, ``params``, ``requester``, ``requester_user_id`` (BACKLOG #2460: the queue
        marks the caller's own requests by it), ``requested_at``, ``status``, ``approver``,
        ``decided_at`` and ``expires_at``. Every read here projects every column, ``claim_owner``
        and ``seal`` included, so the gate can check each row's seal (BACKLOG #2592)."""
        ...

    async def list_interrupted_approvals(self, *, limit: int = 100) -> Sequence[Row]:
        """Released requests at status ``interrupted``, OLDEST
        first (BACKLOG #1562). Kept apart from :meth:`list_pending_approvals` so "pending" keeps its
        one meaning: awaiting a second approver. An interrupted row is awaiting an operator's record
        of what happened, so no expiry applies to it; it stays listed until it is resolved.

        Oldest first because these rows never expire: past ``limit`` rows, a newest-first read would
        hide the rows that have waited longest, and nothing would ever bring them back. Oldest first,
        a row past the cap appears as the ones before it are resolved.

        Projects the same columns as the pending queue."""
        ...

    async def decide_pending_approval(
        self,
        approval_id: str,
        *,
        status: str,
        approver: str | None,
        decided_at: float,
        from_status: str = "pending",
        audit: AuditAppend | None = None,
        claim_owner: str | None = None,
        from_claim_owner: ClaimOwnerGuard = ANY_CLAIM_OWNER,
    ) -> bool:
        """Move a request from ``from_status`` to ``status`` in one guarded UPDATE. ``True`` iff
        this call moved it, which is what guards a double decision.

        ``audit``, when given, is appended to the audit chain in the SAME transaction, and only
        when the row moved: a transition that matched no row writes no audit row. A failed append
        rolls the transition back, so the gate never sees a moved row without its audit row, nor
        the reverse (vault BACKLOG #2255). The row is teed off-box after the commit. Its timestamp
        is the store's own clock, not ``decided_at``.

        ``claim_owner``, when given, is written to the row's ``claim_owner`` column in the same
        UPDATE; ``None`` leaves the column as it is (BACKLOG #1562). The approval gate passes it on
        the claim (``pending`` to ``executing``): it names the engine process that will run the
        operation, so that process can recognise its own claims after a restart
        (``ApprovalGate.reconcile_after_restart``). Engine shards and cluster nodes share one store,
        and the owner is what keeps one process from settling a sibling's live release.

        ``from_claim_owner``, when not :data:`~messagefoundry.store.store.ANY_CLAIM_OWNER`, also
        guards the move on the row's ``claim_owner`` reading exactly that value, ``None`` meaning
        no owner, checked on the row read in the write (BACKLOG #1562). An operator's settle of a
        stranded release passes the owner it judged, so the move lands only on the row it judged.

        **The move checks the row's seal first (BACKLOG #2592).** It reads the row, and raises
        :class:`~messagefoundry.store.row_seal.RowSealError`, writing nothing, when the seal does
        not verify, so a row changed outside the store is never re-sealed. Otherwise it writes the
        moved row and a new seal, guarded on the status and the seal it read."""
        ...

    async def reject_seal_failed_approval(
        self,
        approval_id: str,
        *,
        approver: str,
        decided_at: float,
        seal_read: object,
        audits: Sequence[AuditAppend],
    ) -> bool:
        """Move a ``pending`` request whose row FAILS its integrity seal to ``rejected`` (BACKLOG
        #3638; owner ruling 2026-10-26). ``True`` iff this call moved it.

        The narrow exception to :meth:`decide_pending_approval`'s rule that a failing row is never
        written. Without it such a request could not be closed at all, and with
        ``[approvals].expiry_hours = 0`` it never expires. It reads the row in the write and moves
        it only while it reads ``pending``, still carries ``seal_read`` (the seal value the caller
        read, exactly as read) and fails its seal; a sound row, a missing one, one changed since
        the caller's read or one in any other status is left alone and ``False`` returned. The
        UPDATE writes the status ``rejected`` as a literal, guarded in the SQL on
        ``status = 'pending'`` and on ``seal_read``, so it can never move a row to ``executing`` or
        ``approved``, and it is parameterized. It sets ``approver``,
        ``decided_at`` and a tombstone seal (``store.approval_tombstone``), which covers only the
        id, the status, the approver and the decision time, under a kind of its own: it never
        vouches for the params or the requester, and the row keeps failing its approval seal.

        ``audits`` are appended in the SAME transaction, only when the row moved, so the move, the
        ``integrity.authority_seal_failed`` row and ``approval.rejected`` land together or not at
        all. They are teed off-box after the commit."""
        ...

    async def list_executing_approvals(
        self,
        *,
        claim_owner: str | None = None,
        not_claimed_by: str | None = None,
        limit: int = 1000,
    ) -> Sequence[Row]:
        """Released requests still claimed as ``executing``, OLDEST claim first (BACKLOG #1562).

        ``claim_owner``, when given, keeps only the rows that owner claimed and the rows with no
        owner, filtered in SQL so other owners' rows cannot push them past ``limit``.
        ``not_claimed_by`` is its complement for a sibling scan: only rows some OTHER owner
        claimed, never an unowned row, so the caller's own rows cannot push a sibling's past
        ``limit`` either. Passing both raises :class:`ValueError`.

        Projects every column, as :meth:`list_pending_approvals` does; ``decided_at`` is when it
        was claimed. Read at startup by ``ApprovalGate.reconcile_after_restart``,
        which settles the rows this process owns and reports the rest. An ``executing`` row is
        normally short-lived, so the cap is generous; oldest first so a row stuck longest is never
        the one past it."""
        ...

    async def count_unsealed_approvals(self) -> int:
        """How many ``pending``, ``executing`` or ``interrupted`` requests carry no integrity seal
        (BACKLOG #2592). A keyed open names the count."""
        ...

    async def reseal_approval_records(self) -> tuple[int, int]:
        """Re-seal every approval request under the active key, for ``rotate-key`` (BACKLOG
        #2592). Returns ``(re-sealed, refused)``; one that fails its seal is left as it is. A
        ``rejected`` tombstone (BACKLOG #3638) that holds as a tombstone is given one under the
        active key and counted re-sealed, never refused."""
        ...

    async def audit_anchor(self) -> tuple[int, str]: ...

    async def verify_audit_chain(
        self,
        *,
        expected_anchor: tuple[int, str] | None = None,
        expected_prefix: tuple[int, str] | None = None,
        expected_rows: Sequence[tuple[int, str]] | None = None,
    ) -> AuditVerdict: ...

    async def roll_audit_key_epoch(self) -> tuple[bool, str]:
        """``rotate-key``'s audit step (BACKLOG #1904, ADR 0193): open a range of the audit chain under
        the ACTIVE key. Verifies the whole chain first and refuses on a break; then appends one range row,
        MAC'd under the active key, carrying a digest of the range it closes, so that range stays
        provable after its key is dropped. Rewrites no existing row. A no-op when the current range is
        already under the active key (verified first, BACKLOG #1945) or the store holds no key and
        its chain is keyless. Run offline. Returns ``(ok, message)``."""
        ...

    def audit_chain_unkeyed(self) -> bool:
        """True when this store holds a keying secret but its audit chain on disk holds KEYLESS
        rows (BACKLOG #1905, vault BACKLOG #2594).

        Observed once, at open, by ``load_audit_chain``: a key or isolated-module MAC is in hand,
        ``audit_log`` already has rows, and the row at sequence number 1 is not a genesis row
        naming its key.
        A store that holds a key requires every audit row keyed, so ``verify_audit_chain`` reports
        that chain as broken. The open does not re-key the rows -- that would bless whatever they
        say today -- and no command does. New rows on this handle are keyed under the active key. A
        store with no key at all returns False: that chain is keyless by the audited at-rest
        opt-out, which ``security_loosenings()`` already reports."""
        ...

    def audit_append_refusal(self) -> str | None:
        """Why an audit append on this handle would be refused now, or ``None`` (BACKLOG #1916).

        Answered without appending and without reading the log: it is the KEY check every append
        makes, so a command that writes other rows before its audit row can refuse before its first
        write instead of leaving that write unaudited. The case that needed it is a keyed chain
        opened with no key in hand: its genesis row names a key, so the handle refuses to add a
        keyless row to it. An append makes one more check this does not: it reads the newest row,
        and refuses when that row's sequence number has no successor."""
        ...

    async def has_prior_backup_history(self) -> bool:
        """True iff the audit log carries at least one ``dr_backup`` row — the #102 server-DB DR-seed
        gate's "restored, not freshly-bootstrapped" signal. A ``dr_backup`` row is written on every
        leader-gated backup SUCCESS (the run that PRODUCES a seed archive), so a server DB restored from
        an operating primary carries ≥1, and the engine starts no backup pass on a passive DR
        standby (vault BACKLOG #5712). A fresh/unrestored DR DB (non-empty only because
        provisioning, engine startup and operator sign-in wrote to it) can still carry one: what
        writes it is stated once at ``BackupRunner``'s ``dr_paused``
        (``messagefoundry.pipeline.dr_backup``). Read-only (a single indexed existence check), all backends.
        NOTE: this proves prior backup history, NOT vintage/completeness of a DBA-managed restore
        (see BACKLOG #102 residuals)."""
        ...


class AuthStore(Protocol):
    """Users, roles, sessions, and AD-group mappings — the contract :class:`AuthService` uses.

    Segregated from the queue/message contract so the auth subsystem cannot reach inbox/outbox rows.
    """

    # --- users ---------------------------------------------------------------
    async def create_user(
        self,
        *,
        user_id: str,
        username: str,
        auth_provider: str,
        display_name: str | None = None,
        email: str | None = None,
        password_hash: str | None = None,
        must_change_password: bool = False,
        password_generated: bool,
        directory_object_id: str | None = None,
        now: float | None = None,
        adopt_notify_email: bool = True,
        notify_email: str | None = None,
        audits: Sequence[AuditAppend],
        role_ids: Sequence[str] = (),
        assigned_by: str | None = None,
    ) -> None:
        """Insert one account row, and its ``role_ids`` as its role rows.

        ``password_generated`` is REQUIRED, with no default, so every caller states whether the
        credential it writes is engine-generated (ADR 0197 Amendment A). It is one of the two writers
        of a hash; a caller that forgot it would ship every created account lockable, which is the
        population the amendment exists for. A row flagged generated must carry a hash
        (``store.check_password_generated``).

        ``notify_email`` is seeded from ``email`` through ``seed_notify_email`` unless
        ``adopt_notify_email`` is ``False``, which binds NULL and keeps ``email`` as the profile
        mirror. The directory birth passes ``False`` for a ``mail`` the address form would not
        suggest (BACKLOG #2014); every other caller keeps the default. ``notify_email``, when given,
        is bound as the notification address instead: an administrator's checked address for a
        directory account created without a sign-in (BACKLOG #2021).

        ``role_ids`` are written in the SAME transaction too, each assigned at the row's creation
        time by ``assigned_by``, as :meth:`set_user_roles` writes them, so no account commits
        without the roles it was created with (BACKLOG #5968). An id with no ``roles`` row as the
        write's check reads it raises :class:`UnknownRoleError`, and a role deleted after that read
        fails the ``user_roles`` foreign key with the driver's integrity error; either way nothing
        is written.

        ``audits`` are appended to the audit chain, in order, in the SAME transaction as the INSERT,
        so the account and its records commit or roll back together, then teed off-box (BACKLOG
        #2100, #2221)."""
        ...

    async def get_user(self, user_id: str) -> UserRecord | None: ...

    async def get_user_by_username(self, username: str) -> UserRecord | None: ...

    async def get_user_by_directory_object_id(self, object_id: str) -> UserRecord | None:
        """The account bound to this directory-immutable identifier, or ``None`` (BACKLOG #1471).

        **The identification read for a directory login.** ``sAMAccountName`` is a *label*: a
        directory frees a deleted account's name and may reissue it to a different person, so
        resolving a login by name let the new holder adopt the departed operator's row — and with it
        the ``user_id`` that uploaded-file ownership, the per-uploader quota and saved search presets
        all key on. This is the AD leg of what ``(issuer, sub)`` does for OIDC.

        **A NULL binding is never adopted by name.** A row whose ``directory_object_id`` is NULL is
        not this method's to return, and ``auth/service.py`` refuses a login whose presented id
        disagrees with the row holding its username rather than writing the id onto it. Backfilling
        on first sight was the alternative and is rejected: it leaves the recycle window open for
        every account that has not signed in yet, which is the hole being closed.

        Written at account creation (``create_user``), never updated afterwards — the directory's id
        for an account does not change, and a *row* that needs a different one is a different account.

        **IT DIVERGES FROM ITS FEDERATED SIBLING ON EXACTLY ONE POINT, and the difference is the
        source of the claim, not a disagreement about strictness.** ``set_user_federated_subject``
        binds ``(issuer, sub)`` on FIRST PRESENTATION (ADR 0142), because the engine never holds that
        pair until an IdP presents it — there is no other moment at which a binding could be created.
        The directory id is different in kind: the engine READS it itself, from its own service-account
        search, at the instant the row is created. Because it is available at creation, an account
        that lacks it was created without a directory read, and accepting one later would be accepting
        it on the strength of a name — which is the thing being replaced.
        """
        ...

    async def set_user_username(
        self,
        user_id: str,
        username: str,
        *,
        expected_username: str,
        now: float | None = None,
        audits: Sequence[AuditAppend],
    ) -> bool:
        """Refresh the **cached** username on a directory-backed row (BACKLOG #1532).

        **A COMPARE-AND-SET ON THE OLD NAME (BACKLOG #2290).** The write lands only while the row
        still holds ``expected_username``, the name the caller read before it decided to rename.
        Returns ``True`` only when that row was updated. ``False`` means nothing was written: the
        row is gone, another caller changed its name first, or another row holds ``username``. The
        caller re-reads to tell those apart.

        **``audits`` are appended only when the write lands, in its transaction (BACKLOG #3018
        step 7).** So no rename commits without its row, and a write that matched nothing appends
        none. Before this the caller wrote its row after the commit, and a failed write there left
        a moved name with no row; the next refresh saw the new name and wrote nothing, so no row
        ever followed. An append that fails rolls the rename back and raises
        :class:`~messagefoundry.store.store.UsernameAuditAppendError`, whose ``cause`` is the
        append's own error, so a caller can tell it from an integrity error the UPDATE raised.

        Two refreshes of one row can run at once, a sign-in and a reconciler pass. Both read the old
        name, so without the compare both would write, and both would audit and notify one rename.
        With it the second write matches no row. SQLite serialises writers. PostgreSQL at READ
        COMMITTED, and SQL Server under its row lock, re-check a blocked UPDATE's ``WHERE`` against
        the row the winner committed. That last step rests on each backend's documented locking, not
        on a measurement here: the concurrent test runs on SQLite, and the live PostgreSQL and SQL
        Server legs exercise the stale-name case in sequence.

        **This is a cache refresh, not a rename operation, and the distinction decides who may call
        it.** Since BACKLOG #1471 a directory login identifies its row by ``directory_object_id``, so
        ``users.username`` stopped being that row's key and became what it now is: a display and audit
        label, mirrored from the directory's ``sAMAccountName``. The directory owns the value. This
        method is how the engine copies a new one down after the directory reports it -- on the login
        path and on the ADR 0079 reconciler's pass.

        **NO OPERATOR SURFACE CALLS THIS, DELIBERATELY.** An administrator who could set this field
        could point a MessageFoundry row at a directory account it is not bound to, which is the
        privilege transfer BACKLOG #1471 exists to close, re-introduced through a route. The value an
        operator would type is one the directory already knows; the engine reads it rather than
        accepting it. The same argument governs the id itself: there is no setter for
        ``directory_object_id`` and this method is not a way to grow one.

        **A NAME ANOTHER ROW HOLDS IS A NO-OP, NOT AN ERROR.** ``username`` is ``NOT NULL UNIQUE`` on
        all three backends, so a plain ``UPDATE`` to a taken name raises a backend-specific integrity
        error -- three different exception types for one condition, on a path whose caller is a
        background loop. Each implementation therefore guards the write inside the statement, so the
        collision leaves the row alone and the caller's pass continues.

        **THE GUARD NARROWS THE RACE; IT DOES NOT CLOSE IT, AND THIS DOCSTRING USED TO SAY OTHERWISE.**
        It claimed the in-statement guard "keeps the race between that check and this write from
        surfacing as a 500". That is false. Measured on live PostgreSQL 16 in this method's own
        autocommit shape, **about 60% of contended pairs raise** -- the mechanism, the counts and
        their caveats live once, beside the statement, in ``store/postgres.py``'s copy of this method.

        It mattered because this is the contract every backend is written against, and a promise of
        concurrency safety made at the protocol level is the kind of false premise a later caller
        builds on. **So the contract is the weaker one: a collision is a no-op SEQUENTIALLY, and an
        implementation MAY still raise its own integrity class under concurrency.** It must not be
        relied on not to. The residual is absorbed at the call site
        (``AuthService._refresh_cached_username``) by MRO name, the way the ADR 0068 section 4
        duplicate-label race and the BACKLOG #1256 federated-subject bind already are. The
        compare-and-set above does not change this: it settles two writers of the SAME row, and this
        race is between two rows wanting one name.

        Local accounts are out of scope by construction -- nothing routes a local row here -- and the
        engine has no other writer of this column after ``create_user``.
        """
        ...

    async def list_users(self) -> Sequence[UserRecord]:
        """Every account except each one whose row does not parse and whose id cell is empty or not
        text, which is left out. Any other whose row does not parse
        (:func:`~messagefoundry.store.store.listed_users` says which) is listed as
        :meth:`~messagefoundry.store.store.UserRecord.unreadable_row`, whose fields other than the
        id are invented (BACKLOG #5505); the single-row user readers raise
        ``RowSealError`` for such a row instead."""
        ...

    async def count_users(self) -> int: ...

    # ``must_change_password`` DEFAULTS TO TRUE, and the default is a security control rather than a
    # style choice (BACKLOG #1245). Passing False is what records the credential claim in
    # ``users.password_claimed_at``, and that stamp is write-once and monotonic -- once set it can
    # never be undone. Its one reader, WP-3 auto-retirement, went with the first-run account (ADR
    # 0183 Amendment A), but the stamp still records who chose the credential. So the DANGEROUS
    # branch must never be the one a caller gets by omission. With False as the default a caller
    # that simply forgot the keyword would silently stamp a claim on an account nobody claimed,
    # which is the very shape #1245 documents. Every existing caller passes the argument
    # explicitly, so this default is unreachable today -- it exists to bound the NEXT caller.
    #
    # ADR 0197: a password change also clears BOTH locks and both failure counts, and zeroes the
    # second-step cycle count, because the password those failures proved is gone. The sign-in cycle
    # count stays (``store.password_change``).
    #
    # ADR 0197 Amendment A: ``password_generated`` is REQUIRED, with no default, for the reason
    # ``create_user`` gives: the generated paths pass True and every holder-chosen path passes False.
    # ``require_way_past`` makes the write CONDITIONAL on a way past the sign-in lock: a TOTP as
    # ``judge_totp``'s ``TotpJudgement`` counts it, or (wave 2) a passkey recorded as discoverable,
    # read in the same transaction as the write from the set the account's seal covers.
    # Returns whether a row was written; a conditional caller refuses on False.
    async def set_password(
        self,
        user_id: str,
        *,
        password_hash: str,
        password_generated: bool,
        must_change_password: bool = True,
        require_way_past: TotpUsable | None = None,
        passkey_counts: PasskeyCounts | None = None,
        now: float | None = None,
    ) -> bool: ...

    # THE LOGIN-TIME ARGON2 REHASH'S WRITE, AND IT MUST STAY NARROW (ADR 0197 AC-10b). It replaces the
    # hash and touches no lockout column, no ``password_changed_at`` and no claim stamp. The rehash
    # used to call ``set_password``, which clears the lockout columns, so a holder of the password
    # could shed a run of second-step failures once per argon2 parameter change -- the BACKLOG #1638
    # shape -- and a temporary credential's expiry clock restarted at every rehash.
    async def set_password_hash(
        self, user_id: str, *, password_hash: str, now: float | None = None
    ) -> None: ...

    async def set_user_disabled(
        self, user_id: str, *, disabled: bool, now: float | None = None
    ) -> None: ...

    # ``email`` here is the account's PROFILE address, and on an AD/OIDC account the directory's
    # mirror: ``_upsert_ad_user`` calls this on every directory login whose profile values differ
    # from the row's (BACKLOG #5653 item 1), so whatever the directory's ``mail`` attribute says
    # wins. IT IS NOT THE NOTIFICATION TARGET, and this method must never gain that column (BACKLOG
    # #1139) -- handing the directory sync the notification address back is the whole defect the
    # split removes.
    async def update_user_profile(
        self,
        user_id: str,
        *,
        display_name: str | None,
        email: str | None,
        now: float | None = None,
        audits: Sequence[AuditAppend],
    ) -> None:
        """Write the account's profile fields, never ``notify_email`` (BACKLOG #1139).

        ``audits`` commit in the SAME transaction as the UPDATE, as ``create_user``'s do (BACKLOG
        #2221)."""
        ...

    # The ONLY writer of ``users.notify_email`` after account creation, which seeds it once from the
    # address it was given (BACKLOG #1139, ASVS 6.3.7). Every out-of-band security notice is addressed
    # to this column, and no directory-sync path names it -- so a directory repoint cannot replace the
    # address the resulting notice has to reach.
    #
    # ``email`` IS ``str``, NOT ``str | None``, AND THAT IS THE DURABILITY RULE RATHER THAN A STYLE
    # CHOICE. Requiring an address at creation does not make it durable, because an explicit null still
    # strips it afterwards, and an account with no address is excluded from every later notice. The
    # notification address is therefore repointable but not erasable: the type refuses the clear, and
    # the implementations reject the whitespace-only string that would mean the same thing.
    async def set_user_notify_email(
        self, user_id: str, *, email: str, now: float | None = None
    ) -> None: ...

    # Also deletes the account's ``known_login_addresses`` rows (vault BACKLOG #2145).
    async def delete_user(self, user_id: str) -> None:
        """Delete an account and every row keyed to it. **Unguarded:** it does not refuse the last
        enabled administrator. An administrator's delete goes through
        :meth:`remove_unless_last_admin` with ``DELETE`` (vault BACKLOG #2779); use this only where
        the account cannot hold Administrator."""
        ...

    # --- The first-seen sign-in address baseline (BACKLOG #288, vault BACKLOG #2145) ---
    # One row per (account id, host key), plus, after an administrator's reset or a provision-admin
    # takeover, one marker row that holds no host (``store.store.LOGIN_ADDRESS_RESET_MARKER``, vault
    # BACKLOG #2946, #3849). The caller folds the address to its host key; the store
    # compares it byte for byte. Both reads and writes go through the (user_id, address) primary key.
    #
    # The host keys recorded for the account with ``last_seen >= since``, in no order.
    async def list_known_login_addresses(self, user_id: str, *, since: float) -> list[str]: ...

    # Upsert one address: ``first_seen`` kept, ``last_seen`` moved forward to ``now`` and never back.
    # The account's deletion cascades to its rows.
    async def remember_login_address(self, user_id: str, address: str, *, now: float) -> None: ...

    # Delete this account's rows with ``last_seen < before``: the table's only retention, since a
    # row outside the reader's lookback can never match. A separate call and transaction from the
    # upsert, because in one transaction two writes for one account from different hosts could each
    # lock its own row and then wait on the other's in the prune, a deadlock on both server backends.
    # It NEVER deletes the reset marker row (vault BACKLOG #3849 B4): that row
    # is stamped at the epoch, so a prune from a sign-in that raced a reset would otherwise delete
    # it and could leave the record empty, which reads as no baseline. Only
    # :meth:`reset_login_addresses` and ``delete_user`` remove it.
    async def forget_login_addresses(self, user_id: str, *, before: float) -> None: ...

    # Delete every row of the account and write the reset marker row, stamped
    # at the epoch, in ONE transaction (vault BACKLOG #3849 B4), so a failure leaves the record as it
    # was and never empty. What an administrator's reset and a provision-admin takeover run.
    async def reset_login_addresses(self, user_id: str) -> None: ...

    # --- MFA: native TOTP second factor (local accounts, WP-14) --------------
    # CONDITIONAL (BACKLOG #3025): stages ``secret``, sealed, only where TOTP is still off, and
    # returns the stored cell, or None when nothing was written. A caller must refuse on None, and
    # passes the returned cell to ``enable_totp`` as ``expected_secret_cell``. There is no clear: a
    # factor, staged or enabled, is removed with ``disable_totp``.
    async def set_totp_secret(
        self, user_id: str, *, secret: str, now: float | None = None
    ) -> str | None: ...

    async def get_totp_secret(self, user_id: str) -> str | None: ...

    # BACKLOG #3510: decrypt a ``users.totp_secret`` cell the caller already holds, from a record
    # whose seal it checked, so the sign-in code is checked against that record's secret and not a
    # second, unchecked read. ``None`` for no cell. No I/O.
    def open_totp_secret(self, user_id: str, cell: str | None) -> str | None: ...

    # CONDITIONAL (BACKLOG #2224, #3025): writes only where the staged ``totp_secret`` cell is still
    # ``expected_secret_cell`` (the cell the caller verified a code against) and TOTP is still off,
    # in the same write, and returns whether a row was written. An ``admin_reset_mfa`` that clears
    # the secret, a second confirm that enables first, or a second begin that stages another
    # secret, between the caller's read and this write, makes it match no row. ``None`` matches
    # nothing. A caller must refuse on False and never treat MFA as on, the way
    # ``set_password(require_way_past=...)`` callers do.
    async def enable_totp(
        self,
        user_id: str,
        *,
        recovery_code_hashes: list[str],
        expected_secret_cell: str | None,
        now: float | None = None,
    ) -> bool: ...

    # --- ADR 0207: a directory account's single-use enrolment code -------------------------------
    # Three nullable ``users`` columns hold the code's ``hash_token`` digest, its expiry and the
    # issuing Administrator's account id; never the code. Every write below is ONE conditional
    # sealed write through the backend's ``_write_user``, so each condition is judged on the record
    # the write replaces, and only a write that changed a row counts. ``set_user_disabled`` clears
    # all three when it disables. The change builders in ``store.store`` hold the conditions.
    #
    # Set the digest, expiry and issuer, replacing any outstanding code, only where the account is
    # an enabled directory account holding no engine factor. Returns what it replaced, or None
    # when nothing was written; a caller must refuse on None and show no code.
    async def issue_enrolment_code(
        self,
        user_id: str,
        *,
        code_digest: str,
        expires_at: float,
        issuer_id: str | None,
        now: float | None = None,
    ) -> EnrolmentCodeOutcome | None: ...

    # Clear an outstanding code, expired or not. Returns whether one was cleared.
    async def revoke_enrolment_code(self, user_id: str, *, now: float | None = None) -> bool: ...

    # The passkey finish's spend: clear the code only where ``code_digest`` still matches, it has
    # not expired, and the account is an enabled directory account with TOTP off and no passkey.
    # Returns the outcome, whose ``issuer_id`` is the cleared code's issuer, or None when nothing
    # was spent.
    async def spend_enrolment_code(
        self, user_id: str, *, code_digest: str, now: float | None = None
    ) -> EnrolmentCodeOutcome | None: ...

    # ``enable_totp`` with the spend folded into the same write (ADR 0207 Amendment A, A3): TOTP
    # goes on and the code is cleared only where both conditions hold, so an enable that matches
    # no row spends nothing. Returns the outcome, or None when nothing was written; a caller treats
    # None exactly as ``enable_totp`` returning False.
    async def enable_totp_spending_enrolment_code(
        self,
        user_id: str,
        *,
        recovery_code_hashes: list[str],
        expected_secret_cell: str | None,
        code_digest: str,
        now: float | None = None,
    ) -> EnrolmentCodeOutcome | None: ...

    # ADR 0171 Amendment B (BACKLOG #2226), for `admin-reset-totp`: swaps an ENABLED enrolment's
    # secret, recovery codes and step high-water mark in ONE UPDATE, with TOTP on throughout, so the
    # account never passes through zero factors. The same transaction ends the account's sessions
    # and appends `audit`, so the swap is never live unrecorded. Conditional on TOTP being on, on
    # `totp_enrolled_at` still being `expected_enrolled_at`, and on the stored `totp_secret` cell
    # still being `expected_secret_cell`, byte for byte (compare-and-set against the caller's read;
    # store.totp_replace says why both, BACKLOG #3778). An empty `secret` raises ValueError.
    # Returns the sessions ended, or None when nothing was written; a caller must refuse on None.
    async def replace_totp_enrolment(
        self,
        user_id: str,
        *,
        secret: str,
        recovery_code_hashes: list[str],
        step: int,
        expected_enrolled_at: float | None,
        expected_secret_cell: str | None,
        audit: AuditAppend,
        now: float | None = None,
    ) -> int | None: ...

    # ``require_way_past`` (ADR 0197 Amendment A, wave 2) makes the removal CONDITIONAL, in the
    # write's own transaction, on a passkey recorded as discoverable remaining in the set the
    # account's seal covers, so two concurrent removals cannot both pass a check made before either
    # wrote. Returns whether a row was written; a conditional caller refuses on False.
    async def disable_totp(
        self,
        user_id: str,
        *,
        now: float | None = None,
        require_way_past: TotpUsable | None = None,
        passkey_counts: PasskeyCounts | None = None,
    ) -> bool: ...

    async def get_recovery_code_hashes(self, user_id: str) -> list[str]: ...

    async def consume_recovery_code_hash(
        self, user_id: str, code_hash: str, *, now: float | None = None
    ) -> bool: ...

    async def consume_totp_step(self, user_id: str, step: int) -> bool: ...

    # --- MFA: WebAuthn passkeys second factor (local accounts, WP-14b / ADR 0068) ---
    async def add_webauthn_credential(
        self, cred: WebAuthnCredential, *, for_session: str | None = None
    ) -> bool:
        """Persist one passkey and return True. With ``for_session`` (a session's token hash) it
        is CONDITIONAL (BACKLOG #3014, #3690): inside the insert's own transaction it asks
        ``session_owes_unproven_factor`` and, when the account now holds a second factor that
        session has not proven, or the session is gone, writes nothing and returns False. So a
        factor bound on another session after the service's own check is still refused. How each
        backend excludes a concurrent writer differs, and each implementation says how: the server
        backends lock the account and session rows; SQLite holds its one in-process writer lock and
        a deferred ``BEGIN``, so a write from another process fails the insert with an error.
        ``None`` keeps the unconditional insert, for callers that bind no factor for a session."""
        ...

    async def list_webauthn_credentials(self, user_id: str) -> list[WebAuthnCredential]: ...

    async def get_webauthn_credential(
        self, credential_id_hash: str
    ) -> WebAuthnCredential | None: ...

    async def has_webauthn_credentials(self, user_id: str) -> bool: ...

    async def any_webauthn_credentials(self) -> bool: ...

    # ``require_way_past`` (ADR 0197 Amendment A, wave 2): delete only while the account keeps a way
    # past the sign-in lock after the delete (TOTP, or another discoverable passkey), judged in the
    # delete's own transaction with the account row held. False when refused or when no row matched.
    # ``require_way_past`` IS the caller's rule for what an OPENED TOTP secret is (``TotpState``,
    # BACKLOG #3422), one parameter, so a condition with no rule cannot be written (BACKLOG #3948
    # finding 14); ``None`` is an unconditional write. The conditional writes count TOTP as a way
    # past unless it is a KNOWN refusal, so an unknown one counts as the plain enabled-TOTP rule
    # counts it. The same keyword on ``set_password`` and ``disable_totp``. ``passkey_counts``
    # (BACKLOG #3937) is the caller's rule for which passkey counts, the auth service's narrowing to
    # the configured relying party; ``None`` is ``passkey_is_way_past`` alone. The same keyword on
    # ``set_password`` and ``disable_totp``.
    async def delete_webauthn_credential(
        self,
        user_id: str,
        credential_id_hash: str,
        *,
        require_way_past: TotpUsable | None = None,
        passkey_counts: PasskeyCounts | None = None,
    ) -> bool: ...

    async def rehash_webauthn_credential(
        self, user_id: str, old_hash: str, new_hash: str
    ) -> bool: ...

    async def delete_all_webauthn_credentials(self, user_id: str) -> int: ...

    # Compare-and-set of a passkey's sign count. It answers ``"moved"``, ``"mismatch"`` (the passkey
    # exists and holds another count) or ``"gone"`` (no such passkey) under ONE locked write on every
    # backend, so a delete cannot land between a miss and the answer (BACKLOG #3774). Either miss is
    # a clone signal (ADR 0068 decision 4); the answer only says which.
    async def update_webauthn_sign_count(
        self, credential_id_hash: str, *, expected: int, new: int, used_at: float
    ) -> SignCountAnswer: ...

    # A FULL authentication: stamps ``last_login_at`` and zeroes all six lockout columns, both
    # counters' counts, expiries and cycle counts, in one UPDATE (ADR 0197 AC-8). With ``expected``
    # (``full_authentication_snapshot``) it writes only while the row still holds that snapshot,
    # decided under the write's own lock, and ``audits`` share its transaction and land only with
    # the reset (BACKLOG #5900). The answer says whether it was written, the row changed, or is gone.
    async def record_login_success(
        self,
        user_id: str,
        *,
        now: float | None = None,
        expected: tuple[object, ...] | None = None,
        audits: Sequence[AuditAppend],
    ) -> LoginSuccessAnswer: ...

    # The offline administrator unlock's write (ADR 0171 as amended by ADR 0197): clears both locks and
    # both failure counts, and keeps both cycle counts unless ``reset_cycles``. A named method, in
    # place of the ``record_login_failure`` reuse ADR 0171 shipped with. ``audit`` is appended in the
    # SAME transaction (BACKLOG #5633), so an unlock is never committed unrecorded: a refused append
    # rolls the clear back. Returns whether a row was written. False writes and audits nothing: no
    # such account, or a row that changed under the write's compare-and-set.
    async def clear_lockout(
        self,
        user_id: str,
        *,
        audit: AuditAppend,
        reset_cycles: bool = False,
        now: float | None = None,
    ) -> bool: ...

    # The RAW sign-in lockout-state write: it sets exactly the two values it is handed and nothing
    # else. No engine code calls it since ADR 0197 moved ``admin-unlock`` to ``clear_lockout``; tests
    # use it to plant a sign-in lock. **It is not the failed-attempt path -- that is `increment_login_failure` below, and the split is
    # the point.** A caller that computes the next count itself has already lost the increment: the
    # read it computed from is one await away from the write, and another attempt reads the same
    # value in between.
    async def record_login_failure(
        self,
        user_id: str,
        *,
        failed_attempts: int,
        locked_until: float | None,
        now: float | None = None,
    ) -> None: ...

    # The failed-attempt path: read, lapsed-window reset, increment, lockout decision and write, in
    # ONE atomic store call per backend (SQLite under its store lock, PostgreSQL under SELECT ... FOR
    # UPDATE, SQL Server under UPDLOCK). ``counter`` names which of the two counters the attempt
    # feeds (ADR 0197), and only that counter's three columns are written. The same locked SELECT
    # reads ``auth_provider`` for whether the lock escalates (``store.lockout_escalates``); for the
    # SIGN-IN lock the TOTP's usability is judged before the lock, on a cell the locked row must
    # still hold (``store.escalation_verdict``, BACKLOG #3422), and a passkey the caller's
    # ``passkey_escalates`` counts escalates it too, from the set read in the same transaction
    # (``store.escalation_passkeys``, BACKLOG #3937 item 8). Returns a ``LockoutIncrement``
    # (``attempts``, ``just_locked``, ``cycles``, ``totp_state``); ``just_locked`` is decided
    # INSIDE that atomic section and must not be recomputed outside it, where it is only the stale
    # read again. See ``store.next_lockout_state`` for the policy.
    async def increment_login_failure(
        self,
        user_id: str,
        *,
        counter: LockoutCounter,
        threshold: int,
        lockout_seconds: float,
        max_lockout_seconds: float,
        # BACKLOG #3422: the caller's rule for whether an opened TOTP secret is usable. REQUIRED and
        # never None, so no caller can omit it and lose the refused-TOTP rule: the sign-in lock
        # keeps its fixed length only where it KNOWS the account's TOTP is refused.
        totp_usable: TotpUsable,
        # BACKLOG #3937 item 8: which passkey makes the SIGN-IN lock escalate, asked of the set read
        # in the increment's own transaction (``store.escalation_passkeys``). REQUIRED, as
        # ``totp_usable`` is, so no caller loses it by omission; an explicit ``None`` counts none.
        passkey_escalates: PasskeyCounts | None,
        now: float | None = None,
    ) -> LockoutIncrement: ...

    # --- roles / AD-group maps -----------------------------------------------
    async def upsert_role(
        self,
        *,
        role_id: str,
        display_name: str,
        description: str | None = None,
        builtin: bool = True,
        permissions: str | None = None,
    ) -> None:
        """Create-or-update a role. ``permissions`` is a JSON array of ``Permission`` wire values for a
        custom role (ADR 0045), or ``None`` for a built-in row (which resolves from code).

        The row is written whole and sealed (BACKLOG #2592), through one helper per backend. The
        service checks the seal where it reads a custom role; the readers here return rows
        unchecked. Saving a role again seals it, which is how one that fails is repaired."""
        ...

    async def list_roles(self) -> Sequence[Row]: ...

    async def get_role(self, role_id: str) -> Row | None: ...

    async def delete_custom_role(self, role_id: str) -> bool:
        """Delete a custom (``builtin`` false) role + its user/AD-group assignments in one transaction;
        a built-in row is never removed. Returns ``True`` iff a custom role was deleted (ADR 0045)."""
        ...

    async def get_user_role_ids(self, user_id: str) -> list[str]: ...

    async def get_user_role_grants(self, user_id: str) -> list[RoleGrant]:
        """The account's role rows, whole, as its integrity seal covers them (BACKLOG #2592).

        The store writes the user seal: every write to ``users``, ``user_roles`` or the account's
        passkeys goes through one helper per backend, which verifies the record it read before it
        re-seals it and raises :class:`~messagefoundry.store.row_seal.RowSealError` rather than
        re-seal a record that fails. Deleting needs no key. :class:`AuthService` checks the seal,
        in its one user loader; the store's readers return rows unchecked. A role row with a cell
        the read parses that does not parse raises ``RowSealError``, as the write helpers' read
        does (BACKLOG #5505), and that loader answers it as a record that fails its integrity
        check, keyed or keyless."""
        ...

    async def reseal_user_records(self) -> tuple[int, int]:
        """Re-seal every user record under the active key, for ``rotate-key`` (BACKLOG #2592).
        Returns ``(re-sealed, refused)``; a record that fails its seal is left as it is."""
        ...

    async def count_unsealed_users(self) -> int:
        """How many accounts carry no integrity seal (BACKLOG #2592)."""
        ...

    async def reseal_role_records(self) -> tuple[int, int]:
        """Re-seal every role definition and the AD group-to-role map under the active key, for
        ``rotate-key`` (BACKLOG #2592). Returns ``(re-sealed, refused)``; one that fails its seal
        is left as it is."""
        ...

    async def count_unsealed_role_records(self) -> int:
        """How many custom roles carry no integrity seal, plus one for each AD directory map that
        has pairs and no seal (BACKLOG #2592)."""
        ...

    # --- saved-search presets (ADR 0136, BACKLOG #151) — per-user, criteria encrypted at rest -----

    async def upsert_search_preset(
        self,
        *,
        preset_id: str,
        owner_user_id: str,
        name: str,
        criteria: str,
        now: float | None = None,
    ) -> tuple[str, bool]:
        """Create-or-replace a per-user preset by ``(owner, name)`` (id reused on a name collision so the
        cell-AAD stays stable). ``criteria`` is a JSON blob encrypted at rest. Raises ``ValueError``
        for criteria that are not text or are empty, which every read refuses as drift
        (``cell_tag.require_preset_criteria``, BACKLOG #5523). Returns ``(effective_id, replaced)``."""
        ...

    async def list_search_presets(self, owner_user_id: str) -> list[dict[str, Any]]:
        """A user's presets (id/name/timestamps only — NEVER the criteria)."""
        ...

    async def get_search_preset(
        self, *, preset_id: str, owner_user_id: str, now: float | None = None
    ) -> dict[str, Any] | None:
        """One owner-scoped preset with its criteria DECRYPTED, or ``None``.

        A hit **stamps ``last_used_at``** (#306) — the only writer of that column — so
        :meth:`purge_search_presets` can key on last-USED. Best-effort: a stamp failure is logged and
        swallowed, never raised, so it cannot break the recall. ``now`` overrides the clock (tests)."""
        ...

    async def delete_search_preset(self, *, preset_id: str, owner_user_id: str) -> bool:
        """Delete an owner_user_id-scoped preset; ``True`` iff a row was removed. Idempotent."""
        ...

    async def set_user_roles(
        self,
        user_id: str,
        role_ids: Sequence[str],
        *,
        assigned_by: str | None = None,
        now: float | None = None,
        audits: Sequence[AuditAppend],
    ) -> None:
        """Replace the account's roles with ``role_ids``. Raises ``UnknownRoleError``, writing
        nothing, when an id the account does not already hold has no ``roles`` row as the write
        reads it; a role deleted after that read fails the ``user_roles`` foreign key instead, with
        the driver's integrity error. A held id with no row is dropped (BACKLOG #2592,
        ``store.existing_roles_only``). :meth:`remove_unless_last_admin` with ``SET_ROLES`` does
        the same.

        ``audits`` commit in the SAME transaction as the role write, as ``create_user``'s do, so a
        failed append rolls the roles back (BACKLOG #2221). They are appended whenever the call
        commits, so the caller passes rows only for a change it has decided to record."""
        ...

    async def set_user_roles_if_held(
        self,
        user_id: str,
        role_ids: Sequence[str],
        *,
        expected_role_ids: Iterable[str],
        assigned_by: str | None = None,
        now: float | None = None,
        audits: Sequence[AuditAppend],
    ) -> bool:
        """:meth:`set_user_roles` as a COMPARE-AND-SET on the roles the caller read, reporting
        whether it wrote (vault BACKLOG #3085).

        ``audits`` are appended only when it writes, in the write's transaction, so a failed append
        rolls the roles back and a write that finds the roles moved records nothing (BACKLOG #3018
        step 4).

        The directory reconciler decides a role write from a row it read earlier, and another
        writer, such as a second reconciler or a directory sign-in, may have written the roles in
        between. So the write compares the record's roles, as sets, with ``expected_role_ids`` in
        its own transaction, under the row's lock. If they differ, or the row is gone, nothing is
        written and this returns ``False``. Of two calls that read one set and write another,
        only the first writes. The compare is on the set, not the record, so a newer write
        of the same set is not detected.
        Otherwise it writes as :meth:`set_user_roles` does, with the same ``UnknownRoleError`` and
        seal refusals."""
        ...

    async def remove_unless_last_admin(
        self,
        user_id: str,
        change: AdminRemoval,
        *,
        admin_role_id: str,
        role_ids: Sequence[str] = (),
        assigned_by: str | None = None,
        now: float | None = None,
        audits: Sequence[AuditAppend],
    ) -> bool:
        """Apply ``change`` to ``user_id`` unless it would leave no enabled administrator (vault
        BACKLOG #2779).

        **``audits`` are appended only when the change is applied, in its transaction (BACKLOG
        #2221).** A refusal writes nothing and appends nothing, and an append that fails rolls the
        change back, so a disable, delete or role change never commits without its row.

        One transaction re-reads the enabled accounts holding ``admin_role_id`` and refuses, writing
        nothing and returning ``False``, when ``user_id`` is one of them, no other is, and the
        change takes the role away (:meth:`AdminRemoval.takes_role`). The ids are compared in SQL,
        so the guard matches an id exactly as the write does. Otherwise it writes and returns ``True``:
        ``DISABLE`` sets ``disabled``, ``DELETE`` is :meth:`delete_user`, ``SET_ROLES`` is
        :meth:`set_user_roles` with ``role_ids`` and ``assigned_by``.

        **Every call is serialized against every other call on the same database**, not only in
        this process: the server backends take a transaction-scoped lock before the read, because
        each engine shard serves its own API over one unified store (ADR 0063). So two removals
        that each see two administrators cannot both pass, which a check in one await and a write
        in the next allowed. A write that only ADDS an administrator cannot empty the set, so it
        needs this lock only when it is itself guarded, as the first-administrator grant
        (:meth:`grant_first_admin_unless_admin_exists`, BACKLOG #3078) is. An unguarded role write
        that adds one, such as :meth:`set_user_roles`, takes no lock. The directory-driven role
        writes (the AD sign-in sync and the session reconciler) do not come through here and were
        never guarded: they take roles on the directory's word. ``DISABLE`` and ``SET_ROLES`` leave
        the account's sessions for the caller to revoke after; ``DELETE``, like
        :meth:`delete_user`, removes them with the account."""
        ...

    async def grant_first_admin_unless_admin_exists(
        self,
        user_id: str,
        *,
        admin_role_id: str,
        expected_password_hash: str,
        expected_totp_secret_cell: str | None,
        counts_as_admin: AdminHolderTest,
        assigned_by: str | None = None,
        now: float | None = None,
    ) -> AdminGrant:
        """Give ``user_id`` exactly ``admin_role_id`` unless another enabled administrator that
        ``counts_as_admin`` passes exists (BACKLOG #3078). ``provision_first_administrator``'s
        grant.

        One transaction re-reads the enabled accounts holding ``admin_role_id``, counting each other
        than ``user_id`` only when its record passes its integrity seal, as
        :meth:`remove_unless_last_admin` counts them, and ``counts_as_admin`` passes its ``users``
        row. The auth service passes the predicate its ``provision-admin`` refusal reads, so only
        an administrator that signs in with a local password counts (vault BACKLOG #2711 step 1,
        owner ruling B258-R4); a directory one does not. When any is counted it writes nothing and
        returns :attr:`AdminGrant.ADMIN_EXISTS`. Otherwise it writes the role only while the
        account is enabled, holds no role, and still holds the credentials the caller wrote:
        ``expected_password_hash``, and no TOTP secret when ``expected_totp_secret_cell`` is
        ``None`` or TOTP on with that staged cell when it is not. When those no longer hold it
        writes nothing and returns :attr:`AdminGrant.ACCOUNT_CHANGED`; a missing account, and a
        compare on the seal lost to a concurrent write, answer the same. So does an account holding
        any passkey (BACKLOG #3078 F2): ``provision-admin`` enrols none and clears an earlier
        holder's first, so one present at the grant was enrolled by that holder in the repair
        window, and the role is not written beside it.

        **It is serialized against every other call of this and of :meth:`remove_unless_last_admin`
        on the same database**, under the same lock, not only in this process. So two provisioning
        runs with different usernames, each of which saw no administrator ``counts_as_admin``
        passes, cannot both be granted:
        the one whose grant commits second reads the first and is refused. SQLite has no such lock
        across processes and relies on its single writer instead, taken at the transaction's start
        with ``BEGIN IMMEDIATE``; its implementation re-runs the transaction a bounded number of
        times when that still answers busy, and raises past that bound rather than answering a
        refusal."""
        ...

    async def set_user_channel_scope(
        self,
        user_id: str,
        scope_json: str | None,
        *,
        source: ChannelScopeSource,
        now: float | None = None,
    ) -> None:
        """Set a user's per-channel scope and record who wrote it, in one statement.

        ``source`` is REQUIRED, not defaulted (BACKLOG #1927). Provenance decides whether the AD
        login sync may later withdraw the scope (``UserRecord.channel_scope_source``), so a writer
        that forgot to say who it was would misfile the scope one way or the other. A required
        keyword turns that omission into a type error at every call site."""
        ...

    async def set_user_channel_scope_if_source(
        self,
        user_id: str,
        scope_json: str | None,
        *,
        source: ChannelScopeSource,
        expected_source: ChannelScopeSource | None,
        now: float | None = None,
    ) -> bool:
        """:meth:`set_user_channel_scope` as a COMPARE-AND-SET on who wrote the scope, and report
        whether it wrote (BACKLOG #2098).

        The administrator's write decides from a row it read earlier, and a concurrent AD sign-in
        may take the scope over in between. The WHERE clause binds the write to
        ``expected_source``, the provenance the decision was made on; ``None`` matches a row with
        no recorded writer. If the stored source differs, or the row is gone, nothing is written
        and this returns ``False``."""
        ...

    async def withdraw_ad_channel_scope(
        self, user_id: str, expected_scope: str, *, now: float | None = None
    ) -> bool:
        """Withdraw a directory-derived scope to NULL (which denies), and report whether it did.

        BACKLOG #1927. A COMPARE-AND-SET, not a read-then-write: the AD login sync decides to
        withdraw from a user row it read several awaits earlier, and in between an administrator may
        set a scope or a concurrent login may write a fresh directory grant. The WHERE clause binds
        the withdrawal to ``expected_scope``, the value the decision was made on, and re-checks that
        it is not marked ``"manual"``, all in one statement. If either no longer holds, nothing is
        written and this returns ``False``. The withdrawn row is marked ``"ad"``."""
        ...

    async def set_ad_channel_scope_if_unchanged(
        self,
        user_id: str,
        scope_json: str,
        *,
        expected_scope: str | None,
        expected_source: ChannelScopeSource | None,
        now: float | None = None,
    ) -> bool:
        """Write a directory-derived scope, marked ``"ad"``, as a COMPARE-AND-SET on the scope AND
        its source the AD sign-in decided from, and report whether it wrote (BACKLOG #6887).

        The sign-in decides from a row it read several awaits earlier, and the per-process sign-in
        queue orders neither a sign-in on another engine shard nor an administrator's write. If
        ``expected_scope`` or ``expected_source`` (``None`` matching NULL) differs from the row
        read, or the row is gone, nothing is written and this returns ``False``; how far that
        compare holds against another process is the next paragraph's. It does not keep the
        caller from replacing a newer scope: on a miss the caller reads the row again and decides
        again from its own groups, which may be the older ones, and a scope written back to the
        value read passes the compare. Nor does it stop concurrent sign-ins from revoking each
        other's sessions; the caller's docstring, ``AuthService._sync_ad_channel_scope``, names at
        least three revokes that remain under *WHAT THE COMPARE-AND-SET DOES NOT CLOSE*.

        **What makes that compare hold differs per backend**, as for every user-record write. Each
        reads the row, compares in Python, and writes with a compare on the seal it read. Whether a
        row changed after the read then writes nothing depends on the backend. Postgres and SQL
        Server also read the row under a lock held to the write (``FOR UPDATE``, ``UPDLOCK,
        ROWLOCK``), so there it does, and the seal compare is a second guard. On SQLite the writer
        lock holds the read and the write together within one process, but the read takes no lock
        against ANOTHER process writing the same file. Across processes the only guard there is
        the seal compare in the ``UPDATE``, and only under a row sealer: with one, a row changed in
        any column after the read loses the compare, and the caller reads that as a miss. A
        keyless store writes an empty seal on every row, so the compare always matches and nothing
        stops another process's write landing between this read and this write."""
        ...

    async def set_user_federated_subject(
        self,
        user_id: str,
        issuer: str,
        subject: str,
        *,
        now: float | None = None,
        expect_unbound: bool = False,
    ) -> int | None:
        """Bind a user's verified federated ``(issuer, sub)`` identity (BACKLOG #1015), and end
        every live session of that account in the same transaction (vault BACKLOG #2609).

        Returns the number of sessions it revoked, or ``None`` when no row was written: the row
        is unknown, or bound while ``expect_unbound``. **Compare the answer with ``None``.** A
        bind that found no session returns ``0``, which is a write.

        **Why the sweep is in here and not a second call.** A bound account is refused Windows
        SSO, so a session minted before the bind is one the account could no longer get. If the
        sweep were a call after this one, a failure between the two could not be retried: the
        bind refuses a pair the account already holds before it writes anything. When nothing is
        written, nothing is revoked.

        ``expect_unbound`` makes the write conditional on the row holding NO pair, in the same
        statement (BACKLOG #1143). The admin bind clears and then sets in two transactions, so
        without it a second bind landing between them would be overwritten with no audit row and its
        sessions left live.

        Its one caller is :meth:`AuthService.bind_federated_subject`, the administrative bind (BACKLOG
        #1143, ADR 0184). A federated login selects its account by this pair and never writes it.
        **Until #1143 this was recorded on the account's first federated login**, which is the
        bind-on-first-presentation the owner's 2026-09-06 ruling forbids."""
        ...

    async def clear_user_federated_subject(
        self,
        user_id: str,
        *,
        expected_issuer: str | None,
        expected_subject: str | None,
        now: float | None = None,
    ) -> FederatedUnbind | None:
        """Unbind a user's federated ``(issuer, sub)`` identity and revoke every live session the
        account holds, in ONE transaction (BACKLOG #1474). Returns what that transaction saw and
        did — its ``issuer``/``subject`` being the binding this call cleared, both ``None`` when
        there was none — or ``None`` in place of the whole record for a user that does not exist.

        **A COMPARE-AND-CLEAR ON THE PAIR THE CALLER SAW (BACKLOG #2026).** ``expected_issuer`` and
        ``expected_subject`` are the pair the caller's decision was made on, ``None`` for a half it
        saw unset. The row's pair is read under the transaction's row lock and compared with them
        before anything is written. If the row holds any other pair, NOTHING is written and nothing
        is revoked, and the result has ``changed`` set, carrying the pair the row holds now. Without
        this, two administrators acting in turn let the second, reading a stale page, remove a
        binding the first wrote and the second never saw. Required rather than defaulted: a caller
        with no expectation is exactly the unconditional clear this replaces.

        The complement of :meth:`set_user_federated_subject`, which takes ``str`` for both halves and
        so cannot spell "no binding". Both columns go NULL together, which puts the row back in the
        state every AD account is in before its first federated login. ``auth_provider`` is left
        alone on purpose: a federated account IS an AD row carrying an extra pair, so the unbound row
        is still a directory account and the directory session sweep is still right for it.

        **The two writes are not separable, and that is the contract.** A session issued under the old
        binding is exactly what the unbind exists to stop. If the unbind committed and the revocation
        did not, those sessions would outlive the identity that earned them, with the account
        reporting itself unbound. So a failure in either statement rolls both back.

        **THE PRIOR PAIR IS READ IN HERE, AND THAT IS NOT A CONVENIENCE.** The caller audits what it
        cleared, and a pair read by a separate ``get_user`` is a pair a concurrent unbind-and-rebind
        can have replaced before this transaction runs — the audit row would then name a binding this
        call never touched, which is worse than no record at all. Reading it inside the same
        transaction makes the reported pair the one the UPDATE actually cleared. The same holds
        for the factor fields; see :class:`FederatedUnbind`.

        **An already-unbound account writes NOTHING and revokes nothing**, reporting a NULL pair and
        0 sessions. The check is in here rather than above so it is atomic with the write: an unbind
        of nothing must not sign anybody out, and a caller checking first would be checking a state
        that can change underneath it. "Already unbound" means BOTH halves NULL — a row holding one
        of them has something to clear, and is cleared (see :class:`FederatedUnbind` for why the
        schema allows that state at all).
        """
        ...

    async def get_user_by_federated_subject(self, issuer: str, subject: str) -> UserRecord | None:
        """The account bound to this verified ``(issuer, sub)``, or ``None`` (BACKLOG #1256).

        **The inverse of the #1015 guard, and the direction that guard cannot look.** That check
        resolves a user by USERNAME and asks whether *this account* carries a different subject --
        so it constrains WHICH subject may bind to a given account, and is structurally incapable of
        seeing a SECOND ACCOUNT already holding the same subject. The database enforces the same rule
        underneath -- every backend declares a filtered UNIQUE ``ux_users_federated_subject`` -- and
        this lookup is what lets the caller answer cleanly instead of surfacing that refusal as an
        integrity error.

        Its callers include at least: :meth:`AuthService._complete_oidc_login`, which SELECTS the
        signing-in account through it (ADR 0184); :meth:`AuthService._complete_ad_login`, which names
        the holder when a federated mint finds the pair moved; and
        :meth:`AuthService.bind_federated_subject`, which refuses a pair another account holds.

        **Case and accent are exact on every backend** (BACKLOG #5613). SQLite and Postgres compare
        text byte for byte by default; SQL Server's columns and ``ux_users_federated_subject`` are
        declared ``Latin1_General_100_BIN2``, because under a case-insensitive default two subjects
        differing only in case would be one key. BIN2 still pads trailing spaces, so ``abc`` and
        ``abc `` match there; the bind refuses a subject with surrounding space, and a caller that
        SELECTS an account through this compares the pair itself. On SQL Server the schema batch
        gives BIN2 only to a pair it creates, adds, or re-types from NVARCHAR(MAX). It converts no
        other pair, such as one already NVARCHAR(256) under any collation but
        ``Latin1_General_100_BIN2``: an open that runs the batch refuses it instead
        (:mod:`~messagefoundry.store.server_schema_verify` says what that check compares and when
        it runs).

        Deliberately a lookup rather than a scan: it sits on the federated login path, and
        ``list_users()`` would make every sign-in O(number of accounts).
        """
        ...

    async def roles_for_ad_groups(self, groups: Iterable[str]) -> set[str]:
        """The role ids the AD group-to-role map gives ``groups``, its seal UNCHECKED."""
        ...

    async def get_ad_map(self, name: str) -> AdMap:
        """One whole AD directory map (``AD_ROLE_MAP`` or ``AD_SCOPE_MAP``) and its seal, read in
        one statement (BACKLOG #2592). Unchecked: :class:`AuthService` checks the seal in its one
        map loader. Each map is written whole and sealed, through one helper per backend."""
        ...

    async def list_ad_group_role_map(self) -> Sequence[Row]: ...

    async def set_ad_group_role_map(self, entries: Iterable[tuple[str, str]]) -> None: ...

    async def channels_for_ad_groups(self, groups: Iterable[str]) -> set[str]:
        """The channels the AD group-to-channel map gives ``groups``, its seal UNCHECKED."""
        ...

    async def list_ad_group_scope_map(self) -> Sequence[Row]: ...

    async def set_ad_group_scope_map(self, entries: Iterable[tuple[str, str]]) -> None: ...

    # --- sessions ------------------------------------------------------------
    def row_sealer(self) -> AnyRowSealer | None:
        """The sealer this store writes authority-row integrity seals with, or ``None`` when its
        cipher is keyless, in which case no seal is written or checked (BACKLOG #2592).
        ``row_sealer_for_cipher`` returns a
        :class:`~messagefoundry.store.row_seal.TransitRowSealer` for a ``vault_transit`` cipher
        (ADR 0217 slice 1b-iii), else the local
        :class:`~messagefoundry.store.row_seal.RowSealer`.

        The store writes the seals: every session write that changes a sealed column goes through
        one helper per backend, which verifies the row it read before it re-seals it and refuses
        rather than re-seal a row that fails. On every backend that refusal goes through
        :func:`~messagefoundry.store.row_seal.require_seal_for_write`, which says what it raises
        (ADR 0217 slices 1b-i and 1b-ii), the retired-key type included, which its callers end
        quietly (slice 1b-iv).
        A revoke blanks the seal, which needs no key. :class:`AuthService` checks the seals, in its
        one session loader; the store's readers return rows unchecked."""
        ...

    async def create_session(
        self,
        *,
        token_hash: str,
        user_id: str,
        expires_at: float,
        client: str | None = None,
        seed_reauth: bool = True,
        now: float | None = None,
        require_federated_subject: tuple[str | None, str | None] | None = None,
        auth_mechanism: str | None = None,
        idp_auth_time: float | None = None,
        mfa_verified: bool = False,
        require_sign_in_eligible: bool = False,
    ) -> bool:
        """Insert a session row. Returns ``True`` when one was written.

        **``False`` is a refusal by the account, and has at least these causes**, with nothing
        written: no row for ``user_id``; under ``require_federated_subject``, a binding other than
        the one named; under ``require_sign_in_eligible``, a row disabled or holding either lock
        live. Each is described below.

        **Contention is not a refusal and is RAISED** as
        :class:`~messagefoundry.store.SessionMintContended`, with nothing written (BACKLOG
        #5653), once every bounded attempt met it: a revoke raised a session epoch the seal covers
        before the attempt's locked read (``cause`` ``session_epoch_raised``, every backend), or
        SQLite answered busy to its ``BEGIN IMMEDIATE`` (``cause`` ``busy``, SQLite under
        ``require_sign_in_eligible`` only). A SQLite run whose attempts met both names
        ``busy_and_session_epoch_raised``. Any other store error is raised as it arose.

        ``auth_mechanism`` records how the session was minted (``password``, ``kerberos`` or
        ``oidc``; ADR 0184 item (iv)). It is written once here and never updated, and
        ``rotate_session`` carries it forward with the rest of the row. It decides which step-up leg
        the session takes (ADR 0142 Amendment B), so a caller that mints a session states it.

        ``idp_auth_time`` is the federated sign-in's verified ``auth_time``, as the IdP stated it
        (BACKLOG #2143). Only an ``oidc`` mint passes one. The IdP step-up compares its own
        ``auth_time`` with it, IdP clock against IdP clock, and :meth:`mark_session_reauthed` moves
        it forward when a step-up succeeds. ``rotate_session`` carries it.

        ``require_federated_subject`` makes the insert CONDITIONAL on the account still carrying
        that verified ``(issuer, sub)``, checked in the same transaction (BACKLOG #1474): the row is
        written only if the binding is still there, and the call returns ``False`` otherwise.

        **It closes a race a caller cannot close for itself.** A federated login and an admin unbind
        can overlap, and the unbind revokes the sessions that EXIST when it runs. Without this guard
        the login's own ``INSERT`` can land just after that sweep, so the revocation misses it and
        the withdrawn identity keeps a live session. Checking the binding before calling would only
        narrow the window, because the check and the insert would still be two transactions.

        **A ``user_id`` that resolves to no row returns ``False`` on every call**, guarded or not,
        and writes nothing (BACKLOG #2733): an account deleted after the caller read it is refused
        here rather than by the INSERT's foreign-key error.

        **``(None, None)`` requires an UNBOUND row** (vault BACKLOG #2609). It is the same guard
        read the other way, for the Windows SSO mint: a bound account is refused that sign-in,
        and a bind sweeps the sessions that exist when it runs. So a Windows SSO insert that
        landed after a bind's sweep would leave a session the bind could not see. A row holding
        either half of a pair is not unbound, and the insert is refused.

        A caller that passes no guard still has its account read, for the session epoch, and still
        takes the missing-row refusal above; only the binding comparison is skipped.

        ``mfa_verified`` writes the row with ``mfa_verified_at`` set to its ``created_at``, in the
        same INSERT (BACKLOG #5624). A sign-in that owes no second factor used to stamp it with
        :meth:`mark_session_mfa_verified` afterwards, a second transaction that wrote nothing on a
        row revoked in between and said nothing, so the sign-in went on to supersede the caller's
        prior session and return a dead token as a success.

        ``require_sign_in_eligible`` also refuses, with ``False`` and nothing written, an account
        that is disabled or holds either lock live at ``now`` (BACKLOG #5653), read in the same
        locked transaction as the binding. A caller's own check of those states before the call
        leaves a disable or a lockout free to commit between that check and the INSERT, and a
        disable's session sweep cannot see a session that does not exist yet. The directory sign-in
        passes it. The password sign-in does not, since a combined sign-in may complete on an
        account under the sign-in lock (ADR 0197).
        """
        ...

    async def get_session(self, token_hash: str) -> SessionRecord | None: ...

    async def list_sessions(
        self,
        user_id: str,
        *,
        now: float | None = None,
        idle_seconds: float | None = None,
        strict: bool = False,
    ) -> list[SessionRecord]:
        """A user's unrevoked sessions not past their absolute expiry, most recently used first.

        A row whose ``expires_at`` equals ``now`` is listed, because the validator still accepts it
        at that instant (``SessionRecord.is_live``), and the purge keeps it too (BACKLOG #2283).

        With ``idle_seconds`` given, sessions idle for longer are hidden too, so the inventory a
        user reads does not list a session the validator refuses for idleness (BACKLOG #2096).
        Callers that only ask "does this user hold any session" pass nothing, and the answer is
        unchanged.

        This is deliberately not ``SessionRecord.is_live``: a row stamped ahead of ``now`` (a
        backward clock step) stays listed. Unless it is presented and revoked first, the validator
        accepts it again once the clock catches up, so hiding it would keep the user from seeing or
        ending a session that can still come back.

        A row that does not parse is left out (BACKLOG #5505); with ``strict`` it raises
        :class:`~messagefoundry.store.row_seal.RowSealError` instead."""
        ...

    async def touch_session(self, token_hash: str, *, now: float | None = None) -> None: ...

    async def rotate_session(self, token_hash: str, *, new_token_hash: str) -> bool:
        """Re-key a live session to ``new_token_hash``, in place (ASVS 7.2.4).

        A pure re-key: every other column — ``user_id``, ``created_at``, ``expires_at``, ``client``,
        ``reauth_at``, ``mfa_verified_at``, ``auth_mechanism``, ``idp_auth_time`` — is carried
        forward byte-identical.
        It stamps **nothing**, deliberately, so "the session is the same session, under a new name"
        is the whole contract. In particular ``expires_at`` is untouched, so no amount of rotation
        can extend the absolute session lifetime, and ``mfa_verified_at`` survives, so a rotation
        cannot strand a caller behind the ASVS 6.3.3 MFA access gate holding a token that gate has
        never seen verified. ``auth_mechanism`` survives so an OIDC session stays on the IdP step-up
        leg after every rotation (ADR 0142 Amendment B); dropping it would hand a rotated OIDC
        session to the password leg.

        Returns **True** when a row was re-keyed, **False** when there was none to re-key — the row
        is gone, expired-and-purged, or ``revoked_at IS NOT NULL``. This and
        :meth:`supersede_session`, which returns the row it revoked, are the single-session UPDATEs
        that report what they changed, with one narrower exception:
        :meth:`mark_session_mfa_verified` answers only whether it landed AND applied a pending-factor
        anchor, so its False does not tell a dead hash from a stamp that applied none. Every other
        one is deliberately blind (a write against a dead hash is a silent no-op), but a caller rotating a session is about to hand the new token to a user,
        so it must be able to fail closed if the session died underneath it.

        **A re-key that lands also records a lineage link, in the SAME transaction** (vault BACKLOG
        #3028, ADR 0210): ``token_hash`` retired, replaced by ``new_token_hash``, stamped with the
        DATABASE's own clock when the link's statement runs, after any wait, and never with an
        engine process's clock (vault BACKLOG #4276; ``store/session_lineage.py`` says why). The
        session row itself carries nothing of its old hash, so the old hash still resolves to
        nothing. The link's one reader is :meth:`supersede_session`; ``store/session_lineage.py``
        says why it is unsealed. A re-key that did not land writes no link.
        """
        ...

    async def mark_session_reauthed(
        self,
        token_hash: str,
        *,
        now: float | None = None,
        client: str | None = None,
        idp_auth_time: float | None = None,
    ) -> None:
        """Refresh the session's step-up freshness (``reauth_at``). When ``client`` is given, also
        re-anchor the session's last-verified client address to it (the new-client-IP risk signal in
        WP-L3-13 uses this so a re-verify from a roamed address clears the forced step-up); a ``None``
        ``client`` leaves the stored address unchanged.

        ``idp_auth_time``, when given, moves the session's stored IdP ``auth_time`` FORWARD to it in
        the SAME statement (BACKLOG #2143), and never backwards: a value older than the stored one
        leaves it. The IdP step-up passes the ``auth_time`` it just accepted, so the next step-up
        must show a later one, and an IdP that answers again from the same sign-in is refused.
        ``None`` leaves the stored value unchanged, as the password legs need."""
        ...

    async def mark_session_mfa_verified(
        self,
        token_hash: str,
        *,
        now: float | None = None,
        anchor: PendingFactorAnchor | None = None,
    ) -> bool:
        """Stamp the session's second factor as met (``mfa_verified_at``), always.

        ``anchor`` (vault BACKLOG #2964 item 14) is applied only when the row this write reads has
        not met its factor. The decision is made inside the write's own transaction, on the row the
        write reads. PostgreSQL and SQL Server hold a row lock from that read to the write, and
        SQLite's writer lock orders this process's writers, so a factor another request met first
        leaves this a plain factor stamp. SQLite opens the write with ``BEGIN IMMEDIATE`` (vault
        BACKLOG #2964 item 23), so another process cannot commit between the read and the write: a
        writer there waits for the other process's lock under ``busy_timeout``, and one that
        outlasts it raises before anything is read, which the passkey leg answers by ending the
        session (fail closed). When
        applied, the anchor moves the session's address to ``anchor.client`` (``None`` keeps it)
        and opens the step-up window (``reauth_at``) when ``anchor.open_window`` is true. When
        ``open_window`` is false it CLEARS ``reauth_at``, whether or not the address moved. The
        default ``None`` applies no anchor, which is the behaviour every other caller has.

        Returns ``True`` only when the write landed and applied the anchor, so a caller restarts
        its new-address bookkeeping only for a session an anchor was applied to (with
        ``anchor.client`` ``None`` that is True with the address unchanged); ``False`` for a write
        that applied none, a session gone or revoked, or a write that lost its seal compare."""
        ...

    async def revoke_session(self, token_hash: str, *, now: float | None = None) -> None: ...

    async def supersede_session(
        self, token_hash: str, *, now: float, lineage_seconds: float | None = None
    ) -> SessionRecord | None:
        """Revoke the unrevoked session ``token_hash`` names, or the one it became, and return its
        row as revoked.

        Returns ``None`` when nothing was revoked. A row that is expired or idle is still revoked
        and returned. Its other columns are as the revoke found them, so the caller can judge
        whether the session was live, and ``revoked_at`` is ``now``. Its ``token_hash`` is the hash
        the session ended under, which differs from ``token_hash`` when a link was followed.

        **The revoke and the read-back are one write on the row, so they cannot interleave with
        :meth:`rotate_session` (BACKLOG #2146).** The login supersession used to read the row and
        then revoke it by hash, and a rotation that re-keyed the row between the two left the
        revoke matching nothing. Here the store orders the two writes on the row. If this one runs
        first, the row is revoked and the rotation's ``revoked_at IS NULL`` guard refuses it, so
        the rotation fails closed.

        **A rotation that committed FIRST is followed, when ``lineage_seconds`` is given (vault
        BACKLOG #3028, ADR 0210).** The presented hash then names no row, so the revoke steps along
        the links :meth:`rotate_session` wrote, up to ``LINEAGE_MAX_HOPS`` of them, and ends the
        live end, inside one transaction. A link retired more than ``lineage_seconds`` before the
        database's own clock, read in the walk's own statement, is not followed, so a retired hash
        leads anywhere only for a bounded time; the caller chooses the bound, because the store
        reads no settings. The stamp and the test both read the database's clock (vault BACKLOG
        #4276); ``store/session_lineage.py`` says what that closes and what it leaves open. ``now`` stamps only the revoke. On Postgres and SQL Server a rotation can still commit
        between two steps; it costs the walk one more step, never the revoke, because each step
        revokes before it reads a link. ``store/session_lineage.py`` says why that order is the
        control. With
        ``lineage_seconds`` left ``None`` no link is followed, and a rotation that committed first
        leaves this returning ``None``, as before. The lineage lookup lives here and nowhere else:
        no session READ follows a link, so a retired hash authenticates nothing.

        A row the revoke ended that does not parse when read back raises
        :class:`~messagefoundry.store.row_seal.RevokedRowSealError` once the revoke has committed
        (BACKLOG #5505).
        """
        ...

    async def revoke_user_sessions(
        self,
        user_id: str,
        *,
        except_token_hash: str | None = None,
        now: float | None = None,
        audit: OperatorAudit[RevokeResult],
    ) -> RevokeResult:
        """Revoke the account's unrevoked sessions, but ``except_token_hash`` when it is given,
        raising the account's session epoch in the same transaction (BACKLOG #2592). Returns how
        many it revoked and whether it re-stamped the kept session with the new epoch in that
        transaction (:class:`~messagefoundry.store.store.RevokeResult`, BACKLOG #4975): only when
        that session is the account's and carried the epoch the raise replaced and the store's
        current global epoch, read in that transaction (store.py's ``KeptSessionRestamp``). A
        session of the account it declines to re-stamp it ends in the same transaction and counts,
        and reports ``ended_kept`` (follow-up to BACKLOG #4975). ``kept`` is False with no
        ``except_token_hash``.

        ``audit`` builds the revocation's row from that result, and the row is appended before the
        one commit, so the sessions end with their record or not at all (BACKLOG #3018 step 4). It
        is a function, not a row, because the row can carry the count. It returns ``None`` where
        the caller records the revocation itself (``store.no_audit_row``)."""
        ...

    async def count_user_sessions(
        self, user_id: str, *, except_token_hash: str | None = None
    ) -> int:
        """How many sessions :meth:`revoke_user_sessions` would end, given the same ``user_id`` and
        ``except_token_hash``: every unrevoked row of the account, idle or expired ones included,
        but for the excepted one (BACKLOG #3393). Where the revoke declines to re-stamp the
        excepted session it ends that one too and counts it (``RevokeResult.ended_kept``), so its
        ``count`` is then one more than this; its ``others`` is this number.

        Deliberately the revoke's predicate and not :meth:`list_sessions`'s, so the number an offer
        to sign out the other sessions shows is the number the revoke then ends. Each backend
        writes the count beside its sweep with the same clause, and the session-seal contract
        checks the pair on every backend. Changes nothing, takes no lock and raises no epoch,
        so a concurrent sign-in can still move the number before the revoke runs."""
        ...

    async def revoke_all_sessions(
        self, *, except_token_hash: str | None = None, now: float | None = None
    ) -> RevokeResult:
        """Revoke the unrevoked sessions it finds, but ``except_token_hash`` when it is given, and
        return how many it revoked and whether it re-stamped the kept session
        (:class:`~messagefoundry.store.store.RevokeResult`; BACKLOG #2614, #4975).

        In one transaction it raises the store's global session epoch (BACKLOG #5091), which ends
        every session minted before it whatever account it belongs to, raises the epoch of each
        account its read of the account list returns (an account whose raise a seal refusal
        stops goes without it, and so does every account after a Vault Transit outage trips the
        revoke: store.py's ``raise_account_epoch``), ends the sessions it finds, and re-seals the
        kept session under its account's new epoch and the new global one, only when it carried
        both epochs those raises replaced (store.py's ``KeptSessionRestamp``, BACKLOG #4975): a
        kept session an earlier sweep missed, or one whose account's record failed its seal, is
        ended in the same transaction and counted instead, ``kept`` is False and ``ended_kept``
        True (follow-up to BACKLOG #4975). The order of the first three is each backend's, and its
        own docstring states it. store.py's
        ``GLOBAL_SESSION_EPOCH_SQL`` says what the global epoch decides, and docs/SECURITY.md,
        *Limits of the session sweep*, says what the revoke still leaves. A kept session whose seal
        does not verify raises :class:`~messagefoundry.store.row_seal.RowSealError`, a store with
        no global epoch row raises ``RuntimeError``, and either way the transaction rolls back."""
        ...

    async def consume_restore_record(self, *, now: float | None = None) -> RestoreRecord | None:
        """Record, once, a restore the engine has not yet recorded (BACKLOG #2614).

        ``messagefoundry restore`` writes a one-row marker into the store it places. The first
        call after that reads the marker, revokes every session as :meth:`revoke_all_sessions`
        does, appends one ``store_restored`` audit row and deletes the marker, all in one
        transaction, and returns what it found. Every later call, and every call on a store no
        restore placed, returns ``None`` and writes nothing.

        Only the SQLite backend can hold a marker: a server database's backup and restore are the
        DBA's (BACKLOG #52), so ``restore`` never places one there, and those backends return
        ``None``."""
        ...

    async def enforce_session_cap(
        self,
        user_id: str,
        *,
        keep: int,
        idle_seconds: float,
        split_mfa_pending: bool,
        now: float | None = None,
    ) -> int:
        """Keep a user's ``keep`` newest LIVE sessions and revoke the rest, lapsed ones included
        (AUTH-SESS-CAP, BACKLOG #1900).

        Returns how many sessions it revoked, so the caller can audit the revocation (BACKLOG
        #2283). A ``keep`` of zero or less revokes nothing and returns 0. On SQL Server the count
        comes from an ``OUTPUT`` rowset, as ``revoke_user_sessions`` counts, so a session-wide
        ``SET NOCOUNT ON`` cannot turn it into ``-1``.

        "Newest" ranks a row from when it completed its second factor (``mfa_verified_at``), or
        from its creation when it has no stamp (BACKLOG #2076). Completing MFA keeps
        ``created_at``, so ranking on creation alone would evict a session the moment it finished.

        ``split_mfa_pending`` is the caller's answer to "does an unstamped session of this user
        still owe a second factor". The store cannot answer it, because the answer depends on the
        user's enrolment, roles and provider, and it is the same for every unstamped row of one
        user at one moment. When it is True, stamped and unstamped live rows are ranked as two
        groups that each keep ``keep``. A sign-in that has proven only the password then never
        takes a fully signed-in session's place, and pending rows are still bounded: at most
        ``2 * keep`` live rows per user. When it is False, all live rows rank as one group, so rows
        kept by an earlier split count as full until this run keeps the newest ``keep``.

        A second-factor stamp ahead of ``now`` makes the row "ahead" under the exception below,
        like a ``created_at`` or ``last_used_at`` stamp ahead of ``now``.

        "Live" is exactly what ``AuthService.identity_for_token`` accepts: ``created_at <= now``,
        ``last_used_at <= now``, ``expires_at >= now`` and ``now - last_used_at <= idle_seconds``,
        each the negation of one of its rejections with the same comparison, so the two cannot
        disagree at a boundary. Only live rows compete for the ``keep`` places. Counting every
        unrevoked row, as this once did, would sign a live device out on first deployment to make
        room for a newer row the validator already refuses.

        Every other unrevoked row is revoked, with one exception below. A row past its idle or
        absolute limit is REVOKED here, not skipped: that is what the validator does to it on
        presentation, so nothing the validator would accept is lost. Skipped, it could come back
        uncounted. Raising the idle setting would revive it, and the user would hold more than
        ``keep`` sessions that validate.

        The exception is a row stamped AHEAD of ``now``, which is neither ranked nor revoked. It is
        usually not a clock step. It is a write that committed after this call read its clock: a
        concurrent sign-in, a touch from a device in use, or a host whose clock leads. Revoking it
        would sign that live device out. A genuine clock-step row is still refused by the validator,
        and the next call ranks it once the clock passes it.

        ``idle_seconds`` is required so the caller states the timeout it validates against; the store
        never reads settings.
        """
        ...

    async def purge_expired_sessions(
        self,
        *,
        now: float | None = None,
        idle_seconds: float | None = None,
        lineage_seconds: float | None = None,
    ) -> int:
        """Delete session rows past their absolute expiry, revoked or not, and return the count.
        With ``idle_seconds`` given, rows idle for longer are deleted too (BACKLOG #2096): the
        validator refuses them on presentation, so keeping them only grows the table.

        With ``lineage_seconds`` given, session lineage links retired more than that long before
        the database's own clock are deleted too (vault BACKLOG #3028), never measured from
        ``now``: the supersession measures its window on that clock (vault BACKLOG #4276), so the
        two agree whichever engine process runs the purge. The supersession no longer follows them, so
        keeping them only grows the table. They are not counted in the return.

        The idle variant scans the table, because its ``OR`` reaches past the expiry index, and that
        stands on purpose (BACKLOG #2283). The scan runs once per reaper pass over a table the
        purge itself keeps small. The alternative is an index on ``last_used_at``, and every
        authenticated request writes that column, so the index would cost a write on each request
        to save a scan once an hour."""
        ...


class AdminStore(AuthStore, AuditStore, Protocol):
    """Auth + audit-log reads — the surface :class:`AuthService` exposes to its admin endpoints.

    Wider than :class:`AuthStore` because the user-administration routes also read the audit log,
    but still excludes :class:`QueueStore`: the auth subsystem can never reach inbox/outbox rows.
    """


@runtime_checkable
class Store(QueueStore, AuditStore, AuthStore, Protocol):
    """The full store contract — every backend implements all three concerns in one handle.

    Kept ``runtime_checkable`` so ``isinstance(store, Store)`` can smoke-check a backend. The concerns
    deliberately share one SQLite file/handle (single-file inbox/outbox + audit + auth, no broker);
    the segregation is in the *contract* each consumer depends on, not in the physical store.
    """


def resolve_active_key(settings: StoreSettings, *, posture: HopPosture | None = None) -> str | None:
    """The effective base64 active key, sourced through the :class:`KeyProvider` seam selected by
    ``[store].key_provider`` (ADR 0019). The default ``auto`` provider is the env-then-DPAPI ladder —
    ``encryption_key`` (env/config) if set, else the Windows DPAPI-protected ``encryption_key_file``
    decrypted (WP-11d), else ``None`` (→ identity cipher) — so the default is **byte-identical** to the
    pre-seam behavior. The env key takes precedence so a deployment can override the file.

    Fail-closed: a configured-but-unreadable/foreign DPAPI key file raises ``DpapiError`` here, and a
    selected-but-unresolvable/unknown provider raises ``KeyProviderError`` — both propagate so
    ``serve`` refuses to start rather than silently degrading to the identity (plaintext) cipher.

    An EXTERNAL provider that returns no key raises too (BACKLOG #1998). The keyless at-rest gate
    counts a configured external provider as keyed before it resolves, so "no key" from one must
    never mean the identity cipher. Every shipped provider already raises; this holds the next one
    to the same contract.

    So does a pinned built-in provider that ignores the key the settings name (BACKLOG #2077):
    ``dpapi`` with only ``MEFOR_STORE_ENCRYPTION_KEY``, or ``env`` with only a key file.

    And so does no key, or a key of blanks only, beside a retired one (BACKLOG #5308), under every
    ``cipher_provider``: that raises a :class:`StoreCipherConfigError`, a ``ValueError``, with
    :func:`retired_without_active_refusal`'s text for the provider (``make_cipher``'s own under
    ``aesgcm``), where the two refusals above raise ``KeyProviderError``.

    ``posture`` is the instance posture the caller holds, for an external provider's hop guard
    (vault BACKLOG #2983). ``None`` counts as enforcing there.

    Three kinds of provider error are raised as :func:`_codec_safe_refusal` gives them, with a
    fixed text, no byte and no chain (BACKLOG #4882), as by :func:`build_store_cipher`: one that is
    a codec error, holds one, or has one on a link :func:`_codec_error_on` reaches; one whose chain
    cannot be read whole, whether or not it holds a codec error; and one whose judgement raised an
    ``Exception``, whose text names no class. Any other provider error is replaced by a new one
    from :func:`_fresh_refusal`, with a fixed text chosen by its class and no chain: none is passed
    through (the eighth hold on engine PR 2818). Either way, a ``BaseException`` that is not an
    ``Exception``, such as a ``KeyboardInterrupt``,
    raised by the judgement's own code, and anything the fallback refusal itself raises, such as
    a ``RecursionError``, propagate in place of the refusal or the error, with no cause and no
    context. This covers at least the callers that resolve the key without
    building the cipher, such as ``rotate-key``. The key check after a provider answers is not
    judged here."""
    try:
        try:
            key = resolve_key_provider(settings, posture=posture).active_key()
        except Exception as exc:
            caught, refusal = exc, _codec_safe_refusal(exc)
        else:
            return _checked_active_key(key, settings)
        # Outside the handler, so nothing raised here, at the recursion limit included, has the
        # caught error as its context; and the caught error is dropped, so the refusal's traceback
        # holds no frame local that reaches it.
        try:
            refusal = _in_place_of(caught, refusal, _KEY_SEAM_TEXTS, KeySeamHopRefused)
        finally:
            del caught  # dropped even where the call raises, at the recursion limit included
        raise refusal from None
    finally:
        _flush_unjudged()


def retired_without_active_refusal(settings: StoreSettings) -> str | None:
    """Why a retired key with no active key is refused, or ``None`` when no retired key is set
    (BACKLOG #5310, #5308). The caller has found no active key: :func:`_checked_active_key` after
    the provider resolved none or a key of blanks only, or the cipher build handed it a host key,
    and the start gate after it found none configured or :func:`blank_active_key`. An entry counts
    as a key by ``make_cipher``'s test, not blank once stripped.

    It applies under every ``cipher_provider``, with the text for that provider:
    :data:`~messagefoundry.store.crypto.RETIRED_WITHOUT_ACTIVE_TRANSIT` under ``vault_transit``,
    where Transit encrypts the rows, else ``make_cipher``'s own. Under ``vault_transit`` the store
    cipher reads no local key and never reaches :func:`_checked_active_key`, so the store open does
    not refuse there; what reads a local key there, the start gate and the DR backup and restore,
    does."""
    if not _split_retired(settings.encryption_keys_retired):
        return None
    if settings.cipher_provider == "vault_transit":
        return RETIRED_WITHOUT_ACTIVE_TRANSIT
    return RETIRED_WITHOUT_ACTIVE


def blank_active_key(settings: StoreSettings) -> bool:
    """Is ``MEFOR_STORE_ENCRYPTION_KEY`` set to blanks only, where the built-in provider reads it
    (BACKLOG #5310, #5308)? ``auto`` and ``env`` return that value as the active key. Beside a
    retired key it counts as no active key, so the start gate refuses it as
    :func:`_checked_active_key` and ``make_cipher`` do; with no retired key it is left to the
    open, which refuses it as a key that does not decode."""
    key = settings.encryption_key
    return (
        key is not None
        and key != ""
        and not key.strip()
        and settings.key_provider in ("auto", "env")
    )


def _checked_active_key(key: str | None, settings: StoreSettings) -> str | None:
    """``key`` (a provider's ``active_key()``), refusing "no key" wherever the settings promised one:
    from an EXTERNAL provider (BACKLOG #1998), from a pinned built-in provider that ignores the
    local key that is set (BACKLOG #2077), or beside a retired key (BACKLOG #5308). The one check
    both :func:`resolve_active_key` and :func:`resolve_decrypt_keys` pass, and the cipher build
    passes a host key ``open_store`` derived itself through, so every command that resolves a
    local store key gets it."""
    from messagefoundry.store.keyprovider import (
        _EXTERNAL_PROVIDERS,
        KeyProviderError,
        unread_key_refusal,
    )

    if key:
        if not key.strip() and (retired := retired_without_active_refusal(settings)) is not None:
            # A key of blanks only beside a retired key is no active key, as ``make_cipher`` reads
            # it (BACKLOG #5310, #5308). With no retired key it is returned, and the cipher build
            # refuses it as a key that does not decode, as before.
            raise _recorded(StoreCipherConfigError(retired), retired)
        return key
    # Each text is built from the settings alone, so it is recorded (:func:`_recorded`) and a site
    # that replaces the refusal keeps it.
    if settings.key_provider in _EXTERNAL_PROVIDERS:
        text = (
            f"[store].key_provider={settings.key_provider!r} resolved no key; refusing to use "
            "the identity (plaintext) cipher in its place."
        )
        raise _recorded(KeyProviderError(text), text)
    if (unread := unread_key_refusal(settings)) is not None:
        text = f"resolved no key, refusing to continue: {unread}"
        raise _recorded(KeyProviderError(text), text)
    if (retired := retired_without_active_refusal(settings)) is not None:
        # ``make_cipher``'s rule, with its text (BACKLOG #5310, #5308): a retired key with no
        # active key is a rotation missing its new key. Refused here, the check every key resolve
        # passes, so a DR restore's keyring is never the retired keys alone; recorded, so the
        # cipher build's fixed-text replacement keeps the text.
        raise _recorded(StoreCipherConfigError(retired), retired)
    return key


def resolve_decrypt_keys(
    settings: StoreSettings, *, posture: HopPosture | None = None
) -> list[str]:
    """The full **decrypt-capable** base64 keyring for this store — the active key followed by every
    retired (decrypt-only) key — sourced through the same :class:`KeyProvider` seam as
    :func:`resolve_active_key`/``open_store`` (ADR 0019). This is exactly the set the store cipher can
    decrypt with (``make_cipher(active, retired)`` in ``open_store``), so a caller that must decrypt
    *any* value the store could read — e.g. the DR restore-verify checking a backup taken under a
    now-retired key after a rotation (ADR 0049 AC-5: "incl. retired keys") — uses this, not just the
    active key. Order is active-first; duplicates and empties are dropped; an unset active key yields an
    empty list (identity cipher), and an unset active key beside a retired one is refused as
    ``make_cipher`` refuses it (:func:`_checked_active_key`, BACKLOG #5308), under every
    ``cipher_provider``, so a DR restore never decrypts under the retired keys alone. ``posture``
    is as on :func:`resolve_active_key`.

    The three refusals there apply here too, and here also to the key check (BACKLOG #4882): an
    error from the provider or the key check that has a codec error on it, whose chain cannot be
    read whole whether or not it holds one, or whose judgement raised an ``Exception``, is raised
    as :func:`_codec_safe_refusal` gives it. Any other is replaced as there. Either way, a
    ``BaseException`` that is not an ``Exception``, raised by the judgement's own code, and
    anything the fallback refusal itself raises propagate in place of the refusal or the error,
    with no cause and no context."""
    try:
        try:
            provider = resolve_key_provider(settings, posture=posture)
            active = _checked_active_key(provider.active_key(), settings)
            # Copied here, so a provider whose sequence reads as it is iterated is refused here too.
            retired_keys = list(provider.retired_keys())
        except Exception as exc:
            # The traceback of whatever leaves keeps this frame, the judgement's own escape
            # included, so the key the provider answered is dropped first; assigned rather than
            # deleted, since the call that raised may have left it unbound.
            active = None
            caught, refusal = exc, _codec_safe_refusal(exc)
        else:
            return _keyring(active, retired_keys)
        # As at :func:`resolve_active_key`, and with neither the caught error nor the refusal left
        # bound, even where the call raises, so no cycle through this frame keeps either.
        try:
            refusal = _in_place_of(caught, refusal, _KEY_SEAM_TEXTS, KeySeamHopRefused)
            raise refusal from None
        finally:
            del caught, refusal
    finally:
        _flush_unjudged()


def _keyring(active: str | None, retired_keys: Sequence[str]) -> list[str]:
    """``active`` then each retired key, empties and repeats dropped, active first."""
    ordered: list[str] = []
    if active:
        ordered.append(active)
    for retired in retired_keys:
        if retired:
            ordered.append(retired)
    # De-dup while preserving order (active first) so a key listed both active + retired isn't tried twice.
    seen: set[str] = set()
    keyring: list[str] = []
    for k in ordered:
        if k not in seen:
            seen.add(k)
            keyring.append(k)
    return keyring


def build_store_cipher(
    settings: StoreSettings, *, posture: HopPosture | None = None, host_key: str | None = None
) -> Cipher:
    """Build the at-rest cipher for ``settings`` — the SAME construction ``open_store`` uses (active key
    + retired decrypt-only keyring, ``write_v2=aad_bind``). Exposed so a store-DECOUPLED PHI-at-rest
    surface — the offline uploaded-logs files (ADR 0134) — encrypts under the identical DEK / keyring /
    rotation posture as the message store, without reaching into a live ``Store`` instance's private
    cipher. No key configured → the identity cipher (plaintext), exactly like the store.

    A ``ValueError`` from the build, a hop refusal included, is raised as a new
    :class:`StoreCipherConfigError`, which subclasses it: at least a key that is not base64 of 32 bytes, an unknown ``cipher_provider`` and a Transit
    client setting it refuses. Each comes from the settings or the key provider before the store
    reads a row, so a caller can treat that class as "could not start" where a bare ``ValueError``
    from the open could mean anything (vault BACKLOG #3054, item 8).

    ``host_key`` is the key :func:`open_store` derived from the host blob it read itself, under the
    ``host`` key provider (vault BACKLOG #3411), so the blob is read once per open; ``None`` resolves
    the key through the provider as every other caller does.

    ``posture`` is the instance posture the caller holds. It reaches the two Vault hops a cipher
    build can dial, the key provider and the Transit cipher, whose revocation guard is keyed on it
    (vault BACKLOG #2983). ``None`` counts as enforcing there, so a caller with no posture gets
    the strict answer.

    **A codec error is not chained (BACKLOG #3471, #4882).** Its own text names a byte of what it
    decoded, and its ``.object`` holds all of it, so a key source that yields bytes that are not
    text would put key material in the refusal and in any traceback of it. An error from the build
    of any class with a codec error on it is raised as :func:`_codec_safe_refusal` gives it, with
    no byte and no chain, and so is one whose chain cannot be read whole or whose judgement raised
    an ``Exception``. Every other error is replaced by a new one from :func:`_fresh_refusal`, with
    no chain: a ``ValueError`` as :class:`StoreCipherConfigError` with :data:`_UNTEXTED`, and
    another class with a fixed text chosen by its class. A refusal the engine built itself keeps
    the text the engine recorded for it, never read from the instance. Nothing is passed through,
    and no text is read from the error into the refusal (the seventh and eighth holds on engine PR
    2818); a Vault hop refusal's argument only chooses between two fixed texts (the tenth hold)."""
    texts = _TRANSIT_BUILD_TEXTS if settings.cipher_provider == "vault_transit" else _BUILD_TEXTS
    try:
        try:
            return _build_store_cipher(settings, posture, host_key)
        except Exception as exc:
            del host_key  # the store data key, dropped first, as at resolve_decrypt_keys
            caught, refusal = exc, _codec_safe_refusal(exc)
        # As at :func:`resolve_decrypt_keys`. A hop refusal is a ``StoreCipherConfigError`` here,
        # as every ``ValueError`` from the build is, so each command's key arm still reports it.
        try:
            refusal = _in_place_of(caught, refusal, texts, StoreCipherConfigError)
            raise refusal from None
        finally:
            del caught, refusal
    finally:
        _flush_unjudged()


def _in_place_of(
    caught: Exception, refusal: Exception | None, texts: _SiteTexts, hop_as: type[Exception]
) -> Exception:
    """``refusal``, as :func:`_codec_safe_refusal` gave it, or, where it gave none, a new one from
    :func:`_fresh_refusal`; called outside the handler. The replaced error's class is logged by
    name alone (:func:`_log_unjudged`), so a replaced error is not swallowed silently."""
    if refusal is not None:
        return refusal
    if _recorded_text(caught) is None:  # one the engine built is not news
        _log_unjudged("an error was replaced with a fixed text", type(caught))
        # Its cause's class too, read through the descriptor, since a provider wraps most
        # failures in one class and the cause is what tells them apart.
        cause = _CAUSE.__get__(caught)
        if cause is not None:
            _log_unjudged("the replaced error's cause", type(cause))
    return _fresh_refusal(caught, texts, hop_as)


#: The fixed texts :func:`_fresh_refusal` chooses from, by the replaced error's class: a hop
#: refusal, a DPAPI error, DPAPI unavailable, a ``ValueError``, and any other class.
_SiteTexts = tuple[str, str, str, str, str]


def _fresh_refusal(
    exc: Exception, texts: _SiteTexts, hop_as: type[Exception] = InsecureHopRefused
) -> Exception:
    """A new refusal in ``exc``'s place, for a site where :func:`_codec_safe_refusal` gave none,
    of the class its callers expect, chosen by ``exc``'s class as read with ``type``: an
    ``InsecureHopRefused``, a ``DpapiError``, a ``DpapiUnavailable``, a
    :class:`StoreCipherConfigError` for any other ``ValueError``, else a ``KeyProviderError``. Its
    text is the matching one of the site's ``texts``, or, for a refusal the engine built itself
    (:func:`_recorded_text`), the text recorded when it was built. No text is read from ``exc``
    into the refusal, nor its class name (the eighth hold on engine PR 2818).

    Two more texts are chosen where ``exc`` or its cause, read through ``BaseException``'s own
    descriptor, is exactly the Vault hop's marked refusal
    (:func:`~messagefoundry.config.tls_policy.is_vault_hop_refusal`), so a Vault hop the engine
    refused stays apart from one that crossed and failed later. A store revocation refusal
    (:func:`_is_vault_revocation_refusal`, which reads that refusal's argument to choose)
    gets :data:`_VAULT_REVOCATION_TEXT`, which offers the attestation; any other marked refusal gets
    :data:`_VAULT_HOP_TEXT`, which does not (the tenth hold on engine PR 2818)."""
    kind = type(exc)
    recorded = _recorded_text(exc)
    hop, dpapi, unavailable, value, other = texts
    for link in (exc, _CAUSE.__get__(exc)):
        if is_vault_hop_refusal(link):
            vault = (
                _VAULT_REVOCATION_TEXT if _is_vault_revocation_refusal(link) else _VAULT_HOP_TEXT
            )
            hop = value = other = vault
            break
    made: type[Exception]
    if issubclass(kind, InsecureHopRefused):
        made, text = hop_as, hop
    elif issubclass(kind, DpapiError):
        made, text = DpapiError, dpapi
    elif issubclass(kind, DpapiUnavailable):
        made, text = DpapiUnavailable, unavailable
    elif issubclass(kind, ValueError):
        made, text = StoreCipherConfigError, value
    else:
        made, text = KeyProviderError, other
    text = recorded or text
    return _recorded(made(text), text)


#: Each refusal the engine built here, by ``id``, with the text it was built with. Keyed by
#: identity and checked by identity, so an error cannot claim an entry through its own ``__eq__``
#: or ``__hash__``; an entry leaves when its refusal is collected.
_BUILT: dict[int, tuple[weakref.ref[Exception], str]] = {}


def _recorded(refusal: Exception, text: str) -> Exception:
    """``refusal``, recorded as built by the engine with ``text``."""
    key = id(refusal)
    _BUILT[key] = (weakref.ref(refusal, lambda _gone: _BUILT.pop(key, None)), text)
    return refusal


def _recorded_text(exc: BaseException) -> str | None:
    """The text the engine built ``exc`` with, when ``exc`` is itself one of its refusals, else
    ``None``. The instance's own ``args`` are never read: code that caught the refusal could have
    reassigned them."""
    entry = _BUILT.get(id(exc))
    return entry[1] if entry is not None and entry[0]() is exc else None


def _codec_safe_refusal(exc: Exception) -> Exception | None:
    """The refusal to raise in ``exc``'s place, outside the handler, when ``exc`` is a codec error,
    holds one, or has one on a link :func:`~messagefoundry.exception_origin.exception_chain`
    reaches, or ``None`` when it has none (BACKLOG #3471, #4882). That walk reads each link's
    ``__cause__`` and ``__context__`` both, a suppressed context included, since a text can be
    built from it, and each member of an exception group.

    - One that is, holds or has on its chain a codec error, and one whose chain cannot be read
      whole, too long or raising as it is read, is refused with a fixed text that says which, and
      reads nothing from the error or the codec error: no text, no argument, no class name (the
      seventh hold on engine PR 2818). So a chain that cannot be read whole is never judged clean.

    A ``ValueError`` is refused as :class:`StoreCipherConfigError` and any other class as
    ``KeyProviderError``, which at least every CLI command with a key arm reports as a key that
    could not be resolved.

    An ``Exception`` the judgement's own code raises outside the walk, which catches its own,
    such as a ``RecursionError`` at the recursion limit, is refused the same way, as one that could
    not be judged, with a fixed text that names no class, so the fallback runs none of ``exc``'s
    code, and the error it caught is logged by its class name (:func:`_log_unjudged`). A
    ``BaseException`` that is not an ``Exception``, such as a ``KeyboardInterrupt`` from a link's
    own code or from an attribute read of the codec error, and anything the fallback itself
    raises, such as a ``MemoryError``, propagate in place of any refusal, with no cause and no
    context.

    WHY THE LINKS ARE CLEARED (the holds on engine PR 2818). Each caller judges an error while
    handling it, so what the judgement or the fallback raises has that error as its context,
    directly or through the judgement's own error, and that error's text may quote the byte. The
    handler clears ``__cause__`` and ``__context__``, and resets ``__suppress_context__``, which
    clearing the cause sets, then re-raises with a bare ``raise``, which sets neither again. It
    writes each through ``BaseException``'s own descriptor (:data:`_CAUSE` and its siblings), as
    ``BaseException.__cause__.__set__(escaping, None)``, never by assignment to the instance,
    which runs a subclass's ``__setattr__``; one that raises would leave in the handler with the
    judged error as context (the third hold). It makes no Python call of its own: at the
    recursion limit such a call raises a fresh ``RecursionError`` in the handler, chained back to
    the judged error. The context is cleared first, since it is the link every escaping error
    has. At least these are left as they are: an exception group's members, the escaping error's
    own arguments, its traceback's frame locals, an interrupt delivered in the caller's handler
    outside the judgement's code, a finalizer that dropping a link's last reference runs, and an
    interrupt a signal handler raises at one of the three descriptor calls, each a C call where a
    signal handler can run. Raised before the first call clears the context, such an interrupt
    keeps the escaping error, still chained to the judged one, as its context; raised after it,
    only a cause the escaping error was given."""
    try:
        try:
            return _refusal_for(exc)
        except Exception as judging:  # noqa: BLE001 -- fail closed: the judgement ran exc's own code
            swallowed = type(judging)
        # Held, and written once the site has left its handler, so nothing the log call raises is
        # chained to ``judging`` or to the judged error.
        refusal = _refused(type(exc), _UNJUDGED)
        _log_unjudged("an error could not be judged for a codec error", swallowed)
        return refusal
    except BaseException as escaping:
        _CONTEXT.__set__(escaping, None)
        _CAUSE.__set__(escaping, None)
        _SUPPRESS_CONTEXT.__set__(escaping, False)
        raise


#: The text for every other ``ValueError`` from the build. It names the settings and the failure
#: modes the build checks, and reads nothing from the error (the seventh hold on engine PR 2818);
#: the refusal is raised after the handler has exited, so the error is not on its chain (the
#: eighth hold).
_UNTEXTED = (
    "the store cipher could not be built from the settings: check [store].cipher_provider "
    "('aesgcm' or 'vault_transit'), the Vault Transit settings when it is vault_transit, and every "
    "store key, active or retired, from MEFOR_STORE_ENCRYPTION_KEY, its key file, "
    "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED or [store].key_provider, each of which must be valid "
    "base64 of 32 bytes (generate one with `messagefoundry gen-key`); the error's own text is not "
    "shown"
)

#: What each refusal :func:`_refusal_for` gives opens with: the settings it may come from.
_KEY_SOURCE = (
    "the store key or cipher settings ([store].key_provider, [store].cipher_provider and the keys "
    "or Vault settings they read) were refused"
)

#: The fallback refusal's text. Like every refusal text here it reads nothing from the error.
_UNJUDGED = f"{_KEY_SOURCE}: an error that could not be judged, its class and text not shown"

#: :func:`_fresh_refusal`'s text, at both sites, for a Vault hop marked refusal that is not one of
#: the store's revocation refusals, at least an http:// address, a proxy's cleartext
#: credentials or an unchecked client key. It offers no attestation and reads nothing from the
#: refusal.
_VAULT_HOP_TEXT = (
    f"{_KEY_SOURCE}: the store's Vault hop was refused by the engine's own hop checks, its text "
    "not shown; check that MEFOR_STORE_VAULT_ADDR is an https:// address, any proxy variable, and "
    "the Vault CA and client settings"
)

#: :func:`_fresh_refusal`'s text, at both sites, for the store's revocation refusals, of the Vault
#: leg or the proxy leg. It keeps the remedy that needs no attestation, and offers the attestation
#: only on the precondition those refusals' own levers state (``strict_requests``'
#: ``_STORE_REVOCATION_LEVER`` and ``_STORE_PROXY_LEG_LEVER``), which only the operator can judge.
_VAULT_REVOCATION_TEXT = (
    f"{_KEY_SOURCE}: the store's Vault hop was refused because it checks no certificate "
    "revocation, its text not shown; a loopback Vault reached with no proxy crosses without an "
    "attestation, so check MEFOR_STORE_VAULT_ADDR and any proxy variable; otherwise, if revocation "
    "for this hop is covered outside the engine, set [store].vault_revocation_attested = true with "
    "a [store].vault_revocation_attested_reason that covers the Vault server's certificate and any "
    "https:// proxy's the hop goes through"
)


def _is_vault_revocation_refusal(refusal: BaseException) -> bool:
    """Whether ``refusal``, already exactly the Vault hop's marked refusal, is one of the store's
    two revocation refusals: the Vault leg's, as ``strict_requests.is_unrevoked_vault_hop_refusal``
    with ``"store"`` answers it, or the proxy leg's, whose text after the connector label is
    exactly ``_UNREVOKED_PROXY_LEG`` and ``_STORE_PROXY_LEG_LEVER``. A ``[secrets]`` refusal
    answers ``False``.

    Both tests read the refusal's text, so they run only on one whose single argument is an exact
    ``str``, read through ``BaseException``'s own descriptor, and so run none of the refusal's
    code. The answer only chooses between two fixed texts and nothing read is printed, but the
    argument can have been reassigned after the refusal was built: a reassigned one can at most
    choose the other fixed text. The module is read from ``sys.modules``, as
    ``is_vault_hop_refusal`` reads it; a judge or constant that is missing, or a judge that
    raises, answers ``False``, so the refusal is never replaced by the judge's own error."""
    args = _ARGS.__get__(refusal)
    if len(args) != 1 or type(args[0]) is not str:
        return False
    module = sys.modules.get(_VAULT_HOP_MODULE)
    if module is None:
        return False
    proxy_leg = getattr(module, "_UNREVOKED_PROXY_LEG", None)
    proxy_lever = getattr(module, "_STORE_PROXY_LEG_LEVER", None)
    store_proxy_leg = (
        f"{proxy_leg} {proxy_lever}"
        if type(proxy_leg) is str and type(proxy_lever) is str
        else None
    )
    if store_proxy_leg is not None and args[0].partition(": ")[2] == store_proxy_leg:
        return True
    judge = getattr(module, "is_unrevoked_vault_hop_refusal", None)
    if judge is None:
        return False
    try:
        return judge(refusal, "store") is True
    except Exception:  # noqa: BLE001 -- fail to the text that offers no attestation
        return False


#: :func:`_fresh_refusal`'s texts at the key seam (``resolve_active_key``, ``resolve_decrypt_keys``).
_KEY_SEAM_TEXTS: _SiteTexts = (
    f"{_KEY_SOURCE}: the hop to the key source was refused, its text not shown; check the key "
    "provider's address, its TLS settings and the instance posture",
    f"{_KEY_SOURCE}: the protected store key file ([store].encryption_key_file) could not be "
    "read as a key, its text not shown; check that it was protected for this account and holds "
    "an ASCII base64 key",
    f"{_KEY_SOURCE}: DPAPI is not available on this platform; use another key source",
    f"{_KEY_SOURCE}: a key was refused, its text not shown; every store key must be valid base64 "
    "of 32 bytes (generate one with `messagefoundry gen-key`)",
    f"{_KEY_SOURCE}: the key source failed, its text not shown; check [store].key_provider and "
    "its settings",
)

#: :func:`_fresh_refusal`'s texts at ``build_store_cipher``: the key seam's, with
#: :data:`_UNTEXTED` for a ``ValueError``.
_BUILD_TEXTS: _SiteTexts = (*_KEY_SEAM_TEXTS[:3], _UNTEXTED, _KEY_SEAM_TEXTS[4])

#: The cipher build's texts under ``cipher_provider = 'vault_transit'``, chosen by that setting: an
#: error of the Transit cipher's own build names its settings, not ``[store].key_provider``.
_TRANSIT_BUILD_TEXTS: _SiteTexts = (
    *_BUILD_TEXTS[:4],
    f"{_KEY_SOURCE}: the Vault Transit cipher could not be built, its text not shown; check "
    "[store].cipher_provider = 'vault_transit', MEFOR_STORE_VAULT_ADDR, MEFOR_STORE_VAULT_TOKEN, "
    "MEFOR_STORE_TRANSIT_KEY and the Transit key's type, and that the [vault] extra is installed",
)

#: The log line when the log call for a fail-closed judgement itself failed. It has no argument.
_LOG_FAILED = "store: a codec judgement failed closed, and its log line could not be written"

#: ``type``'s own ``__name__`` descriptor, so naming a class runs no metaclass code.
_NAME_OF_A_TYPE: Any = vars(type)["__name__"]


#: Log lines :func:`_log_unjudged` holds until a site has left its handler, per thread.
_UNLOGGED = threading.local()


def _log_unjudged(what: str, swallowed: type[BaseException]) -> None:
    """Hold a log line for the class of an error the codec judgement caught to fail closed
    (CLAUDE.md section 6), by its name alone: never its text, nor the judged error's, either of
    which may quote the byte. A name that is not an ASCII identifier is not printed, as one a class
    built from data could carry it. The line is written by :func:`_flush_unjudged`, which each site
    calls once it has left its ``except`` block, so no log call runs while the judged error is
    being handled: a handler that fails would print it as the context of its own error (the eighth
    hold on engine PR 2818)."""
    name = _NAME_OF_A_TYPE.__get__(swallowed)
    shown = name if type(name) is str and name.isascii() and name.isidentifier() else "unnamed"
    held: list[tuple[str, str]] = getattr(_UNLOGGED, "lines", [])
    held.append((what, shown))
    _UNLOGGED.lines = held


def _flush_unjudged() -> None:
    """Write the lines :func:`_log_unjudged` held, as WARNINGs with no ``exc_info``. If a log call
    fails, :data:`_LOG_FAILED` is logged as an ERROR instead, with no argument, so the failure is
    not silent. If that fails too, the logger itself is broken and nothing is left to report with;
    it is not raised, so the refusal is not replaced, and the refusal is then the only record."""
    held: list[tuple[str, str]] = getattr(_UNLOGGED, "lines", [])
    _UNLOGGED.lines = []
    for what, shown in held:
        _write_unjudged(what, shown)


def _write_unjudged(what: str, shown: str) -> None:
    """One held line, as :func:`_flush_unjudged` says."""
    try:
        log.warning("%s (%s); refused with a fixed text", what, shown)
    except Exception:  # noqa: BLE001 -- the log call is what failed; say so with fixed text
        try:
            log.error(_LOG_FAILED)
        except Exception:  # noqa: BLE001 -- the logger is broken; see the docstring
            return


#: ``BaseException``'s own link descriptors, which ``BaseException.__cause__`` and its siblings
#: resolve to, so clearing a link runs no subclass code (the third hold on engine PR 2818). Read
#: through ``vars``, since the stubs give ``BaseException.__cause__`` the instance attribute's
#: type, which has no ``__set__``.
_CAUSE: Any = vars(BaseException)["__cause__"]
_CONTEXT: Any = vars(BaseException)["__context__"]
_SUPPRESS_CONTEXT: Any = vars(BaseException)["__suppress_context__"]

#: ``BaseException``'s own ``args`` descriptor. Not a link and never cleared: it is only read, by
#: :func:`_is_vault_revocation_refusal`, so the read runs no subclass code.
_ARGS: Any = vars(BaseException)["args"]


def _refusal_for(exc: Exception) -> Exception | None:
    """:func:`_codec_safe_refusal`'s judgement, which may run ``exc``'s own code in the walk. The
    refusal's text is fixed and reads nothing from ``exc`` or the codec error it finds (the seventh
    hold on engine PR 2818); only its class, read with ``type``, picks the refusal's type. The walk
    that selects the codec error still tests each link with ``isinstance``, which can read
    ``__class__``, and reads each link's arguments."""
    codec, read_whole = _codec_error_on(exc)
    if not read_whole:
        text = f"{_KEY_SOURCE}: an error whose chain cannot be read whole, its text not shown"
    elif codec is None:
        return None
    elif codec is exc:
        text = f"{_KEY_SOURCE}: an error that is or holds a codec error, its text not shown"
    else:
        text = f"{_KEY_SOURCE}: an error whose chain holds a codec error, its text not shown"
    return _refused(type(exc), text)


def _refused(kind: type[Exception], text: str) -> Exception:
    """``text`` as :class:`StoreCipherConfigError` for a ``ValueError`` ``kind``, else as
    ``KeyProviderError``. ``kind`` is the judged error's class as read with ``type``, which runs none
    of its code."""
    made = StoreCipherConfigError if issubclass(kind, ValueError) else KeyProviderError
    return _recorded(made(text), text)


def _codec_error_on(exc: BaseException) -> tuple[BaseException | None, bool]:
    """The first error :func:`~messagefoundry.exception_origin.exception_chain` reaches from
    ``exc``, ``exc`` first, that is a codec error or prints one, or ``None``; and whether the chain
    was read whole. It was not when the walk raised, too long or from a link's own code, and then
    no error is named (BACKLOG #4882). A ``BaseException`` that is not an ``Exception``
    propagates; each caller clears its links, as :func:`_codec_safe_refusal` says."""
    try:
        codec = next(
            (
                e
                for e in exception_chain(exc)
                if isinstance(e, UnicodeError) or prints_a_codec_error(e)
            ),
            None,
        )
    except Exception as walking:  # noqa: BLE001 -- fail closed: too long, or a link's own code
        swallowed = type(walking)
    else:
        return codec, True
    _log_unjudged("an error's chain could not be read whole for a codec error", swallowed)
    return None, False


def _codec_chain_reading(exc: BaseException) -> str | None:
    """For the PostgreSQL store's TLS context wrap, what to say of ``exc`` in place of its text:
    ``"from a codec error"`` where a codec error is on its chain as :func:`_codec_error_on` reads
    it, ``"whose chain cannot be read whole"`` where that read did not finish, else ``None``
    (BACKLOG #3471, #4882). Whatever it answers, the wrap reads nothing else from ``exc`` (the
    seventh hold on engine PR 2818). A ``BaseException`` from the walk, such as a
    ``KeyboardInterrupt``, propagates with no cause and no context, its links cleared through
    ``BaseException``'s descriptors as :func:`_codec_safe_refusal` says."""
    try:
        codec, read_whole = _codec_error_on(exc)
    except BaseException as interrupt:
        _CONTEXT.__set__(interrupt, None)
        _CAUSE.__set__(interrupt, None)
        _SUPPRESS_CONTEXT.__set__(interrupt, False)
        raise
    if not read_whole:
        return "whose chain cannot be read whole"
    return None if codec is None else "from a codec error"


class StoreCipherConfigError(ValueError):
    """The store cipher could not be built from the settings; see :func:`build_store_cipher`. A
    ``ValueError`` from the build is replaced by a new one with a fixed text and no chain (the
    eighth hold on engine PR 2818): :data:`_UNTEXTED`, or the text the key resolution recorded for
    its own refusal. Three kinds get :func:`_codec_safe_refusal`'s fixed text instead (BACKLOG
    #3471, #4882): one with a codec error on it, one whose chain cannot be read whole, whether or
    not it holds a codec error, and one whose judgement raised an ``Exception``."""


class KeySeamHopRefused(InsecureHopRefused, KeyProviderError):
    """A hop refusal at the key seam, :func:`resolve_active_key` and :func:`resolve_decrypt_keys`
    (vault BACKLOG #8163 item 11). Still an ``InsecureHopRefused``, so a caller that reports a hop
    refusal still does, and a ``KeyProviderError`` too, so a CLI key arm that catches a key that
    could not be resolved reports it: ``restore`` and ``restore-verify`` exit 2 on it, where a
    plain hop refusal reached the dispatch floor and exited 1."""


def _build_store_cipher(
    settings: StoreSettings, posture: HopPosture | None, host_key: str | None = None
) -> Cipher:
    if settings.cipher_provider == "vault_transit":
        # ADR 0138: bulk at-rest crypto INSIDE Vault/OpenBao Transit — the plaintext DEK never enters
        # engine heap (ASVS 13.3.3). Lazy-imported so the base install pulls no Vault SDK; fails closed at
        # open (KeyProviderError → serve refuses) rather than degrading to plaintext.
        from messagefoundry.store.crypto_transit import build_transit_cipher

        return build_transit_cipher(settings, posture=posture)
    if settings.cipher_provider != "aesgcm":
        raise ValueError(
            f"[store].cipher_provider={settings.cipher_provider!r} is not a known cipher provider "
            "(expected 'aesgcm' or 'vault_transit')"
        )
    retired = _split_retired(settings.encryption_keys_retired)
    try:
        # A host key passes the same key check a resolved one does (BACKLOG #5310, #5308), so a
        # refusal ``make_cipher`` would raise unrecorded, and the build's fixed-text replacement
        # would print as :data:`_UNTEXTED`, is raised recorded there instead.
        active = (
            _checked_active_key(host_key, settings)
            if host_key is not None
            else resolve_active_key(settings, posture=posture)
        )
        return make_cipher(
            active,
            retired,
            write_v2=settings.aad_bind,
            allow_unmarked=settings.allow_unmarked_ciphertext,
        )
    finally:
        # Vault BACKLOG #8163 item 21: an error leaving here keeps this frame on its traceback, so
        # the key text it holds is dropped first, whatever raised. That matters where
        # build_store_cipher does not replace the error, a BaseException that is not an Exception,
        # and there the frames below this one, make_cipher's among them, still hold the key they
        # were passed. Assigned, not deleted, since the call that raised may have left ``active``
        # unset.
        active = host_key = None
        retired = []


class StoreNotFoundError(RuntimeError):
    """:func:`open_store` was pointed at an absent store without ``create=True`` (BACKLOG #1780).

    ``path`` is the absent SQLite file as configured, or for a server backend the database name.
    A server database counts as absent when it holds no ``schema_meta`` table: the database itself
    exists, but nothing has built a MessageFoundry store in it. Build one with :meth:`server_schema`."""

    def __init__(self, path: Path | str, *, message: str | None = None) -> None:
        self.path = path
        super().__init__(
            message
            or f"no SQLite store at {path}: refusing to create one "
            "(check [store].path or --db; `python -P -X disable-remote-debug -m messagefoundry serve` creates the store on its first run)"
        )

    @classmethod
    def server_schema(cls, backend: StoreBackend, database: str | None) -> StoreNotFoundError:
        """A server database with no ``schema_meta`` table, opened by a caller that does not build.

        Raised by a ``create=False`` open under ``[store].schema_management = auto``, and by a
        ``read_only`` open in either mode. An ordinary ``external`` open refuses the same database as
        not provisioned instead, because no open builds anything there."""
        where = (
            "[store].db_schema and the role's USAGE on that schema"
            if backend is StoreBackend.POSTGRES
            else "the login's default schema"
        )
        return cls(
            database or "",
            message=(
                f"no MessageFoundry store in the {backend.value} database {database!r}: it has no "
                "schema_meta table this login can see, and this command does not build one (check "
                f"[store].database and {where}. Under [store].schema_management = 'external', the "
                f"default, a DBA builds the store with `{PROVISION_SCHEMA_COMMAND}`; under 'auto', "
                "`python -P -X disable-remote-debug -m messagefoundry serve` builds it on its first run)"
            ),
        )


#: The operator command that provisions a server-DB schema (#305). Named in one place because every
#: refusal under ``[store].schema_management = external`` must tell the operator how to clear it.
PROVISION_SCHEMA_COMMAND = "messagefoundry store provision-schema"


def warn_stale_schema_read_only(
    logger: logging.Logger, backend: StoreBackend, database: str | None
) -> None:
    """The WARNING a read-only server-DB open logs over a stale ``schema_meta`` marker (#1780).

    A read-only open runs no DDL, so it opens the schema as it is, as the SQLite read-only open does,
    rather than refusing the inspection it was asked for."""
    logger.warning(
        "%s: the store schema in database %r is not current for this build; opened read-only "
        "without upgrading it, so a read that needs a newer object will fail",
        backend.value,
        database,
    )


class SchemaNotProvisionedError(RuntimeError):
    """A server-DB store opened under ``[store].schema_management = external`` found no usable
    ``schema_meta`` marker for this build's DDL batch (BACKLOG #305, ASVS 13.2.2).

    External mode never runs schema DDL at open, so a fresh database, or the first start of a build
    whose schema moved, refuses here until a DDL-capable principal runs
    :data:`PROVISION_SCHEMA_COMMAND`. ``schema`` is this login's default schema, and ``hint`` names a
    cause re-running that command would not fix, so a refusal does not send an operator round a loop
    of "already current" for the causes the backend can see."""

    def __init__(
        self,
        backend: StoreBackend,
        database: str | None,
        expected: str,
        *,
        schema: str | None = None,
        hint: str | None = None,
    ) -> None:
        self.backend = backend
        self.database = database
        self.expected = expected
        self.schema = schema
        self.hint = hint
        where = f" (this login's default schema is {schema!r})" if schema else ""
        super().__init__(
            f"the {backend.value} store schema in database {database!r} is not provisioned for this "
            f"build{where}: schema_meta is absent, not visible to this login, or records a different "
            f"DDL batch (this build expects {expected[:12]}...). [store].schema_management is "
            "'external', so the engine runs no schema DDL at open and is refusing to start. Have a "
            f"DBA run `{PROVISION_SCHEMA_COMMAND}` against this database as a principal that may "
            "create objects (docs/DEPLOY-SERVER-DB.md section 2), then start again."
            + (f" If it reports the schema already current: {hint}." if hint else "")
            + " Set [store].schema_management = 'auto' only if the runtime principal is meant to "
            "hold standing DDL rights"
        )


class StoreGrantsMissingError(RuntimeError):
    """The provisioned schema is current, but the runtime login cannot use all of it (BACKLOG #305).

    Raised at open under ``[store].schema_management = external`` so a missing row grant refuses the
    start instead of failing the first pipeline path that touches the object. ``provision-schema``
    cannot fix it: the grant is the DBA's."""


class SchemaLockTimeout(RuntimeError):
    """A server-DB store open did not get the schema lock within ``[store].schema_lock_timeout``
    (BACKLOG #1726; docs/CONFIGURATION.md says why the wait has its own bound).

    Raised inside the open's schema transaction, which then rolls back with nothing applied; a
    later open retries the batch. Deliberately NOT a ``TimeoutError``, for the reason
    :class:`StoreAcquireTimeout` gives."""

    def __init__(self, backend: StoreBackend, lock: str, timeout: float) -> None:
        self.backend = backend
        self.lock = lock
        self.timeout = timeout
        super().__init__(self._message())

    def _message(self) -> str:
        return (
            f"{self.backend.value}: the schema lock {self.lock!r} was not acquired within "
            f"{self.timeout:.15g} s; another engine shard or cluster node may be migrating the store "
            "schema. Start again once it finishes, or raise [store].schema_lock_timeout"
        )


class SchemaDdlLockTimeout(SchemaLockTimeout):
    """The open HELD the schema lock, but one of its DDL statements did not get its own table lock
    within ``[store].schema_lock_timeout`` (BACKLOG #1726).

    The bound covers the lock wait only, never how long a build runs once it has its lock. Without
    it, a ``CREATE INDEX`` or ``ALTER`` queued behind any open transaction on a store table waits
    forever while holding the schema lock, and on Postgres its queued lock request also blocks every
    later write to that table. Raised inside the schema transaction, which then rolls back with
    nothing applied; a later open retries the batch. A subclass, so a caller that handles
    :class:`SchemaLockTimeout` handles this too."""

    def _message(self) -> str:
        # On Postgres a stricter role or database lock_timeout is kept, so it may be what fired.
        stricter = (
            " (or the role's or database's own lock_timeout, if that is stricter)"
            if self.backend is StoreBackend.POSTGRES
            else ""
        )
        return (
            f"{self.backend.value}: holding the schema lock {self.lock!r}, a DDL statement did not "
            f"get its table lock within {self.timeout:.15g} s{stricter}; an open transaction on a "
            "store table, from another engine shard, cluster node or session, may be blocking it. "
            "Nothing was applied. Start again once that transaction ends, or raise "
            "[store].schema_lock_timeout"
        )


#: How long each lock wait of a server backend's connection flag statement may last, on
#: ``connection_flag`` (BACKLOG #2623). The toggle holds the store's audit lock while it waits, so
#: this also bounds how long a foreign lock on that table can hold every audit append, per lock
#: wait and per attempt, not per statement or per toggle. It sits under the engine's
#: ``CONNECTION_FLAG_WRITE_TIMEOUT_SECONDS``, which covers the whole store call, so a toggle that
#: gets the audit lock at once and meets one lock hears this refusal before the engine stops
#: waiting. A statement that meets two locks, or a toggle that first queued for the audit lock, can
#: still be cut off by the engine instead, though each lock wait on ``connection_flag`` still ends
#: at this bound; the wait for the audit lock is not bounded by it. Where a non-zero
#: ``[store].command_timeout`` is at or under it, the driver's timeout ends the wait first, and SQL
#: Server's retry waits again. ADR 0007, amendment of 2026-10-31, records at least what it does not
#: cover.
CONNECTION_FLAG_LOCK_TIMEOUT_SECONDS = 5.0

#: The widest ``attachment.content_type`` every backend holds, in UTF-16 code units: SQL Server's
#: ``NVARCHAR(256)``, whose DDL is built from this value (SQLite and PostgreSQL use unbounded
#: ``TEXT``). The stored value is a sender-controlled OBX-5.2 label, so the ingress detach downgrades
#: a wider one before the write, and the download route serves a wider one as the generic type
#: (BACKLOG #1619).
ATTACHMENT_CONTENT_TYPE_MAX = 256


class ConnectionFlagLockTimeout(RuntimeError):
    """A lock wait of a server backend's flag statement on ``connection_flag`` did not end within
    :data:`CONNECTION_FLAG_LOCK_TIMEOUT_SECONDS`, or within a stricter ``lock_timeout`` a Postgres
    role or database sets (BACKLOG #2623). Toggles run one at a time under
    the audit lock, so the holder is something other than a toggle: at least a writer outside the
    store, or a schema change holding a lock on the table.

    Raised inside the toggle's transaction, which then rolls back with nothing written; the store
    method's docstring says what happens where that rollback fails. It is never retried there,
    since a retry would hold the audit lock again behind the same holder."""

    def __init__(self, backend: StoreBackend, timeout: float) -> None:
        self.backend = backend
        self.timeout = timeout
        stricter = (
            " (or the role's or database's own lock_timeout, if that is stricter)"
            if backend is StoreBackend.POSTGRES
            else ""
        )
        super().__init__(
            f"{backend.value}: a connection flag statement did not get its lock on the flag table "
            f"within {timeout:.15g} s{stricter}; another session, or a schema change, holds one. "
            "Nothing was written"
        )


@dataclass(frozen=True, slots=True)
class SchemaProvisionResult:
    """What ``provision-schema`` did (BACKLOG #305).

    ``applied`` is whether the DDL batch ran (``False``: the marker was already current). ``schema``
    is where the batch's unqualified objects live for the provisioning principal, printed so an
    operator can match it against the schema a refused runtime login names. ``options_off`` names any
    SQL Server database option that is OFF after the run, read back rather than inferred, with
    ``remedy`` the statements that turn them on. ``READ_COMMITTED_SNAPSHOT`` among them makes the run
    PARTIAL, because the store refuses to open while it is off (BACKLOG #1628)."""

    applied: bool
    schema: str | None = None
    options_off: tuple[str, ...] = ()
    remedy: str | None = None


#: The cause :class:`KeylessAuditChainRefused` names when the settings name a store key that the
#: key provider did not resolve, shared with ``cipher-audit``'s KEY_MISMATCH behind that refusal.
KEY_NAMED_UNRESOLVED: Final = (
    "A store key is configured, but [store].key_provider resolved no key in this environment"
)


class KeylessAuditChainRefused(RuntimeError):
    """:func:`open_store` found a FRESH store with no keying secret, and the caller did not pass the
    audited opt-out's verdict (BACKLOG #1916). ``refused_by`` names the deciding setting.
    ``key_named`` says the settings name a key that the key provider did not resolve, which is a
    different fix from "no key is set" and so gets its own sentence."""

    def __init__(self, path: str, refused_by: str, *, key_named: bool = False) -> None:
        self.path = path
        self.refused_by = refused_by
        self.key_named = key_named
        cause = f"{KEY_NAMED_UNRESOLVED}, so the store opened keyless. " if key_named else ""
        super().__init__(
            f"refusing to open {path} keyless: its audit log is empty, so the first audit row this "
            "command wrote would start a KEYLESS audit chain, and a keyed open later reports a "
            f"chain that starts keyless as broken (nothing re-keys existing rows). {cause}Set the key the "
            "service runs with -- MEFOR_STORE_ENCRYPTION_KEY, or [store].encryption_key_file -- in "
            "the environment running this command. If the service deliberately runs keyless, set "
            f"the same audited opt-out here. The deciding setting is {refused_by}."
        )


def store_driver_errors() -> tuple[type[Exception], ...]:
    """The base exception classes the database drivers behind each backend raise (BACKLOG #1983).

    For a caller that must catch a refused store call on every backend, such as a CLI command that
    opens its store through :func:`open_store`. ``sqlite3.DatabaseError`` alone covers only SQLite:
    asyncpg's errors (PostgreSQL) and pyodbc's (SQL Server, through aioodbc) subclass neither it nor
    ``RuntimeError``, and the store layer has no common engine type that wraps them.

    Driver errors only. A caller adds the rest itself: ``RuntimeError`` for the engine's own
    refusals (the acquire timeout, a keyless audit append) and ``OSError`` for a connection lost at
    the socket. For the two DB-API drivers this names ``DatabaseError``, not the ``Error`` root, so
    an interface misuse such as a bad bind still reads as a defect rather than a refusal.

    The two server drivers are optional extras, so each is imported here, guarded, and left out
    when it is absent. A driver that is not installed cannot have raised anything.
    """
    import sqlite3

    errors: list[type[Exception]] = [sqlite3.DatabaseError]
    try:
        import asyncpg
    except ImportError:
        pass
    else:
        # asyncpg has three roots, measured on 0.31.0: the server's errors (a lost connection among
        # them), the client's, and its internal ones, such as a protocol error.
        errors += [asyncpg.PostgresError, asyncpg.InterfaceError, asyncpg.InternalClientError]
    try:
        import pyodbc
    except ImportError:
        pass
    else:
        errors.append(pyodbc.DatabaseError)  # a lost link is OperationalError, beneath it
    return tuple(errors)


def store_connect_errors() -> tuple[type[Exception], ...]:
    """What a store raises when it cannot reach its database, beyond :func:`store_driver_errors`
    (vault BACKLOG #3054, item 10). At least ``OSError``, which asyncpg raises for a refused
    connection, :class:`StoreAcquireTimeout`, a pool borrow that waited out a database that stopped
    answering, and pyodbc's ``Error`` root. pyodbc raises the root itself for every SQLSTATE it does
    not map, such as a missing ODBC driver (01000) or a deadlock victim (40001), and its
    ``InterfaceError`` for a failed login (28000). The pyodbc entry is left out when it is not
    installed."""
    errors: list[type[Exception]] = [OSError, StoreAcquireTimeout]
    try:
        import pyodbc
    except ImportError:
        pass
    else:
        errors.append(pyodbc.Error)
    return tuple(errors)


@cache
def store_call_errors() -> tuple[type[Exception], ...]:
    """What a refused store call can raise, on any backend: :func:`store_driver_errors`, plus
    ``RuntimeError`` and ``OSError`` as that function asks a caller to add, and ``ValueError``,
    which aiosqlite raises for a closed connection before sqlite3 is reached. A caller that must not
    read a bug as a refusal re-raises :data:`~messagefoundry.audit_write.AUDIT_WRITE_DEFECTS`
    first. Cached, because naming a server driver imports it: build it at startup, so the first
    refusal does not run that import on the event loop (vault BACKLOG #3145, #3113)."""
    return (RuntimeError, OSError, ValueError, *store_driver_errors())


@cache
def sealed_read_errors() -> tuple[type[Exception], ...]:
    """What a refused read of a sealed record can raise (BACKLOG #5559): :func:`store_call_errors`
    and ``CipherError``, from a record that cannot be decrypted. The same caveat holds: a caller
    that must not read a bug as a refusal re-raises
    :data:`~messagefoundry.audit_write.AUDIT_WRITE_DEFECTS` first. Cached, as
    :func:`store_call_errors` is, so a refusal path builds no tuple (BACKLOG #5559 added item 10)."""
    return (*store_call_errors(), CipherError)


@cache
def audit_write_errors() -> tuple[type[Exception], ...]:
    """What a refused audit write raises, at least on the store backends and key modes named here
    (BACKLOG #2137, #3403). The auth service's store-refusal audit writes and the API's
    ``alert_rules_withheld`` row catch this set; at least a few other audit writes catch their own.

    :func:`store_call_errors`: the drivers' own errors, ``RuntimeError`` for the engine's own
    refusals (the acquire timeout, a keyless audit append), ``OSError`` for a connection lost at the
    socket, and ``ValueError``, which aiosqlite raises for a closed connection before sqlite3 is
    reached. ``CipherError``, which a ``vault_transit`` store raises when Transit cannot compute the
    audit-chain MAC (ADR 0138). And the driver roots that set stops beneath: ``sqlite3.Error``,
    which takes ``sqlite3.InterfaceError``, and pyodbc's ``Error`` through
    :func:`store_connect_errors`, which says when pyodbc raises it. So, unlike
    :func:`store_driver_errors`, this set reads a SQLite interface error as a refusal: an audit
    write's caller keeps its answer either way, and the row's loss is logged.

    Every class in :data:`~messagefoundry.audit_write.AUDIT_WRITE_DEFECTS` is inside this set, so a
    caller that passes them as ``defects`` still raises them, because
    :func:`~messagefoundry.audit_write.write_audit_soft` tries ``defects`` first. Cached, like
    :func:`store_call_errors`, because naming a server driver imports it: build it at startup."""
    import sqlite3

    return (CipherError, sqlite3.Error, *store_call_errors(), *store_connect_errors())


def store_open_errors() -> tuple[type[Exception], ...]:
    """:func:`store_driver_errors` and :func:`store_connect_errors`: at least the driver and
    connection errors a store open can raise, on any backend."""
    return (*store_driver_errors(), *store_connect_errors())


def audit_chain_read_errors() -> tuple[type[Exception], ...]:
    """What a read of the audit chain's rows can raise from the store: :func:`store_open_errors`,
    and ``UnicodeError``, which a driver raises decoding a row's text. The one list both the open's
    tag (:func:`~messagefoundry.store.store.note_audit_chain_read`) and ``audit-verify`` read, so
    the two cannot drift (vault BACKLOG #3054, item 10)."""
    return (*store_open_errors(), UnicodeError)


def driver_sqlstate(exc: BaseException) -> str | None:
    """The 5-character SQLSTATE a server driver's error carries, or ``None``: asyncpg's
    ``sqlstate`` attribute, or pyodbc's first argument. Only a server driver's own error is read for
    one, so an ``OSError("reset")`` is never given a SQLSTATE of ``reset``."""
    state = getattr(exc, "sqlstate", None)
    if state is None and _is_server_driver_error(exc) and exc.args:
        state = exc.args[0]
    if isinstance(state, str) and len(state) == 5 and state.isalnum():
        return state
    return None


def _is_server_driver_error(exc: BaseException) -> bool:
    """Whether ``exc`` is a server driver's error: one of :func:`store_driver_errors` or pyodbc's
    root, and not SQLite's."""
    import sqlite3

    bases = [*store_driver_errors()]
    try:
        import pyodbc
    except ImportError:
        pass
    else:
        bases.append(pyodbc.Error)
    return isinstance(exc, tuple(bases)) and not isinstance(exc, sqlite3.Error)


def is_store_shape_error(exc: BaseException) -> bool:
    """Whether ``exc`` says the store's tables, columns, types or grants are not what a read needs,
    and not anything about a row: SQLite's schema-step error, or SQLSTATE class 42 (syntax error or
    access rule violation). SQL Server reports at least a lock timeout and a full log under the
    generic 42000 too, so that one counts only with native error 229 or 230, a denied permission."""
    from messagefoundry.store.schema_verify import is_schema_step_error

    if is_schema_step_error(exc):
        return True
    state = driver_sqlstate(exc)
    if state == "42000":
        return any(f"({code})" in str(exc) for code in (229, 230))
    return state is not None and state.startswith("42")


# --- the read-only cipher-cell walk the server stores share (BACKLOG #1719) --------------------
# `cipher_cells.read_server_cipher_cells` and its callers read a PostgreSQL or SQL Server store
# through the methods of `cipher_cells.CipherCellSource`, for `messagefoundry cipher-audit`. Each
# backend writes its catalog and chunk reads in its own dialect; the identifier check and the surface-sealed rule are not dialect, so they are here
# once. Every identifier a walk read is given is a declared constant from `cipher_cells`, and only
# values are bound as parameters. A read may run more than one statement. Each statement takes its
# own connection borrow and ends its read transaction before it returns, so no read transaction
# spans two chunks.


def check_walk_identifiers(*names: str) -> None:
    """Refuse a cipher-walk identifier that is not a plain ASCII name. The walk's names are declared
    constants, so this only stops a caller that passed something else."""
    for name in names:
        if not (name.isascii() and name.isidentifier()):
            raise ValueError(f"not a plain identifier for the cipher walk: {name!r}")


class _SurfaceReads(Protocol):
    """The two dialect reads :meth:`ServerCipherWalk.cipher_walk_surface_sealed` asks a store for."""

    async def _surface_keyed(self, table: str, column: str) -> bool: ...

    async def _surface_holds_ciphertext(self, table: str, column: str, like: str) -> bool: ...


class ServerCipherWalk:
    """The cipher-walk read both server stores answer alike, over their own dialect reads."""

    async def cipher_walk_surface_sealed(
        self: _SurfaceReads, table: str, column: str, *, keyed: bool
    ) -> bool:
        """Whether the store has sealed ``table.column``, by the rule its at-open sweep applies
        (BACKLOG #3383); ``keyed`` says the ``keyed_surface`` table is to be asked: the caller passes it only
        when the catalog read shows the table with both columns this reads. Up to two
        statements: the surface's marker row, then one marked value."""
        check_walk_identifiers(table, column)
        if keyed and await self._surface_keyed(table, column):
            return True
        return await self._surface_holds_ciphertext(table, column, f"{MARKER_PREFIX}%")


def _absent_sqlite_store(settings: StoreSettings) -> Path | None:
    """The configured SQLite path when nothing is there, else ``None``.

    ``:memory:`` puts nothing on disk, so it has no file to be absent. Only ``FileNotFoundError``
    counts as absent. Any other stat failure, such as a permission error on an ancestor, is left for
    the open to report, because SQLite could not have created a file there either. The verifier keeps
    a stricter twin, ``verify/smoke.py::missing_sqlite_store`` (``is_file``), so that it can refuse
    without importing the store stack."""
    if settings.backend is not StoreBackend.SQLITE or settings.path == ":memory:":
        return None
    path = Path(settings.path)
    try:
        path.stat()
    except FileNotFoundError:
        return path
    except OSError:
        pass
    return None


#: SQLSTATEs a server driver reports for a connection it could not establish: 08001 (unable to
#: establish one) and 08004 (the server rejected it). The invalid-authorization class, 28, a
#: refused login, is matched by its prefix. Each names a failed dial, not that no earlier dial in
#: the same open succeeded, so :func:`_failed_before_connecting` asks where it was raised too.
_CONNECT_ONLY_SQLSTATES: Final = frozenset({"08001", "08004"})
#: The modules whose ``_create_pool`` builds a server store's pool. Each backend's open calls it
#: once, first among the calls that can reach the database, and hands the cipher to the store only
#: after it returns.
_POOL_CREATION_MODULES: Final = frozenset(
    {"messagefoundry.store.postgres", "messagefoundry.store.sqlserver"}
)


def _raised_creating_the_pool(exc: BaseException) -> bool:
    """Whether ``exc``'s traceback passes through a server backend's ``_create_pool``, so it was
    raised before the store that holds the cipher was built. A backend that catches such an error
    and raises another outside that call answers ``False``, which keeps the key."""
    tb = exc.__traceback__
    while tb is not None:
        frame = tb.tb_frame
        if (
            frame.f_code.co_name == "_create_pool"
            and frame.f_globals.get("__name__") in _POOL_CREATION_MODULES
        ):
            return True
        tb = tb.tb_next
    return False


def _failed_before_connecting(exc: Exception) -> bool:
    """Whether a minting server open's ``exc`` proves it wrote nothing under its key (vault BACKLOG
    #8119 item 2, the Manager's ruling of 2026-11-10): raised while the backend built its pool,
    before the store that holds the cipher existed (:func:`_raised_creating_the_pool`), AND of a
    class only a failed dial raises: the hop's own TLS settings refused (``InsecureHopRefused``), a
    refused or unresolvable address (``ConnectionRefusedError``, ``socket.gaierror``), or a
    driver's connection or login refusal named by its SQLSTATE (:data:`_CONNECT_ONLY_SQLSTATES`,
    class 28). Anything else answers ``False``, and the minting command keeps the key: at least
    any failure after the pool was built, a timeout, a ``RuntimeError``, and a dial failure a
    backend wraps in another class, such as SQL Server's database-options connection under
    ``auto``, or asyncio's combined error for several addresses."""
    import socket

    if not _raised_creating_the_pool(exc):
        return False
    if isinstance(exc, (InsecureHopRefused, ConnectionRefusedError, socket.gaierror)):
        return True
    state = driver_sqlstate(exc)
    return state is not None and (state in _CONNECT_ONLY_SQLSTATES or state.startswith("28"))


async def open_store(
    settings: StoreSettings,
    *,
    create: bool = False,
    read_only: bool = False,
    message_events: str = "all",
    posture: HopPosture | None = None,
    keyless_chain_refusal: str | None = KEYLESS_REFUSED_BY_NO_OPT_OUT,
    refusal_hook: UnmarkedRefusalHook | None = None,
    custody: HostBlob | None = None,
    recovery_wrap: bytes = b"",
    before_first_write: Callable[[Any], Awaitable[None]] | None = None,
) -> Store:
    """Open the store for the configured backend — the single backend-selection seam.

    ``create`` (BACKLOG #1780) must be passed ``True`` by a caller that provisions a store: ``serve``'s
    first run, and ``provision-admin`` once the first Administrator's password passed the policy.
    The engine creates no account on its own (ADR 0183 Amendment A), so a store ``serve`` creates
    holds none until ``provision-admin`` runs against it. Otherwise an absent store raises
    :class:`StoreNotFoundError`. For SQLite that is an absent file, refused before anything connects,
    because SQLite's connect would create it and the schema ensure would fill it. The server backends
    never ``CREATE DATABASE``, and whether they build the schema is ``[store].schema_management``
    (#305). Under the server-DB default ``external`` open only reads the ``schema_meta`` marker and
    raises :class:`SchemaNotProvisionedError` without running any DDL. Under ``auto`` an open without
    ``create`` still upgrades a database that already holds a ``schema_meta`` table, but refuses one
    that holds none, so a store pointed at ``postgres`` or at another application's database is
    refused rather than filled. SQL Server checks that before its ``ALTER DATABASE`` step.

    ``read_only`` (BACKLOG #1780) is for a caller that means *inspect this store*: it can neither
    create nor migrate it. It excludes ``create`` and raises ``ValueError`` with it. On SQLite the file
    is opened ``mode=ro``, so SQLite itself refuses every write, and a schema that differs from this
    build's is logged rather than refused (see ``MessageStore.open``). On the server backends it runs
    no DDL and no ``ALTER DATABASE`` whatever ``schema_management`` says: a database with no
    ``schema_meta`` table raises :class:`StoreNotFoundError`, and a marker that is not current is
    opened as it is, with a WARNING, as on SQLite. It also skips the at-open writes there: salt bind,
    invocation reserve, at-rest sweep and audit genesis row. What stops a server write after the
    open is the login's grants, not the handle.

    ``sqlite`` is the default; ``postgres`` is a production server-DB backend with single-node parity
    (lazy-imported, needs the ``postgres`` extra); ``sqlserver`` is a production server-DB backend,
    lazy-imported (needs the ``sqlserver`` extra). Unknown backends raise ``NotImplementedError``.

    ``message_events`` is the ``[diagnostics].message_events`` verbosity (#63) — sourced by the caller
    that holds ``ServiceSettings`` (serve/engine); it lives outside ``StoreSettings``, mirroring the
    ``engine._connection_events`` caller-gate. The audit-chain HMAC key (#190) is derived here from the
    live cipher and threaded into every backend, so no caller has to handle key material.

    ``posture`` (#200, ADR 0092) is the deriving instance's :class:`HopPosture`, threaded into the
    server-DB backends for the checks that read one, at least the SQL Server pin's anchor checks and
    the PostgreSQL revocation guard. ``None`` reads the ambient posture. With none, the SQL Server pin's
    anchor checks take the enforcing branch (vault BACKLOG #2354), but the PostgreSQL revocation
    guard does NOT run: it is a no-op on an unstamped posture, so a caller that opens a PostgreSQL
    store with no posture crosses its hop with no revocation check. The engine<->store weakened-TLS refusal
    (``connection_string`` / ``_build_ssl``) reads no posture: a weakened store hop is refused at
    every posture, even with ``MEFOR_ALLOW_INSECURE_TLS`` set on an instance at
    ``[security].enforcement = warn`` (vault BACKLOG #3533 item 2).

    ``keyless_chain_refusal`` (BACKLOG #1916) is the at-rest opt-out's verdict for this caller: the
    setting that refuses running keyless, or ``None`` when the audited opt-out applies. A service
    command passes :func:`~messagefoundry.config.settings.keyless_opt_out_refusal` of its settings. It
    is consulted in exactly one state -- no keying secret in hand and an EMPTY ``audit_log``, so the
    next append would be a keyless row 1 -- because that is the only open whose first audit row
    starts a chain, and a chain that starts keyless stays keyless. There a
    non-``None`` value raises :class:`KeylessAuditChainRefused` with the handle closed. **The default
    is the refusal**, so a caller that does not decide is refused rather than waved through; that is
    what makes this the gate for every command, where #1905's gate covered only the two commands that
    called it. A ``read_only`` open is gated the same way: the verdict is the caller's to pass. A SQLite file this call created, or a server database's schema, is left in place on
    refusal. That starts no chain -- a later keyed open still writes its genesis row into the empty
    log -- and deleting a file here would race a ``serve`` creating the same one.
    A chain that is already KEYED is never empty (it holds its genesis row), so it is not refused
    here: its appends refuse on their own, and a writer asks :meth:`Store.audit_append_refusal`
    before its first write.

    ``refusal_hook`` (BACKLOG #1169) is set on the cipher BEFORE the backend opens. The open itself can
    refuse an unmarked value -- the sweep finds a planted row, or the eager ``state``/``reference``
    cache load reads one and aborts the open -- and only a hook armed this early can alert on those.
    ``None`` leaves the refusal to the log, as a CLI utility's open does.

    **Key custody (vault BACKLOG #3411).** Under ``[store].key_provider = 'host'`` the open reads
    the host blob itself (:func:`~messagefoundry.store.custody_host.load_host_custody`; a writable
    open converts a handoff on the service's first start), derives the store key from it, and holds
    the store to the blob's store ids at EVERY open: a new store's audit genesis record is written
    with the current id, and an existing store's must name one the blob names, or the open raises
    :class:`~messagefoundry.store.store.StoreIdPinRefused` with the handle closed. ``custody`` is
    the blob a minting command holds in memory and passes instead (``provision-admin`` creating the
    store it minted for; a handoff it wrote is not its to read). Under any other provider a host
    blob or a handoff in the custody directory refuses the open, and ``custody`` must be ``None``.
    ``recovery_wrap`` is the minting command's recovery wrap, written into the new store's genesis
    record beside its store id (draft rule 4). A writable open checks the pin once the schema is in
    place and before its first write (``store.store.check_open_store_pin``), so a store that is not
    the blob's is refused before anything is written to it, its salt bind and at-rest sweep
    included.
    Every custody refusal is a :class:`~messagefoundry.store.keyprovider.KeyProviderError`, with a
    fixed text and no cause or context; :func:`_host_custody_for_open` says which errors on the
    custody path are replaced (BACKLOG #4882).

    ``before_first_write`` (BACKLOG #4936) is awaited with the half-opened backend store on every
    writable open, right after the pin check: the schema is in place, and nothing has yet bound a
    salt, reserved a cipher block, sealed a row or written an audit row. ``rotate-key`` opens its
    rotation record there. The schema step before it can already have run its DDL or a migration.
    A read-only open does not run it. What it raises fails the open, with the handle closed.
    """
    if create and read_only:
        raise ValueError("open_store: create and read_only exclude each other")
    # Before the cipher, so a refusal never waits on a key provider (a Vault round trip).
    if not create and (absent := _absent_sqlite_store(settings)) is not None:
        raise StoreNotFoundError(absent)
    # The at-rest cipher via the single build_store_cipher seam: ADR 0019 key sourcing + the ADR 0138
    # cipher_provider dispatch. Default `aesgcm` is the in-process AES-256-GCM keyring (active + retired
    # decrypt-only, write_v2=aad_bind — which now defaults ON, so new writes are cell-bound mfenc:v4 (ADR 0196);
    # aad_bind=false selects the frozen v1 writer, byte-identical at rest). `vault_transit` runs the bulk
    # crypto inside Vault/OpenBao Transit so the DEK never enters heap (ASVS 13.3.3). No key → identity.
    # The posture goes to the cipher build as it is. `None` is not replaced by the ambient
    # posture there: on a Vault hop an unknown posture counts as enforcing (vault BACKLOG #2983).
    # The host blob's checked read, a DPAPI call and, on a first start, a conversion, or for any
    # other provider the look for a host blob beside it: file system work, off the loop.
    pin, host_key = await asyncio.to_thread(
        _host_custody_for_open,
        settings,
        custody,
        posture=posture,
        read_only=read_only,
        recovery_wrap=recovery_wrap,
    )
    try:
        cipher = build_store_cipher(settings, posture=posture, host_key=host_key)
    finally:
        # The store data key itself, dropped whether the build refused or not, so this frame does
        # not hold it on the build's refusal. The cipher and audit key built from it stay below.
        del host_key
    setter = getattr(cipher, "set_refusal_hook", None)
    if refusal_hook is not None and callable(setter):
        setter(refusal_hook)
    # #190: HKDF-derived HMAC key for the tamper-evident audit chain; None for the identity cipher (the
    # keyless store mode, whose chain is plain SHA-256).
    audit_mac_key = cipher.audit_mac_key()
    # ADR 0138: an isolated-module audit MAC (Vault/OpenBao Transit generate_hmac) — set only by the
    # vault_transit cipher, so the chain is keyed even though no HMAC key ever enters heap. None for the
    # in-process (aesgcm/identity) ciphers. Wired into ALL THREE backends (ASVS 13.3.3):
    # `TransitCipher.audit_mac_key()` returns None BY DESIGN, so a server backend given only
    # `audit_mac_key` had no keying secret at all — under vault_transit its whole chain ran UNKEYED,
    # while the posture claimed the most isolated MAC available. Every backend now takes both and
    # gates on "either secret present" (`_audit_keyed_capable`).
    audit_mac_fn = cipher.audit_mac_fn()
    # The pin rides a context variable to the genesis read every backend shares (vault BACKLOG
    # #3411); reset at once, so no later open in this context inherits it.
    pinned = OPEN_STORE_PIN.set(pin)
    # A minting server open's failure is typed as one that sealed nothing under the minted key, so
    # the minting command removes it, only where _failed_before_connecting proves it, and only
    # before the pin check passed; every other failure keeps the key (vault BACKLOG #8119 item 2).
    # The batch failures a backend typed itself, and the pin refusals, are re-raised as they are.
    check = PinCheck() if minting_open() and settings.backend is not StoreBackend.SQLITE else None
    checking = OPEN_STORE_PIN_CHECK.set(check)
    hooked = OPEN_STORE_HOOK.set(before_first_write)
    try:
        store = await _open_backend(
            settings,
            cipher=cipher,
            audit_mac_key=audit_mac_key,
            audit_mac_fn=audit_mac_fn,
            message_events=message_events,
            posture=posture,
            create=create,
            read_only=read_only,
        )
    except Exception as exc:
        if check is None or check.passed or not _failed_before_connecting(exc):
            raise
        raise StoreCreateBatchFailedBeforeKeyUse(exc) from exc
    finally:
        OPEN_STORE_HOOK.reset(hooked)
        OPEN_STORE_PIN_CHECK.reset(checking)
        OPEN_STORE_PIN.reset(pinned)
    if keyless_chain_refusal is not None and audit_mac_key is None and audit_mac_fn is None:
        await _refuse_to_start_a_keyless_chain(
            store,
            keyless_chain_refusal,
            key_named=bool(settings.encryption_key or settings.encryption_key_file),
        )
    return store


def _host_custody_for_open(
    settings: StoreSettings,
    custody: HostBlob | None,
    *,
    posture: HopPosture | None,
    read_only: bool,
    recovery_wrap: bytes = b"",
) -> tuple[StorePin | None, str | None]:
    """``(pin, key)`` for an open under the ``host`` key provider, or ``(None, None)`` for any other
    provider once no host blob or handoff is found beside it (vault BACKLOG #3411). See
    :func:`open_store`.

    A caller passing ``custody`` or ``recovery_wrap`` under another provider gets a
    ``ValueError`` first. After that, a custody refusal the engine built (a ``KeyProviderError``
    recorded as built, :func:`_recorded`) passes through as it is. Any other ``Exception`` from
    the custody steps is replaced by
    :func:`~messagefoundry.store.custody_host.custody_refusal_at_open`'s refusal, which keeps a
    recorded error's own text and reads nothing from any other, raised outside the handler, so it
    has no cause and no context (BACKLOG #4882). At least an ``OSError`` from a step the custody
    reads do not wrap is one: the custody directory's resolve, the minted blob's settings check,
    pin and key, and the observation."""
    from messagefoundry.store.custody_host import custody_refusal_at_open

    if settings.key_provider != HOST_KEY_PROVIDER and (custody is not None or recovery_wrap):
        raise ValueError("open_store: custody is for the 'host' key provider only")
    try:
        try:
            return _host_custody_steps(
                settings, custody, posture=posture, read_only=read_only, recovery_wrap=recovery_wrap
            )
        except Exception as exc:
            # Judged by identity and by type(), so none of the error's own code runs.
            if _recorded_text(exc) is not None and issubclass(type(exc), KeyProviderError):
                raise  # a custody refusal the engine built, already with no chain
            caught = exc
        # Built and raised outside the handler, never bound here, and the replaced error dropped,
        # so no cycle through this frame keeps either.
        try:
            raise custody_refusal_at_open(caught)
        finally:
            del caught
    finally:
        _flush_unjudged()  # the replaced class, logged once no handler is running


def _host_custody_steps(
    settings: StoreSettings,
    custody: HostBlob | None,
    *,
    posture: HopPosture | None,
    read_only: bool,
    recovery_wrap: bytes,
) -> tuple[StorePin | None, str | None]:
    """:func:`_host_custody_for_open`'s work, before an error from it is judged."""
    from messagefoundry.store.custody_host import (
        HostCustodyRefused,
        check_host_custody_settings,
        foreign_custody_refusal,
        host_store_key,
        load_host_custody,
        store_pin,
    )

    if settings.key_provider != HOST_KEY_PROVIDER:
        refusal = foreign_custody_refusal(settings)
        if refusal is not None:
            # Recorded, so open_store passes it through with its remedy rather than replace it.
            raise _recorded(HostCustodyRefused(refusal), refusal)
        return None, None
    if custody is None:
        enforcing = posture is None or posture.enforcing
        custody = load_host_custody(
            settings, enforcing=enforcing, convert=not read_only, observe=True
        )
    else:
        check_host_custody_settings(settings)
    return store_pin(custody, recovery_wrap), host_store_key(custody)


async def _refuse_to_start_a_keyless_chain(
    store: Store, refused_by: str, *, key_named: bool
) -> None:
    """Close ``store`` and raise :class:`KeylessAuditChainRefused` when its next audit row would be a
    keyless row 1."""
    cancels_before = _cancels_at_entry()
    try:
        count, _head = await store.audit_anchor()
        # A keyed chain is never empty, since it holds its genesis row. So an empty log is one
        # nobody has started, and this handle's first append would start it keyless.
        starts_keyless = count == 0
    except BaseException as exc:
        # The anchor read is a read of the chain's newest row (vault BACKLOG #3054, item 10).
        note_audit_chain_read(exc)
        await _close_quietly(store, exc, cancels_before)
        raise
    if starts_keyless:
        refusal = KeylessAuditChainRefused(store.path, refused_by, key_named=key_named)
        await _close_quietly(store, refusal, cancels_before)
        raise refusal


def _cancels_at_entry() -> int:
    """:func:`~messagefoundry.store.store.cancels_at_entry`, imported when called."""
    from messagefoundry.store.store import cancels_at_entry

    return cancels_at_entry()


async def _close_quietly(store: Store, exc: BaseException, cancels_before: int) -> None:
    """Close ``store`` on an error path without letting a close failure replace the real error,
    ``exc``. The close runs through :func:`~messagefoundry.store.store.cleanup_failed_open`, so a
    cancel cannot cut it short (BACKLOG #5720); that raises a cancel that landed meanwhile when
    ``exc`` is an ``Exception``. The ``Store`` protocol names no synchronous release, so past the
    cancel's bound the close is left to finish, if it does, and that is logged."""
    from messagefoundry.store.store import cleanup_failed_open

    await cleanup_failed_open(
        exc, functools.partial(_close_logged, store), None, cancels_before=cancels_before
    )


async def _close_logged(store: Store) -> None:
    """``store.close()``, a failure logged by class and SQLSTATE rather than raised."""
    try:
        await store.close()
    except Exception as exc:
        # Class and SQLSTATE only: a driver's text is not this function's to vouch for (vault
        # BACKLOG #3054), and those two are what a diagnosis needs.
        log.warning(
            "closing the store after a failed open also failed (%s, SQLSTATE %s)",
            type(exc).__name__,
            driver_sqlstate(exc),
        )


async def _open_backend(
    settings: StoreSettings,
    *,
    cipher: Cipher,
    audit_mac_key: bytes | None,
    audit_mac_fn: AuditMacFn | None,
    message_events: str,
    posture: HopPosture | None,
    create: bool,
    read_only: bool,
) -> Store:
    """The backend dispatch behind :func:`open_store`, with the cipher already built.

    SQLite takes no ``create``: :func:`open_store` has already refused an absent file."""
    if settings.backend is StoreBackend.SQLITE:
        return await MessageStore.open(
            settings.path,
            synchronous=settings.synchronous.value,
            cipher=cipher,
            group_commit_window_ms=settings.group_commit_window_ms,
            group_commit_max_batch=settings.group_commit_max_batch,
            audit_mac_key=audit_mac_key,
            audit_mac_fn=audit_mac_fn,
            message_events=message_events,
            read_only=read_only,
            secure_delete=settings.secure_delete,
        )
    if settings.backend is StoreBackend.SQLSERVER:
        from messagefoundry.store.sqlserver import SqlServerStore  # lazy: optional aioodbc dep

        return await SqlServerStore.open(
            settings,
            cipher=cipher,
            audit_mac_key=audit_mac_key,
            audit_mac_fn=audit_mac_fn,
            message_events=message_events,
            posture=posture,
            create=create,
            read_only=read_only,
        )
    if settings.backend is StoreBackend.POSTGRES:
        from messagefoundry.store.postgres import PostgresStore  # lazy: optional asyncpg dep

        return await PostgresStore.open(
            settings,
            cipher=cipher,
            audit_mac_key=audit_mac_key,
            audit_mac_fn=audit_mac_fn,
            message_events=message_events,
            posture=posture,
            create=create,
            read_only=read_only,
        )
    raise NotImplementedError(f"store backend {settings.backend.value!r} is not implemented yet")


async def provision_store_schema(
    settings: StoreSettings, *, posture: HopPosture | None = None
) -> SchemaProvisionResult:
    """Run the server-DB schema DDL batch as the CURRENT principal — the provisioning half of the
    BACKLOG #305 split (``messagefoundry store provision-schema``). See :class:`SchemaProvisionResult`
    for what it reports.

    It does DDL and nothing else: no cipher, no at-rest migration, no audit genesis row, no caches.
    Those need the store key, and a DBA who provisions the schema should not have to hold it. It runs
    the batch whatever ``[store].schema_management`` says, because provisioning is the one caller
    external mode exists to route DDL to.

    SQLite is refused: the file store builds its own schema at open and has no principal to split, and
    refusing keeps this command from creating a file at a path it was merely pointed at (#1780)."""
    if settings.backend is StoreBackend.SQLITE:
        raise ValueError(
            "the sqlite store builds its own schema when `python -P -X disable-remote-debug -m messagefoundry serve` first opens it; "
            f"`{PROVISION_SCHEMA_COMMAND}` applies to the sqlserver and postgres backends only"
        )
    return await _server_store_class(settings.backend).provision_schema(settings, posture=posture)


def _server_store_class(backend: StoreBackend) -> type[SqlServerStore] | type[PostgresStore]:
    """The server-DB store class for ``backend``, imported lazily: each carries an optional driver."""
    if backend is StoreBackend.SQLSERVER:
        from messagefoundry.store.sqlserver import SqlServerStore  # lazy: optional aioodbc dep

        return SqlServerStore
    if backend is StoreBackend.POSTGRES:
        from messagefoundry.store.postgres import PostgresStore  # lazy: optional asyncpg dep

        return PostgresStore
    raise NotImplementedError(f"store backend {backend.value!r} is not implemented yet")


def open_cipher_walk_probe(
    settings: StoreSettings, *, posture: HopPosture | None
) -> AbstractAsyncContextManager[CipherCellSource]:
    """A one-connection handle on a PostgreSQL or SQL Server store under the identity cipher, for
    the walk's reads only, closed on exit (BACKLOG #1719 item 22).

    For ``cipher-audit`` to tell, after :func:`~messagefoundry.store.base.open_store` refused its
    keyless open as one that would start a keyless audit chain, a keyed store from a fresh one. It
    is the backend's one-connection store that :func:`probe_store_privileges` reads through, not
    :meth:`open`: it runs no schema step, binds no salt, loads no audit chain, and the handle it
    yields is typed as the walk's reads, none of which writes, so it appends no audit row and
    starts no chain. It never replaces that open: the refusal stands whatever it finds, and it
    only names why."""
    if settings.backend is StoreBackend.SQLITE:
        raise ValueError("open_cipher_walk_probe: a server backend only, not sqlite")
    return _server_store_class(settings.backend).cipher_walk_probe(settings, posture=posture)


async def server_store_schema_found_anywhere(
    settings: StoreSettings, *, posture: HopPosture | None = None
) -> bool | None:
    """Whether a schema the open resolves holds an object under a name the store's create
    gives a schema-wide object, whoever built it, read from the catalog rather than through the
    login's own name resolution, or ``None`` when the login cannot show that (PR 2804 fourteenth
    to sixteenth holds). Such an object breaks the create, so a mint beside one is refused too.
    The names are at least the tables, with the indexes on Postgres and the named constraints on
    SQL Server. Postgres: the search_path's schemas, in ``pg_class`` and ``pg_type``, which every
    role reads whatever its schema privileges. SQL Server: the login's default schema and ``dbo``, in ``sys.objects``, counted
    only where the login holds ``VIEW DEFINITION`` on both. A schema outside those, such as
    another install's ``db_schema``, is not asked. What it cannot see, at least: on SQL Server a
    table-level ``DENY`` of ``VIEW DEFINITION`` on such a table itself. A read-only check on a
    one-connection pool. Raises what the connection and the driver raise."""
    return await _server_store_class(settings.backend).schema_meta_anywhere(
        settings, posture=posture
    )


async def probe_store_privileges(
    settings: StoreSettings, *, posture: HopPosture | None = None
) -> StorePrivilegeReport:
    """Read the configured store principal's effective privileges WITHOUT opening the store — the
    store half of ``messagefoundry check-privileges`` (BACKLOG #305, ASVS 13.2.2).

    The same probe the startup preflight runs (:mod:`messagefoundry.store.privilege`), reached through
    a one-connection pool rather than :func:`open_store`, because an open is not read-only: under
    ``auto`` it may run the schema batch, and on any backend it may migrate rows. SQLite is reported
    NOT_APPLICABLE without touching the path, so pointing this at a file that does not exist creates
    nothing.

    Never raises for a probe that could not run: a connect or query failure is an UNOBSERVABLE report
    with the driver text redacted, exactly as the preflight reports it."""
    if settings.backend is StoreBackend.SQLITE:
        return sqlite_not_applicable(settings.path)
    try:
        return await _server_store_class(settings.backend).probe_privileges(
            settings, posture=posture
        )
    except Exception as exc:  # noqa: BLE001 — any failure is UNOBSERVABLE, never a silent pass
        return probe_failure(settings.backend, exc)


def backend_supports_reference_sets(backend: StoreBackend) -> bool:
    """Does ``backend`` implement the ADR 0006 reference-set snapshot store? — the OFFLINE twin of the
    :attr:`QueueStore.supports_reference_sets` capability flag.

    ``messagefoundry check`` has a DECLARED backend (``settings.store.backend``) but no live store and no
    DB to dial, so it cannot read the flag off an instance. It reads it off the store CLASS instead —
    lazy-imported exactly as :func:`open_store` does, which is import-safe because every backend defers its
    DB driver (aioodbc/asyncpg/pyodbc) to ``.open``. Going through the class keeps ONE source of truth, so
    the static gate cannot drift from the runtime gate (a backend that flips its flag flips both at once).

    An unknown backend returns ``False`` — fail-closed, matching the flag's allow-list default."""
    if backend is StoreBackend.SQLITE:
        return bool(MessageStore.supports_reference_sets)
    if backend is StoreBackend.POSTGRES:
        from messagefoundry.store.postgres import PostgresStore  # lazy: driver lives in .open

        return bool(PostgresStore.supports_reference_sets)
    if backend is StoreBackend.SQLSERVER:
        from messagefoundry.store.sqlserver import SqlServerStore  # lazy: driver lives in .open

        return bool(SqlServerStore.supports_reference_sets)
    return False


def backend_converges_transform_state(backend: StoreBackend) -> bool:
    """Does ``backend``'s store converge transform state across processes? The OFFLINE twin of
    :attr:`QueueStore.converges_transform_state`, read off the store class as
    :func:`backend_supports_reference_sets` reads its flag, so ``supervise`` refuses a fleet by the
    same flag each engine shard's store carries (BACKLOG #5984). An unknown backend returns
    ``False``, which refuses rather than runs."""
    if backend is StoreBackend.SQLITE:
        return bool(MessageStore.converges_transform_state)
    if backend is StoreBackend.POSTGRES:
        from messagefoundry.store.postgres import PostgresStore  # lazy: driver lives in .open

        return bool(PostgresStore.converges_transform_state)
    if backend is StoreBackend.SQLSERVER:
        from messagefoundry.store.sqlserver import SqlServerStore  # lazy: driver lives in .open

        return bool(SqlServerStore.converges_transform_state)
    return False


def sqlite_settings(path: str | Path, *, synchronous: str = "NORMAL") -> StoreSettings:
    """Build a SQLite ``StoreSettings`` (convenience for callers that only have a path)."""
    return StoreSettings(path=str(path), synchronous=SqliteSync(synchronous.lower()))


# Upper bound (seconds) on the background pool warm-up's release cleanup. A release over a dead
# connection (failover to a gone node) can hang; this bounds it so a stuck release can never hang
# stop()/re-promotion — on expiry a bounded partial strand is accepted (see _release_held). Generous
# headroom over a healthy release (sub-second) so we never abort a slow-but-live one and strand it.
_CLEANUP_TIMEOUT_SECONDS = 5.0


def warm_pool_target(maxsize: int, configured: int | None) -> int:
    """Resolve how many connections :func:`warm_pool_connections` should pre-open for a pool of
    ``maxsize``. An explicit ``configured`` count is clamped to ``maxsize - 1`` (always leave the pool a
    free slot); otherwise the default is ``min(maxsize - 1, maxsize // 2)`` so a warm never pins more than
    half the pool — leaving slots for the concurrent startup work (on-promotion recovery, the coordinator
    heartbeat, the first delivery workers). A pool of ``maxsize <= 1`` is never warmed (returns 0)."""
    if maxsize <= 1:
        return 0
    if configured is not None:
        return min(configured, maxsize - 1)
    # maxsize >= 2 here, so maxsize // 2 >= 1 — no lower clamp needed.
    return min(maxsize - 1, maxsize // 2)


# ADR 0062 — the store connection-pool inverted-U. On a shared server DB, over-provisioning the pool past
# the optimum thrashes it (WRITELOG serialization + per-message finalizer applocks) and COLLAPSES
# throughput; the catastrophic cliff is ~2x the optimum. These bound the soft over-provisioning warning.
POOL_SIZE_OPTIMUM = 40
POOL_SIZE_CLIFF = 80
_POOL_CONCURRENCY_PER_INBOUND = 2.5


def pool_over_provisioned_warning(pool_max_size: int, n_inbound: int) -> str | None:
    """A soft over-provisioning check for a **server-DB** connection pool (ADR 0062). Returns a warning
    string when ``pool_max_size`` looks oversized, else ``None``. SQLite has no pool, so the caller only
    invokes this when a pool exists (``Store.pool_status()`` is not ``None``). Two triggers:

    (a) **Cliff** — ``pool_max_size >= POOL_SIZE_CLIFF`` (~80), regardless of interface count: past this the
        extra connections thrash a shared instance and collapse throughput (the measured inverted-U).
    (b) **Idle over-provision** — above the optimum AND well beyond this engine's expected concurrency
        (~``2.5 x n_inbound``): the excess connections are dead-weight on a shared server DB.

    Pure + side-effect-free (the caller logs the message); the constants are the ADR 0062 findings. The
    default pool (``POOL_SIZE_OPTIMUM``) never warns — it is not > the optimum."""
    if pool_max_size >= POOL_SIZE_CLIFF:
        return (
            f"[store].pool_size={pool_max_size} is at/beyond the measured connection-pool cliff "
            f"(~{POOL_SIZE_CLIFF}): over-provisioning a shared server DB thrashes it (WRITELOG + finalizer "
            f"applock contention) and collapses throughput. The optimum is ~{POOL_SIZE_OPTIMUM} per engine — "
            f"scale by SHARDING (more engines), not a bigger pool. See ADR 0062."
        )
    demand = max(1, round(n_inbound * _POOL_CONCURRENCY_PER_INBOUND))
    if pool_max_size > POOL_SIZE_OPTIMUM and pool_max_size > demand:
        return (
            f"[store].pool_size={pool_max_size} looks over-provisioned for {n_inbound} inbound "
            f"interface(s) (~{demand} concurrent connections expected). Past ~{POOL_SIZE_OPTIMUM} the extra "
            f"connections are idle/contention on a shared server DB — consider lowering [store].pool_size. "
            f"See ADR 0062."
        )
    return None


# BACKLOG #1052 (ASVS 13.2.6) — bound a STORE pooled-connection borrow, the counterpart of the
# connector tier's ``transports/database.py::_DEFAULT_DB_ACQUIRE_TIMEOUT``. Same 30 s default, and the
# same reasoning inverted: the connector's pool is never legitimately exhausted (one worker per
# connection), whereas the store's pool IS legitimately contended by every lane — so 30 s is chosen to
# sit far above a healthy wait (the dogfood box measured 340-958 ms cold ODBC acquires; the B11
# acquire-wait histogram is the live signal) and to mean "the pool is wedged or the DB is
# unresponsive", not "the pool is busy". Operators retune it with ``[store].acquire_timeout``.
DEFAULT_STORE_ACQUIRE_TIMEOUT = 30.0


class StoreAcquireTimeout(RuntimeError):
    """A store pooled-connection borrow exceeded its limit: at least ``[store].acquire_timeout``,
    a shorter cluster clamp, or the longer post-commit limit. The message ends with the advice its
    caller passed, ``[store].acquire_timeout`` unless the caller says otherwise. A SQL Server
    cluster coordinator's clamped borrow whose clamp, floored at 1 s, is no longer than
    ``[store].acquire_timeout`` advises one fixed text that points to the docs/CONFIGURATION.md
    [cluster] paragraph instead
    (``SqlServerStore._acquire_clamped``, BACKLOG #5064). The SQL Server lease claim also raises it,
    with no limit exceeded, when its borrow returned with under 1 s of the claim's shared deadline
    left, so its statement was not issued (``SqlServerStore._statement_timeout_left``).

    An ordinary ``Exception`` on purpose, so it lands in the store callers' existing ``except
    Exception`` handling and is treated as a transient stage failure (retry / dead-letter) — never a
    crashed connection or a lost message. Deliberately NOT a ``TimeoutError``: since Python 3.11 that
    is a subclass of ``OSError``, and connector-error handling elsewhere keys off ``OSError`` to mean
    "the network moved", which this is not. The message is numeric + PHI-free."""


def _salvage_late_borrow(pool: Any, backend: str, borrow: asyncio.Future[Any]) -> None:
    """Release a connection that arrived AFTER its borrower gave up (a done-callback on the shielded
    borrow task). Never raises — it runs on the event loop's callback path.

    Without this the bound would be a slow leak of the very resource it protects: the pool marks a
    connection in-use before handing it over, so a borrow abandoned mid-flight leaves a connection
    nobody holds and nobody can return, permanently shrinking a pool that is already wedged. This is
    the acquire-side counterpart of the leak-freedom invariant :func:`warm_pool_connections`
    documents, made explicit because ``asyncio.wait_for`` cannot provide it: on expiry it cancels the
    inner task, and a cancellation that lands in the same loop iteration the borrow resolves discards
    the already-acquired connection."""
    if borrow.cancelled() or borrow.exception() is not None:
        return  # the cancel won the race, or the borrow failed — nothing was handed over
    conn = borrow.result()

    async def _release() -> None:
        try:
            await pool.release(conn)
        except Exception:  # noqa: BLE001 - hygiene only; there is no caller left to inform
            log.debug("%s: releasing a late pool borrow failed", backend, exc_info=True)

    # The loop holds only a WEAK reference to a task, so an unreferenced release could be collected
    # mid-flight and leak the very connection this function exists to return (ruff RUF006, BACKLOG
    # #1093). The set keeps it alive until done.
    task = asyncio.ensure_future(_release())
    _LATE_RELEASES.add(task)
    task.add_done_callback(_LATE_RELEASES.discard)


#: Strong references to in-flight work nobody awaits: :func:`_salvage_late_borrow`'s releases (see
#: the comment there), the borrows :func:`acquire_pooled` gives up on, and the stuck warm-up borrows
#: and releases :func:`_drain_and_release` abandons.
_LATE_RELEASES: set[asyncio.Future[Any]] = set()


def _discard_late_release(release: asyncio.Future[Any]) -> None:
    """Drop an abandoned release's strong reference once it ends, retrieving its outcome so the loop
    never logs "exception was never retrieved" for it. :func:`_release_one` already absorbs an
    ordinary release error, so what is left here is at most the cancellation."""
    _LATE_RELEASES.discard(release)
    if not release.cancelled() and (exc := release.exception()) is not None:
        log.warning("abandoned pool release ended with %s", type(exc).__name__)


def _cancel_borrow(borrow: asyncio.Future[Any], deferrals: int = 0, *, defer_unknown: bool) -> None:
    """Cancel a pooled borrow its caller gave up on, but not while a value is on its way into the
    borrow's next step (BACKLOG #5686).

    ``Task.cancel()`` on a borrow that cannot take the cancel at a pending future throws it into the
    borrow's next step in place of whatever that step would have received. If the pool has already
    marked a connection in use for that step, nobody then holds it. :func:`_value_in_flight` names
    the states this checks for. While the borrow is in one of them, the cancel is put off to the
    next loop turn and checked again, at most ``_BORROW_CANCEL_MAX_DEFERRALS`` times; a borrow that
    keeps stepping without parking, as a driver polling with bare yields does, is then cancelled
    anyway, and a connection such a driver already holds at that point is lost. Otherwise the cancel
    goes into the future the borrow is parked on, which is a suspension point of the driver's own,
    and what the driver does there is the driver's. A state :func:`_value_in_flight` does not
    check can still lose a connection to the cancel. Once the borrow is done, whoever holds it
    returns what it handed over: :func:`acquire_pooled`'s done-callback, or the warm-up cleanup in
    :func:`_drain_and_release` and, past its deadline, the same done-callback.

    This is the one place that says which borrows the check can read, and what each caller does
    where it cannot. It reads ``_fut_waiter`` on the borrow and on each future the borrow waits
    on, directly or through a gather, whatever its type; the test suite pins the attribute on the
    default asyncio task type and on the pure-Python task where the C task is in use, which is not
    an ``asyncio.Task`` subclass there. A type that exposes the attribute is trusted to keep it
    current. The check reads unknown at least where the borrow has no such attribute, or where a
    pending ``asyncio.Task`` it waits on, directly or through a gather whose other pending children
    read no value in flight, has none or holds something that is not a future there. It reads
    parked, so the cancel goes in at once, at least for a future the borrow waits on through
    another combinator such as a shield, and for a task it waits on that neither subclasses
    ``asyncio.Task`` nor exposes the attribute, whatever the caller. The first time the check reads
    unknown in a process, one WARNING says the check is off; no later read logs one. On unknown,
    each caller keeps what it did before BACKLOG #5686, on the turn the check first reads unknown:
    with ``defer_unknown`` (the warm-up) the cancel is put off one loop turn with
    ``call_soon(borrow.cancel)``, and without it (:func:`acquire_pooled`) the borrow is cancelled
    at once. Each can then lose a hand-over, at least: the deferred cancel one resolved after the
    cancel is scheduled, or one the driver takes more than a step to finish; the immediate cancel
    one whose borrow wake-up is already scheduled.

    Callers register what returns the borrow's connection (:func:`_park_borrow`, or the warm-up's
    ``abandoned`` list) before calling this, so an exception raised here does not skip it."""
    if borrow.done():
        return
    # Without this gate, _value_in_flight would read a borrow that has no _fut_waiter and does not
    # subclass asyncio.Task as parked.
    state: _Flight = _value_in_flight(borrow) if hasattr(borrow, "_fut_waiter") else "unknown"
    if state == "unknown":
        global _warned_no_waiter
        if not _warned_no_waiter:
            _warned_no_waiter = True
            log.warning(
                "a pool borrow, or a task it waits on, has no _fut_waiter, or one the check cannot "
                "read; abandoned pool borrows like it are cancelled without checking for a hand-over "
                "in flight"
            )
        if defer_unknown:
            asyncio.get_running_loop().call_soon(borrow.cancel)
        else:
            borrow.cancel()
        return
    if state == "in_flight" and deferrals < _BORROW_CANCEL_MAX_DEFERRALS:
        asyncio.get_running_loop().call_soon(
            partial(_cancel_borrow, borrow, deferrals + 1, defer_unknown=defer_unknown)
        )
        return
    borrow.cancel()


_Flight = Literal["in_flight", "parked", "unknown"]


def _value_in_flight(fut: asyncio.Future[Any]) -> _Flight:
    """Whether cancelling ``fut`` now could throw the cancel in place of a value already on its way:
    ``in_flight``, ``parked`` (it could not), or ``unknown`` (the check cannot read a task on the
    way; :func:`_cancel_borrow` says where).

    It reads these as in flight: a future already done with a result, a task that yielded with no
    future or whose awaited future is in flight, and a gather future whose children are all done
    (it refuses the cancel) or has a pending child in flight. A task whose awaited future failed or
    was cancelled is parked, since no value is on its way. A gather with no pending child in flight
    and a pending child that reads unknown reads unknown. Outside the check, at least: a gather with
    a child done with a value beside a pending child (its cancel discards that value; it reads as
    its pending children do), a shield or another combinator, a task that neither is an
    ``asyncio.Task`` nor exposes ``_fut_waiter``, and a future that ignores its cancel; all but the
    gather read parked. The
    gather check reads ``_children``, a CPython detail the gather tests pin only through
    behaviour."""
    if fut.done():
        return "parked" if fut.cancelled() or fut.exception() is not None else "in_flight"
    # Duck-typed: any future exposing _fut_waiter is read as a task. A waiter that is not a future
    # is not read further, so a call on it cannot raise and skip the cancel.
    waiter: Any = getattr(fut, "_fut_waiter", _NO_WAITER_ATTR)
    if waiter is not _NO_WAITER_ATTR:
        if waiter is None:
            return "in_flight"
        return _value_in_flight(waiter) if asyncio.isfuture(waiter) else "unknown"
    if isinstance(fut, asyncio.Task):
        return "unknown"
    children: list[asyncio.Future[Any]] | None = getattr(fut, "_children", None)
    if children is None:
        return "parked"
    pending = [_value_in_flight(child) for child in children if not child.done()]
    if not pending or "in_flight" in pending:
        return "in_flight"
    return "unknown" if "unknown" in pending else "parked"


_NO_WAITER_ATTR: Final = object()

#: Loop turns :func:`_cancel_borrow` waits for a borrow with a value in flight before it cancels
#: anyway. A hand-over takes a few turns; the bound is for a borrow that never parks.
_BORROW_CANCEL_MAX_DEFERRALS = 16
_warned_no_waiter = False


def _park_borrow(pool: Any, backend: str, borrow: asyncio.Future[Any]) -> None:
    """Hold a borrow nobody will await strongly until it ends, and return any connection it hands
    over (:func:`_salvage_late_borrow`)."""
    _LATE_RELEASES.add(borrow)
    borrow.add_done_callback(_LATE_RELEASES.discard)
    borrow.add_done_callback(partial(_salvage_late_borrow, pool, backend))


async def acquire_pooled(
    pool: Any, *, timeout: float, backend: str, retune: str = "[store].acquire_timeout"
) -> Any:
    """Borrow a pooled connection within ``timeout`` seconds, or raise :class:`StoreAcquireTimeout`.
    ``retune`` is the advice the error ends with, after "retune with": a setting name, or for a
    caller whose limit is not ``[store].acquire_timeout`` alone, the text that caller passes.

    The single bounded chokepoint both server backends' ``_acquire`` helpers go through, so there is
    one place that decides what happens at the limit and the two cannot drift. The caller releases the
    connection exactly as it did when it used ``async with pool.acquire()``: both drivers' acquire
    context managers do nothing on exit but ``await pool.release(conn)`` (aioodbc 0.5.0
    ``utils.py:86-103``, asyncpg 0.31.0 ``pool.py:1059-1068``), so an explicit release is equivalent.

    **The borrow is shielded, then cancelled, then salvaged** — that ordering is the whole point.
    A bare ``asyncio.wait_for(pool.acquire(), timeout)`` cancels the borrow at the instant the timer
    fires, which races the pool's own mark-in-use step; ``shield`` moves the cancellation out of that
    race, and the explicit cancel afterwards keeps a wedged pool from accumulating one detached borrow
    per retry. That cancel goes through :func:`_cancel_borrow`, which puts it off while a value is
    on its way into the borrow where it can read that; it says where it cannot, and what this
    caller does then. Whichever of the two wins, :func:`_salvage_late_borrow` returns the
    connection if the borrow ends holding one; a connection the cancel replaced in a state
    :func:`_cancel_borrow` does not check is lost before the borrow ends. The caller's own
    cancellation takes the same path — it must, or a shutdown mid-borrow would strand a slot the
    pool never recovers."""
    borrow: asyncio.Future[Any] = asyncio.ensure_future(_as_awaitable(pool.acquire()))
    try:
        return await asyncio.wait_for(asyncio.shield(borrow), timeout)
    except TimeoutError as exc:
        _park_borrow(pool, backend, borrow)
        _cancel_borrow(borrow, defer_unknown=False)
        raise StoreAcquireTimeout(
            f"{backend}: store pool acquire timed out after {timeout:g}s "
            f"(pool exhausted or database unresponsive); retune with {retune}"
        ) from exc
    except asyncio.CancelledError:
        _park_borrow(pool, backend, borrow)
        _cancel_borrow(borrow, defer_unknown=False)
        raise


async def _as_awaitable(acquire: Any) -> Any:
    """Await whatever the driver's ``pool.acquire()`` returned. aioodbc hands back a ``_ContextManager``
    and asyncpg a ``PoolAcquireContext``; neither is a plain coroutine, and only this wrapper makes
    both safe to pass to ``ensure_future`` regardless of which awaitable shape a driver adopts next."""
    return await acquire


async def warm_pool_connections(pool: Any, *, target: int, timeout: float, backend: str) -> int:
    """Pre-establish up to ``target`` pooled connections CONCURRENTLY, then release them all, so a later
    burst (e.g. the post-promotion delivery workers in active-passive HA) finds them warm instead of
    paying a cold connect (TCP + TLS + login) on the hot path. Holding the connections **simultaneously**
    is what forces the pool to create them — a sequential acquire/release would only ever reuse one.
    Shared by the server backends (their pools differ only in how the maximum size is read); SQLite has
    no pool and overrides :meth:`QueueStore.warm_pool` with a no-op.

    Safe by construction: a per-connection connect failure is absorbed (the pool is left partially
    warm), the whole warm-up is bounded by ``timeout``, and a connection the warm-up holds is
    released even if a cancellation is delivered mid-cleanup. The exceptions are the bounded partial
    strand below and the borrow states :func:`_cancel_borrow` does not check. Returns the number
    warmed. The caller leaves headroom below the pool maximum so a concurrent startup caller is
    never starved while connections are held (see :func:`warm_pool_target`).

    **Cancellation-safe, bounded cleanup** (reliability-core): a re-fire (demote→re-promote) or ``stop()``
    cancel can land while we are suspended in ``await pool.release(...)`` — a real suspension point for
    both drivers (asyncpg reset / aioodbc rollback). Because the pool persists across a failover flap, an
    interrupted release would strand a slot the incoming leader term then can't use. So the drain+release
    runs as a **shielded** sub-task (a cancel can't interrupt it mid-loop) that is also **bounded** (a
    release stuck on a *dead* connection can't hang ``stop()``/re-promotion — both callers gather this
    task with no timeout). On the bound lapsing we accept a *bounded* partial strand rather than hang. See
    :func:`_release_held`.

    **Acquire-side leak-freedom** (BACKLOG #5686): each borrow runs as its own task behind a shield,
    and the acquiring task only appends what that task returned. A cancel can still land in the
    same loop turn the borrow resolves, and then the append never runs; awaiting the hand-off
    directly would discard the connection there, because a pending cancel is thrown in instead of
    the resolved value. So the cancel path hands the borrow to the cleanup and cancels it through
    :func:`_cancel_borrow`, which puts the cancel off while a value is on its way into the borrow
    where it can read that; it says where it cannot, and what this caller does then. The cleanup
    releases each abandoned borrow's connection as soon as that borrow lands, under the same
    deadline as the other releases, so a borrow that lands is not kept waiting on a sibling still
    stuck; it attaches :func:`_salvage_late_borrow` to any borrow still pending at the deadline, and
    a borrow is returned by one of the two, not both. A borrow parked on the pool takes the cancel
    at one of the driver's own suspension points, and what that does is the driver's: this rests
    on ``pool.acquire()`` marking the connection in-use atomically with returning it, as
    ``asyncpg>=0.29`` and ``aioodbc>=0.5`` do.

    **Acquire-and-release ONLY** — this deliberately opens NO cursor and runs NO statement, so it neither
    needs nor uses the EF-6 ``_cursor`` close-before-release discipline. If a liveness probe (``SELECT 1``)
    is ever wanted on a warmed connection, route it through the backend's own ``_acquire``/``_cursor``
    wrapper, never the raw pool here."""
    if target <= 0:
        return 0
    held: list[Any] = []
    abandoned: list[asyncio.Future[Any]] = []

    async def _acquire_one() -> None:
        borrow: asyncio.Future[Any] = asyncio.ensure_future(_as_awaitable(pool.acquire()))
        try:
            conn = await asyncio.shield(borrow)
        except asyncio.CancelledError:
            # See "Acquire-side leak-freedom" above: the cleanup returns what this borrow hands
            # over.
            abandoned.append(borrow)
            _cancel_borrow(borrow, defer_unknown=True)
            raise
        # No await between the hand-over and the append, so the cleanup below releases it even if the
        # gather is cancelled or times out mid-flight.
        held.append(conn)

    tasks = [asyncio.create_task(_acquire_one()) for _ in range(target)]
    try:
        # return_exceptions=True: a single failed connect is a partial warm, not a raise.
        await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout)
    except TimeoutError:
        log.warning(
            "%s: pool warm-up did not finish within %gs; continuing with a partially warm pool",
            backend,
            timeout,
        )
    finally:
        for task in tasks:
            task.cancel()
        await _release_held(pool, tasks, abandoned, held, backend)
    return len(held)


async def _release_held(
    pool: Any,
    tasks: list[asyncio.Task[None]],
    abandoned: list[asyncio.Future[Any]],
    held: list[Any],
    backend: str,
) -> None:
    """Drain the (now-cancelled) acquire tasks and release every held connection, **shielded** so a
    cancellation delivered to the caller (a re-fire or ``stop()`` cancel) can't interrupt the release
    mid-way and strand a slot the incoming leader then needs. The release is **bounded** inside
    :func:`_drain_and_release` (so a release stuck on a dead node can't hang ``stop()``/re-promotion —
    both callers gather this task with no timeout), which lets ``cleanup`` resolve normally here; we just
    wait it out and re-raise any cancellation once the pool is clean."""
    cleanup = asyncio.ensure_future(_drain_and_release(pool, tasks, abandoned, held, backend))
    cancelled = False
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            cancelled = True  # caller cancelled us; keep waiting for the (bounded) shielded cleanup
    if cancelled:
        raise asyncio.CancelledError


async def _drain_and_release(
    pool: Any,
    tasks: list[asyncio.Task[None]],
    abandoned: list[asyncio.Future[Any]],
    held: list[Any],
    backend: str,
) -> None:
    # Drain cancellations/exceptions so none are left unretrieved, then release every held connection
    # CONCURRENTLY (a sibling stuck on a dead connection must not block freeing the live ones) and
    # BOUNDED (``_CLEANUP_TIMEOUT_SECONDS``) so a release that hangs on a dead node can't hang stop()/
    # re-promotion. On the bound lapsing the stuck release(s) are abandoned — a bounded partial strand
    # the pool discards (the pool is closing at stop(), or re-grown at re-fire). The bound lives HERE so
    # the caller's ``cleanup`` task always resolves normally (a TimeoutError escaping a *shielded* future
    # would otherwise be logged at ERROR by the loop).
    await asyncio.gather(*tasks, return_exceptions=True)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _CLEANUP_TIMEOUT_SECONDS
    # The held releases start at once. Each borrow the acquire tasks gave up on (see "Acquire-side
    # leak-freedom") is released the moment it lands, under the same deadline, so a landed borrow is
    # not kept waiting on a stuck sibling. A borrow still pending at the deadline is parked,
    # strongly held, for the salvage; each borrow leaves ``borrows`` once, so its connection is
    # released once.
    releases = [asyncio.ensure_future(_release_one(pool, conn, backend)) for conn in held]
    borrows: set[asyncio.Future[Any]] = set(abandoned)
    while borrows:
        done, _pending = await asyncio.wait(
            borrows,
            timeout=max(deadline - loop.time(), 0.0),
            return_when=asyncio.FIRST_COMPLETED,
        )
        if not done:
            break  # the bound lapsed
        for borrow in done:
            borrows.discard(borrow)
            if borrow.cancelled():
                continue
            if (exc := borrow.exception()) is not None:
                log.debug("%s: an abandoned warm-up borrow failed: %s", backend, type(exc).__name__)
                continue
            held.append(borrow.result())
            release = asyncio.ensure_future(_release_one(pool, borrow.result(), backend))
            releases.append(release)
    if borrows:
        log.warning(
            "%s: %d warm-up borrow(s) still pending after %gs; leaving them to the salvage",
            backend,
            len(borrows),
            _CLEANUP_TIMEOUT_SECONDS,
        )
    for borrow in borrows:
        _park_borrow(pool, backend, borrow)
    if not releases:
        return
    # ``asyncio.wait`` rather than ``wait_for``, and no await on the cancelled releases afterwards
    # (BACKLOG #5687): both of those wait for a cancelled release to FINISH, so a driver release that
    # ignored the cancel would hang right through the bound. An abandoned release is cancelled and
    # parked in ``_LATE_RELEASES``, whose done-callback retrieves its outcome whenever it ends.
    _done, stuck = await asyncio.wait(releases, timeout=max(deadline - loop.time(), 0.0))
    if stuck:
        log.warning(
            "%s: pool warm-up release did not finish within %gs; abandoning the stuck release(s) "
            "(a bounded partial strand the pool discards)",
            backend,
            _CLEANUP_TIMEOUT_SECONDS,
        )
        for release in stuck:
            release.cancel()
            _LATE_RELEASES.add(release)
            release.add_done_callback(_discard_late_release)


async def _release_one(pool: Any, conn: Any, backend: str) -> None:
    try:
        await pool.release(conn)
    except Exception as exc:  # noqa: BLE001 - best-effort: a release error must not propagate
        log.warning("%s: pool warm-up connection release failed: %s", backend, exc)
