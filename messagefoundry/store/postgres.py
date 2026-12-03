# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""PostgreSQL implementation of the :class:`~messagefoundry.store.base.Store` protocol.

A **production** server-database backend with single-node parity to the SQLite
:class:`~messagefoundry.store.store.MessageStore`: it implements the **full** staged pipeline
(ingress → routed → outbound, ADR 0001 Step B; ``supports_ingest_stage = True``), the transform-state
read-through cache (ADR 0005), reference snapshots (ADR 0006), at-rest encryption/rotation (STORE-1 /
WP-5), and retention purges. It replicates every semantic of the SQLite reference — most importantly
the finalizer's ROUTED→FILTERED collapse in :meth:`_maybe_finalize_message`.

Concurrency is handled by Postgres row-locking: the staged claims use ``FOR UPDATE SKIP LOCKED`` so
independent workers don't block or double-claim (correct for a single node today, and the foundation
for multi-node leases in Track B Step 2). This phase is single-node parity — there is **no** lease
fencing yet — but per-message finalize, the audit chain, and schema init are serialized with Postgres
**advisory locks** so the four known SQL-Server-backend concurrency bugs are fixed by construction:

* **H-6** — the pool sets ``command_timeout`` so a statement actually times out (the SQL Server
  backend's per-connection timeout was inert on some drivers).
* **H-7** — ``record_audit`` takes ``pg_advisory_xact_lock`` on the audit chain before read-tail +
  insert, so concurrent writers can't fork the chain.
* **H-8** — :meth:`_maybe_finalize_message` ports the full multi-stage finalizer (not the simpler
  outbound-only one) and is serialized per ``message_id`` with a per-message advisory lock, so it
  re-counts on a fresh snapshot — no double-finalize; different ids never contend. A finalizer that
  spans **more than one** message (``cancel_queued`` and the dead-letter sweeps) pre-acquires every
  per-message lock up front in a **canonical (sorted) order** via :meth:`_lock_finalize_batch`, so two
  such callers with overlapping message sets can't form a lock cycle (no multi-message deadlock).
  **Every multi-message finalizer is bound by this rule, not just the two named above** — the ADR 0082
  batch primitives (:meth:`mark_batch_done`, :meth:`mark_batch_failed`, :meth:`dead_letter_batch`) each
  finalize N distinct ids in ONE txn and so MUST iterate in ``sorted()`` id order. They originally
  iterated a dict in *insertion* (caller ``outbox_ids``) order, which is a real cycle: a fan-out message
  has one outbound row per destination, each destination lane batches independently, so two concurrent
  batches can hold overlapping id sets and take the same two locks in opposite orders. **Adding a new
  multi-message finalizer? Sort, or use :meth:`_lock_finalize_batch`.** The
  per-message lock only mutually-excludes finalize-vs-finalize; the direct ``messages.status`` writers
  (``handoff``/``route_handoff``/``replay``/``replay_dead``) are pipeline-ordered to never overlap a
  finalize for the same id (the router produces the routed rows a later transform consumes+finalizes),
  so they don't take it — narrower than SQLite's global single-writer lock, but safe by ordering.
* **M-6** — every multi-statement write runs inside ``async with conn.transaction():`` (asyncpg
  auto-rolls-back on exception), so a failed statement can't strand a half-open txn on a pooled
  connection.

``asyncpg`` is an **optional extra** (``pip install 'messagefoundry[postgres]'``); it's imported
lazily in :meth:`PostgresStore.open` so SQLite-only installs never touch it. Placeholders are
``$1,$2,…`` and variable-length IN-lists use ``= ANY($n)`` (never a dynamically-built ``IN (?,?)``).
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import itertools
import json
import logging
import math
import os
import re
import socket
import ssl
import time
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
    MutableMapping,
    Sequence,
)
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import replace
from time import perf_counter
from types import MappingProxyType
from typing import Any, ClassVar, Final, assert_never
from uuid import uuid4

from messagefoundry.config.models import RetryPolicy
from messagefoundry.config.settings import (
    INSECURE_TLS_ESCAPE_ENV,
    SchemaManagement,
    StoreBackend,
    StorePrivilegeStatus,
    StoreSettings,
)
from messagefoundry.config.tls_policy import (
    HopPosture,
    InsecureHopRefused,
    RevocationHopGuard,
    StoreTlsRefused,
    current_hop_posture,
    harden_cipher_suites,
    harden_crl_check,
    narrow_to_approved_suites,
)
from messagefoundry.connection_events import check_connection_event_kind
from messagefoundry.redaction import json_loads_or_refusal, safe_text
from messagefoundry.store import server_schema_verify
from messagefoundry.store.audit_exclusion import AuditExclusion
from messagefoundry.store.audit_tee import emit_audit_tee
from messagefoundry.store.base import (
    CONNECTION_FLAG_LOCK_TIMEOUT_SECONDS,
    UPLOAD_RESERVATION_STALE_AFTER,
    ConnectionFlagLockTimeout,
    Row,
    SchemaDdlLockTimeout,
    SchemaLockTimeout,
    SchemaNotProvisionedError,
    SchemaProvisionResult,
    ServerCipherWalk,
    StoreGrantsMissingError,
    StoreNotFoundError,
    _codec_chain_reading,
    _flush_unjudged,
    acquire_pooled,
    check_walk_identifiers,
    driver_sqlstate,
    seed_filter_clause,
    store_driver_errors,
    warm_pool_connections,
    warm_pool_target,
    warn_stale_schema_read_only,
)
from messagefoundry.store.cell_tag import (
    CellTagError,
    UnreadableParentMetadataError,
    audits_cell_tag,
    dead_letters_on_cell_tag,
    is_row_tagged,
    message_cell_aad,
    open_listed_cell,
    open_message_cell,
    open_message_record,
    open_preset_criteria,
    preset_criteria_aad,
    report_cell_tag_failures,
    require_preset_criteria,
    row_tag_aad,
    row_tag_columns,
    withhold_message_cells,
    withhold_refused_cell,
)
from messagefoundry.store.content_search import SearchSpec, newest_first, row_matches
from messagefoundry.store.crypto import MARKER_PREFIX as _ENC_MARKER_PREFIX
from messagefoundry.store.crypto import (
    AesGcmCipher,
    AuditMacFn,
    Cipher,
    CipherError,
    CipherInfo,
    IdentityCipher,
    StoreKeylessError,
    allows_unmarked,
    cell_aad,
    cipher_info,
    cipher_meta_key,
    decrypt_json_cell,
    report_sealed_surface,
    reseal_rotation_fingerprints,
    rotation_fingerprint_cipher,
    rotation_fingerprint_reseal_likes,
)
from messagefoundry.store.document_strip import (
    StripCursor,
    StripResult,
    StripUpdate,
    run_strip_pass,
)
from messagefoundry.store.gcm_bound import (
    bind_store_salt,
    checkpoint_invocations,
    reserve_invocations_ahead,
)
from messagefoundry.store.metadata import (
    decode_response_headers,
    encode_reference_value,
    encode_response_headers,
    merge_user_metadata,
)
from messagefoundry.store.pool_metrics import AcquireWaitHistogram, PoolStatus
from messagefoundry.store.privilege import (
    AUDIT_APPEND_ONLY_TABLES,
    POSTGRES_AUDIT_WRITE_PRIVILEGES,
    PostgresRoleFacts,
    StorePrivilegeReport,
    audit_write_alias,
    classify_audit_writes,
    postgres_excess,
)
from messagefoundry.store.queue_tag import (
    LIVE_INLINE_ROW,
    PROGRAMMING_ERRORS,
    QUEUE_TAG_COLUMNS,
    QUEUE_TAG_SELECT,
    TRANSIENT_OPEN_BACKOFF_SECONDS,
    ClaimRef,
    QueueOpenFault,
    QueueTagError,
    RependReport,
    alert_queue_tag_failure,
    check_claim_limit,
    is_transient_open_failure,
    next_claim_stamp,
    no_verdict_fault,
    open_queue_cell,
    queue_open_fault,
    queue_payload_aad,
    queue_row_aad,
    raise_bare,
    release_unreturned,
    repend_report,
    report_queue_tag_failure,
    reseal_unless_tag_failure,
    set_aside_deadline,
    set_aside_held,
    settle_open_failure,
)
from messagefoundry.store.row_seal import (
    SEAL_PREFIX,
    USER_KIND,
    AnyRowSealer,
    ResealOutcome,
    RevokedRowSealError,
    RowSealError,
    SealPager,
    cipher_bulk_call,
    cipher_call,
    classify_unrotated,
    reseal_pass_refusals,
    row_sealer_for_cipher,
    seal_chunks,
)
from messagefoundry.store.schema_verify import IndexShape
from messagefoundry.store.sealed_cache import (
    new_reference_set,
    new_state_cache,
    sealed_reference_set,
)
from messagefoundry.store.server_schema_verify import (
    ColumnShape,
    ServerSchemaShape,
    declared_schema,
    key_column,
    refuse_short_schema,
)
from messagefoundry.store.session_lineage import revoke_through_lineage
from messagefoundry.store.store import (
    _ACTIVE_ALERT_STATUS_SQL,
    _ALERT_SEVERITY_RANK_SQL,
    _LAST_RECEIVED_SQL,
    _RESOLVED_STATUSES,
    _SESSION_CAP_ORDER_SQL,
    AD_MAPS,
    AD_ROLE_MAP,
    AD_SCOPE_MAP,
    ANY_CLAIM_OWNER,
    AUDIT_KEY_EPOCH_ACTION,
    GLOBAL_SESSION_EPOCH_SQL,
    LOGIN_ADDRESS_RESET_MARKER,
    NOT_DEPLOYED_EVENT,
    PASSTHROUGH_MARKER_HANDLER,
    REINGRESS_ARTIFACT_ERASED,
    REINGRESS_ARTIFACT_MISSING,
    REINGRESS_PEEK_FAILED,
    REINGRESS_READ_TAG_FAILURE_OUTCOME,
    REINGRESS_TAG_FAILURE_OUTCOME,
    REINGRESS_TARGET_PREFIX,
    SESSION_MINT_ATTEMPTS,
    SESSION_MINT_EPOCH_RAISED,
    TRANSIT_ATTESTATION_COLUMNS,
    USER_READ_SQL,
    VIEWED_EVENT,
    AdMap,
    AdMapChange,
    AdMapSql,
    AdminGrant,
    AdminHolderTest,
    AdminRemoval,
    AlertGeneration,
    AlertInstance,
    AlertSummary,
    AppendedAuditRow,
    ApprovalRow,
    AuditAppend,
    AuditedWrite,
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
    DestinationMetrics,
    DiskFreeStatus,
    EnrolmentCodeOutcome,
    EpochRaise,
    FailOutcome,
    FederatedUnbind,
    FullAuthenticationWrite,
    InboundMetrics,
    InjectAudit,
    KeptSessionRestamp,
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
    OutboxStatus,
    OwnedLanes,
    PasskeyCounts,
    PendingFactorAnchor,
    ReingressOriginMissing,
    ReingressOutcome,
    ReingressTokenRefusal,
    ReplyWaitState,
    ResendKeyConflict,
    ResendKeyRecord,
    ResendOutcome,
    ResendSourceAmbiguous,
    ResendSourceEmpty,
    ResendSourceNotFound,
    RestoreRecord,
    RevokeResult,
    RevokeSealOutcome,
    RoleGrant,
    RoleRow,
    SecretRotationMetaRow,
    SessionMintContended,
    SessionRecord,
    SignCountAnswer,
    Stage,
    TotpUsable,
    UserAuthzRecord,
    UserChange,
    UsernameAuditAppendError,
    UserRecord,
    UserRow,
    WebAuthnCredential,
    WorkerDeathOutcome,
    _alert_summary,
    _batch_head,
    _dead_target_pairs,
    _finite_cutoff,  # backlog #106: keep-forever cutoff clamp
    _log_dead_orphans,
    _opt_float,
    _session_cap_groups,
    _transit_attestation_row,
    ad_map_write_async,
    ad_scope_replacement,
    admin_guard_counts,
    append_rename_audits,
    approval_fails_seal_async,
    approval_tombstone_async,
    approval_update_async,
    audit_active_key_id,
    audit_append_refusal,
    audit_append_secret,
    audit_seal_next,
    birth_notify_email,
    build_audit_mac_keys,
    cancels_at_entry,
    check_caller_event_kind,
    check_executing_owner_filter,
    check_open_store_pin,
    check_password_generated,
    cleanup_failed_open,
    conditional_way_past,
    create_batch_failure,
    decoded_rows,
    delivery_key,
    edit_child_metadata,
    enrolment_code_issue,
    enrolment_code_revoke,
    enrolment_code_spend,
    escalation_passkeys,
    escalation_verdict,
    existing_roles_only,
    federated_bind,
    federated_unbind,
    first_admin_grant,
    first_sealed_approval_async,
    global_epoch_or_refuse,
    global_epoch_raise,
    global_epoch_unmoved,
    held_append_mac,
    held_approval_tombstone_async,
    if_applied,
    inheritance_plan,
    inheriting_children,
    judge_totp,
    listed_users,
    load_audit_chain,
    lockout_clear,
    lockout_increment,
    mfa_stamp,
    new_approval_row,
    new_session_record,
    new_user_record,
    not_deployed_detail,
    operator_audits,
    owned_lane_scope,
    parse_recovery_code_hashes,
    passkey_digest,
    passkey_set_matches,
    password_change,
    raise_account_epoch,
    read_newest_keyed_audit_row,
    read_transit_bound_attestation_rows,
    reauth_stamp,
    recovery_code_spend,
    refuse_unknown_birth_roles,
    reingress_token_refusal,
    removal_keeps_way_past,
    report_approval_reseal,
    report_refused_ad_role_map,
    report_refused_role_holder,
    report_role_reseal,
    report_unsealed_approvals,
    report_unsealed_role_records,
    report_unsealed_users,
    report_user_reseal,
    require_ingress_audit,
    require_mutation_audit,
    require_notify_email,
    require_operator_audit,
    require_role_seal_for_write,
    require_user_seal_for_write,
    roles_if_held,
    roll_audit_key_range,
    rotation_reseal,
    run_open_store_hook,
    scope_if_source,
    scope_withdrawal,
    seal_approval_async,
    seal_role_async,
    seal_session_async,
    seal_user_async,
    session_epochs_current,
    session_insert_params,
    session_owes_unproven_factor_async,
    session_reseal_params,
    session_writer_seal_check,
    settle_newest_keyed_audit_row,
    settle_transit_bound_attestation,
    should_record_event,
    sign_in_state_refused,
    stamped_connection_event,
    tee_audits,
    totp_enable,
    totp_enable_spending_code,
    totp_removal,
    totp_replace,
    totp_stage,
    totp_step_spend,
    transit_attested_audit,
    transit_withdrawn_audit,
    unheld_seal_refusal,
    unrotated_seal_queries,
    user_disabled_change,
    user_insert_params,
    user_reseal_params,
    verify_audit_rows,
    way_past_passkeys,
    webauthn_insert_params,
    without_role,
    write_kept_session,
)
from messagefoundry.store.transit_attestation import TransitBoundAttestation
from messagefoundry.support.redact import redact_log_line

log = logging.getLogger(__name__)

# ADR 0066 §3.4: claim_fifo_heads lane-chunk clamp — bounds the lane array + per-txn row locks per
# claim call; the caller covers the remainder with a second call.
_FIFO_HEADS_LANE_CHUNK = 500
# BACKLOG #5723: refs per repend_held statement. The refs ride as two array parameters, so the
# statement binds nine values at most whatever the chunk; this bounds the statement's row count.
_REPEND_REFS_PER_CHUNK = 500
# ADR 0066 §3.1: release_claimed id-chunk bound (ids per UPDATE statement).
_RELEASE_CHUNK = 500
# BACKLOG #3256: the database server's clock as epoch seconds, the unit `upload_reservation.since` holds.
# statement_timestamp() is one value for the whole statement, so every reference agrees. The cluster
# lease reads clock_timestamp() inline (pipeline/cluster.py), which moves within a statement.
_PG_EPOCH_NOW = "EXTRACT(EPOCH FROM statement_timestamp())::double precision"
# BACKLOG #1169: rows per batch for the `attachment_chunk` at-rest migration. Every OTHER cipher pass
# batches 500 because its rows are kilobyte-shaped; one attachment_chunk row is a whole
# DETACH_CHUNK_BYTES (1 MiB) slice, ~1.33 MiB once base64+GCM sealed. 16 keeps a batch near 21 MiB,
# which is the memory budget the 500-row passes actually spend; 500 here would be ~650 MiB held in a
# single transaction while the store is still opening.
_ATTACHMENT_CHUNK_BATCH = 16


# BACKLOG #3383: write a surface's `keyed_surface` marker unless it exists. RETURNING yields a row
# only when this statement wrote the marker, which is how the seal learns it was the writer.
_INSERT_KEYED_MARKER = (
    "INSERT INTO keyed_surface (surface_table, surface_column, keyed_at) VALUES ($1, $2, $3)"
    " ON CONFLICT (surface_table, surface_column) DO NOTHING RETURNING 1"
)

# Advisory-lock keys passed to the TWO-key pg_advisory_xact_lock(classid, hashtext($key)). They
# serialize the audit-chain append (H-7) and schema init across concurrent opens; the finalize lock is
# per-message (its key is built from the message id) so different messages never contend (H-8). A
# distinct integer ``classid`` per family partitions the 32-bit hashtext space, so an audit/schema key
# can never hash-collide with a finalize key (only same-family same-hash keys can still collide, which
# is acceptable). The key strings are namespaced by db_schema at runtime (see ``_lock_key``) so two
# deployments sharing one database via different schemas don't share lock identity.
_LOCK_CLASS_AUDIT = 1
_LOCK_CLASS_SCHEMA = 2
_LOCK_CLASS_FINALIZE = 3
# ADR 0090 strict-FIFO writer-funnel: a per-(outbound-lane) advisory lock keyed by destination_name.
# Taken by EVERY writer of a lane's outbound rows (the handoff producers + resend_to), from before seq
# assignment through commit, so commit-order == BIGSERIAL-seq-order for a lane. Postgres' claim uses
# FOR UPDATE SKIP LOCKED under MVCC, which would let a resend (a second writer) be claimed ahead of an
# older producer row still uncommitted-and-invisible — this lock closes that window. Acquired BEFORE the
# per-message finalize lock (lane < finalize is a total order; methods that take only finalize never take
# a lane lock, so no cycle). Multi-destination writers lock in SORTED order (deadlock-free).
_LOCK_CLASS_OUTBOUND_LANE = 4
# Vault BACKLOG #2779: one lock for every last-administrator guarded write, so two of them, from any
# shard, cannot both read the same two administrators and both remove one.
_LOCK_CLASS_ADMIN_GUARD = 5
# Vault BACKLOG #3180: one lock per uploader, so two engine shards' upload reserves for the same
# uploader cannot both read the same in-flight sums and both insert a slot.
_LOCK_CLASS_UPLOAD_QUOTA = 6
_AUDIT_LOCK = "mefor_audit_chain"
_ADMIN_GUARD_LOCK = "mefor_last_admin"
#: The ``$n`` twin of the SQLite store's ``_SQL_ADMIN_GUARD_HOLDERS`` (BACKLOG #2592), read by
#: ``remove_unless_last_admin`` and the first-administrator grant (BACKLOG #3078).
_PG_SQL_ADMIN_GUARD_HOLDERS: Final = (
    "SELECT u.id, CASE WHEN u.id = $1 THEN 1 ELSE 0 END AS is_target"
    " FROM users u JOIN user_roles r ON r.user_id = u.id"
    " WHERE r.role_id = $2 AND NOT u.disabled"
)


def _audit_write_probe(table: str, privilege: str) -> str:
    """One privilege-probe column: does ANY role this principal may assume hold ``privilege`` on the
    append-only audit ``table`` (owner ruling R16)?

    Read across ``pg_has_role(..., 'MEMBER')``, like the attribute probe, because a NOINHERIT member
    can still ``SET ROLE`` to the holder and use the right; ``has_table_privilege(current_user, ...)``
    alone counts only inherited rights. On PostgreSQL 16 a membership granted ``WITH INHERIT FALSE,
    SET FALSE`` is counted too, though it gives neither; that over-reports, which is the safe side. ``UPDATE`` is read with ``has_any_column_privilege``, which a
    single column grant also satisfies. ``to_regclass`` resolves through the pool's search_path, as the
    store's own statements do; a table it cannot see yields NULL, which the probe reads as NOT READ.
    ``table`` and ``privilege`` come from closed tuples in ``store.privilege``, never from input."""
    check = "has_any_column_privilege" if privilege == "UPDATE" else "has_table_privilege"
    rel = f"pg_catalog.to_regclass('{table}')"
    return (
        f" CASE WHEN {rel} IS NULL THEN NULL ELSE EXISTS (SELECT 1 FROM pg_catalog.pg_roles r"
        f" WHERE pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')"
        f" AND pg_catalog.{check}(r.oid, {rel}, '{privilege}'))"
        f" END AS {audit_write_alias(table, privilege)}"
    )


_SCHEMA_LOCK = "mefor_schema_init"
_FINALIZE_LOCK_PREFIX = "mefor_finalize:"
#: The isolation every transaction that runs :meth:`PostgresStore._maybe_finalize_message` opens
#: with (BACKLOG #5674). The finalizer reads its message's queue rows after taking the finalize
#: advisory lock, and only under READ COMMITTED does that read see a sibling's commit, so a server,
#: database or role default of REPEATABLE READ must not decide it. Pinned per transaction rather
#: than as a pool startup parameter, which a stock PgBouncer refuses.
_FINALIZE_ISOLATION = "read_committed"
#: The isolation a transaction that appends an ``audit_log`` row opens with (BACKLOG #5737 item 1);
#: ``tests/test_postgres_audit_isolation.py`` checks the transactions its census can see, those a
#: ``PostgresStore`` method opens as an ``async with conn.transaction(...)`` item or through a
#: helper that yields inside one. It is blind to at least a transaction bound to a name before its
#: ``async with`` (``txn = conn.transaction(...)``, then ``async with txn:``) and an appender
#: reached through ``functools.partial`` or any other call not spelled ``<obj>.<appender>(...)``;
#: either can pass it unpinned, so a new append written that way needs its isolation checked by
#: hand.
#: ``_append_audit_row`` reads the chain head after taking the audit advisory lock and inserts
#: ``head.seq + 1``. Under a REPEATABLE READ default the snapshot is taken when the transaction's
#: first statement starts, before the lock wait, so an append would read a head another session
#: had since moved and fail on the unique ``seq``; only READ COMMITTED sees the previous holder's
#: commit. Pinned per transaction, as :data:`_FINALIZE_ISOLATION` is, for the same PgBouncer reason.
#: An audit append inside a finalizing transaction, at least ``resend_to``'s and ``cancel_queued``'s,
#: runs under :data:`_FINALIZE_ISOLATION` instead, so retuning that constant moves those appends too;
#: ``test_the_pinned_levels_are_read_committed`` pins both to READ COMMITTED.
_AUDIT_ISOLATION = "read_committed"
_OUTBOUND_LANE_LOCK_PREFIX = "mefor_outlane:"

#: SQLSTATE lock_not_available: a statement waited out lock_timeout (BACKLOG #1726).
_LOCK_NOT_AVAILABLE: Final = "55P03"

#: Sets the current transaction's lock_timeout to $1 ms, unless the session already has a stricter
#: one: the schema batch's (BACKLOG #1726) and the connection flag toggle's (BACKLOG #2623). 0 means
#: no limit, so it never counts as stricter. pg_settings reports lock_timeout in ms.
_DDL_LOCK_TIMEOUT_SQL: Final = (
    "SELECT pg_catalog.set_config('lock_timeout',"
    " CASE WHEN s.setting::bigint > 0 AND s.setting::bigint < $1::bigint"
    " THEN s.setting ELSE $1::bigint::text END, true)"
    " FROM pg_catalog.pg_settings s WHERE s.name = 'lock_timeout'"
)

# H1 epoch-fence guard templates (ADR 0157 C1/C2). Templates rather than literals because the guard
# lands at a different `$N` at every site; `{h}` is bound once and referenced twice, already the house
# idiom (see the twice-referenced `$5` at claim_next_fifo). `leader_lease.leader_epoch` is BIGINT, so
# `COALESCE(bigint, $N)` types `$N` as bigint with no cast.
#
# THE TWO POLARITIES ARE OPPOSITE ON PURPOSE. Do not unify them.

#: CLAIM guard — FAIL-CLOSED. A missing leader_lease row yields NULL and `NULL <= $h` is false, so an
#: unvalidatable claim is DECLINED. Declining is free: the row stays PENDING and any node may claim it.
#: NEVER use this on a write that RESOLVES a claimed row.
_EPOCH_GUARD_CLAIM = (
    " AND (SELECT ll.leader_epoch FROM leader_lease ll WHERE ll.lease_key=${k}) <= ${h}"
)

#: The errors a claim's open step reads as a failed store read rather than an engine error
#: (BACKLOG #5723 item 5): the drivers' own and ``OSError`` (``TimeoutError`` among them). The
#: opener does no I/O today, so this is the shared rule's backend half, not an observed path.
_OPEN_READ_ERRORS: Final[tuple[type[BaseException], ...]] = (OSError, *store_driver_errors())

#: TERMINAL-RESOLVE guard — FAIL-OPEN, and the inversion is the whole point. Rejecting a resolve leaves
#: the row INFLIGHT; reusing the claim idiom here would mass-strand every in-flight row the moment the
#: lease row went missing. COALESCE makes a MISSING ROW resolve to "current", so the write LANDS.
#: Fail-open covers a missing lease ROW, not a missing lease TABLE — an absent table raises out to the
#: caller (row stays INFLIGHT, recovery takes it), and it cannot be absent while an epoch is armed (only
#: a started coordinator creates it; only the engine arms it).
#: NO `status='inflight'` conjunct: reclaim_expired_leases is owner-BLIND by its own docstring and can
#: re-pend the CURRENT leader's own long-running row; today that leader's mark_done still lands. A status
#: conjunct would be the only thing firing there — on long-hold WAN lanes, same node, same term, where
#: the epoch cannot fire — and firing is worse.
_EPOCH_GUARD_RESOLVE = (
    " AND COALESCE((SELECT ll.leader_epoch FROM leader_lease ll WHERE ll.lease_key=${k}), ${h})"
    " <= ${h}"
)

#: A queue row whose body is still THERE, and therefore still replayable (BACKLOG #1560). The Postgres
#: twin of ``store._REPLAYABLE_BODY``; the reasoning lives there and is not restated. Spliced into at
#: least :meth:`PostgresStore.replay` and :meth:`PostgresStore.replay_dead` so neither re-queues a
#: delivery whose content retention has erased, and into :meth:`PostgresStore.list_replay_targets`.
_REPLAYABLE_BODY = "payload <> '' OR body_ref IS NOT NULL"

#: A queue row that is NOT a pass-through completion marker (BACKLOG #1580). The Postgres twin of
#: ``store._NOT_PT_MARKER``; the reasoning lives there and is not restated. Spliced into at least
#: :meth:`PostgresStore.replay`, :meth:`PostgresStore.replay_dead` and the source read of
#: :meth:`PostgresStore.resend_to`, so none of them turns a marker back into outbound work, and into
#: :meth:`PostgresStore.list_replay_targets`.
_NOT_PT_MARKER = "NOT (stage = 'outbound' AND COALESCE(handler_name, '') = '@passthrough-marker')"

#: The same exclusion over an aliased ``queue q``, DERIVED so the two cannot drift. Used by the
#: attachment clean-up's live-holder check, which must agree with replay about what can be re-queued.
_NOT_PT_MARKER_Q = _NOT_PT_MARKER.replace("stage", "q.stage").replace(
    "handler_name", "q.handler_name"
)


class _GrantRolledBack(Exception):  # noqa: N818 - control-flow signal, not an error condition
    """Raised inside the first-administrator grant's ``conn.transaction()`` so asyncpg rolls back a
    role write the grant then refuses (BACKLOG #3078 F2). Caught immediately outside; never escapes
    the store."""


class _FencedWrite(Exception):
    """Sentinel raised INSIDE the enclosing ``conn.transaction()`` so asyncpg rolls the whole
    disposition back — the queue flip, the ``delivered_keys`` row, the ``message_events`` row and the
    ``_maybe_finalize_message`` call go together (ADR 0157 C3). Caught immediately outside; the method
    returns its existing no-op value, then RE-PENDS the row (ADR 0157 D1). Never escapes the store."""

    def __init__(self, method: str, outbox_ids: tuple[str, ...]) -> None:
        super().__init__(method)
        self.method = method
        self.outbox_ids = outbox_ids


# Schema (PostgreSQL). All DDL is `IF NOT EXISTS`, run once under the schema advisory lock so
# concurrent opens don't race on CREATE. Epoch timestamps are DOUBLE PRECISION; ids TEXT (uuid4 hex);
# bodies/PHI columns TEXT; booleans BOOLEAN; auto-ids BIGSERIAL. The `queue.seq` BIGSERIAL is the FIFO
# ordering key that replaces SQLite's implicit rowid — seq-only per-lane FIFO (ADR 0059): one serial
# writer per lane gets monotonically increasing seq in insert-commit order, so handler-list order and
# receive order both survive ORDER BY seq, with zero wall-clock dependence.
_SCHEMA: list[str] = [
    # Single-row marker recording which shipped DDL batch (+ migration rev) was last applied — the
    # ADR 0064 fast-path discriminator. See _schema_hash; a hash match at open skips the whole batch
    # and the schema advisory lock (the WS-B co-start convoy).
    """CREATE TABLE IF NOT EXISTS schema_meta (
        id INT PRIMARY KEY CHECK (id = 1),
        schema_hash TEXT NOT NULL,
        applied_at DOUBLE PRECISION NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS messages (
        id           TEXT PRIMARY KEY,
        channel_id   TEXT NOT NULL,
        received_at  DOUBLE PRECISION NOT NULL,
        source_type  TEXT,
        control_id   TEXT,
        message_type TEXT,
        raw          TEXT NOT NULL,
        status       TEXT NOT NULL,
        error        TEXT,
        summary      TEXT,
        metadata     TEXT,
        documents_pruned DOUBLE PRECISION,
        origin       TEXT,
        origin_actor TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS ix_messages_channel ON messages(channel_id, received_at)",
    "CREATE INDEX IF NOT EXISTS ix_messages_control ON messages(channel_id, control_id)",
    # ix_messages_received (BACKLOG #1726) is built in _migrate_lease_columns; _RECEIVED_INDEX_DDL says why.
    """CREATE TABLE IF NOT EXISTS queue (
        id               TEXT PRIMARY KEY,
        message_id       TEXT NOT NULL REFERENCES messages(id),
        stage            TEXT NOT NULL,
        channel_id       TEXT NOT NULL,
        destination_name TEXT,
        handler_name     TEXT,
        payload          TEXT NOT NULL,
        body_ref         TEXT,
        status           TEXT NOT NULL,
        attempts         INTEGER NOT NULL DEFAULT 0,
        next_attempt_at  DOUBLE PRECISION NOT NULL,
        last_error       TEXT,
        created_at       DOUBLE PRECISION NOT NULL,
        updated_at       DOUBLE PRECISION NOT NULL,
        seq              BIGSERIAL,
        owner            TEXT,
        lease_expires_at DOUBLE PRECISION,
        worker_deaths    INTEGER NOT NULL DEFAULT 0
    )""",
    # Track B Step 2: additive multi-node row-lease columns. NULL while a row is pending/terminal; set
    # only while inflight (owner = the claiming store instance, lease_expires_at = claim time + TTL).
    # CREATE TABLE above declares them on a fresh DB; a pre-existing Step-1 `queue` table is migrated
    # by the guarded one-shot ADD COLUMN in _migrate_lease_columns (NOT a per-open ALTER, which would
    # take ACCESS EXCLUSIVE on `queue` every startup).
    "CREATE INDEX IF NOT EXISTS ix_queue_ready ON queue(stage, status, next_attempt_at)",
    # Per-stage FIFO covering indexes (ix_queue_fifo_in_seq / ix_queue_fifo_out_seq, seq-trailing per
    # ADR 0059) are built in _migrate_lease_columns, NOT here (ADR 0060): they were renamed from the old
    # created_at-trailing ix_queue_fifo_in/out, so an upgraded DB's stale same-named index is DROPped and
    # the seq-trailing one CREATEd there — both in this _ensure_schema txn (atomic) and each with
    # asyncpg's client command_timeout exempted (timeout=inf), which a large first-upgrade rebuild needs
    # and this generic _SCHEMA loop cannot give per-statement. Mirrors ix_queue_body_ref / ix_queue_lease.
    "CREATE INDEX IF NOT EXISTS ix_queue_message ON queue(message_id)",
    # ix_queue_body_ref is created in _migrate_lease_columns, AFTER body_ref is guaranteed present — on a
    # pre-existing queue without the column it'd reference a not-yet-added column (like ix_queue_lease).
    # Store-once-deliver-many (L2b): the single shared copy of a body fanned out to N destinations.
    # `hash` = sha256(plaintext); `body` is the one encrypted copy (cipher-covered, rides rotation);
    # `refcount` GC's the row at 0. SCHEMA PARITY here — the SQLite backend implements the dedup/deref/GC
    # behavior; on Postgres `body_ref` stays NULL today (bodies inline, byte-identical) and a follow-up
    # wires the insert/deref/GC without a second migration. CI-verified post-merge.
    """CREATE TABLE IF NOT EXISTS shared_body (
        hash       TEXT PRIMARY KEY,
        body       TEXT NOT NULL,
        refcount   INTEGER NOT NULL,
        created_at DOUBLE PRECISION NOT NULL
    )""",
    # Streaming very-large attachments (#149, ADR 0105 Phase 4 — Postgres parity with the SQLite
    # substrate). `attachment.id` = sha256 of the VERBATIM concatenated plaintext (content address →
    # identical documents dedup), CHUNKED into `attachment_chunk` rows each carrying ONE mfenc-sealed
    # slice of the plaintext (cipher-covered at rest exactly like queue.payload/shared_body.body — TEXT
    # ciphertext, rides the key-rotation re-seal). `refcount` GC's the header + all chunks at 0.
    # `message_attachment` records which DISTINCT attachments a message holds (Phase 3a linkage) so
    # retention decrefs exactly those on purge. Logical refs — no FK (mirrors queue.body_ref →
    # shared_body.hash); the startup sweep reclaims refcount-0 headers AND header-less orphan chunks.
    """CREATE TABLE IF NOT EXISTS attachment (
        id           TEXT PRIMARY KEY,
        content_type TEXT NOT NULL,
        total_bytes  BIGINT NOT NULL,
        refcount     INTEGER NOT NULL,
        created_at   DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS attachment_chunk (
        attachment_id TEXT NOT NULL,
        seq           INTEGER NOT NULL,
        ciphertext    TEXT NOT NULL,
        PRIMARY KEY (attachment_id, seq)
    )""",
    # `inherited` marks a link a child message took from its parent (BACKLOG #5099): it serves
    # delivery and retention, and grants no download (attachments_for).
    """CREATE TABLE IF NOT EXISTS message_attachment (
        message_id    TEXT NOT NULL,
        attachment_id TEXT NOT NULL,
        inherited     BOOLEAN NOT NULL DEFAULT FALSE,
        PRIMARY KEY (message_id, attachment_id)
    )""",
    # ix_queue_lease (the reclaim sweep's index) is created in _migrate_lease_columns, AFTER the lease
    # columns are guaranteed present — on a Step-1 table the index references a not-yet-added column.
    """CREATE TABLE IF NOT EXISTS message_events (
        id          BIGSERIAL PRIMARY KEY,
        message_id  TEXT NOT NULL REFERENCES messages(id),
        ts          DOUBLE PRECISION NOT NULL,
        event       TEXT NOT NULL,
        destination TEXT,
        detail      TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS ix_events_message ON message_events(message_id, ts)",
    """CREATE TABLE IF NOT EXISTS state (
        namespace  TEXT NOT NULL,
        key        TEXT NOT NULL,
        value      TEXT NOT NULL,
        set_at     DOUBLE PRECISION NOT NULL,
        message_id TEXT,
        PRIMARY KEY (namespace, key)
    )""",
    "CREATE INDEX IF NOT EXISTS ix_state_set_at ON state(set_at)",
    """CREATE TABLE IF NOT EXISTS reference (
        name    TEXT NOT NULL,
        version TEXT NOT NULL,
        key     TEXT NOT NULL,
        value   TEXT NOT NULL,
        PRIMARY KEY (name, version, key)
    )""",
    "CREATE INDEX IF NOT EXISTS ix_reference_name ON reference(name)",
    """CREATE TABLE IF NOT EXISTS reference_version (
        name      TEXT PRIMARY KEY,
        version   TEXT NOT NULL,
        synced_at DOUBLE PRECISION NOT NULL,
        row_count INTEGER NOT NULL
    )""",
    # Captured request/response replies (ADR 0013) — immutable artifact, NOT a queue stage, so it is
    # invisible to _maybe_finalize_message's `FROM queue` scan. response_seq is replay-stable (1+MAX,
    # not queue.attempts which replay resets). body/detail are cipher-encrypted at rest (PHI).
    """CREATE TABLE IF NOT EXISTS response (
        message_id       TEXT NOT NULL REFERENCES messages(id),
        destination_name TEXT NOT NULL,
        response_seq     INTEGER NOT NULL,
        body             TEXT,
        outcome          TEXT NOT NULL,
        detail           TEXT,
        resp_headers     TEXT,  -- BACKLOG #154: captured allow-listed HTTP response headers (JSON), encrypted
        captured_at      DOUBLE PRECISION NOT NULL,
        kind             TEXT NOT NULL DEFAULT 'response',  -- ADR 0021: 'response' | 'ack_sent'
        ack_code         TEXT,
        ack_phase        TEXT,
        PRIMARY KEY (message_id, destination_name, response_seq)
    )""",
    "CREATE INDEX IF NOT EXISTS ix_response_message ON response(message_id)",
    # Outbound idempotency ledger (H2) — one row per COMPLETED delivery, INSERTed in the SAME txn as the
    # outbound row's mark_done / complete_with_response. delivery_key = sha256 of non-PHI ids + a
    # replay-stable seq (delivery_key()); outbox_id is the queue row that delivered, the FIFO claim's
    # skip-and-complete dedup key. HASHES + IDS ONLY — no body/PHI — so it is NOT part of the cipher seam.
    """CREATE TABLE IF NOT EXISTS delivered_keys (
        delivery_key     TEXT PRIMARY KEY,
        outbox_id        TEXT NOT NULL,
        message_id       TEXT NOT NULL,
        destination_name TEXT NOT NULL,
        delivery_seq     INTEGER NOT NULL,
        delivered_at     DOUBLE PRECISION NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS ix_delivered_outbox ON delivered_keys(outbox_id)",
    "CREATE INDEX IF NOT EXISTS ix_delivered_message ON delivered_keys(message_id, destination_name)",
    # Resend idempotency ledger (ADR 0090, BACKLOG #123) — one row per accepted resend-to-alternate,
    # keyed on the caller idempotency_key. IDS ONLY, no body/PHI (not part of the cipher seam). resend_to
    # INSERTs here FIRST (ON CONFLICT DO NOTHING) and creates the outbound row only when the insert made a
    # row (RETURNING non-empty), so racing API nodes with the same key never double-send (ADR 0090 §4).
    """CREATE TABLE IF NOT EXISTS resend_log (
        resend_key       TEXT PRIMARY KEY,
        message_id       TEXT NOT NULL,
        to_destination   TEXT NOT NULL,
        from_destination TEXT NOT NULL,
        outbox_id        TEXT,
        created_at       DOUBLE PRECISION NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS ix_resend_message ON resend_log(message_id)",
    # Process-in-place dedup ledger (ADR 0129, BACKLOG #142) — one row per source file a leave-in-place
    # (after_read='leave') File/RemoteFile source has ALREADY ingested, so a read-only share can be
    # polled without moving/deleting files and a left file is ingested once. HASHES + IDS ONLY, no
    # body/PHI (not part of the cipher seam). file_key = a scheme tag + ":" + sha256 of the file
    # identity (BACKLOG #3424; a bare pre-tag digest still reads) — a DERIVED id,
    # NEVER a cleartext filename (which can embed an MRN) and never logged at INFO+; channel_id (the
    # inbound connection name, non-PHI) scopes the dedup + the age/count prune. Recorded AFTER emit.
    """CREATE TABLE IF NOT EXISTS processed_files (
        channel_id   TEXT NOT NULL,
        file_key     TEXT NOT NULL,
        processed_at DOUBLE PRECISION NOT NULL,
        PRIMARY KEY (channel_id, file_key)
    )""",
    "CREATE INDEX IF NOT EXISTS ix_processed_files_channel ON processed_files(channel_id, processed_at)",
    # Connection/transport event log (Corepoint-style #46) — METADATA-ONLY: inbound lifecycle +
    # pre-ingress failures + outbound lane transitions. id-keyed (NOT a queue stage → invisible to the
    # finalizer's `FROM queue` scan); message_id is NULLABLE with NO FK (correlation hint only) so a
    # pre-ingress event needs no messages row and can't inflate counts. reason is safe_text-scrubbed +
    # cipher-encrypted at rest (rides the id-keyed _CIPHER_COLUMNS loops).
    """CREATE TABLE IF NOT EXISTS connection_event (
        id          BIGSERIAL PRIMARY KEY,
        ts          DOUBLE PRECISION NOT NULL,
        connection  TEXT NOT NULL,
        transport   TEXT NOT NULL,
        direction   TEXT NOT NULL,
        kind        TEXT NOT NULL,
        peer_host   TEXT,
        message_id  TEXT,
        reason      TEXT
    )""",
    "CREATE INDEX IF NOT EXISTS ix_connection_event_conn ON connection_event(connection, ts)",
    # Operator alert-state (ADR 0044, #56) — resolvable alert INSTANCES (open/acknowledged/resolved +
    # first/last_seen + count). METADATA-ONLY: type/connection/severity/scrubbed reason (cipher-encrypted
    # at rest, rides the id-keyed _CIPHER_COLUMNS loops). De-duped on ADR 0014's (event_type, connection)
    # throttle key via the partial unique index (one LIVE instance per key; resolved rows drop out so the
    # key re-opens). id-keyed (NOT a queue stage → invisible to the finalizer's `FROM queue` scan).
    """CREATE TABLE IF NOT EXISTS alert_instance (
        id          BIGSERIAL PRIMARY KEY,
        event_type  TEXT NOT NULL,
        connection  TEXT NOT NULL,
        severity    TEXT NOT NULL,
        status      TEXT NOT NULL,
        first_seen  DOUBLE PRECISION NOT NULL,
        last_seen   DOUBLE PRECISION NOT NULL,
        count       BIGINT NOT NULL,
        reason      TEXT,
        acked_by    TEXT,
        acked_at    DOUBLE PRECISION,
        resolved_at DOUBLE PRECISION,
        suspended_until DOUBLE PRECISION,
        escalation_tier INTEGER NOT NULL DEFAULT 0,
        raised_by   TEXT
    )""",
    # #143: windowed NOTIFICATION-mute end-epoch (NULL/past = not suspended). ADD COLUMN IF NOT EXISTS
    # for a pre-existing (from #56) alert_instance table; a no-op on a fresh DB (the CREATE above has it).
    # Lives in _SCHEMA (hash-gated, ADR 0064) so it runs once per schema version, not on every open.
    "ALTER TABLE alert_instance ADD COLUMN IF NOT EXISTS suspended_until DOUBLE PRECISION",
    # #81 (ADR 0133): highest occurrence-driven escalation tier reached (0=base). ADD COLUMN IF NOT EXISTS
    # for a pre-existing alert_instance; NOT NULL DEFAULT 0 backfills existing rows. No-op on a fresh DB.
    "ALTER TABLE alert_instance ADD COLUMN IF NOT EXISTS escalation_tier INTEGER NOT NULL DEFAULT 0",
    # #4916: the notifier that wrote the newest raise (a per-process random id); NULL on old rows.
    "ALTER TABLE alert_instance ADD COLUMN IF NOT EXISTS raised_by TEXT",
    """CREATE UNIQUE INDEX IF NOT EXISTS ux_alert_instance_open
        ON alert_instance(event_type, connection) WHERE status <> 'resolved'""",
    "CREATE INDEX IF NOT EXISTS ix_alert_instance_status ON alert_instance(status, connection)",
    """CREATE TABLE IF NOT EXISTS audit_log (
        id         BIGSERIAL PRIMARY KEY,
        -- The row's position in the hash chain: 1, then rising by one, with no gap. It is inside the
        -- row's MAC and is what an anchor and the off-box tee name a row by. `id` is only the
        -- surrogate key: a rolled-back INSERT burns a BIGSERIAL value, so `id` can skip. UNIQUE, so
        -- two appends can never take one position. The CHECK refuses a row below position 1 to a
        -- role that cannot alter the table. Whoever owns the table can drop it, so every reader of
        -- `seq` still treats the value as untrusted.
        seq        BIGINT NOT NULL UNIQUE CHECK (seq >= 1),
        ts         DOUBLE PRECISION NOT NULL,
        actor      TEXT,
        action     TEXT NOT NULL,
        channel_id TEXT,
        detail     TEXT,
        client     TEXT,
        -- NOT NULL (BACKLOG #1198): every row the engine writes is chained at INSERT, so an unchained
        -- row has no legitimate producer. See the SQLite `_SCHEMA` for the full reasoning.
        row_hash   TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_log(ts)",
    # recent_audit_of: the start's config baseline read (vault BACKLOG #2597).
    "CREATE INDEX IF NOT EXISTS ix_audit_action ON audit_log(action, id)",
    # The lock notice's throttle read, one account's rows of one action (vault BACKLOG #3120). Keyed
    # on a PREFIX of the actor, because `actor` is unbounded TEXT and a btree entry over about 2.7 KB
    # fails the INSERT: a sign-in can audit a typed username of any length, and an index on the whole
    # value would turn an overlong one into a failed audit write. `_audit_where` filters on the same
    # prefix and then on the whole value, so the planner can seek it. 200 characters is at most
    # 800 bytes.
    "CREATE INDEX IF NOT EXISTS ix_audit_actor ON audit_log(left(actor, 200), action, id)",
    # One account's rows of any action, newest first: GET /audit?actor=, its export pages and
    # /me/security-events (vault BACKLOG #3120). The SQLite `_SCHEMA` says why ix_audit_actor alone
    # is not enough there. The same actor prefix, for the same reason; `_audit_where` and
    # `_security_events_where_pg` both filter on it.
    "CREATE INDEX IF NOT EXISTS ix_audit_actor_id ON audit_log(left(actor, 200), id)",
    # No table beside audit_log says where its keying starts: the process that holds the key decides,
    # and the chain's own row at sequence number 1 (the genesis row) names the first range's key.
    # Per-key AES-GCM invocation bound (ASVS 11.3.4) — see the SQLite `_SCHEMA` for the
    # reserve-then-spend rationale and which key a row counts (the sealing key, ADR 0196). One row
    # per key_id; non-secret (a one-way fingerprint plus a counter).
    """CREATE TABLE IF NOT EXISTS cipher_meta (
        key_id      TEXT PRIMARY KEY,
        invocations BIGINT NOT NULL DEFAULT 0,
        updated_at  DOUBLE PRECISION NOT NULL
    )""",
    # The store salt (ADR 0196) -- see the SQLite `_SCHEMA` for why it exists and why losing it strands
    # nothing. One row; `_ensure_store_salt` inserts it with ON CONFLICT DO NOTHING so concurrent first
    # opens of an empty database settle on one salt.
    """CREATE TABLE IF NOT EXISTS store_salt (
        id          INTEGER PRIMARY KEY CHECK (id = 1),
        salt        TEXT NOT NULL,
        created_at  DOUBLE PRECISION NOT NULL
    )""",
    # The store's global session epoch (BACKLOG #5091) -- see the SQLite `_SCHEMA`, and
    # GLOBAL_SESSION_EPOCH_SQL in store.py for what it decides. One row, seeded at 0 whenever this
    # batch runs, which an ordinary open skips while the schema_meta marker matches (ADR 0064).
    # docs/SECURITY.md, *Limits of the session sweep*, says what runs it and what a deleted row
    # costs until then. Non-secret: a counter.
    """CREATE TABLE IF NOT EXISTS global_session_epoch (
        id    INTEGER PRIMARY KEY CHECK (id = 1),
        epoch INTEGER NOT NULL DEFAULT 0
    )""",
    "INSERT INTO global_session_epoch (id, epoch) VALUES (1, 0) ON CONFLICT (id) DO NOTHING",
    # The keyed-surface marker (BACKLOG #3383) -- see the SQLite `_SCHEMA` and
    # `MessageStore._encrypt_existing_rows` for when a row is written and what it decides. One row per
    # cipher-covered (table, column); never deleted by the engine. Non-secret.
    """CREATE TABLE IF NOT EXISTS keyed_surface (
        surface_table  TEXT NOT NULL,
        surface_column TEXT NOT NULL,
        keyed_at       DOUBLE PRECISION NOT NULL,
        PRIMARY KEY (surface_table, surface_column)
    )""",
    # The vault_transit AES-GCM bound attestation (BACKLOG #2337) -- see the SQLite `_SCHEMA`. One row
    # at most, written only by `store attest-transit-bound` with its audit row in the same
    # transaction, and naming that row by `audit_seq`/`audit_hash`. Non-secret.
    """CREATE TABLE IF NOT EXISTS transit_bound_attestation (
        id          INTEGER PRIMARY KEY CHECK (id = 1),
        key_name    TEXT NOT NULL,
        reason      TEXT NOT NULL,
        actor       TEXT NOT NULL,
        attested_at DOUBLE PRECISION NOT NULL,
        audit_seq   BIGINT NOT NULL,
        audit_hash  TEXT NOT NULL
    )""",
    # The keyring (vault BACKLOG #3411) -- see the SQLite `_SCHEMA`.
    """CREATE TABLE IF NOT EXISTS keyring (
        key_id      TEXT NOT NULL,
        purpose     TEXT NOT NULL,
        key_class   TEXT NOT NULL DEFAULT '',
        state       TEXT NOT NULL,
        period_from DOUBLE PRECISION,
        period_to   DOUBLE PRECISION,
        wrapped_by  TEXT NOT NULL,
        wrapped     TEXT NOT NULL DEFAULT '',
        created_at  DOUBLE PRECISION NOT NULL,
        state_at    DOUBLE PRECISION NOT NULL,
        proved_at   DOUBLE PRECISION,
        PRIMARY KEY (key_id, purpose, wrapped_by)
    )""",
    # Cross-process upload-quota reservation (ASVS 2.3.4, BACKLOG #1112), one row per upload in
    # flight (vault BACKLOG #3180) — see the SQLite `_SCHEMA` for the rationale. This is the backend
    # a real engine-sharded deployment runs: `require_unified_store` makes a server DB mandatory
    # past one engine shard. No PHI (two ids, a size and a timestamp).
    # The table this one replaced held one row per uploader (vault BACKLOG #3180). Nothing reads
    # it. In _SCHEMA, so the drop moves _schema_hash() and a provisioning run carries it too.
    "DROP TABLE IF EXISTS upload_quota",
    """CREATE TABLE IF NOT EXISTS upload_reservation (
        reservation_id TEXT PRIMARY KEY,
        uploader_id    TEXT NOT NULL,
        size_bytes     BIGINT NOT NULL,
        since          DOUBLE PRECISION NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS ix_upload_reservation_uploader ON upload_reservation (uploader_id)",
    """CREATE TABLE IF NOT EXISTS pending_approvals (
        id           TEXT PRIMARY KEY,
        operation    TEXT NOT NULL,
        params       TEXT NOT NULL,
        -- `requester` is a DISPLAY label; `requester_user_id` is the authorization key. See the
        -- Store protocol's create_pending_approval (BACKLOG #1540).
        requester    TEXT NOT NULL,
        requester_user_id TEXT,
        requested_at DOUBLE PRECISION NOT NULL,
        status       TEXT NOT NULL DEFAULT 'pending',
        approver     TEXT,
        decided_at   DOUBLE PRECISION,
        expires_at   DOUBLE PRECISION,
        -- BACKLOG #1562: the engine process that claimed the release. See the Store protocol's
        -- decide_pending_approval.
        claim_owner  TEXT,
        -- BACKLOG #2592: the integrity seal over the whole row.
        seal         TEXT NOT NULL DEFAULT ''
    )""",
    # BACKLOG #1540: the immutable requester id for a pre-existing pending_approvals table; a no-op on
    # a fresh DB (the CREATE above has it). Lives in _SCHEMA (hash-gated, ADR 0064) so it runs once
    # per schema version rather than taking ACCESS EXCLUSIVE on every open, and so adding it moves
    # _schema_hash() automatically — no _MIGRATION_REV bump is needed or wanted.
    "ALTER TABLE pending_approvals ADD COLUMN IF NOT EXISTS requester_user_id TEXT",
    # BACKLOG #1562: the claim owner for a pre-existing table, in _SCHEMA for the reason above.
    "ALTER TABLE pending_approvals ADD COLUMN IF NOT EXISTS claim_owner TEXT",
    "CREATE INDEX IF NOT EXISTS ix_pending_approvals_status"
    " ON pending_approvals(status, requested_at)",
    """CREATE TABLE IF NOT EXISTS users (
        id                   TEXT PRIMARY KEY,
        username             TEXT NOT NULL UNIQUE,
        auth_provider        TEXT NOT NULL,
        display_name         TEXT,
        -- BACKLOG #1139: `email` is the PROFILE address / directory mirror (overwritten from the
        -- directory `mail` attribute on every AD login); `notify_email` is the ENGINE-OWNED
        -- notification target, seeded once at creation and never written by the directory sync.
        email                TEXT,
        notify_email         TEXT,
        disabled             BOOLEAN NOT NULL DEFAULT FALSE,
        created_at           DOUBLE PRECISION NOT NULL,
        updated_at           DOUBLE PRECISION NOT NULL,
        last_login_at        DOUBLE PRECISION,
        password_hash        TEXT,
        password_changed_at  DOUBLE PRECISION,
        must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
        failed_attempts      INTEGER NOT NULL DEFAULT 0,
        locked_until         DOUBLE PRECISION,
        channel_scope        TEXT,
        totp_secret          TEXT,
        totp_enabled         BOOLEAN NOT NULL DEFAULT FALSE,
        totp_enrolled_at     DOUBLE PRECISION,
        totp_recovery_codes  TEXT,
        last_totp_step       INTEGER,
        oidc_issuer          TEXT,
        oidc_subject         TEXT,
        -- BACKLOG #1471: the directory's IMMUTABLE id for this account (normalised AD objectGUID).
        -- An AD login resolves this row by it, because sAMAccountName is recyclable. NULL = no
        -- directory binding, and such a row is never adopted by a login that presents an id.
        -- Unconstrained on purpose: the resolver never writes a second row for an id it has seen,
        -- and UNIQUE(username) is what refuses a racing double-create.
        directory_object_id  TEXT,
        password_claimed_at  DOUBLE PRECISION,
        -- BACKLOG #1927: who last wrote channel_scope, 'ad' or 'manual'. The rule is stated once,
        -- on UserRecord.channel_scope_source.
        channel_scope_source TEXT,
        -- ADR 0197 (BACKLOG #1131): the sign-in lock's cycle count, and the second-step counter's
        -- three columns. Each defaults to no history, which is the pre-ADR state.
        lock_cycles          INTEGER NOT NULL DEFAULT 0,
        second_step_failed_attempts INTEGER NOT NULL DEFAULT 0,
        second_step_locked_until DOUBLE PRECISION,
        second_step_lock_cycles INTEGER NOT NULL DEFAULT 0,
        -- ADR 0197 Amendment A (BACKLOG #1131): TRUE while the credential in force is
        -- engine-generated; wrong passwords arm no sign-in lock then.
        password_generated   BOOLEAN NOT NULL DEFAULT FALSE,
        -- BACKLOG #2592: raised by every whole-account session revoke.
        session_epoch        INTEGER NOT NULL DEFAULT 0,
        -- BACKLOG #2592: the digest of the account's passkeys, and the integrity seal over the
        -- account's row and role rows. Both written only by the store's user write helper.
        cred_digest          TEXT NOT NULL DEFAULT '',
        -- ADR 0207: the outstanding enrolment code's hash_token digest, its expiry, and the issuing
        -- Administrator's account id (NULL for a host-issued code). All NULL with no code.
        enrolment_code_digest TEXT,
        enrolment_code_expires_at DOUBLE PRECISION,
        enrolment_code_issuer TEXT,
        authz_seal           TEXT NOT NULL DEFAULT ''
    )""",
    # ux_users_federated_subject (BACKLOG #1256) is built in _migrate_lease_columns, after the ADD
    # of the two columns it keys on; _FEDERATED_SUBJECT_INDEX_DDL says why.
    """CREATE TABLE IF NOT EXISTS roles (
        id           TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        description  TEXT,
        builtin      BOOLEAN NOT NULL DEFAULT TRUE,
        permissions  TEXT,
        seal         TEXT NOT NULL DEFAULT ''
    )""",
    # BACKLOG #2592: one integrity seal per directory map, over its sorted pairs.
    """CREATE TABLE IF NOT EXISTS authority_set_seal (
        name TEXT PRIMARY KEY,
        seal TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS user_roles (
        user_id     TEXT NOT NULL REFERENCES users(id),
        role_id     TEXT NOT NULL REFERENCES roles(id),
        assigned_at DOUBLE PRECISION NOT NULL,
        assigned_by TEXT,
        PRIMARY KEY (user_id, role_id)
    )""",
    """CREATE TABLE IF NOT EXISTS ad_group_role_map (
        ad_group TEXT NOT NULL,
        role_id  TEXT NOT NULL REFERENCES roles(id),
        PRIMARY KEY (ad_group, role_id)
    )""",
    """CREATE TABLE IF NOT EXISTS ad_group_scope_map (
        ad_group TEXT NOT NULL,
        channel  TEXT NOT NULL,
        PRIMARY KEY (ad_group, channel)
    )""",
    """CREATE TABLE IF NOT EXISTS sessions (
        token_hash   TEXT PRIMARY KEY,
        user_id      TEXT NOT NULL REFERENCES users(id),
        created_at   DOUBLE PRECISION NOT NULL,
        expires_at   DOUBLE PRECISION NOT NULL,
        last_used_at DOUBLE PRECISION NOT NULL,
        revoked_at   DOUBLE PRECISION,
        client       TEXT,
        reauth_at    DOUBLE PRECISION,
        mfa_verified_at DOUBLE PRECISION,
        auth_mechanism TEXT,
        idp_auth_time DOUBLE PRECISION,
        user_epoch   INTEGER NOT NULL DEFAULT 0,
        global_epoch INTEGER NOT NULL DEFAULT 0,
        seal         TEXT NOT NULL DEFAULT ''
    )""",
    "CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions(user_id)",
    "CREATE INDEX IF NOT EXISTS ix_sessions_expires ON sessions(expires_at)",
    # Which token hash replaced a retired one (vault BACKLOG #3028, ADR 0210). The SQLite `_SCHEMA`
    # says who reads it and why it is unsealed. Adding this DDL moves _schema_hash() automatically
    # -- the ADR 0064 bump.
    """CREATE TABLE IF NOT EXISTS session_lineage (
        retired_hash   TEXT PRIMARY KEY,
        successor_hash TEXT NOT NULL,
        retired_at     DOUBLE PRECISION NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS ix_session_lineage_retired ON session_lineage(retired_at)",
    # WebAuthn passkeys (WP-14b, ADR 0068 §4). credential_id_hash — sha256 hex of the raw credential
    # id (the sessions.token_hash precedent) — is the parity-safe PK on all 3 backends; sign_count is
    # BIGINT (a WebAuthn uint32 overflows signed INT); label is column-capped so ux_webauthn_label
    # stays bounded; public_key is COSE verification material, plaintext by design (not a secret).
    """CREATE TABLE IF NOT EXISTS webauthn_credentials (
        credential_id_hash VARCHAR(128) PRIMARY KEY,
        credential_id      TEXT NOT NULL,
        user_id            TEXT NOT NULL REFERENCES users(id),
        rp_id              VARCHAR(256) NOT NULL,
        public_key         TEXT NOT NULL,
        sign_count         BIGINT NOT NULL,
        transports         TEXT,
        device_type        VARCHAR(32) NOT NULL,
        backed_up          BOOLEAN NOT NULL DEFAULT FALSE,
        label              VARCHAR(100) NOT NULL,
        aaguid             VARCHAR(64),
        created_at         DOUBLE PRECISION NOT NULL,
        last_used_at       DOUBLE PRECISION,
        discoverable       BOOLEAN NOT NULL DEFAULT FALSE
    )""",
    # BACKLOG #3423: the hash now carries a scheme tag ("wc1:" + 64 hex), wider than VARCHAR(64).
    # Widening a varchar is metadata-only here, and the primary key comes along unchanged. Guarded,
    # so a column already at 128 takes no ACCESS EXCLUSIVE lock when the batch runs again.
    "DO $$ BEGIN IF (SELECT character_maximum_length FROM information_schema.columns"
    " WHERE table_schema = current_schema() AND table_name = 'webauthn_credentials'"
    " AND column_name = 'credential_id_hash') < 128 THEN"
    " ALTER TABLE webauthn_credentials ALTER COLUMN credential_id_hash TYPE VARCHAR(128);"
    " END IF; END $$",
    "CREATE INDEX IF NOT EXISTS ix_webauthn_credentials_user ON webauthn_credentials(user_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_webauthn_label ON webauthn_credentials(user_id, label)",
    # The first-seen sign-in address baseline (BACKLOG #288, vault BACKLOG #2145) -- mirrors the SQLite
    # `known_login_addresses` table (store/store.py), whose comment gives the reasons, the cascade's
    # among them. The primary key serves the signal's one read. Adding this DDL moves _schema_hash()
    # automatically -- the ADR 0064 bump.
    """CREATE TABLE IF NOT EXISTS known_login_addresses (
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        address    TEXT NOT NULL,
        first_seen DOUBLE PRECISION NOT NULL,
        last_seen  DOUBLE PRECISION NOT NULL,
        PRIMARY KEY (user_id, address)
    )""",
    # The object-of-interest flag (BACKLOG #2623) -- mirrors the SQLite `connection_flag` table
    # (store/store.py), whose comment gives the reasons: a row IS the flag. Adding this DDL moves
    # _schema_hash() automatically -- the ADR 0064 bump.
    """CREATE TABLE IF NOT EXISTS connection_flag (
        connection TEXT NOT NULL,
        direction  TEXT NOT NULL,
        PRIMARY KEY (connection, direction)
    )""",
    # Saved-search presets (ADR 0136, BACKLOG #151): per-user; the `criteria` JSON is PHI-shaped and
    # AES-256-GCM-encrypted at rest (id-keyed cell-AAD, in _CIPHER_COLUMNS). Adding this DDL moves
    # _schema_hash() automatically — the ADR 0064 bump.
    """CREATE TABLE IF NOT EXISTS search_presets (
        id         TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        name       TEXT NOT NULL,
        criteria   TEXT,
        created_at DOUBLE PRECISION NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL,
        last_used_at DOUBLE PRECISION
    )""",
    # BACKLOG #1909: a 0.3.2 table keys presets on the owner's USERNAME in a column named `owner`. Map
    # each value to the id of the account that existed at the preset's last save, drop every other
    # row, then rename; the rename carries the unique index. The SQLite
    # _migrate_preset_owner gives the reasons. plpgsql plans each statement on first execution, so the
    # branch that names `owner` never fails on a table without it. In _SCHEMA, so it runs under
    # provision-schema (ADR 0192) and `auto` alike, and adding it moved _schema_hash(): an
    # already-opened 0.3.2 DB runs the batch again.
    "DO $$ BEGIN IF EXISTS (SELECT 1 FROM information_schema.columns"
    " WHERE table_schema = current_schema() AND table_name = 'search_presets'"
    " AND column_name = 'owner') AND NOT EXISTS (SELECT 1 FROM information_schema.columns"
    " WHERE table_schema = current_schema() AND table_name = 'search_presets'"
    " AND column_name = 'owner_user_id') THEN"
    " DELETE FROM search_presets p WHERE NOT EXISTS (SELECT 1 FROM users u"
    " WHERE u.username = p.owner AND u.created_at <= p.updated_at);"
    " UPDATE search_presets p SET owner = u.id FROM users u"
    " WHERE u.username = p.owner AND u.created_at <= p.updated_at;"
    " ALTER TABLE search_presets RENAME COLUMN owner TO owner_user_id;"
    " END IF; END $$",
    # #306: last RECALL stamp (get_search_preset), so the retention window keys on last-USED and not
    # only last-edited. ADD COLUMN IF NOT EXISTS for a pre-existing (from #151) search_presets table; a
    # no-op on a fresh DB (the CREATE above has it). Nullable with NO default: NULL on every existing
    # row is CORRECT (they were never recall-stamped) and the purge's COALESCE falls those rows back to
    # `updated_at`, so their window is byte-identical to pre-#306. Lives in _SCHEMA (hash-gated, ADR
    # 0064) so it runs once per schema version rather than taking ACCESS EXCLUSIVE on every open, and
    # so adding it moves _schema_hash() automatically — the ADR 0064 bump.
    "ALTER TABLE search_presets ADD COLUMN IF NOT EXISTS last_used_at DOUBLE PRECISION",
    # UNIQUE(owner, name) covers the owner-scoped list + the upsert; get/delete use the id PK (no
    # separate owner index needed — ADR 0136, review follow-up).
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_search_presets_owner_name ON search_presets(owner_user_id, name)",
    # Secret-rotation watch state (ASVS 13.3.4, BACKLOG #282) — mirrors the SQLite `secret_rotation_meta`
    # table (store/store.py). One row per tracked secret CLASS. EVERY column is NON-SECRET: `fingerprint`
    # is the DEK's one-way key-id, or for any other class a store-cipher cell sealing a keyed MAC under
    # a random per-row key (BACKLOG #3472, ADR 0213) — never the value; the dates are the tracked-since
    # age floor + the auto-detected last-rotation stamp. Adding this DDL moves
    # _schema_hash() automatically — the ADR 0064 bump — so the table is created at open on Postgres too,
    # engaging the engine's `isinstance(store, SecretRotationMetaStore)` reconcile on this backend.
    """CREATE TABLE IF NOT EXISTS secret_rotation_meta (
        secret_key    TEXT PRIMARY KEY,
        fingerprint   TEXT NOT NULL,
        tracked_since TEXT NOT NULL,
        last_rotated  TEXT NOT NULL
    )""",
    # Track B Step 6: the cluster-wide CONFIG-RELOAD version token. A single-row table (id always 1)
    # holding a monotonically-increasing config_version: an operator reload on one node bumps it, and
    # every other node's config-convergence loop sees the higher version and reloads its OWN (identically
    # deployed) config dir to converge. The DbCoordinator owns it (read/cache/bump); it lands in
    # db_schema via the pool's search_path like every other table. CREATE TABLE IF NOT EXISTS is safe on
    # a fresh OR existing DB; the gated ADD COLUMNs below migrate an existing one. config_digest is
    # the initiating node's digest of what it applied, and config_digest_version the version it was
    # stored with, both written by the same bump as the version, so a follower reads them as one
    # pair (vault BACKLOG #3109; stamped_config_digest in pipeline/cluster.py). NULL is unknown.
    """CREATE TABLE IF NOT EXISTS cluster_config (
        id              INTEGER PRIMARY KEY,
        config_version  BIGINT NOT NULL,
        config_digest   TEXT,
        config_digest_version BIGINT,
        updated_at      DOUBLE PRECISION NOT NULL
    )""",
    # Track B Step 6b: the per-namespace transform-STATE version token (mirrors reference_version's role
    # for reference sets). A clustered node's transform_handoff bumps a namespace's version in the SAME
    # txn as its state writes; every other node's state-convergence loop sees the higher version and
    # read-throughs that whole namespace's rows from the shared state table into its OWN _state_cache. So
    # a sibling's transform-state write reaches every node without each node re-reading the state table.
    # Single-node never bumps (the gate is off), so this table stays empty and behaviour is byte-identical.
    # CREATE TABLE IF NOT EXISTS is safe on a fresh OR existing DB (no ALTER/migration) and lands in
    # db_schema via the pool's search_path like every other table.
    """CREATE TABLE IF NOT EXISTS state_version (
        namespace  TEXT PRIMARY KEY,
        version    BIGINT NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL
    )""",
]


def _gated_add_column(table: str, column: str, decl: str) -> str:
    """An in-place ``ADD COLUMN`` that takes NO lock when the column is already there.

    ``ALTER TABLE ... ADD COLUMN IF NOT EXISTS`` takes an ACCESS EXCLUSIVE lock even when it does
    nothing, and inside the schema batch that lock is held until the batch commits, after the FIFO
    index rebuild. On ``leader_lease`` that would stall a live leader's renew into a self-fence. So the
    catalog is read first, as ``_migrate_lease_columns`` does for the same reason. Literals only: the
    three arguments are constants of this module, never input."""
    return (
        "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM information_schema.columns"
        f" WHERE table_schema = current_schema() AND table_name = '{table}'"
        f" AND column_name = '{column}') THEN"
        f" ALTER TABLE {table} ADD COLUMN {column} {decl}; END IF; END $$"
    )


#: The cluster coordinator's own tables (``nodes`` + ``leader_lease``), stated ONCE here and run from
#: two places: the store's ``_SCHEMA`` batch below, and ``DbCoordinator._ensure_nodes_table`` under
#: ``auto``. BACKLOG #305 moved them into the batch because under ``[store].schema_management =
#: external`` the runtime role runs no DDL at all, so a clustered node could not start unless
#: ``provision-schema`` had created them. The gated ``ADD COLUMN`` statements are the in-place
#: migrations for a pre-existing table; each is a lock-free no-op on a fresh one.
CLUSTER_SCHEMA: tuple[str, ...] = (
    "CREATE TABLE IF NOT EXISTS nodes ("
    " node_id    TEXT PRIMARY KEY,"
    " host       TEXT,"
    " pid        INTEGER,"
    " started_at DOUBLE PRECISION,"
    " last_seen  DOUBLE PRECISION,"
    " status     TEXT,"
    " is_leader  BOOLEAN NOT NULL DEFAULT FALSE,"  # Step 7: derived-leader observability
    # ADR 0096 leader-preference config, mirrored per-node for the /cluster/nodes API.
    " acquire_delay_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,"
    " promotable BOOLEAN NOT NULL DEFAULT TRUE"
    ")",
    _gated_add_column("nodes", "is_leader", "BOOLEAN NOT NULL DEFAULT FALSE"),
    _gated_add_column("nodes", "acquire_delay_seconds", "DOUBLE PRECISION NOT NULL DEFAULT 0"),
    _gated_add_column("nodes", "promotable", "BOOLEAN NOT NULL DEFAULT TRUE"),
    # The self-fencing leadership lease (Workstream A2): one row per cluster, keyed by the
    # schema-namespaced lease_key, holding the current leader and its DB-clock expiry.
    "CREATE TABLE IF NOT EXISTS leader_lease ("
    " lease_key        TEXT PRIMARY KEY,"
    " owner            TEXT,"
    " lease_expires_at DOUBLE PRECISION NOT NULL,"
    " leader_epoch     BIGINT NOT NULL DEFAULT 0"  # H1: monotonic fencing token
    ")",
    # H1: DEFAULT 0 backfills a pre-existing row, so the first fresh acquire bumps it to 1.
    _gated_add_column("leader_lease", "leader_epoch", "BIGINT NOT NULL DEFAULT 0"),
)
_SCHEMA.extend(CLUSTER_SCHEMA)
# Vault BACKLOG #3109: the initiator's digest beside the shared config version, for a cluster_config
# created before the column. An existing row gets NULL, which reads as an unknown digest.
_SCHEMA.append(_gated_add_column("cluster_config", "config_digest", "TEXT"))
_SCHEMA.append(_gated_add_column("cluster_config", "config_digest_version", "BIGINT"))
# BACKLOG #2143: the IdP auth_time an oidc session's step-up is compared with, for a sessions table
# created before the column. In _SCHEMA rather than _migrate_lease_columns, so it moves the schema
# hash itself and its catalog read is scoped to current_schema(). Pre-existing rows get NULL, which
# the IdP step-up refuses as step_up_idp_auth_time_missing.
_SCHEMA.append(_gated_add_column("sessions", "idp_auth_time", "DOUBLE PRECISION"))
# BACKLOG #2592: the account epoch a session was minted under, its integrity seal, and the account's
# own epoch, for tables created before the columns. Gated and in _SCHEMA, as idp_auth_time above.
# An existing session gets epoch 0 and an empty seal, which a keyed store refuses.
_SCHEMA.append(_gated_add_column("sessions", "user_epoch", "INTEGER NOT NULL DEFAULT 0"))
_SCHEMA.append(_gated_add_column("sessions", "seal", "TEXT NOT NULL DEFAULT ''"))
_SCHEMA.append(_gated_add_column("users", "session_epoch", "INTEGER NOT NULL DEFAULT 0"))
# BACKLOG #5091: the global epoch a session was minted under, for a table created before the
# column. An existing session gets 0, which its seal never covered, so a keyed store refuses it.
_SCHEMA.append(_gated_add_column("sessions", "global_epoch", "INTEGER NOT NULL DEFAULT 0"))
# BACKLOG #2592: the passkey digest and the account's integrity seal. An existing account gets an
# empty seal, which a keyed store refuses like a wrong one; store.py's report_unsealed_users says why
# nothing seals it here.
_SCHEMA.append(_gated_add_column("users", "cred_digest", "TEXT NOT NULL DEFAULT ''"))
_SCHEMA.append(_gated_add_column("users", "authz_seal", "TEXT NOT NULL DEFAULT ''"))
# ADR 0207: the enrolment code's digest, expiry and issuer, for a users table created before them.
# NULL on an existing row is "no code outstanding", and a NULL column stays out of the user seal
# (store.py's USER_SEAL_WHEN_SET), so the add re-seals nobody. In _SCHEMA, so no _MIGRATION_REV bump.
_SCHEMA.append(_gated_add_column("users", "enrolment_code_digest", "TEXT"))
_SCHEMA.append(_gated_add_column("users", "enrolment_code_expires_at", "DOUBLE PRECISION"))
_SCHEMA.append(_gated_add_column("users", "enrolment_code_issuer", "TEXT"))
# BACKLOG #2592: a role's integrity seal. An existing custom role gets an empty seal and grants nothing
# until an administrator saves it again; store.py's report_unsealed_role_records says why.
_SCHEMA.append(_gated_add_column("roles", "seal", "TEXT NOT NULL DEFAULT ''"))
# BACKLOG #2592: an approval request's integrity seal. An existing row gets an empty seal, which a
# keyed store refuses; store.py's report_unsealed_approvals says why.
_SCHEMA.append(_gated_add_column("pending_approvals", "seal", "TEXT NOT NULL DEFAULT ''"))
# Vault BACKLOG #2615: the plain origin pair for a pre-existing messages table. Gated, because a bare
# ADD COLUMN IF NOT EXISTS would hold ACCESS EXCLUSIVE on the hottest table through the batch even when
# the column is there. In _SCHEMA, so adding it moves _schema_hash() and needs no _MIGRATION_REV bump.
# NULL on an existing row means the origin was not recorded.
_SCHEMA.append(_gated_add_column("messages", "origin", "TEXT"))
_SCHEMA.append(_gated_add_column("messages", "origin_actor", "TEXT"))
# ADR 0197 Amendment A, wave 2: whether a passkey was registered as a discoverable credential, for a
# webauthn_credentials table created before the column. FALSE on an existing row is the closed
# direction: such a passkey is no way past the sign-in lock. In _SCHEMA, so no _MIGRATION_REV bump.
_SCHEMA.append(
    _gated_add_column("webauthn_credentials", "discoverable", "BOOLEAN NOT NULL DEFAULT FALSE")
)

# Bump when _migrate_lease_columns (the open-path migration code OUTSIDE _SCHEMA) changes behavior:
# unlike _SCHEMA edits — which change _schema_hash automatically — the migration function's Python
# body is invisible to the content hash, so this constant is its stand-in in the hash input.
# 2 (BACKLOG #1245): the users.password_claimed_at ADD + its one-time backfill live in
# _migrate_lease_columns, so that body changed behavior and the contract above requires the bump —
# the bump is the ONLY thing tying the changed migration body to the hash input. It is NOT what
# moves the hash for THIS change: the same change also adds the column to the users CREATE TABLE in
# _SCHEMA above, and _schema_hash() hashes "\n".join(_SCHEMA), so the hash moves either way here.
# Leaning on that coincidence is the trap the contract exists to close — a later edit confined to
# _migrate_lease_columns would move nothing, and an already-open DB would take the schema_meta fast
# path straight past it.
# 3 (BACKLOG #1139): the users.notify_email ADD + its one-time seed land in the same function, for the
# same reason and with the same caveat — the users CREATE TABLE in _SCHEMA moved too, so the hash would
# shift without this bump, and relying on that is the trap the paragraph above names.
# 4 (BACKLOG #1927): the users.channel_scope_source ADD lands in the same function. Same contract, same
# caveat: the CREATE TABLE moved as well, and the bump is what ties the migration body to the hash.
# 5 (ADR 0197, BACKLOG #1131): the four lockout columns (lock_cycles and the three second_step_*
# columns) are ADDed in the same function. Same contract, same caveat.
# 6 (ADR 0197 Amendment A, BACKLOG #1131): the users.password_generated ADD lands in the same
# function. Same contract, same caveat.
# 7 (BACKLOG #1726): the same function builds ix_messages_received. Same contract. This bump is the
# only thing that moves the hash for it, since _SCHEMA is unchanged.
# 8 (BACKLOG #1720): the same function's catalog reads are scoped to current_schema(), and the open
# now checks the live schema before it writes the marker. _SCHEMA is unchanged, so this bump is the
# only thing that sends a store marked by an earlier build through both once.
# 9 (BACKLOG #1720): the same function builds ux_users_federated_subject, moved out of _SCHEMA. The
# _SCHEMA edit moves the hash too; the bump is what the contract above ties the body to.
# 10 (vault BACKLOG #4607 step 6): the same function ADDs queue.worker_deaths. The queue CREATE
# TABLE moved too; the bump is what ties the migration body to the hash.
_MIGRATION_REV = 10

# BACKLOG #1726: for the tracking view's newest-first page and its received_at filter. SQLite's plan
# is pinned by a test; this backend's plan has not been measured. Built in _migrate_lease_columns with
# timeout=inf, for the reason its FIFO covering-index comment gives: an existing store's first build
# scans the whole table.
_RECEIVED_INDEX_DDL = "CREATE INDEX IF NOT EXISTS ix_messages_received ON messages(received_at, id)"

# The other indexes _migrate_lease_columns builds, as constants so the live-schema check below reads
# the same text the migration runs (BACKLOG #1720). Its comments there say why each is built there and
# not in _SCHEMA.
_BODY_REF_INDEX_DDL = "CREATE INDEX IF NOT EXISTS ix_queue_body_ref ON queue(body_ref)"
_LEASE_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS ix_queue_lease ON queue(lease_expires_at) WHERE status='inflight'"
)
_FIFO_IN_SEQ_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS ix_queue_fifo_in_seq ON queue(stage, channel_id, status, seq)"
)
_FIFO_OUT_SEQ_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS ix_queue_fifo_out_seq"
    " ON queue(stage, destination_name, status, seq)"
)
# The pre-ADR-0060 FIFO index names the migration drops once their seq-trailing successors exist.
# Constants for the same reason as the builds above: the check reads what the migration runs, so a
# name dropped here is not expected (BACKLOG #5062).
_FIFO_IN_DROP_DDL = "DROP INDEX IF EXISTS ix_queue_fifo_in"
_FIFO_OUT_DROP_DDL = "DROP INDEX IF EXISTS ix_queue_fifo_out"
# BACKLOG #1256: the atomicity the CHECK-THEN-ACT guard in auth/service.py cannot give itself -- its
# read and its write are separate awaits, so two concurrent FIRST logins for one subject can both
# observe "no holder" and both bind. Same shape as ux_webauthn_label (ADR 0068 4). PARTIAL so
# unfederated rows coexist; Postgres treats NULLs as distinct, so the WHERE states intent here and is
# REQUIRED on SQL Server, where NULLs compare equal. Built after the migration ADDs its two columns
# (BACKLOG #1720): in _SCHEMA it ran first, and on a users table that predates them, a 0.3.2 one, the
# build failed with the driver's undefined-column error before the live-schema check could name the
# store's real differences. SQLite builds it in its _migrate for the same reason.
_FEDERATED_SUBJECT_INDEX_DDL = (
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_users_federated_subject"
    " ON users(oidc_issuer, oidc_subject)"
    " WHERE oidc_issuer IS NOT NULL AND oidc_subject IS NOT NULL"
)
#: What the live-schema check expects: the batch, then every index the migration builds or drops, in
#: the order it runs them. The migration's columns are in the batch's CREATE TABLE statements
#: already, so it adds none here; a test holds each ADD's type and nullability to that CREATE TABLE.
_MIGRATION_INDEX_DDL: Final = (
    _BODY_REF_INDEX_DDL,
    _LEASE_INDEX_DDL,
    _FIFO_IN_SEQ_INDEX_DDL,
    _FIFO_OUT_SEQ_INDEX_DDL,
    _FIFO_IN_DROP_DDL,
    _FIFO_OUT_DROP_DDL,
    _RECEIVED_INDEX_DDL,
    _FEDERATED_SUBJECT_INDEX_DDL,
)

# The live shape, read on the schema transaction's own connection after the batch (BACKLOG #1720).
# Each name is resolved the way the batch's unqualified DDL resolved it: a table through the search
# path, and an index in the namespace of the table it is declared on, which is where CREATE INDEX IF
# NOT EXISTS looked for it. The relkind is read too, so a name held by another kind of relation is
# named as such. Every name travels as a bound array, never spliced. Each column's type is read as
# format_type() prints it, with its NOT NULL and whether the server numbers it, an identity or a
# SERIAL's nextval() default (BACKLOG #5085). Every row carries current_schema(), the schema the
# batch's unqualified DDL resolved into, for the refusal to name.
_LIVE_COLUMNS_SQL = (
    "SELECT t.name AS tbl, c.relkind::text AS kind, a.attname::text AS col,"
    " pg_catalog.format_type(a.atttypid, a.atttypmod) AS type, a.attnotnull AS notnull,"
    " (a.attidentity <> '' OR pg_catalog.pg_get_expr(d.adbin, d.adrelid) LIKE 'nextval(%')"
    " AS numbered, pg_catalog.current_schema()::text AS schema_name"
    " FROM pg_catalog.unnest($1::text[]) AS t(name)"
    " LEFT JOIN pg_catalog.pg_class c ON c.oid = pg_catalog.to_regclass(t.name)"
    " LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0"
    " AND NOT a.attisdropped AND c.relkind IN ('r', 'p')"
    " LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum"
)
# indnkeyatts leaves out INCLUDE columns; bit 0 of indoption is DESC and bit 1 NULLS FIRST.
# pg_get_indexdef with a column number prints that key column alone, its name or the expression, and
# none of its options, so a collation other than the column's, an operator class that is not its
# type's default, and a NULLS order other than the direction's default are added after it (BACKLOG
# #5062). The DDL reader refuses all three, so a live key carrying one compares unequal. A collation
# is added only after a column (indkey nonzero): an expression's own collation lives in indexprs,
# which SQL cannot read, so one is not compared rather than printed for an expression whose natural
# collation it is. Each vector is zero-based, so key k is at k - 1. The two name arrays are zipped with
# ROWS FROM and one unnest each: the parser rewrites a multi-argument unnest in FROM into that form
# only when the name is unqualified, so pg_catalog.unnest($1, $2) finds no such function.
_LIVE_INDEXES_SQL = (
    "SELECT q.name AS idx, c.relkind::text AS kind, t.relname::text AS tbl,"
    " i.indisunique AS uniq, (i.indpred IS NOT NULL) AS partial,"
    " (i.indisvalid AND i.indisready) AS usable, am.amname::text AS method,"
    " ARRAY(SELECT pg_catalog.pg_get_indexdef(i.indexrelid, k, true)"
    "   || COALESCE((SELECT ' COLLATE ' || pg_catalog.quote_ident(co.collname::text)"
    "     FROM pg_catalog.pg_collation co WHERE co.oid = i.indcollation[k - 1]"
    "     AND i.indkey[k - 1] <> 0"
    "     AND co.oid IS DISTINCT FROM (SELECT ka.attcollation FROM pg_catalog.pg_attribute ka"
    "       WHERE ka.attrelid = i.indrelid AND ka.attnum = i.indkey[k - 1])), '')"
    "   || COALESCE((SELECT ' ' || oc.opcname::text FROM pg_catalog.pg_opclass oc"
    "     WHERE oc.oid = i.indclass[k - 1] AND NOT oc.opcdefault), '')"
    "   || CASE WHEN (i.indoption[k - 1]::int & 1) = 1 THEN ' DESC' ELSE '' END"
    "   || CASE (i.indoption[k - 1]::int & 3) WHEN 2 THEN ' NULLS FIRST'"
    "     WHEN 1 THEN ' NULLS LAST' ELSE '' END"
    "   FROM pg_catalog.generate_series(1, i.indnkeyatts::int) AS k ORDER BY k) AS cols"
    " FROM ROWS FROM (pg_catalog.unnest($1::text[]), pg_catalog.unnest($2::text[]))"
    " AS q(name, tbl)"
    " LEFT JOIN pg_catalog.pg_class c ON c.relname = q.name AND c.relnamespace ="
    "   (SELECT w.relnamespace FROM pg_catalog.pg_class w"
    "    WHERE w.oid = pg_catalog.to_regclass(q.tbl))"
    " LEFT JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid"
    " LEFT JOIN pg_catalog.pg_class t ON t.oid = i.indrelid"
    " LEFT JOIN pg_catalog.pg_am am ON am.oid = c.relam"
)
_RELKINDS: Final = MappingProxyType(
    {
        "r": "table",
        "p": "partitioned table",
        "i": "index",
        "I": "partitioned index",
        "v": "view",
        "m": "materialized view",
        "S": "sequence",
        "c": "composite type",
        "f": "foreign table",
        "t": "TOAST table",
    }
)


def _relkind_label(kind: str | None, wanted: tuple[str, ...], label: str) -> str | None:
    """``label`` for a relkind in ``wanted``, the relkind's own name otherwise, and ``None`` where
    no relation holds the name."""
    if kind is None:
        return None
    return label if kind in wanted else _RELKINDS.get(kind, f"relation of kind {kind!r}")


#: A search_path element that names one schema: an unquoted simple name, or a quoted one.
_SIMPLE_SCHEMA_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
_QUOTED_SCHEMA_NAME = re.compile(r'"((?:[^"]|"")+)"')


def _search_path_schemas(path: str, role: str) -> list[str] | None:
    """The schemas a ``search_path`` setting names, read as Postgres reads them: ``$user`` as
    ``role``, an unquoted simple name folded to lower case, a quoted one as written. ``None`` for
    any other element, such as a hyphenated or dotted name or a quoted name a comma split, so a
    caller reads a path it cannot parse as "cannot show" (PR 2804 fifteenth hold)."""
    schemas: list[str] = []
    for element in path.split(","):
        # Postgres skips ASCII whitespace alone (PR 2804 sixteenth hold); any other space stays in
        # the element, so it fails the name patterns and reads as "cannot show". A vertical tab,
        # which PostgreSQL 16 and later also skip, reads as "cannot show" too: closed, not open.
        item = element.strip(" \t\n\r\f")
        if not item:
            continue
        if item in ("$user", '"$user"'):
            schemas.append(role)
            continue
        quoted = _QUOTED_SCHEMA_NAME.fullmatch(item)
        if quoted is not None:
            schemas.append(quoted.group(1).replace('""', '"'))
            continue
        if _SIMPLE_SCHEMA_NAME.fullmatch(item) is None:
            return None
        schemas.append(item.lower())
    return schemas


def _declared_schema() -> ServerSchemaShape:
    """What the live-schema check expects: the batch, then every index the migration builds or drops,
    with each column's type and nullability as PostgreSQL's catalog spells them."""
    return declared_schema((*_SCHEMA, *_MIGRATION_INDEX_DDL), "postgres")


def _schema_hash() -> str:
    """Content hash of the shipped DDL batch + the migration revision. The ``schema_meta`` marker
    stores it; a match at open means this exact batch (and migration pass) already ran, so both —
    and the schema advisory lock — are skipped (ADR 0064). Any edit to ``_SCHEMA`` changes the hash
    automatically; a change to ``_migrate_lease_columns`` must bump ``_MIGRATION_REV``, and a change
    to what the live-schema check refuses bumps the one ``SCHEMA_CHECK_REV`` both backends hash."""
    payload = (
        "\n".join(_SCHEMA)
        + f"\nmigration_rev={_MIGRATION_REV}"
        + f"\nschema_check_rev={server_schema_verify.SCHEMA_CHECK_REV}"
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def _delete_count(status: object) -> int:
    """The affected-row count from an asyncpg command tag (``'DELETE 5'`` → ``5``); ``0`` for anything
    unexpected. Used by :meth:`PostgresStore.prune_processed_files` to total the two prune deletes."""
    try:
        return int(str(status).split()[-1])
    except (ValueError, IndexError):
        return 0


def _pg_session_cap_keep_sql(split_mfa_pending: bool) -> str:
    """The Postgres cap's kept-row clauses, one ``NOT IN`` per group of store.py's
    ``_session_cap_groups``. Every group reuses ``$1`` to ``$4``, so a split adds no parameters."""
    return "".join(
        " AND token_hash NOT IN ("
        "  SELECT token_hash FROM sessions WHERE user_id=$2 AND revoked_at IS NULL"
        "  AND created_at <= $1 AND last_used_at <= $1 AND expires_at >= $1"
        "  AND $1 - last_used_at <= $4"
        f"  AND COALESCE(mfa_verified_at, created_at) <= $1{group}"
        f"  ORDER BY {_SESSION_CAP_ORDER_SQL} LIMIT $3"
        ")"
        for group in _session_cap_groups(split_mfa_pending)
    )


# BACKLOG #2592: store.py's _SESSION_INSERT and _SESSION_RESEAL respelled for `$n`. Each binds the
# parameters store.py's session_insert_params / session_reseal_params build, in the same order.
_PG_SESSION_INSERT: Final = (
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_used_at,"
    " revoked_at, client, reauth_at, mfa_verified_at, auth_mechanism, idp_auth_time,"
    " user_epoch, global_epoch, seal)"
    " VALUES ($1,$2,$3,$4,$5,NULL,$6,$7,$8,$9,$10,$11,$12,$13)"
)
_PG_SESSION_RESEAL: Final = (
    "UPDATE sessions SET token_hash=$1, user_id=$2, created_at=$3, expires_at=$4, revoked_at=$5,"
    " client=$6, reauth_at=$7, mfa_verified_at=$8, auth_mechanism=$9, idp_auth_time=$10,"
    " user_epoch=$11, global_epoch=$12, seal=$13 WHERE token_hash=$14 AND seal=$15"
)
# Vault BACKLOG #3028: store.py's three session lineage statements respelled for `$n`, stamping and
# measuring `retired_at` on this server's clock, `_PG_EPOCH_NOW` (vault BACKLOG #4276). store.py says
# which method runs each, and that no other statement names the table.
_PG_SESSION_LINEAGE_INSERT: Final = (
    "INSERT INTO session_lineage (retired_hash, successor_hash, retired_at)"
    f" VALUES ($1,$2,{_PG_EPOCH_NOW})"
)
_PG_SESSION_LINEAGE_SUCCESSOR: Final = (
    "SELECT successor_hash FROM session_lineage WHERE retired_hash=$1"
    f" AND retired_at >= {_PG_EPOCH_NOW} - $2::double precision"
)
_PG_SESSION_LINEAGE_PURGE: Final = (
    f"DELETE FROM session_lineage WHERE retired_at < {_PG_EPOCH_NOW} - $1::double precision"
)
#: The whole-account session sweep: revoke and blank the seal (BACKLOG #2592). Each caller raises
#: the account's session epoch in the same transaction.
_PG_REVOKE_USER_SESSIONS_SQL: Final = (
    "UPDATE sessions SET revoked_at=$1, seal='' WHERE user_id=$2 AND revoked_at IS NULL"
)
#: The rows ``revoke_user_sessions`` ends, counted (BACKLOG #3393): the sweep's clause and its
#: ``except_token_hash`` clause, renumbered from ``$1``. Keep the two in step.
_PG_COUNT_USER_SESSIONS_SQL: Final = (
    "SELECT COUNT(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL"
    " AND ($2::text IS NULL OR token_hash != $2)"
)
#: Every account's sweep at once, but for an optional kept session, for ``revoke_all_sessions``
#: (BACKLOG #2614).
_PG_REVOKE_ALL_SESSIONS_SQL: Final = (
    "UPDATE sessions SET revoked_at=$1, seal='' WHERE revoked_at IS NULL"
    " AND ($2::text IS NULL OR token_hash != $2)"
)
#: The `$n` twin of store.py's ``_END_DECLINED_KEPT_SESSION_SQL`` (follow-up to BACKLOG #4975):
#: the per-account sweep narrowed to one token.
_PG_END_DECLINED_KEPT_SESSION_SQL: Final = _PG_REVOKE_USER_SESSIONS_SQL + " AND token_hash=$3"
#: Whether the account holds at least one passkey.
_PG_WEBAUTHN_ANY_FOR_USER: Final = "SELECT 1 FROM webauthn_credentials WHERE user_id=$1 LIMIT 1"

# The `$n` twins of store.py's sealed user-record statements (BACKLOG #2592), used only by
# `create_user`, `_write_user` and the passkey writer; store.py states the contract.
_PG_USER_INSERT: Final = (
    "INSERT INTO users (id, username, auth_provider, display_name, email, notify_email, disabled,"
    " created_at, updated_at, last_login_at, password_hash, password_changed_at,"
    " must_change_password, failed_attempts, locked_until, channel_scope, totp_secret,"
    " totp_enabled, totp_enrolled_at, totp_recovery_codes, last_totp_step, oidc_issuer,"
    " oidc_subject, directory_object_id, password_claimed_at, channel_scope_source, lock_cycles,"
    " second_step_failed_attempts, second_step_locked_until, second_step_lock_cycles,"
    " password_generated, session_epoch, cred_digest, enrolment_code_digest,"
    " enrolment_code_expires_at, enrolment_code_issuer, authz_seal)"
    " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,"
    "$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37)"
)
_PG_USER_RESEAL: Final = (
    "UPDATE users SET username=$1, auth_provider=$2, display_name=$3, email=$4, notify_email=$5,"
    " disabled=$6, created_at=$7, updated_at=$8, last_login_at=$9, password_hash=$10,"
    " password_changed_at=$11, must_change_password=$12, failed_attempts=$13, locked_until=$14,"
    " channel_scope=$15, totp_secret=$16, totp_enabled=$17, totp_enrolled_at=$18,"
    " totp_recovery_codes=$19, last_totp_step=$20, oidc_issuer=$21, oidc_subject=$22,"
    " directory_object_id=$23, password_claimed_at=$24, channel_scope_source=$25,"
    " lock_cycles=$26, second_step_failed_attempts=$27, second_step_locked_until=$28,"
    " second_step_lock_cycles=$29, password_generated=$30, session_epoch=$31, cred_digest=$32,"
    " enrolment_code_digest=$33, enrolment_code_expires_at=$34, enrolment_code_issuer=$35,"
    " authz_seal=$36 WHERE id=$37 AND authz_seal=$38"
)
_PG_USER_ROLE_INSERT: Final = (
    "INSERT INTO user_roles (user_id, role_id, assigned_at, assigned_by) VALUES ($1,$2,$3,$4)"
)
_PG_WEBAUTHN_REHASH: Final = "UPDATE webauthn_credentials SET credential_id_hash=$1 WHERE user_id=$2 AND credential_id_hash=$3"
_PG_WEBAUTHN_INSERT: Final = (
    "INSERT INTO webauthn_credentials (credential_id_hash, credential_id, user_id,"
    " rp_id, public_key, sign_count, transports, device_type, backed_up, label,"
    " aaguid, created_at, last_used_at, discoverable)"
    " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)"
)
# The `$n` twins of store.py's approval statements (BACKLOG #2592); store.py states the contract.
# The writes are used only by `_write_approval`.
_PG_APPROVAL_SELECT: Final = (
    "SELECT id, operation, params, requester, requester_user_id, requested_at, status,"
    " approver, decided_at, expires_at, claim_owner, seal FROM pending_approvals"
)
_PG_APPROVAL_INSERT: Final = (
    "INSERT INTO pending_approvals (id, operation, params, requester, requester_user_id,"
    " requested_at, status, approver, decided_at, expires_at, claim_owner, seal)"
    " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)"
)
_PG_APPROVAL_UPDATE: Final = (
    "UPDATE pending_approvals SET status = $1, approver = $2, decided_at = $3, claim_owner = $4,"
    " seal = $5 WHERE id = $6 AND status = $7 AND seal = $8"
)
#: The ``$n`` twin of store.py's ``_SQLITE_APPROVAL_TOMBSTONE`` (BACKLOG #3638), which states the
#: contract. Used only by `_tombstone_approval`.
_PG_APPROVAL_TOMBSTONE: Final = (
    "UPDATE pending_approvals SET status = 'rejected', approver = $1, decided_at = $2, seal = $3"
    " WHERE id = $4 AND status = 'pending' AND seal = $5"
)
#: The ``$n`` twin of store.py's ``_SQLITE_APPROVAL_TOMBSTONE_RESEAL`` (BACKLOG #3638), which
#: states the contract. Used only by `_reseal_tombstone`.
_PG_APPROVAL_TOMBSTONE_RESEAL: Final = (
    "UPDATE pending_approvals SET seal = $1 WHERE id = $2 AND status = 'rejected' AND seal = $3"
)
# The `$n` twins of store.py's role write and AD map statements (BACKLOG #2592); store.py states
# the contract. The role write is used only by `_write_role`.
_PG_ROLE_UPSERT: Final = (
    "INSERT INTO roles (id, display_name, description, builtin, permissions, seal)"
    " VALUES ($1,$2,$3,$4,$5,$6)"
    " ON CONFLICT (id) DO UPDATE SET display_name=excluded.display_name,"
    " description=excluded.description, builtin=excluded.builtin,"
    " permissions=excluded.permissions, seal=excluded.seal"
)
_PG_AD_MAP_SQL: Final[Mapping[str, AdMapSql]] = MappingProxyType(
    {
        AD_ROLE_MAP: AdMapSql(
            read=(
                "SELECT 'seal' AS k, seal AS a, NULL::text AS b, TRUE AS live"
                " FROM authority_set_seal WHERE name=$1"
                " UNION ALL"
                " SELECT 'pair' AS k, m.ad_group AS a, m.role_id AS b, r.id IS NOT NULL AS live"
                " FROM ad_group_role_map m LEFT JOIN roles r ON r.id = m.role_id"
            ),
            pairs="SELECT ad_group, role_id FROM ad_group_role_map",
            clear="DELETE FROM ad_group_role_map",
            insert="INSERT INTO ad_group_role_map (ad_group, role_id) VALUES ($1,$2)",
        ),
        AD_SCOPE_MAP: AdMapSql(
            read=(
                "SELECT 'seal' AS k, seal AS a, NULL::text AS b, TRUE AS live"
                " FROM authority_set_seal WHERE name=$1"
                " UNION ALL"
                " SELECT 'pair' AS k, ad_group AS a, channel AS b, TRUE AS live"
                " FROM ad_group_scope_map"
            ),
            pairs="SELECT ad_group, channel FROM ad_group_scope_map",
            clear="DELETE FROM ad_group_scope_map",
            insert="INSERT INTO ad_group_scope_map (ad_group, channel) VALUES ($1,$2)",
        ),
    }
)


def _build_ssl(settings: StoreSettings, *, posture: HopPosture | None = None) -> ssl.SSLContext:
    """Build the asyncpg ``ssl`` arg from the store settings, mirroring the SQL Server backend's
    refuse-weakened-TLS logic (ASVS 12.3.2).

    A weakened posture (``trust_server_certificate=true`` or ``encrypt=false``) is MITM-able, and the
    store login would cross it, so it is **refused** whatever ``posture`` says, even with
    ``MEFOR_ALLOW_INSECURE_TLS`` set on an instance at ``[security].enforcement = warn`` (owner
    ruling 2026-11-14, vault BACKLOG #3533 item 2). The SQL
    Server twin is ``store.sqlserver.connection_string``. Otherwise this returns the verifying
    SSLContext the engine builds, against the pinned CA or the system trust store, for
    ``asyncpg.create_pool``.

    ``posture`` (threaded from ``open_store``) is read only by the revocation guard below; ``None``
    reads the ambient posture (vault BACKLOG #2354)."""
    if posture is None:
        posture = current_hop_posture()
    if settings.trust_server_certificate or not settings.encrypt:
        raise StoreTlsRefused(
            "Postgres TLS is weakened (trust_server_certificate=true or encrypt=false), which is "
            "MITM-able, and the store login would cross it. Use a trusted server certificate, or "
            "name its CA with [store].ssl_root_cert. Nothing permits a weakened store hop, not "
            f"even {INSECURE_TLS_ESCAPE_ENV}=1 on an instance at [security].enforcement = warn."
        )
    # #201 (ADR 0078 amendment): the engine->store hop below VERIFIES the peer cert (a pinned CA or the
    # system trust store) but asyncpg rides stdlib ssl, which does NO OCSP/CRL revocation — a
    # revoked-but-unexpired store cert would still be accepted. Refuse an off-loopback production-PHI
    # verifying store hop unless revocation is really checked on it. Byte-identical when the posture is
    # unstamped / non-prod / loopback / CRL-checked; composes with (never loosens) the weakened-TLS
    # refusal above, which fires first.
    ctx = _verifying_context_at_open(settings)
    # The guard runs LAST and takes the FINISHED context, which is the whole point of `context=`: an
    # ssl_crl_file that really loaded sets VERIFY_CRL_CHECK_LEAF on the context, and the guard reads
    # that flag rather than the setting. The pool builds a fresh context per connection through the
    # same builder (`_per_connection_ssl_connect`). With ssl_crl_file set it either sets the flag or
    # raises; unset, it leaves the flag clear. Either way the verdict reached here holds for every
    # connection the pool opens.
    _refuse_store_revocation(host=settings.server, posture=posture, context=ctx)
    return ctx


def _verifying_context_at_open(settings: StoreSettings) -> ssl.SSLContext:
    """:func:`_verifying_context`, with its ``ValueError`` typed as :class:`StoreTlsRefused`
    (BACKLOG #5000), for :func:`_build_ssl` at the open only. The pool's per-connection rebuild
    calls the builder directly, so a refusal there is not typed.

    The builder refuses the hop's own TLS settings with a ``ValueError``, at least for the pin
    file, the CRL file and its dates, and the suites; typed, such a refusal is could not start
    rather than the CLI floor's exit 1. Not an ``OSError`` that is also a ``ValueError``, such as a
    CRL staging copy that failed: that is a fault of the host, not a verdict on the settings, and is
    raised as a :class:`_TlsHostFault`, which has both bases. Nor an ``OSError`` alone, such as a
    CRL file the engine may not read, which this does not catch (a pin file it may not read arrives
    as a ``ValueError`` naming the setting, and is typed).

    **A codec error is neither quoted nor chained**, as
    :func:`~messagefoundry.store.base.build_store_cipher` does not chain one (BACKLOG #2532,
    #3471): its text names a byte of what it decoded. A ``ValueError`` that is one, holds one, or
    has one on its chain, or whose chain cannot be read whole, is refused with a fixed text naming
    the settings and which of the two it is, raised outside the handler (BACKLOG #4882). Not its
    ``codec_safe_str`` rendering: the CRL judge re-raises a codec error as a ``ValueError`` whose
    own text already quotes the byte, which that rendering prints whole. It names no class, as
    :func:`~messagefoundry.store.base._codec_safe_refusal`'s fallback names none (the third hold
    on engine PR 2818). Every other ``ValueError`` is refused with a fixed text naming the
    settings and what they must hold (the seventh hold).

    NO ``ValueError`` IS PASSED THROUGH (the eighth hold). Every refusal of one here is a new
    exception, raised outside the handler ``from None``, with a fixed text chosen by the builder's
    error's class as read with ``type``: a hop refusal as an ``InsecureHopRefused``, a
    ``StoreTlsRefused`` kept as one with the settings text, and a host fault that is also a
    ``ValueError`` as :class:`_TlsHostFault`. Nothing is read from the error and no chain is kept,
    so its text, the ``ssl`` or ``cryptography`` library's included, is not printed from here. At
    least an error of the builder's that is not a ``ValueError``, such as a plain ``OSError`` or an
    ``ssl.SSLError``, is not caught here and leaves as it is."""
    try:
        try:
            return _verifying_context(settings)
        except ValueError as exc:
            kind = type(exc)
            judged = not issubclass(kind, (InsecureHopRefused, OSError))
            reading = _codec_chain_reading(exc) if judged else None
        # Built outside the handler, so nothing raised here has the builder's error as its
        # context; chosen by the class alone, read with ``type``, so nothing is read from the error.
        # A ``StoreTlsRefused`` is a refusal of the settings, not of the posture.
        refusal: ValueError
        if issubclass(kind, StoreTlsRefused):
            refusal = StoreTlsRefused(_TLS_REFUSED)
        elif issubclass(kind, InsecureHopRefused):
            refusal = InsecureHopRefused(_TLS_HOP_REFUSED)
        elif issubclass(kind, OSError):
            refusal = _TlsHostFault(_TLS_HOST_FAULT)
        elif reading is None:
            refusal = StoreTlsRefused(_TLS_REFUSED)
        else:
            refusal = StoreTlsRefused(f"{_TLS_UNBUILT}: an error {reading}, not quoted")
        raise refusal from None
    finally:
        # In ``finally``, so a line held for a judgement that an interrupt escaped is still written
        # here, not by a later, unrelated refusal on this thread.
        _flush_unjudged()


class _TlsHostFault(OSError, ValueError):
    """A fault of the host while :func:`_verifying_context` built the context, such as a CRL
    staging copy that failed, raised in place of the builder's own with a fixed text (the eighth
    hold on engine PR 2818). Both bases, as the builder's ``_CrlStagingFailed`` has, so a caller
    catching either still catches it."""


#: What every :class:`StoreTlsRefused` from :func:`_verifying_context_at_open`'s handler opens with.
_TLS_UNBUILT = (
    "the PostgreSQL store's TLS context could not be built from [store].ssl_root_cert, "
    "[store].ssl_crl_file or the system trust store"
)

#: The text of a hop refusal the builder raised, replaced at the open (the eighth hold). The
#: builder takes no posture, so this names the settings it reads, not a posture lever.
_TLS_HOP_REFUSED = (
    f"{_TLS_UNBUILT}: the store hop was refused by the engine's TLS checks on those settings; the "
    "refusal's own text is not shown"
)

#: The text of a host fault the builder raised, replaced at the open (the eighth hold).
_TLS_HOST_FAULT = (
    f"{_TLS_UNBUILT}: the host could not stage or read a file those settings name; the error's "
    "own text is not shown"
)

#: The refusal of every other ``ValueError`` the builder raises at the open (the seventh hold).
_TLS_REFUSED = (
    f"{_TLS_UNBUILT}: the pin file must hold a readable CA certificate, the CRL file readable CRLs "
    "in effect from a CA the hop already trusts, and the hop's suites must narrow to the approved "
    "list; the error's own text is not shown"
)


def _verifying_context(settings: StoreSettings) -> ssl.SSLContext:
    """Build the VERIFYING store context: the pinned CA if one is set, else the system trust store.

    The one builder for both verifying branches. :func:`_build_ssl` calls it once at pool open, to run
    the refusals against a real context. The pool's ``connect`` hook calls it again for EVERY new
    connection (BACKLOG #300), so each handshake reads the trust store and the CRL file as they are
    then, which is what asyncpg's own ``ssl=True`` did for the system trust store.

    With ``[store].ssl_crl_file`` set, it loads that CRL and sets ``VERIFY_CRL_CHECK_LEAF``
    (``harden_crl_check``), or raises. Unset, it leaves that flag clear, so the
    context checks no revocation and the store's revocation guard credits it nothing
    (:func:`_refuse_store_revocation`)."""
    if settings.ssl_root_cert:
        # Pin a private / self-signed CA WITHOUT touching the OS trust store: verify the server cert
        # (+ hostname) against this PEM bundle. create_default_context() already sets CERT_REQUIRED +
        # check_hostname=True, so this stays a fully-verifying posture (a bad path raises at connect).
        try:
            ctx = ssl.create_default_context(cafile=settings.ssl_root_cert)
        except OSError as exc:
            # A missing file raises a bare FileNotFoundError with no path. Name the setting, since the
            # pool re-reads this file on every new connection and it can vanish after the load check.
            # A ValueError: `_build_ssl` types it at the open (#5000); a pool connect leaves it be.
            raise ValueError(
                f"[store].ssl_root_cert ({settings.ssl_root_cert!r}) could not be read: {exc}"
            ) from exc
        connector = "Postgres store (pinned CA)"
    else:
        # The DEFAULT path, closed under BACKLOG #300. It used to return `True`, which left asyncpg to
        # build the context, so the engine had nothing to narrow and nowhere to load a CRL. For
        # `ssl=True`, asyncpg 0.32.0 (connect_utils.py:820-824) calls create_default_context() with
        # no arguments, as this does, so CERT_REQUIRED, check_hostname and the system trust store are
        # the same. It then also sets ALPN to `postgresql` where the ssl module has ALPN (:822-823).
        # This context sets no ALPN, and asyncpg adds none to a context passed in, so the two differ
        # there as well as in the suites and the CRL the lines below change.
        #
        # asyncpg 0.32.0 labels a passed SSLContext `sslmode=require` and `True` `verify-full`
        # (:824-826); 0.31.0 labelled a passed context `disable`. The label is read against `allow`
        # and `prefer` (the retry pair, the advisory flag and the cancel path), where both labels
        # mean one attempt with no plaintext fallback. It is also read by the direct-TLS gate at
        # :830, which refuses direct TLS below `require`: both labels pass it, so with direct TLS
        # selected (PGSSLNEGOTIATION=direct, since the engine passes no direct_tls) the handshake is
        # direct, and this context carries no ALPN into it.
        ctx = ssl.create_default_context()
        connector = "Postgres store (system trust)"
    narrow_to_approved_suites(ctx)  # approved AEAD default (BACKLOG #300)
    harden_cipher_suites(ctx, connector=connector)
    if settings.ssl_crl_file is not None:
        # BACKLOG #299: revocation checking against the DB server's certificate. Loads AFTER the CA,
        # so harden_crl_check's "the CRL really landed" assertion answers for the final trust store.
        # No held-copy record: every pool connection rebuilds this context from the file (#300), so
        # the file is what the next handshake reads, and an open connection keeping its spent context
        # alive must not read to the expiry monitor as a hop holding a stale copy (#299).
        harden_crl_check(
            ctx, settings.ssl_crl_file, setting="[store].ssl_crl_file", record_held_copy=False
        )
    return ctx


def _per_connection_ssl_connect(
    settings: StoreSettings, asyncpg_module: Any
) -> Callable[..., Awaitable[Any]]:
    """The asyncpg pool ``connect`` hook that gives each new connection a FRESH verifying context.

    Why a hook and not one context per pool (BACKLOG #300): asyncpg re-parses its connect arguments for
    every new pool connection, so ``ssl=True`` called ``ssl.create_default_context()`` on each connect
    and read the OS trust store each time. One engine context built at pool open would freeze that
    store until restart: a root removed from the OS store would stay trusted, and a newly imported one
    would go unseen. Building the context here, per connection, keeps the freshness ``ssl=True`` had,
    and extends it to the pinned CA file and ``[store].ssl_crl_file``, which are re-read too.

    A CRL file that has gone missing or passed its ``nextUpdate`` by then raises here, naming the
    setting. The store-open refusal applies the same rule; this one fires on the next connection.

    The build runs on :data:`_TLS_BUILD_EXECUTOR`, off the event loop, because it reads files and, on
    Windows, walks the system certificate store. It is bounded by ``connect_timeout``, since it runs
    before asyncpg's own connect timeout starts. ``asyncpg_module.connect`` is looked up per call,
    which keeps a test's stand-in module usable without a ``connect``."""
    # At least 1: the load refuses 0, which asyncpg would read as a deadline already past (BACKLOG
    # #5769), so there is no "no bound" spelling to map to None.
    timeout = settings.connect_timeout
    files = [
        name
        for name, value in (
            ("[store].ssl_root_cert", settings.ssl_root_cert),
            ("[store].ssl_crl_file", settings.ssl_crl_file),
        )
        if value
    ]
    suspect = " and ".join(files) if files else "the OS certificate store"

    async def connect(*args: Any, **kwargs: Any) -> Any:
        build = asyncio.get_running_loop().run_in_executor(
            _TLS_BUILD_EXECUTOR, _verifying_context, settings
        )
        try:
            async with asyncio.timeout(timeout) as budget:
                kwargs["ssl"] = await build
        except TimeoutError as exc:
            if not budget.expired():
                raise  # the build itself raised it (a file read timing out), so keep its own text
            # ConnectionError and not TimeoutError: the pool borrow reports any TimeoutError as pool
            # exhaustion (store/base.py acquire_pooled), which would hide this cause and remedy.
            raise ConnectionError(
                f"building the Postgres store TLS context took longer than [store].connect_timeout "
                f"({timeout} s); check that {suspect} can be read from this host"
            ) from exc
        return await asyncpg_module.connect(*args, **kwargs)

    return connect


#: The store's own executor for building per-connection TLS contexts (BACKLOG #300). Not the loop's
#: default executor: router and transform work runs there, and a hung Handler holds a worker, so this
#: build must not add to its load or wait on it. asyncpg's hostname lookup at connect still runs
#: there, which this does not change. Two workers, so a CA or CRL path that hangs on
#: read (a dead network share) strands at most two threads; later builds queue here and time out
#: under ``connect_timeout`` rather than taking threads from anything else. A stranded thread still
#: holds interpreter exit until its read returns, which the OS bounds and this code cannot.
_TLS_BUILD_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="mefor-store-tls")


#: The store hop's OWN ways across, replacing the connection-shaped default that names `[tls].crl_file`
#: and a per-connection flag -- neither of which can reach a hop that is not a connection.
#: Since BACKLOG #300 `[store].ssl_crl_file` loads on both verifying branches, the pinned CA and the
#: system trust store, so it is named alone. It used to be named WITH `ssl_root_cert`, because the
#: default path had no engine-side context for a CRL to load into. Loopback is the other way across.
_STORE_WAYS_ACROSS = (
    "Set [store].ssl_crl_file so the engine checks a CRL on this hop, or "
    "put the database on the loopback interface (or a local revocation-checking proxy)."
)


def _refuse_store_revocation(
    *, host: str | None, posture: HopPosture | None, context: ssl.SSLContext | None = None
) -> None:
    """Refuse a VERIFYING engine->store TLS hop that does no certificate revocation checking (#201).

    Delegates to :class:`~messagefoundry.config.tls_policy.RevocationHopGuard` rather than re-deciding
    beside it -- the store is opened outside the connectors' ``active_hop_posture`` construction gate,
    so it threads the ``posture`` derived by ``open_store`` through ``capture(posture=...)``, the
    position the syslog forwarder and the OIDC IdP legs are also in. ``None`` (a direct test /
    embedding that derives no posture) falls through to the ambient ``current_hop_posture``, which is
    unstamped at every ``open_store`` call site -- the store is opened from the API lifespan and the
    CLI, never inside ``build_check_registry``'s scope -- so it stays the shipped no-op. Raises
    :class:`~messagefoundry.config.tls_policy.InsecureHopRefused` -- a ``ValueError`` subclass, so it
    still surfaces at store open exactly like the weakened-TLS refusal it sits beside -- on a
    production-PHI verifying store hop off-loopback; WARNs on a non-production one; allows loopback and
    a hop whose own context really checks a CRL.

    **This used to hand the blanket ``MEFOR_TLS_REVOCATION_ATTESTED`` env to the PER-CONNECTION
    ``attested`` slot, which defeated the BACKLOG #299 clamp on this hop.** That slot sits ABOVE the
    enforcing REFUSE arm, so one process-wide env var crossed the engine-to-store hop on an enforcing
    posture -- the exact unreviewable shape the clamp removes. ``capture`` reads the env itself into
    the separate ``blanket_attested`` field, which ranks BELOW that refusal, so routing it through the
    guard is what closes it. A non-enforcing posture still crosses on the env, byte-identical to before.

    ``attested=False`` deliberately, and it is NOT an oversight to be fixed by adding a flag.
    ``StoreSettings`` carries no per-store revocation attestation, and inventing one here would
    re-create the clamp's problem at one remove: the value of a per-connection attestation is that a
    reviewer can check one named hop against that hop's PKI, and a claim the operator can set without
    naming what was reviewed is the blanket env wearing a different key.

    ``context`` is a real :class:`ssl.SSLContext`, so ``capture`` reads it through
    :func:`~messagefoundry.config.tls_policy.crl_no_credit`, the rule
    :func:`~messagefoundry.config.tls_policy.crl_credited` answers yes or no, off an object rather than off the
    presence of a setting. ``_build_ssl``
    supplies it on both verifying branches. It is built at pool open and not handshaken on: the pool
    builds each connection's context afresh (:func:`_per_connection_ssl_connect`). Both come from
    :func:`_verifying_context` with the same settings. With ``[store].ssl_crl_file`` set, that
    builder either sets ``VERIFY_CRL_CHECK_LEAF`` or raises; unset, it leaves that flag clear, so
    the guard credits none. Either way this verdict holds for every connection. Before BACKLOG #300 the default branch
    returned ``True`` and passed ``None`` here, because asyncpg built that context and a CRL had
    nowhere to load."""
    RevocationHopGuard.capture(
        # An empty server is legal here (docs/CONFIGURATION.md, the `server` row), but the guard
        # cannot place it, so it judges the hop off-box (BACKLOG #5512). The stand-in names the
        # setting.
        host=host or "(no [store].server)",
        cell="[store] Postgres TLS (verified TLS, no revocation check)",
        description=(
            "carries the PHI message store over verified TLS but performs no certificate revocation "
            "checking (asyncpg rides stdlib ssl -- no OCSP/CRL)"
        ),
        attested=False,
        context=context,
        posture=posture,
        ways_across=_STORE_WAYS_ACROSS,
        connection=None,  # the message store, not a connection
    ).enforce_construction()


def row_security_hides_rows(
    *,
    enabled: object,
    forced: object,
    owned: object,
    superuser: object,
    bypass: object,
) -> bool:
    """Whether PostgreSQL row-level security may hide some of a table's rows from the reading
    role (BACKLOG #1719 item 35). ``enabled`` and ``forced`` are the table's ``relrowsecurity`` and
    ``relforcerowsecurity``; ``owned`` whether the role owns it; ``superuser`` and ``bypass`` its
    ``rolsuper`` and ``rolbypassrls``.

    Row security is off for a table that has not enabled it. Where it is on, a superuser and a role
    with BYPASSRLS read every row, and so does the owner unless the table forces row security on
    its owner too. Only ``True`` or ``False`` counts as a reading: any other value, a NULL from the
    catalog read among them, is a doubt, and a doubt answers ``True``, so a table is never read as
    covered on a flag nobody read."""

    if enabled is False:
        return False
    if enabled is not True:
        return True
    if superuser is True or bypass is True:
        return False  # either alone exempts, whatever the other reads
    if superuser is not False or bypass is not False:
        return True
    return not (owned is True and forced is False)


async def _share_account_row_pg(conn: Any, user_id: str) -> None:
    """Hold the account's ``users`` row ``FOR SHARE`` to the commit, before a write of a row keyed
    to it (BACKLOG #5671). ``_delete_user_rows`` holds the row ``FOR NO KEY UPDATE`` before it
    deletes those rows, and that conflicts with ``FOR SHARE``, so such a write waits for a delete in
    progress, or the delete waits for it. Without it a sign-in address insert took only the
    foreign key's ``FOR KEY SHARE``, which the delete's lock admits, so one committed between the
    delete's address DELETE and its users DELETE failed the delete on the key; a preset, which has
    no key, was left with no owner. Shared, as ``create_session``'s unguarded read is, so parallel
    sign-ins of one account do not wait on each other; nothing that takes it writes the account
    row, so no two holders can each wait to convert it."""
    await conn.execute("SELECT 1 FROM users WHERE id=$1 FOR SHARE", user_id)


class PostgresStore(ServerCipherWalk):
    """PostgreSQL-backed durable queue (the :class:`Store` protocol). Open with :meth:`open`."""

    #: The last claim stamp this instance wrote (BACKLOG #5723 design M1); the next claim moves past
    #: it. A float, so the class default is never shared mutable state.
    _last_claim_stamp: float = 0.0

    #: Keys published to ``_state_cache`` while a :meth:`purge_state` pass runs, from its start to its
    #: post-release eviction, one set per pass in flight (BACKLOG #5734). Empty, so free, otherwise.
    #: A tuple, so the class default is never shared mutable state. A converge publish is not noted:
    #: a converge pass publishes rows it may have read before the DELETE, so it is not evidence that
    #: the row survived. :meth:`purge_state` says which publishes are.
    _state_purge_watches: tuple[set[tuple[str, str]], ...] = ()

    def _note_state_published(self, ck: tuple[str, str]) -> None:
        """Record that ``ck`` was just published to the state cache, for any purge pass in
        flight."""
        for touched in self._state_purge_watches:
            touched.add(ck)

    def _publish_state_cache(self, applied: Sequence[tuple[tuple[str, str], Any]]) -> None:
        """Publish committed transform-state writes to the read-through cache, after the commit."""
        for ck, cv in applied:
            self._state_cache[ck] = cv
            self._note_state_published(ck)

    # Postgres implements the full staged ingress pipeline (enqueue_ingress/route_handoff/
    # transform_handoff), so the engine starts the staged runner on this backend.
    supports_ingest_stage = True

    # Postgres implements request/response capture (ADR 0013: the `response` table +
    # complete_with_response), with the same single-transaction atomicity as SQLite.
    supports_response_capture = True

    # The per-namespace state_version bump makes converge_state_cache a real read-through of another
    # process's transform-state writes (Track B Step 6b), so the engine runs the convergence loop over
    # this backend in a cluster AND across engine shards on one node (BACKLOG #5984).
    converges_transform_state = True

    # Pass-through (PT) re-ingress (the `pt_deliveries` branch of transform_handoff, ADR 0013
    # generalized) is implemented at full SQLite parity: the atomic PT-child + parent-marker branch runs
    # inside transform_handoff's transaction (see _insert_passthrough_child_pg / _insert_passthrough_
    # marker_pg). A graph with a PT inbound is therefore accepted at engine startup on this backend.
    supports_pt_reingress = True

    # ADR 0071 B5: the synchronous fused-handoff twins are a SQL-Server-only lever. asyncpg is loop-
    # native and loop-bound — its statements never marshal through call_soon_threadsafe/_write_to_self,
    # so there is no store-call crossing to fuse and no synchronous asyncpg entry can exist. Kept False
    # by construction; the async path stays.
    supports_fused_sync_handoff = False

    # #149 / ADR 0105 Phase 4: the streaming-attachment substrate is now implemented on Postgres at
    # byte-for-byte behavioral parity with the SQLite reference (content-addressed sha256 ref, per-chunk
    # mfenc seal, dedup, refcount + GC-at-0, two-object ingress commit, retention decref/dead-row split,
    # key-rotation re-seal). Go-live parity met across all three backends.
    supports_streaming_attachments = True

    # ADR 0006 reference sets are PORTED here, not stubbed: `write_reference_snapshot` writes the
    # `reference` / `reference_version` tables (created in the schema alongside the queue) under the same
    # build-new-then-atomic-flip contract as SQLite, and `converge_reference_cache` implements the real
    # multi-node follower read-through. A graph declaring a Reference(...) is therefore accepted here.
    supports_reference_sets = True
    # BACKLOG #1780: set by open(read_only=True), which then writes nothing at open. A class
    # default so a store built without __init__ (the protocol-level tests do) reads False.
    _read_only: bool = False
    backend = StoreBackend.POSTGRES
    # Vault BACKLOG #5635: reencrypt_to_active's side result; frozen, so the shared default is safe.
    _reseal_outcome: ResealOutcome = ResealOutcome()
    # What each re-seal pass of the last reencrypt_to_active refused (vault BACKLOG #5635).
    _refused_by_pass: Mapping[str, int] | None = None

    #: Every (table, column) the store cipher covers — raw bodies plus the PHI-bearing nullable text
    #: columns (error/last_error/detail), and summary/metadata (MRN + patient name) added in EF-3.
    #: Used by the on-open migration and rotate-key (mirrors MessageStore._CIPHER_COLUMNS).
    # Cipher-covered columns keyed by a single `id` — they ride the generic id-keyed migration/rotation
    # loops binding cell_aad(table, column, id) (ASVS 11.3.3, ADR 0019). message_events/connection_event/
    # alert_instance are cipher-covered too, but their `id` is BIGSERIAL (unknown at INSERT; alert_instance
    # also upserts), so they bind to insert-time-known natural columns instead and ride their own composite
    # passes — see _encrypt_existing_rows / reencrypt_to_active (mirrors MessageStore._CIPHER_COLUMNS).
    _CIPHER_COLUMNS = (
        ("messages", "raw"),
        # NB: `queue.payload` binds the row's routing fields, not its id alone (BACKLOG #2593), so it
        # has its own pass in _encrypt_existing_rows / reencrypt_to_active.
        ("messages", "error"),
        ("queue", "last_error"),
        ("messages", "summary"),  # EF-3: ingest-derived MRN/name — PHI, not just metadata
        ("messages", "metadata"),  # EF-3: code/operator-attached values
        ("users", "totp_secret"),  # MFA secret (WP-14) — id-keyed, rides the migration + rotation
        ("search_presets", "criteria"),  # saved-search preset (ADR 0136) — id-keyed, PHI-shaped
        # NB: the `response` table (ADR 0013) is cipher-covered (body, detail) but has a COMPOSITE PK,
        # so it rides the composite helpers below, not this id-keyed list (like state/reference).
        # The `shared_body` table (store-once-deliver-many) is cipher-covered (`body`, hash-keyed) on the
        # SQLite backend; on Postgres it is schema-only this increment (body_ref stays NULL → the table is
        # always empty). It is hash-keyed, so it rides no id-keyed loop; reencrypt_to_active rotates it
        # on its own pass anyway, since the payload read opens it (BACKLOG #5611).
    )

    def __init__(
        self,
        pool: Any,
        settings: StoreSettings,
        *,
        cipher: Cipher | None = None,
        audit_mac_key: bytes | None = None,
        audit_mac_fn: AuditMacFn | None = None,
        message_events: str = "all",
    ) -> None:
        self._pool = pool
        self._settings = settings
        self._cipher: Cipher = cipher or IdentityCipher()
        # BACKLOG #2592: the row sealer, fixed for the handle's life; None on a keyless store.
        self._row_sealer: AnyRowSealer | None = row_sealer_for_cipher(self._cipher)
        self._seal_pager = SealPager()
        # A1 live cost counters (QueueStore protocol / `/stats` uniformity). Exposed at 0 on this backend:
        # counting is fully wired on SQLite + SQL Server, whose explicit ``conn.commit()`` / body-insert
        # sites funnel through single helpers; Postgres commits implicitly via ``async with
        # conn.transaction()`` blocks scattered across the module, so live wiring is a separate pass. The
        # ``/stats`` consumer reads these with ``getattr(store, name, 0)``, so 0 here degrades gracefully.
        self.committed_txns = 0
        self.body_copies = 0
        # #190 audit-chain HMAC key (HKDF-derived; None, with no MAC provider, is the keyless mode).
        self._audit_mac_key = audit_mac_key
        # ADR 0138: an isolated-module MAC provider (Vault/OpenBao Transit ``generate_hmac``) keying the
        # audit chain WITHOUT an in-heap key — set only in `vault_transit` mode (from Cipher.audit_mac_fn),
        # where audit_mac_key() is None BY DESIGN. Before this was threaded here, a vault_transit +
        # server-DB deployment ran its audit chain fully UNKEYED under the posture meant to be the most
        # isolated one (ASVS 13.3.3).
        self._audit_mac_fn = audit_mac_fn
        # Whether the chain opens with a genesis row, so is keyed; and whether a keyed handle found
        # keyless rows instead (BACKLOG #1905). Both read from the chain by `load_audit_chain`.
        self._audit_chain_keyed = False
        self._audit_chain_unkeyed = False
        # BACKLOG #1904 (ADR 0193): the audit keyring (active AND retired) and the CURRENT range --
        # see the SQLite twin and `settle_audit_ranges`. `_audit_range_from` is a sequence number.
        self._audit_mac_keys: dict[str, bytes] = build_audit_mac_keys(cipher, audit_mac_key)
        self._audit_range_key_id: str | None = None
        self._audit_range_from: int | None = None
        self._audit_range_keys: list[str] = []
        self._audit_ranges_trusted = True
        # #63 message_events verbosity gate ("all"/"errors"/"off"); floor always retained.
        self._message_events = message_events
        self.path = f"{settings.server}/{settings.database}"  # descriptor for db_status
        # B11 connection-scale observability: a perf_counter-measured histogram of how long each
        # pooled-connection acquire() WAITS — the PRIMARY pool-wait wall signal (it grows monotonically
        # with worker contention once the pool saturates, where occupancy can't). Read-only/additive,
        # surfaced via pool_status() → the server-only /status `pool` field; default-empty (all zeros)
        # when nothing has contended, so it is byte-identical-when-unused.
        self._acquire_wait = AcquireWaitHistogram()
        # Track B Step 2: the identity stamped on a row's lease when THIS instance claims it (host:pid
        # + a short random suffix so two stores in one process still differ). reclaim_expired_leases /
        # recover_inflight_on_promotion use it to recover only OTHER (prior-leader) instances' rows and
        # never steal a live node's own in-flight row.
        self._owner = f"{socket.gethostname()}:{os.getpid()}:{uuid4().hex[:8]}"
        # Read-through caches (loaded at open; updated only after the owning txn commits) — mirror the
        # SQLite store's _state_cache / _reference_cache so a Handler's synchronous state_get(...) /
        # reference("name").get(key) resolves. Both hold values SEALED (BACKLOG #1174): see
        # messagefoundry.store.sealed_cache.
        self._state_cache: MutableMapping[tuple[str, str], Any] = new_state_cache()
        self._reference_cache: dict[str, MutableMapping[str, Any]] = {}
        # The active reference VERSION currently reflected in _reference_cache, per set (Track B Step 6).
        # converge_reference_cache() compares the shared store's authoritative active version against
        # this to decide which sets a FOLLOWER must re-load (read-through), so a leader-materialized
        # snapshot reaches every node without each node re-reading the external source. Populated at
        # open (_load_reference_cache) and on every write_reference_snapshot.
        self._reference_versions: dict[str, str] = {}
        # Per-namespace version this node's _state_cache reflects (Track B Step 6b). converge_state_cache()
        # compares the shared store's authoritative state_version against this to decide which namespaces a
        # FOLLOWER must re-read (read-through), mirroring _reference_versions for reference sets. Seeded at
        # open (_load_state_cache) and advanced on every gated transform_handoff/purge_state bump.
        self._state_versions: dict[str, int] = {}
        # Gates the in-txn state-version bump. The engine flips it on (enable_state_convergence) only where
        # another process shares the store (a cluster, or engine shards), BEFORE workers start; a lone
        # process never turns it on, so no state_version rows are ever written and the backend stays
        # byte-identical.
        self._cluster_state_convergence: bool = False
        # H1 fencing token: the leader epoch this node currently holds + the leader_lease row to validate
        # it against, both pushed by the engine on promotion via set_leader_epoch() (the store NEVER
        # imports the coordinator — ARCH-6). None OMITS BOTH GUARDS ENTIRELY — None means NO FENCE, not a
        # safe null token (ADR 0157 C4) — keeping every claim and every terminal resolve byte-identical to
        # pre-H1/pre-0157 on a single node.
        self._leader_epoch: int | None = None
        self._lease_key: str | None = None
        # ADR 0157 C3/D1 — TERMINAL resolves rejected by the H1 fence since store open. Additive and
        # monotone; read with getattr(store, "fenced_writes", 0) exactly like committed_txns above.
        self.fenced_writes = 0

    @classmethod
    async def open(
        cls,
        settings: StoreSettings,
        *,
        cipher: Cipher | None = None,
        audit_mac_key: bytes | None = None,
        audit_mac_fn: AuditMacFn | None = None,
        message_events: str = "all",
        posture: HopPosture | None = None,
        create: bool = True,
        read_only: bool = False,
    ) -> PostgresStore:
        """Open the store. ``create`` and ``read_only`` are :func:`~messagefoundry.store.base.open_store`'s
        (BACKLOG #1780). The defaults keep this primitive building, as the tests that call it expect."""
        cancels_before = cancels_at_entry()  # BACKLOG #5720: only this open's cancels
        pool = await cls._create_pool(settings, posture=posture, max_size=settings.pool_size)
        try:
            # Inside the try, so a constructor that raises does not leak the pool (BACKLOG #5720).
            store = cls(
                pool,
                settings,
                cipher=cipher,
                audit_mac_key=audit_mac_key,
                audit_mac_fn=audit_mac_fn,
                message_events=message_events,
            )
            store._read_only = read_only
            await store._ensure_schema(create=create, read_only=read_only)
            if not read_only:
                await check_open_store_pin(store)  # vault BACKLOG #3411: before any write
                await run_open_store_hook(store)  # BACKLOG #4936: after the pin, before any write
                # ADR 0196: bind this store's salt BEFORE the first checkpoint, so the block
                # reserved next and every value sealed after it land under this store's own data
                # sub-key. A read-only handle seals nothing; every stored value names its own salt.
                await bind_store_salt(store._cipher, store._ensure_store_salt)
                # ASVS 11.3.4: enable the PERSISTED per-key AES-GCM invocation bound and reserve the
                # first block BEFORE anything on this handle encrypts — the at-rest migration below
                # included, since on a store that is having a key enabled for the first time it is
                # itself a large burst. A no-op when the cipher carries no bound (keyless /
                # `vault_transit`). Strict, so the open reads THIS store's row rather than trusting a
                # figure another handle left in the cipher (BACKLOG #5608).
                await store.checkpoint_cipher_invocations(strict=True)
                # Runs at EVERY keyed open: seals legacy plaintext on still-unsealed surfaces (#1169).
                await store._encrypt_existing_rows()
            if store._row_sealer is not None:
                report_unsealed_users(await store.count_unsealed_users())
                report_unsealed_role_records(await store.count_unsealed_role_records())
                report_unsealed_approvals(await store.count_unsealed_approvals())
            # The audit chain's state, and on a fresh keyed store its genesis row (#2594). The
            # genesis append takes the audit advisory lock and needs INSERT and SELECT only.
            await load_audit_chain(store, read_only=read_only)
            if not read_only:
                # A read-only handle loads no cache, as on SQLite: each decrypts every cell (#1780).
                await (
                    store._load_state_cache()
                )  # populate the in-memory state read-through cache (ADR 0005)
                await (
                    store._load_reference_cache()
                )  # populate the reference-snapshot read cache (ADR 0006)
        except BaseException as exc:
            # Don't leak the pool if first-open initialization fails (M-6), a cancel included
            # (BACKLOG #5720). The cleanup settles nothing, as before: a failed open forfeits the
            # AES-GCM invocation block it reserved, and each forfeited block counts toward the
            # key's fail-closed invocation ceiling. A cleanup that fails is logged by class, so it
            # never replaces the open's own error (vault BACKLOG #3054).
            async def _release() -> None:
                try:
                    await pool.close()
                except Exception as cleanup:  # noqa: BLE001 — never mask the open's error
                    log.warning(
                        "closing the pool after a failed open also failed (%s)",
                        type(cleanup).__name__,
                    )

            def _force_release() -> None:
                # Synchronous: asyncpg's terminate() drops every connection without waiting. Read
                # here, not at the except, so a pool without it fails inside the logged release.
                pool.terminate()

            await cleanup_failed_open(
                exc,
                _release,
                _force_release,
                cancels_before=cancels_before,
            )
            raise
        return store

    @staticmethod
    async def _create_pool(
        settings: StoreSettings, *, posture: HopPosture | None, max_size: int
    ) -> Any:
        """The asyncpg pool :meth:`open` and :meth:`provision_schema` both connect through."""
        try:
            import asyncpg
        except ImportError as exc:  # pragma: no cover - exercised only without the extra
            raise RuntimeError(
                "Postgres backend requires the 'postgres' extra: "
                "pip install 'messagefoundry[postgres]'"
            ) from exc
        server_settings = {"application_name": settings.application_name}
        if settings.db_schema:
            # Resolve unqualified table names against the configured schema (it must already exist).
            server_settings["search_path"] = settings.db_schema
        # The refusals run here, once, at pool open. The `connect` hook then builds a fresh context
        # for every connection, so the context `ssl=` carries is never handshaken on (BACKLOG #300).
        # Every hop it opens verifies: a weakened one is refused with no escape (vault BACKLOG #3533).
        ssl_arg = _build_ssl(settings, posture=posture)
        return await asyncpg.create_pool(
            host=settings.server,
            port=settings.port,
            database=settings.database,
            user=settings.username,
            password=settings.password,
            ssl=ssl_arg,
            # `connect=` needs asyncpg 0.30+, which is why pyproject's floor is 0.30.
            connect=_per_connection_ssl_connect(settings, asyncpg),
            min_size=1,
            max_size=max(1, max_size),
            timeout=settings.connect_timeout,  # connection-acquire/connect timeout (seconds)
            # H-6: a real per-statement timeout (>0) so a hung statement actually times out, unlike
            # the SQL Server backend's inert per-connection attribute. 0 = no limit (asyncpg: None).
            command_timeout=(settings.command_timeout or None),
            server_settings=server_settings,
        )

    @classmethod
    async def provision_schema(
        cls, settings: StoreSettings, *, posture: HopPosture | None = None
    ) -> SchemaProvisionResult:
        """Apply the DDL batch as the CURRENT role — the body of ``messagefoundry store
        provision-schema`` (#305).

        A one-connection pool and the identity cipher: this reads no sealed cell, so it needs no
        store key.
        The batch keeps its advisory lock and marker double-check, so two provisioning runs cannot
        race, but a batch that has to run takes table locks and rebuilds indexes: run it with the
        engines stopped. The objects it creates are OWNED by this role, which is what lets the runtime
        role hold row grants only. The result names the schema they landed in."""
        async with cls._one_connection_store(settings, posture=posture) as store:
            applied = await store._ensure_schema(provisioning=True)
            row = await store._fetchone("SELECT current_schema() AS schema_name")
        return SchemaProvisionResult(
            applied=applied,
            schema=str(row["schema_name"]) if row and row["schema_name"] is not None else None,
        )

    @classmethod
    @asynccontextmanager
    async def _one_connection_store(
        cls, settings: StoreSettings, *, posture: HopPosture | None
    ) -> AsyncIterator[PostgresStore]:
        """A one-connection store with the identity cipher, closed on exit: what
        :meth:`provision_schema` and :meth:`probe_privileges` run on instead of :meth:`open`.

        On an error, a cancel included, the close runs through :func:`cleanup_failed_open`, so a
        cancel cannot cut it short and a close failure is logged by class rather than replacing
        the error (BACKLOG #5720). On a clean exit a close failure is raised, as before. Under an
        ``aclose()``, a ``GeneratorExit``, the graceful close runs first, as before, since an
        async generator may await there; only if it fails or a cancel interrupts it does the
        forced release run. A ``SystemExit`` or ``KeyboardInterrupt`` raised there propagates, as
        it did before."""
        cancels_before = cancels_at_entry()
        pool = await cls._create_pool(settings, posture=posture, max_size=1)
        store: PostgresStore | None = None
        try:
            store = cls(pool, settings)
            yield store
        except BaseException as exc:
            built = store

            async def _graceful() -> None:
                await (built.close() if built is not None else pool.close())

            if isinstance(exc, GeneratorExit):
                try:
                    await _graceful()
                except asyncio.CancelledError:
                    # A cancel during the close is raised, as main's unshielded close raised it,
                    # once what the close left is released.
                    try:
                        pool.terminate()
                    except Exception as forced:  # noqa: BLE001 — keep the cancel
                        log.warning(
                            "releasing a one-connection store without waiting also failed (%s)",
                            type(forced).__name__,
                        )
                    raise
                except Exception as cleanup:  # noqa: BLE001 — fall back, keep the exit
                    log.warning(
                        "closing a one-connection store at its close failed (%s); it is released "
                        "without waiting",
                        type(cleanup).__name__,
                    )
                    try:
                        pool.terminate()
                    except Exception as forced:  # noqa: BLE001 — keep the exit
                        log.warning(
                            "releasing a one-connection store without waiting also failed (%s)",
                            type(forced).__name__,
                        )
                raise

            async def _release() -> None:
                try:
                    await _graceful()
                except Exception as cleanup:  # noqa: BLE001 — never mask the error
                    log.warning(
                        "closing a one-connection store after an error also failed (%s)",
                        type(cleanup).__name__,
                    )

            await cleanup_failed_open(
                exc,
                _release,
                lambda: pool.terminate(),
                cancels_before=cancels_before,
                what="a one-connection store's cleanup",
            )
            raise
        await store.close()

    @classmethod
    async def schema_meta_anywhere(
        cls, settings: StoreSettings, *, posture: HopPosture | None = None
    ) -> bool | None:
        """Whether a schema this connection's search_path names holds a relation or type under
        a table or index name :func:`_declared_schema` declares (PR 2804 fourteenth to sixteenth holds), or ``None`` when
        that cannot be shown. The path is ``db_schema`` when it is set, else the role's own path, read
        by :func:`_search_path_schemas`; an element it cannot read as one schema name, or a path
        that names none, is ``None``. Names are bound as ``text[]`` and cast to ``name[]`` in SQL,
        which truncates as Postgres does, where a bound ``name`` too long is refused.
        Read from ``pg_catalog.pg_class``, which lists every relation to every role whatever its
        schema privileges, where ``to_regclass`` skips a schema the role has no USAGE on. A schema
        the path does not name, such as another install's ``db_schema``, is not asked. A missing
        row is ``None``. Reads only."""
        async with (
            cls._one_connection_store(settings, posture=posture) as store,
            store._timed_acquire() as conn,
        ):
            setting = await conn.fetchrow(
                "SELECT current_setting('search_path') AS path, current_user::text AS who"
            )
            if setting is None:
                return None
            schemas = _search_path_schemas(str(setting["path"]), str(setting["who"]))
            # An index shares the relation namespace, so its name collides as a table's does.
            declared = await asyncio.to_thread(_declared_schema)
            tables = sorted({*declared.columns, *declared.named_indexes})
            if not schemas or not tables:
                return None
            # Any relation or type under a store table's name, a view, sequence or enum
            # included: each breaks the create as a table does (PR 2804 sixteenth hold).
            row = await conn.fetchrow(
                "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class c"
                " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
                " WHERE n.nspname = ANY($1::text[]::name[])"
                " AND c.relname = ANY($2::text[]::name[]))"
                " OR EXISTS (SELECT 1 FROM pg_catalog.pg_type t"
                " JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace"
                " WHERE n.nspname = ANY($1::text[]::name[])"
                " AND t.typname = ANY($2::text[]::name[])) AS found",
                schemas,
                tables,
            )
        if row is None or row["found"] is None:
            return None
        return bool(row["found"])

    @classmethod
    def cipher_walk_probe(
        cls, settings: StoreSettings, *, posture: HopPosture | None
    ) -> AbstractAsyncContextManager[PostgresStore]:
        """The one-connection store, for ``base.open_cipher_walk_probe``, which says what
        it is for and what it never does (BACKLOG #1719 item 22)."""
        return cls._one_connection_store(settings, posture=posture)

    @classmethod
    async def probe_privileges(
        cls, settings: StoreSettings, *, posture: HopPosture | None = None
    ) -> StorePrivilegeReport:
        """Run :meth:`probe_principal_privileges` as the configured role, READ-ONLY — the store half
        of ``messagefoundry check-privileges`` (#305): no schema batch, no migration, no audit row."""
        report: StorePrivilegeReport | None = None
        try:
            async with cls._one_connection_store(settings, posture=posture) as store:
                report = await store.probe_principal_privileges()
        except Exception as exc:
            if report is None:
                raise
            # The read finished; only the close failed. Losing an OBSERVED over-grant to a teardown
            # error would turn exit 3 into exit 4 and hide the grant, so keep the report. Redacted, as
            # probe_failure redacts: driver text can echo connection parameters.
            log.warning(
                "check-privileges: could not close the probe connection: %s: %s",
                type(exc).__name__,
                redact_log_line(str(exc))[:300],
            )
        return report

    async def _ensure_schema(
        self, *, provisioning: bool = False, create: bool = True, read_only: bool = False
    ) -> bool:
        """Create the schema once, serialized across concurrent opens by a schema advisory lock so
        two processes can't race the DDL (the lock auto-releases at txn end) — or skip the whole
        batch when the ``schema_meta`` marker already records this exact batch (ADR 0064: re-running
        the guarded DDL + migrations under the exclusive lock on EVERY open made N concurrent opens
        convoy, WS-B Finding 2). Returns ``True`` iff the batch ran. Out-of-band drift (an operator
        hand-dropping an object) is no longer healed on every open — the remedy is
        ``DELETE FROM schema_meta``, which forces one full (idempotent) run.

        Under ``[store].schema_management = external`` (#305) an ordinary open stops after the fast-path
        read: a marker that does not record this batch raises :class:`SchemaNotProvisionedError` and no
        DDL runs. ``provisioning=True`` is the ``provision-schema`` caller, which applies the batch
        whatever the mode says.

        An open that does not build stops before the DDL in either mode (BACKLOG #1780). With
        ``create=False`` under ``auto``, a database with no ``schema_meta`` table raises
        :class:`StoreNotFoundError`, so a check pointed at the wrong database cannot fill it, and a
        store that is there is still upgraded. A ``read_only`` open raises the same error for a
        database with no store, and otherwise opens a stale marker as it is, with a WARNING, as the
        SQLite read-only open does."""
        expected = _schema_hash()
        external = (
            not provisioning
            and self._settings.resolved_schema_management() is SchemaManagement.EXTERNAL
        )
        async with self._timed_acquire() as conn:
            if external and not read_only:
                # BEFORE the marker read: that read needs SELECT on schema_meta, and without it the
                # operator would get a raw permission error naming one table instead of the full list.
                # Not on a read-only open (#1780): it demands the write grants an inspecting login
                # should not hold.
                await self._verify_runtime_grants(conn)
            # FAST PATH: two cheap reads, no lock, no transaction. A virgin/pre-marker DB probes as
            # not-current and falls through to the full run.
            if await self._schema_marker_current(conn, expected):
                log.debug("postgres: schema current (%s…) — DDL batch skipped", expected[:12])
                return False
            if not provisioning and (read_only or (not create and not external)):
                if not await self._schema_meta_present(conn):
                    raise StoreNotFoundError.server_schema(self.backend, self._settings.database)
                if read_only:
                    warn_stale_schema_read_only(log, self.backend, self._settings.database)
                    return False
            if external:
                exc = await self._not_provisioned(conn, expected)
                log.error("postgres: %s", exc)
                raise exc
            async with conn.transaction():
                # B10/ADR 0060: disable any SERVER-side statement_timeout for this schema txn so a large
                # first-upgrade FIFO index rebuild (in _migrate_lease_columns) isn't killed by a
                # role/database-configured statement_timeout → txn abort → startup crash-loop. This covers
                # only the server side; asyncpg ALSO imposes a client-side command_timeout, exempted
                # per-statement with timeout=inf on the long builds in _migrate_lease_columns. SET LOCAL
                # scopes to this txn and auto-reverts at commit.
                await conn.execute("SET LOCAL statement_timeout = 0")
                # The wait is bounded by [store].schema_lock_timeout, not command_timeout (BACKLOG
                # #1726), on both server backends. A peer engine shard or cluster node holding this
                # lock runs the same batch with its builds exempt from command_timeout, so bounding
                # the wait by command_timeout would fail this open at startup while the peer's
                # upgrade is still healthy. It stays bounded (ADR 0060 prefers a bounded wait that
                # fails transiently and recoverably): on expiry asyncpg cancels the wait, the
                # transaction rolls back with nothing applied, and the next open retries the
                # idempotent batch. The lock is transaction-scoped: it is released when the holder
                # commits or rolls back, or once the server sees the holder's session end, which
                # for a crashed host can take as long as TCP keepalive allows. A role- or
                # database-configured lock_timeout (or transaction_timeout) can still end it sooner.
                # Read before the lock and the batch, so DDL the live-schema check cannot read
                # fails here, with no peer queued behind it (BACKLOG #5062). Cached per process; the
                # first parse takes tens of milliseconds, so it runs off the event loop.
                await asyncio.to_thread(_declared_schema)
                log.info("postgres: waiting for the schema lock to apply the DDL batch")
                wait = self._settings.schema_lock_timeout
                lock = self._lock_key(_SCHEMA_LOCK)
                try:
                    await self._advisory_lock(conn, _LOCK_CLASS_SCHEMA, _SCHEMA_LOCK, timeout=wait)
                except TimeoutError as exc:
                    # asyncpg's client timeout carries no errno; an OS-level ETIMEDOUT (also a
                    # TimeoutError) is a network fault, not a lock wait, so it propagates as is.
                    if exc.errno is not None:
                        raise
                    raise SchemaLockTimeout(self.backend, lock, wait) from exc
                # Double-check under the lock: the peer this open queued behind may have just
                # applied this exact batch and committed its marker — then there is nothing to do.
                if await self._schema_marker_current(conn, expected):
                    log.debug("postgres: schema applied by a peer (%s…) — skipped", expected[:12])
                    return False
                # The HOLDER's own lock waits are bounded too (BACKLOG #1726). The builds run with
                # statement_timeout 0, so without this a CREATE INDEX or ALTER queued behind any open
                # transaction on its table waits forever while holding the schema lock, and its
                # queued SHARE-lock request also blocks every later write to that table. lock_timeout
                # bounds only each lock wait, never how long a build runs once it has its lock. Set
                # AFTER the advisory lock so that wait keeps its own client-side bound. It only
                # tightens: a stricter role- or database-configured lock_timeout is kept. Local to
                # this transaction, so it reverts at commit or rollback.
                await conn.execute(_DDL_LOCK_TIMEOUT_SQL, math.ceil(wait * 1000))
                try:
                    for statement in _SCHEMA:
                        await conn.execute(statement)
                    await self._migrate_lease_columns(conn)
                    # BACKLOG #1720: before the marker, never after it. Every guarded CREATE above
                    # skips a name that is already taken, whatever holds it, so only a read of the
                    # live catalog can say the batch built what the marker is about to record. A
                    # refusal rolls this transaction back, marker and batch together.
                    await self._verify_live_schema(conn)
                    await conn.execute(
                        "INSERT INTO schema_meta (id, schema_hash, applied_at) VALUES (1, $1, $2)"
                        " ON CONFLICT (id) DO UPDATE"
                        " SET schema_hash = EXCLUDED.schema_hash, applied_at = EXCLUDED.applied_at",
                        expected,
                        time.time(),
                    )
                except Exception as exc:
                    # 55P03 is lock_not_available (asyncpg's LockNotAvailableError), read off the
                    # error rather than by importing the lazy driver.
                    translated = None
                    if driver_sqlstate(exc) == _LOCK_NOT_AVAILABLE:
                        translated = SchemaDdlLockTimeout(self.backend, lock, wait)
                    # Raised inside the transaction, before its commit, so the batch rolls back
                    # and nothing was sealed under a minted key (PR 2804 hold 17).
                    failure = create_batch_failure(exc, translated)
                    if failure is exc:
                        raise
                    raise failure from failure.__cause__
        log.info("postgres: schema DDL batch applied (%s…)", expected[:12])
        return True

    async def _not_provisioned(self, conn: Any, expected: str) -> SchemaNotProvisionedError:
        """The external-mode refusal, with the one cause ``provision-schema`` cannot fix named (#305).

        ``to_regclass`` silently skips a ``search_path`` schema the role has no ``USAGE`` on, so a
        missing ``GRANT USAGE`` reads exactly like an absent marker. Re-running the provisioning command
        would then report "already current" and the refusal would repeat, so the grant is checked and
        named here. Reads only."""
        schema = self._settings.db_schema
        hint: str | None = None
        if schema:
            row = await conn.fetchrow(
                "SELECT pg_catalog.has_schema_privilege(current_user, n.oid, 'USAGE') AS usage"
                " FROM pg_catalog.pg_namespace n WHERE n.nspname = $1",
                schema,
            )
            if row is not None and not row["usage"]:
                hint = (
                    f"this role has no USAGE on schema {schema!r}, so it cannot see the marker; "
                    f"grant usage on schema {schema} to the runtime role"
                )
        else:
            row = await conn.fetchrow("SELECT current_schema() AS schema_name")
            schema = row["schema_name"] if row is not None else None
            hint = (
                "[store].db_schema is unset, so each role resolves tables through its own "
                "search_path; set db_schema so both roles use the same schema"
            )
        return SchemaNotProvisionedError(
            self.backend, self._settings.database, expected, schema=schema, hint=hint
        )

    async def _verify_runtime_grants(self, conn: Any) -> None:
        """External mode: the marker is current, so check THIS role can use what it marks (#305).

        ``provision-schema`` creates objects OWNED by the provisioning role, and the runtime role reaches
        them only through grants (``ALTER DEFAULT PRIVILEGES`` in the runbook). A table created under a
        different owner gets no default grant, and the marker cannot tell. Without this check the first
        pipeline path to touch that table fails mid-flow; with it, the start refuses and names the
        objects. ``has_table_privilege`` is true when ANY listed privilege is held, so each is asked
        separately.

        SCOPED to the provisioned objects: those owned by ``schema_meta``'s owner, which is the role
        that ran the batch. A foreign table sharing the schema (an extension's, a DBA's own) is not the
        store's and must not block its start. ``schema_meta`` itself needs SELECT only, since external
        mode never writes it. No ``schema_meta`` yet means nothing is provisioned, which the marker read
        that follows reports. Reads only.

        The append-only audit table (owner ruling R16) needs SELECT and INSERT only, so a role granted
        exactly that passes here. Holding more on it is an over-grant, which the privilege preflight
        (:meth:`probe_principal_privileges`) reports; this check only asks what is missing."""
        rows = await conn.fetch(
            "SELECT c.relname, c.relkind FROM pg_catalog.pg_class c"
            " WHERE c.relowner = (SELECT m.relowner FROM pg_catalog.pg_class m"
            "   WHERE m.oid = pg_catalog.to_regclass('schema_meta'))"
            " AND c.relnamespace = (SELECT m.relnamespace FROM pg_catalog.pg_class m"
            "   WHERE m.oid = pg_catalog.to_regclass('schema_meta'))"
            " AND ((c.relname = 'schema_meta'"
            "   AND NOT pg_catalog.has_table_privilege(current_user, c.oid, 'SELECT'))"
            " OR (c.relkind IN ('r', 'p') AND c.relname <> 'schema_meta'"
            "   AND c.relname <> ALL($1::text[])"
            "   AND NOT (pg_catalog.has_table_privilege(current_user, c.oid, 'SELECT')"
            "   AND pg_catalog.has_table_privilege(current_user, c.oid, 'INSERT')"
            "   AND pg_catalog.has_table_privilege(current_user, c.oid, 'UPDATE')"
            "   AND pg_catalog.has_table_privilege(current_user, c.oid, 'DELETE')))"
            " OR (c.relkind IN ('r', 'p') AND c.relname = ANY($1::text[])"
            "   AND NOT (pg_catalog.has_table_privilege(current_user, c.oid, 'SELECT')"
            "   AND pg_catalog.has_table_privilege(current_user, c.oid, 'INSERT')))"
            " OR (c.relkind = 'S'"
            "   AND NOT pg_catalog.has_sequence_privilege(current_user, c.oid, 'USAGE')))"
            " ORDER BY c.relname",
            list(AUDIT_APPEND_ONLY_TABLES),
        )
        if not rows:
            return
        names = ", ".join(str(r["relname"]) for r in rows[:10])
        more = f" (and {len(rows) - 10} more)" if len(rows) > 10 else ""
        exc = StoreGrantsMissingError(
            f"the postgres store schema in database {self._settings.database!r} is provisioned and "
            f"current, but this role lacks row access to {len(rows)} object(s): {names}{more}. "
            "Refusing to start rather than fail mid-pipeline. Grant SELECT/INSERT/UPDATE/DELETE on "
            "the tables, SELECT and INSERT only on audit_log, and USAGE on the "
            "sequences to the runtime role (docs/DEPLOY-SERVER-DB.md section 1.2); provision-schema "
            "cannot grant them"
        )
        log.error("postgres: %s", exc)
        raise exc

    @staticmethod
    async def _schema_meta_present(conn: Any) -> bool:
        """Whether ``schema_meta`` resolves on this connection's search path. ``to_regclass``
        returns NULL rather than raising, so a database with no store in it reads as False."""
        row = await conn.fetchrow("SELECT to_regclass('schema_meta') IS NOT NULL AS present")
        return bool(row is not None and row["present"])

    @classmethod
    async def _schema_marker_current(cls, conn: Any, expected: str) -> bool:
        """True iff ``schema_meta`` exists and records exactly ``expected``. Existence is probed via
        ``to_regclass`` (NULL, never an exception) so a virgin DB falls through cleanly."""
        if not await cls._schema_meta_present(conn):
            return False
        row = await conn.fetchrow("SELECT schema_hash FROM schema_meta WHERE id = 1")
        return bool(row is not None and row["schema_hash"] == expected)

    async def _verify_live_schema(self, conn: Any) -> None:
        """Refuse the open when the live schema lacks a table, column or index the batch and the
        migration declare (BACKLOG #1720). Runs inside the schema transaction, before the marker.

        Raises :class:`ServerSchemaMismatchError` naming each one, and logs it at ERROR first. Extras
        are tolerated. :mod:`messagefoundry.store.server_schema_verify` says what is compared and
        what is not. Reads only."""
        expected = _declared_schema()  # a cache hit: the pre-lock read parsed it off the loop
        column_rows: list[tuple[str, str | None, str | None, ColumnShape | None]] = []
        live_columns = await conn.fetch(_LIVE_COLUMNS_SQL, sorted(expected.columns))
        schema = live_columns[0]["schema_name"] if live_columns else None
        for r in live_columns:
            shape = (
                None
                if r["type"] is None
                else ColumnShape(str(r["type"]), not r["notnull"], bool(r["numbered"]))
            )
            column_rows.append(
                (r["tbl"], _relkind_label(r["kind"], ("r", "p"), "table"), r["col"], shape)
            )
        names = sorted(expected.named_indexes)
        tables = [expected.named_indexes[name].table for name in names]
        taken: dict[str, str] = {}
        unusable: dict[str, str] = {}
        indexes: dict[str, IndexShape] = {}
        for r in await conn.fetch(_LIVE_INDEXES_SQL, names, tables):
            kind = _relkind_label(r["kind"], ("i", "I"), "index")
            if kind is None:
                continue  # nothing holds the name: the compare reports the index missing
            if kind != "index":
                taken[r["idx"]] = kind
                continue
            # A failed CREATE INDEX CONCURRENTLY leaves an invalid index under the name, and the
            # batch builds btree only (the DDL reader refuses USING), so either one serves nothing.
            if not r["usable"]:
                unusable[r["idx"]] = "invalid: a build that never finished"
            elif r["method"] != "btree":
                unusable[r["idx"]] = f"a {r['method']} index, not btree"
            indexes[r["idx"]] = IndexShape(
                str(r["tbl"]),
                tuple(key_column(str(col)) for col in r["cols"]),
                bool(r["uniq"]),
                bool(r["partial"]),
            )
        # schema is the one the batch's unqualified DDL resolved into, for the refusal to name: with
        # [store].db_schema unset that is the search path's first schema, which the settings omit.
        refuse_short_schema(
            self.backend.value,
            self._settings.database,
            expected,
            column_rows,
            indexes,
            taken,
            unusable,
            schema=None if schema is None else str(schema),
        )

    async def _migrate_lease_columns(self, conn: Any) -> None:
        """Track B Step 2: add the lease columns to a pre-existing Step-1 ``queue`` table, but ONLY if
        they are actually missing. ``ALTER TABLE ... ADD COLUMN IF NOT EXISTS`` is a no-op on an
        already-migrated table yet still takes an ACCESS EXCLUSIVE lock on ``queue`` to inspect the
        catalog — far heavier than the neighbouring ``CREATE INDEX IF NOT EXISTS`` and run on EVERY
        open. Gating on ``information_schema`` keeps re-opens of an already-migrated DB lock-free
        (this runs under the schema advisory lock alongside the CREATEs). Also creates the lease
        index here — AFTER the columns are guaranteed present — since on a Step-1 table the index
        would reference a not-yet-added column if it lived in the _SCHEMA loop, and for the same
        reason builds ux_users_federated_subject after the users ADD loop (BACKLOG #1720). Also
        runs the index builds that need asyncpg's client timeout lifted (the FIFO covering indexes
        and ix_messages_received), which the _SCHEMA loop cannot give per statement.

        Every catalog read here is scoped to ``current_schema()``, the schema the unqualified DDL
        resolves into (BACKLOG #1720). Unscoped, a second store in another schema of the same database
        answered for this one: its column made the guard skip an ADD this schema still needed, and
        the live-schema check then refused the open for a column the migration never added."""
        present = {
            r["column_name"]
            for r in await conn.fetch(
                "SELECT column_name FROM information_schema.columns"
                " WHERE table_schema = current_schema() AND table_name='queue' AND column_name = ANY($1::text[])",
                ["owner", "lease_expires_at", "body_ref", "worker_deaths"],
            )
        }
        if "owner" not in present:
            await conn.execute("ALTER TABLE queue ADD COLUMN owner TEXT")
        if "lease_expires_at" not in present:
            await conn.execute("ALTER TABLE queue ADD COLUMN lease_expires_at DOUBLE PRECISION")
        # Store-once-deliver-many (L2b): body_ref on a pre-existing queue (NULL = body inline, byte-
        # identical). shared_body is created by the _SCHEMA loop's CREATE TABLE IF NOT EXISTS.
        if "body_ref" not in present:
            await conn.execute("ALTER TABLE queue ADD COLUMN body_ref TEXT")
        # Vault BACKLOG #4607 step 6: the per-row worker-death count. A constant DEFAULT, so on
        # PostgreSQL 11+ the ADD rewrites no row; 0 on an existing row is right.
        if "worker_deaths" not in present:
            await conn.execute(
                "ALTER TABLE queue ADD COLUMN worker_deaths INTEGER NOT NULL DEFAULT 0"
            )
        # The deref index, created AFTER body_ref is guaranteed present (like ix_queue_lease above).
        await conn.execute(_BODY_REF_INDEX_DDL)
        # The reclaim sweep scans inflight rows by lease expiry (reclaim_expired_leases). Partial:
        # only inflight rows carry a lease, so the index needn't cover the pending/terminal majority.
        await conn.execute(_LEASE_INDEX_DDL)
        # FIFO covering-index rename (ADR 0060). ADR 0059 re-keyed the per-lane FIFO indexes to trail in
        # `seq` but KEPT the names ix_queue_fifo_in/out with CREATE IF NOT EXISTS — so an upgraded DB
        # silently keeps its old created_at-trailing index and never adopts the seq-only claim's index.
        # DROP the old-named indexes and (re)build the seq-trailing ones under a NEW name so name-existence
        # is a correct discriminator. Both run in THIS _ensure_schema txn under the schema advisory lock,
        # so the swap is atomic (CREATE-new then DROP-old, one commit) and an upgraded DB adopts the
        # seq-trailing index. Plain CREATE (SHARE lock; NOT CONCURRENTLY, forbidden in a txn) — acceptable
        # at open, before serving. timeout=inf exempts each from asyncpg's client-side command_timeout
        # (the pool default, 30s): a SET LOCAL statement_timeout=0 (in _ensure_schema) covers only the
        # SERVER side, but asyncpg ALSO imposes a client cancel that a large first-upgrade rebuild would
        # trip → txn abort → startup crash-loop. Idempotent (IF NOT EXISTS / IF EXISTS); correctness-
        # neutral (the claim orders by seq and names no index, ADR 0059) — pure speed restoration.
        await conn.execute(_FIFO_IN_SEQ_INDEX_DDL, timeout=float("inf"))
        await conn.execute(_FIFO_OUT_SEQ_INDEX_DDL, timeout=float("inf"))
        await conn.execute(_FIFO_IN_DROP_DDL, timeout=float("inf"))
        await conn.execute(_FIFO_OUT_DROP_DDL, timeout=float("inf"))
        await conn.execute(_RECEIVED_INDEX_DDL, timeout=float("inf"))
        # Step-up re-verification (ASVS 7.5.3) adds sessions.reauth_at; pre-existing rows get NULL.
        sessions_has_reauth = await conn.fetch(
            "SELECT 1 FROM information_schema.columns"
            " WHERE table_schema = current_schema() AND table_name='sessions' AND column_name='reauth_at'"
        )
        if not sessions_has_reauth:
            await conn.execute("ALTER TABLE sessions ADD COLUMN reauth_at DOUBLE PRECISION")
        # MFA (WP-14): TOTP columns on users + sessions.mfa_verified_at on a pre-existing DB. Column
        # names are static literals (not user input). Idempotent: skipped once present.
        users_cols = {
            r["column_name"]
            for r in await conn.fetch(
                "SELECT column_name FROM information_schema.columns"
                " WHERE table_schema = current_schema() AND table_name='users'"
            )
        }
        # Federated (issuer, sub) identity keying (BACKLOG #1015): NULL on existing rows = "not yet
        # federated" (username stays the sole key), byte-identical to before. Idempotent.
        for column, decl in (
            ("totp_secret", "TEXT"),
            ("totp_enabled", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("totp_enrolled_at", "DOUBLE PRECISION"),
            ("totp_recovery_codes", "TEXT"),
            ("last_totp_step", "INTEGER"),
            ("oidc_issuer", "TEXT"),
            ("oidc_subject", "TEXT"),
            # Directory-immutable identity binding (BACKLOG #1471): NULL on existing rows = "no
            # directory binding". NOT byte-identical to before, deliberately — an AD login presenting
            # an objectGUID refuses such a row rather than adopting it by name, which is the recycle
            # window the item exists to close. No backfill exists: nothing has ever held the
            # directory's identifier.
            ("directory_object_id", "TEXT"),
            # Scope provenance (BACKLOG #1927; the rule is on UserRecord.channel_scope_source). No
            # backfill: nothing recorded which writer set a scope until now.
            ("channel_scope_source", "TEXT"),
            # The lockout cycle counts and the second-step counter (ADR 0197, BACKLOG #1131). Each
            # defaults to "no history", the pre-ADR state, so no backfill.
            ("lock_cycles", "INTEGER NOT NULL DEFAULT 0"),
            ("second_step_failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("second_step_locked_until", "DOUBLE PRECISION"),
            ("second_step_lock_cycles", "INTEGER NOT NULL DEFAULT 0"),
            # ADR 0197 Amendment A (BACKLOG #1131). FALSE on an existing row reads "the holder
            # chose this credential", which keeps the account LOCKABLE -- the closed direction.
            ("password_generated", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ):
            if column not in users_cols:
                await conn.execute(f"ALTER TABLE users ADD COLUMN {column} {decl}")
        await conn.execute(_FEDERATED_SUBJECT_INDEX_DDL)
        # Claimed-ness (BACKLOG #1245): whether the holder has ever set their own credential. It was
        # added for the first-run account's auto-retirement, and ADR 0183 Amendment A retired that
        # account and its one reader. The column stays, because its writers stay and the fact it
        # records is still true; dropping it is a schema change on three backends that buys nothing.
        # NULL on an existing row would read as "never claimed", which is what would have retired an
        # account whose holder claimed it long ago. So the ADD is paired with a one-time backfill:
        # a local account not flagged must_change_password already rotated its own credential, and
        # password_changed_at is when. The backfill MUST stay inside this creation guard. Hoisted out
        # it becomes a permanent SECOND WRITER of the column, and single-writer monotonicity is the
        # entire point — a second writer is exactly the defect #1245 documents.
        if "password_claimed_at" not in users_cols:
            await conn.execute("ALTER TABLE users ADD COLUMN password_claimed_at DOUBLE PRECISION")
            await conn.execute(
                "UPDATE users SET password_claimed_at = password_changed_at"
                " WHERE must_change_password = FALSE AND password_hash IS NOT NULL"
            )
        # The engine-owned notification address (BACKLOG #1139). NULL on an existing row would read as
        # "no address on file", which excludes the account from every out-of-band security notice — so
        # the ADD is paired with a one-time seed from the column that IS the notification target today.
        # The seed MUST stay inside this creation guard: hoisted out it becomes a permanent SECOND
        # writer, and every directory login would then copy the directory's address back over the
        # engine's, restoring the exact defect the split removes.
        if "notify_email" not in users_cols:
            await conn.execute("ALTER TABLE users ADD COLUMN notify_email TEXT")
            await conn.execute("UPDATE users SET notify_email = email WHERE email IS NOT NULL")
        sessions_has_mfa = await conn.fetch(
            "SELECT 1 FROM information_schema.columns"
            " WHERE table_schema = current_schema() AND table_name='sessions' AND column_name='mfa_verified_at'"
        )
        if not sessions_has_mfa:
            await conn.execute("ALTER TABLE sessions ADD COLUMN mfa_verified_at DOUBLE PRECISION")
        # ADR 0184 item (iv): how the session was minted. information_schema-gated like the column
        # above; pre-existing rows get NULL, which takes the non-federated step-up.
        sessions_has_mechanism = await conn.fetch(
            "SELECT 1 FROM information_schema.columns"
            " WHERE table_schema = current_schema() AND table_name='sessions' AND column_name='auth_mechanism'"
        )
        if not sessions_has_mechanism:
            await conn.execute("ALTER TABLE sessions ADD COLUMN auth_mechanism TEXT")
        # ADR 0021 "Response Sent": the response table gains kind/ack_code/ack_phase. information_schema-
        # gated (a bare ADD COLUMN IF NOT EXISTS takes ACCESS EXCLUSIVE on every open). Existing rows
        # backfill kind='response' via the DEFAULT.
        response_cols = {
            r["column_name"]
            for r in await conn.fetch(
                "SELECT column_name FROM information_schema.columns"
                " WHERE table_schema = current_schema() AND table_name='response' AND column_name = ANY($1::text[])",
                ["kind", "ack_code", "ack_phase", "resp_headers"],
            )
        }
        if "kind" not in response_cols:
            await conn.execute(
                "ALTER TABLE response ADD COLUMN kind TEXT NOT NULL DEFAULT 'response'"
            )
        if "ack_code" not in response_cols:
            await conn.execute("ALTER TABLE response ADD COLUMN ack_code TEXT")
        if "ack_phase" not in response_cols:
            await conn.execute("ALTER TABLE response ADD COLUMN ack_phase TEXT")
        # BACKLOG #154: captured allow-listed HTTP response headers (JSON, encrypted); pre-existing rows
        # get NULL = "no captured headers".
        if "resp_headers" not in response_cols:
            await conn.execute("ALTER TABLE response ADD COLUMN resp_headers TEXT")
        # Active-active scale-out was dropped: drop the retired per-lane FIFO-ownership table from any DB
        # that was opened by an earlier build. Failover FIFO safety no longer depends on a lane lease —
        # claim_next_fifo reclaims a stranded head from the queue table directly. IF EXISTS is a no-op on
        # a fresh DB / a DB already migrated; runs under the schema advisory lock alongside the CREATEs.
        await conn.execute("DROP TABLE IF EXISTS lane_leases")
        # #47/ADR 0042: messages.documents_pruned (the "embedded doc evicted vs never present" flag) on a
        # pre-existing DB. information_schema-gated like the others; NULL on existing rows = never pruned.
        messages_has_pruned = await conn.fetch(
            "SELECT 1 FROM information_schema.columns"
            " WHERE table_schema = current_schema() AND table_name='messages' AND column_name='documents_pruned'"
        )
        if not messages_has_pruned:
            await conn.execute("ALTER TABLE messages ADD COLUMN documents_pruned DOUBLE PRECISION")
        # --- custom RBAC roles (ADR 0045): roles.permissions on a pre-existing DB. information_schema-
        # gated like the others; NULL on existing built-in rows = resolves from code (byte-identical).
        roles_has_perms = await conn.fetch(
            "SELECT 1 FROM information_schema.columns"
            " WHERE table_schema = current_schema() AND table_name='roles' AND column_name='permissions'"
        )
        if not roles_has_perms:
            await conn.execute("ALTER TABLE roles ADD COLUMN permissions TEXT")
        # --- end custom RBAC roles (ADR 0045) --------------------------------

    async def close(self) -> None:
        try:
            await self._close_handles()
        finally:
            # BACKLOG #5963: tell a cipher holding Vault sockets (the Transit cipher) the store is
            # closing, even when a step above raised. close_connections says what it closes, and
            # that is not every thread's. Read by name: the store does not import the cipher.
            release = getattr(self._cipher, "close_connections", None)
            if callable(release):
                release()

    async def _close_handles(self) -> None:
        # ASVS 11.3.4: charge whatever this process spent BEYOND its reserved block before the store
        # goes away, so a long burst that outran the refill cadence (`rotate-key` re-encrypting a whole
        # store in one offline process is the extreme case) is accounted rather than lost. Best-effort:
        # a failing settlement must never turn a clean shutdown into an error.
        # KNOWN GAP (BACKLOG #5720): a cancel in the settle, a write on a keyed store, skips every
        # close step after it, so the pool stays open; this close is not cancel-safe.
        try:
            if not self._read_only:  # #1780: a read-only handle reserved nothing to settle
                await self.checkpoint_cipher_invocations(settle=True)
        except Exception as exc:  # noqa: BLE001 — shutdown best-effort; log and continue
            # By class at WARNING, the traceback at DEBUG only: a driver's message may carry a
            # path or a value, and the one-connection store's error path and open_store's keyless
            # refusal run this close too (BACKLOG #5720).
            log.warning(
                "could not settle the AES-GCM invocation bound at close (%s)", type(exc).__name__
            )
            log.debug("the settle's failure at close", exc_info=exc)
        await self._pool.close()

    async def warm_pool(self) -> None:
        # Pre-open pooled connections so a connection burst (the post-promotion delivery workers, or a
        # cold start) finds them warm rather than paying asyncpg reconnects on the hot path. asyncpg
        # reconnects are cheaper than ODBC's TCP+TLS+login, so the win is smaller than on SQL Server, but
        # it still shaves the post-promotion drain. Gated by [store].warm_pool; the target is capped so a
        # warm never pins more than half the pool (leaving slots for the coordinator heartbeat,
        # on-promotion recovery, and the first delivery workers). See QueueStore.warm_pool.
        if not self._settings.warm_pool:
            return
        warmed = await warm_pool_connections(
            self._pool,
            target=warm_pool_target(self._pool.get_max_size(), self._settings.warm_pool_target),
            timeout=self._settings.warm_pool_timeout,
            backend="postgres",
        )
        if warmed:
            log.info("postgres: pre-warmed %d pooled connection(s)", warmed)

    async def require_rcsi_for_pooled(self) -> None:
        # No-op: Postgres always reads MVCC-consistent snapshots, so the pooled claim's STEP-1 discovery
        # (ADR 0066 §3.4) is non-blocking / never lock-skips with no toggle to verify — unlike SQL
        # Server's optional READ_COMMITTED_SNAPSHOT (ADR 0066 §3.3).
        return None

    async def probe_principal_privileges(self) -> StorePrivilegeReport:
        """Read this role's EFFECTIVE privileges (#1008, ASVS 13.2.2) and report them against the grant
        ``docs/DEPLOY-SERVER-DB.md`` §1.2 prescribes (a plain ``LOGIN`` role with **no** attributes,
        ``CONNECT`` on the database and ownership of its own schema — nothing wider).

        Postgres has no fixed-server-role / fixed-database-role split to mirror SQL Server's. The
        equivalents are role ATTRIBUTES (``SUPERUSER`` and friends), membership in the predefined
        ``pg_*`` roles, and ownership, so all three are read.

        **Attributes are read per assumable role, not only for the principal itself.** ``pg_has_role(…,
        'MEMBER')`` is what the principal can exercise (by inheritance or ``SET ROLE``), so a
        user-defined wrapper role that is itself ``SUPERUSER`` is caught by what it GRANTS rather than
        by whether its name is on a list — a name denylist cannot see that. ``pg_roles`` is
        world-readable, so unlike SQL Server's catalogs this read needs no special permission."""
        rows = await self._fetchall(
            "SELECT r.rolname, (r.rolname = current_user) AS is_self, r.rolsuper,"
            " r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls"
            " FROM pg_catalog.pg_roles r"
            " WHERE pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')"
            " ORDER BY r.rolname"
        )
        scalar = await self._fetchone(
            "SELECT current_user AS principal, current_catalog AS db_name,"
            " pg_catalog.pg_has_role(current_user, d.datdba, 'MEMBER') AS owns_database,"
            " pg_catalog.has_database_privilege(current_user, d.oid, 'CREATE') AS create_on_database,"
            # #305: the schema-DDL rights, counted as excess only under external schema management.
            # current_schema() is where the store's unqualified tables live (the pool's search_path).
            " current_schema() AS store_schema,"
            " pg_catalog.has_schema_privilege(current_user, current_schema(), 'CREATE')"
            " AS create_on_schema,"
            " (SELECT count(*) FROM pg_catalog.pg_class c"
            # pg_namespace by name, NOT to_regnamespace(): that re-parses the name as an identifier
            # (case-folding it, and raising on invalid syntax before PG16), while current_schema()
            # returns the stored name verbatim, as has_schema_privilege above consumes it.
            "  WHERE c.relnamespace = (SELECT n.oid FROM pg_catalog.pg_namespace n"
            "    WHERE n.nspname = current_schema())"
            "  AND pg_catalog.pg_has_role(current_user, c.relowner, 'MEMBER')) AS owned_in_schema,"
            + ", ".join(
                _audit_write_probe(table, privilege)
                for table in AUDIT_APPEND_ONLY_TABLES
                for privilege in POSTGRES_AUDIT_WRITE_PRIVILEGES
            )
            + " FROM pg_catalog.pg_database d WHERE d.datname = current_catalog"
        )
        if scalar is None:
            return StorePrivilegeReport(
                backend=self.backend,
                status=StorePrivilegeStatus.UNOBSERVABLE,
                detail="the privilege query returned no row for current_catalog",
            )
        facts = tuple(
            PostgresRoleFacts(
                name=str(r["rolname"]),
                is_self=bool(r["is_self"]),
                superuser=bool(r["rolsuper"]),
                createrole=bool(r["rolcreaterole"]),
                createdb=bool(r["rolcreatedb"]),
                replication=bool(r["rolreplication"]),
                bypassrls=bool(r["rolbypassrls"]),
            )
            for r in rows
        )
        database = str(scalar["db_name"] or self._settings.database or "")
        external = self._settings.resolved_schema_management() is SchemaManagement.EXTERNAL
        if external and scalar["create_on_schema"] is None:
            # No current schema resolved, so the schema-DDL half was NOT READ. Under external mode that
            # half is the point, so a NULL here is unobserved rather than clean.
            return StorePrivilegeReport(
                backend=self.backend,
                status=StorePrivilegeStatus.UNOBSERVABLE,
                principal=str(scalar["principal"] or ""),
                database=database,
                unread=("CREATE on the store's schema",),
                detail=(
                    "current_schema() resolved to NULL, so CREATE on the store's schema was not read; "
                    "[store].schema_management is 'external', which requires the runtime role to hold "
                    "no schema DDL"
                ),
            )
        schema = str(scalar["store_schema"] or "")
        audit_writes, audit_unread = classify_audit_writes(scalar, POSTGRES_AUDIT_WRITE_PRIVILEGES)
        excess = postgres_excess(
            roles=facts,
            owns_database=bool(scalar["owns_database"]),
            create_on_database=bool(scalar["create_on_database"]),
            database=database,
            external=external,
            schema=schema,
            create_on_schema=bool(scalar["create_on_schema"]),
            owned_in_schema=int(scalar["owned_in_schema"] or 0),
            audit_writes=audit_writes,
        )
        unread_note = ""
        if external and audit_unread:
            # R16 is only a control if it can see the tables. A NULL is a table this role cannot
            # resolve, so the append-only half was NOT READ. With nothing else found that makes the
            # read unobserved rather than clean. With an over-grant already found it stays OBSERVED,
            # so the start still refuses on what WAS read: a partial read only understates.
            unread_note = (
                "the audit-table grants read NULL, or a value that is not true or false, for "
                f"{', '.join(audit_unread)}, so whether this "
                "role can change audit rows was not read; [store].schema_management is "
                "'external', which requires INSERT and SELECT only on audit_log"
            )
            if not excess:
                return StorePrivilegeReport(
                    backend=self.backend,
                    status=StorePrivilegeStatus.UNOBSERVABLE,
                    principal=str(scalar["principal"] or ""),
                    database=database,
                    unread=audit_unread,
                    detail=unread_note,
                )
            unread_note = "; " + unread_note
        return StorePrivilegeReport(
            backend=self.backend,
            status=StorePrivilegeStatus.OBSERVED,
            principal=str(scalar["principal"] or ""),
            database=database,
            # Postgres has no server-role tier; its server-level equivalents are role ATTRIBUTES, which
            # surface in `excess` rather than as role names. Left empty rather than faked with a
            # SQL-Server-shaped value that would not mean the same thing.
            server_roles=(),
            database_roles=tuple(f.name for f in facts if not f.is_self),
            excess=excess,
            # #6015 item 2: an unread audit grant beside a read over-grant reaches the summary.
            unread=audit_unread if external else (),
            detail=(
                "roles are every role this principal may assume (pg_has_role MEMBER, so roles reached by "
                "inheritance and by the set-role command alike); role ATTRIBUTES (SUPERUSER/CREATEROLE/CREATEDB/REPLICATION/BYPASSRLS) "
                "are Postgres's server-level equivalent and are reported as excess, not as role names; "
                + (
                    f"schema_management=external, so CREATE on schema {schema!r}, ownership of its "
                    "objects, and UPDATE/DELETE/TRUNCATE/TRIGGER on audit_log are "
                    "excess"
                    if external
                    else "schema_management=auto, so schema DDL rights are expected"
                )
                + unread_note
            ),
        )

    # --- PHI-at-rest cipher seam for nullable text columns (WP-5) -------------

    # Cell-bound AAD (ASVS 11.3.3, ADR 0019): `aad` is REQUIRED so mypy-strict flags any un-threaded
    # site; the caller passes cell_aad(table, column, *pk). Bound on the shipped aad_bind=true default;
    # ignored when an operator sets aad_bind false (v1 writer + v1 dual-read), so passing it is always
    # safe either way. Mirrors MessageStore._enc/_dec.

    def _enc(self, value: str | None, *, aad: bytes) -> str | None:
        if not value:  # None or "" → leave blank (covers purged/empty values)
            return value
        return self._cipher.encrypt(value, aad=aad)

    def _dec(self, value: str | None, *, aad: bytes) -> str | None:
        if value is None:
            return value
        return self._cipher.decrypt(value, aad=aad)  # '' / legacy plaintext pass through unchanged

    # BACKLOG #3929: async store methods call these rather than ``_enc``/``_dec`` and the cipher,
    # so under a cipher that blocks on I/O (``vault_transit``) the call runs on the Transit pool and
    # the event loop keeps serving. Under an in-process cipher it runs inline, as before.
    async def _aenc(self, value: str | None, *, aad: bytes) -> str | None:
        if not value:
            return value
        return await cipher_call(self._cipher, self._enc, value, aad=aad)

    async def _adec(self, value: str | None, *, aad: bytes) -> str | None:
        if value is None:
            return value
        return await cipher_call(self._cipher, self._dec, value, aad=aad)

    async def _aencrypt(self, plaintext: str, *, aad: bytes | None = None) -> str:
        return await cipher_call(self._cipher, self._cipher.encrypt, plaintext, aad=aad)

    async def _adecrypt(self, stored: str, *, aad: bytes | None = None) -> str:
        return await cipher_call(self._cipher, self._cipher.decrypt, stored, aad=aad)

    def cipher_info(self) -> CipherInfo:
        """The non-secret at-rest cipher posture (M5): on/off + key fingerprint, never key bytes."""
        return cipher_info(self._cipher)

    def cipher(self) -> Cipher:
        """This store's LIVE at-rest cipher — see :meth:`messagefoundry.store.base.Store.cipher`."""
        return self._cipher

    # --- secret-rotation watch meta (ASVS 13.3.4, BACKLOG #282) ---------------
    # NON-SECRET at-rest state: keyed-MAC / DEK-key-id fingerprints + ISO dates only, never a value.
    # Implementing the narrow SecretRotationMetaStore protocol here engages the engine's structural
    # `isinstance(store, SecretRotationMetaStore)` reconcile on the Postgres backend (mirrors
    # MessageStore's SQLite implementation).

    def secret_rotation_cipher(self) -> AesGcmCipher | None:
        """The cipher the rotation watcher seals each non-DEK fingerprint cell with (ASVS 13.3.4,
        BACKLOG #3472); ``None`` when keyless or ``vault_transit``. Mirrors MessageStore's."""
        return rotation_fingerprint_cipher(self._cipher)

    async def get_secret_rotation_meta(self) -> dict[str, SecretRotationMetaRow]:
        """Every persisted secret-rotation watch record, keyed by ``secret_key`` (non-secret dates +
        keyed-MAC fingerprints)."""
        rows = await self._pool.fetch(
            "SELECT secret_key, fingerprint, tracked_since, last_rotated FROM secret_rotation_meta"
        )
        return {
            r["secret_key"]: SecretRotationMetaRow(
                secret_key=r["secret_key"],
                fingerprint=r["fingerprint"],
                tracked_since=r["tracked_since"],
                last_rotated=r["last_rotated"],
            )
            for r in rows
        }

    async def upsert_secret_rotation_meta(
        self, secret_key: str, *, fingerprint: str, tracked_since: str, last_rotated: str
    ) -> None:
        """Insert or replace one NON-SECRET watch record. Idempotent via ``ON CONFLICT (secret_key) DO
        UPDATE`` (MVCC-atomic — the Postgres equivalent of SQLite's INSERT OR REPLACE), so a re-run —
        or a second cluster node — writing an identical fingerprint/date is a no-op. A sealed non-DEK fingerprint draws a fresh key on every write (BACKLOG #3472), so two nodes
        sealing one class at once each write a different cell and the last write wins; either opens
        to the same verdict."""
        await self._pool.execute(
            "INSERT INTO secret_rotation_meta (secret_key, fingerprint, tracked_since, last_rotated)"
            " VALUES ($1,$2,$3,$4)"
            " ON CONFLICT (secret_key) DO UPDATE SET"
            " fingerprint=excluded.fingerprint, tracked_since=excluded.tracked_since,"
            " last_rotated=excluded.last_rotated",
            secret_key,
            fingerprint,
            tracked_since,
            last_rotated,
        )

    def _decode_record(
        self, record: Any, table: str, pk: tuple[object, ...], *columns: str
    ) -> dict[str, Any]:
        """Materialize an ``asyncpg.Record`` as a dict and decrypt the named cipher-covered text columns,
        each bound to its cell ``cell_aad(table, column, *pk)`` (ASVS 11.3.3; mirrors
        MessageStore._decode_row). All ``columns`` here share one ``(table, pk)`` — a join that mixes
        columns from different tables decrypts them explicitly at the call site (see ``list_dead``)."""
        d = dict(record)
        for col in columns:
            if col in d:
                d[col] = self._dec(d[col], aad=cell_aad(table, col, *pk))
        return d

    # --- advisory-lock helpers -----------------------------------------------

    def _lock_key(self, key: str) -> str:
        """Namespace an advisory-lock key by the configured schema so two deployments sharing one
        database via different ``db_schema`` values don't share lock identity (advisory locks are
        database-scoped, not schema-scoped)."""
        return f"{self._settings.db_schema or 'public'}:{key}"

    async def _advisory_lock(
        self, conn: Any, classid: int, key: str, *, timeout: float | None = None
    ) -> None:
        """Take a transaction-scoped advisory lock in the ``classid`` family (auto-released at commit).
        Uses the two-key form so each family has its own 32-bit hashtext namespace (no cross-family
        collisions). ``timeout`` overrides asyncpg's client-side ``command_timeout`` for the wait;
        ``None`` keeps the pool default."""
        sql = "SELECT pg_advisory_xact_lock($1, hashtext($2))"
        # Only an override passes the keyword, so every other lock's call is unchanged.
        if timeout is None:
            await conn.execute(sql, classid, self._lock_key(key))
        else:
            await conn.execute(sql, classid, self._lock_key(key), timeout=timeout)

    async def _lock_outbound_lanes(self, conn: Any, destinations: Iterable[str]) -> None:
        """ADR 0090 strict-FIFO writer-funnel: take the per-lane advisory lock for each distinct
        ``destination_name`` this txn will insert an outbound row into, in **sorted** order (so any two
        writers acquire a shared subset in the same order — deadlock-free), before ``seq`` assignment and
        held until commit. Serializes all writers of a lane's outbound rows so commit-order ==
        BIGSERIAL-seq-order, closing the SKIP-LOCKED/MVCC inversion a second writer (resend) would open.
        Acquired BEFORE any per-message finalize lock (lane < finalize total order)."""
        for dest in sorted({d for d in destinations if d}):
            await self._advisory_lock(
                conn, _LOCK_CLASS_OUTBOUND_LANE, f"{_OUTBOUND_LANE_LOCK_PREFIX}{dest}"
            )

    async def _lock_finalize_batch(self, conn: Any, message_ids: Iterable[str]) -> None:
        """Acquire the per-message finalize advisory lock for every id in a **canonical (sorted)**
        order, up front, before any finalize work. A multi-message finalizer (cancel_queued, the
        dead-letter sweeps) holds all its per-message xact locks until commit; acquiring them in one
        deterministic order across all such callers means no two can form a lock cycle, so concurrent
        multi-message finalizes can't deadlock (the per-message lock is re-entrant, so
        :meth:`_maybe_finalize_message` re-taking it inside the loop is a no-op)."""
        for mid in sorted(set(message_ids)):
            await self._advisory_lock(conn, _LOCK_CLASS_FINALIZE, f"{_FINALIZE_LOCK_PREFIX}{mid}")

    # --- pooled-statement helpers --------------------------------------------

    @asynccontextmanager
    async def _timed_acquire(self, *, record: bool = True) -> AsyncIterator[Any]:
        """Acquire a pooled connection, recording the **wait time** into the acquire-wait histogram
        (B11 pool-wait wall). Equivalent to ``self._pool.acquire()`` except for the perf_counter pair
        around it and the bound below — the connection yielded and the release on block-exit are
        unchanged (asyncpg's acquire context manager does nothing on exit but ``await
        pool.release(con)``, 0.31.0 ``pool.py:1059-1068``). The transactional claim/handoff paths use
        this so the connection-scale harness can read how long the per-lane workers spend WAITING for
        a pooled connection as the pool saturates; the low-frequency convenience reads
        (``_fetchall``/``_fetchone``/``_execute``) pass ``record=False``, so a status poll still never
        pollutes the worker curve.

        BACKLOG #1052: the borrow is BOUNDED here. ``acquire_pooled`` raises
        :class:`~messagefoundry.store.base.StoreAcquireTimeout` at ``[store].acquire_timeout``, which
        every caller's ``except Exception`` already treats as a transient stage failure.

        **Scope, stated because it is narrower than "this backend".** What goes through here is at
        least the message-pipeline borrows: the transactional claim/handoff sites, plus the
        ``_fetchall``/``_fetchone``/``_execute`` convenience trio, which were routed through here for
        exactly that reason — they called ``self._pool.fetch(...)``, which acquires inside asyncpg with
        no timeout, so leaving them outside would have left the class open while looking closed. It is
        **not** every call in this module that can reach a pool. Unlike ``SqlServerStore._borrow``,
        which is that backend's sole borrow site,
        this is not yet a single chokepoint — do not describe it as one, and check
        ``tests/test_store_pool_acquire_timeout.py`` (which pins the set of borrows that bypass it)
        before widening any claim in ``docs/CONNECTIONS.md``."""
        t0 = perf_counter()
        conn = await acquire_pooled(
            self._pool, timeout=self._settings.acquire_timeout, backend="postgres"
        )
        if record:
            self._acquire_wait.record((perf_counter() - t0) * 1000.0)
        try:
            yield conn
        finally:
            await self._pool.release(conn)

    def pool_status(self) -> PoolStatus | None:
        """The asyncpg pool snapshot (B11): size/idle occupancy + the PRIMARY acquire-wait percentiles.

        ``get_size()``/``get_idle_size()`` are the asyncpg ``Pool`` accessors (verified against the
        pinned ``asyncpg==0.31.0``). Synchronous + cheap (cached counters + an in-process histogram
        snapshot — no DB round-trip)."""
        return PoolStatus(
            backend="postgres",
            max_size=self._pool.get_max_size(),
            size=self._pool.get_size(),
            idle=self._pool.get_idle_size(),
            acquire_wait=self._acquire_wait.summary(),
        )

    def claim_proc_status(self) -> ClaimProcStatus | None:
        """``None``: the ADR 0114 sub-lever A stored-procedure claim path is SQL-Server-only (AC-6 —
        this backend never reads its flag), so there is no gate verdict to report here."""
        return None

    # These three used to call `self._pool.fetch/fetchrow/execute`, each of which acquires a pooled
    # connection internally with NO timeout (asyncpg 0.31.0 `pool.py:613-634` — `async with
    # self.acquire()`). Routing them through `_timed_acquire(record=False)` bounds them by
    # `[store].acquire_timeout` (BACKLOG #1052) without putting a low-frequency status poll into the
    # worker acquire-wait curve.
    async def _fetchall(self, sql: str, *params: Any) -> list[Any]:
        async with self._timed_acquire(record=False) as conn:
            return list(await conn.fetch(sql, *params))

    async def _fetchone(self, sql: str, *params: Any) -> Any:
        async with self._timed_acquire(record=False) as conn:
            return await conn.fetchrow(sql, *params)

    async def _fetchval(self, sql: str, *params: Any) -> Any:
        """The first column of the first row ``sql`` returns, or ``None``."""
        async with self._timed_acquire(record=False) as conn:
            return await conn.fetchval(sql, *params)

    async def _execute(self, sql: str, *params: Any) -> int:
        """Run one write on a bounded borrow and return its row count, read from asyncpg's status
        tag. Most callers ignore it; the session purge and the session cap read it (BACKLOG
        #2283). Two session writes borrow without the bound instead, for the reason
        :meth:`_after_commit_txn` gives."""
        async with self._timed_acquire(record=False) as conn:
            return _rowcount(await conn.execute(sql, *params))

    @asynccontextmanager
    async def _after_commit_txn(self) -> AsyncIterator[Any]:
        """A transaction for a session write that FOLLOWS a write its caller has already committed.
        **The borrow is unbounded on purpose (BACKLOG #2283).**

        BACKLOG #2592 made each of these writes a transaction rather than one statement: it raises
        the account's session epoch, or reads and re-seals the row. The borrow is unchanged.

        ``rotate_session`` and ``revoke_user_sessions`` finish what an auth change started: a reset
        password, a disabled account, a changed role, a completed factor ceremony. By the time they
        run, that change is committed. Under ``[store].acquire_timeout`` a saturated pool would make
        them raise after it: a reset password would leave every other session live, and a factor
        ceremony would leave the old token elevated and unrotated. Waiting for a connection instead
        finishes the write once the pool frees, which is what both did before BACKLOG #2283 moved
        them onto the bounded ``_execute``.

        Waiting answers a pool shortage only. A statement timeout or a lost connection still fails
        either write. The auth service runs a revoke that follows a committed change again, a
        bounded number of times, and audits one refused every time
        (``AuthService._revoke_after_commit``, vault BACKLOG #3023); a refused rotation is its
        fail-closed branch. This closes the gap at these two statements only. The same callers make
        other bounded writes after their change commits, such as stamps and audit rows, and any of
        those can still fail at the limit.

        Not every caller has committed first. At least "sign out everywhere else", an
        administrator's force sign-out and the directory reconciler when it writes no roles have no
        earlier write, and they wait the same way, as they did before. A per-caller choice would
        need a store parameter on all three backends. The wait has a known price, also as before:
        it holds whatever lock its caller holds, such as a ceremony's per-account lock, until the
        pool frees.

        A bounded retry that fell back to this wait would end the same way, later, since each retry
        rejoins the back of asyncpg's queue. Moving each write into its caller's transaction would
        close the gap entirely, but every caller commits through a different store method on three
        backends. ``self._pool.acquire`` with no timeout is the unbounded borrow spelled out.
        ``tests/test_store_pool_acquire_timeout.py`` counts this site among the pinned unbounded
        borrows, and pins which methods use it."""
        conn = await self._pool.acquire()
        try:
            # ``revoke_user_sessions`` appends its audit row in here (BACKLOG #5737 item 1).
            async with conn.transaction(isolation=_AUDIT_ISOLATION):
                yield conn
        finally:
            await self._pool.release(conn)

    async def _count(self, table: str) -> int:
        row = await self._pool.fetchrow(f"SELECT COUNT(*) AS n FROM {table}")  # table is a constant
        return int(row["n"]) if row else 0

    # --- open-time loaders / migrations --------------------------------------

    async def _load_state_cache(self) -> None:
        """Populate the in-memory transform-state cache from the ``state`` table (ADR 0005).

        Also seeds :attr:`_state_versions` from ``state_version`` (Track B Step 6b): a fresh clustered node
        loads the WHOLE ``state`` table here (so it starts fully converged), and recording the per-namespace
        versions means its first convergence tick won't needlessly re-read every namespace it already holds.

        The versions are read BEFORE the rows, the read-skew-safe order :meth:`converge_state_cache`
        uses: a sibling's write landing between the two reads then leaves the recorded version below
        the shared one, so the first tick re-reads it, rather than above the rows loaded, which would
        skip it for the life of the process (BACKLOG #5984)."""
        vrows = await self._fetchall("SELECT namespace, version FROM state_version")
        versions = {r["namespace"]: int(r["version"]) for r in vrows}
        rows = await self._fetchall("SELECT namespace, key, value FROM state")
        cache = new_state_cache()  # sealed (BACKLOG #1174); the decrypt below still fails closed
        for r in rows:
            cache[(r["namespace"], r["key"])] = await cipher_call(
                self._cipher, self._decode_state_cell, r["namespace"], r["key"], r["value"]
            )
        self._state_cache = cache
        self._state_versions = versions

    def _decode_state_cell(self, namespace: str, key: str, stored: str) -> Any:
        """Decrypt and decode one ``state`` cell, for both the open-time load and the follower
        :meth:`converge_state_cache`, so both decode a cell the same way (BACKLOG #5311).

        #241 F2: with no key configured, an encrypted cell raises StoreKeylessError rather than a
        raw JSONDecodeError from feeding an mfenc: blob straight to json.loads.
        :func:`decrypt_json_cell` states what else it refuses and what its error's message and
        chain leave out; the traceback's frame locals still hold the decrypted text."""
        return decrypt_json_cell(
            self._cipher,
            stored,
            aad=cell_aad("state", "value", namespace, key),
            table="state",
        )

    async def _load_reference_cache(self) -> None:
        """Populate the in-memory reference cache from the ACTIVE snapshot of each set (ADR 0006).

        Drives from ``reference_version`` (the authoritative active-version list) with a LEFT JOIN so a
        set synced to ZERO rows still loads as a present empty ``{}`` after a reopen. Also records each
        set's active version in :attr:`_reference_versions` (Track B Step 6) so a later
        :meth:`converge_reference_cache` knows which sets a follower must read-through."""
        cache, versions = await self._read_active_reference_snapshots()
        self._reference_cache = cache
        self._reference_versions = versions

    async def _read_active_reference_snapshots(
        self,
    ) -> tuple[dict[str, MutableMapping[str, Any]], dict[str, str]]:
        """Read every set's ACTIVE snapshot (rows + version) from the shared store, decrypting values.

        The open-time :meth:`_load_reference_cache` reads through this; the follower
        :meth:`converge_reference_cache` calls its two halves, :meth:`_reference_rows` and
        :meth:`_decode_reference_rows`, itself. Drives from ``reference_version`` (the authoritative
        active-version list) LEFT JOIN ``reference`` so a set synced to ZERO rows is still a present
        empty ``{}``. Returns ``({name: {key: value}}, {name: version})``, each set sealed (BACKLOG
        #1174)."""
        return await cipher_bulk_call(
            self._cipher, self._decode_reference_rows, await self._reference_rows()
        )

    async def _reference_rows(self) -> Sequence[Mapping[str, Any]]:
        """Every set's ACTIVE snapshot rows, still sealed: the read half of
        :meth:`_read_active_reference_snapshots`."""
        return await self._fetchall(
            "SELECT v.name AS name, v.version AS version, r.key AS key, r.value AS value "
            "FROM reference_version v "
            "LEFT JOIN reference r ON r.name = v.name AND r.version = v.version"
        )

    def _decode_reference_rows(
        self, rows: Sequence[Mapping[str, Any]]
    ) -> tuple[dict[str, MutableMapping[str, Any]], dict[str, str]]:
        """The decrypt half of :meth:`_read_active_reference_snapshots`. Synchronous, so the
        whole read decrypts in one :func:`cipher_bulk_call` (BACKLOG #3929)."""
        cache: dict[str, MutableMapping[str, Any]] = {}
        versions: dict[str, str] = {}
        for r in rows:
            entry = cache.get(r["name"])
            if entry is None:
                entry = cache[r["name"]] = new_reference_set(r["name"])
            versions[r["name"]] = r["version"]
            if r["key"] is not None:  # NULL key = the LEFT-JOIN miss of an empty snapshot
                # #241 F2: fail closed on a keyless open of an encrypted store (see _decode_state_cell).
                entry[r["key"]] = decrypt_json_cell(
                    self._cipher,
                    r["value"],
                    aad=cell_aad("reference", "value", r["name"], r["version"], r["key"]),
                    table="reference",
                )
        return cache, versions

    async def converge_reference_cache(self) -> list[str]:
        """Pull any newer shared reference snapshot into this node's local cache (Track B Step 6).

        The FOLLOWER read-through: read the authoritative active versions from the shared store and,
        for each set whose active version differs from the one this handle currently reflects, re-load
        that set's rows from the shared ``reference`` table (decrypt) into :attr:`_reference_cache` —
        **without** re-reading the external source. It issues a real read each call (a
        ``reference_version`` JOIN ``reference`` + per-row decrypt), but mutates nothing when the
        versions already match (the leader's own just-written sets). A set whose version this handle's
        own sync or purge moved while the read was in flight is left for the next call (BACKLOG
        #3929). Returns the names refreshed (``[]`` when none advanced). The runner only calls this when clustered
        (``coordinator.is_clustered()``), so single-node Postgres never issues this read."""
        # The versions this handle held before the read. The read awaits, and under a cipher that
        # blocks on I/O so does the decrypt below (BACKLOG #3929); this handle's own sync or purge
        # may land meanwhile. A set whose held version moved is left as that write left it, for the
        # next converge to compare again.
        held = dict(self._reference_versions)
        rows = await self._reference_rows()
        cache, versions = await cipher_bulk_call(self._cipher, self._decode_reference_rows, rows)
        refreshed: list[str] = []
        for name, version in versions.items():
            current = self._reference_versions.get(name)
            if current != held.get(name):
                continue
            if current != version:
                self._reference_cache[name] = cache[name]
                self._reference_versions[name] = version
                refreshed.append(name)
        return refreshed

    def enable_state_convergence(self) -> None:
        """Turn on per-namespace state-version bumping (Track B Step 6b). The engine calls this whenever
        another process shares the store, in a cluster (is_clustered()) or on an engine shard of a
        multi-shard config (BACKLOG #5984), BEFORE workers start, so a sibling's converge_state_cache
        sees every write. A lone process never calls it → no state_version writes → byte-identical."""
        self._cluster_state_convergence = True

    async def reload_state_cache(self) -> None:
        """No-op on Postgres (BACKLOG #5984): a sibling's writes already reach this handle through
        :meth:`converge_state_cache`, whose runner is live before any promotion, and a whole-cache
        reload racing that runner could only regress it."""
        return None

    def _record_own_state_bumps(self, bumped: list[tuple[str, int]]) -> None:
        """Record the versions this handle's own committed write bumped each namespace to.

        Only a CONTIGUOUS bump (the held version was ``ver - 1``) proves this handle reflects ``ver``:
        a gap means another process bumped in between, and recording ``ver`` would make the next
        converge skip that sibling's write for good (BACKLOG #5984; engine shards write the same
        namespaces at once). Any other record, a gap or a late record at or below the held version,
        sets a fresh stale mark (:meth:`_new_stale_mark`).

        A stale mark matches no shared version, so the next converge re-reads the namespace, and it
        matches no value held before, so a converge in flight whose captured ``seen`` it replaced
        merges rather than reseeds. Recording ``ver - 1`` on a gap could do neither reliably: two
        transform workers in this process recording out of order could land it back on that ``seen``,
        and that pass would reseed destructively and drop the later write's just-published key for a
        tick. A late record also must not leave the held version alone: the write published its
        value just before, possibly over a newer sibling value a converge already read, so the
        namespace has to be re-read."""
        for ns, ver in bumped:
            held = self._state_versions.get(ns, 0)
            self._state_versions[ns] = ver if held == ver - 1 else self._new_stale_mark()

    # Process-wide source of stale marks: negative, so never a shared version (those start at 1), and
    # each drawn once. Only the event loop draws from it.
    _stale_marks: ClassVar[Iterator[int]] = itertools.count(-1, -1)

    def _new_stale_mark(self) -> int:
        """A held-version value that equals no shared version and no value this handle held before, so
        the namespace is re-read on the next converge and an in-flight converge sees it change."""
        return next(self._stale_marks)

    async def _bump_state_versions(
        self, conn: Any, namespaces: Iterable[str], now: float
    ) -> list[tuple[str, int]]:
        """Bump each distinct namespace's ``state_version`` row in ``conn``'s transaction, in sorted
        order, and return the versions bumped to.

        Every path that locks these rows takes them in one global order, so two engine shards (or two
        cluster nodes) bumping overlapping namespaces cannot deadlock on the ``state_version`` rows,
        as a first-appearance order could (BACKLOG #5984). The ``state`` rows a write or purge locks
        before this are not ordered here."""
        bumped: list[tuple[str, int]] = []
        for ns in sorted(set(namespaces)):
            row = await conn.fetchrow(
                "INSERT INTO state_version (namespace, version, updated_at) "
                "VALUES ($1, 1, $2) "
                "ON CONFLICT (namespace) DO UPDATE SET "
                "version = state_version.version + 1, updated_at = excluded.updated_at "
                "RETURNING version",
                ns,
                now,
            )
            assert row is not None, "state_version upsert returned no row"
            bumped.append((ns, int(row["version"])))
        return bumped

    async def converge_state_cache(self) -> list[str]:
        """Pull any newer shared transform-state writes into this node's local cache (Track B Step 6b).

        FOLLOWER read-through: read the per-namespace versions, and for each namespace whose version
        differs from the one this handle reflects, re-read THAT WHOLE namespace's rows from the shared
        state table (decrypt) and swap them into _state_cache. Returns the namespace names refreshed.
        Only called when clustered (coordinator.is_clustered()), so single-node never issues this read.

        Read-skew-safe ordering: the version scan runs FIRST, then each changed namespace's rows, so the
        recorded version is always ≤ the data freshness — the worst case is one harmless extra re-converge,
        never a skipped write. Decrypt every changed namespace into locals BEFORE mutating the cache, so a
        decrypt failure raises before any partial mutation (like :meth:`converge_reference_cache`).

        Unlike reference convergence (sets are written only by the leader, so a node never converges a set
        it also writes), transform state is written on EVERY node (one transform worker per inbound), so a
        local ``transform_handoff`` can commit + publish a new key to a namespace we are mid-converge on.
        Each pending entry therefore captures the per-node reflected version observed when its rows were
        read (``seen``); if a local write advanced that version before we mutate, the read snapshot is stale
        and the destructive del-then-reseed would transiently drop the just-committed local key (regressing
        ``_state_versions`` below the DB), so we MERGE the read rows non-destructively instead (never
        clobbering a newer local write) and leave the reflected version below the DB so the next tick does a
        clean reseed that reconciles any sibling deletes the merge skipped."""
        vrows = await self._fetchall("SELECT namespace, version FROM state_version")
        versions = {r["namespace"]: int(r["version"]) for r in vrows}
        pending: list[tuple[str, int, int | None, dict[str, Any]]] = []
        for ns, version in versions.items():
            seen = self._state_versions.get(ns)
            if seen != version:
                rows = await self._fetchall("SELECT key, value FROM state WHERE namespace=$1", ns)
                fresh = {
                    r["key"]: await cipher_call(
                        self._cipher, self._decode_state_cell, ns, r["key"], r["value"]
                    )
                    for r in rows
                }
                pending.append((ns, version, seen, fresh))
        refreshed: list[str] = []
        for ns, version, seen, fresh in pending:
            if self._state_versions.get(ns) == seen:
                # No local write intervened during our read → safe reseed. Write the fresh rows
                # FIRST, then drop the namespace's keys the read no longer holds (a sibling's
                # deletes/purges): a Handler thread reading mid-reseed then never misses a key that
                # is present, which the old drop-then-reseed order allowed.
                for k, v in fresh.items():
                    self._state_cache[(ns, k)] = v
                for ck in [c for c in self._state_cache if c[0] == ns and c[1] not in fresh]:
                    del self._state_cache[ck]
            else:
                # A local transform_handoff committed + published to THIS namespace during our read
                # window, advancing the DB version past `version`. A destructive reseed from the stale
                # `fresh` would drop that just-committed local key; merge non-destructively instead
                # (setdefault keeps any newer local value) so the sibling rows we read still land. We
                # deliberately record a stale mark, so the next tick does a clean reseed that
                # reconciles any sibling update or delete this merge kept a stale local value over.
                # Recording `version` was safe only while the local write always landed after the
                # scan; with engine shards writing at once it can land before it, and the scanned
                # version is then the shared one. `version - 1` is no better: a later own bump to
                # `version` would read as contiguous and raise the held version to the shared one
                # with the stale value still cached (BACKLOG #5984).
                for k, v in fresh.items():
                    if (ns, k) not in self._state_cache:  # setdefault would decrypt the kept value
                        self._state_cache[(ns, k)] = v
                version = self._new_stale_mark()
            self._state_versions[ns] = version
            refreshed.append(ns)
        return refreshed

    # `_backfill_audit_chain` was deleted with BACKLOG #1198 — see the SQLite twin for why.

    def audit_chain_unkeyed(self) -> bool:
        """See :meth:`~messagefoundry.store.store.MessageStore.audit_chain_unkeyed` (#1905)."""
        return self._audit_chain_unkeyed

    def audit_append_refusal(self) -> str | None:
        """See :meth:`~messagefoundry.store.store.MessageStore.audit_append_refusal` (#1916)."""
        return audit_append_refusal(self._audit_append_mac)

    def _audit_append_mac(self) -> tuple[bytes | None, AuditMacFn | None]:
        """The ``(key, mac)`` a NEW ``audit_log`` row is hashed with -- :func:`audit_append_secret`,
        shared by all three backends: the CURRENT range's key whenever this handle holds a keying
        secret (BACKLOG #1904), failing closed when that key is not held. See the SQLite twin."""
        return audit_append_secret(
            chain_keyed=self._audit_chain_keyed,
            range_key_id=self._audit_range_key_id,
            mac_keys=self._audit_mac_keys,
            mac_key=self._audit_mac_key,
            mac_fn=self._audit_mac_fn,
        )

    async def roll_audit_key_epoch(self) -> tuple[bool, str]:
        """``rotate-key``'s audit step -- see :func:`roll_audit_key_range` (BACKLOG #1904)."""
        return await roll_audit_key_range(self)

    def _audit_keyed_capable(self) -> bool:
        """Is a keying secret available? — an in-heap HMAC key (``aesgcm`` mode) OR an isolated-module MAC
        provider (``vault_transit`` mode, ADR 0138). Either keys the chain; neither leaves it keyless."""
        return self._audit_mac_key is not None or self._audit_mac_fn is not None

    async def _audit_rows(self, *, limit: int | None = None) -> list[Mapping[str, Any]]:
        """``AuditRangeHost`` primitive: every audit row, in ``seq`` order."""
        sql = (
            "SELECT id, seq, ts, actor, action, channel_id, detail, client, row_hash"
            " FROM audit_log ORDER BY seq"
        )
        if limit is not None:
            rows: list[Mapping[str, Any]] = await self._fetchall(sql + " LIMIT $1", limit)
        else:
            rows = await self._fetchall(sql)
        return rows

    async def _audit_genesis_row(self) -> Mapping[str, Any] | None:
        """``AuditRangeHost`` primitive: the row at ``seq = 1``, or ``None``."""
        rows: list[Mapping[str, Any]] = list(
            await self._fetchall(
                "SELECT id, seq, ts, actor, action, channel_id, detail, client, row_hash"
                " FROM audit_log WHERE seq = 1"
            )
        )
        return rows[0] if rows else None

    async def _audit_range_rows(self) -> list[Mapping[str, Any]]:
        """``AuditRangeHost`` primitive: every range row after the genesis row, in ``seq`` order."""
        rows: list[Mapping[str, Any]] = await self._fetchall(
            "SELECT seq, detail FROM audit_log WHERE action = $1 AND seq > 1 ORDER BY seq",
            AUDIT_KEY_EPOCH_ACTION,
        )
        return rows

    async def _encrypt_existing_rows(self) -> None:
        """Seal legacy plaintext in the cipher-covered columns when encryption is enabled (STORE-1 /
        WP-5), one (table, column) surface at a time, each in ONE transaction. A surface with its
        ``keyed_surface`` marker, or one that already holds ciphertext, is SEALED and its unmarked
        values are refused at read, not sealed (BACKLOG #1169, #3383). The SQLite twin documents why
        and when the marker is written; :meth:`_seal_surface` carries the mechanics."""
        if not self._cipher.encrypts:
            return
        # Version-agnostic anchor (M9): `mfenc:%` matches BOTH v1 and v2 ciphertext, so a v2 row is
        # recognised as already-encrypted and skipped — never re-wrapped.
        like = f"{_ENC_MARKER_PREFIX}%"
        total = 0
        for table, column in self._CIPHER_COLUMNS:
            # A message cell binds its channel and a preset's criteria its owner (#2593).
            total += await self._seal_surface(
                table,
                column,
                like,
                aad_cols=row_tag_columns(table, column),
                key_cols=("id",),
                aad_of=functools.partial(row_tag_aad, table, column),
            )
        # The `queue.payload` cell binds the row's routing fields (BACKLOG #2593).
        total += await self._seal_surface(
            "queue",
            "payload",
            like,
            aad_cols=QUEUE_TAG_COLUMNS,
            key_cols=("id",),
            aad_of=queue_row_aad,
            blank_where=f"payload = '' AND {LIVE_INLINE_ROW}",
        )
        total += await self._seal_surface("state", "value", like, aad_cols=("namespace", "key"))
        total += await self._seal_surface(
            "reference", "value", like, aad_cols=("name", "version", "key")
        )
        # The `response` table (composite PK + cipher columns — ADR 0013; resp_headers added in #154)
        # migrates each column.
        for col in ("body", "detail", "resp_headers"):
            total += await self._seal_surface(
                "response", col, like, aad_cols=("message_id", "destination_name", "response_seq")
            )
        # The `attachment_chunk` table (#149, ADR 0105) is cipher-covered (`ciphertext`) with the
        # composite PK (attachment_id, seq), so it can't ride the id-keyed loop either. Its ROTATION
        # pass already existed; this ON-OPEN pass did not, so a keyless→keyed transition left legacy
        # plaintext chunks unsealed on this backend while SQLite sealed them (BACKLOG #1169).
        # A SMALL batch, unlike every sibling above: each row is one DETACH_CHUNK_BYTES (1 MiB) slice
        # rather than a kilobyte-shaped value, so 500 would hold ~650 MiB resident at once while the
        # store is still opening.
        total += await self._seal_surface(
            "attachment_chunk",
            "ciphertext",
            like,
            aad_cols=("attachment_id", "seq"),
            batch=_ATTACHMENT_CHUNK_BATCH,
        )
        # BIGSERIAL-id tables bind to insert-time-known natural columns while the UPDATE targets `id`,
        # so a natural-column collision can never re-write the wrong row (ASVS 11.3.3).
        total += await self._seal_surface(
            "message_events",
            "detail",
            like,
            aad_cols=("message_id", "ts", "event"),
            key_cols=("id",),
        )
        total += await self._seal_surface(
            "connection_event",
            "reason",
            like,
            aad_cols=("connection", "ts", "kind"),
            key_cols=("id",),
        )
        total += await self._seal_surface(
            "alert_instance",
            "reason",
            like,
            aad_cols=("event_type", "connection"),
            key_cols=("id",),
        )
        if total:
            log.info("encrypted %d existing value(s) at rest", total)

    async def _seal_surface(
        self,
        table: str,
        column: str,
        like: str,
        *,
        aad_cols: tuple[str, ...],
        key_cols: tuple[str, ...] | None = None,
        aad_of: Callable[[Any], bytes] | None = None,
        blank_where: str | None = None,
        batch: int = 500,
    ) -> int:
        """Seal one (table, column) surface's legacy plaintext in ONE transaction; return the count.

        The SQLite twin (``MessageStore._seal_surface``) documents the three steps: decide whether
        the surface is sealed (its ``keyed_surface`` marker, or a marked value; BACKLOG #3383),
        reserve the whole burst on the AES-GCM bound first (ASVS 11.3.4), then write the marker, seal
        every batch and commit once. ``aad_cols`` rebuild the cell AAD; ``key_cols`` (default:
        ``aad_cols``) are what the UPDATE targets; ``aad_of`` builds the AAD from the row instead
        (the queue payload's routing tag, BACKLOG #2593); ``blank_where`` names the blank values that
        are real rows, which only a surface with no marker and no ciphertext seals (BACKLOG #3495).
        Identifiers are code constants; only the marker pattern is a parameter.

        The state read and the reservation run on their own pooled connections BEFORE the seal's
        transaction opens, because a reservation must commit independently of the seal it covers.
        An engine shard's peer can still key the surface in between. So the marker insert is the
        seal transaction's FIRST statement: a peer's uncommitted insert of the same key makes it
        wait, and a committed one makes it insert nothing, and then this open seals nothing."""
        keys = key_cols if key_cols is not None else aad_cols
        pending_where = f"{column} NOT LIKE $1 AND {column} <> ''"
        count_sql = f"SELECT COUNT(*) FROM {table} WHERE {pending_where}"
        strict = not allows_unmarked(self._cipher)
        keyed = await self._surface_keyed(table, column)
        pending = int(await self._fetchval(count_sql, like) or 0)
        blanks = 0
        if blank_where is not None and not keyed:
            blanks = int(
                await self._fetchval(f"SELECT COUNT(*) FROM {table} WHERE {blank_where}") or 0
            )
        is_sealed = keyed
        if (blanks or (pending and strict)) and not keyed:
            is_sealed = await self._surface_holds_ciphertext(table, column, like)
            if is_sealed:
                # As on SQLite: a peer may have sealed the rows between the count and the probe,
                # so count again rather than report its legitimate seal as a plant. A blank here
                # stays refused.
                blanks = 0
                pending = int(await self._fetchval(count_sql, like) or 0)
        if not (pending or blanks) or (strict and is_sealed):
            if pending:
                report_sealed_surface(log, self._cipher, table, column, pending)
            if not keyed:
                await self._execute(_INSERT_KEYED_MARKER, table, column, time.time())
            return 0
        await reserve_invocations_ahead(self._cipher, self.add_cipher_invocations, pending + blanks)
        select_cols = ", ".join(dict.fromkeys((*keys, *aad_cols)))
        where_keys = " AND ".join(f"{c}=${i + 2}" for i, c in enumerate(keys))
        sealed = 0
        # One transaction for the whole surface, marker included: asyncpg rolls it back on any
        # exception, so a crash or a failure part-way leaves the surface exactly as unsealed as it was.
        async with self._timed_acquire() as conn, conn.transaction():
            claimed = await conn.fetchval(_INSERT_KEYED_MARKER, table, column, time.time())
            if claimed is None and strict:
                # A peer keyed this surface after the reads above, so it sealed the legacy rows.
                # READ COMMITTED: this count sees the peer's committed seal.
                left = int(await conn.fetchval(count_sql, like) or 0)
                log.debug("cipher column %s.%s was keyed by another process", table, column)
                if left:
                    report_sealed_surface(log, self._cipher, table, column, left)
                return 0
            # The opt-out reseals plaintext, never a blank on a surface a peer keyed.
            seal_where = (
                f"({pending_where}) OR ({blank_where})"
                if blanks and claimed is not None
                else pending_where
            )
            while True:
                rows = await conn.fetch(
                    f"SELECT {select_cols}, {column} AS v FROM {table}"
                    f" WHERE {seal_where} LIMIT {int(batch)}",
                    like,
                )
                if not rows:
                    break
                async for chunk, sealed_values in seal_chunks(
                    self._cipher,
                    table,
                    column,
                    rows,
                    aad_cols=aad_cols,
                    aad_of=aad_of,
                    local_whole_page=False,
                ):
                    for value, r in zip(sealed_values, chunk, strict=True):
                        await conn.execute(
                            f"UPDATE {table} SET {column}=$1 WHERE {where_keys}",
                            value,
                            *(r[c] for c in keys),
                        )
                sealed += len(rows)
        # Top the reserve back up for whatever follows; the burst itself was reserved above.
        await self._charge_bound_batch()
        return sealed

    async def _surface_keyed(self, table: str, column: str) -> bool:
        """Whether ``table.column`` has its persisted ``keyed_surface`` marker (BACKLOG #3383)."""
        row = await self._fetchone(
            "SELECT 1 AS x FROM keyed_surface WHERE surface_table = $1 AND surface_column = $2",
            table,
            column,
        )
        return row is not None

    async def _surface_holds_ciphertext(self, table: str, column: str, like: str) -> bool:
        """Whether ``table.column`` holds at least one marked value: the data's own "sealed" signal."""
        row = await self._fetchone(
            f"SELECT 1 AS x FROM {table} WHERE {column} LIKE $1 LIMIT 1", like
        )
        return row is not None

    # --- the read-only cipher-cell walk (BACKLOG #1719) ----------------------
    # This dialect's reads; `store/base.py` says what the walk's reads share, and holds the one
    # read that is not dialect, `cipher_walk_surface_sealed`.

    async def cipher_walk_columns(self, tables: Sequence[str]) -> dict[str, frozenset[str]]:
        """The columns of each of ``tables`` this store's schema holds; an absent table is left out."""
        rows = await self._fetchall(
            "SELECT table_name, column_name FROM information_schema.columns"
            " WHERE table_schema = current_schema() AND table_name = ANY($1::text[])",
            list(tables),
        )
        found: dict[str, set[str]] = {}
        for r in rows:
            found.setdefault(str(r["table_name"]), set()).add(str(r["column_name"]))
        return {t: frozenset(c) for t, c in found.items()}

    async def cipher_walk_row_filtered(self, tables: Sequence[str]) -> frozenset[str]:
        """Those of ``tables`` whose rows row-level security may hide from this login (BACKLOG
        #1719 item 35): :func:`row_security_hides_rows` over ``pg_class`` and ``pg_roles``, read in
        the schema :meth:`cipher_walk_columns` reads. A table with no row there, a relation that
        is not an ordinary or partitioned table (a view or a foreign table can filter rows that
        no row-security flag shows), or a flag read as NULL, is named: a doubt reads as not
        audited whole, never as covered.

        A member of the owning role is read as not the owner, though PostgreSQL exempts one that
        inherits the role's privileges: that errs toward naming the table. A failed read is
        raised, for ``cipher_cells.server_row_filtered`` to judge."""
        from messagefoundry.store.cipher_cells import RowFilterAnswer

        names = list(dict.fromkeys(tables))
        if not names:
            return frozenset()
        rows = await self._fetchall(
            "SELECT t.name AS table_name, c.relkind::text AS relkind, c.relrowsecurity,"
            " c.relforcerowsecurity,"
            " (c.relowner = r.oid) AS owned, r.rolsuper, r.rolbypassrls"
            " FROM unnest($1::text[]) AS t(name)"
            " LEFT JOIN pg_catalog.pg_class c ON c.relname::text = t.name"
            " AND c.relnamespace = (SELECT n.oid FROM pg_catalog.pg_namespace n"
            " WHERE n.nspname = current_schema())"
            " LEFT JOIN pg_catalog.pg_roles r ON r.rolname = current_user",
            names,
        )
        # pg_class is unique on name and schema, so each table has at most one row. Only an
        # ordinary ('r') or partitioned ('p') table is read by its flags; any other relation, or
        # a name with no catalog row (a NULL relkind, or no row at all), is named as unseen.
        kinds = {str(r["table_name"]): r["relkind"] for r in rows}
        unseen = {t for t in names if kinds.get(t) not in ("r", "p")}
        by_rule = {
            str(r["table_name"])
            for r in rows
            if row_security_hides_rows(
                enabled=r["relrowsecurity"],
                forced=r["relforcerowsecurity"],
                owned=r["owned"],
                superuser=r["rolsuper"],
                bypass=r["rolbypassrls"],
            )
        }
        return RowFilterAnswer(unseen | (by_rule & set(names)), unseen)

    async def cipher_walk_keyed_surface(self) -> tuple[str, str] | None:
        """The first ``keyed_surface`` row, by name, or ``None``. The caller checks the catalog
        shows the table with both columns this reads."""
        row = await self._fetchone(
            "SELECT surface_table, surface_column FROM keyed_surface ORDER BY 1, 2 LIMIT 1"
        )
        return None if row is None else (str(row[0]), str(row[1]))

    async def cipher_walk_chunk(
        self,
        table: str,
        column: str,
        select: Sequence[str],
        order: Sequence[str],
        after: Sequence[Any] | None,
        limit: int,
        *,
        sealed_only: bool,
    ) -> list[tuple[Any, ...]]:
        """Up to ``limit`` rows of ``table`` whose ``column`` is not NULL, after the ``order`` key
        ``after`` (``None`` for the first chunk), in ``order``. Each row is the ``select`` values,
        then ``column``'s. ``sealed_only`` keeps a value only when it starts with the marker in any
        ASCII case, as ``cipher_cells._sealed_test`` reads one."""
        check_walk_identifiers(table, column, *select, *order)
        params: list[Any] = []

        def bind(value: Any) -> str:
            params.append(value)
            return f"${len(params)}"

        where = [f'"{column}" IS NOT NULL']
        if sealed_only:
            prefix = _ENC_MARKER_PREFIX.lower()
            where.append(f'lower(left("{column}", {bind(len(prefix))})) = {bind(prefix)}')
        if after is not None:
            keys = ", ".join(f'"{c}"' for c in order)
            where.append(f"({keys}) > ({', '.join(bind(v) for v in after)})")
        picked = ", ".join(f'"{c}"' for c in (*select, column))
        ordered = ", ".join(f'"{c}"' for c in order)
        sql = (
            f'SELECT {picked} FROM "{table}" WHERE {" AND ".join(where)}'
            f" ORDER BY {ordered} LIMIT {bind(int(limit))}"
        )
        return [tuple(r) for r in await self._fetchall(sql, *params)]

    # --- at-rest key rotation (PHI.md §3, ASVS 11.2.2) -----------------------

    async def _reencrypt_tagged_to_active(
        self,
        cipher: AesGcmCipher,
        active_like: str,
        batch: int,
        *,
        table: str,
        column: str,
        select: str,
        aad_of: Callable[[Any], bytes],
    ) -> int:
        """Re-seal an id-keyed cell whose tag binds more than the row id under the active key,
        rebinding each row's tag (``queue.payload``'s routing tag, a message cell's channel, a
        preset's owner; BACKLOG #2593). The SQLite twin documents it: ``select`` names the tag's
        columns, ``id`` among them; a cell that fails its own tag under a held key is left and counted
        in a WARNING; any other failure still stops the rotation; pages by ``id``. All identifiers are
        code constants."""
        total = skipped = 0
        after = ""
        while True:
            rows = await self._fetchall(
                f"SELECT {select}, {column} AS v FROM {table}"
                f" WHERE {column} NOT LIKE $1 AND {column} <> '' AND id > $2 ORDER BY id LIMIT $3",
                active_like,
                after,
                batch,
            )
            if not rows:
                break
            after = rows[-1]["id"]
            updates: list[tuple[str, str]] = []
            for r in rows:
                resealed = reseal_unless_tag_failure(cipher, r["v"], aad_of(r))
                if resealed is None:
                    skipped += 1
                else:
                    updates.append((resealed, r["id"]))
            if updates:
                async with self._timed_acquire() as conn, conn.transaction():
                    for new_value, rid in updates:
                        await conn.execute(
                            f"UPDATE {table} SET {column}=$1 WHERE id=$2", new_value, rid
                        )
                await self._charge_bound_batch()
                total += len(updates)
        if skipped:
            log.warning(
                "rotation left %d %s.%s value(s) that do not open under their own row's tag"
                " under a held key; no read opens them (BACKLOG #2593)",
                skipped,
                table,
                column,
            )
        return total

    async def reencrypt_to_active(self, *, batch: int = 500) -> int:
        """Re-encrypt every cipher-covered value under the **active** key — the key-rotation
        re-encrypt path (run offline via ``messagefoundry rotate-key``). Rewrites plaintext or
        retired-key values; skips values already under the active key (idempotent) and NULL/blank
        ones. A value no configured key can decrypt raises before any UPDATE (PHI is never dropped).
        Returns the number of values rewritten. Ported, not stubbed — Postgres supports rotation."""
        self._reseal_outcome = ResealOutcome()  # this run's alone (vault BACKLOG #5635)
        self._refused_by_pass = None
        cipher = self._cipher
        if not isinstance(cipher, AesGcmCipher):
            # BACKLOG #1165 (ASVS 11.2.2). Two very different cases used to share this return,
            # and the comment named only the harmless one. IdentityCipher means NO key is
            # configured, so there is genuinely nothing to rotate and 0 is the truthful answer.
            # Any OTHER non-AesGcmCipher -- today TransitCipher, whose keys live in Vault --
            # HOLDS keys this loop cannot rewrite, and answering 0 there made
            # `messagefoundry rotate-key` print "OK: re-encrypted 0 value(s) under the active
            # key" and exit 0 having rotated nothing. A rotation that silently rotates nothing
            # is precisely what 11.2.2's "keys replaceable with data re-encrypted" clause exists
            # to prevent, and on a first deployment an operator would believe it.
            #
            # NotImplementedError deliberately: `messagefoundry rotate-key` already catches it,
            # prints the message and exits 2, so the refusal reaches the operator as an error
            # rather than as a success with a zero in it.
            if not isinstance(cipher, IdentityCipher):
                raise NotImplementedError(
                    f"{type(cipher).__name__} cannot re-encrypt store values in place: its keys"
                    " are held by the provider, not by this engine, so rotation happens at the"
                    " provider. Reporting 0 rewritten values here would be indistinguishable"
                    " from a completed rotation (BACKLOG #1165, ASVS 11.2.2)."
                )
            return 0  # identity cipher (no key) -- nothing to rotate
        # Active-format prefix through the active key's fingerprint (M9): `mfenc:v1:<kid>:` or, for the
        # cell-bound writer, `mfenc:v4:<alg>:<kid>:<salt>:` (ADR 0196). Built off the cipher (not a baked-in
        # v1 prefix+keyid) so a v4-active rotation matches its own rows and the loop terminates.
        active_like = f"{cipher.active_marker_prefix}%"
        # BACKLOG #2592: the user re-seal pass first; store.py's reencrypt_to_active says why.
        # Vault BACKLOG #5635: a pre-flight read before any pass writes, so a refusal for a seal
        # under a key this run does not hold leaves the store as this method found it.
        preflight = classify_unrotated(self._row_sealer, await self._unrotated_seals())
        if preflight.unheld:
            self._reseal_outcome = preflight
            raise unheld_seal_refusal(preflight, before_writes=True)
        users = await self.reseal_user_records()
        report_user_reseal(*users)
        roles = await self.reseal_role_records()
        report_role_reseal(*roles)
        approvals = await self.reseal_approval_records()
        report_approval_reseal(*approvals)
        self._refused_by_pass = reseal_pass_refusals(users=users, roles=roles, approvals=approvals)
        # Vault BACKLOG #5635: what the passes left under another key, read again at the end;
        # store.py's twin says why.
        self._reseal_outcome = classify_unrotated(self._row_sealer, await self._unrotated_seals())
        if self._reseal_outcome.unheld:  # only a writer running alongside can make one now
            raise unheld_seal_refusal(self._reseal_outcome, before_writes=False)
        total = 0
        for table, column in self._CIPHER_COLUMNS:
            if is_row_tagged(table, column):
                # A message cell or a preset's criteria rebinds its row tag (BACKLOG #2593).
                total += await self._reencrypt_tagged_to_active(
                    cipher,
                    active_like,
                    batch,
                    table=table,
                    column=column,
                    select=", ".join(row_tag_columns(table, column)),
                    aad_of=functools.partial(row_tag_aad, table, column),
                )
                continue
            # A sealed account's secret is the user pass's alone; store.py's twin says why
            # (BACKLOG #5611).
            unsealed = " AND (authz_seal IS NULL OR authz_seal = '')" if table == "users" else ""
            while True:
                rows = await self._fetchall(
                    f"SELECT id, {column} AS v FROM {table}"
                    f" WHERE {column} NOT LIKE $1 AND {column} <> ''{unsealed} LIMIT $2",
                    active_like,
                    batch,
                )
                if not rows:
                    break
                # decrypt (via the keyring) → encrypt (active), rebinding the same cell AAD (ASVS 11.3.3),
                # up front so a CipherError (a prior key not supplied) propagates before any UPDATE — the
                # batch is all-or-nothing.
                updates = [
                    (
                        self._reencrypt_value(cipher, r["v"], cell_aad(table, column, r["id"])),
                        r["id"],
                    )
                    for r in rows
                ]
                async with self._timed_acquire() as conn, conn.transaction():
                    for new_value, rid in updates:
                        await conn.execute(
                            f"UPDATE {table} SET {column}=$1 WHERE id=$2", new_value, rid
                        )
                await self._charge_bound_batch()
                total += len(rows)
        # `queue.payload` rebinds the row's routing tag, old and new ciphertext alike (#2593).
        total += await self._reencrypt_tagged_to_active(
            cipher,
            active_like,
            batch,
            table="queue",
            column="payload",
            select=QUEUE_TAG_SELECT,
            aad_of=queue_row_aad,
        )
        total += await self._reencrypt_composite(
            cipher, "state", ("namespace", "key"), active_like, batch
        )
        total += await self._reencrypt_composite(
            cipher, "reference", ("name", "version", "key"), active_like, batch
        )
        # The `response` table (composite PK + cipher columns — ADR 0013; resp_headers #154) rotates each.
        for col in ("body", "detail", "resp_headers"):
            total += await self._reencrypt_composite(
                cipher,
                "response",
                ("message_id", "destination_name", "response_seq"),
                active_like,
                batch,
                value_col=col,
            )
        # `attachment_chunk` ciphertext (#149, ADR 0105) is cipher-covered with a composite PK
        # (attachment_id, seq) — rides the composite helper. Re-seals each detached-document chunk under
        # the active key, one at a time; the content-address id is over the PLAINTEXT (rotation-stable).
        total += await self._reencrypt_composite(
            cipher,
            "attachment_chunk",
            ("attachment_id", "seq"),
            active_like,
            min(batch, _ATTACHMENT_CHUNK_BATCH),
            value_col="ciphertext",
        )
        # `shared_body` is keyed by its content address `hash` (BACKLOG #5611). Nothing on this
        # backend fills it today (the _CIPHER_COLUMNS note), but the payload read opens a row here
        # whenever `queue.body_ref` names one, so a row under a retired key would be lost when that
        # key is dropped. A body can be MiB-shaped like a chunk, so it takes the chunk batch.
        total += await self._reencrypt_composite(
            cipher,
            "shared_body",
            ("hash",),
            active_like,
            min(batch, _ATTACHMENT_CHUNK_BATCH),
            value_col="body",
        )
        # BIGSERIAL-id tables bind to insert-time-known natural columns (id_keyed=True) — their own
        # composite rotation passes rebind the same AAD across a v1 to v4 or retired to active rotation.
        total += await self._reencrypt_composite(
            cipher,
            "message_events",
            ("message_id", "ts", "event"),
            active_like,
            batch,
            value_col="detail",
            id_keyed=True,
        )
        total += await self._reencrypt_composite(
            cipher,
            "connection_event",
            ("connection", "ts", "kind"),
            active_like,
            batch,
            value_col="reason",
            id_keyed=True,
        )
        total += await self._reencrypt_composite(
            cipher,
            "alert_instance",
            ("event_type", "connection"),
            active_like,
            batch,
            value_col="reason",
            id_keyed=True,
        )
        # BACKLOG #3472 (ADR 0213): each sealed secret-rotation fingerprint; store.py's twin says why.
        total += await self._reseal_rotation_fingerprints_to_active(cipher, active_like)
        if total:
            log.info("re-encrypted %d value(s) under the active key (rotation)", total)
        # BACKLOG #2592: a rotation ends every session; store.py's reencrypt_to_active says why.
        ended = await self._execute("DELETE FROM sessions")
        if ended:
            log.info("ended %d session(s): a store key rotation signs every operator out", ended)
        await self.recheck_reseal_outcome()
        return total

    async def _reencrypt_composite(
        self,
        cipher: AesGcmCipher,
        table: str,
        aad_cols: tuple[str, ...],
        active_like: str,
        batch: int,
        value_col: str = "value",
        id_keyed: bool = False,
    ) -> int:
        """Re-encrypt the ``value_col`` of a non-id-keyed table under the active key (the rotation parallel
        of :meth:`_seal_surface`), rebinding the SAME cell AAD (ASVS 11.3.3) so a retired-key v2 value
        decrypts, and a v1 value upgrades, under the exact AAD its write/read path uses. Decrypt→encrypt
        up front; a value no key can decrypt raises before any UPDATE. ``aad_cols`` are the cell's AAD
        columns; ``id_keyed=True`` makes the UPDATE target ``id`` instead of them (the BIGSERIAL
        tables, whose AAD binds insert-time-known natural columns)."""
        rotated = 0
        select_cols = ("id", *aad_cols) if id_keyed else aad_cols
        pk_select = ", ".join(select_cols)
        where = (
            "id=$2" if id_keyed else " AND ".join(f"{c}=${i + 2}" for i, c in enumerate(aad_cols))
        )
        while True:
            rows = await self._fetchall(
                f"SELECT {pk_select}, {value_col} AS v FROM {table}"
                f" WHERE {value_col} NOT LIKE $1 AND {value_col} <> '' LIMIT $2",
                active_like,
                batch,
            )
            if not rows:
                break
            updates = []
            for r in rows:
                aad = cell_aad(table, value_col, *[r[c] for c in aad_cols])
                where_vals = [r["id"]] if id_keyed else [r[c] for c in aad_cols]
                updates.append((self._reencrypt_value(cipher, r["v"], aad), where_vals))
            async with self._timed_acquire() as conn, conn.transaction():
                for new_value, where_vals in updates:
                    await conn.execute(
                        f"UPDATE {table} SET {value_col}=$1 WHERE {where}", new_value, *where_vals
                    )
            await self._charge_bound_batch()
            rotated += len(rows)
        return rotated

    async def _reseal_rotation_fingerprints_to_active(
        self, cipher: AesGcmCipher, active_like: str
    ) -> int:
        """Re-seal each sealed ``secret_rotation_meta.fingerprint`` under the active key (BACKLOG
        #3472). Mirrors MessageStore._reseal_rotation_fingerprints_to_active: one read, and a cell no
        key opens is left in place."""
        sealed, active = rotation_fingerprint_reseal_likes(active_like)
        rows = await self._fetchall(
            "SELECT secret_key, fingerprint FROM secret_rotation_meta"
            " WHERE fingerprint LIKE $1 AND fingerprint NOT LIKE $2",
            sealed,
            active,
        )
        updates = reseal_rotation_fingerprints(
            cipher, [(r["secret_key"], r["fingerprint"]) for r in rows]
        )
        if updates:
            async with self._timed_acquire() as conn, conn.transaction():
                for new_value, skey in updates:
                    await conn.execute(
                        "UPDATE secret_rotation_meta SET fingerprint=$1 WHERE secret_key=$2",
                        new_value,
                        skey,
                    )
            await self._charge_bound_batch()
        return len(updates)

    @staticmethod
    def _reencrypt_value(cipher: AesGcmCipher, stored: str, aad: bytes) -> str:
        """Decrypt (keyring — any key) then re-encrypt under the active key, rebinding the SAME cell AAD
        (ASVS 11.3.3) — the seam every untagged rotation loop funnels through so none can pair a
        mismatched decrypt/encrypt AAD; the tagged loops use ``reseal_unless_tag_failure``, the same
        pair (BACKLOG #5610). Mirrors MessageStore._reencrypt_value."""
        return cipher.encrypt(cipher.decrypt(stored, aad=aad), aad=aad)

    # --- internal write helpers ----------------------------------------------

    async def _event(
        self,
        conn: Any,
        message_id: str,
        event: str,
        destination: str | None,
        detail: str | None,
        now: float,
    ) -> None:
        """Append a ``message_events`` row, encrypting ``detail`` here so the cipher boundary lives in
        ONE place (mirrors MessageStore._event; ``detail`` is a declared cipher column). Callers pass
        plaintext — never pre-wrap with ``_enc``."""
        if not should_record_event(event, self._message_events):
            return  # #63 verbosity gate — floor events always pass; routine ones thinnable
        detail = safe_text(detail) if detail else detail  # PHI chokepoint (#120)
        await conn.execute(
            "INSERT INTO message_events (message_id, ts, event, destination, detail)"
            " VALUES ($1,$2,$3,$4,$5)",
            message_id,
            now,
            event,
            destination,
            (
                await self._aenc(
                    detail, aad=cell_aad("message_events", "detail", message_id, now, event)
                )
            ),
        )

    async def _record_delivered_key(
        self,
        conn: Any,
        *,
        outbox_id: str,
        message_id: str,
        destination_name: str | None,
        handler_name: str | None,
        now: float,
    ) -> None:
        """Write the H2 idempotency-ledger row for one just-completed outbound delivery, **inside the
        caller's open transaction** (Postgres twin of :meth:`MessageStore._record_delivered_key`).

        Only outbound rows deliver; ingress/routed completions (``destination_name`` NULL) are skipped.
        ``delivery_seq`` is ``1 + COUNT`` of prior ledger rows for the pair (a counter, not a unique
        id; :func:`delivery_key` takes its uniqueness from the ids). Stored row carries hashes + ids
        only — never a body/PHI. One row per outbox row INSTANCE (a double mark_done must not
        accumulate a second entry); ``ON CONFLICT DO NOTHING`` is the backstop on the key."""
        if destination_name is None:
            return
        already = await conn.fetchval(
            "SELECT 1 FROM delivered_keys WHERE outbox_id=$1 LIMIT 1", outbox_id
        )
        if already is not None:
            return
        control_id = await conn.fetchval("SELECT control_id FROM messages WHERE id=$1", message_id)
        seq = await conn.fetchval(
            "SELECT COUNT(*) + 1 FROM delivered_keys WHERE message_id=$1 AND destination_name=$2",
            message_id,
            destination_name,
        )
        key = delivery_key(
            control_id=control_id,
            message_id=message_id,
            outbox_id=outbox_id,
            destination_name=destination_name,
            handler_name=handler_name,
            delivery_seq=int(seq),
        )
        await conn.execute(
            "INSERT INTO delivered_keys"
            " (delivery_key, outbox_id, message_id, destination_name, delivery_seq, delivered_at)"
            " VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (delivery_key) DO NOTHING",
            key,
            outbox_id,
            message_id,
            destination_name,
            int(seq),
            now,
        )

    def _resolve_guard(self, first: int) -> tuple[str, list[Any]]:
        """``(sql_suffix, extra_args)`` for a TERMINAL resolve whose next free placeholder is ``$first``
        (ADR 0157 C1/C2).

        ``("", [])`` when unfenced — the emitted SQL is then CHARACTER-IDENTICAL to pre-0157 and the arg
        list is unchanged. That identity is the SQLite/single-node parity anchor, and it is pinned by
        ``test_unfenced_terminal_sql_is_character_identical``."""
        if self._leader_epoch is None:
            return "", []
        return (
            _EPOCH_GUARD_RESOLVE.format(k=first, h=first + 1),
            [self._lease_key, self._leader_epoch],
        )

    async def _exec_terminal(
        self,
        conn: Any,
        method: str,
        ids: tuple[str, ...],
        sql: str,
        *args: Any,
        checked: bool = True,
    ) -> None:
        """Run a TERMINAL resolve UPDATE, raising :class:`_FencedWrite` when the epoch fence rejected it.

        ``checked`` is False when no guard was spliced (no epoch armed). Unfenced, this does not read
        the rowcount at all — do not start: a zero rowcount there is the already-vanished-row case the
        callers treat as an idempotent no-op. ``mark_failed``'s retry branch does not come through here
        at all (ADR 0157 Amendment A): it reads its own rowcount, because a miss there is a no-op and
        must never raise the fence sentinel."""
        result = await conn.execute(sql, *args)
        if not checked or _rowcount(result) != 0:
            return
        raise _FencedWrite(method, ids)

    async def _after_fenced_write(self, exc: _FencedWrite) -> None:
        """Count, log, and RE-PEND after the H1 fence rejected a terminal resolve (ADR 0157 C3 + D1).

        The transaction is already rolled back by the time this runs. The re-pend happens in a FRESH
        transaction so the fence's own residue is a bounded DUPLICATE rather than an INFLIGHT row —
        which on Postgres is ~90s of ``reclaim_expired_leases`` latency and on SQL Server (which has NO
        periodic in-flight recovery at all) is an UNBOUNDED STRAND. ``release_claimed`` is
        ``status='inflight'``-guarded so it is idempotent and cannot disturb an already-resolved row, and
        it is the exact write C1 forbids FENCING — so re-pending here is invariant-legal by C1's own
        rule. Best-effort: a raise here leaves the row INFLIGHT for recovery (the pre-D1 state)."""
        self.fenced_writes += 1
        log.warning(
            "H1 FENCE rejected a terminal %s for %d row(s): this node holds leader_epoch %s but "
            "leader_lease has advanced. The write was rolled back WHOLE (no delivered_keys row, no "
            "message_events row, no finalize) and the row(s) re-pended for the current leader — an "
            "accepted duplicate, never a strand (ADR 0157 C1/C3/D1).",
            exc.method,
            len(exc.outbox_ids),
            self._leader_epoch,
        )
        try:
            await self.release_claimed(list(exc.outbox_ids))
        except Exception:  # noqa: BLE001 — recovery still covers the row; never mask the fence
            log.warning(
                "fenced %s: re-pend failed; row(s) left INFLIGHT for recovery",
                exc.method,
                exc_info=True,
            )

    async def _insert_message(
        self,
        conn: Any,
        mid: str,
        *,
        channel_id: str,
        raw: str,
        status: str,
        control_id: str | None,
        message_type: str | None,
        source_type: str | None,
        summary: str | None,
        metadata: str | None,
        error: str | None,
        now: float,
        origin: MessageOrigin,
        origin_actor: str | None = None,
    ) -> None:
        await conn.execute(
            "INSERT INTO messages"
            " (id, channel_id, received_at, source_type, control_id,"
            "  message_type, raw, status, error, summary, metadata, origin, origin_actor)"
            " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
            mid,
            channel_id,
            now,
            source_type,
            control_id,
            message_type,
            # BACKLOG #2593: every message cell is bound to the row's id AND its channel.
            (
                await self._aencrypt(
                    raw, aad=message_cell_aad("raw", message_id=mid, channel_id=channel_id)
                )
            ),
            status,
            (
                await self._aenc(
                    error, aad=message_cell_aad("error", message_id=mid, channel_id=channel_id)
                )
            ),
            # EF-3: MRN/name is PHI — ciphered at rest like the body
            (
                await self._aenc(
                    summary, aad=message_cell_aad("summary", message_id=mid, channel_id=channel_id)
                )
            ),
            (
                await self._aenc(
                    metadata,
                    aad=message_cell_aad("metadata", message_id=mid, channel_id=channel_id),
                )
            ),
            # vault BACKLOG #2615: plain by design, like control_id. A label and a username.
            origin.value,
            origin_actor,
        )

    async def _insert_outbound_row(
        self, conn: Any, mid: str, channel_id: str, dest_name: str, payload: str, now: float
    ) -> str:
        """Insert one ``stage='outbound'`` queue row (one message→destination delivery). Returns the
        generated queue-row id (ADR 0090 resend records it in ``resend_log``; the handoff loop ignores
        it). Callers must have taken the lane lock (:meth:`_lock_outbound_lanes`) for ``dest_name``."""
        # ingest-time (ADR 0009) + metrics only; per-lane FIFO orders by seq (BIGSERIAL) — ADR 0059.
        created_at = now
        row_id = uuid4().hex
        await conn.execute(
            "INSERT INTO queue"
            " (id, message_id, stage, channel_id, destination_name, payload,"
            "  status, attempts, next_attempt_at, created_at, updated_at)"
            " VALUES ($1,$2,$3,$4,$5,$6,$7,0,$8,$9,$10)",
            row_id,
            mid,
            Stage.OUTBOUND.value,
            channel_id,
            dest_name,
            (
                await self._aencrypt(
                    payload,
                    aad=queue_payload_aad(
                        row_id=row_id,
                        message_id=mid,
                        stage=Stage.OUTBOUND.value,
                        channel_id=channel_id,
                        destination_name=dest_name,
                        handler_name=None,
                        body_ref=None,
                    ),
                )
            ),
            OutboxStatus.PENDING.value,
            now,
            created_at,
            now,
        )
        return row_id

    async def _insert_routed_row(
        self, conn: Any, mid: str, channel_id: str, handler_name: str, payload: str, now: float
    ) -> None:
        """Insert one ``stage='routed'`` queue row (one handler assignment awaiting transform)."""
        # ingest-time (ADR 0009) + metrics only; per-lane FIFO orders by seq (BIGSERIAL) — ADR 0059.
        created_at = now
        # Hoist the row id so the payload binds to its own row tag (ASVS 11.3.3).
        row_id = uuid4().hex
        await conn.execute(
            "INSERT INTO queue"
            " (id, message_id, stage, channel_id, destination_name, handler_name, payload,"
            "  status, attempts, next_attempt_at, created_at, updated_at)"
            " VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,0,$8,$9,$10)",
            row_id,
            mid,
            Stage.ROUTED.value,
            channel_id,
            handler_name,
            (
                await self._aencrypt(
                    payload,
                    aad=queue_payload_aad(
                        row_id=row_id,
                        message_id=mid,
                        stage=Stage.ROUTED.value,
                        channel_id=channel_id,
                        destination_name=None,
                        handler_name=handler_name,
                        body_ref=None,
                    ),
                )
            ),
            OutboxStatus.PENDING.value,
            now,
            created_at,
            now,
        )

    async def _apply_state_op(
        self, conn: Any, namespace: str, key: str, value_json: str, message_id: str, now: float
    ) -> None:
        """Upsert one state entry within the current transaction (ON CONFLICT (namespace,key) — the
        Postgres equivalent of SQLite's INSERT OR REPLACE). ``value_json`` is JSON-encoded then
        cipher-encrypted so PHI never hits disk in the clear."""
        await conn.execute(
            "INSERT INTO state (namespace, key, value, set_at, message_id)"
            " VALUES ($1,$2,$3,$4,$5)"
            " ON CONFLICT (namespace, key) DO UPDATE SET"
            " value=excluded.value, set_at=excluded.set_at, message_id=excluded.message_id",
            namespace,
            key,
            await self._aencrypt(value_json, aad=cell_aad("state", "value", namespace, key)),
            now,
            message_id,
        )

    async def _insert_passthrough_child_pg(
        self,
        conn: Any,
        routed_id: str,
        parent_id: str,
        pt_channel: str,
        body: str,
        parent_meta: dict[str, Any],
        correlation_depth_cap: int,
        now: float,
        inherits: list[tuple[str, str]],
    ) -> bool:
        """Produce one PT child INGRESS row + message inside the caller's transaction (ADR 0013, gen.).

        Postgres twin of :meth:`MessageStore._insert_passthrough_child`, which says what
        ``inherits`` collects. Returns ``True`` if a child was produced, ``False`` if the depth cap
        was breached (no child; the caller records the parent ``ERROR`` via a dead marker). The child is a new, independent message (``source_type=
        'passthrough'``, its own content-addressed id, status ``RECEIVED`` per count-and-log), correlated
        to the parent. Idempotent re-run: the content-addressed id is pre-checked so a partial-then-
        recovered run does not double-inject. Depth is computed purely from the parent's immutable
        metadata → re-run-stable."""
        child_depth = int(parent_meta.get("correlation_depth", 0) or 0) + 1
        root = parent_meta.get("correlation_root_id") or parent_id
        if child_depth > correlation_depth_cap:
            # Depth-cap breach: produce NO child, log the breach on the parent. The caller still consumes
            # the routed row (the Send is "handled" — dead-lettered) and the parent finalizes ERROR via
            # the dead marker the caller records. Mirrors the ingress_handoff depth-cap branch.
            await self._event(
                conn,
                parent_id,
                "passthrough_dropped",
                pt_channel,
                f"depth cap ({child_depth} > {correlation_depth_cap})",
                now,
            )
            return False
        new_mid = MessageStore._passthrough_message_id(routed_id, pt_channel, body)
        exists = await conn.fetchval("SELECT 1 FROM messages WHERE id=$1", new_mid)
        if exists is None:
            child_meta = json.dumps(
                {
                    "correlation_id": parent_id,
                    "correlation_root_id": root,
                    "correlation_depth": child_depth,
                    "passthrough_from": parent_id,
                }
            )
            await self._insert_message(
                conn,
                new_mid,
                channel_id=pt_channel,
                raw=body,
                status=MessageStatus.RECEIVED.value,
                control_id=None,
                message_type=None,
                source_type="passthrough",
                summary=None,
                metadata=child_meta,
                error=None,
                now=now,
                origin=MessageOrigin.REINGRESS,
            )
            # Linked by the caller once every child of this transaction is made
            # (_inherit_attachments, BACKLOG #5099).
            inherits.append((new_mid, body))
            # ingest-time (ADR 0009) + metrics only; per-lane FIFO orders by seq (BIGSERIAL) — ADR 0059.
            ingress_created = now
            # Hoist the row id so the payload binds to its own row tag.
            pt_ingress_id = uuid4().hex
            await conn.execute(
                "INSERT INTO queue (id, message_id, stage, channel_id, destination_name,"
                " handler_name, payload, status, attempts, next_attempt_at, created_at,"
                " updated_at) VALUES ($1,$2,$3,$4,NULL,NULL,$5,$6,0,$7,$8,$9)",
                pt_ingress_id,
                new_mid,
                Stage.INGRESS.value,
                pt_channel,
                (
                    await self._aencrypt(
                        body,
                        aad=queue_payload_aad(
                            row_id=pt_ingress_id,
                            message_id=new_mid,
                            stage=Stage.INGRESS.value,
                            channel_id=pt_channel,
                            destination_name=None,
                            handler_name=None,
                            body_ref=None,
                        ),
                    )
                ),
                OutboxStatus.PENDING.value,
                now,
                ingress_created,
                now,
            )
            await self._event(
                conn,
                new_mid,
                "received",
                None,
                f"passthrough from {parent_id} -> {pt_channel}",
                now,
            )
            await self._event(
                conn,
                parent_id,
                "passthrough",
                pt_channel,
                f"-> {new_mid} depth {child_depth}",
                now,
            )
        return True

    async def _insert_passthrough_marker_pg(
        self,
        conn: Any,
        parent_id: str,
        channel_id: str,
        pt_name: str,
        produced: bool,
        now: float,
    ) -> None:
        """Stamp the parent's terminal disposition row for a Send-into-PT (ADR 0013, generalized).

        Postgres twin of :meth:`MessageStore._insert_passthrough_marker`. A single ``stage='outbound'``
        row sent to the PT inbound name, inserted already-terminal: ``done`` when the child was produced
        (→ parent finalizes ``PROCESSED``), or ``dead`` when the depth cap was breached (→ parent
        finalizes ``ERROR``). Never claimed (no delivery worker for a PT name; claims take ``pending``
        rows only), so it is inert; it exists solely so the finalizer counts the Send's outcome. The
        payload is the empty-body sentinel; ``next_attempt_at`` is ``now`` (terminal, never due)."""
        status = OutboxStatus.DONE.value if produced else OutboxStatus.DEAD.value
        # ingest-time (ADR 0009) + metrics only; per-lane FIFO orders by seq (BIGSERIAL) — ADR 0059.
        created_at = now
        # Hoist the row id so the (empty) marker payload binds to its own row tag.
        marker_id = uuid4().hex
        await conn.execute(
            "INSERT INTO queue (id, message_id, stage, channel_id, destination_name, handler_name,"
            " payload, status, attempts, next_attempt_at, created_at, updated_at)"
            " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,0,$9,$10,$11)",
            marker_id,
            parent_id,
            Stage.OUTBOUND.value,
            channel_id,
            pt_name,
            PASSTHROUGH_MARKER_HANDLER,  # the stamp replay keys on (BACKLOG #1580)
            (
                await self._aencrypt(
                    "",
                    aad=queue_payload_aad(
                        row_id=marker_id,
                        message_id=parent_id,
                        stage=Stage.OUTBOUND.value,
                        channel_id=channel_id,
                        destination_name=pt_name,
                        handler_name=PASSTHROUGH_MARKER_HANDLER,
                        body_ref=None,
                    ),
                )
            ),
            status,
            now,
            created_at,
            now,
        )
        if produced:
            await self._event(conn, parent_id, "delivered", pt_name, "passthrough re-ingress", now)
        else:
            await self._event(conn, parent_id, "dead", pt_name, "passthrough depth cap", now)

    @staticmethod
    def _lane_col(stage: str) -> str:
        """The FIFO/depth lane column for a stage (code-controlled literal): ``channel_id`` for
        ingress/routed/response, ``destination_name`` for outbound."""
        return (
            "channel_id"
            if stage in (Stage.INGRESS.value, Stage.ROUTED.value, Stage.RESPONSE.value)
            else "destination_name"
        )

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
    ) -> str:
        """Atomically persist an inbound message and its per-destination outbound rows directly — the
        pre-staged-pipeline single-step write (kept for tests and any single-dispatcher path). With
        ``deliveries`` the message is ``ROUTED``; with none it is ``UNROUTED``."""
        now = time.time() if now is None else now
        mid = uuid4().hex
        status = MessageStatus.ROUTED.value if deliveries else MessageStatus.UNROUTED.value
        async with self._timed_acquire() as conn, conn.transaction():
            # ADR 0090 writer-funnel (same as the handoff paths).
            await self._lock_outbound_lanes(conn, (d for d, _ in deliveries))
            await self._insert_message(
                conn,
                mid,
                channel_id=channel_id,
                raw=raw,
                status=status,
                control_id=control_id,
                message_type=message_type,
                source_type=source_type,
                summary=summary,
                metadata=metadata,
                error=None,
                now=now,
                origin=MessageOrigin.PARTNER,
            )
            for dest_name, payload in deliveries:
                await self._insert_outbound_row(conn, mid, channel_id, dest_name, payload, now)
            await self._event(conn, mid, "received", None, f"{len(deliveries)} destination(s)", now)
        return mid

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
    ) -> str:
        """Log an inbound message that isn't routed (``FILTERED`` or parse/validation ``ERROR``),
        stored with no queue rows so an operator still sees exactly what arrived."""
        error = safe_text(error) if error else error  # PHI chokepoint (#120)
        now = time.time() if now is None else now
        mid = uuid4().hex
        event = "error" if status is MessageStatus.ERROR else "filtered"
        async with self._timed_acquire() as conn, conn.transaction():
            await self._insert_message(
                conn,
                mid,
                channel_id=channel_id,
                raw=raw,
                status=status.value,
                control_id=control_id,
                message_type=message_type,
                source_type=source_type,
                summary=summary,
                metadata=metadata,
                error=error,
                now=now,
                origin=MessageOrigin.PARTNER,
            )
            await self._event(conn, mid, event, None, error, now)
        return mid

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
        """Durably persist a freshly-received raw message to the **ingress stage** — the staged
        pipeline's ACK-on-receipt boundary (ADR 0001). In one transaction: insert the message
        (status ``RECEIVED``) and a single ``stage='ingress'`` queue row holding the raw body. Once
        this returns the message is durable and the inbound may be ACKed. Returns the message id.

        ``attachment_refs`` (#149, ADR 0105 Phase 4) are the content addresses of documents the ingress
        detach lifted out of ``raw`` into the attachment substrate (``put_attachment``, which committed
        them at ``refcount=0``). Each distinct ref is **increffed in this same transaction** as the
        skeleton row — the two-object commit's second half — AND its ``message_attachment`` linkage row is
        inserted (Phase 3a). A missing ref fails loud → the whole ingress rolls back → no ACK for a body
        we couldn't reference. Empty/None → the byte-identical no-detach path."""
        audit = require_ingress_audit(audit, origin, origin_actor)  # BACKLOG #5071, #6589
        now = time.time() if now is None else now
        mid = uuid4().hex
        # Distinct refs only: a skeleton naming the same content-addressed document twice increfs it once
        # (== its live join rows), so a later release decrefs by the same count.
        # Sorted, so the increfs below take the attachment header locks in content-address order,
        # the order a child's inheritance takes them in (BACKLOG #5099, _inherit_attachments).
        refs = sorted(set(attachment_refs or ()))
        async with (
            AuditedWrite(now) as written,
            self._timed_acquire() as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            await self._insert_message(
                conn,
                mid,
                channel_id=channel_id,
                raw=raw,
                status=MessageStatus.RECEIVED.value,
                control_id=control_id,
                message_type=message_type,
                source_type=source_type,
                summary=summary,
                metadata=metadata,
                error=None,
                now=now,
                origin=origin,
                origin_actor=origin_actor,
            )
            # ingest-time (ADR 0009) + metrics only; FIFO orders by seq (BIGSERIAL) — ADR 0059.
            ingress_created_at = now
            # Hoist the row id so the ingress payload binds to its own row tag.
            ingress_row_id = uuid4().hex
            await conn.execute(
                "INSERT INTO queue"
                " (id, message_id, stage, channel_id, destination_name, payload,"
                "  status, attempts, next_attempt_at, created_at, updated_at)"
                " VALUES ($1,$2,$3,$4,NULL,$5,$6,0,$7,$8,$9)",
                ingress_row_id,
                mid,
                Stage.INGRESS.value,
                channel_id,
                (
                    await self._aencrypt(
                        raw,
                        aad=queue_payload_aad(
                            row_id=ingress_row_id,
                            message_id=mid,
                            stage=Stage.INGRESS.value,
                            channel_id=channel_id,
                            destination_name=None,
                            handler_name=None,
                            body_ref=None,
                        ),
                    )
                ),
                OutboxStatus.PENDING.value,
                now,
                ingress_created_at,
                now,
            )
            await self._event(conn, mid, "received", None, "ingress", now)
            # #149 two-object commit: incref each detached attachment AND record its
            # message→attachment linkage row in THIS transaction (same commit as the skeleton row).
            # put_attachment already committed the chunks at refcount 0; a missing row here means it
            # was GC'd/never stored, so fail loud (the transaction rolls back → no ACK). `refs` is
            # de-duplicated, so the message_attachment PK never conflicts and the refcount is bumped
            # once per distinct ref (== its live join rows).
            for ref in refs:
                result = await conn.execute(
                    "UPDATE attachment SET refcount = refcount + 1 WHERE id=$1", ref
                )
                if _rowcount(result) == 0:
                    raise KeyError(f"attachment {ref!r} not found for ingress incref")
                await conn.execute(
                    "INSERT INTO message_attachment (message_id, attachment_id) VALUES ($1,$2)",
                    mid,
                    ref,
                )
            if audit is not None:  # an operator's inject (BACKLOG #2624); a live receipt has none
                await self._append_operator_audit(conn, written, audit, mid)
        return mid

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
        """Advance a message from ingress to outbound in one transaction (the Step-A combined
        primitive): consume the in-flight ingress row, insert one outbound row per delivery, set the
        post-router ``disposition``. Idempotent: ``False`` (no-op) if the ingress row was already
        consumed by a prior run."""
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn:  # noqa: SIM117
            async with conn.transaction():
                # ADR 0090 writer-funnel: lock every destination lane this txn writes (sorted, before seq
                # assignment) so commit-order == seq-order and a concurrent resend can't be claimed ahead.
                await self._lock_outbound_lanes(conn, (d for d, _ in deliveries))
                deleted = await conn.fetchval(
                    "DELETE FROM queue WHERE id=$1 AND stage=$2 AND status=$3 RETURNING id",
                    ingress_id,
                    Stage.INGRESS.value,
                    OutboxStatus.INFLIGHT.value,
                )
                if deleted is None:
                    return False  # already handed off (crash-restart) — idempotent no-op
                for dest_name, payload in deliveries:
                    await self._insert_outbound_row(
                        conn, message_id, channel_id, dest_name, payload, now
                    )
                await conn.execute(
                    "UPDATE messages SET status=$1 WHERE id=$2", disposition.value, message_id
                )
                event = {
                    MessageStatus.ROUTED: "routed",
                    MessageStatus.FILTERED: "filtered",
                    MessageStatus.UNROUTED: "unrouted",
                }.get(disposition, "routed")
                await self._event(
                    conn,
                    message_id,
                    event,
                    None,
                    f"{len(deliveries)} destination(s)",
                    now,
                )
        return True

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
        """Advance a message from the ingress stage to the **routed** stage (the router half of the
        split pipeline): consume the in-flight ingress row, insert one ``stage='routed'`` row per
        selected handler (in handler-list order — same-txn rows get increasing ``seq``, preserving
        order), set the intermediate ``disposition`` (``ROUTED``/``UNROUTED``). Idempotent: ``False``
        if the ingress row was already consumed."""
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction():
            deleted = await conn.fetchval(
                "DELETE FROM queue WHERE id=$1 AND stage=$2 AND status=$3 RETURNING id",
                ingress_id,
                Stage.INGRESS.value,
                OutboxStatus.INFLIGHT.value,
            )
            if deleted is None:
                return False  # already handed off (crash-restart) — idempotent no-op
            for handler_name, payload in handlers:
                await self._insert_routed_row(
                    conn, message_id, channel_id, handler_name, payload, now
                )
            await conn.execute(
                "UPDATE messages SET status=$1 WHERE id=$2", disposition.value, message_id
            )
            event = "routed" if disposition is MessageStatus.ROUTED else "unrouted"
            await self._event(conn, message_id, event, None, f"{len(handlers)} handler(s)", now)
        return True

    @dead_letters_on_cell_tag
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
        """Advance one handler assignment from the **routed** stage to outbound (the transform half of
        the split pipeline): consume the in-flight routed row, insert one outbound row per delivery,
        apply each declared state write (ADR 0005) atomically with them, then let the finalizer
        recompute the terminal disposition (this method never writes ``messages.status``). State
        exactly-once: each op upserts by (namespace,key) inside this same transaction; the read cache
        is updated only after commit. Idempotent: ``False`` if the routed row was already consumed.

        **Pass-through re-ingress (ADR 0013, generalized).** ``pt_deliveries`` are the handler's
        ``Send``\\ s whose target is an internal **pass-through (PT) inbound** (not an outbound). For
        each, this produces — **in this same transaction** — a new INGRESS-stage child message on the
        PT channel (a content-addressed id; ``RECEIVED`` per count-and-log; correlated to the parent),
        plus a single already-terminal outbound marker row on *this* (parent) message sent to the PT
        inbound name, so the parent finalizes ``PROCESSED`` (the Send was delivered into the PT) rather
        than collapsing to ``FILTERED``. A ``correlation_depth`` breach drops the child and dead-letters
        the parent's marker (``ERROR``). Byte-identical to the pre-feature path when ``pt_deliveries`` is
        empty. Mirrors :class:`MessageStore` (SQLite) exactly."""
        now = time.time() if now is None else now
        applied: list[tuple[tuple[str, str], Any]] = []
        async with self._timed_acquire() as conn:  # noqa: SIM117
            async with conn.transaction(isolation=_FINALIZE_ISOLATION):
                # ADR 0090 writer-funnel: lock the outbound lanes this txn writes (sorted, before seq
                # assignment, before the later finalize lock) so commit-order == seq-order per lane.
                await self._lock_outbound_lanes(conn, (d for d, _ in deliveries))
                deleted = await conn.fetchval(
                    "DELETE FROM queue WHERE id=$1 AND stage=$2 AND status=$3 RETURNING id",
                    routed_id,
                    Stage.ROUTED.value,
                    OutboxStatus.INFLIGHT.value,
                )
                if deleted is None:
                    return False  # already handed off (crash-restart) — idempotent no-op
                for dest_name, payload in deliveries:
                    await self._insert_outbound_row(
                        conn, message_id, channel_id, dest_name, payload, now
                    )
                # Pass-through re-ingress (ADR 0013, generalized): produce each PT child + the parent's
                # terminal marker IN THIS same transaction as the routed-row DELETE, so the handoff is
                # atomic and re-run-idempotent. Read the parent's correlation lineage once (absent →
                # depth 0).
                # Read the message's current metadata ONCE if either PT re-ingress or SetMeta needs it.
                pmeta_json: str | None = None
                # Bound to the message row's own channel (BACKLOG #2593); a cell that fails that
                # tag raises CellTagError, and the decorator dead-letters the routed row.
                msg_channel = channel_id
                if pt_deliveries or meta_ops:
                    prow = await conn.fetchrow(
                        "SELECT channel_id, metadata FROM messages WHERE id=$1", message_id
                    )
                    if prow is not None:
                        msg_channel = str(prow["channel_id"])
                        pmeta_json = await cipher_call(
                            self._cipher,
                            open_message_cell,
                            self._cipher,
                            "metadata",
                            prow["metadata"],
                            message_id=message_id,
                            channel_id=msg_channel,
                        )
                if pt_deliveries:
                    parent_meta: dict[str, Any] = {}
                    if pmeta_json:
                        # BACKLOG #5758: refuse only a cell that would make the child's own reads
                        # raise, by running them; a valid non-object still reads as no lineage.
                        # Raised outside the except: json's error holds the whole cell.
                        unreadable = False
                        try:
                            loaded = json.loads(pmeta_json)
                            if isinstance(loaded, dict):
                                child_depth = int(loaded.get("correlation_depth", 0) or 0) + 1
                                str(child_depth)  # the child's cap branch formats it
                                if child_depth <= correlation_depth_cap:  # else no child is encoded
                                    json.dumps(
                                        {
                                            "correlation_id": message_id,
                                            "correlation_root_id": loaded.get("correlation_root_id")
                                            or message_id,
                                            "correlation_depth": child_depth,
                                            "passthrough_from": message_id,
                                        }
                                    )
                                parent_meta = loaded
                        except (ValueError, TypeError, OverflowError, RecursionError):
                            unreadable = True
                        if unreadable:
                            # A keyless open hands an mfenc: cell back unchanged: the engine's
                            # fault, so the runner re-pends the row rather than dead-lettering it.
                            if (
                                pmeta_json.startswith(_ENC_MARKER_PREFIX)
                                and not self._cipher.encrypts
                            ):
                                raise StoreKeylessError(
                                    "store table 'messages' carries encrypted metadata (mfenc:"
                                    " markers) but no store encryption key is configured; set"
                                    " MEFOR_STORE_ENCRYPTION_KEY to the key that wrote it"
                                    " (fail-closed)"
                                )
                            err = UnreadableParentMetadataError(
                                "messages", "metadata", message_id, msg_channel
                            )
                            log.warning("%s; the handoff was refused", str(err))
                            raise err
                    inherits: list[tuple[str, str]] = []
                    for pt_name, body in pt_deliveries:
                        produced = await self._insert_passthrough_child_pg(
                            conn,
                            routed_id,
                            message_id,
                            pt_name,
                            body,
                            parent_meta,
                            correlation_depth_cap,
                            now,
                            inherits,
                        )
                        await self._insert_passthrough_marker_pg(
                            conn, message_id, channel_id, pt_name, produced, now
                        )
                    # Every child's documents in one pass, in content-address order (BACKLOG #5099).
                    await self._inherit_attachments(conn, message_id, inherits)
                # Sorted by (namespace, key) only, as SQL Server does: one lock order across
                # concurrent handoffs (BACKLOG #5758). The values do not order; the sort is stable.
                for namespace, key, value in sorted(state_ops, key=lambda op: (op[0], op[1])):
                    value_json = json.dumps(value)
                    await self._apply_state_op(conn, namespace, key, value_json, message_id, now)
                    applied.append(((namespace, key), value))
                # SetMeta (ADR 0081, #150): merge the user bag under messages.metadata."user" in THIS
                # same transaction — crash before commit leaves no metadata; a re-run re-derives it.
                # Sealed here, written after the finalizer: see _maybe_finalize_message below.
                sealed_meta: str | None = None
                if meta_ops:
                    merged = merge_user_metadata(pmeta_json, meta_ops, row_id=message_id)
                    sealed_meta = await self._aenc(
                        merged,
                        aad=message_cell_aad(
                            "metadata", message_id=message_id, channel_id=msg_channel
                        ),
                    )
                # Track B Step 6b: bump each DISTINCT namespace's version IN THE SAME txn as its writes —
                # atomic, so a follower that sees the new version is guaranteed the rows are committed.
                # Gated on clustered (single-node never writes state_version → byte-identical). Idempotent
                # on a crash-restart: a re-run returns False above (the routed row is gone) before reaching
                # here, so the bump never double-applies.
                bumped: list[tuple[str, int]] = []
                if self._cluster_state_convergence and state_ops:
                    bumped = await self._bump_state_versions(
                        conn, (n for n, _, _ in state_ops), now
                    )
                total_targets = len(deliveries) + len(pt_deliveries)
                await self._event(
                    conn,
                    message_id,
                    "transformed",
                    None,
                    f"{total_targets} destination(s)",
                    now,
                )
                # #233 (ADR 0111): one not_deployed event per Send declined because its target is
                # present-but-not-deployed — written HERE, in the same transaction and BEFORE the
                # finalizer, so it is both the durable count-and-log record of the skipped leg and the
                # persisted signal the finalizer reads to emit NOT_DEPLOYED rather than FILTERED.
                for dest in declined:
                    await self._event(
                        conn, message_id, NOT_DEPLOYED_EVENT, dest, not_deployed_detail(dest), now
                    )
                # H-8: serialize per-message finalize on the advisory lock, then recompute on a fresh
                # snapshot. The lock is taken inside this txn, so it auto-releases at commit.
                await self._maybe_finalize_message(conn, message_id, now)
                if sealed_meta is not None:
                    # After the finalizer, so the message row is locked under the finalize lock, the
                    # order every finalizer and resend_to take them in; a row lock taken first could
                    # deadlock them. The seal ran before the lock, which never waits on the cipher.
                    await conn.execute(
                        "UPDATE messages SET metadata=$1 WHERE id=$2", sealed_meta, message_id
                    )
        # Commit succeeded → publish the committed state writes to the read-through cache.
        self._publish_state_cache(applied)
        # The writer records its own new per-namespace versions so its own converge_state_cache() skips
        # re-reading the namespaces it just wrote (Track B Step 6b).
        self._record_own_state_bumps(bumped)
        return True

    # --- transform-state / reference views (ADR 0005 / 0006) -----------------

    def state_view(self) -> Mapping[tuple[str, str], Any]:
        """A read-only, live window onto the transform-state read-through cache (ADR 0005)."""
        return MappingProxyType(self._state_cache)

    def reference_view(self) -> Mapping[str, Mapping[str, Any]]:
        """A read-only, live window onto the active reference snapshots (ADR 0006)."""
        return MappingProxyType(self._reference_cache)

    async def write_reference_snapshot(
        self, *, name: str, version: str, rows: Mapping[str, Any]
    ) -> None:
        """Materialize a new reference snapshot and atomically make it active (ADR 0006). In one
        transaction: drop the set's prior rows, insert the new snapshot (each value JSON-encoded then
        encrypted), and upsert the ``reference_version`` pointer. The read cache swaps only after
        commit, so a failed sync leaves the last-good snapshot live. Ported, not stubbed."""
        encoded = [(k, encode_reference_value(v)) for k, v in rows.items()]
        encrypted = [
            (
                name,
                version,
                k,
                (
                    await self._aencrypt(
                        text,
                        aad=cell_aad("reference", "value", name, version, k),
                    )
                ),
            )
            for k, text in encoded
        ]
        async with self._timed_acquire() as conn, conn.transaction():
            await conn.execute("DELETE FROM reference WHERE name=$1", name)
            for n, ver, k, v in encrypted:
                await conn.execute(
                    "INSERT INTO reference (name, version, key, value) VALUES ($1,$2,$3,$4)",
                    n,
                    ver,
                    k,
                    v,
                )
            await conn.execute(
                "INSERT INTO reference_version (name, version, synced_at, row_count)"
                " VALUES ($1,$2,$3,$4)"
                " ON CONFLICT (name) DO UPDATE SET"
                " version=excluded.version, synced_at=excluded.synced_at,"
                " row_count=excluded.row_count",
                name,
                version,
                time.time(),
                len(encrypted),
            )
        # Commit succeeded → swap the active snapshot in the read cache (sealed, BACKLOG #1174) and
        # record the active version so a follower's converge_reference_cache() (Track B Step 6) can tell
        # this node already reflects it (no needless re-load on the node that just wrote it).
        self._reference_cache[name] = sealed_reference_set(name, encoded)
        self._reference_versions[name] = version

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
    ) -> list[OutboxItem]:
        """Atomically claim up to ``limit`` due rows at ``stage`` (UNORDERED — skips a backing-off row
        to drain others), marking them ``inflight`` and bumping ``attempts``, via a single
        ``FOR UPDATE SKIP LOCKED`` CTE so concurrent workers don't block or double-claim. An
        undecryptable payload is dead-lettered and dropped (poison-row containment), not raised.
        A negative ``limit`` is refused (BACKLOG #5723). ``updated_at`` is the claim's stamp, and
        ``held_out`` receives its refs (BACKLOG #5723 design M1 and M3, :meth:`_open_per_lane`)."""
        check_claim_limit("limit", limit, 0)
        now = time.time() if now is None else now
        stamp = self._stamp(now)
        lease_until = now + self._settings.lease_ttl_seconds  # Track B Step 2: stamp the lease
        claim_args: list[Any] = [
            stage,  # $1
            OutboxStatus.PENDING.value,  # $2
            now,  # $3 (due cutoff)
            channel_id,  # $4
            destination_name,  # $5
            limit,  # $6
            OutboxStatus.INFLIGHT.value,  # $7
            self._owner,  # $8
            lease_until,  # $9
            stamp,  # $10 (updated_at: the claim stamp, BACKLOG #5723)
        ]
        # H1 FENCING TOKEN (ADR 0157 C5) — the UNORDERED claim is fenced exactly like the three FIFO
        # claims: a superseded ex-leader's UPDATE matches 0 rows and it claims nothing. When fenced, the
        # lease key + held epoch ride as $11/$12.
        epoch_guard = ""
        if self._leader_epoch is not None:
            epoch_guard = _EPOCH_GUARD_CLAIM.format(k=11, h=12)
            claim_args.extend([self._lease_key, self._leader_epoch])
        # All filters are bound; explicit ::text casts let asyncpg type the optional-filter idiom.
        # The guard rides the UPDATE, not the CTE: that is placement parity with all three FIFO claims,
        # and it evaluates in the same snapshot as the write it gates. The honest cost of that choice is
        # that a fenced claim's CTE still briefly SKIP LOCKED-hides those rows from a concurrent claimer;
        # transient and self-correcting (the txn ends immediately), so it is accepted rather than hidden.
        # `attempts` is untouched either way — a declined claim consumes no retry.
        sql = (
            "WITH due AS ("
            " SELECT id FROM queue"
            " WHERE stage=$1 AND status=$2 AND next_attempt_at<=$3"
            " AND ($4::text IS NULL OR channel_id=$4)"
            " AND ($5::text IS NULL OR destination_name=$5)"
            " ORDER BY next_attempt_at LIMIT $6 FOR UPDATE SKIP LOCKED"
            ")"
            " UPDATE queue q SET status=$7, attempts=attempts+1, updated_at=$10,"
            " owner=$8, lease_expires_at=$9"
            f" FROM due WHERE q.id=due.id{epoch_guard} RETURNING q.*"
        )
        rows = await self._fetchall(sql, *claim_args)
        return await self._open_per_lane(rows, now, stamp, fifo=False, held_out=held_out)

    def _stamp(self, now: float) -> float:
        """The next claim stamp (BACKLOG #5723 design M1), unique within this store instance."""
        stamp = self._last_claim_stamp = next_claim_stamp(self._last_claim_stamp, now)
        return stamp

    async def _open_per_lane(
        self,
        rows: Sequence[Any],
        now: float,
        stamp: float,
        *,
        fifo: bool,
        held_out: list[ClaimRef] | None,
    ) -> list[OutboxItem]:
        """Open the rows a per-lane claim committed under ``stamp``, in order, after its commit
        (BACKLOG #5723); the SQLite twin, :meth:`MessageStore._open_per_lane`, gives the full
        contract. Every claimed ref goes into ``held_out`` first. A row refused for its own
        content is dead-lettered (its own txn) and dropped; any other open failure sets the row
        aside, with every later row when ``fifo``. An ``Exception`` that escapes, a set-aside write
        that failed or that a fenced row refused, leaves every row for the holder and is raised
        with no cause or context."""
        if held_out is not None:
            held_out.extend((r["id"], stamp) for r in rows)
        items: list[OutboxItem] = []
        item: OutboxItem | None = None
        escaped: Exception | None = None
        try:
            for i, row in enumerate(rows):
                try:
                    item = await cipher_call(self._cipher, self._outbox_item, row)
                    items.append(replace(item, claim_stamp=stamp))
                except Exception as exc:  # noqa: BLE001 -- settled by the shared rule (#5723)
                    if await self._dead_letter_unopenable(row, exc) is None:
                        continue
                    if fifo:
                        await self._set_aside_claimed(rows[i:], now, stamp)
                        break  # set aside with the rest of the lane: never deliver past it
                    await self._set_aside_claimed([row], now, stamp)
        except Exception as exc:  # noqa: BLE001 -- raised bare below, after the bodies are gone
            items.clear()  # no opened body stays reachable from the error's frames
            item = None
            escaped = exc
        if escaped is not None:
            try:
                raise_bare(escaped)
            finally:
                escaped = None
        return items

    def set_leader_epoch(self, epoch: int | None, *, lease_key: str | None = None) -> None:
        # H1: the engine pushes the held leader epoch + lease key here on promotion (read from the
        # coordinator — the store never imports it, ARCH-6). Stamps cached state only; the next claim or
        # terminal resolve validates it inside that statement's own txn.
        # epoch=None OMITS BOTH GUARDS ENTIRELY — None means NO FENCE, not a safe null token. That is why
        # _stop_graph deliberately does NOT clear it on demotion (ADR 0157 C4): clearing would DISARM the
        # guard at exactly the moment a superseded ex-leader may still be mid-teardown and mid-write.
        self._leader_epoch = epoch
        self._lease_key = lease_key

    async def claim_next_fifo(
        self,
        name: str,
        now: float | None = None,
        *,
        stage: str = Stage.OUTBOUND.value,
        held_out: list[ClaimRef] | None = None,
    ) -> OutboxItem | None:
        """Claim the single oldest *due* pending row for one lane at ``stage`` (strict FIFO — the head
        blocks the lane while it backs off). Lane key is stage-aware (``destination_name`` outbound,
        ``channel_id`` ingress/routed). Ordering is ``seq`` alone (seq-only per-lane FIFO, ADR 0059):
        ``seq`` is a ``BIGSERIAL`` the DB assigns monotonically at INSERT, so among a lane's live pending
        rows ``ORDER BY seq`` is strict insert-commit order — **with zero wall-clock dependence**, immune
        to a skewed-standby clock across failover. This is correct **only because there is exactly ONE
        serial writer per (stage, lane-key)** (the per-inbound listener/router/transform worker; the
        destination_name fan-in is multi-writer but seq is still DB-assigned in commit order, so the
        first committer gets the lower seq). With ``created_at`` no longer an ordering backstop, a future
        second-writer-per-lane or delete+reinsert-on-retry (re-minting seq) would break FIFO. ``FOR
        UPDATE SKIP LOCKED`` on the head keeps concurrent pollers non-blocking. ``None`` when nothing is
        pending or the head isn't due.

        **KNOWN HOLE: ``SKIP LOCKED`` CAN skip the true head (ADR 0066 section 3.4).** The serial-writer
        argument covers a producer's *uncommitted* row, which is invisible to the scan. It does not cover
        a *visible, committed* head that another transaction holds locked -- for example a message
        :meth:`replay` re-stamping a backing-off pending head. ``ORDER BY seq LIMIT 1 FOR UPDATE SKIP
        LOCKED`` passes over that head, and if seq N+1 is due it is claimed first: a per-lane FIFO
        reorder, not one empty cycle. The pooled default claims each lane's head through
        :meth:`claim_fifo_heads`, which carries the ADR 0066 head-pin and turns the same schedule into
        an EMPTY cycle -- but the pooled path does not avoid this method entirely. Every caller of this
        single-row claim is exposed: at least the ``per_lane`` claim mode's stage workers, and the
        outbound batch-coalescing window in EITHER claim mode, which tops up a batch with this method.
        Whether this path should get the head-pin is a separate, open decision (vault BACKLOG #2769).

        FAILOVER FIFO SAFETY (active-passive HA): the claim runs in ONE transaction that FIRST reclaims
        this lane's stranded head — a crashed/fenced prior leader's claimed rows are still ``inflight``
        under an expired ROW lease, and the PENDING-only head SELECT would skip them and reorder past
        the true head N. So before the head SELECT, this lane's expired-lease ``inflight`` rows are
        returned to ``pending`` (scoped to ``lease_expires_at < now``), restoring head-of-line blocking:
        the recovered N is reconsidered as the (due) head and blocks the lane until delivered. Without
        this, after a promotion the new leader would deliver N+1 before N (a per-lane FIFO break across
        failover).

        The ``lease_expires_at < now`` scope is what is meant to keep this off a live node's
        actively-processed rows. **It is a one-shot claim-time stamp that is never renewed** — there is
        no renew timer in this store (earlier text here asserted one). A row therefore becomes eligible
        for this reclaim ``lease_ttl_seconds`` after it was CLAIMED, however long it has legitimately
        been processing since, so the TTL must exceed the longest legitimate claim-to-terminal-write
        hold, not merely the claim cadence. The wall-clock lease also shares Track B Step 2's NTP
        assumption. Note this reclaim statement is NOT covered by the H1 epoch guard appended to the
        claim below — it is a separate, unguarded statement in the same transaction.
        ``updated_at`` is the claim's stamp, and ``held_out`` receives its ref (BACKLOG #5723
        design M1 and M3, :meth:`_open_per_lane`)."""
        now = time.time() if now is None else now
        stamp = self._stamp(now)
        lease_until = now + self._settings.lease_ttl_seconds  # Track B Step 2: stamp the lease
        lane_col = self._lane_col(stage)  # code-controlled literal
        # H1 FENCING TOKEN. When the engine has pushed a held leader epoch (this node is a fenced
        # leader), gate the claim on it INSIDE the same txn: claim only while our held epoch is still
        # current — i.e. the authoritative leader_lease.leader_epoch has NOT advanced past it. A standby
        # that took over bumped leader_epoch on its fresh acquire, so a paused/superseded ex-leader's
        # held epoch is strictly older → the guard `leader_lease.leader_epoch <= $held` is false → the
        # UPDATE matches 0 rows and the stale ex-leader claims nothing. The current leader's held epoch
        # equals leader_lease.leader_epoch (<= passes), so it claims normally. The subquery runs in the
        # claim txn (FOR UPDATE SKIP LOCKED on head is unaffected); a missing lease row yields NULL and
        # `NULL <= $held` is false → fail-closed (no claim) rather than racing without a fence.
        epoch_guard = ""
        if self._leader_epoch is not None:
            epoch_guard = _EPOCH_GUARD_CLAIM.format(k=9, h=10)
        head_sql = (
            "WITH head AS ("
            f" SELECT id, next_attempt_at FROM queue WHERE stage=$1 AND {lane_col}=$2 AND status=$3"
            " ORDER BY seq LIMIT 1 FOR UPDATE SKIP LOCKED"
            ")"
            " UPDATE queue q SET status=$4, attempts=attempts+1, updated_at=$8,"
            " owner=$6, lease_expires_at=$7"
            f" FROM head WHERE q.id=head.id AND head.next_attempt_at<=$5{epoch_guard} RETURNING q.*"
        )
        async with self._timed_acquire() as conn:  # noqa: SIM117
            async with conn.transaction(isolation=_FINALIZE_ISOLATION):
                # FIRST recover this lane's stranded head: a crashed/fenced predecessor's claimed rows
                # are still inflight under an expired ROW lease, and the PENDING-only head SELECT below
                # would skip them and reorder past N. Return them to pending IN THIS TXN before the head
                # SELECT so the oldest recovered row is reconsidered as the (now-due) head and blocks the
                # lane. Bounded to this single lane and to already-expired leases, so it never steals a
                # live node's own actively-leased rows.
                await conn.execute(
                    f"UPDATE queue SET status=$3, owner=NULL, lease_expires_at=NULL,"
                    f" next_attempt_at=$4, updated_at=$4"
                    f" WHERE stage=$1 AND {lane_col}=$2 AND status=$5"
                    f" AND lease_expires_at IS NOT NULL AND lease_expires_at < $4",
                    stage,
                    name,
                    OutboxStatus.PENDING.value,
                    now,
                    OutboxStatus.INFLIGHT.value,
                )
                # THEN claim the head in the SAME txn, stamping the queue row's own owner + row lease.
                # $8 is the claim stamp (BACKLOG #5723). When fenced, $9/$10 carry the lease key +
                # held epoch the guard validates (H1).
                claim_args: list[Any] = [
                    stage,
                    name,
                    OutboxStatus.PENDING.value,
                    OutboxStatus.INFLIGHT.value,
                    now,
                    self._owner,
                    lease_until,
                    stamp,
                ]
                if self._leader_epoch is not None:
                    claim_args.extend([self._lease_key, self._leader_epoch])
                row = await conn.fetchrow(head_sql, *claim_args)
                # H2 SKIP-AND-COMPLETE (Postgres twin). If THIS just-claimed outbound row instance
                # already has a committed ledger row, a prior delivery completed but the row was
                # re-pended (a failover re-claim, or reset_stale_inflight after mark_done committed) —
                # re-sending it is the duplicate H2 prevents. Complete it DONE in THIS same claim txn
                # WITHOUT handing it to a worker; the lane advances to the next head with NO reorder (the
                # head is consumed in place). A deliberate `replay` DELETEs the ledger row, so a replayed
                # re-send has no entry here and is claimed normally (NOT deduped). Runs INSIDE the same
                # transaction()/leader-epoch-fenced claim, so the fence still gates this completion.
                if row is not None and row["destination_name"] is not None:
                    already = await conn.fetchval(
                        "SELECT 1 FROM delivered_keys WHERE outbox_id=$1 LIMIT 1", row["id"]
                    )
                    if already is not None:
                        await conn.execute(
                            "UPDATE queue SET status=$1, last_error=NULL, updated_at=$2,"
                            " owner=NULL, lease_expires_at=NULL WHERE id=$3",
                            OutboxStatus.DONE.value,
                            now,
                            row["id"],
                        )
                        await self._event(
                            conn,
                            row["message_id"],
                            "delivered",
                            row["destination_name"],
                            "idempotent skip (already delivered)",
                            now,
                        )
                        await self._maybe_finalize_message(conn, row["message_id"], now)
                        row = None
        # Decode AFTER the claim txn; an undecryptable head is dead-lettered so the next poll
        # advances, and an escaping error leaves the head for the holder (BACKLOG #5723).
        if row is None:
            return None  # nothing pending, or the head is backing off: block the lane
        items = await self._open_per_lane([row], now, stamp, fifo=True, held_out=held_out)
        return items[0] if items else None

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
        ONE commit — the batched cousin of :meth:`claim_next_fifo` (ADR 0058), INGRESS/ROUTED only.
        ``updated_at`` is the claim's stamp, and ``held_out`` receives its refs (BACKLOG #5723).

        The same-txn per-lane **stranded-head reclaim** runs FIRST (identical to the single claim) so a
        crashed/fenced predecessor's expired-lease inflight rows are re-pended before the window — the
        recovered head is reconsidered as the (due) prefix head and blocks the lane, preserving per-lane
        FIFO across failover.

        Then the prefix claim. ``FOR UPDATE`` does NOT combine with window functions, and ``SKIP LOCKED``
        at ``LIMIT N`` would skip a producer-locked interior head and pull a later row into the window (a
        #285 reorder), so the lock and the prefix-cut are split into two levels:

        * ``locked`` — an inner ``FOR UPDATE`` (NO ``SKIP LOCKED``) over the lane's ``LIMIT N`` oldest
          pending rows in ``seq`` order (seq-only per-lane FIFO, ADR 0059). No window function here (FOR
          UPDATE forbids it). A producer-locked interior head BLOCKS (matching the single claim's intent)
          rather than being skipped — strict per-lane FIFO. The ``LIMIT N`` bounds the lock to at most N
          rows (never the whole lane).
        * ``boundary``/``head`` — a NON-locking outer window over ``locked`` that truncates at the first
          not-due row (``rn < first-not-due rn``), the contiguous due prefix. A not-due head ⇒ empty
          ``head`` ⇒ 0 rows updated ⇒ empty batch ⇒ the lane blocks (== the single claim's ``None``).

        The UPDATE stamps ``owner``/``lease_expires_at`` on all claimed rows (failover-recovery parity)
        and appends the H1 ``epoch_guard`` exactly as the single claim, and ``RETURNING q.*`` carries
        ``created_at`` (Postgres surfaces it). Decode runs AFTER the claim txn: an undecryptable row is
        dead-lettered (its own txn) and dropped, mirroring the single claim. The outbound/delivery lane is
        never batched — callers pass an ingress/routed ``stage`` (ingress/routed rows have a NULL
        ``destination_name`` and never reach the H2 skip-and-complete the single outbound claim runs).
        A negative ``limit`` is refused (BACKLOG #5723)."""
        check_claim_limit("limit", limit, 0)
        now = time.time() if now is None else now
        stamp = self._stamp(now)
        lease_until = now + self._settings.lease_ttl_seconds  # Track B Step 2: stamp the lease
        lane_col = self._lane_col(stage)  # code-controlled literal
        # Positional args, in order. $1..$7 are fixed; the batch LIMIT, the claim stamp and the
        # optional H1 fence follow.
        claim_args: list[Any] = [
            stage,  # $1
            name,  # $2
            OutboxStatus.PENDING.value,  # $3
            OutboxStatus.INFLIGHT.value,  # $4
            now,  # $5 (the not-due cutoff)
            self._owner,  # $6
            lease_until,  # $7
            limit,  # $8 (batch LIMIT)
            stamp,  # $9 (updated_at: the claim stamp, BACKLOG #5723)
        ]
        # H1 FENCING TOKEN — identical to the single claim: a fenced ex-leader's UPDATE matches 0 rows.
        # When fenced, the lease key + held epoch are $10/$11 (after the fixed args, LIMIT and stamp).
        epoch_guard = ""
        if self._leader_epoch is not None:
            epoch_guard = _EPOCH_GUARD_CLAIM.format(k=10, h=11)
            claim_args.extend([self._lease_key, self._leader_epoch])
        # Two-level CTE: the inner FOR UPDATE locks the N oldest pending rows (no window, no SKIP LOCKED ->
        # BLOCK on a producer-locked head, never skip — strict per-lane FIFO #285); the outer window
        # truncates at the first not-due row (the contiguous due prefix). 2147483647 = a sentinel "no
        # not-due row in the locked window" so an all-due window keeps the whole prefix. A not-due head ⇒
        # empty `head` ⇒ 0 rows updated ⇒ empty batch ⇒ the lane blocks (== the single claim's None).
        # ORDERING IS seq-ONLY (ADR 0059) and the THREE refs MUST stay in lockstep: the inner `locked`
        # ORDER BY (picks WHICH N rows), the row_number() window (drives the not-due cutoff `rn`), AND the
        # in-memory sort below. A partial edit type-checks but silently corrupts the contiguous-due cutoff.
        prefix_sql = (
            "WITH locked AS ("
            " SELECT id, created_at, seq, next_attempt_at FROM queue"
            f" WHERE stage=$1 AND {lane_col}=$2 AND status=$3"
            " ORDER BY seq LIMIT $8 FOR UPDATE"
            "), ordered AS ("
            " SELECT id, next_attempt_at,"
            " row_number() OVER (ORDER BY seq) AS rn FROM locked"
            "), head AS ("
            " SELECT id FROM ordered"
            " WHERE rn < COALESCE((SELECT min(rn) FROM ordered WHERE next_attempt_at > $5), 2147483647)"
            ")"
            " UPDATE queue q SET status=$4, attempts=attempts+1, updated_at=$9,"
            " owner=$6, lease_expires_at=$7"
            f" FROM head WHERE q.id=head.id{epoch_guard} RETURNING q.*"
        )
        async with self._timed_acquire() as conn, conn.transaction():
            # FIRST recover this lane's stranded head (identical to the single claim) so the oldest
            # recovered row is reconsidered as the (now-due) prefix head and blocks the lane.
            await conn.execute(
                f"UPDATE queue SET status=$3, owner=NULL, lease_expires_at=NULL,"
                f" next_attempt_at=$4, updated_at=$4"
                f" WHERE stage=$1 AND {lane_col}=$2 AND status=$5"
                f" AND lease_expires_at IS NOT NULL AND lease_expires_at < $4",
                stage,
                name,
                OutboxStatus.PENDING.value,
                now,
                OutboxStatus.INFLIGHT.value,
            )
            rows = await conn.fetch(prefix_sql, *claim_args)
        # Decode AFTER the claim txn. RETURNING does not guarantee order across the UPDATE, so sort by
        # `seq` (seq-only per-lane FIFO, ADR 0059 — one serial writer per lane assigns BIGSERIAL seq in
        # insert-commit order) to be certain the worker iterates oldest-first. This is the THIRD of the
        # three lockstep ordering refs (see the prefix_sql comment). An undecryptable interior row is
        # dead-lettered (its own txn) and dropped; the surviving tail keeps its order.
        return await self._open_per_lane(
            sorted(rows, key=lambda r: r["seq"]), now, stamp, fifo=True, held_out=held_out
        )

    async def claim_fifo_heads(
        self,
        stage: str,
        lanes: Sequence[str],
        now: float | None = None,
        *,
        per_lane_limit: int = 1,
    ) -> ClaimedHeads:
        """Claim at most the contiguous DUE head-prefix of EACH requested lane in ONE transaction —
        statement-count parity with today's single claim (``BEGIN; lane-scoped reclaim; claim;
        [H2]; COMMIT`` — ADR 0066 §3.4; see the base protocol for the full contract).

        The **lane-array stranded-lease reclaim runs FIRST** in the txn (the multi-lane twin of the
        single claim's, generalized to ``= ANY($lanes)``): a crashed/fenced predecessor's
        expired-lease inflight rows re-pend so each lane's recovered oldest row is reconsidered as
        the (due) head and blocks the lane — failover FIFO preserved per lane. It must stay a
        SEPARATE statement before the claim (PG data-modifying-CTE snapshot rules: a later CTE
        cannot see an earlier CTE's writes through the table).

        Then the **chained MATERIALIZED CTE claim** (probe-then-claim, the #285 inversion): ``cand``
        snapshot-discovers each lane's min-seq PENDING rows regardless of due-ness (plain MVCC,
        non-locking); ``heads`` cuts each prefix at the first not-due row (a not-due HEAD empties
        the lane); ``locked`` probes ``FOR UPDATE SKIP LOCKED`` **confined to the discovered ID
        set** (a skip can only DROP a candidate — structurally never reach seq N+1); ``keep``
        head-pins the surviving prefix to the discovered head (the B1 head-agreement fix: a SKIP
        LOCKED drop of the visible head EMPTIES the lane instead of letting LIMIT fill with N+1) —
        which also closes the pre-existing admin-replay SKIP-LOCKED race to the same one-cycle EMPTY
        exposure the shipped single claim carries. The UPDATE claims exactly the kept prefixes,
        stamping ``owner`` + row lease per claimed row exactly as today (N-active-ready), with the
        H1 ``epoch_guard`` appended verbatim. ``MATERIALIZED`` pins evaluation; all CTEs share one
        snapshot; ``FOR UPDATE`` re-checks post-lock via EvalPlanQual; non-kept rows were
        locked-but-never-UPDATEd — their locks release at commit with ``attempts`` untouched. The
        final SELECT also returns the lanes whose due head the probe skipped, which become
        ``ClaimedHeads.head_skipped`` (BACKLOG #1270): same statement, no extra round-trip.

        The H2 skip-and-complete runs per claimed outbound row in the SAME txn (code-identical to
        :meth:`claim_next_fifo`'s); decode runs AFTER the commit — an undecryptable row is
        dead-lettered (its own txn) and dropped, and a fully-consumed lane joins ``rearm``."""
        now = time.time() if now is None else now
        lease_until = now + self._settings.lease_ttl_seconds  # Track B Step 2: stamp the lease
        lane_col = self._lane_col(stage)  # code-controlled literal
        # A caller contract, refused explicitly so ``python -O`` cannot strip it (BACKLOG #5723).
        check_claim_limit("per_lane_limit", per_lane_limit, 1)
        if stage not in (Stage.INGRESS.value, Stage.ROUTED.value):
            # HARD-1 for OUTBOUND/RESPONSE (ADR 0066 §3.2 STEP 6): H2 atomicity + the single-
            # outstanding-head retry semantics — exactly as ADR 0058 excludes them from batching.
            per_lane_limit = 1
        # Dedupe (preserving request order) + chunk clamp; the caller covers the remainder.
        lane_list = list(dict.fromkeys(lanes))[:_FIFO_HEADS_LANE_CHUNK]
        if not lane_list:
            return ClaimedHeads(by_lane={}, rearm=frozenset())
        # H1 FENCING TOKEN — identical to the single claim: a fenced ex-leader's UPDATE matches 0
        # rows across all lanes. When fenced, the lease key + held epoch ride as $10/$11.
        epoch_guard = ""
        claim_args: list[Any] = [
            stage,  # $1
            lane_list,  # $2 (lane array)
            OutboxStatus.PENDING.value,  # $3
            now,  # $4 (the not-due cutoff)
            per_lane_limit,  # $5
            OutboxStatus.INFLIGHT.value,  # $6
            self._owner,  # $7
            lease_until,  # $8
            # $9: updated_at, a claim stamp (BACKLOG #5723 design M1), as every per-lane claim and
            # SQLite's claim_fifo_heads write it. A raw ``now`` could equal a stamp an earlier
            # claim of the same row wrote, and that claim's holder would then put this row back.
            self._stamp(now),
        ]
        if self._leader_epoch is not None:
            epoch_guard = _EPOCH_GUARD_CLAIM.format(k=10, h=11)
            claim_args.extend([self._lease_key, self._leader_epoch])
        claim_sql = (
            "WITH cand AS MATERIALIZED ("  # STEP 1: plain MVCC snapshot read, non-locking
            " SELECT l.lane, h.id, h.seq, h.next_attempt_at,"
            " row_number() OVER (PARTITION BY l.lane ORDER BY h.seq) AS rn"
            " FROM unnest($2::text[]) AS l(lane)"
            " CROSS JOIN LATERAL ("
            " SELECT id, seq, next_attempt_at FROM queue"
            f" WHERE stage=$1 AND {lane_col} = l.lane AND status=$3"
            " ORDER BY seq LIMIT $5) AS h"
            "), heads AS MATERIALIZED ("  # STEP 2: contiguous-due cutoff (not-due head => empty lane)
            " SELECT c.* FROM cand c"
            " WHERE NOT EXISTS (SELECT 1 FROM cand p"
            " WHERE p.lane = c.lane AND p.rn <= c.rn AND p.next_attempt_at > $4)"
            "), locked AS MATERIALIZED ("  # STEP 3: lock-probe confined to the discovered ID set
            " SELECT q.id FROM queue q"
            " WHERE q.id IN (SELECT id FROM heads)"
            " AND q.status=$3 AND q.next_attempt_at <= $4"
            " FOR UPDATE SKIP LOCKED"
            "), keep AS MATERIALIZED ("  # STEP 4: head-pin — the B1 head-agreement fix: a SKIP
            " SELECT h.id FROM heads h"  # LOCKED drop of the visible head (rn=1) empties the
            " WHERE NOT EXISTS ("  # lane instead of letting LIMIT fill with N+1.
            " SELECT 1 FROM heads p"
            " WHERE p.lane = h.lane AND p.rn <= h.rn"
            " AND NOT EXISTS (SELECT 1 FROM locked k WHERE k.id = p.id))"
            "), claimed AS ("
            " UPDATE queue q"  # STEP 5: claim exactly the kept prefixes
            " SET status=$6, attempts=attempts+1, updated_at=$9, owner=$7, lease_expires_at=$8"
            f" FROM keep WHERE q.id = keep.id{epoch_guard}"
            " RETURNING q.*"
            ")"
            # BACKLOG #1270, the head-of-line skip: the lanes whose DUE head (rn=1; `heads` already
            # dropped a not-due head) the SKIP LOCKED probe passed over. `keep` emptied them, and
            # without this they are indistinguishable from lanes with no work. They ride as ONE
            # marker row, present only when a skip happened: NULL queue columns (so a NULL id) and
            # every skipped lane in the `head_skipped` array. SQL Server differs on purpose: one
            # marker row per lane, the lane in its lane column. The UPDATE UNION ALL costs one
            # extra buffering of the claimed rows (a data-modifying CTE is materialized). The probe
            # carries no epoch guard here (the UPDATE does), so a fenced node can still report a
            # skip it truly observed.
            " SELECT c.*, NULL::text[] AS head_skipped FROM claimed c"
            " UNION ALL SELECT (NULL::queue).*, array_agg(h.lane) FROM heads h"
            " WHERE h.rn = 1 AND NOT EXISTS (SELECT 1 FROM locked k WHERE k.id = h.id)"
            " HAVING count(*) > 0"
        )
        rearm: set[str] = set()
        kept_rows: list[Any] = []
        async with self._timed_acquire() as conn, conn.transaction(isolation=_FINALIZE_ISOLATION):
            # (i) multi-lane stranded-head lease reclaim, same txn, FIRST (the multi-lane twin
            # of the single claim's): bounded to the requested lanes and to already-expired
            # leases, so it never steals a live node's own actively-leased rows.
            await conn.execute(
                f"UPDATE queue SET status=$3, owner=NULL, lease_expires_at=NULL,"
                f" next_attempt_at=$4, updated_at=$4"
                f" WHERE stage=$1 AND {lane_col} = ANY($2::text[]) AND status=$5"
                f" AND lease_expires_at IS NOT NULL AND lease_expires_at < $4",
                stage,
                lane_list,
                OutboxStatus.PENDING.value,
                now,
                OutboxStatus.INFLIGHT.value,
            )
            rows = await conn.fetch(claim_sql, *claim_args)
            # BACKLOG #1270: split off the head-skip marker row (NULL id) before anything reads a
            # queue column.
            head_skipped = frozenset(
                lane for r in rows if r["id"] is None for lane in r["head_skipped"]
            )
            rows = [r for r in rows if r["id"] is not None]
            # Iterate in CANONICAL message_id order: H2 may take the per-message finalize
            # advisory lock for SEVERAL messages in this one txn, and a monotone subsequence
            # of the sorted order can never form a lock cycle with _lock_finalize_batch
            # callers (or a sibling pooled claim) — RETURNING order is nondeterministic and
            # would re-open the multi-message deadlock the sorted discipline exists to
            # prevent. kept_rows are regrouped and seq-sorted per lane below, so iteration
            # order is otherwise immaterial.
            for row in sorted(rows, key=lambda r: r["message_id"]):
                # H2 SKIP-AND-COMPLETE in the SAME claim txn — code-identical to
                # claim_next_fifo's (the only _maybe_finalize call site in this primitive; the
                # fence still gates this completion). The consumed head is completed DONE in
                # place (NO reorder), dropped from the results, and its lane re-armed.
                if row["destination_name"] is not None:
                    already = await conn.fetchval(
                        "SELECT 1 FROM delivered_keys WHERE outbox_id=$1 LIMIT 1", row["id"]
                    )
                    if already is not None:
                        await conn.execute(
                            "UPDATE queue SET status=$1, last_error=NULL, updated_at=$2,"
                            " owner=NULL, lease_expires_at=NULL WHERE id=$3",
                            OutboxStatus.DONE.value,
                            now,
                            row["id"],
                        )
                        await self._event(
                            conn,
                            row["message_id"],
                            "delivered",
                            row["destination_name"],
                            "idempotent skip (already delivered)",
                            now,
                        )
                        await self._maybe_finalize_message(conn, row["message_id"], now)
                        rearm.add(row[lane_col])
                        continue
                kept_rows.append(row)
        # Group by lane and sort by `seq` in memory (RETURNING does not guarantee order), then
        # decode AFTER the claim txn: a row refused for its own content is dead-lettered (its own
        # txn) and DROPPED; the surviving tail keeps its order. Any other open failure returns the
        # row and its lane's tail as unopened items (#5735).
        by_lane_rows: dict[str, list[Any]] = {}
        for row in kept_rows:
            by_lane_rows.setdefault(row[lane_col], []).append(row)
        by_lane = await self._open_claimed_heads(by_lane_rows, rearm)
        return ClaimedHeads(by_lane=by_lane, rearm=frozenset(rearm), head_skipped=head_skipped)

    async def _open_claimed_heads(
        self, by_lane_rows: dict[str, list[Any]], rearm: set[str]
    ) -> dict[str, list[OutboxItem]]:
        """Open each lane's committed ``claim_fifo_heads`` rows, oldest first (see the caller)."""
        by_lane: dict[str, list[OutboxItem]] = {}
        items: list[OutboxItem] = []
        escaped: Exception | None = None
        try:
            for lane, lane_rows in by_lane_rows.items():
                items = []
                in_order = sorted(lane_rows, key=lambda r: r["seq"])
                for i, row in enumerate(in_order):
                    try:
                        items.append(await cipher_call(self._cipher, self._outbox_item, row))
                    except Exception as exc:  # noqa: BLE001 -- settled by the shared rule (#5723)
                        fault = await self._dead_letter_unopenable(row, exc)
                        if fault is not None:
                            # The dispatcher's ADR 0070 T17 path takes it from here (#5735).
                            items.extend(self._unopened_item(r, fault) for r in in_order[i:])
                            break
                if items:
                    by_lane[lane] = items
                else:
                    rearm.add(lane)  # whole prefix consumed (poison) — re-arm the lane
        except Exception as exc:  # noqa: BLE001 -- released, then raised bare below
            # Nothing is returned, so no lane's claimed rows may stay inflight behind the error
            # (#5735). No opened body stays reachable from the error's frames (#6706, #5723).
            for opened in by_lane.values():
                opened.clear()
            by_lane.clear()
            items = []
            # A cancellation is not caught, so it leaves them inflight; release_unreturned says why.
            await release_unreturned(self, by_lane_rows.values())
            escaped = exc
        if escaped is not None:
            try:
                raise_bare(escaped)  # no cause or context (#5723 item 3)
            finally:
                escaped = None
        return by_lane

    async def list_fifo_lanes(
        self,
        stage: str,
        now: float | None = None,
        *,
        limit: int = 4096,
        after: str | None = None,
    ) -> list[tuple[str, float]]:
        """Read-only lane discovery (ADR 0066 §3.6; see the base protocol for the full contract):
        the recursive-CTE loose-index-scan analog of the SQL Server dialect — O(distinct lanes with
        pending rows) seeks over ``ix_queue_fifo_*_seq`` — pairing each lane with its HEAD row's
        ``next_attempt_at`` via a per-lane ``LATERAL ... ORDER BY seq LIMIT 1`` (head-of-line-aware
        by construction). Plain MVCC read: no locks, no writes."""
        lane_col = self._lane_col(stage)  # code-controlled literal
        sql = (
            "WITH RECURSIVE lanes AS ("
            f" SELECT MIN({lane_col}) AS lane FROM queue"
            f" WHERE stage=$1 AND status=$2 AND ($3::text IS NULL OR {lane_col} > $3)"
            " UNION ALL"
            f" SELECT (SELECT MIN({lane_col}) FROM queue"
            f" WHERE stage=$1 AND status=$2 AND {lane_col} > l.lane)"
            " FROM lanes l WHERE l.lane IS NOT NULL)"
            " SELECT l.lane, h.next_attempt_at"
            " FROM lanes l"
            " CROSS JOIN LATERAL (SELECT next_attempt_at FROM queue"
            f" WHERE stage=$1 AND {lane_col} = l.lane AND status=$2"
            " ORDER BY seq LIMIT 1) h"
            " WHERE l.lane IS NOT NULL"
            " ORDER BY l.lane"
            " LIMIT $4"
        )
        rows = await self._fetchall(sql, stage, OutboxStatus.PENDING.value, after, limit)
        return [(r["lane"], r["next_attempt_at"]) for r in rows]

    async def release_claimed(self, ids: Sequence[str], now: float | None = None) -> None:
        """Return never-dispatched INFLIGHT rows to ``pending``, undoing exactly the claim's
        ``attempts`` increment (ADR 0066 §3.1; see the base protocol for the full contract):
        ``attempts-1`` floored at 0 defensively, ``next_attempt_at`` UNCHANGED, owner/row-lease
        cleared. Guarded ``status='inflight'`` so an already-resolved row is left untouched —
        idempotent. Chunked <=500 ids per statement, one commit for the call (cross-backend
        parity: SQLite and SQL Server release all chunks in one transaction, so a mid-call crash
        never leaves a partially-released tail on this backend alone)."""
        now = time.time() if now is None else now
        id_list = list(dict.fromkeys(ids))
        if not id_list:
            return
        async with self._timed_acquire() as conn, conn.transaction():
            for i in range(0, len(id_list), _RELEASE_CHUNK):
                chunk = id_list[i : i + _RELEASE_CHUNK]
                await conn.execute(
                    "UPDATE queue SET status=$1, attempts=GREATEST(attempts - 1, 0),"
                    " updated_at=$2, owner=NULL, lease_expires_at=NULL"
                    " WHERE id = ANY($3::text[]) AND status=$4",
                    OutboxStatus.PENDING.value,
                    now,
                    chunk,
                    OutboxStatus.INFLIGHT.value,
                )

    async def reschedule_claimed(
        self, ids: Sequence[str], next_attempt_at: float, now: float | None = None
    ) -> None:
        """Re-pend never-dispatched INFLIGHT rows with a DURABLE backoff — the pooled T17 head-fault
        path (ADR 0070 fix A; see the base protocol for the full contract). Identical to
        :meth:`release_claimed`'s attempts undo (``attempts=GREATEST(attempts-1,0)``, status inflight→
        pending, owner/lease cleared) but sets ``next_attempt_at`` to the supplied backoff deadline so
        the faulting head reads **not-due** and the sweep arms an exact timer instead of re-readying it
        ~4×/s. Guarded ``status='inflight'`` — idempotent. Chunked <=500 ids, one commit for the call."""
        now = time.time() if now is None else now
        id_list = list(dict.fromkeys(ids))
        if not id_list:
            return
        async with self._timed_acquire() as conn, conn.transaction():
            for i in range(0, len(id_list), _RELEASE_CHUNK):
                chunk = id_list[i : i + _RELEASE_CHUNK]
                await conn.execute(
                    "UPDATE queue SET status=$1, attempts=GREATEST(attempts - 1, 0),"
                    " next_attempt_at=$2, updated_at=$3, owner=NULL, lease_expires_at=NULL"
                    " WHERE id = ANY($4::text[]) AND status=$5",
                    OutboxStatus.PENDING.value,
                    next_attempt_at,
                    now,
                    chunk,
                    OutboxStatus.INFLIGHT.value,
                )

    async def _dead_letter_unopenable(self, row: Any, exc: Exception) -> QueueOpenFault | None:
        """Settle a claimed row whose payload could not be opened, by the rule every backend
        shares (:func:`~messagefoundry.store.queue_tag.settle_open_failure`, BACKLOG #5735, #5723
        item 5); the SQLite twin says what each outcome is and what the caller does with it. This
        backend's store read errors are its driver's and ``OSError``."""
        return await settle_open_failure(
            self,
            self._cipher,
            row,
            exc,
            logger=log,
            store_read_errors=_OPEN_READ_ERRORS,
            dead_letter=lambda: self.dead_letter_now(row["id"], f"undecryptable payload: {exc}"),
        )

    async def _set_aside_claimed(
        self, tail: Sequence[Any], now: float | None, stamp: float
    ) -> None:
        """Re-pend claimed rows :data:`TRANSIENT_OPEN_BACKOFF_SECONDS` past the fault
        (:func:`set_aside_deadline`, BACKLOG #5735), for a per-lane claim, through
        :meth:`repend_held` under the claim's ``stamp`` (BACKLOG #5723). If this write fails, or a
        fenced row refuses it, the error escapes the claim and the holder re-pends its refs; a row
        in flight under another claim's stamp is left to that claim and logged
        (:func:`~messagefoundry.store.queue_tag.set_aside_held`)."""
        log.warning(
            "setting aside %d claimed queue row(s) for %.0fs: the first could not be opened, or"
            " its dead-letter write raised, for a reason the claim could not settle",
            len(tail),
            TRANSIENT_OPEN_BACKOFF_SECONDS,
        )
        await set_aside_held(self, [(r["id"], stamp) for r in tail], set_aside_deadline(now))

    async def repend_held(
        self, refs: Sequence[ClaimRef], *, until: float, now: float | None = None
    ) -> RependReport:
        """Put back each held ref's row that is still ``inflight`` under the ref's own stamp, owned
        by this node, under the fail-open resolve guard while an epoch is held, in one
        transaction (BACKLOG #5723 design M2; the base protocol states the contract). One
        ``unnest`` statement per :data:`_REPEND_REFS_PER_CHUNK` refs with ``RETURNING`` the ids it
        matched, then one read of every id it did not match, to sort it."""
        now = time.time() if now is None else now
        pairs = list(dict.fromkeys((str(rid), float(stamp)) for rid, stamp in refs))
        if not pairs:
            return RependReport()
        # The resolve guard, fail-open (ADR 0157 C2): a put-back that a missing lease row refused
        # would strand the row inflight, and the stamp term already keeps it off a successor's claim.
        epoch_guard, extra = self._resolve_guard(8)
        sql = (
            "UPDATE queue q SET status=$1, attempts=GREATEST(q.attempts - 1, 0),"
            " next_attempt_at=$2, updated_at=$3, owner=NULL, lease_expires_at=NULL"
            " FROM unnest($4::text[], $5::float8[]) AS r(id, stamp)"
            " WHERE q.id=r.id AND q.status=$6 AND q.updated_at=r.stamp"
            f" AND q.owner IS NOT DISTINCT FROM $7{epoch_guard} RETURNING q.id"
        )
        matched: list[str] = []
        current: dict[str, tuple[str, float, str | None]] = {}
        async with self._timed_acquire() as conn, conn.transaction():
            for i in range(0, len(pairs), _REPEND_REFS_PER_CHUNK):
                chunk = pairs[i : i + _REPEND_REFS_PER_CHUNK]
                rows = await conn.fetch(
                    sql,
                    OutboxStatus.PENDING.value,
                    until,
                    now,
                    [rid for rid, _s in chunk],
                    [s for _r, s in chunk],
                    OutboxStatus.INFLIGHT.value,
                    self._owner,
                    *extra,
                )
                matched.extend(r["id"] for r in rows)
            put_back = set(matched)
            rest = list(dict.fromkeys(rid for rid, _s in pairs if rid not in put_back))
            for i in range(0, len(rest), _REPEND_REFS_PER_CHUNK):
                for r in await conn.fetch(
                    "SELECT id, status, updated_at, owner FROM queue WHERE id = ANY($1::text[])",
                    rest[i : i + _REPEND_REFS_PER_CHUNK],
                ):
                    current[r["id"]] = (r["status"], float(r["updated_at"]), r["owner"])
        return repend_report(pairs, matched, current, owner=self._owner)

    async def _open_queue_body(self, conn: Any, row: Any, *, alert: bool = True) -> str:
        """The body of queue ``row``, opened under the row's own tag (BACKLOG #2593); the SQLite
        twin is :meth:`MessageStore._open_queue_body`. This backend writes no store-once rows, but a
        row whose ``body_ref`` is set is still dereferenced. The column picks the body kind and the
        tag binds that kind, so a column changed outside the store fails the tag rather than
        choosing another body. A tag failure raises the alert when ``alert`` is set, and
        propagates, refusing the read. ``conn`` is the caller's connection, or ``None`` for the
        pool."""
        try:
            opened = await cipher_call(self._cipher, open_queue_cell, self._cipher, row)
        except QueueTagError as refused:
            if alert:
                alert_queue_tag_failure(
                    self._cipher, row, error=refused, outcome="the read was refused"
                )
            raise
        if row["body_ref"] is None:
            return opened
        sql = "SELECT body FROM shared_body WHERE hash=$1"
        source = conn if conn is not None else self._pool
        br = await source.fetchrow(sql, opened)
        if br is None:
            raise CipherError(f"shared body {opened} missing")
        return await self._adecrypt(br["body"], aad=cell_aad("shared_body", "body", opened))

    def _outbox_item(self, row: Any) -> OutboxItem:
        """Build an :class:`OutboxItem` from a claimed ``queue`` record, decrypting the payload (may
        raise :class:`CipherError`, which the callers contain)."""
        return OutboxItem(
            id=row["id"],
            message_id=row["message_id"],
            channel_id=row["channel_id"],
            destination_name=row["destination_name"],
            # Opened under the row's own routing tag (BACKLOG #2593). This backend writes no
            # store-once rows, so a claimed row that names a shared body is refused.
            payload=self._open_inline_payload(row),
            attempts=row["attempts"],
            stage=row["stage"],
            handler_name=row["handler_name"],
            created_at=row["created_at"],  # claim RETURNING q.* includes it (ingest-time, ADR 0009)
        )

    @staticmethod
    def _unopened_item(row: Any, fault: QueueOpenFault) -> OutboxItem:
        """A claimed row whose body was not opened, carrying ``fault`` for the pooled dispatcher's
        T17 path (BACKLOG #5735). ``payload`` is empty and must not be read."""
        return OutboxItem(
            id=row["id"],
            message_id=row["message_id"],
            channel_id=row["channel_id"],
            destination_name=row["destination_name"],
            payload="",
            attempts=row["attempts"],
            stage=row["stage"],
            handler_name=row["handler_name"],
            created_at=row["created_at"],
            open_fault=fault,
        )

    def _open_inline_payload(self, row: Any) -> str:
        """An inline claimed row's body, opened under its tag; a row whose sealed kind is ``ref``
        raises :class:`QueueTagError`, since no claim on this backend dereferences one (#2593)."""
        opened = open_queue_cell(self._cipher, row)
        if row["body_ref"] is not None:
            raise QueueTagError(
                "integrity: a store-once row is not delivered on this backend",
                cause="ref-not-delivered",
            )
        return opened

    async def dead_letter_now(self, outbox_id: str, error: str, now: float | None = None) -> bool:
        """Force one row terminal (``DEAD``) immediately — fail-fast, no retry consumed. Serializes
        the finalize per message (H-8). Returns whether it wrote; see the base contract."""
        error = safe_text(
            error
        )  # PHI chokepoint (#120) — incl. the f"undecryptable payload: {exc}" callers
        now = time.time() if now is None else now
        guard, guard_args = self._resolve_guard(6)  # ADR 0157 C1 — TERMINAL
        # The reason is sealed before the row lock is taken, so that seal runs under no lock; the dead
        # event's detail is still sealed under it, in _event. A declined row wastes the reason's seal.
        sealed = await self._aenc(error, aad=cell_aad("queue", "last_error", outbox_id))
        try:
            async with (
                self._timed_acquire() as conn,
                conn.transaction(isolation=_FINALIZE_ISOLATION),
            ):
                # ADR 0157 Amendment D (BACKLOG #5724), as mark_failed: read under the row lock, and a
                # row already DONE, DEAD or CANCELLED is left as it is. Kept out of the UPDATE, so a
                # miss there is still the epoch fence alone.
                row = await conn.fetchrow("SELECT * FROM queue WHERE id=$1 FOR UPDATE", outbox_id)
                if row is None or row["status"] in _RESOLVED_STATUSES:
                    return False
                await self._exec_terminal(
                    conn,
                    "dead_letter_now",
                    (outbox_id,),
                    "UPDATE queue SET status=$1, next_attempt_at=$2, last_error=$3, updated_at=$4,"
                    " owner=NULL, lease_expires_at=NULL WHERE id=$5" + guard,
                    OutboxStatus.DEAD.value,
                    now,
                    sealed,
                    now,
                    outbox_id,
                    *guard_args,
                    checked=bool(guard),
                )
                await self._event(
                    conn, row["message_id"], "dead", row["destination_name"], error, now
                )
                await self._maybe_finalize_message(conn, row["message_id"], now)
                return True
        except _FencedWrite as exc:
            # The sharpest of the terminal writes: a DEAD row is never re-claimed, so H2's
            # skip-and-complete cannot heal a false dead-letter the way it heals a false DONE.
            await self._after_fenced_write(exc)
            return False

    async def record_worker_death(
        self, outbox_id: str, cap: int, error: str, now: float | None = None
    ) -> WorkerDeathOutcome:
        """See the base contract (vault BACKLOG #4607 step 6). The increment is neither terminal nor
        a re-pend, so it carries no fence (ADR 0157 C1). It matches only an INFLIGHT or PENDING row
        (a lease sweep may have re-pended the row before the death) and takes its lock, so the
        dead-letter that follows at the cap cannot find the row resolved and needs no status term
        (Amendment C); a miss there is the resolve fence alone, handled as C3 says."""
        error = safe_text(error)  # PHI chokepoint (#120)
        now = time.time() if now is None else now
        guard, guard_args = self._resolve_guard(6)  # ADR 0157 C1 — TERMINAL
        try:
            async with (
                self._timed_acquire() as conn,
                conn.transaction(isolation=_FINALIZE_ISOLATION),
            ):
                # Not updated_at: the in-flight watch measures a held row's age from its claim.
                hit = await conn.fetchrow(
                    "UPDATE queue SET worker_deaths = worker_deaths + 1"
                    " WHERE id=$1 AND status IN ($2, $3)"
                    " RETURNING worker_deaths, message_id, destination_name",
                    outbox_id,
                    OutboxStatus.INFLIGHT.value,
                    OutboxStatus.PENDING.value,
                )
                if hit is None:
                    return WorkerDeathOutcome()
                deaths = int(hit["worker_deaths"])
                if deaths < cap:
                    return WorkerDeathOutcome(deaths=deaths)
                await self._exec_terminal(
                    conn,
                    "record_worker_death",
                    (outbox_id,),
                    "UPDATE queue SET status=$1, next_attempt_at=$2, last_error=$3, updated_at=$4,"
                    " owner=NULL, lease_expires_at=NULL WHERE id=$5" + guard,
                    OutboxStatus.DEAD.value,
                    now,
                    await self._aenc(error, aad=cell_aad("queue", "last_error", outbox_id)),
                    now,
                    outbox_id,
                    *guard_args,
                    checked=bool(guard),
                )
                await self._event(
                    conn, hit["message_id"], "dead", hit["destination_name"], error, now
                )
                await self._maybe_finalize_message(conn, hit["message_id"], now)
                return WorkerDeathOutcome(deaths=deaths, dead=True)
        except _FencedWrite as exc:
            await self._after_fenced_write(exc)
            return WorkerDeathOutcome()

    async def mark_done(
        self, outbox_id: str, now: float | None = None, *, reply_dropped: str | None = None
    ) -> bool:
        now = time.time() if now is None else now
        guard, guard_args = self._resolve_guard(4)  # ADR 0157 C1 — TERMINAL
        try:
            async with (
                self._timed_acquire() as conn,
                conn.transaction(isolation=_FINALIZE_ISOLATION),
            ):
                row = await conn.fetchrow("SELECT * FROM queue WHERE id=$1", outbox_id)
                if row is None:
                    return False
                await self._exec_terminal(
                    conn,
                    "mark_done",
                    (outbox_id,),
                    "UPDATE queue SET status=$1, last_error=NULL, updated_at=$2,"
                    " owner=NULL, lease_expires_at=NULL WHERE id=$3" + guard,
                    OutboxStatus.DONE.value,
                    now,
                    outbox_id,
                    *guard_args,
                    checked=bool(guard),
                )
                # H2: record the idempotency-ledger row in THIS same txn as the DONE flip.
                await self._record_delivered_key(
                    conn,
                    outbox_id=outbox_id,
                    message_id=row["message_id"],
                    destination_name=row["destination_name"],
                    handler_name=row["handler_name"],
                    now=now,
                )
                await self._event(
                    conn,
                    row["message_id"],
                    "delivered",
                    row["destination_name"],
                    f"attempt {row['attempts']}",
                    now,
                )
                if reply_dropped is not None:
                    await self._event(
                        conn,
                        row["message_id"],
                        "reply_dropped",
                        row["destination_name"],
                        reply_dropped,
                        now,
                    )
                await self._maybe_finalize_message(conn, row["message_id"], now)
        except _FencedWrite as exc:
            await self._after_fenced_write(exc)
            return False
        return True

    async def mark_batch_done(self, outbox_ids: Sequence[str], now: float | None = None) -> None:
        """Complete N delivered outbound rows in ONE transaction — the batch counterpart of
        :meth:`mark_done` (ADR 0082). All N flip ``DONE`` together; each writes its H2 ledger row +
        ``delivered`` event, and the finalizer runs once per distinct ``message_id``. A vanished member
        is skipped; a crash before commit rolls all N back to ``INFLIGHT``."""
        now = time.time() if now is None else now
        # ADR 0157 C1 — TERMINAL. Rendered ONCE for the whole loop: a fence on ANY member raises out and
        # rolls all N back, which is exactly the all-or-nothing contract the docstring already promises.
        guard, guard_args = self._resolve_guard(4)
        try:
            async with (
                self._timed_acquire() as conn,
                conn.transaction(isolation=_FINALIZE_ISOLATION),
            ):
                finalize: dict[str, None] = {}
                for outbox_id in outbox_ids:
                    row = await conn.fetchrow("SELECT * FROM queue WHERE id=$1", outbox_id)
                    if row is None:
                        continue  # vanished member — idempotent no-op
                    await self._exec_terminal(
                        conn,
                        "mark_batch_done",
                        # ALL N, not the prefix walked so far: the rollback undoes every member, and
                        # members past the raise were never touched — but all N are still INFLIGHT from
                        # the claim, so all N need re-pending. release_claimed is status-guarded, so a
                        # vanished member is a harmless no-op.
                        tuple(outbox_ids),
                        "UPDATE queue SET status=$1, last_error=NULL, updated_at=$2,"
                        " owner=NULL, lease_expires_at=NULL WHERE id=$3" + guard,
                        OutboxStatus.DONE.value,
                        now,
                        outbox_id,
                        *guard_args,
                        checked=bool(guard),
                    )
                    await self._record_delivered_key(
                        conn,
                        outbox_id=outbox_id,
                        message_id=row["message_id"],
                        destination_name=row["destination_name"],
                        handler_name=row["handler_name"],
                        now=now,
                    )
                    await self._event(
                        conn,
                        row["message_id"],
                        "delivered",
                        row["destination_name"],
                        f"attempt {row['attempts']}",
                        now,
                    )
                    finalize[row["message_id"]] = None
                for message_id in sorted(finalize):  # H-8 canonical order (see below)
                    await self._maybe_finalize_message(conn, message_id, now)
        except _FencedWrite as exc:
            await self._after_fenced_write(exc)
            return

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
        """Mark one outbound row delivered AND persist the partner's captured reply in one transaction
        (ADR 0013) — the Postgres twin of :meth:`MessageStore.complete_with_response`, with the
        **identical single-transaction atomicity** (mark-done + INSERT response under one
        ``conn.transaction()``). ``response_seq`` is ``1 + MAX(seq)`` per ``(message_id,
        destination_name)`` so it is replay-stable, and the ``response`` table is invisible to the
        finalizer (it scans ``queue`` only). When ``reingress_to`` is set (Increment 2) the same
        transaction also inserts the drainable ``Stage.RESPONSE`` work-row (identical to SQLite).
        ``detail`` is scrubbed before a connection is taken (BACKLOG #2984), as on SQLite."""
        now = time.time() if now is None else now
        # Whole: a slice cuts its note (#1797).
        detail = safe_text(detail, limit=200) if detail else detail
        guard, guard_args = self._resolve_guard(4)
        try:
            async with self._timed_acquire() as conn:  # noqa: SIM117
                # READ COMMITTED pinned: the MAX(response_seq) read after the lock must see the
                # completion it waited on, which a repeatable-read server default would hide.
                async with conn.transaction(isolation=_FINALIZE_ISOLATION):
                    # FOR UPDATE (BACKLOG #5752): a second completion of the same row waits here and
                    # then reads the first one's committed DONE, so only one reply is ever captured.
                    row = await conn.fetchrow(
                        "SELECT * FROM queue WHERE id=$1 FOR UPDATE", outbox_id
                    )
                    if row is None:
                        return
                    # A DONE row does not complete again (no second reply or re-ingress child);
                    # any other still does, as on SQLite, and an armed H1 fence judges it below.
                    if row["status"] == OutboxStatus.DONE.value:
                        log.warning(
                            "complete_with_response: outbound row %s is already %s; nothing written",
                            outbox_id,
                            row["status"],
                        )
                        return
                    message_id = row["message_id"]
                    destination_name = row["destination_name"]
                    # ADR 0157 C1 — TERMINAL, and the guard rides THIS (the first) statement deliberately:
                    # a rejection then discards the `response` artifact, the Stage.RESPONSE re-ingress
                    # work-row, the ledger row and the finalize TOGETHER. Do not try to keep the response
                    # row — an artifact with no resolved queue row is precisely the half-applied state C3
                    # rejects. The successor re-sends and captures a fresh reply.
                    await self._exec_terminal(
                        conn,
                        "complete_with_response",
                        (outbox_id,),
                        "UPDATE queue SET status=$1, last_error=NULL, updated_at=$2,"
                        " owner=NULL, lease_expires_at=NULL WHERE id=$3" + guard,
                        OutboxStatus.DONE.value,
                        now,
                        outbox_id,
                        *guard_args,
                        checked=bool(guard),
                    )
                    # BACKLOG #5752: two rows of one message to one destination (two handlers) would
                    # read the same MAX unlocked and collide on the response PK, rolling back a
                    # delivery the partner already accepted. The per-message finalize lock, which
                    # _maybe_finalize_message re-takes at the end as a no-op, serializes the read.
                    await self._advisory_lock(
                        conn, _LOCK_CLASS_FINALIZE, f"{_FINALIZE_LOCK_PREFIX}{message_id}"
                    )
                    seq = await conn.fetchval(
                        "SELECT COALESCE(MAX(response_seq), 0) + 1 FROM response"
                        " WHERE message_id=$1 AND destination_name=$2",
                        message_id,
                        destination_name,
                    )
                    headers_json = encode_response_headers(response_headers)  # #154
                    await conn.execute(
                        "INSERT INTO response"
                        " (message_id, destination_name, response_seq, body, outcome, detail,"
                        " resp_headers, captured_at)"
                        " VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
                        message_id,
                        destination_name,
                        seq,
                        (
                            await self._aenc(
                                body,
                                aad=cell_aad("response", "body", message_id, destination_name, seq),
                            )
                        ),
                        outcome,
                        (
                            await self._aenc(
                                detail,
                                aad=cell_aad(
                                    "response", "detail", message_id, destination_name, seq
                                ),
                            )
                        ),
                        (
                            await self._aenc(
                                headers_json,
                                aad=cell_aad(
                                    "response", "resp_headers", message_id, destination_name, seq
                                ),
                            )
                        ),
                        now,
                    )
                    if reingress_to is not None:
                        # ADR 0013 Increment 2: drainable Stage.RESPONSE work-row in the SAME txn (orphan-free)
                        # — a token referencing the immutable artifact by its PK, on the loopback inbound's lane.
                        artifact_ref = f"{message_id}\x1f{destination_name}\x1f{seq}"
                        # ingest-time (ADR 0009) + metrics only; per-lane FIFO orders by seq — ADR 0059.
                        work_created = now
                        # Hoist the row id so the artifact-ref payload binds to its own row tag.
                        work_row_id = uuid4().hex
                        await conn.execute(
                            "INSERT INTO queue"
                            " (id, message_id, stage, channel_id, destination_name, handler_name, payload,"
                            "  status, attempts, next_attempt_at, created_at, updated_at)"
                            " VALUES ($1,$2,$3,$4,NULL,NULL,$5,$6,0,$7,$8,$9)",
                            work_row_id,
                            message_id,
                            Stage.RESPONSE.value,
                            reingress_to,
                            (
                                await self._aenc(
                                    artifact_ref,
                                    aad=queue_payload_aad(
                                        row_id=work_row_id,
                                        message_id=message_id,
                                        stage=Stage.RESPONSE.value,
                                        channel_id=reingress_to,
                                        destination_name=None,
                                        handler_name=None,
                                        body_ref=None,
                                    ),
                                )
                            ),
                            OutboxStatus.PENDING.value,
                            now,
                            work_created,
                            now,
                        )
                    # H2: idempotency-ledger row joins this SAME txn as the DONE flip + the response artifact.
                    await self._record_delivered_key(
                        conn,
                        outbox_id=outbox_id,
                        message_id=message_id,
                        destination_name=destination_name,
                        handler_name=row["handler_name"],
                        now=now,
                    )
                    await self._event(
                        conn,
                        message_id,
                        "delivered",
                        destination_name,
                        f"attempt {row['attempts']} (response {outcome})",
                        now,
                    )
                    await self._maybe_finalize_message(conn, message_id, now)
        except _FencedWrite as exc:
            await self._after_fenced_write(exc)
            return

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
        """Postgres twin of :meth:`MessageStore.ingress_handoff` (ADR 0013 Increment 2) — the same
        single-transaction guarded-DELETE handoff under one ``conn.transaction()``. A no-op (work-row
        already consumed) rolls the transaction back via the internal sentinel and returns ``False``.

        A token that can never be handed off is dead-lettered and consumed, returning ``True``. The
        cases include at least: a work-row that fails its tag, a corrupt reference, a missing or
        erased reply, an origin metadata cell that fails its tag, a depth past the cap, and (BACKLOG
        #5689) a reply or origin metadata cell that does not decrypt, or origin metadata that does
        not parse. A decrypt failure from a key service that gave no verdict propagates instead, and
        so does a fault in the engine's own code on the reply cell. That fault dead-letters the token
        on its reference, and on origin metadata where the cipher reads it as a corrupt cell; on
        origin metadata it otherwise propagates."""

        class _Noop(Exception):
            pass

        now = time.time() if now is None else now
        # ADR 0157 C1 — every DEAD branch below is TERMINAL on a claimed RESPONSE work-row AND finalizes
        # the origin message, so each is guarded. The SUCCESS path is deliberately NOT guarded: it
        # *admits* a message, and fencing it would convert a permitted duplicate into a LOST re-ingress,
        # breaking count-and-log.
        guard, guard_args = self._resolve_guard(6)
        tag_failures: list[CellTagError] = []
        # BACKLOG #5982: reported after the transaction.
        queue_tag_rows: list[tuple[Any, QueueTagError]] = []
        seal_fault: QueueOpenFault | None = None
        try:
            async with self._timed_acquire() as conn:  # noqa: SIM117
                async with conn.transaction(isolation=_FINALIZE_ISOLATION):
                    wr = await conn.fetchrow(
                        f"SELECT {QUEUE_TAG_SELECT}, payload FROM queue"
                        " WHERE id=$1 AND stage=$2 AND status=$3",
                        response_row_id,
                        Stage.RESPONSE.value,
                        OutboxStatus.INFLIGHT.value,
                    )
                    if wr is None:
                        raise _Noop()  # already consumed by a committed prior run
                    origin_id = wr["message_id"]

                    async def _consume_dead(
                        label: str, error: str, event_detail: str, *, erased: bool = False
                    ) -> bool:
                        # An unrecoverable token: dead-letter it + ERROR the origin in THIS
                        # transaction and CONSUME it (return True ⇒ the conn.transaction() commits)
                        # — never re-loop (NOT the _Noop rollback, which would leave the token live).
                        # `erased` blanks the token too, so `_REPLAYABLE_BODY` refuses it from then on.
                        blank = ", payload=''" if erased else ""
                        await self._exec_terminal(
                            conn,
                            label,
                            (response_row_id,),
                            "UPDATE queue SET status=$1, last_error=$2, next_attempt_at=$3,"
                            f" updated_at=$4{blank} WHERE id=$5" + guard,
                            OutboxStatus.DEAD.value,
                            (
                                await self._aenc(
                                    error, aad=cell_aad("queue", "last_error", response_row_id)
                                )
                            ),
                            now,
                            now,
                            response_row_id,
                            *guard_args,
                            checked=bool(guard),
                        )
                        await self._event(conn, origin_id, "dead", None, event_detail, now)
                        await self._maybe_finalize_message(conn, origin_id, now)
                        return True

                    # BACKLOG #5727: each dead-letter on the reference runs after the try, as on
                    # SQLite.
                    ref_fault: QueueOpenFault | None = None
                    ref_refusal: ReingressTokenRefusal | None = None
                    ref_corrupt = False
                    try:
                        ref = (
                            await cipher_call(self._cipher, open_queue_cell, self._cipher, wr)
                        ) or ""
                        origin_msg_id, dest, seq_s = ref.split("\x1f")
                        seq = int(seq_s)
                    except QueueTagError as err:
                        # BACKLOG #5982: dead-lettered like a corrupt reference, then audited and
                        # alerted as a claim reports a tag failure, after the transaction. Queued
                        # first, so a dead-letter write that fails is still reported.
                        # Without its traceback, so the queued error holds no frame of this transaction.
                        queue_tag_rows.append((wr, err.with_traceback(None)))
                        ref_refusal = reingress_token_refusal(err)  # a corrupt cell is not drift
                    except Exception as exc:  # noqa: BLE001 - dead-letters unless transient
                        # BACKLOG #5727: no verdict on the cell. Raised below, outside this handler,
                        # so the fault carries no chain to the raw key-service error. Not
                        # no_verdict_fault, which never retries an engine fault: as on SQLite.
                        ref_fault = (
                            queue_open_fault(exc) if is_transient_open_failure(exc) else None
                        )
                        # Otherwise a corrupt/undecryptable work-row reference cannot be
                        # re-ingressed as it stands. Mirrors the SQLite branch and the depth-cap
                        # branch.
                        ref_corrupt = ref_fault is None
                    if ref_refusal is not None:
                        return await _consume_dead(
                            ref_refusal.op, ref_refusal.last_error, ref_refusal.event_detail
                        )
                    if ref_fault is not None:
                        raise ref_fault
                    if ref_corrupt:
                        return await _consume_dead(
                            "ingress_handoff(corrupt-ref)",
                            "re-ingress work-row reference is corrupt/unparseable",
                            "re-ingress ref corrupt",
                        )
                    art = await conn.fetchrow(
                        "SELECT body FROM response"
                        " WHERE message_id=$1 AND destination_name=$2 AND response_seq=$3",
                        origin_msg_id,
                        dest,
                        seq,
                    )
                    # A NULL body means retention erased the reply (BACKLOG #1560): a replay that
                    # re-pended this token after the purge's snapshot made the purge's token blank
                    # skip it, while the same statement still erased the reply. This branch is the
                    # only control for that, and the reply must never become a child message. A
                    # missing row is damage, not an erasure, so that token is not blanked: its
                    # sealed reference is the evidence.
                    if art is None:
                        return await _consume_dead(
                            "ingress_handoff(missing-artifact)",
                            REINGRESS_ARTIFACT_MISSING,
                            "re-ingress reply missing",
                        )
                    if art["body"] is None:
                        return await _consume_dead(
                            "ingress_handoff(erased)",
                            REINGRESS_ARTIFACT_ERASED,
                            "re-ingress reply erased",
                            erased=True,
                        )

                    # BACKLOG #5689: a reply or an origin cell that fails to open or parse
                    # dead-letters the token, so the loopback lane moves. A failure that
                    # dead-letters can still clear later, for example a key the store lacks, so the
                    # token keeps its reference and a replay can recover it. A key service that gave
                    # no verdict says nothing about the cell: it leaves as a QueueOpenFault, raised
                    # outside the handler so it carries no chain to the raw key-service error, and
                    # the token is retried. An engine fault propagates from the reply cell. On a
                    # token reference or origin metadata it can dead-letter the token instead:
                    # whether an AADComponentError there reads as a corrupt cell depends on the
                    # cipher.
                    # The dead-letter runs after the handler, so a failure in it chains no raw
                    # decrypt error; only the error's type name is kept, as on SQLite.
                    async def _dead_unopenable(error_type: str, what: str, label: str) -> bool:
                        log.warning(
                            "ingress_handoff: %s of work-row %s does not decrypt (%s);"
                            " dead-lettering",
                            what,
                            response_row_id,
                            error_type,
                        )
                        return await _consume_dead(
                            label,
                            f"re-ingress {what} does not decrypt ({error_type})",
                            f"re-ingress {what} undecryptable",
                        )

                    open_fault: QueueOpenFault | None = None
                    unopenable: str | None = None
                    try:
                        body = (
                            await self._adec(
                                art["body"],
                                aad=cell_aad("response", "body", origin_msg_id, dest, seq),
                            )
                        ) or ""
                    except CipherError as exc:
                        if isinstance(exc, PROGRAMMING_ERRORS):
                            raise
                        open_fault = no_verdict_fault(exc)
                        if open_fault is None:
                            unopenable = type(exc).__name__
                    if open_fault is not None:
                        raise open_fault
                    if unopenable is not None:
                        return await _dead_unopenable(
                            unopenable, "reply", "ingress_handoff(reply-unopenable)"
                        )
                    mrow = await conn.fetchrow(
                        "SELECT channel_id, metadata FROM messages WHERE id=$1", origin_id
                    )
                    origin_meta: dict[str, Any] = {}
                    # EF-3: ciphered, bound to the origin message's metadata cell and its channel
                    # (BACKLOG #2593). A cell that fails that tag makes the token unrecoverable; its
                    # dead-letter runs after the try, with only the error's text kept, as on SQLite.
                    origin_tag_error: str | None = None
                    try:
                        meta_json = (
                            (
                                await cipher_call(
                                    self._cipher,
                                    open_message_cell,
                                    self._cipher,
                                    "metadata",
                                    mrow["metadata"],
                                    message_id=origin_id,
                                    channel_id=mrow["channel_id"],
                                )
                            )
                            if mrow
                            else None
                        )
                    except CellTagError as err:
                        tag_failures.append(err)  # audited once the transaction has closed
                        origin_tag_error = str(err)
                    except CipherError as exc:
                        if isinstance(exc, PROGRAMMING_ERRORS):
                            raise
                        open_fault = no_verdict_fault(exc)
                        if open_fault is None:
                            unopenable = type(exc).__name__
                    if origin_tag_error is not None:
                        return await _consume_dead(
                            "ingress_handoff(origin-tag)",
                            origin_tag_error,
                            "re-ingress origin failed its integrity check",
                        )
                    if open_fault is not None:
                        raise open_fault
                    if unopenable is not None:
                        return await _dead_unopenable(
                            unopenable, "origin metadata", "ingress_handoff(origin-unopenable)"
                        )
                    refusal: str | None = None
                    if meta_json:
                        loaded, refusal = json_loads_or_refusal(meta_json)
                        if isinstance(loaded, dict):
                            origin_meta = loaded
                        elif refusal is None:
                            # Valid JSON that is not an object holds no lineage, as on SQLite.
                            refusal = f"not an object: {type(loaded).__name__}"
                    try:
                        child_depth = int(origin_meta.get("correlation_depth", 0) or 0) + 1
                    except (ValueError, TypeError, OverflowError) as exc:
                        refusal = type(exc).__name__
                    if refusal is not None:
                        # Metadata that is not JSON, or a depth int() cannot read (a list, an
                        # infinity, a word): the lineage is unreadable, so the child's depth is
                        # unknowable. The hint is content-free, never the cell's text.
                        log.warning(
                            "ingress_handoff: origin metadata of work-row %s is unparseable (%s);"
                            " dead-lettering",
                            response_row_id,
                            refusal,
                        )
                        return await _consume_dead(
                            "ingress_handoff(origin-metadata)",
                            f"re-ingress origin metadata is unparseable ({refusal})",
                            "re-ingress origin metadata unparseable",
                        )
                    root = origin_meta.get("correlation_root_id") or origin_id
                    if child_depth > correlation_depth_cap:
                        await self._exec_terminal(
                            conn,
                            "ingress_handoff(depth-cap)",
                            (response_row_id,),
                            "UPDATE queue SET status=$1, last_error=$2, next_attempt_at=$3,"
                            " updated_at=$4 WHERE id=$5" + guard,
                            OutboxStatus.DEAD.value,
                            (
                                await self._aenc(
                                    f"re-ingress correlation depth exceeded "
                                    f"({child_depth} > {correlation_depth_cap})",
                                    aad=cell_aad("queue", "last_error", response_row_id),
                                )
                            ),
                            now,
                            now,
                            response_row_id,
                            *guard_args,
                            checked=bool(guard),
                        )
                        await self._event(
                            conn,
                            origin_id,
                            "dead",
                            dest,
                            f"re-ingress depth cap ({child_depth})",
                            now,
                        )
                        await self._maybe_finalize_message(conn, origin_id, now)
                        return True
                    new_mid = MessageStore._reingress_message_id(origin_id, dest, seq, body)
                    exists = await conn.fetchval("SELECT 1 FROM messages WHERE id=$1", new_mid)
                    if exists is None:
                        child_meta = json.dumps(
                            {
                                # First, so the lineage keys win (vault BACKLOG #4796).
                                **(refused_metadata if peek_failed and refused_metadata else {}),
                                "correlation_id": origin_id,
                                "correlation_root_id": root,
                                "correlation_depth": child_depth,
                                "reingress_of_seq": seq,
                            }
                        )
                        await self._insert_message(
                            conn,
                            new_mid,
                            channel_id=loopback_channel_id,
                            raw=refused_raw if peek_failed and refused_raw is not None else body,
                            status=(
                                MessageStatus.ERROR.value
                                if peek_failed
                                else MessageStatus.RECEIVED.value
                            ),
                            control_id=control_id,
                            message_type=message_type,
                            source_type="reingress",
                            summary=summary,
                            metadata=child_meta,
                            error=((peek_error or REINGRESS_PEEK_FAILED) if peek_failed else None),
                            now=now,
                            origin=MessageOrigin.REINGRESS,
                        )
                        if not peek_failed:
                            # ingest-time (ADR 0009) + metrics only; FIFO orders by seq — ADR 0059.
                            ingress_created = now
                            # Hoist the row id so the payload binds to its own row tag.
                            reingress_row_id = uuid4().hex
                            await conn.execute(
                                "INSERT INTO queue (id, message_id, stage, channel_id,"
                                " destination_name, handler_name, payload, status, attempts,"
                                " next_attempt_at, created_at, updated_at)"
                                " VALUES ($1,$2,$3,$4,NULL,NULL,$5,$6,0,$7,$8,$9)",
                                reingress_row_id,
                                new_mid,
                                Stage.INGRESS.value,
                                loopback_channel_id,
                                (
                                    await self._aencrypt(
                                        body,
                                        aad=queue_payload_aad(
                                            row_id=reingress_row_id,
                                            message_id=new_mid,
                                            stage=Stage.INGRESS.value,
                                            channel_id=loopback_channel_id,
                                            destination_name=None,
                                            handler_name=None,
                                            body_ref=None,
                                        ),
                                    )
                                ),
                                OutboxStatus.PENDING.value,
                                now,
                                ingress_created,
                                now,
                            )
                        await self._event(
                            conn,
                            new_mid,
                            "received",
                            None,
                            f"reingress from {origin_id}/{dest}/seq{seq}",
                            now,
                        )
                        await self._event(
                            conn,
                            origin_id,
                            "reingressed",
                            dest,
                            f"-> {new_mid} depth {child_depth}",
                            now,
                        )
                    deleted = await conn.fetchval(
                        "DELETE FROM queue WHERE id=$1 AND stage=$2 AND status=$3 RETURNING id",
                        response_row_id,
                        Stage.RESPONSE.value,
                        OutboxStatus.INFLIGHT.value,
                    )
                    if deleted is None:
                        raise _Noop()  # unreachable under single-owner claim; roll back defensively
                    await self._maybe_finalize_message(conn, origin_id, now)
        except _Noop:
            return False
        except _FencedWrite as exc:
            # Same shape as _Noop: the transaction rolled back, so the work-row is untouched and still
            # claimed. D1 re-pends it. Returning False only gates a wake in _process_response_item, and
            # the response worker's next claim is itself fenced — so there is no hot spin.
            await self._after_fenced_write(exc)
            return False
        except CipherError as exc:
            # BACKLOG #5727: a seal, or any other cipher call no inner arm contains, that the key
            # service gave no verdict on is retried as a QueueOpenFault, raised below, outside this
            # handler, as on SQLite.
            seal_fault = no_verdict_fault(exc)
            if seal_fault is None:
                raise
        finally:
            # BACKLOG #2593: after the transaction, never inside it.
            await report_cell_tag_failures(self, tag_failures)
            for row, error in queue_tag_rows:
                await report_queue_tag_failure(
                    self, self._cipher, row, error=error, outcome=REINGRESS_TAG_FAILURE_OUTCOME
                )
        if seal_fault is not None:
            raise seal_fault
        return True

    async def response_body_for_work_row(self, response_row_id: str) -> str | None:
        """The decrypted artifact body a ``Stage.RESPONSE`` work-row references (ADR 0013) — the Postgres
        twin of :meth:`MessageStore.response_body_for_work_row`."""
        row = await self._pool.fetchrow(
            f"SELECT {QUEUE_TAG_SELECT}, payload FROM queue WHERE id=$1 AND stage=$2",
            response_row_id,
            Stage.RESPONSE.value,
        )
        if row is None:
            return None
        try:
            ref = await cipher_call(self._cipher, open_queue_cell, self._cipher, row) or ""
        except QueueTagError as err:
            # BACKLOG #5982: audited and alerted, then raised, as on SQLite.
            await report_queue_tag_failure(
                self, self._cipher, row, error=err, outcome=REINGRESS_READ_TAG_FAILURE_OUTCOME
            )
            raise
        try:
            mid, dest, seq_s = ref.split("\x1f")
            seq = int(seq_s)
        except ValueError:
            return None  # `ingress_handoff` dead-letters it as a corrupt reference
        art = await self._pool.fetchrow(
            "SELECT body FROM response WHERE message_id=$1 AND destination_name=$2 AND response_seq=$3",
            mid,
            dest,
            seq,
        )
        return (
            await self._adec(art["body"], aad=cell_aad("response", "body", mid, dest, seq))
            if (art and art["body"] is not None)
            else ""
        )

    async def correlate_response(self, message_id: str) -> list[CapturedResponse]:
        """Every captured reply for ``message_id`` (ADR 0013), ordered by destination then
        ``response_seq``; ``body``/``detail`` decrypted. The PHI read surface behind the audited,
        body-gated ``GET /messages/{id}/responses`` route."""
        rows = await self._pool.fetch(
            "SELECT message_id, destination_name, response_seq, body, outcome, detail, resp_headers,"
            " captured_at, kind, ack_code, ack_phase"
            " FROM response WHERE message_id=$1 ORDER BY destination_name, response_seq",
            message_id,
        )
        return [
            CapturedResponse(
                message_id=r["message_id"],
                destination_name=r["destination_name"],
                response_seq=r["response_seq"],
                outcome=r["outcome"],
                detail=(
                    await self._adec(
                        r["detail"],
                        aad=cell_aad(
                            "response",
                            "detail",
                            r["message_id"],
                            r["destination_name"],
                            r["response_seq"],
                        ),
                    )
                ),
                captured_at=r["captured_at"],
                body=(
                    await self._adec(
                        r["body"],
                        aad=cell_aad(
                            "response",
                            "body",
                            r["message_id"],
                            r["destination_name"],
                            r["response_seq"],
                        ),
                    )
                ),
                kind=r["kind"],
                ack_code=r["ack_code"],
                ack_phase=r["ack_phase"],
                headers=decode_response_headers(
                    (
                        await self._adec(
                            r["resp_headers"],
                            aad=cell_aad(
                                "response",
                                "resp_headers",
                                r["message_id"],
                                r["destination_name"],
                                r["response_seq"],
                            ),
                        )
                    ),
                    row_id=r["message_id"],
                ),
            )
            for r in rows
        ]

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
        # ADR 0021 "Response Sent" — see MessageStore.record_ack_sent for the full contract. Own txn
        # (seq SELECT + INSERT); finalizer-invisible; NAK body NULL; AA body only when encrypted.
        now = time.time() if now is None else now
        dest = "\x1fack:" + inbound_name
        # Scrubbed before a pooled connection and its transaction are held (BACKLOG #2984).
        # Whole: a slice cuts its note (#1797).
        scrubbed = safe_text(detail, limit=200) if detail else None
        async with self._timed_acquire() as conn, conn.transaction():
            seq = await conn.fetchval(
                "SELECT COALESCE(MAX(response_seq), 0) + 1 FROM response"
                " WHERE message_id=$1 AND destination_name=$2 AND kind='ack_sent'",
                message_id,
                dest,
            )
            # Encrypt AFTER seq is known so body/detail bind to the (message_id, dest, seq) cell.
            enc_body = (
                (
                    await self._aenc(
                        ack_body, aad=cell_aad("response", "body", message_id, dest, seq)
                    )
                )
                if (ack_body and self._cipher.encrypts)
                else None
            )
            enc_detail = (
                (
                    await self._aenc(
                        scrubbed, aad=cell_aad("response", "detail", message_id, dest, seq)
                    )
                )
                if scrubbed is not None
                else None
            )
            await conn.execute(
                "INSERT INTO response"
                " (message_id, destination_name, response_seq, body, outcome, detail,"
                "  captured_at, kind, ack_code, ack_phase)"
                " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                message_id,
                dest,
                seq,
                enc_body,
                outcome,
                enc_detail,
                now,
                "ack_sent",
                ack_code,
                ack_phase,
            )

    # --- connection events (Corepoint-style transport/lifecycle log, #46) -----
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
        # Pure observer: no queue row, no finalizer, never inside a handoff txn. A burst of one, so
        # the scrub and seal live in ONE place for both writers.
        await self.record_connection_events(
            [
                ConnectionEventWrite(
                    connection=connection,
                    transport=transport,
                    direction=direction,
                    kind=kind,
                    peer_host=peer_host,
                    message_id=message_id,
                    reason=reason,
                    now=now,
                )
            ]
        )

    async def record_connection_events(self, events: Sequence[ConnectionEventWrite]) -> None:
        # A burst in ONE transaction (BACKLOG #1731): one commit per drained burst, not per event.
        # record=False keeps this diagnostic side path out of the worker acquire-wait histogram, the
        # same exemption the low-frequency convenience helpers take.
        stamped = [stamped_connection_event(ev) for ev in events]
        rows = [
            await cipher_call(self._cipher, self._connection_event_params, ev) for ev in stamped
        ]
        if not rows:
            return
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            await conn.executemany(
                "INSERT INTO connection_event"
                " (ts, connection, transport, direction, kind, peer_host, message_id, reason)"
                " VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
                rows,
            )

    def _connection_event_params(self, ev: ConnectionEventWrite) -> tuple[Any, ...]:
        """The INSERT parameters for one connection event. ``reason`` rides the safe_text PHI
        chokepoint (#120), then the cipher."""
        now = ev.get("now")
        if now is None:
            now = time.time()
        connection, kind, reason = ev["connection"], ev["kind"], ev["reason"]
        check_connection_event_kind(kind)
        # Bound to (connection, ts, kind) — the id is BIGSERIAL, unknown here (ASVS 11.3.3).
        reason_enc = (
            self._enc(
                safe_text(reason, limit=200),  # whole: a slice cuts its note (#1797)
                aad=cell_aad("connection_event", "reason", connection, now, kind),
            )
            if reason
            else None
        )
        return (
            now,
            connection,
            ev["transport"],
            ev["direction"],
            kind,
            ev["peer_host"],
            ev["message_id"],
            reason_enc,
        )

    # --- process-in-place dedup ledger (ADR 0129, BACKLOG #142) --------------
    async def is_file_processed(self, *, channel_id: str, file_key: str) -> bool:
        row = await self._pool.fetchval(
            "SELECT 1 FROM processed_files WHERE channel_id=$1 AND file_key=$2 LIMIT 1",
            channel_id,
            file_key,
        )
        return row is not None

    async def has_untagged_processed_file(self, *, channel_id: str) -> bool:
        row = await self._fetchval(
            "SELECT 1 FROM processed_files WHERE channel_id=$1 AND file_key NOT LIKE '%:%' LIMIT 1",
            channel_id,
        )
        return row is not None

    async def record_processed_file(
        self, *, channel_id: str, file_key: str, now: float | None = None
    ) -> None:
        now = time.time() if now is None else now
        await self._pool.execute(
            "INSERT INTO processed_files (channel_id, file_key, processed_at)"
            " VALUES ($1,$2,$3) ON CONFLICT (channel_id, file_key) DO NOTHING",
            channel_id,
            file_key,
            now,
        )

    async def prune_processed_files(
        self,
        *,
        channel_id: str,
        older_than: float,
        keep_last: int,
        now: float | None = None,
    ) -> int:
        del now  # age/count-driven, not clock-arg (signature parity with the other writers)
        deleted = _delete_count(
            await self._pool.execute(
                "DELETE FROM processed_files WHERE channel_id=$1 AND processed_at < $2",
                channel_id,
                older_than,
            )
        )
        # Count-cap: keep the newest `keep_last`; OFFSET n (no LIMIT) returns the surplus to delete.
        deleted += _delete_count(
            await self._pool.execute(
                "DELETE FROM processed_files WHERE channel_id=$1 AND file_key IN ("
                " SELECT file_key FROM processed_files WHERE channel_id=$2"
                " ORDER BY processed_at DESC, file_key DESC OFFSET $3)",
                channel_id,
                channel_id,
                max(0, keep_last),
            )
        )
        return deleted

    # --- saved-search presets (ADR 0136, BACKLOG #151) -----------------------

    async def upsert_search_preset(
        self,
        *,
        preset_id: str,
        owner_user_id: str,
        name: str,
        criteria: str,
        now: float | None = None,
    ) -> tuple[str, bool]:
        require_preset_criteria(criteria)  # BACKLOG #5523: a read refuses a blank cell
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction(isolation="read_committed"):
            find = "SELECT id FROM search_presets WHERE owner_user_id=$1 AND name=$2"
            existing = await conn.fetchval(find, owner_user_id, name)
            effective_id = str(existing) if existing is not None else preset_id
            # Bound to the row id and its owner (BACKLOG #2593). Sealed before the account lock
            # below, which then waits on the cipher only when the id moved.
            enc = await self._aenc(
                criteria,
                aad=preset_criteria_aad(preset_id=effective_id, owner_user_id=owner_user_id),
            )
            # BACKLOG #5671: the owner's account row, so a delete_user that takes it later waits
            # for this write and then deletes the preset. A write that waited behind a delete
            # finds no row and still inserts: an owner with no row is not refused here. READ
            # COMMITTED, so the read after the wait sees what the delete committed.
            await _share_account_row_pg(conn, owner_user_id)
            again = await conn.fetchval(find, owner_user_id, name)
            if again != existing:  # another upsert of this name committed meanwhile
                existing = again
                effective_id = str(existing) if existing is not None else preset_id
                enc = await self._aenc(
                    criteria,
                    aad=preset_criteria_aad(preset_id=effective_id, owner_user_id=owner_user_id),
                )
            if existing is not None:
                await conn.execute(
                    "UPDATE search_presets SET criteria=$1, updated_at=$2 WHERE id=$3",
                    enc,
                    now,
                    effective_id,
                )
                return effective_id, True
            await conn.execute(
                "INSERT INTO search_presets (id, owner_user_id, name, criteria, created_at, updated_at)"
                " VALUES ($1,$2,$3,$4,$5,$6)",
                effective_id,
                owner_user_id,
                name,
                enc,
                now,
                now,
            )
            return effective_id, False

    async def list_search_presets(self, owner_user_id: str) -> list[dict[str, Any]]:
        rows = await self._pool.fetch(
            "SELECT id, name, created_at, updated_at FROM search_presets"
            " WHERE owner_user_id=$1 ORDER BY name",
            owner_user_id,
        )
        return [dict(r) for r in rows]

    @audits_cell_tag
    async def get_search_preset(
        self, *, preset_id: str, owner_user_id: str, now: float | None = None
    ) -> dict[str, Any] | None:
        row = await self._pool.fetchrow(
            "SELECT id, name, criteria, created_at, updated_at, last_used_at FROM search_presets"
            " WHERE id=$1 AND owner_user_id=$2",
            preset_id,
            owner_user_id,
        )
        if row is None:
            return None
        out = dict(row)
        # Bound to the row id and its owner (BACKLOG #2593): a preset moved to another owner outside
        # the store refuses here.
        out["criteria"] = await cipher_call(
            self._cipher,
            open_preset_criteria,
            self._cipher,
            row["criteria"],
            preset_id=preset_id,
            owner_user_id=owner_user_id,
        )
        # #306: stamp last-USED, best-effort and AFTER the read — a usage hint must never fail the
        # recall it annotates (SQLite parity). The returned dict carries the PRE-stamp value.
        try:
            await self._pool.execute(
                "UPDATE search_presets SET last_used_at=$1 WHERE id=$2",
                time.time() if now is None else now,
                preset_id,
            )
        except Exception:  # noqa: BLE001 — a usage hint must never fail the recall it annotates
            log.warning("failed to stamp search-preset last_used_at", exc_info=True)
        return out

    async def delete_search_preset(self, *, preset_id: str, owner_user_id: str) -> bool:
        deleted = _delete_count(
            await self._pool.execute(
                "DELETE FROM search_presets WHERE id=$1 AND owner_user_id=$2",
                preset_id,
                owner_user_id,
            )
        )
        return deleted > 0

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
        limit = max(1, min(limit, 1000))  # server-side clamp
        clause, params = self._connection_event_where(
            connection, kinds, since, before_id, allowed_channels
        )
        params += [limit, max(offset, 0)]
        rows = await self._pool.fetch(
            "SELECT id, ts, connection, transport, direction, kind, peer_host, message_id, reason"
            f" FROM connection_event{clause} ORDER BY ts DESC, id DESC"
            f" LIMIT ${len(params) - 1} OFFSET ${len(params)}",
            *params,
        )
        return [
            ConnectionEvent(
                id=r["id"],
                ts=r["ts"],
                connection=r["connection"],
                transport=r["transport"],
                direction=r["direction"],
                kind=r["kind"],
                peer_host=r["peer_host"],
                message_id=r["message_id"],
                # BACKLOG #5970: only a reason under a key the store does not hold is withheld.
                reason=(
                    await cipher_call(
                        self._cipher,
                        open_listed_cell,
                        self._cipher,
                        r["reason"],
                        cell_aad("connection_event", "reason", r["connection"], r["ts"], r["kind"]),
                        table="connection_event",
                    )
                ),
            )
            for r in rows
        ]

    async def connection_event_extent(
        self,
        *,
        connection: str | None = None,
        kinds: Sequence[str] | None = None,
        since: float | None = None,
        before_id: int | None = None,
        allowed_channels: Sequence[str] | None,
    ) -> tuple[int, int]:
        """The total :meth:`list_connection_events` pages through, and its newest ``id`` or 0
        (BACKLOG #2438)."""
        clause, params = self._connection_event_where(
            connection, kinds, since, before_id, allowed_channels
        )
        row = await self._fetchone(
            f"SELECT COUNT(*) AS n, MAX(id) AS newest FROM connection_event{clause}", *params
        )
        return (int(row["n"]), int(row["newest"] or 0)) if row is not None else (0, 0)

    @staticmethod
    def _connection_event_where(
        connection: str | None,
        kinds: Sequence[str] | None,
        since: float | None,
        before_id: int | None,
        allowed_channels: Sequence[str] | None,
    ) -> tuple[str, list[Any]]:
        """The ``WHERE`` text and its bound ``$N`` values shared by :meth:`list_connection_events`
        and :meth:`connection_event_extent`, so a page and its total read the same set."""
        where: list[str] = []
        params: list[Any] = []
        if connection is not None:
            params.append(connection)
            where.append(f"connection=${len(params)}")
        if kinds:
            placeholders = ",".join(f"${len(params) + i + 1}" for i in range(len(kinds)))
            params.extend(kinds)
            where.append(f"kind IN ({placeholders})")
        if since is not None:
            params.append(since)
            where.append(f"ts>=${len(params)}")
        if before_id is not None:
            params.append(before_id)
            where.append(f"id<${len(params)}")
        # Per-channel RBAC: a scoped caller sees ONLY their own inbound-direction events and never any
        # outbound row (which spans channels), matching the SQLite path and the metadata/purge boundary.
        if allowed_channels is not None:
            where.append("direction='inbound'")
            _append_channel_scope_pg(where, params, "connection", allowed_channels)
        return (" WHERE " + " AND ".join(where)) if where else "", params

    # --- operator alert-state (ADR 0044, #56) --------------------------------
    # >>> alert_instance block (#56) — self-contained; the coordinator integrates the store files <<<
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
        # Pure observer (ADR 0044 D2): no queue row, no finalizer. De-dup grain = ADR 0014's
        # (event_type, connection) key. ON CONFLICT on the partial unique index folds a re-fire into the
        # live instance (bump last_seen + count, refresh severity/reason); an acknowledged instance stays
        # acknowledged (COALESCE keeps acked_*). Atomic upsert in one statement. reason rides safe_text +
        # the cipher. escalation_tier (#81, ADR 0133) is kept monotonic via GREATEST. The caller wraps it
        # fail-soft.
        now = time.time() if now is None else now
        # Bound to (event_type, connection) — the de-dup grain the upsert keys on, so the SAME AAD covers
        # the INSERT and the ON CONFLICT UPDATE that never sees the BIGSERIAL id (ASVS 11.3.3).
        reason_enc = (
            (
                await self._aenc(
                    safe_text(reason, limit=200),  # whole: a slice cuts its note (#1797)
                    aad=cell_aad("alert_instance", "reason", event_type, connection),
                )
            )
            if reason
            else None
        )
        await self._pool.execute(
            "INSERT INTO alert_instance"
            " (event_type, connection, severity, status, first_seen, last_seen, count, reason,"
            " escalation_tier, raised_by)"
            " VALUES ($1,$2,$3,'open',$4,$4,1,$5,$6,$7)"
            " ON CONFLICT (event_type, connection) WHERE status <> 'resolved' DO UPDATE SET"
            " last_seen=EXCLUDED.last_seen, count=alert_instance.count+1,"
            " severity=EXCLUDED.severity, reason=EXCLUDED.reason,"
            " escalation_tier=GREATEST(alert_instance.escalation_tier, EXCLUDED.escalation_tier),"
            " raised_by=EXCLUDED.raised_by",
            event_type,
            connection,
            severity,
            now,
            reason_enc,
            escalation_tier,
            raised_by,
        )

    async def list_active_alert_instances(
        self,
        *,
        limit: int = 200,
        allowed_channels: Sequence[str] | None,
        suspended_until_after: float | None = None,
    ) -> list[AlertInstance]:
        limit = max(1, min(limit, 1000))  # server-side clamp
        where = [_ACTIVE_ALERT_STATUS_SQL]
        params: list[Any] = []
        if allowed_channels is not None:
            _append_channel_scope_pg(where, params, "connection", allowed_channels)
        if suspended_until_after is not None:  # vault BACKLOG #3100 item 14: see the SQLite twin
            params.append(suspended_until_after)
            where.append(f"suspended_until > ${len(params)}")
        clause = " WHERE " + " AND ".join(where)
        params.append(limit)
        rows = await self._pool.fetch(
            "SELECT id, event_type, connection, severity, status, first_seen, last_seen, count,"
            " reason, acked_by, acked_at, resolved_at, suspended_until, escalation_tier"
            f" FROM alert_instance{clause}"
            f" ORDER BY last_seen DESC, id DESC LIMIT ${len(params)}",
            *params,
        )
        return [
            await cipher_call(self._cipher, self._alert_instance_row, r, listed=True) for r in rows
        ]

    async def summarize_active_alert_instances(
        self, *, allowed_channels: Sequence[str] | None
    ) -> AlertSummary:
        # BACKLOG #1564 — see the SQLite twin: same active predicate, same RBAC scope, aggregate over
        # every row in scope rather than over a page. The rank CASE is shared so it cannot drift.
        where = [_ACTIVE_ALERT_STATUS_SQL]
        params: list[Any] = []
        if allowed_channels is not None:
            _append_channel_scope_pg(where, params, "connection", allowed_channels)
        clause = " WHERE " + " AND ".join(where)
        # `_fetchone`, NOT `self._pool.fetchrow`: the bounded helper, so this borrow is capped by
        # [store].acquire_timeout (BACKLOG #1052). The nav bell polls roughly every 15s from every open
        # tab, so an unbounded borrow here would hang the poll on a saturated pool instead of failing
        # fast -- and the route's degrade path only runs if the await returns.
        row = await self._fetchone(
            f"SELECT COUNT(*) AS n, MAX({_ALERT_SEVERITY_RANK_SQL}) AS worst"
            f" FROM alert_instance{clause}",
            *params,
        )
        return _alert_summary(row)

    async def get_alert_instance(
        self, alert_id: int, *, allowed_channels: Sequence[str] | None
    ) -> AlertInstance | None:
        where = ["id=$1"]
        params: list[Any] = [alert_id]
        if allowed_channels is not None:
            _append_channel_scope_pg(where, params, "connection", allowed_channels)
        clause = " WHERE " + " AND ".join(where)
        row = await self._pool.fetchrow(
            "SELECT id, event_type, connection, severity, status, first_seen, last_seen, count,"
            " reason, acked_by, acked_at, resolved_at, suspended_until, escalation_tier"
            f" FROM alert_instance{clause}",
            *params,
        )
        return (
            await cipher_call(self._cipher, self._alert_instance_row, row, listed=False)
            if row is not None
            else None
        )

    def _alert_instance_row(self, r: Any, *, listed: bool) -> AlertInstance:
        aad = cell_aad("alert_instance", "reason", r["event_type"], r["connection"])
        return AlertInstance(
            id=r["id"],
            event_type=r["event_type"],
            connection=r["connection"],
            severity=r["severity"],
            status=r["status"],
            first_seen=r["first_seen"],
            last_seen=r["last_seen"],
            count=int(r["count"]),
            # BACKLOG #5970: on a list read only, a reason under a key the store does not hold is
            # withheld; a by-id read raises every refusal, as before (owner ruling 2026-11-19).
            reason=(
                open_listed_cell(self._cipher, r["reason"], aad, table="alert_instance")
                if listed
                else self._dec(r["reason"], aad=aad)
            ),
            acked_by=r["acked_by"],
            acked_at=r["acked_at"],
            resolved_at=r["resolved_at"],
            suspended_until=r["suspended_until"],
            escalation_tier=int(r["escalation_tier"]),
        )

    async def set_connection_flag(
        self,
        connection: str,
        direction: str,
        *,
        flagged: bool,
        audit: AuditAppend,
        now: float | None = None,
    ) -> None:
        """See :meth:`messagefoundry.store.base.QueueStore.set_connection_flag`.

        The audit advisory lock comes FIRST, before the flag statement, and holds to the commit, so
        two toggles from any engine shard or node run one after the other, and the later one's flag
        statement sees the earlier one's commit. Taken at the append instead, a clear beside another
        session's uncommitted set would delete nothing and still append the newer row. The append
        re-takes the lock, which the same transaction may do. Only toggles write
        ``connection_flag``, and each holds the audit lock first, so a row lock under it cannot
        cycle; ``tests/test_connection_flag.py`` fails on another writer it can see.

        READ COMMITTED is pinned, as :meth:`reserve_upload_quota` pins it: a REPEATABLE READ server
        default would take the snapshot as the lock statement starts, before it waits.

        The flag statement holds the audit lock while it waits for its row, so its lock waits are
        bounded by ``lock_timeout``, at
        :data:`~messagefoundry.store.base.CONNECTION_FLAG_LOCK_TIMEOUT_SECONDS` each: Postgres times
        each lock acquisition separately, so a statement that meets two locks can pass it. The pool
        sets no server ``statement_timeout``, so without it the wait would run to asyncpg's client-side
        ``command_timeout``, or without end at 0, unless the role or database set a bound of its
        own; a foreign lock on ``connection_flag`` would hold every audit append that long. It is
        set after the advisory lock, whose wait keeps its own bound, and only tightens, as the
        schema batch's does. It is local to the transaction, so it ends with it. It also bounds the
        append's lock waits, so a lock on ``audit_log`` held past it, such as a schema change's,
        fails the toggle with the driver's own 55P03 rather than the typed refusal. SQLSTATE 55P03
        from the flag statement raises
        :class:`~messagefoundry.store.base.ConnectionFlagLockTimeout`, and the transaction rolls
        back. Where a non-zero ``command_timeout`` is at or under the bound, that ends the wait
        first, as asyncpg's own timeout, not retried."""
        audit_row = if_applied(audit)  # BACKLOG #6589: a missing row is refused before any write
        now = time.time() if now is None else now
        bound = CONNECTION_FLAG_LOCK_TIMEOUT_SECONDS
        async with (
            AuditedWrite(now) as written,
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation="read_committed"),
        ):
            await self._advisory_lock(conn, _LOCK_CLASS_AUDIT, _AUDIT_LOCK)
            await conn.execute(_DDL_LOCK_TIMEOUT_SQL, math.ceil(bound * 1000))
            sql = (
                "INSERT INTO connection_flag (connection, direction) VALUES ($1, $2)"
                " ON CONFLICT (connection, direction) DO NOTHING"
                if flagged
                else "DELETE FROM connection_flag WHERE connection=$1 AND direction=$2"
            )
            try:
                await conn.execute(sql, connection, direction)
            except Exception as exc:
                if driver_sqlstate(exc) == _LOCK_NOT_AVAILABLE:
                    raise ConnectionFlagLockTimeout(self.backend, bound) from exc
                raise
            await self._append_operator_audit(conn, written, audit_row, True)

    async def list_connection_flags(self) -> set[tuple[str, str]]:
        """See :meth:`messagefoundry.store.base.QueueStore.list_connection_flags`."""
        rows = await self._fetchall("SELECT connection, direction FROM connection_flag")
        return {(str(r["connection"]), str(r["direction"])) for r in rows}

    async def _alert_write(
        self, sql: str, *params: Any, audit_row: OperatorAudit[bool], now: float
    ) -> bool:
        """One operator alert UPDATE with its audit row, in one transaction (vault BACKLOG #3217).
        The row is appended only when the UPDATE matched, so a 404 writes nothing. ``audit_row`` is
        the caller's :func:`if_applied`, taken as its first statement, so a missing row was refused
        before this borrows a connection (BACKLOG #6589)."""
        async with (
            AuditedWrite(now) as written,
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            applied = _rowcount(await conn.execute(sql, *params)) > 0
            await self._append_operator_audit(conn, written, audit_row, applied)
        return applied

    async def ack_alert_instance(
        self, alert_id: int, *, actor: str, audit: AuditAppend, now: float | None = None
    ) -> bool:
        audit_row = if_applied(audit)  # BACKLOG #6589: a missing row is refused before any write
        now = time.time() if now is None else now
        return await self._alert_write(
            "UPDATE alert_instance SET status='acknowledged', acked_by=$1, acked_at=$2"
            " WHERE id=$3 AND status<>'resolved'",
            actor,
            now,
            alert_id,
            audit_row=audit_row,
            now=now,
        )

    async def resolve_alert_instance(
        self, alert_id: int, *, audit: AuditAppend, now: float | None = None
    ) -> bool:
        audit_row = if_applied(audit)  # BACKLOG #6589: a missing row is refused before any write
        now = time.time() if now is None else now
        return await self._alert_write(
            "UPDATE alert_instance SET status='resolved', resolved_at=$1"
            " WHERE id=$2 AND status<>'resolved'",
            now,
            alert_id,
            audit_row=audit_row,
            now=now,
        )

    async def resolve_alert_instances_for(
        self, *, event_type: str, connection: str, now: float | None = None
    ) -> int:
        now = time.time() if now is None else now
        result = await self._pool.execute(
            "UPDATE alert_instance SET status='resolved', resolved_at=$1"
            " WHERE event_type=$2 AND connection=$3 AND status<>'resolved'",
            now,
            event_type,
            connection,
        )
        return _rowcount(result)

    async def open_alert_generations(
        self, *, event_type: str, connection: str | None = None
    ) -> list[AlertGeneration]:
        # BACKLOG #3269: (id, connection, count) of the live instances of one type. No reason read.
        # status<>'resolved': ux_alert_instance_open's own filter, so the read seeks that index.
        where = ["event_type=$1", "status<>'resolved'"]
        params: list[Any] = [event_type]
        if connection is not None:
            where.append("connection=$2")
            params.append(connection)
        # Bounded borrow (BACKLOG #1052): every engine process polls this once a minute.
        rows = await self._fetchall(
            "SELECT id, connection, count FROM alert_instance WHERE "
            + " AND ".join(where)
            + " ORDER BY id",
            *params,
        )
        return [AlertGeneration(int(r["id"]), str(r["connection"]), int(r["count"])) for r in rows]

    async def resolve_alert_instances_fenced(
        self,
        *,
        event_type: str,
        connection: str,
        raised_by: str,
        seen: AlertGeneration | None,
        now: float | None = None,
    ) -> int:
        # BACKLOG #4916: close the key's live instance only when its newest raise is one this writer
        # saw at the clear (seen_id/seen_count) or is this writer's own (raised_by). Clock-free.
        # A bounded borrow (BACKLOG #1052); a timed-out borrow is a failed attempt the sink retries.
        now = time.time() if now is None else now
        seen_id, seen_count = (seen.id, seen.count) if seen is not None else (-1, -1)
        return await self._execute(
            "UPDATE alert_instance SET status='resolved', resolved_at=$1"
            " WHERE event_type=$2 AND connection=$3 AND status<>'resolved'"
            " AND (raised_by=$4 OR (id=$5 AND count<=$6))",
            now,
            event_type,
            connection,
            raised_by,
            seen_id,
            seen_count,
        )

    async def resolve_alert_generation(
        self, *, alert_id: int, through_count: int, now: float | None = None
    ) -> int:
        # BACKLOG #3269: resolve one live instance only while no raise has folded in past
        # through_count. Clock-free.
        now = time.time() if now is None else now
        return await self._execute(
            "UPDATE alert_instance SET status='resolved', resolved_at=$1"
            " WHERE id=$2 AND count<=$3 AND status<>'resolved'",
            now,
            alert_id,
            through_count,
        )

    async def suspend_alert_instance(
        self, alert_id: int, *, until: float, audit: AuditAppend, now: float | None = None
    ) -> AlertInstance | None:
        audit_row = if_applied(audit)  # BACKLOG #6589: a missing row is refused before any write
        # #143 windowed suspend (NOTIFICATION-only): set suspended_until on a live instance. Refuses a
        # resolved one; returns the updated row (for the API echo + seeding the sink cache) or None.
        if not await self._alert_write(
            "UPDATE alert_instance SET suspended_until=$1 WHERE id=$2 AND status<>'resolved'",
            until,
            alert_id,
            audit_row=audit_row,
            now=time.time() if now is None else now,
        ):
            return None
        return await self.get_alert_instance(alert_id, allowed_channels=None)

    async def resume_alert_instance(
        self, alert_id: int, *, audit: AuditAppend, now: float | None = None
    ) -> AlertInstance | None:
        audit_row = if_applied(audit)  # BACKLOG #6589: a missing row is refused before any write
        # #143: clear a windowed suspend. Idempotent; returns the row or None (unknown/already resolved).
        if not await self._alert_write(
            "UPDATE alert_instance SET suspended_until=NULL WHERE id=$1 AND status<>'resolved'",
            alert_id,
            audit_row=audit_row,
            now=time.time() if now is None else now,
        ):
            return None
        return await self.get_alert_instance(alert_id, allowed_channels=None)

    async def count_open_alerts_by_connection(self) -> dict[str, int]:
        rows = await self._pool.fetch(
            "SELECT connection, COUNT(*) AS n FROM alert_instance"
            " WHERE status='open' GROUP BY connection"
        )
        return {r["connection"]: int(r["n"]) for r in rows}

    async def purge_alert_instances(self, *, older_than: float, now: float | None = None) -> int:
        result = await self._pool.execute(
            "DELETE FROM alert_instance WHERE status='resolved' AND resolved_at IS NOT NULL"
            " AND resolved_at < $1",
            older_than,
        )
        return _rowcount(result)

    # <<< end alert_instance block (#56) >>>

    async def mark_failed(
        self, outbox_id: str, error: str, retry: RetryPolicy, now: float | None = None
    ) -> FailOutcome:
        """Reschedule with exponential backoff, or dead-letter if retries are exhausted. Returns a
        :class:`FailOutcome`: ``retry_at`` on the retry branch, whether or not the row was still
        INFLIGHT or PENDING to re-pend (the runner arms the per-lane retry wake on it — WS-C), and
        ``dead`` 1 when this call dead-lettered the row. See the base contract."""
        error = safe_text(error)  # PHI chokepoint (#120)
        now = time.time() if now is None else now
        try:
            async with (
                self._timed_acquire() as conn,
                conn.transaction(isolation=_FINALIZE_ISOLATION),
            ):
                # FOR UPDATE: the DEAD branch's decline below reads the row this transaction then
                # writes, so no writer moves it in between (ADR 0157 Amendment C).
                row = await conn.fetchrow("SELECT * FROM queue WHERE id=$1 FOR UPDATE", outbox_id)
                if row is None:
                    return FailOutcome()
                attempts = row["attempts"]
                # max_attempts None = retry forever; a finite cap dead-letters once exhausted.
                if retry.max_attempts is not None and attempts >= retry.max_attempts:
                    if row["status"] in _RESOLVED_STATUSES:
                        # ADR 0157 Amendment C (vault BACKLOG #4607 step 6): a row already DONE,
                        # DEAD or CANCELLED is left as it is. Read under the lock and kept out of
                        # the UPDATE, so a miss there is still the epoch fence alone.
                        return FailOutcome()
                    status, next_at, event = OutboxStatus.DEAD.value, now, "dead"
                else:
                    # vault BACKLOG #2761: never overflows, so attempt 1025+ keeps the cap's pace.
                    backoff = retry.backoff_for(attempts)
                    status, next_at, event = OutboxStatus.PENDING.value, now + backoff, "failed"
                # ADR 0157 C1 — the epoch fence guards the DEAD branch ONLY. The retry branch returns
                # the row to PENDING; fencing THAT would leave it INFLIGHT instead — converting a
                # permitted duplicate into a forbidden strand. Amendment A (BACKLOG #2078, #2348) gives
                # the retry branch a STATUS term instead, widened by owner ruling 2026-09-29: it
                # re-pends a row that is INFLIGHT or PENDING, so a late worker cannot re-pend a row
                # that is already DONE, DEAD or CANCELLED, and a row reclaim_expired_leases re-pended
                # mid-send still takes this attempt's backoff, event and last_error. A row it declines
                # is terminal, so it cannot strand one. ONE statement with a conditional suffix, not
                # two: the DEAD/retry decision is already computed above, strictly before the UPDATE.
                retrying = status == OutboxStatus.PENDING.value
                guard, guard_args = (
                    (
                        " AND status IN ($6, $7)",
                        [OutboxStatus.INFLIGHT.value, OutboxStatus.PENDING.value],
                    )
                    if retrying
                    else self._resolve_guard(6)
                )
                sql = (
                    "UPDATE queue SET status=$1, next_attempt_at=$2, last_error=$3, updated_at=$4,"
                    " owner=NULL, lease_expires_at=NULL WHERE id=$5" + guard
                )
                args = (
                    status,
                    next_at,
                    await self._aenc(error, aad=cell_aad("queue", "last_error", outbox_id)),
                    now,
                    outbox_id,
                    *guard_args,
                )
                if retrying:
                    # Not through _exec_terminal: a miss here is a no-op, never a fence. A miss is a
                    # terminal (or vanished) row. It writes nothing, not even the 'failed' event, and
                    # still returns the retry time, as Amendment A's ruling item 3 chose.
                    if _rowcount(await conn.execute(sql, *args)) == 0:
                        return FailOutcome(retry_at=next_at, head_id=outbox_id, attempts=attempts)
                else:
                    await self._exec_terminal(
                        conn, "mark_failed(dead)", (outbox_id,), sql, *args, checked=bool(guard)
                    )
                await self._event(
                    conn,
                    row["message_id"],
                    event,
                    row["destination_name"],
                    f"attempt {attempts}: {error}",
                    now,
                )
                if status == OutboxStatus.DEAD.value:
                    await self._maybe_finalize_message(conn, row["message_id"], now)
                    return FailOutcome(
                        dead=1,
                        head_id=outbox_id,
                        attempts=attempts,
                        dead_messages=(row["message_id"],),
                    )
                return FailOutcome(retry_at=next_at, head_id=outbox_id, attempts=attempts)
        except _FencedWrite as exc:
            await self._after_fenced_write(exc)
            # No retry time, so _mark_failed_and_arm arms no retry timer: D1 re-pended the row and
            # only the SUCCESSOR may claim it. Nothing is dead: the fence rolled the DEAD write back.
            return FailOutcome()

    async def _seal_reasons(self, outbox_ids: Sequence[str], error: str) -> dict[str, Any]:
        """Seal one ``last_error`` per distinct id still open, each to its own row id, outside any
        transaction: the batch dead-letters call this before they take a row lock (BACKLOG #5724).
        An unlocked read picks the open rows, so a member already gone or resolved spends no seal
        (an AES-GCM invocation) and a batch with none open makes no key-service call. A member that
        reopens after this read is sealed under its lock by :meth:`_reason_for`."""
        ids = list(dict.fromkeys(outbox_ids))
        if not ids:
            return {}
        rows = await self._fetchall("SELECT id, status FROM queue WHERE id = ANY($1::text[])", ids)
        open_ids = {str(r["id"]) for r in rows if r["status"] not in _RESOLVED_STATUSES}
        return {
            oid: await self._aenc(error, aad=cell_aad("queue", "last_error", oid))
            for oid in ids
            if oid in open_ids
        }

    async def _reason_for(self, sealed: dict[str, Any], outbox_id: str, error: str) -> Any:
        """``outbox_id``'s reason from :meth:`_seal_reasons`, or sealed now, under the row lock, for
        a member that was resolved at that read and has reopened since: rare, and correct."""
        if outbox_id in sealed:
            return sealed[outbox_id]
        return await self._aenc(error, aad=cell_aad("queue", "last_error", outbox_id))

    async def mark_batch_failed(
        self,
        outbox_ids: Sequence[str],
        error: str,
        retry: RetryPolicy,
        now: float | None = None,
    ) -> FailOutcome:
        """Re-pend (or dead-letter) N outbound rows that failed **as a unit** — the batch counterpart of
        :meth:`mark_failed` (ADR 0082). One disposition, decided from the head member's attempts and
        applied identically to all N (same ``next_attempt_at`` → re-claimed as the identical prefix, or
        all dead-letter together). Returns a :class:`FailOutcome` naming the first member still
        open (the first present when every member is resolved), with the shared ``next_attempt_at``
        or the count written DEAD. On either branch a member already DONE, DEAD or CANCELLED is
        skipped and keeps its own state (ADR 0157 Amendments A, widened 2026-09-29, and D); the
        shared retry time still comes back when every member was skipped."""
        error = safe_text(error)  # PHI chokepoint (#120)
        now = time.time() if now is None else now
        # Each open member's reason sealed before the first row lock is taken, so no reason seal
        # runs while the batch's rows are locked (BACKLOG #5724, as #3929). Each event's detail is
        # still sealed under the locks, in _event, so a slow key service still delays them there.
        outbox_ids = tuple(outbox_ids)  # read twice now, so a one-shot iterable is kept
        sealed = await self._seal_reasons(outbox_ids, error)
        try:
            async with (
                self._timed_acquire() as conn,
                conn.transaction(isolation=_FINALIZE_ISOLATION),
            ):
                present = []
                for outbox_id in outbox_ids:
                    # FOR UPDATE, one keyed read at a time in the caller's order, the order
                    # mark_batch_done's UPDATEs lock the same rows in: the DEAD branch's skip below
                    # reads the row this transaction then writes (ADR 0157 Amendment D).
                    row = await conn.fetchrow(
                        "SELECT * FROM queue WHERE id=$1 FOR UPDATE", outbox_id
                    )
                    if row is not None:
                        present.append((outbox_id, row))
                if not present:
                    return FailOutcome()
                # A resolved member has left the batch, so its attempts decide nothing (BACKLOG
                # #5724).
                head_id, head_row = _batch_head(present, lambda m: m[1]["status"])
                head_attempts = head_row["attempts"]
                if retry.max_attempts is not None and head_attempts >= retry.max_attempts:
                    status, next_at, event = OutboxStatus.DEAD.value, now, "dead"
                else:
                    # vault BACKLOG #2761: never overflows, so attempt 1025+ keeps the cap's pace.
                    backoff = retry.backoff_for(head_attempts)
                    status, next_at, event = OutboxStatus.PENDING.value, now + backoff, "failed"
                # ADR 0157 C1 — the identical DEAD-branch-only split as mark_failed, decided ONCE from
                # head_attempts and rendered ONCE for the whole loop: a fence on any member raises out
                # and rolls all N back, matching the all-or-nothing contract the docstring promises.
                # Amendment A, as mark_failed (widened 2026-09-29): on the retry branch a terminal
                # member is skipped, event and all, and the INFLIGHT and PENDING members re-pend
                # together to the one shared deadline.
                retrying = status == OutboxStatus.PENDING.value
                guard, guard_args = (
                    (
                        " AND status IN ($6, $7)",
                        [OutboxStatus.INFLIGHT.value, OutboxStatus.PENDING.value],
                    )
                    if retrying
                    else self._resolve_guard(6)
                )
                sql = (
                    "UPDATE queue SET status=$1, next_attempt_at=$2, last_error=$3, updated_at=$4,"
                    " owner=NULL, lease_expires_at=NULL WHERE id=$5" + guard
                )
                finalize: dict[str, None] = {}
                changed = 0
                for outbox_id, row in present:
                    # ADR 0157 Amendment D (BACKLOG #5724): the DEAD branch skips a resolved member,
                    # read under its lock above, and its UPDATE carries no status term (C3). The retry
                    # branch skips it here too, as its status term would: that lock holds the status,
                    # so the skip changes nothing written and seals no reason under the lock.
                    if row["status"] in _RESOLVED_STATUSES:
                        continue
                    args = (
                        status,
                        next_at,
                        await self._reason_for(sealed, outbox_id, error),
                        now,
                        outbox_id,
                        *guard_args,
                    )
                    if retrying:
                        if _rowcount(await conn.execute(sql, *args)) == 0:
                            continue
                    else:
                        await self._exec_terminal(
                            conn,
                            "mark_batch_failed(dead)",
                            tuple(oid for oid, _row in present),
                            sql,
                            *args,
                            checked=bool(guard),
                        )
                    changed += 1
                    await self._event(
                        conn,
                        row["message_id"],
                        event,
                        row["destination_name"],
                        f"attempt {row['attempts']}: {error}",
                        now,
                    )
                    if status == OutboxStatus.DEAD.value:
                        finalize[row["message_id"]] = None
                for message_id in sorted(finalize):  # H-8 canonical order (see below)
                    await self._maybe_finalize_message(conn, message_id, now)
                return FailOutcome(
                    retry_at=next_at if retrying else None,
                    dead=0 if retrying else changed,
                    head_id=head_id,
                    attempts=head_attempts,
                    dead_messages=tuple(finalize),  # filled on the DEAD branch only
                )
        except _FencedWrite as exc:
            await self._after_fenced_write(exc)
            return FailOutcome()

    async def dead_letter_batch(
        self, outbox_ids: Sequence[str], error: str, now: float | None = None
    ) -> int:
        """Force N outbound rows terminal (``DEAD``) in one transaction — the batch counterpart of
        :meth:`dead_letter_now` (ADR 0082 decision #1: a permanent envelope reject dead-letters all N).
        A member already DONE, DEAD or CANCELLED keeps its state (ADR 0157 Amendment D). Returns the
        count written."""
        error = safe_text(error)  # PHI chokepoint (#120)
        now = time.time() if now is None else now
        guard, guard_args = self._resolve_guard(
            6
        )  # ADR 0157 C1 — TERMINAL, once for the whole loop
        # As mark_batch_failed: every open reason sealed before the first row lock (BACKLOG #5724).
        outbox_ids = tuple(outbox_ids)  # read twice now, so a one-shot iterable is kept
        sealed = await self._seal_reasons(outbox_ids, error)
        try:
            async with (
                self._timed_acquire() as conn,
                conn.transaction(isolation=_FINALIZE_ISOLATION),
            ):
                finalize: dict[str, None] = {}
                written = 0
                for outbox_id in outbox_ids:
                    # BACKLOG #5724: locked in the caller's order, as mark_batch_failed reads them.
                    row = await conn.fetchrow(
                        "SELECT * FROM queue WHERE id=$1 FOR UPDATE", outbox_id
                    )
                    if row is None or row["status"] in _RESOLVED_STATUSES:
                        continue
                    await self._exec_terminal(
                        conn,
                        "dead_letter_batch",
                        tuple(outbox_ids),
                        "UPDATE queue SET status=$1, next_attempt_at=$2, last_error=$3, updated_at=$4,"
                        " owner=NULL, lease_expires_at=NULL WHERE id=$5" + guard,
                        OutboxStatus.DEAD.value,
                        now,
                        await self._reason_for(sealed, outbox_id, error),
                        now,
                        outbox_id,
                        *guard_args,
                        checked=bool(guard),
                    )
                    await self._event(
                        conn, row["message_id"], "dead", row["destination_name"], error, now
                    )
                    written += 1
                    finalize[row["message_id"]] = None
                for message_id in sorted(finalize):  # H-8 canonical order (see below)
                    await self._maybe_finalize_message(conn, message_id, now)
                return written
        except _FencedWrite as exc:
            await self._after_fenced_write(exc)
            return 0

    async def pending_depth(
        self, name: str, *, stage: str = Stage.OUTBOUND.value
    ) -> tuple[int, float | None]:
        """``(pending_count, oldest_created_at)`` for one lane at ``stage`` (lane key stage-aware)."""
        lane_col = self._lane_col(stage)
        row = await self._fetchone(
            f"SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM queue"
            f" WHERE stage=$1 AND {lane_col}=$2 AND status=$3",
            stage,
            name,
            OutboxStatus.PENDING.value,
        )
        count = int(row["n"]) if row is not None else 0
        oldest = row["oldest"] if row is not None else None
        return count, (float(oldest) if oldest is not None else None)

    async def inflight_by_lane(self, *, stage: str) -> dict[str, tuple[int, float]]:
        """``{lane: (inflight_count, oldest_claimed_at)}`` at ``stage`` (see the protocol). Every claim
        writes ``updated_at`` with the lease, and no lease renewal rewrites it, so the smallest
        ``updated_at`` is the oldest claim time."""
        lane_col = self._lane_col(stage)
        rows = await self._fetchall(
            f"SELECT {lane_col} AS lane, COUNT(*) AS n, MIN(updated_at) AS oldest FROM queue"
            f" WHERE stage=$1 AND status=$2 GROUP BY {lane_col}",
            stage,
            OutboxStatus.INFLIGHT.value,
        )
        return {str(r["lane"]): (int(r["n"]), float(r["oldest"])) for r in rows}

    async def reply_wait_state(self, message_id: str, destination_name: str) -> ReplyWaitState:
        """Metadata-only state for one synchronous-reply wait tick (ADR 0154 D3).

        Three narrow indexed reads, decoding nothing — see :class:`ReplyWaitState` for why the
        message's own status is returned alongside the destination's row states."""
        message_row = await self._fetchone("SELECT status FROM messages WHERE id=$1", message_id)
        queue_rows = await self._fetchall(
            "SELECT status FROM queue WHERE message_id=$1 AND stage=$2 AND destination_name=$3",
            message_id,
            Stage.OUTBOUND.value,
            destination_name,
        )
        # kind='response' excludes the ADR 0021 ack_sent row: the inbound ACK we returned must never
        # be mistaken for the partner's reply.
        response_row = await self._fetchone(
            "SELECT MAX(response_seq) AS seq FROM response"
            " WHERE message_id=$1 AND destination_name=$2 AND kind=$3",
            message_id,
            destination_name,
            "response",
        )
        seq = response_row["seq"] if response_row is not None else None
        return ReplyWaitState(
            message_status=(str(message_row["status"]) if message_row is not None else None),
            row_states=tuple(str(r["status"]) for r in queue_rows),
            latest_response_seq=(int(seq) if seq is not None else None),
        )

    # --- recovery / replay ---------------------------------------------------

    async def reset_stale_inflight(
        self,
        now: float | None = None,
        *,
        stage: str | None = None,
        owned: OwnedLanes | None = None,
    ) -> int:
        """Return ``inflight`` rows (claimed before a crash) to ``pending``. ``stage=None`` recovers
        every stage in one pass (the right startup behavior).

        This is the **unconditional** single-node recovery: it reclaims *every* inflight row, ignoring
        the lease columns, which is correct on a single node (any inflight row at startup is this node's
        own crash residue). The additive multi-node mechanism is the lease columns + the owner-aware
        :meth:`reclaim_expired_leases`: in active-passive clustered mode the engine does NOT call this
        unconditional startup reset (which would steal a live sibling's in-flight rows) and instead runs
        :meth:`reclaim_expired_leases` periodically on the leader (recovering only rows whose lease has
        actually expired), plus the one-shot lease-blind :meth:`recover_inflight_on_promotion` on
        promotion. Expiry-gating this unconditional reset would strand a just-crashed single node's
        in-flight rows until their leases expire, so single-node keeps the unconditional path.

        ``owned=None`` (default) keeps that unconditional single-node path. Passing
        :class:`OwnedLanes` scopes recovery to the caller's config-graph lanes (ADR 0073) — each
        stage filtered by its lane key (``channel_id`` for ingress/routed/response,
        ``destination_name`` for outbound) — so a restarting engine shard on a shared store recovers
        exactly its own crash residue and never re-pends (or owner/lease-strips) a live sibling
        shard's rows. This is a THIRD recovery axis beside the cluster lease machinery: lane
        ownership derives from the config graph and survives a restart, where ``self._owner`` (a
        per-store-instance identity) does not. An empty owned set for a stage emits no statement.

        The all-stages case runs one UPDATE per :class:`Stage` in a single transaction: the plain
        ``(stage, status)`` equality pair seeks ``ix_queue_ready``, where the previous
        ``($4 IS NULL OR stage=$4)`` predicate was unsargable under a generic plan and full-scanned
        the queue on every open — a measured contributor to the WS-B co-start lock convoy. The
        ownership filter rides that same seek as a residual ``= ANY($5::text[])`` predicate.
        Iterating the enum keeps a future stage automatically covered."""
        now = time.time() if now is None else now
        stages = [stage] if stage is not None else [s.value for s in Stage]
        sql = (
            "UPDATE queue SET status=$1, next_attempt_at=$2, updated_at=$2,"
            " owner=NULL, lease_expires_at=NULL"
            " WHERE status=$3 AND stage=$4"
        )
        recovered = 0
        async with self._timed_acquire() as conn, conn.transaction():
            for st in stages:
                if owned is None:
                    result = await conn.execute(
                        sql, OutboxStatus.PENDING.value, now, OutboxStatus.INFLIGHT.value, st
                    )
                    recovered += _rowcount(result)
                    continue
                lane_col, names = owned_lane_scope(st, owned)
                if not names:
                    continue
                result = await conn.execute(
                    f"{sql} AND {lane_col} = ANY($5::text[])",
                    OutboxStatus.PENDING.value,
                    now,
                    OutboxStatus.INFLIGHT.value,
                    st,
                    sorted(names),
                )
                recovered += _rowcount(result)
        return recovered

    # --- streaming attachments (#149, ADR 0105 Phase 4 — Postgres parity) ----------------------------
    # Byte-for-byte behavioral parity with the SQLite reference (store/store.py): content-addressed
    # sha256 ref, per-chunk mfenc seal, dedup, refcount + GC-at-0, two-object ingress commit (above),
    # retention decref + dead-row split (purge_message_bodies / purge_dead_letters), key-rotation re-seal.

    async def put_attachment(self, chunks: Iterable[str], content_type: str) -> str:
        """Store a detached document as content-addressed, per-chunk-sealed rows; return its ``ref`` (the
        sha256 of the VERBATIM concatenated plaintext). Each chunk is AES-GCM-sealed independently (a
        bounded plaintext window per seal). Identical content **dedups** to one copy (a re-put returns the
        same ref and writes nothing). The fresh attachment sits at ``refcount=0`` until increffed."""

        def _hash() -> tuple[str, int, list[str]]:
            # Off the event loop (vault BACKLOG #2757): hashing here, and sealing in _seal, are CPU
            # work in proportion to the document's size; nothing else would run meanwhile.
            hasher = hashlib.sha256()
            total = 0
            # Cell-bound AAD (ASVS 11.3.3) binds each chunk to (attachment_id, seq), and the
            # attachment_id is the content hash — known only after the full plaintext is hashed.
            # Buffer the verbatim slices, hash, then seal each under (ref, seq); the source is an
            # already-materialized OBX-5.5 value, so this adds no order-of-magnitude memory and each
            # seal still consumes one chunk. Mirrors SQLite.
            plaintext_chunks: list[str] = []
            for chunk in chunks:
                data = chunk.encode("utf-8")
                hasher.update(data)
                total += len(data)
                plaintext_chunks.append(chunk)
            return hasher.hexdigest(), total, plaintext_chunks

        def _seal(ref: str, plaintext_chunks: list[str]) -> list[str]:
            return [
                self._cipher.encrypt(c, aad=cell_aad("attachment_chunk", "ciphertext", ref, seq))
                for seq, c in enumerate(plaintext_chunks)
            ]

        ref, total, plaintext_chunks = await asyncio.to_thread(_hash)
        # BACKLOG #5753: dedup BEFORE sealing, so a re-put spends no AES-GCM invocation on chunks it
        # then discards; then reserve the whole burst in the persisted bound (ASVS 11.3.4).
        async with self._timed_acquire() as conn:
            if await conn.fetchval("SELECT 1 FROM attachment WHERE id=$1", ref) is not None:
                return ref
        await reserve_invocations_ahead(
            self._cipher, self.add_cipher_invocations, len(plaintext_chunks)
        )
        sealed = await asyncio.to_thread(_seal, ref, plaintext_chunks)
        del plaintext_chunks
        now = time.time()
        # READ COMMITTED pinned, so the ON CONFLICT below waits out a concurrent put and inserts
        # nothing, where repeatable read would raise a serialization failure instead.
        async with (
            self._timed_acquire() as conn,
            conn.transaction(isolation="read_committed"),
        ):
            # BACKLOG #5753: a concurrent put of the same content waits on the primary key here and
            # then inserts nothing, rather than failing the upload on a duplicate key. The first
            # put's copy wins and this one's sealed chunks are dropped.
            inserted = await conn.fetchval(
                "INSERT INTO attachment (id, content_type, total_bytes, refcount, created_at)"
                " VALUES ($1,$2,$3,0,$4) ON CONFLICT (id) DO NOTHING RETURNING 1",
                ref,
                content_type,
                total,
                now,
            )
            if inserted is None:
                return ref
            if sealed:
                await conn.executemany(
                    "INSERT INTO attachment_chunk (attachment_id, seq, ciphertext)"
                    " VALUES ($1,$2,$3)",
                    [(ref, seq, ct) for seq, ct in enumerate(sealed)],
                )
        return ref

    async def read_attachment(self, ref: str) -> AsyncIterator[str]:
        """Yield the detached document's chunks back as decrypted plaintext, in ``seq`` order — the exact
        verbatim slices that were put (Approach B: concatenating them reconstructs OBX-5.5 byte-for-byte).
        Raises :class:`KeyError` if the attachment does not exist (corruption or already GC'd)."""
        async with self._timed_acquire() as conn:
            if await conn.fetchval("SELECT 1 FROM attachment WHERE id=$1", ref) is None:
                raise KeyError(f"attachment {ref!r} not found")
            rows = await conn.fetch(
                "SELECT seq, ciphertext FROM attachment_chunk WHERE attachment_id=$1 ORDER BY seq",
                ref,
            )
        for r in rows:
            yield (
                await self._adecrypt(
                    r["ciphertext"], aad=cell_aad("attachment_chunk", "ciphertext", ref, r["seq"])
                )
            )

    async def attachments_for(
        self, message_id: str, *, include_inherited: bool = False
    ) -> list[dict[str, Any]]:
        """The distinct attachments ``message_id`` holds — the operator read surface (#149, ADR 0105
        Phase 3b, Postgres parity). JOINs ``message_attachment`` to its ``attachment`` header and returns
        one row per attachment carrying ``attachment_id`` (the sha256 content address), ``content_type``,
        and ``total_bytes``. **Metadata only** — the chunk ciphertext is never touched/decrypted. Returns
        ``[]`` for a message with no detached document. An inherited link is left out unless
        ``include_inherited`` is set, so it grants no download (BACKLOG #5099; the SQLite twin says
        why)."""
        if not self.supports_streaming_attachments:
            return []
        own_only = "" if include_inherited else " AND NOT ma.inherited"
        async with self._timed_acquire() as conn:
            rows = await conn.fetch(
                "SELECT a.id AS attachment_id, a.content_type, a.total_bytes "
                "FROM message_attachment ma JOIN attachment a ON a.id = ma.attachment_id "
                f"WHERE ma.message_id=$1{own_only} ORDER BY a.id",
                message_id,
            )
        return [dict(r) for r in rows]

    async def attachment_incref(self, ref: str) -> None:
        """Add one live reference to an attachment (store-once refcount). Raises :class:`KeyError` if the
        attachment does not exist — an incref must name a real stored document."""
        async with self._timed_acquire() as conn:
            result = await conn.execute(
                "UPDATE attachment SET refcount = refcount + 1 WHERE id=$1", ref
            )
            if _rowcount(result) == 0:
                raise KeyError(f"attachment {ref!r} not found")

    async def _decref_attachment(self, conn: Any, ref: str, count: int = 1) -> None:
        """Drop ``count`` references to an attachment and **GC the attachment + all its chunks at
        refcount 0**, in the CALLER's transaction (no commit of its own). Clamped at 0 via ``GREATEST`` (a
        double-decref can't drive it negative). The transaction-participant sibling of
        :meth:`attachment_decref`."""
        await conn.execute(
            "UPDATE attachment SET refcount = GREATEST(0, refcount - $1) WHERE id=$2", count, ref
        )
        # GC at 0: delete chunks (while the header still exists to gate on) then the header.
        await conn.execute(
            "DELETE FROM attachment_chunk WHERE attachment_id IN"
            " (SELECT id FROM attachment WHERE id=$1 AND refcount<=0)",
            ref,
        )
        await conn.execute("DELETE FROM attachment WHERE id=$1 AND refcount<=0", ref)

    async def attachment_decref(self, ref: str) -> None:
        """Drop one reference and **GC the attachment + all its chunks at refcount 0** (store-once
        retention). Clamped at 0; tolerant of a missing ref (a no-op), so a purge re-run is idempotent."""
        async with self._timed_acquire() as conn, conn.transaction():
            await self._decref_attachment(conn, ref, 1)

    async def _release_message_attachments(self, conn: Any, where: str, params: list[Any]) -> None:
        """Release every attachment held by the messages matching ``where`` (#149, ADR 0105 Phase 4 — the
        attachment sibling of the SQLite retention seam). DELETE the matching messages'
        ``message_attachment`` join rows, then decref each attachment by how many of those rows named
        it (GC at 0), so the release is exactly-once even if the purge re-runs. Runs in the CALLER's
        transaction. **Re-run is a no-op:** a re-run finds the join rows gone and decrefs nothing — no
        double-decref, no refcount underflow, no premature GC of an attachment a SIBLING message still
        holds. ``where`` is a code-controlled ``$N`` fragment (numbered from ``$1``)."""
        # BACKLOG #5740: ONE statement deletes the join rows and reports what it deleted, so the
        # decref covers exactly the rows removed. A tally SELECT and a separate DELETE each took their
        # own READ COMMITTED snapshot, so a row that came to match between them was deleted without
        # its decref (the document kept past retention) or decreffed without its delete (a document
        # collected while a link still names it). Deleting them makes a re-run decref nothing.
        deleted = await conn.fetch(
            f"DELETE FROM message_attachment WHERE {where} RETURNING attachment_id", *params
        )
        counts: dict[str, int] = {}
        for r in deleted:
            key = str(r["attachment_id"])
            counts[key] = counts.get(key, 0) + 1
        # The decrefs take the header locks in content-address order, as the ingress and
        # inheritance increfs do (BACKLOG #5099), so neither waits on the other in a cycle. Sorted
        # in Python as those are, so the database collation does not decide the order.
        for ref in sorted(counts):
            await self._decref_attachment(conn, ref, counts[ref])

    @staticmethod
    def _attachment_still_referenced_sql(msg_col: str, inflight_ph: int, dead_ph: int) -> str:
        """A correlated ``EXISTS`` fragment true iff message ``msg_col`` still has a queue row that could
        be **delivered or replayed** (so it still needs its attachment when a send hydrates the
        ``mfdoc:v1:ref:`` handle). A row is a **live holder** when it is ``pending``/``inflight`` OR it is
        ``dead`` but still replayable (its ``payload`` is kept OR its ``body_ref`` is not yet released).
        Callers negate it (``NOT EXISTS``) to release only when the LAST holder is gone — the per-MESSAGE
        analogue of the ``shared_body`` done/cancelled-vs-dead split (SQLite parity). ``inflight_ph`` binds
        a ``[pending, inflight]`` text array; ``dead_ph`` binds the ``dead`` status scalar."""
        return (
            f"EXISTS (SELECT 1 FROM queue q WHERE q.message_id = {msg_col}"
            f" AND (q.status = ANY(${inflight_ph}::text[])"
            f" OR (q.status = ${dead_ph} AND (q.payload <> '' OR q.body_ref IS NOT NULL)"
            f" AND {_NOT_PT_MARKER_Q})))"
        )

    def _attachment_release_dead_where(
        self, older_than: float, connection_cutoffs: Mapping[str, float] | None
    ) -> tuple[str, list[Any]]:
        """Build the ``(where, params)`` (``$1``-based) for :meth:`purge_dead_letters`' attachment
        release: the messages owning a dead row purged in this window whose LAST replayable row is now
        gone. ``$1``=DEAD status, cutoff from ``$2``. Mirrors SQLite — stage-agnostic since #1188, so a
        message whose last replayable row is a dead INGRESS row releases its attachment here too."""
        cutoff_sql, cutoff_params, idx = _pg_cutoff_case(
            "q0.destination_name", older_than, connection_cutoffs, start=2
        )
        still = self._attachment_still_referenced_sql("q0.message_id", idx, idx + 1)
        where = (
            "message_id IN (SELECT DISTINCT q0.message_id FROM queue q0"
            f" WHERE q0.status=$1 AND q0.updated_at < {cutoff_sql}"
            f" AND NOT {still})"
        )
        params = [
            OutboxStatus.DEAD.value,
            *cutoff_params,
            [OutboxStatus.PENDING.value, OutboxStatus.INFLIGHT.value],
            OutboxStatus.DEAD.value,
        ]
        return where, params

    async def _inherit_attachments(
        self, conn: Any, parent_id: str, children: Sequence[tuple[str, str]]
    ) -> None:
        """Link each ``(child_id, body)`` in ``children`` to each attachment ``parent_id`` holds
        that its body names, and incref it, in the CALLER's transaction (BACKLOG #5099). Postgres
        twin of :meth:`MessageStore._inherit_attachments`, which says why."""
        children = inheriting_children(children)
        if not children:
            return
        rows = await conn.fetch(
            "SELECT attachment_id FROM message_attachment WHERE message_id=$1"
            " ORDER BY attachment_id",
            parent_id,
        )
        # Each incref below takes the attachment header's row lock until commit, so two
        # transactions that incref the same documents must take them in one order, or each can wait
        # on the other. inheritance_plan gives every child of this transaction one pass in
        # content-address order, the order the ingress increfs and the retention decrefs take.
        held = [str(r["attachment_id"]) for r in rows]
        for ref, child_ids in inheritance_plan(held, children):
            # The incref first, and the links only where it found the header (the SQLite twin
            # says why): under READ COMMITTED a purge can collect it after the read above.
            status = await conn.execute(
                "UPDATE attachment SET refcount = refcount + $1 WHERE id=$2", len(child_ids), ref
            )
            if _rowcount(status) != 1:
                continue
            await conn.executemany(
                "INSERT INTO message_attachment (message_id, attachment_id, inherited)"
                " VALUES ($1,$2,TRUE)",
                [(child_id, ref) for child_id in child_ids],
            )

    async def release_message_attachments(self, message_id: str) -> None:
        """Release (decref + delete the linkage rows for) every attachment a SINGLE message holds, in ONE
        transaction — the standalone form of the retention decref (#149, ADR 0105). Idempotent: a re-run
        finds the join rows gone and decrefs nothing (no underflow, no premature GC of an attachment a
        sibling message still references)."""
        async with self._timed_acquire() as conn, conn.transaction():
            await self._release_message_attachments(conn, "message_id = $1", [message_id])

    async def sweep_orphan_attachments(self, *, older_than: float | None = None) -> int:
        """Reclaim orphaned attachment storage at startup so **no PHI chunk accumulates at rest** (#149,
        ADR 0105). Two disjoint classes: refcount-0 attachments (header + chunks deleted) and header-less
        incomplete-write chunk groups (a future incremental writer that crashed before finalizing the
        header). Returns the number of attachments reclaimed. Idempotent: a second run finds nothing.
        ``older_than`` limits the refcount-0 class to attachments created before it (see
        :meth:`~messagefoundry.store.base.Store.sweep_orphan_attachments`)."""
        aged = "" if older_than is None else " AND created_at<$1"
        aged_args: tuple[float, ...] = () if older_than is None else (older_than,)
        async with self._timed_acquire() as conn:  # noqa: SIM117
            async with conn.transaction():
                # Count header-less chunk groups BEFORE any delete (while refcount-0 headers still exist,
                # so their chunks don't miscount — those are reclaimed as the refcount-0 class).
                incomplete = int(
                    await conn.fetchval(
                        "SELECT COUNT(DISTINCT attachment_id) FROM attachment_chunk"
                        " WHERE attachment_id NOT IN (SELECT id FROM attachment)"
                    )
                    or 0
                )
                # Reclaim refcount-0 headers first; their chunks are then header-less and go below. One
                # statement per class, so an incref landing between them finds no header and fails
                # loud, rather than keeping a live header whose chunks are gone (BACKLOG #5615).
                headers = _rowcount(
                    await conn.execute(
                        f"DELETE FROM attachment WHERE refcount<=0{aged}", *aged_args
                    )
                )
                # Reclaim any header-less orphan chunks (incomplete writes).
                await conn.execute(
                    "DELETE FROM attachment_chunk WHERE attachment_id NOT IN (SELECT id FROM attachment)"
                )
        reclaimed = headers + incomplete
        if reclaimed:
            log.info(
                "reclaimed %d orphaned attachment(s) at startup (%d refcount-0, %d incomplete-write)",
                reclaimed,
                headers,
                incomplete,
            )
        return reclaimed

    # --- multi-node row leases (Track B Step 2; additive, Postgres-only) ------
    # These are NOT on the Store protocol and NOT on the SQLite backend: SQLite is single-node, so its
    # unconditional reset_stale_inflight remains correct. In active-passive mode the leader runs the
    # lease-gated reclaim_expired_leases sweep (see reset_stale_inflight); a freshly-promoted leader
    # additionally runs the one-shot recover_inflight_on_promotion.

    async def reclaim_expired_leases(
        self, now: float | None = None, *, stage: str | None = None
    ) -> int:
        """Multi-node-safe reclaim: return to ``pending`` ONLY inflight rows whose lease has **expired**
        (``lease_expires_at < now``), clearing ``owner``/``lease_expires_at`` and making them due now.
        This is what a future leader periodic sweep calls; it must NEVER reclaim a row whose lease is
        still in the future, since that would steal a live sibling node's in-flight row. ``stage=None``
        sweeps every stage; pass a stage to scope it. Returns the number reclaimed.

        Clock assumption: the no-theft guarantee is a wall-clock lease — the reclaiming node compares
        its own ``now`` against a ``lease_expires_at`` stamped by the (possibly different) holder node's
        clock. It holds only when node clocks are synchronized (NTP) to well within ``lease_ttl_seconds``.

        **The lease is stamped once at claim and never renewed** (there is no renew timer in this store,
        despite what earlier text here claimed), and this sweep is OWNER-BLIND. Together those mean the
        "live sibling" it must not steal from includes *this node itself*: any row still legitimately
        claimed ``lease_ttl_seconds`` after it was claimed is eligible, and in active-passive the leader
        that runs this sweep is the only node holding in-flight rows. Size ``lease_ttl_seconds`` above
        the longest legitimate claim-to-terminal-write hold (connector ``timeout_seconds`` + pacing +
        batch-gather) plus expected skew, not merely above skew. A row this sweep intercepts mid-flight
        keeps the claim's ``attempts`` increment: ``release_claimed``/``reschedule_claimed`` are guarded
        ``status='inflight'`` and silently no-op once the row is back to ``pending``."""
        now = time.time() if now is None else now
        result = await self._pool.execute(
            "UPDATE queue SET status=$3, owner=NULL, lease_expires_at=NULL,"
            " next_attempt_at=$1, updated_at=$1"
            " WHERE status=$4 AND lease_expires_at IS NOT NULL AND lease_expires_at < $1"
            " AND ($2::text IS NULL OR stage=$2)",
            now,
            stage,
            OutboxStatus.PENDING.value,
            OutboxStatus.INFLIGHT.value,
        )
        return _rowcount(result)

    async def recover_inflight_on_promotion(self, *, now: float | None = None) -> int:
        """On active-passive promotion: recover the PRIOR leader's stranded work IMMEDIATELY, without
        waiting out the per-row lease TTL — the dominant ~``[store].lease_ttl_seconds`` failover-recovery
        delay on Postgres (#293; SQL Server already recovers at once via its on-promotion
        ``reset_stale_inflight``).

        **Owner-scoped queue-row reclaim** — return INFLIGHT rows owned by ANY OTHER store instance
        (the prior leader) to PENDING, **ignoring** lease expiry. Scoped to ``owner IS DISTINCT FROM
        self._owner``, so it is STRUCTURALLY incapable of re-pending THIS node's own freshly-claimed
        rows (no self-theft); at promotion this node has not claimed anything yet, so the set is exactly
        the prior leader's residue. Re-pending the stranded lane HEAD restores per-lane head-of-line
        blocking (no N+1-before-N reorder).

        **Safe ONLY in active-passive** (the wired graph runs on the leader ONLY) — but be precise about
        WHY, because the obvious argument is not sound. It is tempting to say the prior leader
        self-fenced and its leadership lease expired before this node could acquire, so nothing is still
        processing. ``heartbeat < fence < leader_lease_ttl`` is validator-enforced, but that ordering
        establishes only that the prior leader stopped **reporting** itself leader; it does not
        establish that it stopped **working**. The usable margin is short by the renew round trip and up
        to one fence tick, and graph teardown — sequential source stops, each with its own grace — is
        not budgeted against what remains. So this write CAN land on rows an ex-leader is still
        mid-send on.

        The real justification is directional: re-pending a row whose sender is still alive risks a
        DUPLICATE delivery, which at-least-once explicitly permits and idempotent outbounds absorb;
        NOT re-pending it risks a row stranded ``inflight`` under a one-shot lease with no owner left to
        resolve it, which the count-and-log invariant forbids. This errs the way the invariant allows.
        The shipping SQL Server on-promotion ``reset_stale_inflight`` makes the same trade, less
        precisely — it is owner-blind where this is owner-scoped. Returns the number of rows re-pended.

        **Fenced on the held epoch, fail-closed, like a claim (BACKLOG #5759).** The caller's gate is
        an in-memory leader check, so a node that stalled between it and this write could re-pend a
        successor's live rows. With an epoch armed the write carries ``_EPOCH_GUARD_CLAIM`` and
        matches nothing once a successor's acquire has bumped ``leader_lease.leader_epoch``; a
        declined write returns 0. The successor runs this recovery on its own promotion, and the
        lease-gated ``reclaim_expired_leases`` sweep re-pends what is left, so a decline costs
        latency. The guard is read in this statement's snapshot, so a write already executing when
        the acquire commits is not fenced. This guard's departure from the letter of ADR 0157 C1
        awaits an owner ruling."""
        now = time.time() if now is None else now
        args: list[object] = [
            OutboxStatus.PENDING.value,
            now,
            OutboxStatus.INFLIGHT.value,
            self._owner,
        ]
        epoch_guard = ""
        if self._leader_epoch is not None:
            epoch_guard = _EPOCH_GUARD_CLAIM.format(k=5, h=6)
            args.extend([self._lease_key, self._leader_epoch])
        async with self._timed_acquire() as conn, conn.transaction():
            result = await conn.execute(
                "UPDATE queue SET status=$1, owner=NULL, lease_expires_at=NULL,"
                " next_attempt_at=$2, updated_at=$2"
                f" WHERE status=$3 AND owner IS DISTINCT FROM $4{epoch_guard}",
                *args,
            )
        return _rowcount(result)

    async def _dead_letter_orphans(
        self,
        conn: Any,
        orphans: list[Any],
        error: str,
        now: float,
        *,
        lane: str,
        event_names_lane: bool,
    ) -> list[Any]:
        """Dead-letter a startup sweep's orphans inside the caller's transaction; returns the rows
        changed, which the caller finalizes and, once the transaction has committed, logs.

        Shared by the three missing-lane sweeps. BACKLOG #5729: the candidate read is unlocked, so
        each UPDATE carries a status term and a row settled since (at least a cancel, completion or
        dead-letter) is skipped, event, finalize and count included. These sweeps carry no epoch
        fence, so that term cannot hide a fence miss (ADR 0157 C3). The locks go in the order the
        other writers take them: the row locks first, through the UPDATEs in ``seq`` order, the
        order a FIFO lane's batch reaches ``mark_batch_done`` in, then the finalize locks in
        canonical order, then each changed message's finalize once. Taking the finalize locks first
        inverted that order against at least ``mark_done``, ``dead_letter_now`` and ``cancel_queued``, which
        lock a row before its message's finalize lock. A writer that locks several rows out of
        ``seq`` order, such as a batch on an unordered lane, can still deadlock against a sweep, and
        Postgres then aborts one of the two (SQLSTATE 40P01). One UPDATE per row, because each
        ``last_error`` is sealed to its own row id. Lane names are joined with ``str()``, so a NULL
        one cannot raise after the commit."""
        # Each reason sealed first, so no reason seal runs while an earlier UPDATE's row lock is
        # held. Each dead event's detail is still sealed after its UPDATE, under those locks.
        sealed = [
            (row, await self._aenc(error, aad=cell_aad("queue", "last_error", row["id"])))
            for row in sorted(orphans, key=lambda r: r["seq"])
        ]
        killed: list[Any] = []
        for row, reason in sealed:
            result = await conn.execute(
                "UPDATE queue SET status=$1, next_attempt_at=$2, last_error=$3, updated_at=$4,"
                " owner=NULL, lease_expires_at=NULL WHERE id=$5 AND status IN ($6, $7)",
                OutboxStatus.DEAD.value,
                now,
                reason,
                now,
                row["id"],
                OutboxStatus.PENDING.value,
                OutboxStatus.INFLIGHT.value,
            )
            if _rowcount(result) == 0:
                continue
            killed.append(row)
            await self._event(
                conn, row["message_id"], "dead", row[lane] if event_names_lane else None, error, now
            )
        return killed

    async def dead_letter_missing_destinations(
        self, valid_names: set[str], now: float | None = None
    ) -> int:
        """Dead-letter every non-terminal **outbound** row whose ``destination_name`` left the
        registry. Scoped to ``stage='outbound'``. Returns the rows killed."""
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction(isolation=_FINALIZE_ISOLATION):
            rows = await conn.fetch(
                "SELECT id, message_id, destination_name, seq FROM queue"
                " WHERE stage=$1 AND status = ANY($2::text[])",
                Stage.OUTBOUND.value,
                [OutboxStatus.PENDING.value, OutboxStatus.INFLIGHT.value],
            )
            orphans = [r for r in rows if r["destination_name"] not in valid_names]
            if not orphans:
                return 0
            killed = await self._dead_letter_orphans(
                conn,
                orphans,
                "destination removed from outbound registry",
                now,
                lane="destination_name",
                event_names_lane=True,
            )
            # Then the finalize locks and the finalize, only for the messages changed. Here rather
            # than in the helper, so the transaction that finalizes is visibly this one (BACKLOG #5674).
            if killed:
                message_ids = sorted({r["message_id"] for r in killed})
                await self._lock_finalize_batch(conn, message_ids)
                for message_id in message_ids:
                    await self._maybe_finalize_message(conn, message_id, now)
        return _log_dead_orphans(killed, "destination_name", "outbox", "destination", logger=log)

    async def dead_letter_missing_handlers(
        self, valid_names: set[str], now: float | None = None
    ) -> int:
        """Dead-letter every non-terminal **routed** row whose ``handler_name`` left the registry
        (no transform worker can run it). Scoped to ``stage='routed'``. Returns the rows killed."""
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction(isolation=_FINALIZE_ISOLATION):
            rows = await conn.fetch(
                "SELECT id, message_id, handler_name, seq FROM queue"
                " WHERE stage=$1 AND status = ANY($2::text[])",
                Stage.ROUTED.value,
                [OutboxStatus.PENDING.value, OutboxStatus.INFLIGHT.value],
            )
            orphans = [r for r in rows if r["handler_name"] not in valid_names]
            if not orphans:
                return 0
            killed = await self._dead_letter_orphans(
                conn,
                orphans,
                "handler removed from registry",
                now,
                lane="handler_name",
                event_names_lane=False,
            )
            # Then the finalize locks and the finalize, only for the messages changed. Here rather
            # than in the helper, so the transaction that finalizes is visibly this one (BACKLOG #5674).
            if killed:
                message_ids = sorted({r["message_id"] for r in killed})
                await self._lock_finalize_batch(conn, message_ids)
                for message_id in message_ids:
                    await self._maybe_finalize_message(conn, message_id, now)
        return _log_dead_orphans(killed, "handler_name", "routed", "handler", logger=log)

    async def dead_letter_missing_inbounds(
        self, valid_names: set[str], now: float | None = None
    ) -> int:
        """Dead-letter every non-terminal **channel-keyed** row (ingress/routed/response) whose
        ``channel_id`` left the registry — no router, transform or re-ingress worker exists for an
        unknown inbound and no dispatcher claims its lane. Outbound rows are excluded: they key on
        ``destination_name`` and drain regardless of origin. ``valid_names`` is the WHOLE
        deployment's inbound names, never one engine shard's slice. Returns the rows killed."""
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction(isolation=_FINALIZE_ISOLATION):
            rows = await conn.fetch(
                "SELECT id, message_id, channel_id, seq FROM queue"
                " WHERE stage = ANY($1::text[]) AND status = ANY($2::text[])",
                [Stage.INGRESS.value, Stage.ROUTED.value, Stage.RESPONSE.value],
                [OutboxStatus.PENDING.value, OutboxStatus.INFLIGHT.value],
            )
            orphans = [r for r in rows if r["channel_id"] not in valid_names]
            if not orphans:
                return 0
            killed = await self._dead_letter_orphans(
                conn,
                orphans,
                "inbound removed from registry",
                now,
                lane="channel_id",
                event_names_lane=False,
            )
            # Then the finalize locks and the finalize, only for the messages changed. Here rather
            # than in the helper, so the transaction that finalizes is visibly this one (BACKLOG #5674).
            if killed:
                message_ids = sorted({r["message_id"] for r in killed})
                await self._lock_finalize_batch(conn, message_ids)
                for message_id in message_ids:
                    await self._maybe_finalize_message(conn, message_id, now)
        return _log_dead_orphans(
            killed, "channel_id", "ingress/routed/response", "inbound", logger=log
        )

    async def replay(
        self,
        message_id: str,
        now: float | None = None,
        *,
        audit: OperatorAudit[int],
    ) -> int:
        """Re-queue a message for re-processing/re-delivery (attempts reset). Two modes: **recover**
        any ``dead``/``pending`` row (never a ``done`` sibling — the M-2 hazard), else **re-send** the
        ``done`` rows. ``cancelled`` rows are never touched. Returns rows requeued.

        A row whose body retention has ERASED is never re-queued (:data:`_REPLAYABLE_BODY`, BACKLOG
        #1560). In the re-send branch the ``delivered_keys`` DELETE takes its ids from the UPDATE's
        ``RETURNING``, so at any isolation level it never drops the idempotency entry of a row the
        UPDATE skipped, and never leaves the entry of a DONE row it re-pended. The recover branch
        drops no entry: a DEAD or PENDING row that has one was already delivered, and the claim's
        skip-and-complete relies on it. Mirrors :meth:`MessageStore.replay`, whose
        docstring carries the reasoning — including why the ``stuck`` count deliberately does not
        carry :data:`_REPLAYABLE_BODY` or :data:`_NOT_PT_MARKER`. A pass-through completion
        marker is skipped the same way (:data:`_NOT_PT_MARKER`, #1580).
        ``audit``'s row commits with the replay (BACKLOG #2624)."""
        audit = require_mutation_audit(audit, "store.replay")  # BACKLOG #5069
        now = time.time() if now is None else now
        async with (
            AuditedWrite(now) as written,
            self._timed_acquire() as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            stuck_row = await conn.fetchrow(
                "SELECT COUNT(*) AS n FROM queue WHERE message_id=$1 AND status = ANY($2::text[])",
                message_id,
                [OutboxStatus.DEAD.value, OutboxStatus.PENDING.value],
            )
            stuck = int(stuck_row["n"]) if stuck_row else 0
            replay_from = (
                [OutboxStatus.DEAD.value, OutboxStatus.PENDING.value]
                if stuck
                else [OutboxStatus.DONE.value]
            )
            requeued = await conn.fetch(
                "UPDATE queue SET status=$1, attempts=0, worker_deaths=0, next_attempt_at=$2,"
                f" last_error=NULL, updated_at=$2 WHERE message_id=$3 AND status = ANY($4::text[])"
                f" AND ({_REPLAYABLE_BODY}) AND {_NOT_PT_MARKER} RETURNING id",
                OutboxStatus.PENDING.value,
                now,
                message_id,
                replay_from,
            )
            count = len(requeued)
            if not stuck and requeued:
                # RE-SEND branch (H2): drop the idempotency-ledger entries of exactly the rows the
                # UPDATE above re-pended, so a deliberate re-send is NOT skip-and-completed as a
                # crash-re-run duplicate. The ids come from its RETURNING, not from a second read
                # of the queue: under READ COMMITTED each statement takes a fresh snapshot, so a
                # row a delivery completed between a separate read and the UPDATE would be
                # re-pended with its entry left in place. This statement's own snapshot sees every
                # entry committed before the UPDATE, and the UPDATE's row locks keep any other
                # completion of these rows out until this transaction commits.
                await conn.execute(
                    "DELETE FROM delivered_keys WHERE outbox_id = ANY($1::text[])",
                    [r["id"] for r in requeued],
                )
            if count:
                # RECEIVED only for a pending INGRESS row; a re-pended routed row is ROUTED, or the
                # finalizer could never settle it (vault BACKLOG #2723; MessageStore.replay says why).
                pre = await conn.fetchrow(
                    "SELECT 1 FROM queue WHERE message_id=$1 AND stage=$2 AND status=$3 LIMIT 1",
                    message_id,
                    Stage.INGRESS.value,
                    OutboxStatus.PENDING.value,
                )
                status = MessageStatus.RECEIVED.value if pre else MessageStatus.ROUTED.value
                await conn.execute(
                    "UPDATE messages SET status=$1, error=NULL WHERE id=$2", status, message_id
                )
                await self._event(conn, message_id, "replayed", None, f"{count} row(s)", now)
            await self._append_operator_audit(conn, written, audit, count)
        return count

    async def get_resend_record(self, resend_key: str) -> ResendKeyRecord | None:
        """The ``resend_log`` row an idempotency key claimed, or ``None`` when the key is unused.

        Read-only. For a caller that answers a repeat of an already-run resend before it asks for
        anything a first resend needs (vault BACKLOG #2625: the console's step-up proof). Ids and
        names only, never a body."""
        row = await self._fetchone(
            "SELECT message_id, to_destination, from_destination, outbox_id FROM resend_log"
            " WHERE resend_key=$1",
            resend_key,
        )
        if row is None:
            return None
        return ResendKeyRecord(
            message_id=row["message_id"],
            to_destination=row["to_destination"],
            from_destination=row["from_destination"] or "",
            outbox_id=row["outbox_id"],
        )

    @audits_cell_tag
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
    ) -> ResendOutcome:
        """Resend a message's stored transformed body to an ALTERNATE outbound ``to`` (ADR 0090).
        Mirrors :meth:`MessageStore.resend_to`. Strict-FIFO writer-funnel: takes the per-lane advisory
        lock for ``to`` (:meth:`_lock_outbound_lanes`) so the resend commits in seq-order for the lane
        and can't be claimed ahead of an older producer row still uncommitted-and-invisible under
        SKIP-LOCKED/MVCC. Idempotency: the ``resend_log`` INSERT (ON CONFLICT DO NOTHING) runs FIRST and
        the outbound row is created only when it returned a row (ADR 0090 §4). ``audit``'s row
        commits with the resend, a duplicate included (BACKLOG #2624)."""
        audit = require_mutation_audit(audit, "store.resend_to")  # BACKLOG #5069
        now = time.time() if now is None else now
        async with AuditedWrite(now) as written, self._timed_acquire() as conn:  # noqa: SIM117
            # Pinned like the finalizer's, since this waits on the finalize lock: under a REPEATABLE
            # READ default the status write after that wait would fail to serialize (BACKLOG #5674).
            async with conn.transaction(isolation=_FINALIZE_ISOLATION):
                await self._lock_outbound_lanes(conn, (to,))
                # Idempotency gate FIRST: claim the key; proceed only if we created the row.
                claimed = await conn.fetchval(
                    "INSERT INTO resend_log"
                    " (resend_key, message_id, to_destination, from_destination, outbox_id, created_at)"
                    " VALUES ($1,$2,$3,$4,NULL,$5) ON CONFLICT (resend_key) DO NOTHING"
                    " RETURNING resend_key",
                    idempotency_key,
                    message_id,
                    to,
                    from_ or "",
                    now,
                )
                if claimed is None:
                    # Bind the key to its (message_id, to) request — a key reused for a DIFFERENT
                    # message/target is a conflict (raise -> 409), never a silent no-op (ADR 0090 §4,
                    # review #123-4).
                    prior = await conn.fetchrow(
                        "SELECT message_id, to_destination, from_destination, outbox_id FROM resend_log"
                        " WHERE resend_key=$1",
                        idempotency_key,
                    )
                    if prior is not None and (
                        prior["message_id"] != message_id or prior["to_destination"] != to
                    ):
                        raise ResendKeyConflict(
                            f"idempotency key {idempotency_key!r} was already used to resend message"
                            f" {prior['message_id']!r} to {prior['to_destination']!r}; it cannot be"
                            f" reused for message {message_id!r} to {to!r}"
                        )
                    outcome = ResendOutcome(
                        status="duplicate",
                        message_id=message_id,
                        to_destination=prior["to_destination"] if prior else to,
                        from_destination=prior["from_destination"] if prior else (from_ or ""),
                        outbox_id=prior["outbox_id"] if prior else None,
                    )
                    await self._append_operator_audit(conn, written, audit, outcome)
                    return outcome
                child_mid: str | None = None
                if body_override is not None:
                    # Edit-and-resend DIRECT power-path (ADR 0090 §9.1.3, BACKLOG #153): ship the
                    # operator's EDITED body to `to` as a NEW, correlated CHILD delivery. The ORIGIN row
                    # is only READ (channel/type + correlation metadata) and NEVER written, so its
                    # count-and-log disposition + error stay byte-identical (#153 "the original must NOT
                    # change"; review #153-1/#153-2). The outbound row hangs off the CHILD, so the
                    # finalizer recomputes the CHILD's disposition, never the origin's.
                    orow = await conn.fetchrow(
                        "SELECT channel_id, source_type, message_type, metadata"
                        " FROM messages WHERE id=$1",
                        message_id,
                    )
                    if orow is None:
                        raise ReingressOriginMissing(
                            f"message {message_id} no longer exists -- cannot edit-and-resend"
                        )
                    src_channel = str(orow["channel_id"])
                    src_dest = from_ or ""
                    body = body_override
                    if not body:
                        raise ResendSourceEmpty(
                            f"message {message_id} edited body is empty -- cannot resend"
                        )
                    # Correlate the child to the origin (mirrors `reingress`).
                    raw_meta = await cipher_call(
                        self._cipher,
                        open_message_cell,
                        self._cipher,
                        "metadata",
                        orow["metadata"],
                        message_id=message_id,
                        channel_id=src_channel,
                    )
                    child_meta = edit_child_metadata(raw_meta, origin_message_id=message_id)
                    # ROUTED child with its single outbound delivery already in flight (skips router/
                    # transform); the finalizer drives it to PROCESSED/ERROR. Idempotency is the
                    # resend_log gate above (single txn), so a uuid4 child id is safe.
                    child_mid = uuid4().hex
                    await self._insert_message(
                        conn,
                        child_mid,
                        channel_id=src_channel,
                        raw=body,
                        status=MessageStatus.ROUTED.value,
                        control_id=None,
                        message_type=orow["message_type"],
                        source_type=orow["source_type"],
                        summary=None,
                        metadata=child_meta,
                        error=None,
                        now=now,
                        origin=MessageOrigin.OPERATOR_EDIT,
                        origin_actor=actor,
                    )
                    await self._inherit_attachments(conn, message_id, [(child_mid, body)])
                    await self._event(
                        conn, child_mid, "received", None, f"edit-resend from {message_id}", now
                    )
                    await self._event(conn, message_id, "edit_resend", to, f"-> {child_mid}", now)
                    outbox_id = await self._insert_outbound_row(
                        conn, child_mid, src_channel, to, body, now
                    )
                else:
                    # Resolve the source + its stored body (deref a shared body via COALESCE). A
                    # pass-through completion marker is never a source (no body, BACKLOG #1580).
                    # Every other retained stage='outbound' row is an eligible source
                    # (done/cancelled/dead/pending) — the transform already produced its body;
                    # diverting a permanently-failed (dead) delivery to a standby is a marquee use
                    # case (ADR 0090 §1). `from_destination` names the source LANE, not a delivery
                    # claim (review #123-3).
                    src_where = f"message_id=$1 AND stage=$2 AND {_NOT_PT_MARKER}"
                    src_args: list[Any] = [message_id, Stage.OUTBOUND.value]
                    if from_ is not None:
                        src_where += " AND destination_name=$3"
                        src_args.append(from_)
                    src_rows = await conn.fetch(
                        f"SELECT {QUEUE_TAG_SELECT}, payload FROM queue"
                        f" WHERE {src_where} ORDER BY destination_name",
                        *src_args,
                    )
                    if not src_rows:
                        raise ResendSourceNotFound(
                            f"message {message_id} has no delivered body"
                            + (f" for source {from_!r}" if from_ is not None else "")
                            + " to resend"
                        )
                    if from_ is None and len({r["destination_name"] for r in src_rows}) > 1:
                        raise ResendSourceAmbiguous(
                            f"message {message_id} was delivered to multiple destinations --"
                            " specify the source destination (from) to resend"
                        )
                    src = src_rows[0]
                    src_channel = str(src["channel_id"])
                    src_dest = str(src["destination_name"])
                    # A '' payload is what retention leaves. Otherwise the body is opened under the
                    # source row's own tag (BACKLOG #2593); the body_ref column picks the kind
                    # and the tag binds it, so a changed column fails the tag.
                    decoded = (
                        ""
                        if src["payload"] == "" and src["body_ref"] is None
                        else await self._open_queue_body(conn, src)
                    )
                    if not decoded:
                        raise ResendSourceEmpty(
                            f"message {message_id} source body was purged by retention -- cannot resend"
                        )
                    body = decoded
                    # #123 stored-body path: another delivery of the SAME logged message — outbound row
                    # on the ORIGIN message_id + flip the ORIGIN to ROUTED (finalizer recomputes).
                    outbox_id = await self._insert_outbound_row(
                        conn, message_id, src_channel, to, body, now
                    )
                    await self._event(
                        conn, message_id, "resent", to, f"resend {src_dest or '?'}->{to}", now
                    )
                    # Under the origin's finalize lock, after the lane lock (lane < finalize), the
                    # lock the finalizer holds while it reads the queue and writes the status
                    # (BACKLOG #5691): without it a finalizer that read the queue before this row
                    # was visible could still write a terminal status over ROUTED once this
                    # commits, with the resend pending. Taken after the seals above, so it never
                    # waits on the cipher.
                    await self._lock_finalize_batch(conn, (message_id,))
                    await conn.execute(
                        "UPDATE messages SET status=$1, error=NULL WHERE id=$2",
                        MessageStatus.ROUTED.value,
                        message_id,
                    )
                await conn.execute(
                    "UPDATE resend_log SET outbox_id=$1 WHERE resend_key=$2",
                    outbox_id,
                    idempotency_key,
                )
                outcome = ResendOutcome(
                    status="resent",
                    message_id=message_id,
                    to_destination=to,
                    from_destination=src_dest,
                    outbox_id=outbox_id,
                    new_message_id=child_mid,
                )
                await self._append_operator_audit(conn, written, audit, outcome)
                return outcome

    @audits_cell_tag
    async def reingress(
        self,
        *,
        origin_message_id: str,
        raw: str,
        idempotency_key: str,
        now: float | None = None,
        audit: OperatorAudit[ReingressOutcome],
        actor: str | None = None,
    ) -> ReingressOutcome:
        """Edit-and-resubmit RE-ROUTE (ADR 0090 §9). Mirrors :meth:`MessageStore.reingress`: injects a
        fresh, correlated ``RECEIVED`` child message at the origin channel's ingress stage; the origin
        row is READ (channel + correlation metadata), never written. Idempotency: ``resend_log`` INSERT
        (ON CONFLICT DO NOTHING) runs FIRST, keyed to ``(origin, "@reingress:<channel>")``; the child is
        created only when it claimed the key. Deterministic child id (content-address of key+channel+body)
        is the defense-in-depth against a partial-rollback double-inject. Like a pass-through child
        (ADR 0013) the fresh INGRESS row lands at the channel's ingress tail — a new logged receipt, not
        re-inserted into any historical outbound-lane position, so no outbound writer-funnel applies.
        ``audit``'s row commits with the resubmit, a duplicate included (BACKLOG #2624)."""
        audit = require_mutation_audit(audit, "store.reingress")  # BACKLOG #5069
        now = time.time() if now is None else now
        async with AuditedWrite(now) as written, self._timed_acquire() as conn:  # noqa: SIM117
            async with conn.transaction(isolation=_AUDIT_ISOLATION):
                orow = await conn.fetchrow(
                    "SELECT channel_id, source_type, message_type, metadata FROM messages WHERE id=$1",
                    origin_message_id,
                )
                if orow is None:
                    raise ReingressOriginMissing(
                        f"message {origin_message_id} no longer exists -- cannot edit-and-resubmit"
                    )
                channel_id = str(orow["channel_id"])
                target = f"{REINGRESS_TARGET_PREFIX}{channel_id}"
                claimed = await conn.fetchval(
                    "INSERT INTO resend_log"
                    " (resend_key, message_id, to_destination, from_destination, outbox_id, created_at)"
                    " VALUES ($1,$2,$3,'',NULL,$4) ON CONFLICT (resend_key) DO NOTHING"
                    " RETURNING resend_key",
                    idempotency_key,
                    origin_message_id,
                    target,
                    now,
                )
                if claimed is None:
                    prior = await conn.fetchrow(
                        "SELECT message_id, to_destination, outbox_id FROM resend_log WHERE resend_key=$1",
                        idempotency_key,
                    )
                    if prior is not None and (
                        prior["message_id"] != origin_message_id
                        or prior["to_destination"] != target
                    ):
                        raise ResendKeyConflict(
                            f"idempotency key {idempotency_key!r} was already used for a different"
                            f" resubmit ({prior['message_id']!r} -> {prior['to_destination']!r}); it"
                            f" cannot be reused for message {origin_message_id!r}"
                        )
                    outcome = ReingressOutcome(
                        status="duplicate",
                        message_id=origin_message_id,
                        new_message_id=(prior["outbox_id"] if prior else "") or "",
                        channel_id=channel_id,
                    )
                    await self._append_operator_audit(conn, written, audit, outcome)
                    return outcome
                raw_meta = await cipher_call(
                    self._cipher,
                    open_message_cell,
                    self._cipher,
                    "metadata",
                    orow["metadata"],
                    message_id=origin_message_id,
                    channel_id=channel_id,
                )
                child_meta = edit_child_metadata(raw_meta, origin_message_id=origin_message_id)
                new_mid = MessageStore._edit_resubmit_message_id(idempotency_key, channel_id, raw)
                exists = await conn.fetchval("SELECT 1 FROM messages WHERE id=$1", new_mid)
                if exists is None:
                    await self._insert_message(
                        conn,
                        new_mid,
                        channel_id=channel_id,
                        raw=raw,
                        status=MessageStatus.RECEIVED.value,
                        control_id=None,
                        message_type=orow["message_type"],
                        source_type=orow["source_type"],
                        summary=None,
                        metadata=child_meta,
                        error=None,
                        now=now,
                        origin=MessageOrigin.OPERATOR_EDIT,
                        origin_actor=actor,
                    )
                    await self._inherit_attachments(conn, origin_message_id, [(new_mid, raw)])
                    # Hoist the row id so the payload binds to its own row tag.
                    resubmit_row_id = uuid4().hex
                    await conn.execute(
                        "INSERT INTO queue"
                        " (id, message_id, stage, channel_id, destination_name, payload,"
                        "  status, attempts, next_attempt_at, created_at, updated_at)"
                        " VALUES ($1,$2,$3,$4,NULL,$5,$6,0,$7,$8,$9)",
                        resubmit_row_id,
                        new_mid,
                        Stage.INGRESS.value,
                        channel_id,
                        (
                            await self._aencrypt(
                                raw,
                                aad=queue_payload_aad(
                                    row_id=resubmit_row_id,
                                    message_id=new_mid,
                                    stage=Stage.INGRESS.value,
                                    channel_id=channel_id,
                                    destination_name=None,
                                    handler_name=None,
                                    body_ref=None,
                                ),
                            )
                        ),
                        OutboxStatus.PENDING.value,
                        now,
                        now,
                        now,
                    )
                    await self._event(
                        conn,
                        new_mid,
                        "received",
                        None,
                        f"edit-resubmit from {origin_message_id}",
                        now,
                    )
                    await self._event(
                        conn, origin_message_id, "edit_resubmit", None, f"-> {new_mid}", now
                    )
                await conn.execute(
                    "UPDATE resend_log SET outbox_id=$1 WHERE resend_key=$2",
                    new_mid,
                    idempotency_key,
                )
                outcome = ReingressOutcome(
                    status="resubmitted",
                    message_id=origin_message_id,
                    new_message_id=new_mid,
                    channel_id=channel_id,
                )
                await self._append_operator_audit(conn, written, audit, outcome)
                return outcome

    async def replay_dead(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        now: float | None = None,
        audit: OperatorAudit[int],
    ) -> int:
        """Re-queue dead-lettered **outbound** deliveries only (optionally scoped): set them back to
        ``pending`` with attempts reset, revert each affected message from ``error`` to ``routed``.
        Scoped to ``stage='outbound'`` to match the dead-letter view. Returns rows requeued.

        Rows whose body retention has ERASED are excluded (:data:`_REPLAYABLE_BODY`, BACKLOG #1560),
        and so are pass-through completion markers (:data:`_NOT_PT_MARKER`, BACKLOG #1580);
        ``tests/test_replay_erased_body_scope.py`` pins both on the UPDATE. Unlike the SQLite and SQL
        Server backends, the affected message set is the UPDATE's own ``RETURNING message_id``
        rather than a separate read, so it is exactly the messages whose rows were re-pended, at
        any isolation level. ``audit``'s row commits with the replay, zero included (BACKLOG
        #2624)."""
        audit = require_mutation_audit(audit, "store.replay_dead")  # BACKLOG #5069
        now = time.time() if now is None else now
        async with (
            AuditedWrite(now) as written,
            self._timed_acquire() as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            # The affected messages are the ones the UPDATE's own RETURNING names. A separate read
            # before it would, under READ COMMITTED, miss a row that went DEAD in between, and the
            # UPDATE would re-pend that row while its message stayed ERROR.
            requeued = await conn.fetch(
                "UPDATE queue SET status=$1, attempts=0, worker_deaths=0, next_attempt_at=$2,"
                " last_error=NULL, updated_at=$2 WHERE stage=$3 AND status=$4"
                " AND ($5::text IS NULL OR channel_id=$5)"
                f" AND ($6::text IS NULL OR destination_name=$6) AND ({_REPLAYABLE_BODY})"
                f" AND {_NOT_PT_MARKER} RETURNING message_id",
                OutboxStatus.PENDING.value,
                now,
                Stage.OUTBOUND.value,
                OutboxStatus.DEAD.value,
                channel_id,
                destination_name,
            )
            count = len(requeued)
            for message_id in sorted({r["message_id"] for r in requeued}):
                await conn.execute(
                    "UPDATE messages SET status=$1, error=NULL WHERE id=$2 AND status=$3",
                    MessageStatus.ROUTED.value,
                    message_id,
                    MessageStatus.ERROR.value,
                )
                await self._event(conn, message_id, "replayed", None, "dead-letter replay", now)
            await self._append_operator_audit(conn, written, audit, count)
        return count

    async def cancel_queued(
        self,
        channel_id: str | None,
        destination_name: str,
        *,
        top_only: bool = False,
        now: float | None = None,
        audit: OperatorAudit[int],
    ) -> int:
        """Soft-cancel **pending** deliveries for a destination: mark them ``cancelled``, log a
        ``cancelled`` event each, and finalize any message whose deliveries are now all terminal.
        ``channel_id=None`` cancels across all producers; ``top_only`` cancels just the FIFO head --
        the oldest pending row by ``seq``, the lane predicate and key :meth:`claim_next_fifo` uses --
        even while it is backing off and not yet due (ADR 0059). With a ``channel_id`` it is the
        oldest row from that producer, the lane head only when no other inbound feeds the
        destination. Returns the number cancelled."""
        audit = require_mutation_audit(audit, "store.cancel_queued")  # BACKLOG #5069
        now = time.time() if now is None else now
        # `top_only` cancels the true FIFO head, so it orders by the claim's seq-only key alone (ADR
        # 0059). Not next_attempt_at first: mark_failed pushes a failed head's next_attempt_at past the
        # younger rows behind it, so that key would pick a healthy younger row and leave the
        # backing-off head blocking the lane (vault BACKLOG #2754).
        query = (
            "SELECT id, message_id FROM queue"
            " WHERE stage=$4 AND destination_name=$1 AND status=$2"
            " AND ($3::text IS NULL OR channel_id=$3)"
            " ORDER BY seq"
        )
        if top_only:
            query += " LIMIT 1"
        # BACKLOG #2624: ``audit``'s row commits with the cancel, zero included.
        async with (
            AuditedWrite(now) as written,
            self._timed_acquire() as conn,
            conn.transaction(isolation=_FINALIZE_ISOLATION),
        ):
            rows = await conn.fetch(
                query,
                destination_name,
                OutboxStatus.PENDING.value,
                channel_id,
                Stage.OUTBOUND.value,
            )
            if not rows:
                await self._append_operator_audit(conn, written, audit, 0)
                return 0
            ids = [r["id"] for r in rows]
            await conn.execute(
                "UPDATE queue SET status=$1, updated_at=$2 WHERE id = ANY($3::text[])",
                OutboxStatus.CANCELLED.value,
                now,
                ids,
            )
            for r in rows:
                await self._event(
                    conn,
                    r["message_id"],
                    "cancelled",
                    destination_name,
                    "manual purge",
                    now,
                )
            # Pre-lock every affected message's finalize lock in canonical order before finalizing
            # any, so two concurrent multi-message cancels can't form a lock cycle (deadlock).
            await self._lock_finalize_batch(conn, (r["message_id"] for r in rows))
            for message_id in {r["message_id"] for r in rows}:
                await self._maybe_finalize_message(conn, message_id, now)
            await self._append_operator_audit(conn, written, audit, len(ids))
        return len(ids)

    # --- read helpers (API / console) ----------------------------------------

    @audits_cell_tag
    async def get_message(self, message_id: str) -> dict[str, Any] | None:
        record = await self._fetchone("SELECT * FROM messages WHERE id=$1", message_id)
        if record is None:
            return None
        d = dict(record)
        # Off the event loop (BACKLOG #5981): under vault_transit each open is a blocking Vault call.
        await asyncio.to_thread(open_message_record, self._cipher, d)
        return d

    async def message_channel_id(self, message_id: str) -> str | None:
        record = await self._fetchone("SELECT channel_id FROM messages WHERE id=$1", message_id)
        return None if record is None else str(record["channel_id"])

    @audits_cell_tag
    async def message_metadata_json(self, message_id: str) -> str | None:
        # #68: decrypt ONLY the metadata column (never the raw PHI body) for the delivery worker's
        # per-message dynamic headers. Off the perf-critical claim path; read only for opted-in outbounds.
        record = await self._fetchone(
            "SELECT channel_id, metadata FROM messages WHERE id=$1", message_id
        )
        if record is None:
            return None
        return await cipher_call(
            self._cipher,
            open_message_cell,
            self._cipher,
            "metadata",
            record["metadata"],
            message_id=message_id,
            channel_id=record["channel_id"],
        )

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
    ) -> list[dict[str, Any]]:
        """Most-recent-first message listing (metadata only — bodies omitted until a message is
        opened + audited). ``allowed_channels`` restricts to a per-channel RBAC scope; ``received_from``/
        ``received_to`` bound ``received_at`` to an epoch range (#4b message-log date filter)."""
        where, params = self._message_filter(
            channel_id,
            status,
            message_type,
            control_id,
            allowed_channels,
            received_from,
            received_to,
        )
        n = len(params)
        rows = await self._fetchall(
            "SELECT id, channel_id, received_at, source_type, control_id, message_type,"
            " status, error, summary, metadata,"
            " (SELECT event FROM message_events e WHERE e.message_id = messages.id"
            "  ORDER BY e.id DESC LIMIT 1) AS last_event"
            f" FROM messages{where}"
            f" ORDER BY received_at DESC, id DESC LIMIT ${n + 1} OFFSET ${n + 2}",
            *params,
            limit,
            offset,
        )
        # Each row's cells open under its tag (BACKLOG #2593). A row that fails still lists by its
        # plaintext columns with its cells withheld; drift is alerted and audited (the SQLite twin).
        failures: list[CellTagError] = []
        out: list[dict[str, Any]] = []
        try:
            for r in rows:
                d = dict(r)
                await cipher_call(
                    self._cipher,
                    withhold_message_cells,
                    self._cipher,
                    d,
                    ("error", "summary", "metadata"),
                    message_id=d["id"],
                    channel_id=d["channel_id"],
                    failures=failures,
                )
                out.append(d)
        except Exception:
            # A later row's refusal still audits the earlier rows' tag failures (BACKLOG #5694
            # item 2). Not on a cancellation: an off-loop open may still be appending.
            await report_cell_tag_failures(self, failures)
            raise
        await report_cell_tag_failures(self, failures)
        return out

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
    ) -> int:
        where, params = self._message_filter(
            channel_id,
            status,
            message_type,
            control_id,
            allowed_channels,
            received_from,
            received_to,
        )
        row = await self._fetchone(f"SELECT COUNT(*) AS n FROM messages{where}", *params)
        return int(row["n"]) if row else 0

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
        """Scan-and-decrypt content search (ADR 0046 #51) — see ``MessageStore.search_messages``.
        Pre-filter on the indexed metadata, then decrypt + match each candidate body in memory off the
        event loop (a plain SQL ``LIKE`` can't match the at-rest AES-GCM ciphertext)."""
        where, params = self._message_filter(
            channel_id, status, message_type, control_id, allowed_channels
        )
        # The inner SELECT picks the newest `fetch_limit` ids without selecting `raw`; only those rows
        # are read whole (BACKLOG #2068, see ``MessageStore.search_messages``).
        rows = await self._fetchall(
            "SELECT id, channel_id, received_at, source_type, control_id, message_type,"
            " status, error, summary, metadata, raw,"
            " (SELECT event FROM message_events e WHERE e.message_id = messages.id"
            "  ORDER BY e.id DESC LIMIT 1) AS last_event"
            " FROM messages WHERE id IN"
            f" (SELECT id FROM messages{where}"
            f"  ORDER BY received_at DESC, id DESC LIMIT ${len(params) + 1})",
            *params,
            spec.fetch_limit,
        )
        failures: list[CellTagError] = []
        try:
            result = await asyncio.to_thread(
                self._scan_rows, spec, newest_first(rows), limit, failures
            )
        except Exception:
            # A later row's refusal still audits the earlier rows' tag failures (BACKLOG #5694
            # item 2). Not on a cancellation: an off-loop open may still be appending.
            await report_cell_tag_failures(self, failures)
            raise
        await report_cell_tag_failures(self, failures)
        return result

    def _scan_rows(
        self,
        spec: SearchSpec,
        candidates: Sequence[Any],
        limit: int,
        failures: list[CellTagError],
    ) -> MessageSearchResult:
        """Off-loop decrypt+match loop (mirrors ``MessageStore._scan_rows``). Bounded by
        ``spec.scan_limit`` decrypts and ``limit`` matches; returns metadata-only rows (the decrypted
        ``raw`` is dropped, so the PHI surface equals ``list_messages``). A candidate whose cells fail
        the row's tag is left out, and its error goes to ``failures`` (BACKLOG #2593)."""
        out: list[dict[str, Any]] = []
        scanned = 0
        truncated = False
        for cand in candidates:
            if scanned >= spec.scan_limit:
                truncated = True
                break
            scanned += 1
            d = dict(cand)
            stored_raw = d.pop("raw", None)

            tag = {"message_id": d["id"], "channel_id": d["channel_id"]}
            cell = d.get("summary")  # the cell being opened, which a refusal is judged on
            try:
                d["summary"] = open_message_cell(self._cipher, "summary", cell, **tag)
                cell = stored_raw
                raw = open_message_cell(self._cipher, "raw", cell, **tag)
                if not row_matches(spec, raw=raw, summary=d["summary"]):
                    continue
                for column in ("error", "metadata"):
                    cell = d.get(column)
                    d[column] = open_message_cell(self._cipher, column, cell, **tag)
            except CellTagError as err:
                failures.append(err)
                continue
            except CipherError as exc:
                # BACKLOG #5970: a candidate sealed under a key the store does not hold is left
                # out, as a failed tag is; any other cipher error raises (owner ruling 2026-11-19).
                withhold_refused_cell(self._cipher, "messages", exc, cell)
                continue
            out.append(d)
            if len(out) >= limit:
                break
        return MessageSearchResult(rows=out, scanned=scanned, matched=len(out), truncated=truncated)

    async def list_dead(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
        allowed_channels: Sequence[str] | None,
    ) -> list[dict[str, Any]]:
        """Dead-lettered deliveries (one row per failed message→destination), newest first, joined
        with message metadata. Bodies omitted. ``allowed_channels`` restricts to a per-channel scope."""
        where, params = self._dead_filter(channel_id, destination_name, allowed_channels)
        n = len(params)
        rows = await self._fetchall(
            "SELECT o.id AS outbox_id, o.message_id, o.channel_id, o.destination_name,"
            " o.attempts, o.last_error, o.updated_at,"
            " m.control_id, m.message_type, m.received_at, m.summary,"
            " m.channel_id AS message_channel_id"
            f" FROM queue o JOIN messages m ON m.id = o.message_id{where}"
            f" ORDER BY o.updated_at DESC, o.id DESC LIMIT ${n + 1} OFFSET ${n + 2}",
            *params,
            limit,
            offset,
        )
        # Mixed-table join: last_error is queue's (o.id, aliased outbox_id), summary is the joined
        # messages row's (keyed by message_id and bound to the message's own channel, BACKLOG #2593)
        # — each binds to its own cell (ASVS 11.3.3).
        failures: list[CellTagError] = []
        out: list[dict[str, Any]] = []
        try:
            for r in rows:
                d = dict(r)
                # BACKLOG #5970: only a last_error under a key the store does not hold is withheld.
                d["last_error"] = await cipher_call(
                    self._cipher,
                    open_listed_cell,
                    self._cipher,
                    d["last_error"],
                    cell_aad("queue", "last_error", r["outbox_id"]),
                    table="queue",
                )
                await cipher_call(
                    self._cipher,
                    withhold_message_cells,
                    self._cipher,
                    d,
                    ("summary",),
                    message_id=r["message_id"],
                    channel_id=d.pop("message_channel_id"),
                    failures=failures,
                )
                out.append(d)
        finally:
            # A later row's refusal still audits the earlier rows' tag failures (BACKLOG #5650).
            await report_cell_tag_failures(self, failures)
        return out

    async def count_dead(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        allowed_channels: Sequence[str] | None,
    ) -> int:
        where, params = self._dead_filter(channel_id, destination_name, allowed_channels)
        row = await self._fetchone(f"SELECT COUNT(*) AS n FROM queue o{where}", *params)
        return int(row["n"]) if row else 0

    async def list_replay_targets(
        self,
        *,
        channel_id: str | None = None,
        destination_name: str | None = None,
        allowed_channels: Sequence[str] | None,
    ) -> list[tuple[str, str]]:
        """The contract is ``QueueStore.list_replay_targets``: the :meth:`count_dead` predicate
        narrowed by the two clauses :meth:`replay_dead` applies."""
        where, params = self._dead_filter(channel_id, destination_name, allowed_channels)
        rows = await self._fetchall(
            "SELECT DISTINCT o.channel_id, o.destination_name"
            f" FROM queue o{where} AND ({_REPLAYABLE_BODY}) AND {_NOT_PT_MARKER}",
            *params,
        )
        return _dead_target_pairs((r["channel_id"], r["destination_name"]) for r in rows)

    @staticmethod
    def _message_filter(
        channel_id: str | None,
        status: str | None,
        message_type: str | None,
        control_id: str | None,
        allowed_channels: Sequence[str] | None = None,
        received_from: float | None = None,
        received_to: float | None = None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (
            ("channel_id", channel_id),
            ("status", status),
            ("message_type", message_type),
            ("control_id", control_id),
        ):
            if value is not None:
                params.append(value)
                clauses.append(f"{column}=${len(params)}")
        # received_at epoch range: [received_from, received_to) — the message-log date filter (#4b).
        if received_from is not None:
            params.append(received_from)
            clauses.append(f"received_at >= ${len(params)}")
        if received_to is not None:
            params.append(received_to)
            clauses.append(f"received_at < ${len(params)}")
        _append_channel_scope_pg(clauses, params, "channel_id", allowed_channels)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return where, params

    @staticmethod
    def _dead_filter(
        channel_id: str | None,
        destination_name: str | None,
        allowed_channels: Sequence[str] | None = None,
    ) -> tuple[str, list[Any]]:
        # Scoped to outbound DEAD rows — the per-destination delivery DLQ.
        params: list[Any] = [Stage.OUTBOUND.value, OutboxStatus.DEAD.value]
        clauses = ["o.stage=$1", "o.status=$2"]
        if channel_id is not None:
            params.append(channel_id)
            clauses.append(f"o.channel_id=${len(params)}")
        if destination_name is not None:
            params.append(destination_name)
            clauses.append(f"o.destination_name=${len(params)}")
        _append_channel_scope_pg(clauses, params, "o.channel_id", allowed_channels)
        return f" WHERE {' AND '.join(clauses)}", params

    async def outbox_for(self, message_id: str) -> list[dict[str, Any]]:
        """The outbound deliveries for a message (one row per destination). Scoped to
        ``stage='outbound'`` — the transient ingress/routed rows aren't deliveries."""
        rows = await self._fetchall(
            "SELECT * FROM queue WHERE message_id=$1 AND stage=$2 ORDER BY destination_name",
            message_id,
            Stage.OUTBOUND.value,
        )
        # Only last_error is decrypted here; the encrypted `payload` body is left as-is on purpose —
        # bodies come through get_message (audited). Don't add `payload` to this projection's decrypt.
        return [
            (
                await cipher_call(
                    self._cipher, self._decode_record, r, "queue", (r["id"],), "last_error"
                )
            )
            for r in rows
        ]

    async def outbox_payloads_for(self, message_id: str) -> list[dict[str, Any]]:
        """Like :meth:`outbox_for`, but also decrypts the transformed ``payload`` (PHI body) for the
        parity-comparison read path (#14). A separate method so ``outbox_for`` (message-detail
        metadata) never decrypts bodies; the API gates this on ``MESSAGES_VIEW_RAW`` and audits it."""
        rows = await self._fetchall(
            "SELECT * FROM queue WHERE message_id=$1 AND stage=$2 ORDER BY destination_name",
            message_id,
            Stage.OUTBOUND.value,
        )
        # Each body is opened under its row's own tag (BACKLOG #2593), as SQLite does: a purged
        # row ('') reads as an empty body, a live row whose tag fails refuses the read and alerts,
        # and a dead row whose tag fails is left out, since its claim already reported it.
        out: list[dict[str, Any]] = []
        for r in rows:
            dead = r["status"] == OutboxStatus.DEAD.value
            # The payload opens first, as on SQL Server (BACKLOG #5736 item 1): a dead row whose
            # tag fails is left out before its last_error cell is decrypted.
            try:
                payload = (
                    ""
                    if r["payload"] == "" and r["body_ref"] is None
                    else await self._open_queue_body(None, r, alert=not dead)
                )
            except QueueTagError:
                if not dead:
                    raise
                continue
            try:
                d = await cipher_call(
                    self._cipher, self._decode_record, r, "queue", (r["id"],), "last_error"
                )
            except BaseException:
                # The opened bodies leave the frame before the error does, so its traceback
                # holds none of them (BACKLOG #5884).
                payload, d = "", {}
                out.clear()
                raise
            d["payload"] = payload
            out.append(d)
        return out

    async def events_for(self, message_id: str) -> list[dict[str, Any]]:
        rows = await self._fetchall(
            "SELECT * FROM message_events WHERE message_id=$1 ORDER BY id", message_id
        )
        return [
            (
                await cipher_call(
                    self._cipher,
                    self._decode_record,
                    r,
                    "message_events",
                    (r["message_id"], r["ts"], r["event"]),
                    "detail",
                )
            )
            for r in rows
        ]

    async def stats(self) -> dict[str, int]:
        """Outbound-queue depth by status (scoped to outbound rows — the delivery backlog)."""
        rows = await self._fetchall(
            "SELECT status, COUNT(*) AS n FROM queue WHERE stage=$1 GROUP BY status",
            Stage.OUTBOUND.value,
        )
        return {r["status"]: int(r["n"]) for r in rows}

    async def in_pipeline_depth(self) -> int:
        """NOT-DONE rows (``pending``|``inflight``) across every stage, response included (BACKLOG
        #5670) — the whole-pipeline drain gauge."""
        rows = await self._fetchall(
            "SELECT COUNT(*) AS n FROM queue WHERE stage IN ($1,$2,$3,$4) AND status IN ($5,$6)",
            Stage.INGRESS.value,
            Stage.ROUTED.value,
            Stage.OUTBOUND.value,
            Stage.RESPONSE.value,
            OutboxStatus.PENDING.value,
            OutboxStatus.INFLIGHT.value,
        )
        return int(rows[0]["n"]) if rows else 0

    async def staged_intake_depth(self, *, limit: int | None = None) -> int:
        """NOT-DONE ingress + routed rows, every lane (BACKLOG #290): the staged backlog the intake
        pause bounds, capped at ``limit`` (``LIMIT NULL`` is no limit in Postgres)."""
        rows = await self._fetchall(
            "SELECT COUNT(*) AS n FROM (SELECT 1 FROM queue WHERE stage IN ($1,$2) "
            "AND status IN ($3,$4) LIMIT $5) AS staged",
            Stage.INGRESS.value,
            Stage.ROUTED.value,
            OutboxStatus.PENDING.value,
            OutboxStatus.INFLIGHT.value,
            None if limit is None else max(0, limit),
        )
        return int(rows[0]["n"]) if rows else 0

    # --- audit log -----------------------------------------------------------

    async def record_view(
        self, message_id: str, *, actor: str | None = None, now: float | None = None
    ) -> None:
        """Append a ``viewed`` audit event (called whenever a message body / PHI is opened)."""
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction():
            await self._event(conn, message_id, VIEWED_EVENT, None, actor or "", now)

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

        See :meth:`MessageStore.record_message_event` — same contract, same runtime kind validation
        (the static literal-call-site guard cannot see a forwarded variable), same verbosity gate."""
        check_caller_event_kind(event)
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction():
            await self._event(conn, message_id, event, destination, detail or "", now)

    async def record_audit(
        self,
        action: str,
        *,
        actor: str | None = None,
        channel_id: str | None = None,
        detail: str | None = None,
        client: str | None = None,
        now: float | None = None,
        expect_prev: str | None = None,
    ) -> None:
        """Append a row to the audit hash chain. H-7: takes the audit-chain advisory lock first, so
        concurrent writers serialize on the read-tail + insert and can't fork the chain.

        ``client`` is the caller's network address (ADR 0150), NULL for engine-internal writes; see
        :meth:`~messagefoundry.store.base.AuditStore.record_audit`.

        After the row commits, a **PHI-safe metadata copy** is teed off-box via the shared
        :func:`~messagefoundry.store.audit_tee.emit_audit_tee` (sec-offbox-log) — the same redaction
        path the SQLite and SQL Server backends use."""
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction(isolation=_AUDIT_ISOLATION):
            appended = await self._append_audit_row(
                conn,
                action,
                actor=actor,
                channel_id=channel_id,
                detail=detail,
                client=client,
                now=now,
                expect_prev=expect_prev,
            )
        # Tee off-box AFTER the transaction commits + the connection is released (only forward what
        # truly persisted; never hold the advisory lock / a pooled connection across a syslog send).
        emit_audit_tee(
            action=action,
            actor=actor,
            channel_id=channel_id,
            detail=detail,
            client=client,
            ts=now,
            row_id=appended.row_id,
            seq=appended.seq,
            row_hash=appended.row_hash,
        )

    async def _append_audit_row(
        self,
        conn: Any,
        action: str,
        *,
        actor: str | None,
        channel_id: str | None,
        detail: str | None,
        client: str | None,
        now: float,
        expect_prev: str | None = None,
    ) -> AppendedAuditRow:
        """Append one chained ``audit_log`` row inside the caller's open transaction on ``conn``.

        Takes the audit-chain advisory lock first (H-7). The caller commits, then tees.
        :meth:`record_audit` is one caller; a write whose audit row must commit with it is the other
        (BACKLOG #2100). The lock is transaction-scoped and every append on every node takes it, so
        it is held from the head read below to the commit: ``head.seq + 1`` is the next sequence
        number across engine shards and cluster nodes."""
        await self._advisory_lock(conn, _LOCK_CLASS_AUDIT, _AUDIT_LOCK)
        last = await conn.fetchrow("SELECT seq, row_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        # BACKLOG #1904: raises AuditHeadMovedError when the caller sealed a different head.
        seq, row_hash = await cipher_call(
            self._audit_mac_fn,
            audit_seal_next,
            None if last is None else (last["seq"], last["row_hash"]),
            expect_prev,
            held_append_mac(
                None if last is None else (last["seq"], last["row_hash"]),
                expect_prev,
                self._audit_append_mac,
            ),
            ts=now,
            actor=actor,
            action=action,
            channel_id=channel_id,
            detail=detail,
            client=client,
        )
        # RETURNING gives the row id without a second round trip or a currval() read that
        # another session's insert could race.
        new_id = await conn.fetchval(
            "INSERT INTO audit_log (seq, ts, actor, action, channel_id, detail, client, row_hash)"
            " VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id",
            seq,
            now,
            actor,
            action,
            channel_id,
            detail,
            client,
            row_hash,
        )
        return AppendedAuditRow(int(new_id or 0), seq, row_hash)

    async def _execute_with_audits(
        self, sql: str, params: tuple[Any, ...], audits: Sequence[AuditAppend], *, now: float
    ) -> None:
        """Run one account write and append its ``audits`` in the same transaction.

        The contract is ``AuthStore.create_user``'s. With no audits it is a plain :meth:`_execute`.
        `record=False` as `_execute` passes: an account write is not a pipeline borrow.

        THE WRITE HOLDS ITS ``users`` ROW WHILE IT WAITS FOR THE AUDIT ADVISORY LOCK. BACKLOG #2222
        reviews that scope for a first sign-in's INSERT only; the directory repoint's UPDATE and
        the administrator's create (BACKLOG #2221) widen it and are not yet in that item. That
        create runs here only when it names no role: ``create_user`` with roles holds its role
        rows too, in its own transaction of the same shape (BACKLOG #5968)."""
        if not audits:
            await self._execute(sql, *params)
            return
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            await conn.execute(sql, *params)
            appended = await self._append_audits(conn, audits, now=now)
        tee_audits(audits, appended, ts=now)

    async def _append_audits(
        self, conn: Any, audits: Sequence[AuditAppend], *, now: float
    ) -> list[AppendedAuditRow]:
        """Append each of a write's ``audits``, in order, inside its transaction on ``conn``."""
        return [
            await self._append_audit_row(
                conn,
                a.action,
                actor=a.actor,
                channel_id=a.channel_id,
                detail=a.detail,
                client=a.client,
                now=now,
            )
            for a in audits
        ]

    async def _append_operator_audit[R](
        self, conn: Any, written: AuditedWrite, audit: OperatorAudit[R], result: R
    ) -> None:
        """Append an operator mutation's audit row inside its transaction (BACKLOG #2624), so an
        append that fails rolls the mutation back. ``written`` tees the row once the commit lands.

        The mutation already holds its queue rows and finalize locks; the append then takes the audit
        advisory lock. No audit-lock holder takes a queue or finalize lock, so the order cannot
        cycle. :meth:`set_connection_flag` is the exception: it takes the audit lock before its
        row, and its docstring says why that cannot cycle either."""
        audits = operator_audits(audit, result)
        written.add(audits, await self._append_audits(conn, audits, now=written.now))

    @staticmethod
    def _audit_where(
        *,
        actor: str | None,
        action: str | None,
        since: float | None,
        until: float | None,
        exclude: AuditExclusion | None,
        before_id: int | None,
    ) -> tuple[str, list[Any]]:
        """The ``WHERE`` text and its bound values for :meth:`list_audit` and :meth:`count_audit`.

        Filters are ANDed as bound ``$N`` parameters — only the fixed column/operator template is
        formatted into the SQL, never a value — so a filter value cannot inject. The caller binds
        its ``LIMIT`` value after these, as the next ``$N``."""
        clauses: list[str] = []
        params: list[Any] = []
        if actor is not None:
            params.append(actor)
            # The prefix term lets the planner seek ix_audit_actor and ix_audit_actor_id, which are
            # keyed on that prefix (vault BACKLOG #3120); the whole-value term decides the match.
            n = len(params)
            clauses.append(f"left(actor, 200) = left(${n}::text, 200) AND actor = ${n}")
        if action is not None:
            params.append(action)
            clauses.append(f"action = ${len(params)}")
        if since is not None:
            params.append(since)
            clauses.append(f"ts >= ${len(params)}")
        if until is not None:
            params.append(until)
            clauses.append(f"ts <= ${len(params)}")
        if exclude is not None:

            def bind(value: str) -> str:
                params.append(value)
                return f"${len(params)}"

            clauses.extend(exclude.clauses(bind))
        if before_id is not None:
            params.append(before_id)
            clauses.append(f"id < ${len(params)}")
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", params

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
        """Most-recent-first audit entries, optionally filtered (BACKLOG #170), and optionally only
        those older than ``before_id``, the keyset cursor a paged reader passes (vault BACKLOG #2776),
        or past ``offset`` rows of the filtered set (BACKLOG #2438). Every value is a bound
        parameter; see :meth:`_audit_where`."""
        where, params = self._audit_where(
            actor=actor,
            action=action,
            since=since,
            until=until,
            exclude=exclude,
            before_id=before_id,
        )
        params += [limit, max(offset, 0)]
        sql = (
            f"SELECT * FROM audit_log{where} ORDER BY id DESC"
            f" LIMIT ${len(params) - 1} OFFSET ${len(params)}"
        )
        return await self._fetchall(sql, *params)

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
        """How many rows :meth:`list_audit` would return for the same arguments, without reading
        them (vault BACKLOG #2776). Every value is a bound parameter; see :meth:`_audit_where`."""
        where, params = self._audit_where(
            actor=actor,
            action=action,
            since=since,
            until=until,
            exclude=exclude,
            before_id=before_id,
        )
        if limit is None:
            sql = f"SELECT COUNT(*) AS n FROM audit_log{where}"
        else:
            params.append(limit)
            sql = (
                f"SELECT COUNT(*) AS n FROM (SELECT id FROM audit_log{where}"
                f" ORDER BY id DESC LIMIT ${len(params)}) t"
            )
        row = await self._fetchone(sql, *params)
        return int(row["n"]) if row is not None else 0

    async def recent_audit_of(self, actions: Sequence[str], *, limit: int) -> list[dict[str, Any]]:
        """Up to ``limit`` newest audit rows whose action is one of ``actions``, newest first (vault
        BACKLOG #2597).

        Returns ``id``, ``ts``, ``actor``, ``action`` and ``detail``. Each action is its own seek on
        ``ix_audit_action`` for its newest ``limit`` rows, then the newest ``limit`` of those, so the
        plan cannot become a backward walk of the primary key filtering on ``action``. The limit is
        ``$1`` and each action a later ``$N``; only the branch count shapes the SQL. An empty
        ``actions`` matches nothing."""
        if not actions or limit < 1:
            return []
        branches = " UNION ALL ".join(
            "SELECT * FROM (SELECT id, ts, actor, action, detail FROM audit_log"
            f" WHERE action = ${i + 2} ORDER BY id DESC LIMIT $1) b{i}"
            for i in range(len(actions))
        )
        rows = await self._fetchall(
            f"SELECT * FROM ({branches}) u ORDER BY id DESC LIMIT $1", limit, *actions
        )
        return [dict(r) for r in rows]

    async def security_events_for_user(
        self, username: str, *, limit: int = 100, offset: int = 0, until: float | None = None
    ) -> Sequence[Row]:
        """A user's own security events (``auth.*``), most-recent-first — for ``GET
        /me/security-events`` (ASVS 6.3.5/6.3.7). Admin-initiated changes are not in it; they reach the
        user only by email, when one can be sent. ``auth/notifications.py`` states the rule.
        ``offset`` pages it, and ``until`` pins the pages to one snapshot (BACKLOG #2438)."""
        where, params = _security_events_where_pg(username, until)
        n = len(params)
        return await self._fetchall(
            f"SELECT ts, action, detail FROM audit_log{where} ORDER BY id DESC"
            f" LIMIT ${n + 1} OFFSET ${n + 2}",
            *params,
            limit,
            max(offset, 0),
        )

    async def count_security_events_for_user(
        self, username: str, *, until: float | None = None
    ) -> int:
        """The total :meth:`security_events_for_user` pages through (BACKLOG #2438)."""
        where, params = _security_events_where_pg(username, until)
        row = await self._fetchone(f"SELECT COUNT(*) AS n FROM audit_log{where}", *params)
        return int(row["n"]) if row is not None else 0

    # --- dual-control approvals (ASVS 2.3.5) ---------------------------------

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
        The Store protocol states the ``audit`` and ``on_repeat`` contract and what is returned.

        With ``on_repeat`` the open-request read runs under the audit-chain advisory lock (vault
        BACKLOG #2445), because READ COMMITTED lets two transactions both find none and both insert.
        Every request takes that lock anyway, for its audit row, and it is re-entrant within a
        transaction, so this adds no lock and no lock order. Each later statement sees every request
        committed before it. The row is sealed, and a repeat joins only an open request whose seal
        holds (BACKLOG #2592); store.py's twin says why."""
        row = new_approval_row(
            approval_id=approval_id,
            operation=operation,
            params=params,
            requester=requester,
            requester_user_id=requester_user_id,
            requested_at=requested_at,
            expires_at=expires_at,
        )
        now = time.time()
        held, append = approval_id, audit
        # vault BACKLOG #2255. The audit row joins the INSERT's transaction, so a failed append
        # rolls the request back. `record=False` as `_execute` passes: not a pipeline borrow.
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            joined = None
            if on_repeat is not None:
                await self._advisory_lock(conn, _LOCK_CLASS_AUDIT, _AUDIT_LOCK)
                # The open-request rule is the Store protocol's; the SQLite and SQL Server
                # twins state it in their own SQL, and the shared repeat contract checks all three.
                joined = await first_sealed_approval_async(
                    self._row_sealer,
                    await conn.fetch(
                        _PG_APPROVAL_SELECT + " WHERE operation = $1 AND params = $2"
                        " AND requester_user_id = $3 AND status = 'pending'"
                        " AND (expires_at IS NULL OR expires_at > $4)"
                        " ORDER BY requested_at ASC",
                        operation,
                        params,
                        requester_user_id,
                        requested_at,
                    ),
                )
            if joined is None:
                await self._write_approval(conn, row)
            else:
                assert on_repeat is not None  # `joined` is read only with on_repeat
                held = joined.id
                append = on_repeat(held)
            audits: tuple[AuditAppend, ...] = () if append is None else (append,)
            appended = await self._append_audits(conn, audits, now=now)
        tee_audits(audits, appended, ts=now)
        return held

    async def _write_approval(
        self, conn: Any, new: ApprovalRow, *, current: ApprovalRow | None = None
    ) -> bool:
        """The writer of a sealed ``pending_approvals`` row (BACKLOG #2592); store.py's
        ``MessageStore._write_approval`` states the contract. Call it inside ``conn``'s
        transaction. Returns whether a row was written."""
        sealer = self._row_sealer
        if current is None:
            sealed = await seal_approval_async(sealer, new)
            await conn.execute(_PG_APPROVAL_INSERT, *sealed.write_params())
            return True
        updated = await approval_update_async(sealer, current, new)
        result = await conn.execute(_PG_APPROVAL_UPDATE, *updated.update_params(current))
        return _rowcount(result) > 0

    async def get_pending_approval(self, approval_id: str) -> Row | None:
        row: Row | None = await self._fetchone(_PG_APPROVAL_SELECT + " WHERE id = $1", approval_id)
        return row

    async def list_pending_approvals(self, *, now: float, limit: int = 100) -> Sequence[Row]:
        """Open (still-``pending``, unexpired) approval requests, newest-first. Every column, so
        the gate can check each row's seal (BACKLOG #2592)."""
        return await self._fetchall(
            _PG_APPROVAL_SELECT
            + " WHERE status = 'pending' AND (expires_at IS NULL OR expires_at > $1)"
            " ORDER BY requested_at DESC LIMIT $2",
            now,
            limit,
        )

    async def list_interrupted_approvals(self, *, limit: int = 100) -> Sequence[Row]:
        """Released requests at ``interrupted``, oldest-first (BACKLOG #1562). No expiry filter, and the
        order: the Store protocol says why."""
        return await self._fetchall(
            _PG_APPROVAL_SELECT
            + " WHERE status = 'interrupted' ORDER BY requested_at ASC LIMIT $1",
            limit,
        )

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
        """Atomically move a request in ``from_status`` to ``status``.
        Returns ``True`` iff this call made the transition — guards against a double decision.
        The SQLite twin documents why the guard is a parameter (ASVS 2.3.3) and how the move goes
        through the write helper (BACKLOG #2592); the Store protocol states the ``audit`` and
        ``claim_owner`` contracts (vault BACKLOG #2255, BACKLOG #1562). The row is read ``FOR
        UPDATE``, so a concurrent decision waits for this one and then finds the row moved."""
        now = time.time()
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            found = await conn.fetchrow(
                _PG_APPROVAL_SELECT + " WHERE id = $1 FOR UPDATE", approval_id
            )
            current = None if found is None else ApprovalRow.from_mapping(found)
            moved = (
                current is not None
                and current.moves_from(from_status, from_claim_owner)
                and await self._write_approval(
                    conn,
                    current.decided(
                        status=status,
                        approver=approver,
                        decided_at=decided_at,
                        claim_owner=claim_owner,
                    ),
                    current=current,
                )
            )
            # Inside the transaction, so a failed append rolls the transition back. A transition
            # that matched no row writes no audit row.
            audits: tuple[AuditAppend, ...] = (audit,) if moved and audit is not None else ()
            appended = await self._append_audits(conn, audits, now=now)
        tee_audits(audits, appended, ts=now)
        return moved

    async def reject_seal_failed_approval(
        self,
        approval_id: str,
        *,
        approver: str,
        decided_at: float,
        seal_read: object,
        audits: Sequence[AuditAppend],
    ) -> bool:
        """Move a ``pending`` request that fails its integrity seal to ``rejected`` (BACKLOG
        #3638); the Store protocol states the contract. The row is read ``FOR UPDATE``, as
        :meth:`decide_pending_approval` reads it, so a concurrent decision waits for this one."""
        now = time.time()
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            found = await conn.fetchrow(
                _PG_APPROVAL_SELECT + " WHERE id = $1 FOR UPDATE", approval_id
            )
            moved = (
                found is not None
                and str(found["status"]) == "pending"
                and found["seal"] == seal_read
                and await approval_fails_seal_async(self._row_sealer, found)
                and await self._tombstone_approval(
                    conn,
                    approval_id,
                    approver=approver,
                    decided_at=decided_at,
                    seal_read=seal_read,
                )
            )
            appended_audits: tuple[AuditAppend, ...] = tuple(audits) if moved else ()
            appended = await self._append_audits(conn, appended_audits, now=now)
        tee_audits(appended_audits, appended, ts=now)
        return moved

    async def _tombstone_approval(
        self, conn: Any, approval_id: str, *, approver: str, decided_at: float, seal_read: object
    ) -> bool:
        """The one writer of :data:`_PG_APPROVAL_TOMBSTONE` (BACKLOG #3638); store.py's
        ``MessageStore._tombstone_approval`` states the contract."""
        result = await conn.execute(
            _PG_APPROVAL_TOMBSTONE,
            approver,
            float(decided_at),
            await approval_tombstone_async(
                self._row_sealer, approval_id, approver=approver, decided_at=decided_at
            ),
            approval_id,
            seal_read,
        )
        return _rowcount(result) > 0

    async def list_executing_approvals(
        self,
        *,
        claim_owner: str | None = None,
        not_claimed_by: str | None = None,
        limit: int = 1000,
    ) -> Sequence[Row]:
        """Released requests still claimed as ``executing``, oldest claim first (BACKLOG #1562).
        The Store protocol says who reads it, why, and what ``claim_owner`` and
        ``not_claimed_by`` filter. Every column, so the gate can check each row's seal (BACKLOG
        #2592)."""
        check_executing_owner_filter(claim_owner, not_claimed_by)
        if not_claimed_by is not None:
            return await self._fetchall(
                _PG_APPROVAL_SELECT + " WHERE status = 'executing'"
                " AND claim_owner IS NOT NULL AND claim_owner <> $1"
                " ORDER BY decided_at ASC LIMIT $2",
                not_claimed_by,
                limit,
            )
        if claim_owner is None:
            return await self._fetchall(
                _PG_APPROVAL_SELECT
                + " WHERE status = 'executing' ORDER BY decided_at ASC LIMIT $1",
                limit,
            )
        return await self._fetchall(
            _PG_APPROVAL_SELECT + " WHERE status = 'executing'"
            " AND (claim_owner = $1 OR claim_owner IS NULL)"
            " ORDER BY decided_at ASC LIMIT $2",
            claim_owner,
            limit,
        )

    async def count_unsealed_approvals(self) -> int:
        """store.py's ``MessageStore.count_unsealed_approvals`` states the contract."""
        row = await self._fetchone(
            "SELECT COUNT(*) AS n FROM pending_approvals WHERE seal = ''"
            " AND status IN ('pending', 'executing', 'interrupted')"
        )
        return int(row["n"]) if row else 0

    async def reseal_approval_records(self) -> tuple[int, int]:
        """Re-seal every approval request under the active key, for ``rotate-key`` (BACKLOG
        #2592); store.py's ``MessageStore.reseal_approval_records`` states the contract."""
        sealer = self._row_sealer
        if sealer is None:
            return 0, 0
        rows = await self._fetchall(
            "SELECT id FROM pending_approvals WHERE seal <> '' AND seal NOT LIKE $1 ORDER BY id",
            f"{SEAL_PREFIX}{sealer.key_id}:%",
        )
        resealed = refused = 0
        for found in rows:
            try:
                async with self._timed_acquire(record=False) as conn, conn.transaction():
                    locked = await conn.fetchrow(
                        _PG_APPROVAL_SELECT + " WHERE id = $1 FOR UPDATE", str(found["id"])
                    )
                    if locked is not None:
                        resealed += await self._reseal_approval(conn, locked)
            except RowSealError:
                refused += 1
        return resealed, refused

    async def _reseal_approval(self, conn: Any, found: Row) -> bool:
        """One row of :meth:`reseal_approval_records`, read under its lock: re-sealed as a request,
        or, when it fails that seal, as a tombstone that holds (BACKLOG #3638). Raises
        :class:`RowSealError` when neither holds, before any statement runs, so the transaction
        rolls back clean; store.py's twin states the rest of the contract, the Transit census
        pin included (ADR 0217 slice 1b-ii)."""
        try:
            current = ApprovalRow.from_mapping(found)
            return await self._write_approval(conn, current, current=current)
        except RowSealError as exc:
            refused = exc
        tombstone = await held_approval_tombstone_async(self._row_sealer, found)
        if tombstone is None:
            raise refused
        return await self._reseal_tombstone(
            conn, str(found["id"]), *tombstone, seal_read=found["seal"]
        )

    async def _reseal_tombstone(
        self, conn: Any, approval_id: str, approver: str, decided_at: float, *, seal_read: object
    ) -> bool:
        """The one writer of :data:`_PG_APPROVAL_TOMBSTONE_RESEAL` (BACKLOG #3638); store.py's
        ``MessageStore._reseal_tombstone`` states the contract."""
        result = await conn.execute(
            _PG_APPROVAL_TOMBSTONE_RESEAL,
            await approval_tombstone_async(
                self._row_sealer, approval_id, approver=approver, decided_at=decided_at
            ),
            approval_id,
            seal_read,
        )
        return _rowcount(result) > 0

    # --- per-key AES-GCM invocation bound (ASVS 11.3.4) ----------------------

    async def _charge_bound_batch(self) -> None:
        """Top the AES-GCM invocation reserve up mid-burst — called after EVERY committed batch of a
        rotation / at-rest-migration loop (ASVS 11.3.4; the SQLite twin documents why).

        Runs on its own pooled connection, OUTSIDE the batch transaction: the batch is already committed,
        and an accounting write must never be rolled back with a retried batch."""
        await self.checkpoint_cipher_invocations()

    async def _ensure_store_salt(self, candidate: str) -> str:
        """Insert ``candidate`` as the store salt unless one exists, then return the salt that does.

        The ``gcm_bound.EnsureSalt`` primitive (ADR 0196 AC-2). ``ON CONFLICT DO NOTHING`` on the
        one-row key is atomic, so several processes opening one empty database at once all read back
        the single salt that won."""
        await self._execute(
            "INSERT INTO store_salt (id, salt, created_at) VALUES (1, $1, $2)"
            " ON CONFLICT (id) DO NOTHING",
            candidate,
            time.time(),
        )
        row = await self._fetchone("SELECT salt FROM store_salt WHERE id = 1")
        if row is None:  # the insert above ran, so only a concurrent delete reaches here
            raise RuntimeError("store_salt has no row after an insert-if-absent")
        return str(row["salt"])

    # --- keyed audit evidence (vault BACKLOG #3750 item 33) ----------------------------------

    async def newest_keyed_audit_row(
        self, action: str, *, actor: str, after_seq: int
    ) -> dict[str, Any] | None:
        """See the SQLite twin. Its reads share one borrow and one read-only REPEATABLE READ
        snapshot; the MAC runs after both are released."""
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation="repeatable_read", readonly=True),
        ):

            async def fetch(sql: str, params: tuple[object, ...]) -> Mapping[str, Any] | None:
                parts = sql.split("?")
                numbered = parts[0] + "".join(f"${i}{part}" for i, part in enumerate(parts[1:], 1))
                row: Mapping[str, Any] | None = await conn.fetchrow(numbered, *params)
                return row

            check = await read_newest_keyed_audit_row(
                fetch,
                action=action,
                actor=actor,
                after_seq=after_seq,
                active_key_id=audit_active_key_id(self._audit_mac_key, self._audit_mac_fn),
                mac_keys=self._audit_mac_keys,
                mac_fn=self._audit_mac_fn,
            )
        return await settle_newest_keyed_audit_row(check)

    # --- vault_transit AES-GCM bound attestation (BACKLOG #2337) -------------

    async def get_transit_bound_attestation(self) -> TransitBoundAttestation | None:
        """See the SQLite twin. The shared reader's ``?`` placeholders become ``$n`` here, and
        its reads share one borrow and one read-only REPEATABLE READ snapshot, as the SQLite twin's
        share one ``_read()``. Without the snapshot, an attest committed between the row read and
        the supersession read would make a valid attestation read as superseded."""
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation="repeatable_read", readonly=True),
        ):

            async def fetch(sql: str, params: tuple[object, ...]) -> Mapping[str, Any] | None:
                parts = sql.split("?")
                numbered = parts[0] + "".join(f"${i}{part}" for i, part in enumerate(parts[1:], 1))
                row: Mapping[str, Any] | None = await conn.fetchrow(numbered, *params)
                return row

            read = await read_transit_bound_attestation_rows(
                fetch, mac_keys=self._audit_mac_keys, mac_fn=self._audit_mac_fn
            )
        # The Transit MAC runs after the snapshot and the borrow are released.
        return await settle_transit_bound_attestation(read)

    async def record_transit_bound_attestation(
        self, *, key_name: str, reason: str, actor: str, now: float | None = None
    ) -> TransitBoundAttestation:
        """See the SQLite twin. The audit row and the upsert naming it share one transaction."""
        now = time.time() if now is None else now
        audit = transit_attested_audit(key_name=key_name, reason=reason, actor=actor)
        # `record=False` as `create_user` passes: a CLI write is not a pipeline borrow.
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            [appended] = await self._append_audits(conn, (audit,), now=now)
            await conn.execute(
                "INSERT INTO transit_bound_attestation (id, key_name, reason, actor, attested_at,"
                " audit_seq, audit_hash) VALUES (1, $1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO"
                " UPDATE SET key_name = EXCLUDED.key_name, reason = EXCLUDED.reason,"
                " actor = EXCLUDED.actor, attested_at = EXCLUDED.attested_at,"
                " audit_seq = EXCLUDED.audit_seq, audit_hash = EXCLUDED.audit_hash",
                key_name,
                reason,
                actor,
                now,
                appended.seq,
                appended.row_hash,
            )
        tee_audits((audit,), (appended,), ts=now)
        return TransitBoundAttestation(
            key_name=key_name,
            reason=reason,
            actor=actor,
            attested_at=now,
            audit_seq=appended.seq,
            audit_hash=appended.row_hash,
        )

    async def withdraw_transit_bound_attestation(
        self, *, actor: str, reason: str | None = None, now: float | None = None
    ) -> TransitBoundAttestation | None:
        """See the SQLite twin. ``DELETE ... RETURNING`` reads and removes the row in one statement,
        and the audit row commits in the same transaction."""
        now = time.time() if now is None else now
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            # The audit lock FIRST, the order `record_transit_bound_attestation` takes them in (its
            # append, then the row), so a concurrent attest and withdraw cannot deadlock. The
            # append below re-takes it, which a transaction-scoped advisory lock allows.
            await self._advisory_lock(conn, _LOCK_CLASS_AUDIT, _AUDIT_LOCK)
            row = await conn.fetchrow(
                "DELETE FROM transit_bound_attestation WHERE id = 1"
                f" RETURNING {TRANSIT_ATTESTATION_COLUMNS}"
            )
            if row is None:
                return None
            withdrawn = _transit_attestation_row(row)
            audits = (transit_withdrawn_audit(withdrawn, actor=actor, reason=reason),)
            appended = await self._append_audits(conn, audits, now=now)
        tee_audits(audits, appended, ts=now)
        return withdrawn

    async def add_cipher_invocations(self, key_id: str, count: int) -> int:
        """Atomically add ``count`` invocations to ``key_id``'s persisted total; return the new total (a
        NEGATIVE ``count`` refunds an unspent reserve at settlement). See the SQLite twin — one row per
        key_id, reserve-then-spend, aggregating every process on this one unified store (engine shards
        and `[cluster]` HA nodes alike).

        The CTE folds a pre-tag row, keyed on the bare ``key_id``, into the :func:`cipher_meta_key`
        row in the same statement (BACKLOG #3421). A concurrent fold waits on the DELETE's row lock
        and then finds no row, so the old count is added once."""
        row = await self._fetchone(
            "WITH legacy AS (DELETE FROM cipher_meta WHERE key_id = $4 RETURNING invocations)"
            " INSERT INTO cipher_meta (key_id, invocations, updated_at)"
            " VALUES ($1, $2::bigint + COALESCE((SELECT invocations FROM legacy), 0), $3)"
            " ON CONFLICT (key_id) DO UPDATE SET"
            " invocations = cipher_meta.invocations + EXCLUDED.invocations,"
            " updated_at = EXCLUDED.updated_at"
            " RETURNING invocations",
            cipher_meta_key(key_id),
            int(count),
            time.time(),
            key_id,
        )
        return int(row["invocations"]) if row is not None else int(count)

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
        """Atomically reserve one in-flight upload slot named ``reservation_id`` — see
        :meth:`messagefoundry.store.base.Store.reserve_upload_quota` for the contract, and the SQLite
        twin for the statement shape.

        A per-uploader advisory lock serializes the reserves of one uploader across every engine
        shard, so the sums each one reads already hold the previous holder's committed row: under
        READ COMMITTED a statement sees what committed before it began. The transaction pins READ
        COMMITTED, because a REPEATABLE READ server default would take the snapshot when the lock
        statement starts, before it waits, and two reserves would read the same sums. ``RETURNING`` (absent on a
        refusal) discriminates applied from refused.

        "Now" is the database server's clock, ``_PG_EPOCH_NOW`` (BACKLOG #3256;
        ``uploads.UploadQuotaError`` says why)."""
        if max_files < 1 or size_bytes > max_total_bytes:
            # Fail closed before touching the store: a headroom that cannot hold one slot.
            return False
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation="read_committed"),
        ):
            await self._advisory_lock(conn, _LOCK_CLASS_UPLOAD_QUOTA, f"upload_quota:{uploader_id}")
            await conn.execute(
                "DELETE FROM upload_reservation WHERE uploader_id = $1"
                f" AND since <= {_PG_EPOCH_NOW} - $2::double precision",
                uploader_id,
                float(max(0.0, stale_after)),
            )
            applied = await conn.fetchval(
                "INSERT INTO upload_reservation (reservation_id, uploader_id, size_bytes, since)"
                f" SELECT $1::text, $2::text, $3::bigint, {_PG_EPOCH_NOW}"
                " FROM (SELECT COUNT(*) AS n, COALESCE(SUM(size_bytes), 0) AS b"
                " FROM upload_reservation WHERE uploader_id = $2::text) AS held"
                " WHERE held.n + 1 <= $4::bigint AND held.b + $3::bigint <= $5::bigint"
                " RETURNING 1",
                reservation_id,
                uploader_id,
                int(size_bytes),
                int(max_files),
                int(max_total_bytes),
            )
        return applied is not None

    async def release_upload_quota(self, *, uploader_id: str, reservation_id: str) -> None:
        """See :meth:`messagefoundry.store.base.Store.release_upload_quota`."""
        await self._execute(
            "DELETE FROM upload_reservation WHERE reservation_id = $1 AND uploader_id = $2",
            reservation_id,
            uploader_id,
        )

    async def touch_upload_quota(self, reservation_id: str) -> None:
        """See :meth:`messagefoundry.store.base.Store.touch_upload_quota`. "Now" is the database
        server's clock, as the reserve stamps it (BACKLOG #3256)."""
        await self._execute(
            f"UPDATE upload_reservation SET since = GREATEST(since, {_PG_EPOCH_NOW})"
            " WHERE reservation_id = $1",
            reservation_id,
        )

    async def upload_quota_in_flight(self, uploader_id: str) -> tuple[int, int]:
        """See :meth:`messagefoundry.store.base.Store.upload_quota_in_flight`."""
        row = await self._fetchone(
            "SELECT COUNT(*) AS n, COALESCE(SUM(size_bytes), 0) AS b"
            " FROM upload_reservation WHERE uploader_id = $1",
            uploader_id,
        )
        return (int(row["n"]), int(row["b"])) if row else (0, 0)

    async def cipher_invocations(self, key_id: str) -> int:
        """``key_id``'s persisted cumulative invocation total (0 when the key has no row yet). Sums
        the tagged row and an unfolded pre-tag row (BACKLOG #3421)."""
        row = await self._fetchone(
            "SELECT COALESCE(SUM(invocations), 0) AS n FROM cipher_meta WHERE key_id IN ($1, $2)",
            cipher_meta_key(key_id),
            key_id,
        )
        return int(row["n"]) if row is not None else 0

    async def checkpoint_cipher_invocations(
        self, *, settle: bool = False, strict: bool = False
    ) -> int | None:
        """See :func:`messagefoundry.store.gcm_bound.checkpoint_invocations`."""
        return await checkpoint_invocations(
            self._cipher, self.add_cipher_invocations, settle=settle, strict=strict
        )

    async def audit_anchor(self) -> tuple[int, str]:
        """The audit log's external anchor: ``(seq, head_hash)`` of its newest row, or ``(0, "")``
        when it is empty. See the SQLite twin."""
        row = await self._fetchone("SELECT seq, row_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        if row is None:
            return 0, ""
        # Never 0 for a log that holds a row: 0 means "empty" to every caller.
        return max(int(row["seq"]), 1), (row["row_hash"] or "")

    async def has_prior_backup_history(self) -> bool:
        """See :meth:`AuditStore.has_prior_backup_history` — ≥1 ``dr_backup`` audit row (the #102 server-DB
        DR-seed restored-not-bootstrapped signal). Read-only existence check."""
        row = await self._fetchone("SELECT 1 FROM audit_log WHERE action = 'dr_backup' LIMIT 1")
        return row is not None

    async def verify_audit_chain(
        self,
        *,
        expected_anchor: tuple[int, str] | None = None,
        expected_prefix: tuple[int, str] | None = None,
        expected_rows: Sequence[tuple[int, str]] | None = None,
    ) -> AuditVerdict:
        """Recompute the audit hash-chain in order; returns ``(ok, message)``. Pass ``expected_anchor``
        from :meth:`audit_anchor` (held out-of-band) to also detect tail-truncation.

        Constant-time, full-walk (ASVS 11.2.4) — see the SQLite twin
        (:meth:`~messagefoundry.store.store.MessageStore.verify_audit_chain`) and
        :func:`~messagefoundry.store.store.verify_audit_rows`, which say which row compares are
        :func:`hmac.compare_digest` and which are Transit's own ``verify``. A break does not end
        the walk, and the first divergent row id is reported after it. Only when the walk found no
        break is the anchor head compared, with :func:`hmac.compare_digest` over
        :func:`~messagefoundry.store.store.audit_mac_bytes`."""
        # The walk is `verify_audit_rows`, shared by all three backends (BACKLOG #1904): each keyed row
        # is checked under the key of its OWN range, so a rotation no longer reads as tampering.
        return await cipher_bulk_call(
            self._audit_mac_fn,
            verify_audit_rows,
            await self._audit_rows(),
            mac_keys=self._audit_mac_keys,
            mac_fn=self._audit_mac_fn,
            capable=self._audit_keyed_capable(),
            expected_anchor=expected_anchor,
            expected_prefix=expected_prefix,
            expected_rows=expected_rows,
        )

    # --- auth: users / roles / sessions --------------------------------------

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
        check_password_generated(password_generated=password_generated, password_hash=password_hash)
        now = time.time() if now is None else now
        record = new_user_record(
            user_id=user_id,
            username=username,
            auth_provider=auth_provider,
            display_name=display_name,
            email=email,
            notify_email=birth_notify_email(email, adopt=adopt_notify_email, typed=notify_email),
            password_hash=password_hash,
            must_change_password=must_change_password,
            password_generated=password_generated,
            directory_object_id=directory_object_id,
            now=now,
        ).with_roles(role_ids, assigned_by=assigned_by, now=now)
        sealed = await seal_user_async(self._row_sealer, record)
        if not sealed.roles:
            # BACKLOG #2592: the whole row, sealed, in one INSERT.
            await self._execute_with_audits(
                _PG_USER_INSERT, user_insert_params(sealed), audits, now=now
            )
            return
        # BACKLOG #5968: the account, its role rows and its audits in ONE transaction, so no
        # account commits without the roles it was created with. A role deleted after the check
        # below fails the user_roles foreign key, which rolls the whole create back.
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            present = await conn.fetch("SELECT id FROM roles")
            refuse_unknown_birth_roles(sealed, [str(r["id"]) for r in present])
            await conn.execute(_PG_USER_INSERT, *user_insert_params(sealed))
            await self._insert_role_grants(conn, user_id, sealed.roles)
            appended = await self._append_audits(conn, audits, now=now)
        tee_audits(audits, appended, ts=now)

    async def get_user(self, user_id: str) -> UserRecord | None:
        d = await self._fetchone(f"{USER_READ_SQL} WHERE id=$1", user_id)
        return UserRecord.from_mapping(dict(d)) if d else None

    async def get_user_role_grants(self, user_id: str) -> list[RoleGrant]:
        """The account's role rows, whole, as its user seal covers them (BACKLOG #2592)."""
        rows = await self._fetchall(
            "SELECT role_id, assigned_at, assigned_by FROM user_roles WHERE user_id=$1", user_id
        )
        return [RoleGrant.from_mapping(dict(r)) for r in rows]

    async def _read_user_record(
        self, conn: Any, user_id: str, *, lock: bool = True
    ) -> UserAuthzRecord | None:
        """The account's whole authorization record, read inside ``conn``'s transaction with the
        account row locked, so the compare on the seal is a second guard and not the only one
        (BACKLOG #2592). ``lock=False`` reads it unlocked, for a check that writes nothing."""
        if lock:
            row = await conn.fetchrow("SELECT * FROM users WHERE id=$1 FOR UPDATE", user_id)
        else:
            row = await conn.fetchrow("SELECT * FROM users WHERE id=$1", user_id)
        if row is None:
            return None
        grants = await conn.fetch(
            "SELECT role_id, assigned_at, assigned_by FROM user_roles WHERE user_id=$1", user_id
        )
        return UserAuthzRecord.of(
            UserRow.from_mapping(dict(row)), [RoleGrant.from_mapping(dict(g)) for g in grants]
        )

    async def _write_user(
        self, conn: Any, user_id: str, change: UserChange
    ) -> UserAuthzRecord | None:
        """The one writer of a user's sealed record (BACKLOG #2592); store.py's
        ``MessageStore._write_user`` states the contract. Call it inside ``conn``'s transaction."""
        current = await self._read_user_record(conn, user_id)
        if current is None:
            return None
        await require_user_seal_for_write(self._row_sealer, current)
        changed = change(current)
        if changed is None:
            return None
        if changed.roles != current.roles:
            roles = await conn.fetch("SELECT id FROM roles")
            changed = existing_roles_only(current, changed, [str(r["id"]) for r in roles])
        updated = await seal_user_async(self._row_sealer, changed)
        status = await conn.execute(_PG_USER_RESEAL, *user_reseal_params(updated, current))
        if _rowcount(status) != 1:
            return None
        if updated.roles != current.roles:
            await conn.execute("DELETE FROM user_roles WHERE user_id=$1", current.row.id)
            await self._insert_role_grants(conn, current.row.id, updated.roles)
        return updated

    async def _insert_role_grants(
        self, conn: Any, user_id: str, grants: Iterable[RoleGrant]
    ) -> None:
        """Write ``grants`` as the account's ``user_roles`` rows, inside ``conn``'s transaction."""
        for grant in grants:
            await conn.execute(
                _PG_USER_ROLE_INSERT, user_id, grant.role_id, grant.assigned_at, grant.assigned_by
            )

    async def _write_user_txn(self, user_id: str, change: UserChange) -> UserAuthzRecord | None:
        """:meth:`_write_user` in a transaction of its own."""
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            return await self._write_user(conn, user_id, change)

    async def _account_passkeys(self, conn: Any, user_id: str) -> list[WebAuthnCredential]:
        rows = await conn.fetch("SELECT * FROM webauthn_credentials WHERE user_id=$1", user_id)
        return [WebAuthnCredential.from_mapping(dict(r)) for r in rows]

    async def _write_passkeys(
        self, conn: Any, user_id: str, statement: str, *params: object, removes_all: bool = False
    ) -> int:
        """Run one passkey write and re-seal the account over its new passkey digest, inside
        ``conn``'s transaction (BACKLOG #2592); store.py's ``MessageStore._write_passkeys`` states
        the contract."""
        current = await self._read_user_record(conn, user_id)
        if current is not None:
            await require_user_seal_for_write(self._row_sealer, current)
            if (
                self._row_sealer is not None
                and not removes_all
                and not passkey_set_matches(
                    await self._account_passkeys(conn, user_id), current.row.cred_digest
                )
            ):
                raise RowSealError(USER_KIND)
        count = _rowcount(await conn.execute(statement, *params))
        if current is not None:
            digest = passkey_digest(await self._account_passkeys(conn, user_id))
            await self._write_user(conn, user_id, lambda r: r.changed(cred_digest=digest))
        return count

    async def _bump_session_epoch(
        self, conn: Any, user_id: str, outcome: RevokeSealOutcome
    ) -> EpochRaise | None:
        """Raise the account's session epoch through the write helper, inside ``conn``'s
        transaction (BACKLOG #2592), and report the raise (BACKLOG #4975); store.py's
        ``MessageStore._bump_session_epoch`` says why a seal refusal does not stop the revoke that
        called this, and reports no raise, and the residual that leaves for an account read as
        Holds later."""
        return await raise_account_epoch(
            lambda bump: self._write_user(conn, user_id, bump),
            outcome,
            user_id,
            lambda: self._lock_account_row(conn, user_id),
        )

    async def _lock_account_row(self, conn: Any, user_id: str) -> None:
        """Lock the account row as :meth:`_write_user`'s read does, calling no Transit: a revoke a
        Transit Outage tripped still holds every account row before its session sweep, the lock
        order :meth:`revoke_all_sessions` relies on (decision d20261109T200352805-599b24, item
        2)."""
        await conn.fetchval("SELECT 1 FROM users WHERE id=$1 FOR UPDATE", user_id)

    async def recheck_reseal_outcome(self) -> ResealOutcome:
        """store.py's ``MessageStore.recheck_reseal_outcome`` states the contract (vault
        BACKLOG #5635)."""
        if self._refused_by_pass is not None:
            self._reseal_outcome = classify_unrotated(
                self._row_sealer,
                await self._unrotated_seals(),
                pass_refused=self._refused_by_pass,
            )
        return self._reseal_outcome

    def reseal_outcome(self) -> ResealOutcome:
        """store.py's ``MessageStore.reseal_outcome`` states the contract (vault BACKLOG #5635)."""
        return self._reseal_outcome

    async def stray_directory_map_seals(self) -> list[tuple[object, str]]:
        """store.py's ``MessageStore.stray_directory_map_seals`` states the contract (vault
        BACKLOG #5635)."""
        rows = await self._fetchall("SELECT name, seal FROM authority_set_seal WHERE seal <> ''")
        return [(r["name"], str(r["seal"])) for r in rows if r["name"] not in AD_MAPS]

    async def _unrotated_seals(self) -> list[tuple[str, object]]:
        """store.py's ``MessageStore._unrotated_seals`` states the contract (vault BACKLOG #5635)."""
        sealer = self._row_sealer
        if sealer is None:
            return []
        active = f"{SEAL_PREFIX}{sealer.key_id}:%"
        seals: list[tuple[str, object]] = []
        for table, sql in unrotated_seal_queries("$1"):
            rows = await self._fetchall(sql, active)
            seals.extend((table, r["seal"]) for r in rows)
        return seals

    async def reseal_user_records(self) -> tuple[int, int]:
        """Re-seal every user record under the active key, for ``rotate-key`` (BACKLOG #2592);
        store.py's ``MessageStore.reseal_user_records`` states the contract."""
        sealer = self._row_sealer
        if sealer is None:
            return 0, 0
        cipher = self._cipher
        if not isinstance(cipher, AesGcmCipher):  # no in-process keys: a Transit sealer, if any
            return 0, 0
        change = rotation_reseal(
            sealer,
            cipher.active_marker_prefix,
            lambda stored, aad: self._reencrypt_value(cipher, stored, aad),
        )
        # Only records the pass has work on; store.py's reseal_user_records says why, and why the
        # prefixes are compared byte-exact rather than with LIKE, which reads `_` as a wildcard
        # (BACKLOG #5738).
        seal_prefix = f"{SEAL_PREFIX}{sealer.key_id}:"
        marker = cipher.active_marker_prefix
        rows = await self._fetchall(
            "SELECT id FROM users WHERE authz_seal <> '' AND (left(authz_seal, $1) <> $2"
            " OR (totp_secret IS NOT NULL AND totp_secret <> '' AND left(totp_secret, $3) <> $4))"
            " ORDER BY id",
            len(seal_prefix),
            seal_prefix,
            len(marker),
            marker,
        )
        resealed = refused = 0
        for row in rows:
            try:
                written = await self._write_user_txn(str(row["id"]), change)
            except RowSealError:
                refused += 1
                continue
            if written is not None:
                resealed += 1
            # Each re-encrypted TOTP secret is an AES-GCM invocation under the active key
            # (ASVS 11.3.4), charged after each record, so an interrupted pass leaves at most the
            # one record in flight to the reserve-ahead (BACKLOG #5738). Charged when the write
            # was not made too: a compare-and-set that lost had already spent the re-encrypt.
            await self._charge_bound_batch()
        return resealed, refused

    async def count_unsealed_users(self) -> int:
        """How many accounts carry no integrity seal (BACKLOG #2592)."""
        row = await self._fetchone("SELECT COUNT(*) AS n FROM users WHERE authz_seal = ''")
        return int(row["n"]) if row else 0

    async def get_user_by_username(self, username: str) -> UserRecord | None:
        d = await self._fetchone(f"{USER_READ_SQL} WHERE username=$1", username)
        return UserRecord.from_mapping(dict(d)) if d else None

    async def get_user_by_directory_object_id(self, object_id: str) -> UserRecord | None:
        # BACKLOG #1471. The AD login's identification read, keyed on the directory's immutable id
        # rather than the recyclable sAMAccountName. A lookup, not a scan: it is on the sign-in path.
        d = await self._fetchone(f"{USER_READ_SQL} WHERE directory_object_id=$1", object_id)
        return UserRecord.from_mapping(dict(d)) if d else None

    async def set_user_username(
        self,
        user_id: str,
        username: str,
        *,
        expected_username: str,
        now: float | None = None,
        audits: Sequence[AuditAppend],
    ) -> bool:
        # BACKLOG #1532. Cache refresh for a directory-reported rename -- see AuthStore.
        # BACKLOG #2290: `username=$4` on the old name makes it a compare-and-set; AuthStore says
        # why a second refresh of the same row then writes nothing. Everything below is about the
        # OTHER race, two rows wanting one name, which the compare does not touch.
        # The NOT EXISTS clause makes a SEQUENTIALLY taken name a no-op rather than the
        # UniqueViolationError that UNIQUE(username) would raise on a background pass.
        #
        # IT NARROWS THE WINDOW; IT DOES NOT CLOSE IT, AND THE WINDOW IS WIDE. An earlier version of
        # this comment said "one statement, so the guard and the write are evaluated together and a
        # concurrent claim cannot slip between them". That is false, and this is the one place the
        # measurement lives -- the sibling backends and `base.py` cite it rather than restate it.
        #
        # MECHANISM: under READ COMMITTED a single statement is atomic with respect to COMMITTED
        # data, which is NOT atomic against a concurrent UNCOMMITTED claim. The subquery evaluates
        # against the snapshot at its own statement start, so it cannot see a row another connection
        # has written but not committed: the guard passes, the write then blocks on the unique index,
        # and it raises the moment the other side commits.
        #
        # MEASURED on live PostgreSQL 16, 200 concurrent pairs / 400 calls, in the AUTOCOMMIT shape
        # this method actually uses (pool acquire, no explicit transaction):
        #     200  UPDATE 1              one side of each pair wins
        #     119  UniqueViolationError  the LOSING side raises -- about 60% of contended pairs
        #      81  UPDATE 0              the losing side's guard held
        # Both outcomes on one run is the signature of a race, not of a deterministic bug. The
        # sequential property the guard exists for DID hold throughout: exactly one UPDATE 1 per
        # pair, so it never lost a row and never double-renamed.
        #
        # THE GAP, STATED SO NOBODY OVERSTATES THIS: the run replicated this STATEMENT's shape on an
        # asyncpg pool; it did not drive `set_user_username` itself. The wrapper adds a `time.time()`
        # default and nothing else to the race, so it transfers -- but that step is inference.
        # Everything above is PostgreSQL 16 at its DEFAULT isolation, and READ COMMITTED is the
        # mechanism, so a deployment running a different default may behave differently again.
        # (The measurement predates BACKLOG #2592, which made this an explicit transaction, and
        # BACKLOG #5737 item 1, which pins that transaction to READ COMMITTED whatever the default;
        # the shape measured is the guard and write statements, now inside that transaction.)
        #
        # The residual is absorbed at the call site (`_refresh_cached_username`), by MRO name, the
        # way the ADR 0068 section 4 duplicate-label race and the BACKLOG #1256 federated-subject
        # bind already are. At 60% per contended pair that absorb is load-bearing, not defensive.
        # Do not restore the stronger claim here.
        #
        # BACKLOG #2592: the guard is now a read in the same transaction, then the sealed write
        # under the account's row lock. It still only narrows the window, as above, and the
        # unique index is still what refuses the loser.
        #
        # BACKLOG #3018 step 7: ``audits`` are appended only when the write landed, inside its
        # transaction, so a failed append rolls the rename back (AuthStore says why). The append
        # takes the audit advisory lock while the write holds the account's row lock, the order
        # ``_execute_with_audits`` uses.
        now = time.time() if now is None else now
        lost: UsernameAuditAppendError | None = None
        try:
            async with (
                self._timed_acquire(record=False) as conn,
                conn.transaction(isolation=_AUDIT_ISOLATION),
            ):
                taken = await conn.fetchrow(
                    "SELECT 1 FROM users WHERE username=$1 AND id<>$2", username, user_id
                )
                if taken is not None:
                    return False
                written = await self._write_user(
                    conn,
                    user_id,
                    lambda r: (
                        r.changed(username=username, updated_at=float(now))
                        if r.row.username == expected_username
                        else None
                    ),
                )
                if written is None:
                    return False
                try:
                    appended = await append_rename_audits(
                        lambda: self._append_audits(conn, audits, now=now)
                    )
                except UsernameAuditAppendError as exc:
                    lost = exc
                    raise
        except Exception as exc:
            # After a failed append, a failure in the rollback or the release after it replaces the
            # append's error. No COMMIT was sent, so the rename did not commit, and the caller is
            # owed the append's error: read as a plain store fault, it would end a reconciler pass.
            # Recorded at the append, never read off the exception chain, so it holds however many
            # errors follow it.
            if lost is None or exc is lost:
                raise
            log.warning(
                "postgres: after a failed rename audit append, the rollback or the release failed "
                "too (%s)",
                type(exc).__name__,
            )
        if lost is not None:
            raise lost
        tee_audits(audits, appended, ts=now)
        return True

    async def get_user_by_federated_subject(self, issuer: str, subject: str) -> UserRecord | None:
        # BACKLOG #1256. Both columns, never `subject` alone -- a subject is unique only within its
        # issuer, so a subject-only match would refuse two unrelated people sharing an opaque
        # identifier at different IdPs.
        d = await self._fetchone(
            f"{USER_READ_SQL} WHERE oidc_issuer=$1 AND oidc_subject=$2", issuer, subject
        )
        return UserRecord.from_mapping(dict(d)) if d else None

    async def list_users(self) -> list[UserRecord]:
        rows = await self._fetchall(f"{USER_READ_SQL} ORDER BY username")
        return listed_users(dict(r) for r in rows)

    async def count_users(self) -> int:
        return await self._count("users")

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
    ) -> bool:
        now = time.time() if now is None else now
        conditional = conditional_way_past(require_way_past)
        totp_counts = (
            await judge_totp(self.open_totp_secret, require_way_past, await self.get_user(user_id))
            if conditional
            else None
        )
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            # The passkeys the condition reads are read in the write's own transaction, after the
            # account row is locked, so a concurrent removal waits for this write; and only where
            # the locked row's TOTP does not already count (way_past_passkeys).
            passkeys: list[WebAuthnCredential] = []
            if conditional:
                passkeys = await way_past_passkeys(
                    await self._read_user_record(conn, user_id),
                    lambda: self._account_passkeys(conn, user_id),
                    totp_counts=totp_counts,
                )
            change = password_change(
                password_hash=password_hash,
                password_generated=password_generated,
                must_change_password=must_change_password,
                require_way_past=conditional,
                now=now,
                passkeys=passkeys,
                sealed=self._row_sealer is not None,
                totp_counts=totp_counts,
                passkey_counts=passkey_counts,
            )
            return await self._write_user(conn, user_id, change) is not None

    async def set_password_hash(
        self, user_id: str, *, password_hash: str, now: float | None = None
    ) -> None:
        now = time.time() if now is None else now
        await self._write_user_txn(
            user_id, lambda r: r.changed(password_hash=password_hash, updated_at=float(now))
        )

    # --- MFA: native TOTP second factor (local accounts, WP-14) --------------

    async def set_totp_secret(
        self, user_id: str, *, secret: str, now: float | None = None
    ) -> str | None:
        """See :meth:`MessageStore.set_totp_secret`: conditional on TOTP being off (#3025)."""
        now = time.time() if now is None else now
        sealed = await self._aenc(secret, aad=cell_aad("users", "totp_secret", user_id))
        written = await self._write_user_txn(user_id, totp_stage(sealed, now))
        return None if written is None else sealed

    async def get_totp_secret(self, user_id: str) -> str | None:
        """See :meth:`MessageStore.get_totp_secret`: opened off the event loop (BACKLOG #3929)."""
        d = await self._fetchone("SELECT totp_secret FROM users WHERE id=$1", user_id)
        return await asyncio.to_thread(
            self.open_totp_secret, user_id, d["totp_secret"] if d else None
        )

    def open_totp_secret(self, user_id: str, cell: str | None) -> str | None:
        """See :meth:`MessageStore.open_totp_secret` (BACKLOG #3510)."""
        return self._dec(cell, aad=cell_aad("users", "totp_secret", user_id))

    async def enable_totp(
        self,
        user_id: str,
        *,
        recovery_code_hashes: list[str],
        expected_secret_cell: str | None,
        now: float | None = None,
    ) -> bool:
        now = time.time() if now is None else now
        # Conditional, and the result says whether it wrote: see ``totp_enable`` (#2224, #3025).
        change = totp_enable(recovery_code_hashes, now, expected_secret_cell=expected_secret_cell)
        return await self._write_user_txn(user_id, change) is not None

    # --- ADR 0207: the directory account's enrolment code (Store protocol states the contract) ---
    # One conditional sealed write each, through ``_write_user`` in a transaction of its own, with
    # the account row locked; store.py's change builders hold every condition.

    async def issue_enrolment_code(
        self,
        user_id: str,
        *,
        code_digest: str,
        expires_at: float,
        issuer_id: str | None,
        now: float | None = None,
    ) -> EnrolmentCodeOutcome | None:
        now = time.time() if now is None else now
        change = enrolment_code_issue(
            code_digest=code_digest, expires_at=expires_at, issuer_id=issuer_id, now=now
        )
        return change.outcome(await self._write_user_txn(user_id, change))

    async def revoke_enrolment_code(self, user_id: str, *, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return await self._write_user_txn(user_id, enrolment_code_revoke(now)) is not None

    async def spend_enrolment_code(
        self, user_id: str, *, code_digest: str, now: float | None = None
    ) -> EnrolmentCodeOutcome | None:
        now = time.time() if now is None else now
        change = enrolment_code_spend(code_digest=code_digest, now=now)
        return change.outcome(await self._write_user_txn(user_id, change))

    async def enable_totp_spending_enrolment_code(
        self,
        user_id: str,
        *,
        recovery_code_hashes: list[str],
        expected_secret_cell: str | None,
        code_digest: str,
        now: float | None = None,
    ) -> EnrolmentCodeOutcome | None:
        now = time.time() if now is None else now
        change = totp_enable_spending_code(
            recovery_code_hashes,
            now,
            expected_secret_cell=expected_secret_cell,
            code_digest=code_digest,
        )
        return change.outcome(await self._write_user_txn(user_id, change))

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
    ) -> int | None:
        """See the SQLite twin (ADR 0171 Amendment B). The swap, the session sweep and the audit row
        share one transaction. This leg is CI-only, so a divergence from the SQLite and SQL Server
        bodies surfaces first in CI. The compare-and-set is ``totp_replace``'s, null-safe."""
        now = time.time() if now is None else now
        change = totp_replace(
            sealed_secret=await self._aenc(secret, aad=cell_aad("users", "totp_secret", user_id)),
            recovery_code_hashes=recovery_code_hashes,
            step=step,
            expected_enrolled_at=expected_enrolled_at,
            expected_secret_cell=expected_secret_cell,
            now=now,
        )
        # `record=False` as `create_user` passes: a CLI write is not a pipeline borrow.
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            if await self._write_user(conn, user_id, change) is None:
                return None  # nothing written, so nothing is revoked or audited
            revoked = await conn.execute(_PG_REVOKE_USER_SESSIONS_SQL, now, user_id)
            appended = await self._append_audits(conn, (audit,), now=now)
        tee_audits((audit,), appended, ts=now)
        return _rowcount(revoked)

    async def disable_totp(
        self,
        user_id: str,
        *,
        now: float | None = None,
        require_way_past: TotpUsable | None = None,
        passkey_counts: PasskeyCounts | None = None,
    ) -> bool:
        now = time.time() if now is None else now
        conditional = conditional_way_past(require_way_past)
        totp_counts = (
            await judge_totp(self.open_totp_secret, require_way_past, await self.get_user(user_id))
            if conditional
            else None
        )
        # ``last_totp_step`` too: see ``totp_disable`` (ADR 0197 Amendment A).
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            passkeys: list[WebAuthnCredential] = []
            if conditional:
                # The account row first, locked, so a concurrent passkey removal waits for this.
                # The TOTP is what goes, so the set is read wherever that TOTP counts, and one
                # that cannot be read is empty (way_past_passkeys).
                passkeys = await way_past_passkeys(
                    await self._read_user_record(conn, user_id),
                    lambda: self._account_passkeys(conn, user_id),
                    totp_counts=totp_counts,
                    drop_totp=True,
                )
            change = totp_removal(
                now,
                require_way_past=conditional,
                passkeys=passkeys,
                sealed=self._row_sealer is not None,
                totp_counts=totp_counts,
                passkey_counts=passkey_counts,
            )
            return await self._write_user(conn, user_id, change) is not None

    async def get_recovery_code_hashes(self, user_id: str) -> list[str]:
        d = await self._fetchone("SELECT totp_recovery_codes FROM users WHERE id=$1", user_id)
        return parse_recovery_code_hashes(d["totp_recovery_codes"] if d else None, user_id)

    async def consume_recovery_code_hash(
        self, user_id: str, code_hash: str, *, now: float | None = None
    ) -> bool:
        """Atomically remove one recovery-code hash; ``True`` iff present. The write helper's locked
        read and its write run in one transaction, so concurrent verifications (even cross-node)
        can't double-spend a single-use recovery code (WP-14)."""
        now = time.time() if now is None else now
        written = await self._write_user_txn(user_id, recovery_code_spend(code_hash, now))
        return written is not None

    async def consume_totp_step(self, user_id: str, step: int) -> bool:
        """Atomically record ``step`` as the user's highest consumed TOTP time-step; ``True`` iff newly
        consumed (strictly greater than any prior step). A code replayed inside its ±1-step verify
        window resolves to a non-greater step and returns ``False`` — single-use per ASVS 6.5.1. The
        write helper's locked read and its write run in one transaction (no cross-node
        double-spend)."""
        return await self._write_user_txn(user_id, totp_step_spend(step)) is not None

    async def set_user_disabled(
        self, user_id: str, *, disabled: bool, now: float | None = None
    ) -> None:
        now = time.time() if now is None else now
        await self._write_user_txn(
            user_id, lambda r: user_disabled_change(r, disabled=disabled, now=now)
        )

    async def update_user_profile(
        self,
        user_id: str,
        *,
        display_name: str | None,
        email: str | None,
        now: float | None = None,
        audits: Sequence[AuditAppend],
    ) -> None:
        """Write the account's profile fields. **This is the directory-sync write** — ``_upsert_ad_user``
        calls it on an AD/OIDC login whose profile changed — so it deliberately does NOT name
        ``notify_email`` (BACKLOG #1139). Adding that column to this SET list would hand the directory the notification target
        back and restore the defect the split removes. ``audits``: see
        ``AuthStore.update_user_profile``."""
        now = time.time() if now is None else now
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            await self._write_user(
                conn,
                user_id,
                lambda r: r.changed(display_name=display_name, email=email, updated_at=float(now)),
            )
            appended = await self._append_audits(conn, audits, now=now)
        tee_audits(audits, appended, ts=now)

    async def set_user_notify_email(
        self, user_id: str, *, email: str, now: float | None = None
    ) -> None:
        """Repoint the account's engine-owned notification address (BACKLOG #1139).

        The parameter is ``str``, so a clear is unrepresentable; :func:`require_notify_email` rejects
        the whitespace-only string that would mean the same thing. That refusal is the durability rule.
        """
        cleaned = require_notify_email(email)
        now = time.time() if now is None else now
        await self._write_user_txn(
            user_id, lambda r: r.changed(notify_email=cleaned, updated_at=float(now))
        )

    # --- WebAuthn credentials (WP-14b, ADR 0068) ------------------------------

    async def add_webauthn_credential(
        self, cred: WebAuthnCredential, *, for_session: str | None = None
    ) -> bool:
        """Persist one enrolled passkey. Public keys are plaintext by design (COSE verification
        material, not a secret — excluded from the store cipher). asyncpg raises
        UniqueViolationError for a duplicate ``(user_id, label)`` or a credential id already held,
        and ForeignKeyViolationError for an account that does not exist; the caller tells them
        apart by re-reading, as ``AuthService.finish_webauthn_registration`` says (ADR 0068 §4,
        BACKLOG #2733). The account is re-sealed over its new passkey digest in the same
        transaction (BACKLOG #2592). See :meth:`AuthStore.add_webauthn_credential` for
        ``for_session``: the account row is taken ``FOR UPDATE`` before the check, as every
        factor write here takes it, so a factor bound elsewhere either committed before the check
        reads it or waits until this transaction ends. The session row is taken ``FOR UPDATE``
        after it, in the users-then-sessions order ``revoke_user_sessions`` keeps, so a revoke of
        that session cannot land between the check and the commit either."""
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            if for_session is not None:
                record = await self._read_user_record(conn, cred.user_id)  # FOR UPDATE
                session = await conn.fetchrow(
                    "SELECT * FROM sessions WHERE token_hash=$1 FOR UPDATE", for_session
                )
                # No account: the insert below meets the foreign key (BACKLOG #1807).
                if record is not None and await session_owes_unproven_factor_async(
                    self._row_sealer,
                    None if session is None else SessionRecord.from_mapping(dict(session)),
                    record,
                    await self._account_passkeys(conn, cred.user_id),
                    global_epoch=await self._global_session_epoch(conn),
                ):
                    return False
            await self._write_passkeys(
                conn, cred.user_id, _PG_WEBAUTHN_INSERT, *webauthn_insert_params(cred)
            )
        return True

    async def list_webauthn_credentials(self, user_id: str) -> list[WebAuthnCredential]:
        """All of a user's enrolled passkeys, oldest first."""
        rows = await self._fetchall(
            "SELECT * FROM webauthn_credentials WHERE user_id=$1 ORDER BY created_at, label",
            user_id,
        )
        return [WebAuthnCredential.from_mapping(dict(r)) for r in rows]

    async def get_webauthn_credential(self, credential_id_hash: str) -> WebAuthnCredential | None:
        """One credential by its id-hash PK, or None."""
        d = await self._fetchone(
            "SELECT * FROM webauthn_credentials WHERE credential_id_hash=$1", credential_id_hash
        )
        return WebAuthnCredential.from_mapping(dict(d)) if d else None

    async def has_webauthn_credentials(self, user_id: str) -> bool:
        """True when the user has at least one enrolled passkey (the second-factor predicate)."""
        d = await self._fetchone(_PG_WEBAUTHN_ANY_FOR_USER, user_id)
        return d is not None

    async def any_webauthn_credentials(self) -> bool:
        """True when ANY passkey is enrolled — the L5b extra-less-install startup advisory's
        cheap probe (ADR 0068 decision 5)."""
        row = await self._fetchone("SELECT 1 AS present FROM webauthn_credentials LIMIT 1")
        return row is not None

    async def delete_webauthn_credential(
        self,
        user_id: str,
        credential_id_hash: str,
        *,
        require_way_past: TotpUsable | None = None,
        passkey_counts: PasskeyCounts | None = None,
    ) -> bool:
        """Delete one credential; True iff a row was removed (rowcount-guarded — the ``user_id``
        predicate keeps the action self-scoped even if a foreign id-hash is submitted). The
        account is re-sealed over its new passkey digest in the same transaction (BACKLOG #2592)."""
        conditional = conditional_way_past(require_way_past)
        totp_counts = (
            await judge_totp(self.open_totp_secret, require_way_past, await self.get_user(user_id))
            if conditional
            else None
        )
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            if conditional:
                # ADR 0197 Amendment A: the account row locked first, so two removals serialize.
                current = await self._read_user_record(conn, user_id)
                if current is None or not removal_keeps_way_past(
                    current,
                    await way_past_passkeys(
                        current,
                        lambda: self._account_passkeys(conn, user_id),
                        totp_counts=totp_counts,
                    ),
                    sealed=self._row_sealer is not None,
                    drop_passkey=credential_id_hash,
                    totp_counts=totp_counts,
                    passkey_counts=passkey_counts,
                ):
                    return False
            count = await self._write_passkeys(
                conn,
                user_id,
                "DELETE FROM webauthn_credentials WHERE user_id=$1 AND credential_id_hash=$2",
                user_id,
                credential_id_hash,
            )
        return count > 0

    async def rehash_webauthn_credential(self, user_id: str, old_hash: str, new_hash: str) -> bool:
        """Move one passkey to a new ``credential_id_hash`` (BACKLOG #3423); store.py's
        ``MessageStore.rehash_webauthn_credential`` states the contract."""
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            count = await self._write_passkeys(
                conn, user_id, _PG_WEBAUTHN_REHASH, new_hash, user_id, old_hash
            )
        return count > 0

    async def delete_all_webauthn_credentials(self, user_id: str) -> int:
        """Remove every credential for a user (``admin_reset_mfa``); returns the count removed.
        The account is re-sealed over its empty passkey digest in the same transaction."""
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            return await self._write_passkeys(
                conn,
                user_id,
                "DELETE FROM webauthn_credentials WHERE user_id=$1",
                user_id,
                removes_all=True,
            )

    async def update_webauthn_sign_count(
        self, credential_id_hash: str, *, expected: int, new: int, used_at: float
    ) -> SignCountAnswer:
        """Strict compare-and-set of the authenticator sign counter (the ``consume_totp_step``
        precedent), answering :data:`~messagefoundry.store.store.SignCountAnswer`. The answer is
        read from the ``SELECT ... FOR UPDATE`` that locks the row, in the same transaction as the
        guarded ``UPDATE`` (no cross-node double-spend), so no delete can land between a miss and
        the answer (BACKLOG #3774). Either miss is a clone signal (ADR 0068 decision 4)."""
        async with self._timed_acquire() as conn, conn.transaction():
            row = await conn.fetchrow(
                "SELECT sign_count FROM webauthn_credentials WHERE credential_id_hash=$1"
                " FOR UPDATE",
                credential_id_hash,
            )
            if row is None:
                return "gone"
            if row["sign_count"] != expected:
                return "mismatch"  # a concurrent assertion moved the counter, or a cloned key
            await conn.execute(
                "UPDATE webauthn_credentials SET sign_count=$1, last_used_at=$2"
                " WHERE credential_id_hash=$3",
                new,
                used_at,
                credential_id_hash,
            )
            return "moved"

    async def list_known_login_addresses(self, user_id: str, *, since: float) -> list[str]:
        """See :meth:`messagefoundry.store.base.AuthStore.list_known_login_addresses`."""
        rows = await self._fetchall(
            "SELECT address FROM known_login_addresses WHERE user_id=$1 AND last_seen>=$2",
            user_id,
            since,
        )
        return [str(r["address"]) for r in rows]

    async def remember_login_address(self, user_id: str, address: str, *, now: float) -> None:
        """See :meth:`messagefoundry.store.base.AuthStore.remember_login_address`. The account row
        is held first, as :func:`_share_account_row_pg` says."""
        async with self._timed_acquire() as conn, conn.transaction(isolation="read_committed"):
            await _share_account_row_pg(conn, user_id)
            await conn.execute(
                "INSERT INTO known_login_addresses (user_id, address, first_seen, last_seen)"
                " VALUES ($1, $2, $3, $3)"
                " ON CONFLICT (user_id, address) DO UPDATE"
                " SET last_seen=GREATEST(known_login_addresses.last_seen, EXCLUDED.last_seen)",
                user_id,
                address,
                now,
            )

    async def forget_login_addresses(self, user_id: str, *, before: float) -> None:
        """See :meth:`messagefoundry.store.base.AuthStore.forget_login_addresses`."""
        await self._execute(
            "DELETE FROM known_login_addresses WHERE user_id=$1 AND last_seen<$2 AND address<>$3",
            user_id,
            before,
            LOGIN_ADDRESS_RESET_MARKER,
        )

    async def reset_login_addresses(self, user_id: str) -> None:
        """See :meth:`messagefoundry.store.base.AuthStore.reset_login_addresses`. The account row
        is held first, as :func:`_share_account_row_pg` says."""
        async with self._timed_acquire() as conn, conn.transaction(isolation="read_committed"):
            await _share_account_row_pg(conn, user_id)
            await conn.execute("DELETE FROM known_login_addresses WHERE user_id=$1", user_id)
            # DO NOTHING: a concurrent reset of the account may have committed its marker after
            # this DELETE's snapshot, and the record is then already what this one writes.
            await conn.execute(
                "INSERT INTO known_login_addresses (user_id, address, first_seen, last_seen)"
                " VALUES ($1, $2, 0, 0) ON CONFLICT (user_id, address) DO NOTHING",
                user_id,
                LOGIN_ADDRESS_RESET_MARKER,
            )

    async def delete_user(self, user_id: str) -> None:
        # READ COMMITTED: the delete waits on the reserve's lock, and a REPEATABLE READ default
        # would keep a snapshot from before that wait (BACKLOG #5671, the #5674 class).
        async with self._timed_acquire() as conn, conn.transaction(isolation="read_committed"):
            await self._delete_user_rows(conn, user_id)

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
        """The last-administrator guard and its write in one transaction (vault BACKLOG #2779); see
        ``AuthStore``. The advisory lock comes first, so at the default READ COMMITTED the read after
        it sees whatever an earlier holder committed before releasing it. ``audits`` are appended
        only when the change is applied, last, so the audit advisory lock is taken after the
        guard's lock and the account's row. The writers here that take the audit lock early, at
        least the connection flag, the approval repeat and the transit attestation withdraw, take
        neither after it (BACKLOG #2221)."""
        now = time.time() if now is None else now
        # Pinned, as delete_user is: _delete_user_rows waits on the reserve's lock (BACKLOG #5671).
        async with self._timed_acquire() as conn, conn.transaction(isolation="read_committed"):
            if change.takes_role(admin_role_id, role_ids):
                # Only a change that can empty the set queues on the lock.
                await self._advisory_lock(conn, _LOCK_CLASS_ADMIN_GUARD, _ADMIN_GUARD_LOCK)
                rows = await conn.fetch(
                    _PG_SQL_ADMIN_GUARD_HOLDERS,
                    user_id,
                    admin_role_id,
                )
                target, others = await admin_guard_counts(
                    [(str(r["id"]), bool(r["is_target"])) for r in rows],
                    self._row_sealer,
                    lambda holder: self._read_user_record(conn, holder, lock=False),
                    role_id=admin_role_id,
                )
                if target and not others:
                    return False  # nothing written; the commit releases the lock
            if change is AdminRemoval.DISABLE:
                await self._write_user(
                    conn, user_id, lambda r: user_disabled_change(r, disabled=True, now=now)
                )
            elif change is AdminRemoval.DELETE:
                await self._delete_user_rows(conn, user_id)
            elif change is AdminRemoval.SET_ROLES:
                await self._write_user(
                    conn,
                    user_id,
                    lambda r: r.with_roles(role_ids, assigned_by=assigned_by, now=now),
                )
            else:
                assert_never(change)
            appended = await self._append_audits(conn, audits, now=now)
        tee_audits(audits, appended, ts=now)
        return True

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
        """The first-administrator guard and its grant in one transaction (BACKLOG #3078); see
        ``AuthStore``. It queues on the last-administrator guard's advisory lock, so two grants, or
        a grant and a removal, never both read before either writes."""
        now = time.time() if now is None else now
        change = first_admin_grant(
            admin_role_id,
            expected_password_hash=expected_password_hash,
            expected_totp_secret_cell=expected_totp_secret_cell,
            assigned_by=assigned_by,
            now=now,
        )
        try:
            async with self._timed_acquire() as conn, conn.transaction():
                await self._advisory_lock(conn, _LOCK_CLASS_ADMIN_GUARD, _ADMIN_GUARD_LOCK)
                rows = await conn.fetch(
                    _PG_SQL_ADMIN_GUARD_HOLDERS,
                    user_id,
                    admin_role_id,
                )
                _, others = await admin_guard_counts(
                    [(str(r["id"]), bool(r["is_target"])) for r in rows],
                    self._row_sealer,
                    lambda holder: self._read_user_record(conn, holder, lock=False),
                    counts_as_admin,
                    role_id=admin_role_id,
                )
                if others:
                    return AdminGrant.ADMIN_EXISTS  # nothing written; the commit releases the lock
                if await self._write_user(conn, user_id, change) is None:
                    return AdminGrant.ACCOUNT_CHANGED
                # BACKLOG #3078 F2, as on SQLite. After the write, which holds the account row FOR
                # UPDATE as every passkey write does, so a passkey committed before it is seen here
                # and a later one waits for this commit. The raise rolls the role write back.
                if await conn.fetchval(_PG_WEBAUTHN_ANY_FOR_USER, user_id) is not None:
                    raise _GrantRolledBack
        except _GrantRolledBack:
            return AdminGrant.ACCOUNT_CHANGED
        return AdminGrant.GRANTED

    async def _delete_user_rows(self, conn: Any, user_id: str) -> None:
        """Delete the account and every row keyed to it, inside the caller's transaction."""
        # BACKLOG #2738: hold the account row first, as SQL Server's twin does (#2733). A bind, an
        # unbind and revoke_user_sessions lock this row FOR UPDATE and then the account's sessions,
        # so a delete that took the sessions first could deadlock against any of them. NO KEY
        # UPDATE still waits on their FOR UPDATE, but not on the FOR KEY SHARE a child row's
        # foreign-key insert takes. FOR UPDATE would deadlock with reset_login_addresses, which
        # deletes child rows and then inserts one. NO KEY UPDATE does block FOR SHARE, which at least
        # the sign-in address writes and the preset upsert take first (_share_account_row_pg,
        # BACKLOG #5671).
        await conn.execute("SELECT id FROM users WHERE id=$1 FOR NO KEY UPDATE", user_id)
        await conn.execute("DELETE FROM user_roles WHERE user_id=$1", user_id)
        await conn.execute("DELETE FROM sessions WHERE user_id=$1", user_id)
        await conn.execute("DELETE FROM webauthn_credentials WHERE user_id=$1", user_id)
        # vault BACKLOG #2145: the account's known sign-in addresses go with it.
        await conn.execute("DELETE FROM known_login_addresses WHERE user_id=$1", user_id)
        # BACKLOG #1233, verbatim with the SQLite and SQL Server bodies: presets are owner-scoped
        # by Identity.user_id (#1225) with no FK cascade, so without this the rows outlive the
        # account carrying PHI-shaped `criteria` (ADR 0136) that no owner can reach or purge.
        # This leg is CI-only, so a divergence between the three backends surfaces first in CI.
        await conn.execute("DELETE FROM search_presets WHERE owner_user_id=$1", user_id)
        # BACKLOG #5671 (S05-93): only this uploader's next reserve sweeps its stale rows, so a
        # removed account's rows would otherwise stay. A reserve checks no account, so an upload
        # already past authentication can still add one. The reserve's sweep also deletes several
        # of these rows, so take its per-uploader lock: two multi-row deletes must not cross. This
        # waits for that lock holding the account row, so no holder of the lock may wait on the
        # account row; the reserve and release take no account row.
        await self._advisory_lock(conn, _LOCK_CLASS_UPLOAD_QUOTA, f"upload_quota:{user_id}")
        await conn.execute("DELETE FROM upload_reservation WHERE uploader_id=$1", user_id)
        await conn.execute("DELETE FROM users WHERE id=$1", user_id)

    async def record_login_success(
        self,
        user_id: str,
        *,
        now: float | None = None,
        expected: tuple[object, ...] | None = None,
        audits: Sequence[AuditAppend],
    ) -> LoginSuccessAnswer:
        """See the SQLite twin (BACKLOG #5900): the compare with ``expected`` reads the row
        ``_write_user`` holds ``FOR UPDATE``, and ``audits`` share the reset's transaction. This leg
        is CI-only, so a divergence from the SQLite and SQL Server bodies surfaces first in CI."""
        now = time.time() if now is None else now
        write = FullAuthenticationWrite(now, expected)
        appended: list[AppendedAuditRow] = []
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            written = await self._write_user(conn, user_id, write)
            if written is not None and audits:
                appended = await self._append_audits(conn, audits, now=now)
        if appended:
            tee_audits(audits, appended, ts=now)
        return write.answer(written)

    async def clear_lockout(
        self,
        user_id: str,
        *,
        audit: AuditAppend,
        reset_cycles: bool = False,
        now: float | None = None,
    ) -> bool:
        """See the SQLite twin (BACKLOG #5633): the clear and ``audit`` share one transaction. This
        leg is CI-only, so a divergence from the SQLite and SQL Server bodies surfaces first in CI."""
        now = time.time() if now is None else now
        async with (
            self._timed_acquire(record=False) as conn,
            conn.transaction(isolation=_AUDIT_ISOLATION),
        ):
            if (
                await self._write_user(
                    conn, user_id, lambda r: lockout_clear(r, reset_cycles=reset_cycles, now=now)
                )
                is None
            ):
                return False  # nothing written, so nothing audited
            appended = await self._append_audits(conn, (audit,), now=now)
        tee_audits((audit,), appended, ts=now)
        return True

    async def record_login_failure(
        self,
        user_id: str,
        *,
        failed_attempts: int,
        locked_until: float | None,
        now: float | None = None,
    ) -> None:
        now = time.time() if now is None else now
        await self._write_user_txn(
            user_id,
            lambda r: r.changed(
                failed_attempts=int(failed_attempts),
                locked_until=_opt_float(locked_until),
                updated_at=float(now),
            ),
        )

    async def increment_login_failure(
        self,
        user_id: str,
        *,
        counter: LockoutCounter,
        threshold: int,
        lockout_seconds: float,
        max_lockout_seconds: float,
        totp_usable: TotpUsable,
        passkey_escalates: PasskeyCounts | None,
        now: float | None = None,
    ) -> LockoutIncrement:
        """Count one failed credential attempt on ``counter`` and apply the lockout policy in ONE
        atomic step.

        The ``SELECT ... FOR UPDATE`` + ``UPDATE`` run in one transaction, so concurrent attempts --
        even cross-node, which is the case only this backend has -- serialize on the row rather than
        each reading the same pre-increment count. :func:`next_lockout_state` carries the policy and
        the reason this has to be one call rather than three; the same locked read carries the
        ``auth_provider`` that decides the escalation (ADR 0197), and for the SIGN-IN lock the
        TOTP's refusal is judged by ``totp_usable`` before the lock, only for a failure that would
        set a later-cycle lock, on a cell the locked row must still hold
        (``store.escalation_verdict``, BACKLOG #3422). The passkey half of the escalation is
        ``store.escalation_passkeys`` (BACKLOG #3937 item 8). Returns
        ``LockoutIncrement(0, False, 0)`` for an unknown user."""
        now = time.time() if now is None else now
        out: list[LockoutIncrement] = []
        totp_counts = await escalation_verdict(
            self.get_user,
            self.open_totp_secret,
            user_id,
            counter,
            totp_usable=totp_usable,
            threshold=threshold,
            now=now,
        )
        async with self._timed_acquire() as conn, conn.transaction():
            # The passkey set the escalation reads is read in the write's own transaction, after
            # the account row is locked, so a concurrent passkey write waits (BACKLOG #3937 item 8).
            passkeys = await escalation_passkeys(
                counter,
                passkey_escalates=passkey_escalates,
                threshold=threshold,
                now=now,
                read_record=lambda: self._read_user_record(conn, user_id),
                read_passkeys=lambda: self._account_passkeys(conn, user_id),
            )
            change = lockout_increment(
                counter,
                threshold=threshold,
                lockout_seconds=lockout_seconds,
                max_lockout_seconds=max_lockout_seconds,
                now=now,
                out=out,
                totp_counts=totp_counts,
                passkeys=passkeys,
                sealed=self._row_sealer is not None,
                passkey_escalates=passkey_escalates,
            )
            written = await self._write_user(conn, user_id, change)
        return out[0] if written is not None else LockoutIncrement(0, False, 0)

    async def upsert_role(
        self,
        *,
        role_id: str,
        display_name: str,
        description: str | None = None,
        builtin: bool = True,
        permissions: str | None = None,
    ) -> None:
        row = RoleRow(role_id, display_name, description, bool(builtin), permissions, "")
        async with self._timed_acquire() as conn, conn.transaction():
            await self._write_role(conn, row)

    async def _write_role(self, conn: Any, row: RoleRow) -> None:
        """The one writer of a ``roles`` row (BACKLOG #2592); store.py's
        ``MessageStore._write_role`` states the contract. Call it inside ``conn``'s transaction."""
        sealed = await seal_role_async(self._row_sealer, row)
        await conn.execute(_PG_ROLE_UPSERT, *sealed.write_params())

    async def list_roles(self) -> Sequence[Row]:
        return await self._fetchall("SELECT * FROM roles ORDER BY id")

    async def get_role(self, role_id: str) -> Row | None:
        rows = await self._fetchall("SELECT * FROM roles WHERE id=$1", role_id)
        return rows[0] if rows else None

    async def delete_custom_role(self, role_id: str) -> bool:
        """Delete a custom (``builtin=FALSE``) role and its user/AD-group assignments in one
        transaction (ADR 0045 D4); never touches a built-in row. Returns ``True`` if removed."""
        async with self._timed_acquire() as conn, conn.transaction():
            row = await conn.fetchrow("SELECT builtin FROM roles WHERE id=$1", role_id)
            if row is None or bool(row["builtin"]):
                return False
            # BACKLOG #2592: each holder re-sealed without the role, and only a refused holder's own
            # row deleted; store.py says why there is no bulk delete. A grant committed after the
            # holder read keeps its row, so the role delete below then fails the foreign key.
            holders = await conn.fetch("SELECT user_id FROM user_roles WHERE role_id=$1", role_id)
            for holder in [str(h["user_id"]) for h in holders]:
                try:
                    await self._write_user(conn, holder, without_role(role_id))
                except RowSealError:
                    report_refused_role_holder()
                    await conn.execute(
                        "DELETE FROM user_roles WHERE role_id=$1 AND user_id=$2", role_id, holder
                    )
            # The map is re-sealed only when it verifies; store.py says why.
            try:
                await self._write_ad_map(conn, AD_ROLE_MAP, lambda m: m.without_value(role_id))
            except RowSealError:
                report_refused_ad_role_map()
                await conn.execute("DELETE FROM ad_group_role_map WHERE role_id=$1", role_id)
            await conn.execute("DELETE FROM roles WHERE id=$1", role_id)
            return True

    async def get_user_role_ids(self, user_id: str) -> list[str]:
        rows = await self._fetchall(
            "SELECT role_id FROM user_roles WHERE user_id=$1 ORDER BY role_id", user_id
        )
        return [str(r["role_id"]) for r in rows]

    async def set_user_roles(
        self,
        user_id: str,
        role_ids: Sequence[str],
        *,
        assigned_by: str | None = None,
        now: float | None = None,
        audits: Sequence[AuditAppend],
    ) -> None:
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction(isolation=_AUDIT_ISOLATION):
            await self._write_user(
                conn, user_id, lambda r: r.with_roles(role_ids, assigned_by=assigned_by, now=now)
            )
            # BACKLOG #2221. In the role write's transaction; the append takes the audit advisory
            # lock while the write holds the account's row lock, as `_execute_with_audits` does.
            appended = await self._append_audits(conn, audits, now=now)
        tee_audits(audits, appended, ts=now)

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
        """The compare-and-set role write (vault BACKLOG #3085); see ``AuthStore``. The compare
        runs on the row ``_write_user`` reads ``FOR UPDATE``, so a concurrent writer waits.
        ``audits`` are appended only when it writes, last in its transaction, so the audit
        advisory lock follows the account's row lock, as in :meth:`set_user_roles` (BACKLOG #3018
        step 4)."""
        now = time.time() if now is None else now
        change = roles_if_held(
            role_ids, expected_role_ids=expected_role_ids, assigned_by=assigned_by, now=now
        )
        async with self._timed_acquire() as conn, conn.transaction(isolation=_AUDIT_ISOLATION):
            if await self._write_user(conn, user_id, change) is None:
                return False
            appended = await self._append_audits(conn, audits, now=now)
        tee_audits(audits, appended, ts=now)
        return True

    async def set_user_channel_scope(
        self,
        user_id: str,
        scope_json: str | None,
        *,
        source: ChannelScopeSource,
        now: float | None = None,
    ) -> None:
        """Set a user's per-channel scope (a JSON list of connection names, ``'["*"]'`` for all, or
        ``None``, which denies) and record who wrote it (BACKLOG #1927)."""
        now = time.time() if now is None else now
        await self._write_user_txn(
            user_id,
            lambda r: r.changed(
                channel_scope=scope_json, channel_scope_source=source, updated_at=float(now)
            ),
        )

    async def set_user_channel_scope_if_source(
        self,
        user_id: str,
        scope_json: str | None,
        *,
        source: ChannelScopeSource,
        expected_source: ChannelScopeSource | None,
        now: float | None = None,
    ) -> bool:
        """The compare-and-set scope write (BACKLOG #2098); see ``AuthStore``. The compare is
        ``scope_if_source``'s, so a ``None`` expectation matches a NULL source."""
        now = time.time() if now is None else now
        change = scope_if_source(scope_json, source, expected_source, now)
        return await self._write_user_txn(user_id, change) is not None

    async def withdraw_ad_channel_scope(
        self, user_id: str, expected_scope: str, *, now: float | None = None
    ) -> bool:
        """Withdraw a directory-derived scope to NULL (BACKLOG #1927); see ``AuthStore``."""
        now = time.time() if now is None else now
        # Through _timed_acquire like _execute (BACKLOG #1052): this runs on the sign-in path.
        change = scope_withdrawal(expected_scope, now)
        return await self._write_user_txn(user_id, change) is not None

    async def set_ad_channel_scope_if_unchanged(
        self,
        user_id: str,
        scope_json: str,
        *,
        expected_scope: str | None,
        expected_source: ChannelScopeSource | None,
        now: float | None = None,
    ) -> bool:
        """The AD sign-in's compare-and-set scope write (BACKLOG #6887); see ``AuthStore``. The
        compare is ``ad_scope_replacement``'s, in Python, so it is byte-exact."""
        now = time.time() if now is None else now
        change = ad_scope_replacement(scope_json, expected_scope, expected_source, now)
        return await self._write_user_txn(user_id, change) is not None

    async def set_user_federated_subject(
        self,
        user_id: str,
        issuer: str,
        subject: str,
        *,
        now: float | None = None,
        expect_unbound: bool = False,
    ) -> int | None:
        """Bind a user's federated ``(issuer, sub)`` identity (BACKLOG #1015) and revoke the
        account's live sessions in the same transaction (vault BACKLOG #2609); see ``AuthStore``.
        This leg is CI-only, so a divergence from the SQLite and SQL Server bodies surfaces
        first in CI.

        The ``UPDATE users`` takes the row lock that a guarded ``create_session`` asks for with
        ``FOR UPDATE``, and both take it before they touch ``sessions``. So an in-flight insert
        either commits first and is swept below, or waits and then reads the row bound. The write
        helper's ``FOR UPDATE`` read takes that lock now (BACKLOG #2592)."""
        now = time.time() if now is None else now
        change = federated_bind(issuer, subject, expect_unbound=expect_unbound, now=now)
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            if await self._write_user(conn, user_id, change) is None:
                return None  # nothing written, so nothing is revoked
            revoked = await conn.execute(_PG_REVOKE_USER_SESSIONS_SQL, now, user_id)
        return _rowcount(revoked)

    async def clear_user_federated_subject(
        self,
        user_id: str,
        *,
        expected_issuer: str | None,
        expected_subject: str | None,
        now: float | None = None,
    ) -> FederatedUnbind | None:
        """Unbind the federated pair and revoke the account's live sessions in one transaction
        (BACKLOG #1474), only if the row still holds the expected pair (BACKLOG #2026). This leg is
        CI-only, so a divergence from the SQLite and SQL Server bodies surfaces first in CI.

        ``FOR UPDATE`` on the prior-pair read, unlike the SQLite body, which is serialized by its one
        writer lock instead. Under READ COMMITTED a plain SELECT would let a concurrent unbind commit
        between the read and the UPDATE, so the row lock is what makes the reported pair the one this
        transaction clears, and what makes the expected-pair comparison hold until the UPDATE."""
        now = time.time() if now is None else now
        async with self._timed_acquire() as conn, conn.transaction():
            row = await conn.fetchrow(
                "SELECT username, oidc_issuer, oidc_subject, totp_enabled, cred_digest FROM users"
                " WHERE id=$1 FOR UPDATE",
                user_id,
            )
            if row is None:
                return None
            issuer, subject = row["oidc_issuer"], row["oidc_subject"]
            if (issuer, subject) != (expected_issuer, expected_subject):
                # Nothing written: leaving the block commits an empty transaction and frees the lock.
                return FederatedUnbind(
                    username=row["username"],
                    issuer=issuer,
                    subject=subject,
                    sessions_revoked=0,
                    changed=True,
                )
            # Vault BACKLOG #2711 step 3. A statement of its own AFTER the row lock: under READ
            # COMMITTED it takes a fresh snapshot, so it sees a passkey whose write (which re-seals
            # this row) committed while the lock above waited. A passkey counts when either the
            # table or the sealed digest names one, as the service's own predicate reads it.
            totp_enrolled = bool(row["totp_enabled"])
            webauthn_enrolled = await conn.fetchval(
                _PG_WEBAUTHN_ANY_FOR_USER, user_id
            ) is not None or bool(row["cred_digest"])
            if issuer is None and subject is None:
                # Already unbound: write NOTHING, so a no-op cannot sign the account out. AND, not
                # OR: a half row has something to clear (see FederatedUnbind).
                return FederatedUnbind(
                    username=row["username"],
                    issuer=None,
                    subject=None,
                    sessions_revoked=0,
                    totp_enrolled=totp_enrolled,
                    webauthn_enrolled=webauthn_enrolled,
                )
            await self._write_user(conn, user_id, lambda r: federated_unbind(r, now))
            result = await conn.execute(_PG_REVOKE_USER_SESSIONS_SQL, now, user_id)
            return FederatedUnbind(
                username=row["username"],
                issuer=issuer,
                subject=subject,
                sessions_revoked=_rowcount(result),
                totp_enrolled=totp_enrolled,
                webauthn_enrolled=webauthn_enrolled,
            )

    async def roles_for_ad_groups(self, groups: Iterable[str]) -> set[str]:
        """The role ids the role map gives ``groups``, its seal UNCHECKED; store.py's twin says
        why."""
        return (await self.get_ad_map(AD_ROLE_MAP)).values_for(groups)

    async def get_ad_map(self, name: str) -> AdMap:
        return AdMap.from_rows(name, await self._fetchall(_PG_AD_MAP_SQL[name].read, name))

    async def list_ad_group_role_map(self) -> Sequence[Row]:
        return await self._fetchall(
            "SELECT ad_group, role_id FROM ad_group_role_map ORDER BY ad_group, role_id"
        )

    async def set_ad_group_role_map(self, entries: Iterable[tuple[str, str]]) -> None:
        await self._replace_ad_map(AdMap.from_entries(AD_ROLE_MAP, entries))

    async def _replace_ad_map(self, replacement: AdMap) -> None:
        async with self._timed_acquire() as conn, conn.transaction():
            await self._write_ad_map(conn, replacement.name, replacement)

    async def _write_ad_map(self, conn: Any, name: str, change: AdMapChange) -> bool:
        """The one writer of an AD directory map and its seal (BACKLOG #2592); store.py's
        ``MessageStore._write_ad_map`` states the contract. Call it inside ``conn``'s transaction.
        The map's seal row is created if absent and locked first, so two writes of one map run one
        after the other and each reads the pairs the other committed."""
        sql = _PG_AD_MAP_SQL[name]
        await conn.execute(
            "INSERT INTO authority_set_seal (name, seal) VALUES ($1, '')"
            " ON CONFLICT (name) DO NOTHING",
            name,
        )
        seal = await conn.fetchval(
            "SELECT seal FROM authority_set_seal WHERE name=$1 FOR UPDATE", name
        )
        rows = await conn.fetch(sql.pairs)
        current = AdMap.of(name, [(str(r[0]), str(r[1])) for r in rows], str(seal or ""))
        new = await ad_map_write_async(self._row_sealer, current, change)
        if new is None:
            return False
        if new.pairs != current.pairs:
            await conn.execute(sql.clear)
            for ad_group, value in new.pairs:
                await conn.execute(sql.insert, ad_group, value)
        await conn.execute("UPDATE authority_set_seal SET seal=$1 WHERE name=$2", new.seal, name)
        return True

    async def count_unsealed_role_records(self) -> int:
        """store.py's ``MessageStore.count_unsealed_role_records`` states the contract."""
        row = await self._fetchone(
            "SELECT COUNT(*) AS n FROM roles WHERE builtin = FALSE AND seal = ''"
        )
        unsealed = int(row["n"]) if row else 0
        for name in AD_MAPS:
            current = await self.get_ad_map(name)
            unsealed += 1 if current.pairs and not current.seal else 0
        return unsealed

    async def reseal_role_records(self) -> tuple[int, int]:
        """Re-seal every role definition and both AD directory maps under the active key, for
        ``rotate-key`` (BACKLOG #2592); store.py's ``MessageStore.reseal_role_records`` states the
        contract."""
        sealer = self._row_sealer
        if sealer is None:
            return 0, 0
        rows = await self._fetchall(
            "SELECT id FROM roles WHERE seal <> '' AND seal NOT LIKE $1 ORDER BY id",
            f"{SEAL_PREFIX}{sealer.key_id}:%",
        )
        resealed = refused = 0
        for found in rows:
            async with self._timed_acquire(record=False) as conn, conn.transaction():
                locked = await conn.fetchrow(
                    "SELECT * FROM roles WHERE id=$1 FOR UPDATE", str(found["id"])
                )
                if locked is None:
                    continue
                role = RoleRow.from_mapping(dict(locked))
                # The write path's own refusal (ADR 0217 (c) step 1), as store.py's twin: a Forged
                # row is counted refused, as on main.
                try:
                    await require_role_seal_for_write(sealer, role)
                except RowSealError:
                    refused += 1
                    continue
                await self._write_role(conn, role)
                resealed += 1
        for name in AD_MAPS:
            current = await self.get_ad_map(name)
            if not current.seal or sealer.is_active(current.seal):
                continue
            try:
                async with self._timed_acquire(record=False) as conn, conn.transaction():
                    resealed += await self._write_ad_map(conn, name, lambda m: m)
            except RowSealError:
                refused += 1
        return resealed, refused

    async def channels_for_ad_groups(self, groups: Iterable[str]) -> set[str]:
        """The channels the channel map gives ``groups``, its seal UNCHECKED; store.py's twin says
        why."""
        return (await self.get_ad_map(AD_SCOPE_MAP)).values_for(groups)

    async def list_ad_group_scope_map(self) -> Sequence[Row]:
        return await self._fetchall(
            "SELECT ad_group, channel FROM ad_group_scope_map ORDER BY ad_group, channel"
        )

    async def set_ad_group_scope_map(self, entries: Iterable[tuple[str, str]]) -> None:
        await self._replace_ad_map(AdMap.from_entries(AD_SCOPE_MAP, entries))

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
        # BACKLOG #5653: the seal is made BEFORE the locked transaction opens, as SQLite's
        # create_session does. Under a Vault Transit sealer it is an HTTP call, and holding the
        # account's row lock and a pooled connection across it would stall that account's writers
        # behind Vault. The seal covers the session epochs, so they are read first, unlocked, and
        # read again under the lock: if a revoke raised either in between, nothing is written and
        # the record is sealed again over the new values.
        for _ in range(SESSION_MINT_ATTEMPTS):
            # Unlocked, so the subquery's snapshot is fine here; the locked read below takes the
            # global epoch in its own statement (BACKLOG #5091).
            pre = await self._fetchone(
                f"SELECT session_epoch, {GLOBAL_SESSION_EPOCH_SQL} AS global_epoch"
                " FROM users WHERE id=$1",
                user_id,
            )
            if pre is None:
                # A deleted account is refused, guarded or not (BACKLOG #2733); the locked read
                # below refuses one deleted after this read.
                return False
            record = await seal_session_async(
                self._row_sealer,
                new_session_record(
                    token_hash=token_hash,
                    user_id=user_id,
                    now=time.time() if now is None else now,
                    expires_at=expires_at,
                    client=client,
                    seed_reauth=seed_reauth,
                    auth_mechanism=auth_mechanism,
                    idp_auth_time=idp_auth_time,
                    mfa_verified=mfa_verified,
                    user_epoch=int(pre["session_epoch"]),
                    global_epoch=global_epoch_or_refuse(pre["global_epoch"]),
                ),
            )
            inserted = await self._insert_sealed_session(
                record,
                now=now,
                require_federated_subject=require_federated_subject,
                require_sign_in_eligible=require_sign_in_eligible,
            )
            if inserted is not None:
                return inserted
        log.warning(
            "postgres: a session insert found the session epochs raised %d times; giving up",
            SESSION_MINT_ATTEMPTS,
        )
        raise SessionMintContended(SESSION_MINT_EPOCH_RAISED, SESSION_MINT_ATTEMPTS)

    async def _insert_sealed_session(
        self,
        record: SessionRecord,
        *,
        now: float | None,
        require_federated_subject: tuple[str | None, str | None] | None,
        require_sign_in_eligible: bool,
    ) -> bool | None:
        """``create_session``'s locked transaction: insert ``record``, already sealed, if the
        account's row still allows it. ``False`` is a refusal. ``None`` means a revoke raised an
        epoch the seal covers after the seal was made, so nothing was written and the caller seals
        again. Nothing here seals (BACKLOG #5653)."""
        # BACKLOG #1474 and #2592. FOR UPDATE, not a plain read: the row lock is the guard. Either a
        # concurrent unbind or whole-account revoke committed first, and this read sees the cleared
        # pair (so the insert is refused) and the raised session epoch; or this transaction holds
        # the row and that writer waits behind it, and its session sweep, which runs after its own
        # users UPDATE, then sees this session and revokes it. A plain SELECT under READ COMMITTED
        # admits the interleaving that loses the session.
        #
        # record=False: a login is not a per-lane worker, and the acquire-wait histogram exists to
        # show how long those workers queue for a connection as the pool saturates. This is the
        # exemption the low-frequency helpers take.
        # An unguarded sign-in takes FOR SHARE: it still waits behind a revoke's users UPDATE, and
        # parallel sign-ins of one account do not wait on each other.
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            # BACKLOG #5653: the eligibility columns are read under the same row lock. A disable or
            # a lockout is an UPDATE, which conflicts with FOR SHARE too, so either committed first
            # and refuses this insert, or waits behind it.
            if require_federated_subject is None:
                row = await conn.fetchrow(
                    "SELECT oidc_issuer, oidc_subject, session_epoch, disabled, locked_until,"
                    " second_step_locked_until FROM users WHERE id=$1 FOR SHARE",
                    record.user_id,
                )
            else:
                row = await conn.fetchrow(
                    "SELECT oidc_issuer, oidc_subject, session_epoch, disabled, locked_until,"
                    " second_step_locked_until FROM users WHERE id=$1 FOR UPDATE",
                    record.user_id,
                )
            # Read once the row lock is held, so a read that waited behind a writer judges a lock's
            # expiry at the time of the read, not when this sign-in began to wait.
            judged_at = time.time() if now is None else now
            # A deleted account is refused, guarded or not (BACKLOG #2733), not left to the
            # INSERT's foreign-key error.
            if (
                row is None
                or (
                    require_federated_subject is not None
                    and (row["oidc_issuer"], row["oidc_subject"]) != require_federated_subject
                )
                or (
                    require_sign_in_eligible
                    and sign_in_state_refused(
                        row["disabled"],
                        row["locked_until"],
                        row["second_step_locked_until"],
                        judged_at,
                    )
                )
            ):
                return False
            if not session_epochs_current(
                record,
                user_epoch=int(row["session_epoch"]),
                # BACKLOG #5091: its own statement, after the row lock, so a sign-in that waited
                # behind a revoke reads that revoke's global epoch beside its account epoch. A
                # subquery in the locked read would keep its pre-wait snapshot, and the session
                # would be minted dead. revoke_all_sessions says why this read never waits.
                global_epoch=await self._global_session_epoch(conn),
            ):
                return None
            await conn.execute(_PG_SESSION_INSERT, *session_insert_params(record))
        return True

    async def _write_session(
        self,
        conn: Any,
        token_hash: str,
        change: Callable[[SessionRecord], SessionRecord],
        *,
        owner: str | None = None,
    ) -> SessionRecord | None:
        """The one writer of a session's sealed columns (BACKLOG #2592); store.py's
        ``MessageStore._write_session`` states the contract, ``owner`` included (BACKLOG #5742).
        Call it inside ``conn``'s transaction. The read takes the row lock, so the compare on the
        seal is a second guard, not the only one; with ``owner`` set, a row of another account does
        not match the read, so ``FOR UPDATE`` does not lock it."""
        if owner is None:
            row = await conn.fetchrow(
                "SELECT * FROM sessions WHERE token_hash=$1 FOR UPDATE", token_hash
            )
        else:
            row = await conn.fetchrow(
                "SELECT * FROM sessions WHERE token_hash=$1 AND user_id=$2 FOR UPDATE",
                token_hash,
                owner,
            )
        if row is None:
            return None
        current = SessionRecord.from_mapping(dict(row))
        if current.revoked_at is not None:
            return None
        await session_writer_seal_check(self._row_sealer, current)
        updated = await seal_session_async(self._row_sealer, change(current))
        status = await conn.execute(_PG_SESSION_RESEAL, *session_reseal_params(updated, current))
        return updated if _rowcount(status) > 0 else None

    async def _global_session_epoch(self, conn: Any) -> int:
        """The store's global session epoch (BACKLOG #5091), read inside ``conn``'s transaction."""
        return global_epoch_or_refuse(await self._global_session_epoch_value(conn))

    async def _global_session_epoch_value(self, conn: Any) -> int | None:
        """The global session epoch, ``None`` where the row is missing, read as
        :meth:`_global_session_epoch` reads it but not refused."""
        value = await conn.fetchval(f"SELECT {GLOBAL_SESSION_EPOCH_SQL}")
        return None if value is None else int(value)

    def row_sealer(self) -> AnyRowSealer | None:
        """This store's row sealer, or ``None`` on a keyless store (BACKLOG #2592). See
        :meth:`messagefoundry.store.base.AuthStore.row_sealer`."""
        return self._row_sealer

    def seal_pager(self) -> SealPager:
        """This store's seal page (decision d20261109T200352805-599b24 on ADR 0217, item 5). The
        engine, the serve lifespan and ``admin-revoke-sessions`` arm it on their alert sink; each
        disarms only its own registration."""
        return self._seal_pager

    async def get_session(self, token_hash: str) -> SessionRecord | None:
        d = await self._fetchone("SELECT * FROM sessions WHERE token_hash=$1", token_hash)
        return SessionRecord.from_mapping(dict(d)) if d else None

    async def list_sessions(
        self,
        user_id: str,
        *,
        now: float | None = None,
        idle_seconds: float | None = None,
        strict: bool = False,
    ) -> list[SessionRecord]:
        """A user's active (not revoked/expired) sessions, most-recently-used first (WP-10). See
        :meth:`AuthStore.list_sessions` for ``idle_seconds`` and ``strict``."""
        now = time.time() if now is None else now
        if idle_seconds is None:
            rows = await self._fetchall(
                "SELECT * FROM sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at >= $2"
                " ORDER BY last_used_at DESC",
                user_id,
                now,
            )
        else:
            rows = await self._fetchall(
                "SELECT * FROM sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at >= $2"
                " AND $2 - last_used_at <= $3 ORDER BY last_used_at DESC",
                user_id,
                now,
                float(idle_seconds),
            )
        if strict:
            return [SessionRecord.from_mapping(dict(r)) for r in rows]
        return decoded_rows(rows, lambda r: SessionRecord.from_mapping(dict(r)))

    async def touch_session(self, token_hash: str, *, now: float | None = None) -> None:
        now = time.time() if now is None else now
        await self._execute(
            "UPDATE sessions SET last_used_at=$1 WHERE token_hash=$2", now, token_hash
        )

    async def mark_session_reauthed(
        self,
        token_hash: str,
        *,
        now: float | None = None,
        client: str | None = None,
        idp_auth_time: float | None = None,
    ) -> None:
        stamp = reauth_stamp(time.time() if now is None else now, client, idp_auth_time)
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            await self._write_session(conn, token_hash, stamp)

    async def mark_session_mfa_verified(
        self,
        token_hash: str,
        *,
        now: float | None = None,
        anchor: PendingFactorAnchor | None = None,
    ) -> bool:
        stamp = mfa_stamp(time.time() if now is None else now, anchor)
        async with self._timed_acquire(record=False) as conn, conn.transaction():
            written = await self._write_session(conn, token_hash, stamp)
        return written is not None and stamp.anchored

    async def rotate_session(self, token_hash: str, *, new_token_hash: str) -> bool:
        """Re-key a live session in place (ASVS 7.2.4). See :meth:`AuthStore.rotate_session`.

        The token hash is sealed, so the re-key goes through :meth:`_write_session` (BACKLOG
        #2592). The lineage link goes in the same transaction, only when the re-key landed (vault
        BACKLOG #3028), its time this server's clock when the link's own statement runs (vault
        BACKLOG #4276), after any wait for the borrow or the row lock. The answer is read after
        the transaction has committed. The borrow is :meth:`_after_commit_txn`'s, for the reason
        it gives."""
        async with self._after_commit_txn() as conn:
            rotated = await self._write_session(
                conn, token_hash, lambda s: replace(s, token_hash=new_token_hash)
            )
            if rotated is not None:
                await conn.execute(_PG_SESSION_LINEAGE_INSERT, token_hash, new_token_hash)
        return rotated is not None

    async def revoke_session(self, token_hash: str, *, now: float | None = None) -> None:
        now = time.time() if now is None else now
        await self._execute(
            "UPDATE sessions SET revoked_at=$1, seal='' WHERE token_hash=$2 AND revoked_at IS NULL",
            now,
            token_hash,
        )

    async def supersede_session(
        self, token_hash: str, *, now: float, lineage_seconds: float | None = None
    ) -> SessionRecord | None:
        """Revoke and return, one statement per step, in one transaction (BACKLOG #2146, vault
        BACKLOG #3028). See :meth:`AuthStore.supersede_session`.

        Each step's ``UPDATE ... RETURNING`` locks the row it ends. Under READ COMMITTED each
        statement reads what has committed when it starts, so a rotation that commits while the
        walk runs is seen by the next step's lineage read. The borrow stays bounded, as it was."""
        started = time.monotonic()  # before the borrow, so its wait cannot shorten the window
        async with self._timed_acquire(record=False) as conn, conn.transaction():

            async def _revoke(h: str) -> SessionRecord | None:
                d = await conn.fetchrow(
                    "UPDATE sessions SET revoked_at=$1, seal='' WHERE token_hash=$2"
                    " AND revoked_at IS NULL RETURNING *",
                    now,
                    h,
                )
                return SessionRecord.from_mapping(dict(d)) if d else None

            async def _successor(h: str, seconds: float) -> str | None:
                found = await conn.fetchval(_PG_SESSION_LINEAGE_SUCCESSOR, h, seconds)
                return None if found is None else str(found)

            try:
                return await revoke_through_lineage(
                    token_hash,
                    lineage_seconds=lineage_seconds,
                    started=started,
                    revoke=_revoke,
                    successor=_successor,
                )
            except RowSealError as exc:
                # BACKLOG #5505: only the read-back refused the row, so the block exits cleanly
                # and its revoke commits before the refusal is raised.
                refused = exc
        raise RevokedRowSealError(refused.kind, refused.subject)

    async def revoke_user_sessions(
        self,
        user_id: str,
        *,
        except_token_hash: str | None = None,
        now: float | None = None,
        audit: OperatorAudit[RevokeResult],
    ) -> RevokeResult:
        """Revoke a user's active sessions (all, or all but ``except_token_hash``). Returns the count
        and whether the kept session was re-stamped (:class:`RevokeResult`, BACKLOG #4975).

        Raises the account's session epoch and re-seals the kept session in the same transaction
        (BACKLOG #2592); store.py's ``MessageStore.revoke_user_sessions`` says why. The epoch bump
        runs first, so it takes the account row's lock before any session row is touched, the order
        ``create_session`` takes them in. The kept session is checked against the global epoch
        too, read here without a lock clause as every reader of it is, and without refusing a
        missing row (store.py's ``global_epoch_unmoved``), and ended where it is declined
        (:meth:`_keep_or_end_session`, follow-up to BACKLOG #4975). The borrow is
        :meth:`_after_commit_txn`'s, for the reason it gives. ``audit``'s row is appended last,
        in this transaction, so the audit advisory lock follows the account and session rows
        (BACKLOG #3018 step 4)."""
        require_operator_audit(audit, "store.revoke_user_sessions")  # BACKLOG #5069
        now = time.time() if now is None else now
        outcome = RevokeSealOutcome(self._seal_pager)
        # AuditedWrite inside the seal report: the operator row's tee runs as the commit
        # lands, before the report awaits, so a report that raises cannot cost the tee.
        async with (
            outcome.committing(self.record_audit),
            AuditedWrite(now) as written,
            self._after_commit_txn() as conn,
        ):
            raised = await self._bump_session_epoch(conn, user_id, outcome)
            status = await conn.execute(
                _PG_REVOKE_USER_SESSIONS_SQL + " AND ($3::text IS NULL OR token_hash != $3)",
                now,
                user_id,
                except_token_hash,
            )
            if except_token_hash is None:
                result = RevokeResult(_rowcount(status))
            else:
                unmoved = global_epoch_unmoved(await self._global_session_epoch_value(conn))
                result = await self._keep_or_end_session(
                    conn,
                    _rowcount(status),
                    except_token_hash,
                    KeptSessionRestamp(user_id, raised, unmoved),
                    now,
                    outcome,
                )
            await self._append_operator_audit(conn, written, audit, result)
        return result

    async def _keep_or_end_session(
        self,
        conn: Any,
        revoked: int,
        token_hash: str,
        restamp: KeptSessionRestamp,
        now: float,
        outcome: RevokeSealOutcome,
    ) -> RevokeResult:
        """Re-stamp the session a revoke keeps, or end it where ``restamp`` declines, inside
        ``conn``'s transaction (follow-up to BACKLOG #4975); store.py's
        ``MessageStore._keep_or_end_session`` states the contract."""
        if not outcome.tripped and restamp.kept(
            await write_kept_session(
                self._write_session(conn, token_hash, restamp, owner=restamp.user_id),
                outcome,
                token_hash,
            )
        ):
            return RevokeResult(revoked, kept=True)
        status = await conn.execute(
            _PG_END_DECLINED_KEPT_SESSION_SQL, now, restamp.user_id, token_hash
        )
        ended = _rowcount(status) == 1
        return RevokeResult(revoked + ended, kept=False, ended_kept=ended)

    async def count_user_sessions(
        self, user_id: str, *, except_token_hash: str | None = None
    ) -> int:
        """How many sessions :meth:`revoke_user_sessions` would end with the same arguments
        (BACKLOG #3393). See :meth:`AuthStore.count_user_sessions`."""
        return int(
            await self._fetchval(_PG_COUNT_USER_SESSIONS_SQL, user_id, except_token_hash) or 0
        )

    async def revoke_all_sessions(
        self, *, except_token_hash: str | None = None, now: float | None = None
    ) -> RevokeResult:
        """Revoke the sessions it finds but ``except_token_hash`` (BACKLOG #2614); see
        :meth:`AuthStore.revoke_all_sessions`.

        Raises the store's global session epoch first (BACKLOG #5091), which ends every session
        minted before it whatever account it belongs to, then the epoch of each account its read of
        the account list returns, then ends the sessions it finds and re-seals the kept one under
        both new epochs, when it carried both epochs those raises replaced
        (:class:`KeptSessionRestamp`, BACKLOG #4975), and otherwise ends and counts it
        (:meth:`_keep_or_end_session`); docs/SECURITY.md, *Limits of the session sweep*, says what
        that leaves.

        The raise is first so a second revoke of every account waits on that one row, holding
        nothing, until this one commits. Nothing else locks the row: every reader of the global
        epoch reads it without a lock clause, and under MVCC such a read never waits on a writer,
        so holding it while the loop below waits on account rows cannot close a cycle."""
        now = time.time() if now is None else now
        outcome = RevokeSealOutcome(self._seal_pager)
        async with outcome.committing(self.record_audit):
            result = await self._revoke_all_sessions_on(except_token_hash, now, outcome)
        return result

    async def _revoke_all_sessions_on(
        self, except_token_hash: str | None, now: float, outcome: RevokeSealOutcome
    ) -> RevokeResult:
        """The body of :meth:`revoke_all_sessions`, in its own transaction, which has committed
        when this returns."""
        async with self._timed_acquire() as conn, conn.transaction():
            global_raised = global_epoch_raise(
                global_epoch_or_refuse(
                    await conn.fetchval(
                        "UPDATE global_session_epoch SET epoch = epoch + 1 WHERE id = 1"
                        " RETURNING epoch"
                    )
                )
            )
            raised = {
                str(row["id"]): await self._bump_session_epoch(conn, str(row["id"]), outcome)
                for row in await conn.fetch("SELECT id FROM users ORDER BY id")
            }
            status = await conn.execute(_PG_REVOKE_ALL_SESSIONS_SQL, now, except_token_hash)
            revoked = _rowcount(status)
            if except_token_hash is None:
                return RevokeResult(revoked)
            owner = await conn.fetchval(
                "SELECT user_id FROM sessions WHERE token_hash=$1", except_token_hash
            )
            if owner is None:
                return RevokeResult(revoked)
            owner = str(owner)
            return await self._keep_or_end_session(
                conn,
                revoked,
                except_token_hash,
                KeptSessionRestamp(owner, raised.get(owner), global_raised),
                now,
                outcome,
            )

    async def consume_restore_record(self, *, now: float | None = None) -> RestoreRecord | None:
        """Always ``None``: ``restore`` places only a SQLite store, and a Postgres database's
        restore is the DBA's (BACKLOG #52, #2614). See :meth:`AuthStore.consume_restore_record`.

        So a DBA restore of this store is not recorded at start: no session is ended, and no
        ``store_restored`` row or alert is written. docs/SECURITY.md, *A restored store brings its
        sessions back*, names the steps an operator takes by hand (BACKLOG #5092)."""
        return None

    async def enforce_session_cap(
        self,
        user_id: str,
        *,
        keep: int,
        idle_seconds: float,
        split_mfa_pending: bool,
        now: float | None = None,
    ) -> int:
        """Keep a user's ``keep`` newest LIVE sessions (per group) and revoke the other unrevoked
        ones that are not stamped ahead of ``now`` (AUTH-SESS-CAP). Returns the count revoked. See
        :meth:`AuthStore.enforce_session_cap`.

        The clauses are store.py's ``_SESSION_NOT_AHEAD_SQL``, ``_SESSION_LIVE_SQL`` and
        ``_SESSION_CAP_RANK_NOT_AHEAD_SQL``, respelled for ``$n``. Every group reuses ``$1`` to
        ``$4``, so a split adds no parameters."""
        if keep <= 0:
            return 0
        now = time.time() if now is None else now
        return await self._execute(
            "UPDATE sessions SET revoked_at=$1, seal='' WHERE user_id=$2 AND revoked_at IS NULL"
            " AND created_at <= $1 AND last_used_at <= $1"
            " AND COALESCE(mfa_verified_at, created_at) <= $1"
            f"{_pg_session_cap_keep_sql(split_mfa_pending)}",
            now,
            user_id,
            keep,
            float(idle_seconds),
        )

    async def purge_expired_sessions(
        self,
        *,
        now: float | None = None,
        idle_seconds: float | None = None,
        lineage_seconds: float | None = None,
    ) -> int:
        now = time.time() if now is None else now
        # Through `_execute`, the bounded borrow, rather than `self._pool.execute`, which acquires
        # with no timeout (BACKLOG #1052). `_execute` borrows with `record=False`, which keeps this
        # hourly sweep out of the worker acquire-wait curve, and returns the count (BACKLOG #2283).
        if idle_seconds is None:
            purged = await self._execute("DELETE FROM sessions WHERE expires_at < $1", now)
        else:
            purged = await self._execute(
                "DELETE FROM sessions WHERE expires_at < $1 OR $1 - last_used_at > $2",
                now,
                float(idle_seconds),
            )
        if lineage_seconds is not None:
            # Measured back from this server's clock, as the supersession measures its window,
            # never from ``now`` (vault BACKLOG #4276).
            await self._execute(_PG_SESSION_LINEAGE_PURGE, float(lineage_seconds))
        return purged

    # --- retention / purge + maintenance (PHI.md §8) -------------------------

    async def purge_message_bodies(
        self,
        *,
        older_than: float,
        now: float | None = None,
        connection_cutoffs: Mapping[str, float] | None = None,
    ) -> int:
        """Null the PHI **bodies** of fully-resolved messages received before ``older_than`` while
        keeping the message ROW (the Mirth Data-Pruner pattern). Eligible only when the message has
        no queue row still ``pending``/``inflight``. Ported, not stubbed — Postgres supports retention.
        ``metadata`` is blanked in the SAME statement as the body (ASVS 14.2.7), guarded on
        ``raw <> '' OR metadata IS NOT NULL`` so rows purged by a pre-upgrade engine are swept — and
        counted — on the first pass after upgrade. Returns the number of messages purged.

        In the same transaction it blanks the ``done``/``cancelled`` outbound payloads and their
        ``last_error``, blanks a dead ``Stage.RESPONSE`` work-row's reference in the one statement
        that erases the captured replies (BACKLOG #1560, the SQLite twin says why), and nulls event
        details. Other ``dead`` rows are left to :meth:`purge_dead_letters`.

        ``connection_cutoffs`` (#34, ADR 0027) optionally overrides the cutoff per ``channel_id``
        (``float('-inf')`` = keep forever); default empty ⇒ a single global cutoff, byte-identical to
        the prior behaviour. AND-ed with the unchanged in-flight guard."""
        now = time.time() if now is None else now
        inflight = [OutboxStatus.PENDING.value, OutboxStatus.INFLIGHT.value]
        # Per-connection cutoff (#34): bare "$1" (global) when no override, else a CASE on
        # m.channel_id; the inflight[] array follows at the next free placeholder. The two together are
        # the LEADING binds (cutoff params then inflight) shared by every UPDATE below; each outer query
        # continues numbering from `nxt` for its own binds (stage/status arrays).
        cutoff_sql, cutoff_params, idx = _pg_cutoff_case(
            "m.channel_id", older_than, connection_cutoffs
        )
        inflight_ph = idx  # placeholder index for the inflight[] array
        nxt = idx + 1  # first free placeholder for an outer query's own binds
        # A message past its (per-connection-or-global) cutoff with nothing still in flight. Embedded in
        # the UPDATEs below; its binds (cutoff_params + inflight) lead, so each outer query passes them
        # FIRST and continues its own binds from $nxt.
        eligible = (
            f"SELECT id FROM messages m WHERE m.received_at < {cutoff_sql}"
            f" AND NOT EXISTS (SELECT 1 FROM queue q WHERE q.message_id = m.id"
            f" AND q.status = ANY(${inflight_ph}::text[]))"
        )
        lead = [*cutoff_params, inflight]
        async with self._timed_acquire() as conn:  # noqa: SIM117
            async with conn.transaction():
                # BACKLOG #5739: ONE statement, so every blank reads `eligible` once, from one
                # snapshot. As separate statements under READ COMMITTED each re-read it, so a
                # delivery or replay committed between two of them could blank a message's outbound
                # payloads, replies and event details while the body blank, which alone is counted,
                # had read it as still in flight. A data-modifying CTE runs to completion although
                # the outer SELECT never reads it, so only the counted one returns rows, and each
                # touches rows no other one does: the outbound and RESPONSE queue blanks differ in
                # stage. One statement would put every blank under one command_timeout, where each
                # used to have its own, so it is given their sum. A dead RESPONSE work-row's
                # reference goes with the reply it names, so `_REPLAYABLE_BODY` refuses the row
                # (BACKLOG #1560; the SQLite twin says why). Captured replies (ADR 0013) are PHI on
                # the same window as the body; nulled in place (row kept, FK to messages(id) never
                # violated, since purge keeps the messages row).
                row = await conn.fetchrow(
                    f"WITH elig AS MATERIALIZED ({eligible}),"
                    f" bodies AS (UPDATE messages SET metadata=NULL, raw='', summary=NULL,"
                    f" error=NULL WHERE (raw <> '' OR metadata IS NOT NULL)"
                    f" AND id IN (SELECT id FROM elig) RETURNING id),"
                    f" outbound AS (UPDATE queue SET payload='', last_error=NULL"
                    f" WHERE stage=${nxt} AND status = ANY(${nxt + 1}::text[])"
                    f" AND (payload <> '' OR last_error IS NOT NULL)"
                    f" AND message_id IN (SELECT id FROM elig)),"
                    f" tokens AS (UPDATE queue SET payload=''"
                    f" WHERE stage=${nxt + 2} AND status=${nxt + 3} AND payload <> ''"
                    f" AND message_id IN (SELECT id FROM elig)),"
                    f" replies AS (UPDATE response SET body=NULL, detail=NULL, resp_headers=NULL"
                    f" WHERE (body IS NOT NULL OR detail IS NOT NULL OR resp_headers IS NOT NULL)"
                    f" AND message_id IN (SELECT id FROM elig)),"
                    f" details AS (UPDATE message_events SET detail=NULL"
                    f" WHERE detail IS NOT NULL AND message_id IN (SELECT id FROM elig))"
                    f" SELECT (SELECT COUNT(*) FROM bodies) AS purged,"
                    f" ARRAY(SELECT e.id FROM elig e WHERE EXISTS (SELECT 1 FROM message_attachment"
                    f" ma WHERE ma.message_id = e.id) ORDER BY e.id) AS holders",
                    *lead,
                    Stage.OUTBOUND.value,
                    [OutboxStatus.DONE.value, OutboxStatus.CANCELLED.value],
                    Stage.RESPONSE.value,
                    OutboxStatus.DEAD.value,
                    # The budget the four statements this replaced had between them, each its own
                    # command_timeout; 0 (no limit) stays unlimited.
                    timeout=(
                        _PURGE_BLANKS * self._settings.command_timeout
                        if self._settings.command_timeout
                        else None
                    ),
                )
                purged = int(row["purged"]) if row is not None else 0
                holders = list(row["holders"]) if row is not None else []
                # #149 Phase 4 (mirrors SQLite Phase 3a): release the streaming attachment each eligible
                # message holds, but ONLY once it has NO queue row that could still be delivered or
                # replayed (the negated live-holder predicate). Restricted to the messages the
                # statement above read as eligible and that still hold one, a message an earlier pass
                # blanked included (BACKLOG #5739), so a message that became eligible after it keeps
                # its attachment until the pass that blanks it. Re-checked here, on this statement's
                # snapshot, so a replay committed since keeps it too. The done/cancelled payloads and
                # the RESPONSE tokens were just blanked, and their row locks are held to the commit,
                # so store.replay, whose UPDATE needs those locks, waits and then finds nothing
                # replayable. resend_to reads its source row without a lock, so a resend racing this
                # release is not covered here. A message whose outbound rows are all DEAD keeps its
                # attachment (DEAD payloads stay replayable, deferred to purge_dead_letters).
                # Idempotent: a re-run finds the join rows gone and decrefs nothing.
                if holders:
                    still = self._attachment_still_referenced_sql(
                        "message_attachment.message_id", 2, 3
                    )
                    await self._release_message_attachments(
                        conn,
                        f"message_id = ANY($1::text[]) AND NOT {still}",
                        [
                            holders,
                            [OutboxStatus.PENDING.value, OutboxStatus.INFLIGHT.value],
                            OutboxStatus.DEAD.value,
                        ],
                    )
        return purged

    async def strip_embedded_documents(
        self,
        *,
        older_than: float,
        now: float | None = None,
        connection_cutoffs: Mapping[str, float] | None = None,
        min_bytes: int = 0,
        content_types: Mapping[str, str] | None = None,
    ) -> StripResult:
        """Strip bulky base64 embedded documents in place (#47, ADR 0042 D2) — the Postgres port of the
        select → codec-transform → write-back path. Replaces each ``mfb64:v1:`` carriage value / HL7
        OBX-5 ED embed with a self-describing tombstone, keeps the message parseable, and sets
        ``documents_pruned``. Eligibility mirrors :meth:`purge_message_bodies` (per-connection-or-global
        cutoff AND not in-flight). Returns a :class:`StripResult` (counts + bytes; no PHI)."""
        stamp = time.time() if now is None else now
        inflight = [OutboxStatus.PENDING.value, OutboxStatus.INFLIGHT.value]

        async def fetch(scan_cutoff: float, after: StripCursor, limit: int) -> list[Any]:
            # BACKLOG #5651: one keyset batch on (received_at, id), so the scan stays on
            # ix_messages_received, with the cutoff and the in-flight guard on each; _fetchall
            # gives the connection back before the crypto runs. The leading >= is the index seek;
            # the OR resolves ties on received_at by id. -Infinity starts the first batch.
            at, last_id = after if after is not None else (float("-inf"), "")
            return await self._fetchall(
                "SELECT m.id, m.channel_id, m.raw, m.received_at FROM messages m"
                " WHERE m.received_at < $1"
                " AND m.received_at >= $3 AND (m.received_at > $3 OR m.id > $4)"
                " AND m.raw <> '' AND m.documents_pruned IS NULL"
                " AND NOT EXISTS (SELECT 1 FROM queue q WHERE q.message_id = m.id"
                " AND q.status = ANY($2::text[])) ORDER BY m.received_at, m.id LIMIT $5",
                scan_cutoff,
                inflight,
                at,
                last_id,
                limit,
            )

        async def write(updates: Sequence[StripUpdate]) -> list[StripUpdate]:
            # The compare-and-swap guard, and its limit, are document_strip's: its module docstring
            # states both. A failure rolls back the whole batch.
            landed: list[StripUpdate] = []
            async with self._timed_acquire() as conn, conn.transaction():
                for u in updates:
                    tag = await conn.execute(
                        "UPDATE messages SET raw=$1, documents_pruned=$2"
                        " WHERE id=$3 AND documents_pruned IS NULL AND raw=$4"
                        " AND NOT EXISTS (SELECT 1 FROM queue q WHERE q.message_id = messages.id"
                        " AND q.status = ANY($5::text[]))",
                        u.new_cell,
                        stamp,
                        u.message_id,
                        u.stored,
                        inflight,
                    )
                    if _rowcount(tag) == 1:
                        landed.append(u)
            return landed

        return await run_strip_pass(
            self._cipher,
            fetch=fetch,
            write=write,
            report=functools.partial(report_cell_tag_failures, self),
            now=stamp,
            older_than=older_than,
            connection_cutoffs=connection_cutoffs,
            min_bytes=min_bytes,
            content_types=content_types or {},
        )

    async def purge_connection_events(self, *, older_than: float, now: float | None = None) -> int:
        # #46: metadata-only rows (no body/FK) — age-DELETE on their own window (RetentionRunner-driven).
        result = await self._pool.execute("DELETE FROM connection_event WHERE ts < $1", older_than)
        return _rowcount(result)

    async def purge_search_presets(self, *, older_than: float, now: float | None = None) -> int:
        # ADR 0136 saved searches: `criteria` is a PHI-shaped needle (PHI.md §2) with no window until
        # ASVS 14.2.7. Whole-row DELETE — the criteria IS the payload and the row backs no count.
        # `updated_at`/`last_used_at` are DOUBLE PRECISION epochs here (as on SQLite/SQL Server), so the
        # comparison needs no timestamptz handling. #306: key on the LATER of last-edited and last-used.
        # Postgres' GREATEST already ignores NULL arguments (unlike SQLite's max()), so the COALESCE is
        # belt-and-braces + dialect-parity — either way a pre-#306 row (last_used_at NULL) purges on
        # `updated_at` alone.
        result = await self._pool.execute(
            "DELETE FROM search_presets"
            " WHERE GREATEST(updated_at, COALESCE(last_used_at, updated_at)) < $1",
            older_than,
        )
        return _rowcount(result)

    async def purge_reference_snapshots(
        self, *, older_than: float, declared: Collection[str], now: float | None = None
    ) -> int:
        # See Store.purge_reference_snapshots for the full contract. ADR 0006 `reference.value` is PL-2
        # and had no purge path at all before ASVS 14.2.7. Orphan-scoped: a DECLARED set is never
        # touched however old its synced_at.
        if not declared:
            # Positive-signal guard — an empty `declared` reads as "every set is abandoned" and would
            # wipe the store. Never a legitimate instruction, so it raises rather than deleting.
            raise ValueError(
                "purge_reference_snapshots requires a non-empty `declared` set; an empty one would "
                "purge every snapshot in the store. A registry declaring zero reference sets cannot "
                "authorize purging any — the caller must skip the phase instead."
            )
        rows = await self._pool.fetch(
            "SELECT name FROM reference_version WHERE synced_at < $1", older_than
        )
        candidates = [r["name"] for r in rows if r["name"] not in declared]
        deleted = 0
        for name in candidates:
            # Eligibility RE-ASSERTED inside the delete. `declared` is computed by the caller outside
            # any store lock, so a config reload can land a fresh patient-keyed snapshot between the
            # SELECT above and this statement. Postgres has no equivalent of SQLite's process-wide
            # `self._lock`, so this predicate is the ONLY thing standing between a routine reload and
            # deleting live data — do not "simplify" it away because the SELECT already filtered.
            result = await self._pool.execute(
                "DELETE FROM reference WHERE name = $1"
                " AND EXISTS (SELECT 1 FROM reference_version v"
                "             WHERE v.name = $1 AND v.synced_at < $2)",
                name,
                older_than,
            )
            count = _rowcount(result)
            if not count:
                continue  # a concurrent re-sync won the race — leave it alone
            deleted += count
            # KEEP the pointer, BUMP the version. converge_reference_cache only reloads a set whose
            # active version DIFFERS from the one this handle reflects, so leaving the version alone
            # would let every follower keep serving the purged PHI out of `_reference_cache` until the
            # process restarts — and deleting the pointer outright is worse, because converge only ever
            # adds/updates names present in a fresh read and would never notice. Bumping routes the
            # deletion through the convergence path that already exists.
            await self._pool.execute(
                "UPDATE reference_version SET row_count = 0, version = 'purged:' || version"
                " WHERE name = $1 AND version NOT LIKE 'purged:%'",
                name,
            )
            self._reference_cache.pop(name, None)
            self._reference_versions.pop(name, None)
        return deleted

    async def purge_dead_letters(
        self,
        *,
        older_than: float,
        now: float | None = None,
        connection_cutoffs: Mapping[str, float] | None = None,
    ) -> DeadLetterPurge:
        """Null the bodies of dead-lettered rows last updated before ``older_than`` (their own
        retention window). Keeps the row + ``dead`` status; blanks ``payload`` + ``last_error``.
        Ported, not stubbed. Returns a :class:`DeadLetterPurge` (BACKLOG #4996).

        **Every stage, not only outbound** (#1188, ASVS 14.2.7) — mirrors the SQLite backend. A dead
        ``ingress``/``routed`` row holds the full raw body and is neither pending nor inflight, so its
        message is body-purge-eligible: the outbound-only scope blanked ``messages.raw`` while that raw
        survived in the queue row unreachable by any sweep. :meth:`replay` re-queues such a row from its
        own payload, so it is replayable-until-purged exactly as a dead outbound row is. The stage
        predicate is dropped rather than widened to a list, so a later stage is covered by construction.

        ``connection_cutoffs`` (#34, ADR 0027) optionally overrides the cutoff per ``destination_name``
        (``float('-inf')`` = keep forever); default empty ⇒ a single global cutoff, byte-identical to
        the prior behaviour. An ingress/routed/response row has a NULL ``destination_name``, so
        ``CASE NULL WHEN ...`` matches no arm and it takes the ``ELSE`` — always the global dead-letter
        window (``dead_letter_days`` is declared on an OUTBOUND connection, so there is no inbound-keyed
        override to honour)."""
        now = time.time() if now is None else now
        # status is $1; the cutoff CASE (#34) numbers from $2 onward.
        cutoff_sql, cutoff_params, _ = _pg_cutoff_case(
            "destination_name", older_than, connection_cutoffs, start=2
        )
        # stage is $1 and status $2 for the store-once release; its cutoff numbers from $3.
        ref_cutoff_sql, ref_cutoff_params, _ = _pg_cutoff_case(
            "destination_name", older_than, connection_cutoffs, start=3
        )
        async with self._timed_acquire() as conn:  # noqa: SIM117
            async with conn.transaction():
                # BACKLOG #5740, as on SQLite: release the shared bodies these dead rows reference and
                # NULL their body_ref BEFORE blanking. This backend writes no store-once row, but a
                # restored one carries a body_ref, and a blanked payload left with it set still read as
                # replayable: its shared body (PHI) and its message's attachment were never released.
                # One statement NULLs and reports the old refs, so the decref covers exactly them.
                released = await conn.fetch(
                    "WITH r AS (SELECT id, body_ref FROM queue"
                    " WHERE stage=$1 AND status=$2 AND body_ref IS NOT NULL"
                    f" AND updated_at < {ref_cutoff_sql} FOR UPDATE)"
                    " UPDATE queue q SET body_ref=NULL FROM r WHERE q.id=r.id RETURNING r.body_ref",
                    Stage.OUTBOUND.value,
                    OutboxStatus.DEAD.value,
                    *ref_cutoff_params,
                )
                ref_counts: dict[str, int] = {}
                for r in released:
                    key = str(r["body_ref"])
                    ref_counts[key] = ref_counts.get(key, 0) + 1
                for body_hash in sorted(ref_counts):
                    await conn.execute(
                        "UPDATE shared_body SET refcount = GREATEST(0, refcount - $1) WHERE hash=$2",
                        ref_counts[body_hash],
                        body_hash,
                    )
                    await conn.execute(
                        "DELETE FROM shared_body WHERE hash=$1 AND refcount<=0", body_hash
                    )
                # As on SQLite: two statements, one count each (BACKLOG #4996).
                result = await conn.execute(
                    "UPDATE queue SET payload=''"
                    f" WHERE status=$1 AND payload <> '' AND updated_at < {cutoff_sql}",
                    OutboxStatus.DEAD.value,
                    *cutoff_params,
                )
                purged = _rowcount(result)
                cleared = _rowcount(
                    await conn.execute(
                        "UPDATE queue SET last_error=NULL"
                        f" WHERE status=$1 AND last_error IS NOT NULL AND updated_at < {cutoff_sql}",
                        OutboxStatus.DEAD.value,
                        *cutoff_params,
                    )
                )
                # #149 Phase 4 (mirrors SQLite Phase 3a): a dead row just lost its payload + body_ref, so
                # it can no longer be replayed. If that was the message's LAST replayable row, release its
                # streaming attachment here — the deferred half of the per-MESSAGE dead-row split with
                # purge_message_bodies. Runs in THIS transaction, after the blank above, so the just-purged
                # dead rows already read as non-replayable. Idempotent join-row DELETE → a re-run decrefs
                # nothing (no underflow, no premature GC of an attachment a sibling message still holds).
                rel_where, rel_params = self._attachment_release_dead_where(
                    older_than, connection_cutoffs
                )
                await self._release_message_attachments(conn, rel_where, rel_params)
        return DeadLetterPurge(bodies=purged, errors_cleared=cleared)

    async def purge_state(self, *, older_than: float, now: float | None = None) -> int:
        """Delete transform-state entries last written before ``older_than`` (ADR 0005 retention) and
        evict them from the read cache after commit. Ported, not stubbed. Returns the number purged.

        Track B Step 6b: when clustered, bump the version of each DISTINCT namespace a row was purged from
        (atomically with the delete) so a follower's converge_state_cache() re-reads it and drops the same
        keys (the version-scan reload re-seeds the surviving rows, leaving the purged keys gone). Gated, so
        single-node writes no state_version rows and stays byte-identical.

        One ``DELETE ... RETURNING`` names exactly the rows it removed (BACKLOG #5734). A SELECT of the
        expired keys followed by a separate DELETE would list a key a concurrent ``state_set`` refreshed
        between the two, so the cache would drop a key whose row survives.

        The eviction runs after the connection is released, an await later than the DELETE, so a
        same-key write that commits and publishes in that window would be evicted while its row
        survives. So a watched publish of a key, at any point from the start of the pass to its
        eviction, keeps that key cached (BACKLOG #5734). The watch belongs to this store handle. At
        least a publish of this handle's own committed writes (``_publish_state_cache``) is watched. A
        :meth:`converge_state_cache` publish, which is how a sibling engine shard's write reaches this
        process, is not: a purged key a converge pass republishes in that window is evicted whether
        or not its row survives. The reverse also holds: a converge that read a purged row before the
        DELETE and publishes it after the eviction leaves its deleted value cached until a later
        converge reseeds the namespace; the watch does not close that. Keeping a watched key is sound
        only under the cutoff premise that :meth:`~messagefoundry.store.base.QueueStore.purge_state`
        states; a cutoff near the present could keep a cached value whose row the DELETE removed."""
        now = time.time() if now is None else now
        touched: set[tuple[str, str]] = set()
        self._state_purge_watches = (*self._state_purge_watches, touched)
        try:
            async with self._timed_acquire() as conn, conn.transaction():
                rows = await conn.fetch(
                    "DELETE FROM state WHERE set_at < $1 RETURNING namespace, key", older_than
                )
                purged_keys = [(r["namespace"], r["key"]) for r in rows]
                bumped: list[tuple[str, int]] = []
                if self._cluster_state_convergence:
                    bumped = await self._bump_state_versions(conn, (n for n, _ in purged_keys), now)
            # Commit succeeded → evict the purged keys from the read-through cache.
            for ck in purged_keys:
                # `in` + `del`, not pop(): pop would decrypt each purged value just to drop it (#1174).
                if ck not in touched and ck in self._state_cache:
                    del self._state_cache[ck]
        finally:
            self._state_purge_watches = tuple(
                w for w in self._state_purge_watches if w is not touched
            )
        # Record this node's new per-namespace versions so its own converge skips re-reading them.
        self._record_own_state_bumps(bumped)
        return len(purged_keys)

    async def wal_checkpoint(self) -> None:
        """No-op on Postgres — there is no SQLite WAL to checkpoint (Postgres autovacuum/checkpointer
        manage this). Present for ``Store`` protocol completeness."""

    async def vacuum(self) -> None:
        """No-op on Postgres — autovacuum reclaims space; manual VACUUM is a DBA operation here, not
        an engine concern. Present for ``Store`` protocol completeness."""

    async def snapshot_to(self, dest_path: str | object, *, method: str = "vacuum_into") -> None:
        """**DBA-delegated** on Postgres (ADR 0049 / BACKLOG #52): the engine never takes a DB-tier
        backup of a server-DB store — ``pg_dump`` / PITR are infra-owned. Raises
        :class:`~messagefoundry.store.base.DbaDelegatedError`; the BackupRunner / ``backup`` CLI catch it
        and fall back to a config-only backup (or skip) per ``[backup].config_only_on_server_db``."""
        from messagefoundry.store.base import DbaDelegatedError

        raise DbaDelegatedError(
            "the postgres store backup is DBA-delegated (pg_dump / PITR; BACKLOG #52); the engine backs "
            "up the config bundle only on a server-DB store (set [backup].config_only_on_server_db)"
        )

    # --- store health / metrics ----------------------------------------------

    async def db_status(self) -> DbStatus:
        size = await self._fetchone("SELECT pg_database_size(current_database()) AS b")
        return DbStatus(
            path=self.path,
            size_bytes=int(size["b"]) if size and size["b"] is not None else 0,
            disk_free_bytes=None,  # a remote server's disk is not ours to stat; unmeasurable, not 0
            disk_free_status=DiskFreeStatus.NOT_APPLICABLE,
            journal_mode="postgres",
            messages=await self._count("messages"),
            events=await self._count("message_events"),
            audit=await self._count("audit_log"),
            synchronous=None,  # SQLite-only knob; Postgres WAL durability is not a per-store PRAGMA
        )

    async def table_occupancy(self) -> dict[str, bool]:
        """See :meth:`Store.table_occupancy`: the ordinary and partitioned tables in the schema
        that holds the store's own ``schema_meta`` (``pg_catalog.to_regclass`` resolves the
        unqualified name through the pool's ``search_path``), less the tables an extension owns
        (a ``pg_depend`` row of type ``e``). A table of another owner there still counts: a later
        ``provision-schema`` run under another role may have made a store table. Read from
        ``pg_catalog`` by the stored name; each probe names the schema too, because an
        unqualified name would resolve through ``pg_catalog`` first."""
        rows = await self._fetchall(
            "SELECT n.nspname AS s, c.relname AS t FROM pg_catalog.pg_class c"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
            " JOIN pg_catalog.pg_class m ON m.oid = pg_catalog.to_regclass('schema_meta')"
            " WHERE c.relkind IN ('r', 'p') AND c.relnamespace = m.relnamespace"
            " AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d"
            " WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = c.oid"
            " AND d.deptype = 'e')"
        )
        occupancy: dict[str, bool] = {}
        for row in rows:
            schema, table = str(row["s"]), str(row["t"])
            qualified = ".".join('"' + name.replace('"', '""') + '"' for name in (schema, table))
            occupancy[table] = bool(
                await self._fetchval(
                    f"SELECT EXISTS (SELECT 1 FROM {qualified}{seed_filter_clause(table)})"
                )
            )
        return occupancy

    async def integrity_check(self) -> tuple[bool, str]:
        # A connectivity probe; deep checks (amcheck / pg_amcheck) are an out-of-band DBA task.
        await self._fetchone("SELECT 1 AS ok")
        return True, "ok (postgres; deep checks are a DBA task)"

    async def connection_metrics(
        self, *, since: float, now: float | None = None, rate_window: float = 60.0
    ) -> ConnectionMetrics:
        """Aggregate per-channel inbound and per-destination outbound metrics for the connections
        dashboard (mirrors the SQLite store; outbound rows only)."""
        now = time.time() if now is None else now
        rate_since = now - rate_window

        count_rows = await self._fetchall(
            "SELECT channel_id, COUNT(*) AS read,"
            " SUM(CASE WHEN status=$1 THEN 1 ELSE 0 END) AS errored"
            " FROM messages WHERE received_at>=$2 GROUP BY channel_id",
            MessageStatus.ERROR.value,
            since,
        )
        counts = {r["channel_id"]: (r["read"], r["errored"]) for r in count_rows}
        # BACKLOG #1726: the SQLite store's loose index scan, as one string. Its result is pinned
        # against the old GROUP BY on the gated Postgres leg; its plan here is not measured.
        last_rows = await self._fetchall(_LAST_RECEIVED_SQL)
        inbound: dict[str, InboundMetrics] = {}
        for r in last_rows:
            read, errored = counts.pop(r["channel_id"], (0, 0))
            inbound[r["channel_id"]] = InboundMetrics(
                read=int(read), errored=int(errored or 0), last_at=r["last_at"]
            )
        for cid, (read, errored) in counts.items():
            inbound[cid] = InboundMetrics(read=int(read), errored=int(errored or 0), last_at=None)

        # A pass-through marker is not a delivery, so it is no edge either (BACKLOG #5614).
        dest_rows = await self._fetchall(
            "SELECT channel_id, destination_name,"
            " SUM(CASE WHEN status IN ($1,$2) THEN 1 ELSE 0 END) AS queue_depth,"
            " SUM(CASE WHEN status=$3 AND updated_at>=$4 THEN 1 ELSE 0 END) AS written,"
            " SUM(CASE WHEN status=$5 AND updated_at>=$6 THEN 1 ELSE 0 END) AS dead,"
            " MIN(CASE WHEN status=$7 THEN created_at END) AS oldest_pending_at,"
            " SUM(CASE WHEN status=$8 AND updated_at>=$9 THEN 1 ELSE 0 END) AS recent_done,"
            " MAX(CASE WHEN status=$10 THEN updated_at END) AS last_done_at"
            f" FROM queue WHERE stage=$11 AND {_NOT_PT_MARKER} GROUP BY channel_id, destination_name",
            OutboxStatus.PENDING.value,
            OutboxStatus.INFLIGHT.value,
            OutboxStatus.DONE.value,
            since,
            OutboxStatus.DEAD.value,
            since,
            OutboxStatus.PENDING.value,
            OutboxStatus.DONE.value,
            rate_since,
            OutboxStatus.DONE.value,
            Stage.OUTBOUND.value,
        )
        destinations: dict[tuple[str, str], DestinationMetrics] = {}
        for r in dest_rows:
            destinations[(r["channel_id"], r["destination_name"])] = DestinationMetrics(
                queue_depth=int(r["queue_depth"] or 0),
                written=int(r["written"] or 0),
                dead=int(r["dead"] or 0),
                oldest_pending_at=r["oldest_pending_at"],
                recent_done=int(r["recent_done"] or 0),
                last_done_at=r["last_done_at"],
            )
        return ConnectionMetrics(inbound=inbound, destinations=destinations)

    async def delivery_latency_histogram(
        self, *, buckets: Sequence[float], now: float | None = None
    ) -> Sequence[LatencyHistogram]:
        """Per-(channel_id, destination_name) delivery-latency histogram over outbound rows that
        reached status='done'. Latency = updated_at - created_at (seconds), clamped to >= 0 (clock-
        skew guard). bucket_counts are CUMULATIVE (Prometheus le semantics). Read-only; runs off the
        event loop."""
        # Only the NUMBER of CASE clauses (len(buckets)) is generated; each boundary is a BOUND
        # parameter ($n, never string-interpolated), so this is injection-safe. Bucket boundaries
        # bind to $1..$n, then stage and status take the trailing placeholders.
        n = len(buckets)
        bucket_cols = ", ".join(
            f"SUM(CASE WHEN (updated_at - created_at) <= ${i + 1} THEN 1 ELSE 0 END) AS b{i}"
            for i in range(n)
        )
        select_cols = f"{bucket_cols}, " if bucket_cols else ""
        sql = (
            "SELECT channel_id, destination_name, "
            f"{select_cols}"
            "SUM(CASE WHEN updated_at >= created_at THEN updated_at - created_at ELSE 0 END)"
            " AS sum_seconds,"
            " COUNT(*) AS cnt"
            # A pass-through marker is not a delivery (BACKLOG #5614).
            f" FROM queue WHERE stage=${n + 1} AND status=${n + 2} AND {_NOT_PT_MARKER}"
            " GROUP BY channel_id, destination_name"
            " ORDER BY channel_id, destination_name"
        )
        rows = await self._fetchall(sql, *buckets, Stage.OUTBOUND.value, OutboxStatus.DONE.value)
        return [
            LatencyHistogram(
                channel_id=r["channel_id"],
                destination_name=r["destination_name"],
                bucket_counts=tuple(int(r[f"b{i}"] or 0) for i in range(n)),
                sum_seconds=float(r["sum_seconds"] or 0),
                count=int(r["cnt"] or 0),
            )
            for r in rows
        ]

    # --- internals -----------------------------------------------------------

    async def _maybe_finalize_message(self, conn: Any, message_id: str, now: float) -> None:
        """Drive a message to its terminal disposition from its queue rows across **all** stages — the
        single source of truth for the staged-pipeline count-and-log flow (ADR 0001 Step B; the FULL
        finalizer with the ROUTED→FILTERED collapse, ported from MessageStore, not the simpler
        outbound-only one).

        H-8: takes the **per-message** finalize advisory lock (before the ``messages`` UPDATE *within
        finalize*) so per-message finalize is serialized — the lock auto-releases at the enclosing
        transaction's commit — and recomputes on a fresh snapshot, so no double-finalize. Different
        message_ids never contend. The lock is re-entrant, so a caller that pre-locks a batch in
        canonical order (:meth:`_lock_finalize_batch` in cancel_queued / the dead-letter sweeps, to
        avoid a multi-message lock-ordering deadlock) re-takes it here as a no-op.

        The message is **not** finalized while ANY row at ANY stage is still pending/inflight. Once
        nothing is in flight, in strict precedence: any **dead** row anywhere → ``ERROR``; else any
        **outbound** row exists → ``PROCESSED``; else **no rows remain** and the message is still
        ``ROUTED`` → ``FILTERED`` (every selected handler ran and produced zero deliveries), or
        ``NOT_DEPLOYED`` when a ``not_deployed`` event (#233) shows those zero deliveries were declines
        to present-but-not-deployed targets; else leave the disposition the handoff set."""
        await self._advisory_lock(
            conn, _LOCK_CLASS_FINALIZE, f"{_FINALIZE_LOCK_PREFIX}{message_id}"
        )
        rows = await conn.fetch(
            "SELECT stage, status, COUNT(*) AS n FROM queue WHERE message_id=$1 GROUP BY stage, status",
            message_id,
        )
        if any(
            r["status"] in (OutboxStatus.PENDING.value, OutboxStatus.INFLIGHT.value) for r in rows
        ):
            return  # in flight at any stage → still moving; do not finalize
        if any(r["status"] == OutboxStatus.DEAD.value for r in rows):
            status = MessageStatus.ERROR.value
        elif any(r["stage"] == Stage.OUTBOUND.value for r in rows):
            status = MessageStatus.PROCESSED.value  # all delivered (or operator-cancelled)
        elif not rows:
            # No queue rows remain. ROUTED here means every handler's transform produced zero
            # deliveries → collapse to FILTERED. UNROUTED / already-FILTERED keep their status.
            msg = await conn.fetchrow("SELECT status FROM messages WHERE id=$1", message_id)
            if msg is None or msg["status"] != MessageStatus.ROUTED.value:
                return
            # #233 (ADR 0111): NOT_DEPLOYED rather than FILTERED when every zero-delivery reason was a
            # decline to a present-but-not-deployed target — persisted as a not_deployed event in the
            # SAME handoff transaction, so it is visible here (mirrors MessageStore exactly).
            nd = await conn.fetchrow(
                "SELECT 1 FROM message_events WHERE message_id=$1 AND event=$2 LIMIT 1",
                message_id,
                NOT_DEPLOYED_EVENT,
            )
            status = (
                MessageStatus.NOT_DEPLOYED.value if nd is not None else MessageStatus.FILTERED.value
            )
        else:
            return  # only terminal non-dead non-outbound rows (shouldn't occur) — leave as-is
        await conn.execute("UPDATE messages SET status=$1 WHERE id=$2", status, message_id)


def _rowcount(command_tag: str) -> int:
    """Parse the affected-row count out of an asyncpg command tag (e.g. ``"UPDATE 3"`` → ``3``,
    ``"DELETE 0"`` → ``0``). asyncpg returns the tag string from ``Connection.execute``; the count is
    its last whitespace-separated token. Returns 0 when no trailing integer is present."""
    if not command_tag:
        return 0
    token = command_tag.rsplit(" ", 1)[-1]
    try:
        return int(token)
    except ValueError:
        return 0


#: How many statements :meth:`PostgresStore.purge_message_bodies` blanked with before BACKLOG #5739
#: made them one: the body blank, the outbound blank, the RESPONSE-token blank and reply erase
#: (already one CTE), and the event-detail blank. Its one statement gets that many
#: command_timeouts, the sum of the four budgets.
_PURGE_BLANKS: Final = 4


def _pg_cutoff_case(
    column: str,
    global_cutoff: float,
    connection_cutoffs: Mapping[str, float] | None,
    start: int = 1,
) -> tuple[str, list[Any], int]:
    """Build a ``$N``-placeholder cutoff expression for the per-connection retention override (#34,
    ADR 0027) on Postgres, numbering its binds from ``$start``.

    With no override (``connection_cutoffs`` empty/None) this returns ``("$start", [global_cutoff],
    start + 1)`` — **byte-identical** to the single global ``$1`` cutoff today. With overrides it returns
    a ``CASE <column> WHEN $a THEN $b::double precision ... ELSE $z::double precision END`` whose
    per-connection ``THEN`` cutoffs come from the map and whose ``ELSE`` is the global cutoff (a
    connection absent from the map inherits the global window). Two backlog-#106 fixes: (1) the
    ``THEN``/``ELSE`` casts — a bare ``$N`` inside a ``CASE`` result branch has no type context, so
    Postgres infers it as ``text`` and ``received_at < (CASE … text …)`` fails with
    ``operator does not exist: double precision < text``; the explicit ``::double precision`` cast fixes
    the inference. (2) a keep-forever override (``float('-inf')``) is clamped to a finite floor via
    :func:`~messagefoundry.store.store._finite_cutoff` (bindable everywhere). Returns
    ``(sql, params, next_index)`` where ``next_index`` is the first free placeholder."""
    if not connection_cutoffs:
        return f"${start}", [_finite_cutoff(global_cutoff)], start + 1
    whens: list[str] = []
    params: list[Any] = []
    idx = start
    for name, cutoff in connection_cutoffs.items():
        whens.append(f"WHEN ${idx} THEN ${idx + 1}::double precision")
        params.append(name)
        params.append(_finite_cutoff(cutoff))
        idx += 2
    params.append(
        _finite_cutoff(global_cutoff)
    )  # ELSE — connections with no override use the global window
    sql = f"(CASE {column} {' '.join(whens)} ELSE ${idx}::double precision END)"
    return sql, params, idx + 1


def _security_events_where_pg(username: str, until: float | None) -> tuple[str, list[Any]]:
    """The ``$N`` ``WHERE`` text and values for one user's security-event page and its total
    (BACKLOG #2438), shared so the two count one set. The SQLite builder states the rule, including
    the lower bound at the account's ``created_at`` (BACKLOG #1152).

    The actor prefix term lets the planner seek ``ix_audit_actor_id``, which is keyed on that
    prefix, as ``_audit_where`` does (vault BACKLOG #3120); the whole-value term decides the match."""
    params: list[Any] = [username]
    clause = (
        " WHERE left(actor, 200) = left($1::text, 200) AND actor = $1 AND action LIKE 'auth.%'"
        " AND ts >= (SELECT created_at FROM users WHERE username = $1)"
    )
    if until is not None:
        params.append(until)
        clause += " AND ts <= $2"
    return clause, params


def _append_channel_scope_pg(
    clauses: list[str],
    params: list[Any],
    column: str,
    allowed_channels: Sequence[str] | None,
) -> None:
    """Restrict ``column`` to a per-channel RBAC scope using a Postgres ``= ANY($n::text[])`` array
    bind (the dialect-correct parallel of ``store._append_channel_scope``'s ``IN (?, …)``). ``None`` =
    no restriction; an empty set = match nothing. ``column`` is a code-controlled literal."""
    if allowed_channels is None:
        return
    if allowed_channels:
        params.append(list(allowed_channels))
        clauses.append(f"{column} = ANY(${len(params)}::text[])")
    else:
        clauses.append("1=0")  # scoped to no channels
