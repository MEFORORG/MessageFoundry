# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Durable message store + queue (SQLite WAL, transactional inbox/outbox).

The store *is* the queue: persisting an inbound message and its per-destination outbox
rows in one transaction buys at-least-once delivery, retries, and replay without a
separate broker. See :mod:`messagefoundry.store.store` and docs/ARCHITECTURE.md.
"""

from __future__ import annotations

from messagefoundry.store.base import (
    AdminStore,
    AuditStore,
    AuthStore,
    KeylessAuditChainRefused,
    QueueStore,
    Row,
    SchemaDdlLockTimeout,
    SchemaLockTimeout,
    SchemaNotProvisionedError,
    Store,
    StoreLifecycle,
    StoreNotFoundError,
    open_store,
    provision_store_schema,
    sqlite_settings,
)
from messagefoundry.store.document_strip import StripResult
from messagefoundry.store.schema_verify import SchemaMismatchError
from messagefoundry.store.store import (
    AttachmentDamagedError,
    ClaimAbortPhase,
    ClaimedHeads,
    ClaimLockTimeout,
    DeadLetterPurge,
    FailOutcome,
    MessageStatus,
    MessageStore,
    OutboxItem,
    OutboxStatus,
    SecretRotationMetaRow,
    SecretRotationMetaStore,
    SessionMintContended,
    Stage,
    StreamingAttachmentsUnsupported,
    WorkerDeathOutcome,
)

__all__ = [
    "AdminStore",
    "AttachmentDamagedError",
    "AuditStore",
    "AuthStore",
    "ClaimAbortPhase",
    "ClaimLockTimeout",
    "ClaimedHeads",
    "DeadLetterPurge",
    "FailOutcome",
    "MessageStatus",
    "MessageStore",
    "OutboxItem",
    "OutboxStatus",
    "QueueStore",
    "Row",
    "SchemaDdlLockTimeout",
    "SchemaLockTimeout",
    "SchemaMismatchError",
    "SchemaNotProvisionedError",
    "SecretRotationMetaRow",
    "SecretRotationMetaStore",
    "SessionMintContended",
    "Stage",
    "Store",
    "StoreLifecycle",
    "KeylessAuditChainRefused",
    "StoreNotFoundError",
    "StreamingAttachmentsUnsupported",
    "StripResult",
    "WorkerDeathOutcome",
    "open_store",
    "provision_store_schema",
    "sqlite_settings",
]
