# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Localhost FastAPI surface for the console.

This is the *only* boundary a client uses, so in-process / local-daemon / remote
deployments are indistinguishable to the UI. Routes resolve the live :class:`Engine`
from ``app.state`` at request time (not at construction), which lets the same app object
be driven two ways:

* :func:`create_app(engine)` — bind an engine the caller already manages (embedding, and
  the async test client).
* :func:`create_managed_app(...)` — own the engine via an ASGI lifespan (the CLI server,
  and anything driven by a synchronous test client).

Authentication + RBAC are enforced whenever an :class:`AuthService` is attached, and no setting
turns an attached service off (vault BACKLOG #2825). The ``serve`` path always attaches one, on every
bind (vault BACKLOG #2719). With **no** auth attached, both factories are **fail-closed**: every
protected route is refused. Only ``allow_no_auth=True`` opens the bearer-token gates, which then
ask for no token and run a request as the full-access system identity (SYS-1). Both factories
refuse that opt-in beside an auth service or auth settings. Only embedders and tests pass it;
``serve`` never does.

The API binds localhost by default and
always serves TLS (ADR 0172): an operator-supplied certificate wins if configured, otherwise the
engine mints and reuses a self-signed pair on first run. ONE TOPOLOGY IS EXCLUDED --
``[api].tls_terminated_upstream`` with no ``[api].tls_cert_file`` declares a reverse proxy
terminating TLS in front and speaking
plaintext to the engine, and :func:`messagefoundry.api.tls.ensure_api_tls_material` returns
``None`` there, so nothing is minted; docs/SECURITY.md, Plaintext proxy hop, says when ``serve``
accepts that plaintext hop. *Always serves TLS*
does NOT mean the engine terminates TLS in every topology. Remote network exposure (opening the
bind beyond loopback) is a separate, later question from whether the hop is encrypted.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import email.message
import json
import logging
import os
import re
import shutil
import time
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Mapping, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Any, Final, Literal, NoReturn, TypeVar
from uuid import uuid4

from fastapi import (
    Body,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.telemetry import TelemetryConfig
from pydantic import PrivateAttr, TypeAdapter, ValidationError
from starlette.datastructures import MutableHeaders
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from messagefoundry import __version__
from messagefoundry.api._ui_seam import ENGINE_UI_SEAM, CoreHandlers, UiDeps
from messagefoundry.api.approval_models import (
    ApprovalInterruptRequest,
    ApprovalInterruptResult,
    ExecutingApprovalInfo,
    ExecutingApprovalList,
)
from messagefoundry.api.approvals import (
    DEFAULT_CLAIM_OWNER,
    ApprovalError,
    ApprovalGate,
    IdentityResolver,
    held_fingerprint,
    named_requester,
)
from messagefoundry.api.auth_routes import add_auth_routes
from messagefoundry.api.client_networks import ClientNetworkMiddleware
from messagefoundry.api.field_authz import (
    count_exposed,
    count_masked,
    redact_unauthorized,
    revealable,
)
from messagefoundry.api.header_floor import (
    BASELINE_SECURITY_HEADERS,
    CSP_HEADER,
    FLOOR_CSP,
    HSTS_HEADER,
    HSTS_VALUE,
    SecurityHeaderFloorMiddleware,
    hsts_notable,
    refuse_websocket,
)
from messagefoundry.api.message_scope import (
    CONNECTION_DENIED_DETAIL,
    MessageCellsRefusedError,
    MessageKeyServiceUnavailableError,
    get_scoped_message,
    read_scoped_message,
    refuse_a_channel_scoped_reader,
)
from messagefoundry.api.message_scope import audit_channel_denied as _audit_channel_denied
from messagefoundry.api.metrics import (
    METRICS_CONTENT_TYPE,
    MetricsHistory,
    render_metrics,
)
from messagefoundry.api.models import (
    POSTURE_NARROWED_TO_SCOPE,
    RELOAD_REFUSED_CHANNEL_SCOPED,
    STATIC_CREDENTIAL_HOPS_COMPLETE,
    STATIC_CREDENTIAL_HOPS_PARTIAL,
    STORE_PRIVILEGE_NOT_PROBED,
    AiChatRequest,
    AiChatResponse,
    AiPolicy,
    AlertInstanceInfo,
    AlertInstanceList,
    AlertRuleInfo,
    AlertsConfig,
    AlertSuspendRequest,
    AlertTestEmailRequest,
    AlertTestEmailResult,
    ApprovalDecisionResult,
    ApprovalList,
    ApprovalResolveRequest,
    ApprovalResolveResult,
    AttachmentInfo,
    AuditedBodySurface,
    BodySurface,
    CapturedResponseInfo,
    ChannelInfo,
    ClaimPoolInfo,
    ClaimProcInfo,
    ClusterNode,
    ClusterNodeList,
    ClusterStatus,
    ClusterStepdownRequest,
    ClusterStepdownResult,
    ConfigProvenance,
    ConnectionEventInfo,
    ConnectionEventList,
    ConnectionFlagRequest,
    ConnectionMetadata,
    ConnectionRow,
    ConnectionTestResult,
    DbInfo,
    DeadLetterList,
    DeadLetterReplayRequest,
    DeadLetterReplayResult,
    DeadLetterRow,
    DeadLetterTarget,
    DrActionResult,
    DrActivateRequest,
    DrStatus,
    EditResendRequest,
    EditResendResult,
    EngineInfo,
    EngineKpis,
    EventInfo,
    GraphEdge,
    GraphNode,
    GraphResponse,
    Health,
    IntegrityResult,
    InterpreterView,
    LogForwarderInfo,
    LogInfo,
    LogLevelInfo,
    LogLevelUpdate,
    LogSinkInfo,
    LogTailPage,
    MessageBody,
    MessageDetail,
    MessageExportRequest,
    MessageList,
    MessageResponses,
    MessageSearchRequest,
    MessageSearchResults,
    MessageSummary,
    MetricsHistoryResponse,
    MetricsHistorySample,
    OutboundPayloadInfo,
    OutboundPayloads,
    OutboxInfo,
    PendingApprovalInfo,
    PendingApprovalResponse,
    PoolInfo,
    PoolWaitInfo,
    PurgeResult,
    ReloadRequest,
    ReloadResult,
    ReplayResult,
    ResendRequest,
    ResendResult,
    SearchPresetCreateRequest,
    SearchPresetCreateResult,
    SearchPresetDeleteResult,
    SearchPresetInfo,
    SearchPresetList,
    SecurityLoosening,
    SecurityPosture,
    ServiceStatusInfo,
    StaticCredentialHopView,
    StatsResetRequest,
    StatsResetResult,
    StatsResponse,
    StorePrivilegeView,
    SystemStatus,
    TransitBoundAttestationView,
    UpdateInfo,
    UploadDeleteResult,
    UploadedFileInfo,
    UploadedFileList,
    UploadedMessageSearchRequest,
    UploadedMessagesResult,
    UploadedMessageSummary,
    UploadResendRequest,
    UploadResendResult,
    VaultPrivilegeHopView,
    VaultPrivilegeView,
)
from messagefoundry.api.multipart import (
    MultipartError,
    MultipartTooLargeError,
    parse_upload_off_loop,
)
from messagefoundry.api.outlive import (
    CANCEL_GRACE_SECONDS,
    OperationInterrupted,
    OutlivingOperations,
    cancel_grace_left,
)
from messagefoundry.api.outlive import DRAIN_TIMEOUT_SECONDS as OUTLIVING_DRAIN_SECONDS
from messagefoundry.api.paging import page_total
from messagefoundry.api.request_timeout import BODY_REFUSED_KEY, RequestTimeoutMiddleware
from messagefoundry.api.security import (
    AUTH_NOT_CONFIGURED,
    DIRECTORY_GRANTED_BY,
    AuthenticatedBeforeBodyRoute,
    ConfigWriteNotRecorded,
    ExportStopped,
    StandingRefusal,
    WebSocketAcceptGate,
    alert_sink_for,
    answers_before_body,
    authorize_ws,
    authorizes_in_body,
    bearer_token,
    client_ip,
    deadline_utc,
    enforce_phi_read_hop,
    enforce_phi_read_pacing,
    get_auth,
    open_mode,
    optional_identity,
    pending_credential_deadline,
    public_route,
    quiet_deliberate_export_stops,
    raise_deferred_monitoring_refusal,
    recheck_standing,
    recheck_standing_or_refusal,
    record_deferred_monitoring_refusal,
    refuse_from_new_address,
    refuse_undeclared_route,
    require,
    require_monitoring_read,
    require_paced,
    require_phi_read,
    require_service_cert,
    require_step_up,
    require_step_up_action,
    spend_step_up_action,
    step_up_window_live,
    undeclared_route_refusal_counts,
    ws_token,
)
from messagefoundry.api.svg_sanitize import SvgRejected, may_be_svg, sanitize_if_svg
from messagefoundry.api.tls import GeneratedPairReplaced, record_generated_pair_replacements
from messagefoundry.api.validation import (
    MAX_EVENT_KINDS,
    MAX_EXPORT_IDS,
    PAGE_BIND_MAX,
    ConnectionName,
    ControlIdFilter,
    DigestId,
    EpochSeconds,
    EventKindFilter,
    LayeredPresetIds,
    MessageTypeFilter,
    ResourceId,
    StatusFilter,
)
from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS, write_audit_soft

# NOTE: the web console (messagefoundry_webconsole) is deliberately NOT imported at module scope
# (ADR 0065 / Option B). It is a GUARDED import inside create_app's serve_ui tail (mounted via
# mount_ui), so the engine imports + boots + serves the JSON API with the console ABSENT. serve_ui-on
# behavior is preserved via seams the console installs, at least app.state.ui_csp,
# app.state.ui_ws_authorize, app.state.ui_connections_render and app.state.ui_interrupted_render
# (read by the always-on middleware, routes and handlers).
from messagefoundry.auth import Identity, Permission, Role
from messagefoundry.auth.audit_visibility import reads_audit_copies_in_the_log
from messagefoundry.auth.reconcile import (
    HOLD_REASON,
    MISCONFIGURED_ABORT,
    OUTAGE_ABORT,
    PAGING_CAP,
    PAGING_DEADLINE,
    PROBE_FAULT_ABORT,
    REFERRAL_ABORT,
    UNREACHED_ACCOUNT,
    ReconcilePlan,
)
from messagefoundry.auth.service import (
    STEP_UP_ACTION_CONFIG_RELOAD,
    STEP_UP_ACTION_CONNECTION_PURGE,
    STEP_UP_ACTION_MESSAGE_EDIT_RESEND,
    STEP_UP_ACTION_MESSAGE_EXPORT,
    STEP_UP_ACTION_MESSAGE_RESEND,
    STEP_UP_ACTION_UPLOAD_RESEND,
    AuthService,
)
from messagefoundry.auth.trust_anchors import (
    AnchorSpec,
    AnchorStoreUnavailable,
    TrustAnchorError,
    anchor_refusal,
    explicit_cause,
    make_lane_anchor_check,
    make_registry_anchor_preflight,
    make_settings_anchor_preflight,
    run_anchor_preflight,
    smtp_hop_anchor_spec,
    trust_anchor_cause,
)
from messagefoundry.auth.webauthn import configured_rp_id
from messagefoundry.config.ai_policy import (
    AiDataScope,
    AiMode,
    resolve_effective_policy,
)
from messagefoundry.config.anchor import explicit_root_value_file_guard
from messagefoundry.config.fingerprint import (
    ConfigDirMissing,
    DigestCoverage,
    describe_left_out,
    digest_coverage,
    left_out_of,
    same_digest,
)
from messagefoundry.config.memory_encryption import (
    READOUT_DISCLAIMER,
    platform_memory_encryption_readout,
)
from messagefoundry.config.models import (
    AckAfter,
    BuildupThreshold,
    ConnectorType,
    InternalErrorPolicy,
    OrderingMode,
    Priority,
    RetryPolicy,
    SaturationThreshold,
    StallThreshold,
)
from messagefoundry.config.secretprovider import (
    resolve_connector_secret,
    resolve_secret_provider,
)
from messagefoundry.config.settings import (
    AiSettings,
    AlertRule,
    AlertsSettings,
    ApiSettings,
    ApprovalsSettings,
    AuthSettings,
    BackupSettings,
    CertMonitorSettings,
    ClusterSettings,
    DrSettings,
    EgressSettings,
    IntegritySettings,
    ReferenceSettings,
    RetentionSettings,
    SandboxSettings,
    SecretRotationSettings,
    SecretsSettings,
    SecurityEnforcement,
    SecuritySettings,
    ServiceSettings,
    ServiceStatusSettings,
    ShadowSettings,
    StoreBackend,
    StoreSettings,
    TlsSettings,
    UpdateCheckSettings,
    hop_insecure_escape_downgrades,
    hop_posture_from_ai,
    keyless_opt_out_refusal,
    request_host_is_browser_origin,
    security_loosenings,
)
from messagefoundry.config.static_credentials import SETTINGS_PREFIX, static_credential_hops
from messagefoundry.config.tls_policy import (
    InsecureHopRefused,
    fips_attestation,
    kex_groups_report,
    phi_read_hop_disposition,
)
from messagefoundry.config.wiring import (
    POSSIBLY_GENERIC_DB_HOP,
    UNRESOLVED_DRIVER_REASON,
    UNRESOLVED_ECH_SIDECAR,
    ConfigDirUnlistable,
    EnvRef,
    InboundConnection,
    OutboundConnection,
    Registry,
    WiringError,
    accepted_cleartext_hops,
    attested_secure_hops,
    ech_cleartext_sidecar_hops,
    expiry_relaxed_hops,
    hostname_unchecked_hops,
    listener_trusted_proxy_hops,
    load_config,
    path_form_fhir_updates,
    query_credential_hops,
    redacted_settings,
    revocation_attested_hops,
    unverified_generic_db_hops,
)
from messagefoundry.connection_names import inbound_name_of, is_connection_name
from messagefoundry.controlchars import scrub_log_argument
from messagefoundry.integrity import run_startup_attestation
from messagefoundry.last_resort import install_loop_exception_handler
from messagefoundry.logging_guard import active_guard as active_log_guard
from messagefoundry.logging_setup import (
    LOG_LEVELS,
    LogLevelRefused,
    current_log_level,
    forwarder_status,
    level_refused_on_production,
    set_runtime_level,
)
from messagefoundry.parsing.sniff import attachment_mime_agrees
from messagefoundry.pipeline import (
    ApprovedConfig,
    ConfigDigestMismatch,
    ConfigDigestUnavailable,
    ConfigDirUnreadable,
    ConfigReloadDenied,
    Engine,
    ReloadOutcome,
)
from messagefoundry.pipeline.alert_sinks import (
    EmailTransport,
    NotifierAlertSink,
    alerts_without_email,
    notifier_from_settings,
)
from messagefoundry.pipeline.alerts import (
    STORE_RESTORED_SUBJECT,
    UNREACHED_ROLLUP_SOURCE,
    AlertSink,
    LoggingAlertSink,
    administrator_granted_alert,
    authority_seal_alert,
    authority_seal_page,
    directory_sign_in_audit_alert,
    no_enabled_administrator_alert,
    step_up_return_audit_alert,
    store_cipher_refusal_forwarder,
    store_restored_detail,
    utc_or_unknown,
)
from messagefoundry.pipeline.cert_expiry import MonitoredCert
from messagefoundry.pipeline.cluster import (
    ClusterCoordinator,
    StepdownLockTimeout,
    StepdownReleaseUnconfirmed,
    build_coordinator,
    has_promotable_sibling,
    longest_promotable_sibling_delay,
)
from messagefoundry.pipeline.connscale_shim import maybe_install_executor_shim
from messagefoundry.pipeline.dr import DrActivationError
from messagefoundry.pipeline.engine import (
    ConfigRefusedBeforeApprovalCheck,
    ConnectionFlagNotRecorded,
)
from messagefoundry.pipeline.ingress_guards import IngressGuardError, admit_resubmission
from messagefoundry.pipeline.refused_body import RefusedBodyPolicy, head_only_resubmit_refusal
from messagefoundry.pipeline.security_notify import (
    SecurityEventNotifier,
    security_notifier_from_settings,
)
from messagefoundry.pipeline.security_signals import (
    SecuritySignalThresholds,
    install_security_signals,
)
from messagefoundry.pipeline.wiring_runner import (
    DrParkedError,
    NotDeployedError,
    RegistryRunner,
    RunnerLeaseLostError,
    RunnerNotRunningError,
    ShardLaneOwnershipError,
)
from messagefoundry.privilege_probes import probe_vault
from messagefoundry.proactor_accept import guard_accepts
from messagefoundry.redaction import REFUSAL_LOG_LIMIT as _REFUSAL_LOG_LIMIT
from messagefoundry.redaction import json_loads_or_refusal, safe_exc, safe_text
from messagefoundry.remotedebug import (
    RemoteDebugPosture,
    install_remote_debug_guard,
    remote_debug_posture,
)
from messagefoundry.service_status import query_service_state
from messagefoundry.serviceenv import (
    ServiceEnvironmentRefused,
    ServiceEnvPosture,
    service_env_posture,
    service_env_start_refusal,
)
from messagefoundry.startupcode import StartupPosture, startup_posture
from messagefoundry.store import Row, open_store, sqlite_settings
from messagefoundry.store.base import (
    ATTACHMENT_CONTENT_TYPE_MAX,
    ResendError,
    Store,
    audit_write_errors,
    build_store_cipher,
)
from messagefoundry.store.cell_tag import (
    BlankCellError,
    CellTagError,
    KeylessSealedCellError,
    NonTextCellError,
    SealedBlankCellError,
)
from messagefoundry.store.content_search import (
    DEFAULT_SCAN_LIMIT as DEFAULT_CONTENT_SCAN_LIMIT,
)
from messagefoundry.store.content_search import (
    MAX_SCAN_LIMIT as MAX_CONTENT_SCAN_LIMIT,
)
from messagefoundry.store.content_search import (
    ContentSearchError,
    SearchSpec,
    make_spec,
    sends_a_needle,
)
from messagefoundry.store.crypto import (
    CipherError,
    CipherUnavailableError,
    audit_body_digests,
    gave_no_verdict,
)
from messagefoundry.store.metadata import MetadataTooDeepError, user_metadata
from messagefoundry.store.privilege import run_store_privilege_preflight
from messagefoundry.store.row_seal import (
    SealFailureThrottle,
    TransitSealUnavailableError,
    probe_row_sealer_at_start,
)
from messagefoundry.store.store import (
    VIEWED_EVENT,
    AuditAppend,
    MessageOrigin,
    OperatorAudit,
    ReingressOutcome,
    ResendOutcome,
    is_origin_actor,
)
from messagefoundry.store.transit_attestation import (
    read_transit_bound_attestation,
    transit_bound_gap,
)
from messagefoundry.transports.ai_broker import AiBrokerError, AiOpenerSlot, ai_broker_from_settings
from messagefoundry.transports.base import (
    DeliveryError,
    DestinationConnector,
    TestNotSupportedError,
)
from messagefoundry.transports.http_listener import TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS
from messagefoundry.uploads import (
    UploadAccessError,
    UploadContentError,
    UploadDamagedError,
    UploadDeleteIncompleteError,
    UploadDeleteUnconfirmedError,
    UploadedFileMeta,
    UploadError,
    UploadNotFoundError,
    UploadNotTextError,
    UploadPathError,
    UploadQuotaError,
    UploadRemoval,
    UploadRetentionRunner,
    UploadStorageUnreachableError,
    UploadStore,
    UploadTooLargeError,
    UploadUnavailableError,
    UploadUnreadableError,
    browse_messages,
    split_uploaded,
)
from messagefoundry.vault_preflight import (
    capped_detail,
    capped_refusing,
    run_vault_privilege_preflight,
)

__all__ = ["create_app", "create_managed_app"]

_RATE_WINDOW = 60.0  # seconds; window for the backlog throughput estimate
_MAX_REQUEST_BODY_BYTES = 1 * 1024 * 1024  # 1 MiB cap on HTTP request bodies (API-INPUT)
# The uploaded-logs upload routes (ADR 0134) carry a whole diagnostic file, so the 1 MiB body cap is
# raised to [store].max_upload_bytes for these paths ONLY (every other route stays at 1 MiB). Both the
# JSON-API path and the same-origin /ui path route through this one middleware.
_UPLOAD_BODY_PATHS = frozenset({"/uploads", "/ui/uploaded-logs/upload"})
# The most saved presets a single layered query may AND-compose (ADR 0136, BACKLOG #151). Bounds the
# per-preset decrypt loop + keeps the composition tractable.
_MAX_PRESET_LAYERS = 8
_CONNECTION_TEST_TIMEOUT = 35.0  # overall cap for a POST /connections/{name}/test probe (seconds)
_MAX_WS_CONNECTIONS = 64  # cap concurrent /ws/stats sockets (API-WS)
_WS_FRAME_SECONDS = 1.0  # one /ws/stats frame this often; the caller is re-resolved before each


_CONNECTION_NAME_ADAPTER: TypeAdapter[str] = TypeAdapter(ConnectionName)


def _valid_connection_name(value: str) -> bool:
    """Whether ``value`` passes the ``ConnectionName`` rule the ``reveal`` query is validated by.
    ``GET /connections`` defers its monitoring-read 429 only for a valid reveal, so a request that
    will fail validation is refused, and recorded, at the gate (vault BACKLOG #1191)."""
    try:
        _CONNECTION_NAME_ADAPTER.validate_python(value)
    except ValidationError:
        return False
    return True


#: Path prefixes whose JSON responses are served ``Cache-Control: no-store`` (ASVS 14.2.2). These are
#: the PHI-read route families — every route gated by ``require_phi_read`` and every step-up GET that
#: charges the PHI-read hop/pacing budget lives under one of them, so a browser, a proxy or any other
#: intermediary is directed never to retain a message body, a search hit, a log line or an uploaded
#: file's split messages. It is a PREFIX set on purpose: it covers a family's future members (the three
#: routes this closed — ``/search/layered``, ``/logs/tail``, ``/uploads/{file_id}/messages`` — each
#: shipped as a new member of a family whose siblings were already covered), and
#: ``tests/test_no_store_phi_coverage.py`` walks ``app.routes`` and fails if a PHI read ever lands
#: outside it. Non-GET routes under these prefixes pick the header up too, which is harmless.
#: The ``/ui`` HTML surface is covered by its own branch in the middleware below.
_NO_STORE_PREFIXES = ("/messages", "/dead-letters", "/search", "/logs", "/uploads")
#: Route path TEMPLATES (not URL prefixes) whose responses project a column ``docs/PHI.md`` rates
#: PL-1/PL-2/PL-3, but which no ``_NO_STORE_PREFIXES`` family reaches. They are gated on
#: ``monitoring:read`` / ``monitoring:diagnose`` rather than on a PHI permission, and that is the whole
#: reason they were missed: the control above is keyed to the PHI-read families, so sensitivity that
#: arrives under a different permission falls outside it. ``connection_event.reason`` and
#: ``alert_instance.reason`` are both **PL-2** free text (§2 of ``docs/PHI.md``), so these responses
#: were served with no cache directive at all. Not every member projects a stored column:
#: ``/connections`` and its metadata route carry a live field ``docs/PHI.md`` rates in prose, and
#: ``/security/posture`` is here for the reason its own comment gives.
#:
#: TEMPLATES, because ``/connections/{name}/events`` cannot be written as a prefix without blanketing
#: the whole ``/connections`` dashboard family — most of which returns no classified column. The
#: middleware reads the template off ``request.scope["route"]``, which the router populates before
#: the response starts. An exact set is safe here only because
#: ``tests/test_no_store_phi_coverage.py`` selects routes by what their response model CARRIES rather
#: than by what permission gates it: a new classified route that nobody adds here reds that guard.
#:
#: The PREFIX set above does not become redundant, and the reason is not style. A route can carry PHI
#: with NO response model to inspect: ``GET /messages/{message_id}/attachments/{attachment_id}``
#: streams raw detached-document bytes and declares no ``response_model`` at all, so no model walk can
#: ever see it. Prefixes cover the families; this set covers the classified stragglers outside them.
_NO_STORE_ROUTE_PATHS = frozenset(
    {
        "/events",
        "/connections/{name}/events",
        "/alerts/active",
        # The alert-mutation replies return the same AlertInstanceInfo, PL-2 ``reason`` included.
        "/alerts/{alert_id}/ack",
        "/alerts/{alert_id}/resolve",
        "/alerts/{alert_id}/suspend",
        "/alerts/{alert_id}/resume",
        # The dashboard row and the metadata view both carry a live ``error`` string: why the
        # connection failed to start (ADR 0031) or why the DR run-profile parked it (ADR 0048).
        # docs/PHI.md section 2 rates both fields (BACKLOG #1185). EXACT templates on purpose: a
        # ``/connections`` prefix would also stamp the start/stop/restart/flag POSTs, which return no
        # rated field.
        "/connections",
        "/connections/{name}/metadata",
        # Not a PL-rated column: the static-credential inventory (BACKLOG #1182) names every backend
        # hop on a weak credential and its peer, a map worth keeping out of a browser or proxy cache.
        # Set here, not in the route, because the web console calls the route's handler directly.
        "/security/posture",
    }
)
_log = logging.getLogger(__name__)

#: The two monitoring rows whose ``reason`` is masked until a per-item reveal (BACKLOG #2443).
_ReasonInfo = TypeVar("_ReasonInfo", ConnectionEventInfo, AlertInstanceInfo)


def _matched_route_path(request: Request) -> str | None:
    """The matched route's path TEMPLATE (``/connections/{name}/events``), or ``None``.

    The router writes the matched route into the request scope before the endpoint runs, so a
    middleware can read it from ``http.response.start`` on, never before it calls downstream.
    ``None`` covers a 404 (nothing matched) and a mount, neither of which is in
    :data:`_NO_STORE_ROUTE_PATHS`.
    """
    return getattr(request.scope.get("route"), "path", None)


def _peer_display(value: Any) -> str | None:
    """Render a connector address field for the dashboard: a literal, or an ``env()`` reference shown
    symbolically (``env:<key>``). The live value is resolved per-instance; the spec only holds the ref."""
    if value is None:
        return None
    if isinstance(value, EnvRef):
        return f"env:{value.key}"
    return str(value)


def _peer_port(type_value: str, settings: dict[str, Any]) -> tuple[str | None, int | None]:
    """Best-effort (peer, port) for a connector: MLLP host+port, or a file directory."""
    if type_value == "mllp":
        port = settings.get("port")
        port_int = None if port is None or isinstance(port, EnvRef) else int(port)
        return (_peer_display(settings.get("host")), port_int)
    if type_value == "file":
        return (_peer_display(settings.get("directory")), None)
    return (None, None)


# Display labels for the connection method/protocol. Includes types not yet built so the
# column reads well the moment a connector lands; unknown types fall back to upper-case.
_METHOD_LABELS = {
    "mllp": "MLLP",
    "file": "File",
    "tcp": "TCP",
    "soap": "SOAP",
    "rest": "REST",
    "http": "HTTP",
    "sftp": "SFTP",
    "db": "Database",
}


def _method_label(type_value: str) -> str:
    return _METHOD_LABELS.get(type_value, type_value.upper())


async def _connection_flags(engine: Engine, state: Any) -> set[tuple[str, str]] | None:
    """Every ``(name, direction)`` holding the object-of-interest flag, for the dashboard rows, or
    ``None`` when the read failed.

    The flag's one reader (BACKLOG #2623). ``tests/test_connection_flag_readers.py`` fails on a
    second in the Python it scans, by name; in the browser it only counts the literal
    ``getAttribute("data-flagged")`` in ``app.js``. No engine path reads the flag, so a read that
    fails costs the markers and never the page: a row a database writer planted that the driver
    cannot decode reads as flags unknown. It is ``None`` and not an empty set so that the console
    cannot take a failed read for an answer: an empty set would hide every row under Flagged only,
    and every toggle would post a value derived from it. Logged at WARNING once per failure run,
    because the stats socket reads this every second per console. ``state`` is the app's, so a run
    belongs to one app."""
    try:
        flags = await engine.store.list_connection_flags()
    except Exception as exc:  # noqa: BLE001 - the page outlives this read; see the docstring
        if not state.connection_flags_failing:
            _log.warning("the connection flags could not be read: %s", safe_exc(exc))
        state.connection_flags_failing = True
        return None
    state.connection_flags_failing = False
    return flags


def _row_flag(flags: set[tuple[str, str]] | None, name: str, direction: str) -> bool | None:
    """One dashboard row's ``flagged``, ``None`` when :func:`_connection_flags` read nothing."""
    return None if flags is None else (name, direction) in flags


def _outbound_down_detail(rr: RegistryRunner, name: str) -> str:
    """The 409 reason for a resend into an outbound that is not delivering — one place, because both
    resend routes ask the identical question and a second copy would drift.

    It NAMES THE CAUSE for a #122 log halt (ADR 0189), and that is the point of the helper rather than
    a nicety. "start it before resending" is the right instruction for an operator-paused lane and the
    WRONG one for a halted engine, where the same door the message points at is refused until the
    application log is writable again — a 409 that sends an operator to a control that cannot help is
    the compensating-control-on-a-false-premise shape (SDS-3.7).

    A lane a STOP holds down (BACKLOG #5701) is named too: a start with the cause unfixed would
    re-authenticate toward the partner lockout a credential STOP protects against. It does not say
    the lane stays down until an operator acts, which is false (``RegistryRunner.outbound_stop_held``
    says what else re-arms it)."""
    refused = _graph_down_detail(rr, "outbound", name)
    if refused is not None:
        return refused
    if rr.outbound_status(name) == "log_halted":
        return (
            f"outbound {name!r} is halted: this engine cannot write its application log, so nothing "
            "is being delivered anywhere — fix the log, then start the connection, then resend"
        )
    if rr.outbound_stop_held(name):
        return (
            f"outbound {name!r} is stopped: a fault halted it, such as a credential or "
            "configuration fault — fix the cause, then start the connection, then resend"
        )
    return f"outbound {name!r} is not running — start it before resending"


def _graph_down_detail(rr: RegistryRunner, kind: str, name: str) -> str | None:
    """The outbound resend's 409 reason when every start door is refused on this node, or
    ``None``: a downed graph (BACKLOG #5702), or a cluster node that lost its lease while its graph
    still runs, whose start door refuses with ``RunnerLeaseLostError`` (BACKLOG #5906). Either way
    "start it before resending" would point at a refused control. The upload resend into an
    inbound has its own text (:func:`_inbound_down_detail`), which names no other engine."""
    if not rr.running:
        return (
            f"{kind} {name!r} is not running because this engine's graph is not running "
            "(stopped, or a demoted node); resend through the engine that runs the graph"
        )
    if not rr.coordinator.is_leader():
        return (
            f"{kind} {name!r} is not running and this node no longer holds the cluster lease, so "
            "it starts no connection; resend through the leader"
        )
    return None


def _inbound_down_detail(rr: RegistryRunner, name: str) -> str:
    """The 409 reason for an upload resend into an inbound that is not running. On a downed graph
    (BACKLOG #5702) or a node that lost its cluster lease (BACKLOG #5906) it says only that this
    node refuses the resend: the start the inbound needs is refused here too, so "start it before
    resending" would point at a refused control. Otherwise it says to start the inbound."""
    if not rr.running:
        return (
            f"inbound {name!r} is not running because this engine's graph is not running "
            "(stopped, or a demoted node), so the resend is refused here"
        )
    if not rr.coordinator.is_leader():
        return (
            f"inbound {name!r} is not running and this node no longer holds the cluster lease, so "
            "the resend is refused here"
        )
    return f"inbound {name!r} is not running — start it before resending"


def _live_outbound_status(rr: RegistryRunner, name: str) -> str:
    """One outbound's live display state, gated on the runner's own ``running`` flag.

    ``outbound_status`` reports "running" for any lane ABSENT from ``_outbound_paused`` that no
    STOP holds down (BACKLOG #5701) and never reads the graph flag, so ungated it answers
    "running" on a node whose graph is down -- the ADR 0157 demoted follower, where ``_stop_graph`` stops only the runner and the API keeps serving. Display
    reads of ``outbound_status`` go through here so the rows and graph nodes built from it cannot
    disagree (BACKLOG #1568 gated the standalone row; #1814 the traffic-edge row and
    ``/graph/edges``). The literal "draining" an edge row gives an outbound the live graph no longer
    declares is NOT a read of it and is not gated here.

    ``outbound_status`` itself stays ungated on purpose: ``_outbound_down_detail`` asks it only whether
    the cause is a log halt. A log halt still surfaces here while the graph is up, because neither halt
    site clears ``_running``; only a teardown does, and a torn-down lane is honestly "stopped"."""
    return rr.outbound_status(name) if rr.running else "stopped"


def _outbound_display_status(rr: RegistryRunner, name: str, oc: OutboundConnection) -> str:
    """One declared outbound's display state, the per-lane facts first: ``not_deployed``,
    ``failed``, ``filtered``, then :func:`_live_outbound_status`. Its ``"running"`` is the only
    state in which the lane is armed to claim new rows, so the metadata row's ``running`` reads it
    (BACKLOG #5762); a ``"stopping"`` lane can still finish a row it holds. The ``/connections``
    rows and the ``/graph/edges`` nodes read it too.

    ``oc`` is the caller's own snapshot of the outbound, never re-read from ``rr.registry``: a
    reload can swap the registry between a route's snapshot and this read."""
    if not oc.deployed:
        return "not_deployed"
    if rr.outbound_failed(name):
        return "failed"
    if rr.outbound_filtered(name):
        return "filtered"
    return _live_outbound_status(rr, name)


def _backlog(depth: int, recent: int) -> float | None:
    """Estimated seconds to clear the queue: 0 if empty, None if queued but nothing draining."""
    if depth == 0:
        return 0.0
    return depth * _RATE_WINDOW / recent if recent > 0 else None


def _log_storage(log_dir: str | None) -> LogInfo | None:
    """Meter the configured app-log directory (#50): its regular-file byte total (one level, non-
    recursive — supervisors like NSSM rotate flat into one dir) plus the free space on its filesystem,
    mirroring :class:`DbInfo`'s ``size_bytes`` / ``disk_free_bytes``. **Metadata only — no file
    content is ever read** (no PHI). Blocking (``stat`` per entry + ``disk_usage``) — the caller runs
    it off the event loop, and it never raises.

    ``None`` means **no log directory is configured** (stdout-only), and nothing else. A configured
    directory always yields a :class:`LogInfo`, with ``None`` in whichever half the probe could not
    measure — the three states :class:`LogInfo` documents. Returning a bare ``None`` on a failed
    probe made a MISSING log directory indistinguishable from an engine never asked to keep one.

    The two halves are measured independently, because they fail independently: an unstattable mount
    still lets the directory be walked, and an unreadable directory still sits on a stattable drive.
    """
    if not log_dir:
        return None  # stdout-only: the one case that is genuinely "no log storage to report"
    path = Path(log_dir)
    free: int | None
    try:
        free = shutil.disk_usage(path).free
    except OSError:
        free = None  # unmeasurable, never 0 -- see DbStatus.disk_free_bytes (BACKLOG #1563)
    # `walked` stays a plain int so the accumulation type-checks: assigning None in the handler
    # below would otherwise widen the accumulator to `int | None` for the whole loop.
    total: int | None
    try:
        walked = 0
        with os.scandir(path) as entries:
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        walked += entry.stat(follow_symlinks=False).st_size
                except OSError:
                    continue  # a vanished/locked rotation file is skipped, not fatal
        total = walked
    except OSError:
        total = None  # the directory itself could not be walked -- unknown size, not an empty one
    return LogInfo(path=str(path), size_bytes=total, disk_free_bytes=free)


def _log_sink_health() -> list[LogSinkInfo]:
    """Per-sink application-log WRITE health (#122, ADR 0162) for ``GET /status``.

    In-memory only — no filesystem access, so unlike :func:`_log_storage` it cannot be defeated by the
    very unwritable directory it is reporting on, and it is safe to call on the event loop. Empty when
    logging was not configured through ``configure_logging`` (an embedding or a test)."""
    guard = active_log_guard()
    if guard is None:
        return []
    return [
        LogSinkInfo(
            sink=status.sink,
            state=status.state,
            rollovers=status.rollovers,
            last_event=status.last_event,
            last_event_at=status.last_event_at,
            rolled_aside=status.rolled_aside,
        )
        for status in guard.status()
    ]


def _log_forwarder_health() -> LogForwarderInfo | None:
    """The off-box log forwarder's health for ``GET /status`` (BACKLOG #2612), or ``None`` when no
    forwarder is configured. In-memory only, like :func:`_log_sink_health`."""
    status = forwarder_status()
    if not status.configured:
        return None
    return LogForwarderInfo(
        state=status.state,
        installed=status.installed,
        delivery_confirmed=status.delivery_confirmed,
        start_failure=status.start_failure or None,
        send_failing=status.send_failing,
        lost=status.lost,
        queued=status.queued,
        queue_dropped=status.queue_dropped,
        unsent=status.unsent,
        undeliverable=status.undeliverable,
        spool_dropped=status.spool_dropped,
        spool_skipped=status.spool_skipped,
        spool_read_errors=status.spool_read_errors,
        spool_read_faulted=status.spool_read_faulted,
    )


def _read_log_tail(
    log_dir: str | None, *, limit: int, offset: int, audit_copies: bool = True
) -> tuple[list[str], int, bool]:
    """A **redacted** page of the newest app-log file's tail for the in-console viewer (#171, ADR 0130).

    Returns ``(redacted_lines, total_lines, available)``. ``offset`` counts lines back from the END of the
    newest ``.log``/``.txt`` file (``offset=0`` = the most recent ``limit`` lines); the page is returned in
    file order (oldest-first within the window). Every line served is passed through
    :func:`~messagefoundry.support.redact.redact_log_record`, the per-line pass the support bundle's
    ``redact_log_text`` runs too, after the cross-line key-body mask
    (:func:`~messagefoundry.support.redact.mask_key_body_lines`) over the page and the lines before it
    back to where a key block covering it could begin
    (:func:`~messagefoundry.support.redact.key_body_mask_from`). The two do not mask the same text.
    At least: they pick their file with different listings, so they can read different files; the
    bundle masks across its bounded read window, and keeps the audit copies, while this reads the
    whole file and, with ``audit_copies=False``, drops them before the mask, so a key block an audit
    copy splits can be masked for one reader and print for another. A BEGIN line with no END marker
    after it masks the lines after it that read as base64 runs, such as a single word, as
    :func:`~messagefoundry.support.redact.mask_key_body_lines` says. The redaction is best-effort (a
    residual single-token identifier can survive), which is why the route is RBAC-gated + audited.
    ``available`` is False when no
    ``[logging].log_dir`` is configured or no readable log file exists, so ``/logs/tail`` degrades
    gracefully. **Blocking** (a file read + redaction pass) — the caller runs it off the event loop — and
    **never raises** (an unreadable dir/file yields an empty, unavailable page).

    ``audit_copies=False`` drops the off-box tee's audit-row copies BEFORE paging, so ``total_lines``
    and the page boundaries do not count them either (BACKLOG #1131; see
    :func:`~messagefoundry.auth.audit_visibility.reads_audit_copies_in_the_log`)."""
    from messagefoundry.auth.audit_visibility import is_audit_copy_line
    from messagefoundry.support import redact
    from messagefoundry.support.redact import redact_log_record, split_log_lines

    if not log_dir:
        return [], 0, False
    directory = Path(log_dir)
    try:
        files = [p for p in directory.iterdir() if p.is_file() and p.suffix in (".log", ".txt")]
    except OSError:
        return [], 0, False
    if not files:
        return [], 0, False
    try:
        newest = max(files, key=lambda p: p.stat().st_mtime)
        # Tolerant decode of a legacy codepage; redaction runs on the decoded text.
        text = newest.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], 0, False
    all_lines = split_log_lines(text)
    if not audit_copies:
        all_lines = [line for line in all_lines if not is_audit_copy_line(line)]
    total = len(all_lines)
    end = max(0, total - offset)  # exclusive upper bound of this page (from the end)
    start = max(0, end - limit)
    # From where a PRIVATE KEY block covering the page could begin, so a block whose BEGIN line is on
    # an earlier page still has its body masked on this one, without masking the whole file on each
    # request (BACKLOG #5550). A file with no "-----" holds no block, so it skips the scan back.
    first = redact.key_body_mask_from(all_lines, start) if "-----" in text else start
    page = redact.mask_key_body_lines(all_lines[first:end])[start - first :]
    return [redact_log_record(line) for line in page], total, True


def _cookie_secure(request: Request) -> bool:
    """Whether the session cookie ships with ``Secure`` (L5b, ADR 0068 §8): the per-request
    scheme is https, OR the operator declared the browser-facing scheme https via
    ``exposure_protected`` — the flag is computed ONCE at login, so a proxy that omits
    ``X-Forwarded-Proto`` on that one request would otherwise poison the whole session's cookie."""
    return request.url.scheme == "https" or bool(
        getattr(request.app.state, "exposure_protected", False)
    )


@answers_before_body
async def _get_engine(request: Request) -> Engine:
    # ``async`` so FastAPI runs this provider on the event loop instead of taking a thread from the
    # shared AnyIO worker pool on every request (ASVS 15.4.4, BACKLOG #1195). It must stay
    # non-blocking: a blocking call here would stall the loop instead.
    #
    # Marked because it sits AHEAD of the gate on most routes, so its 503 is what a caller with no
    # session gets from an app with no engine (vault BACKLOG #2739; see ``answers_before_body``).
    engine: Engine | None = getattr(request.app.state, "engine", None)
    if engine is None:
        raise HTTPException(status_code=503, detail="engine not started")
    return engine


def _executor_gauges(app: FastAPI) -> tuple[int | None, int | None]:
    """The B11 default-executor submit-queue depth + busy count, or ``(None, None)`` when the
    harness's instrumented boot-shim is not installed (production / every non-connscale run). Read-only
    observability for ``/stats`` wall #1; never raises."""
    executor = getattr(app.state, "connscale_executor", None)
    if executor is None:
        return None, None
    return executor.queue_depth, executor.busy


async def _get_gate(request: Request) -> ApprovalGate | None:
    """The dual-control approval gate (ASVS 2.3.5), or ``None`` when no engine is bound — then gated
    endpoints execute inline and the ``/approvals`` routes report 503. ``async`` for the reason
    :func:`_get_engine` gives."""
    return getattr(request.app.state, "approval_gate", None)


def _replay_in_scope(identity: Identity, channel_id: str | None) -> bool:
    """Whether ``identity`` may replay dead letters for ``channel_id``. A channel-scoped caller must
    name one of its own channels, because replay is not channel-filtered at the engine level. Read
    by the route at request time and by the approval gate at release, so the two cannot diverge."""
    return identity.can_access_channel(channel_id)


#: Which namespace each alert control action restarts (BACKLOG #2528).
_CONTROL_ACTION_SIDE: Final = {"restart_inbound": "inbound", "restart_outbound": "outbound"}

#: Which side of the graph raises each alert event type (BACKLOG #3378). ``"outbound"`` marks a type
#: whose emitters, read on 2026-11-22, raise it only for an outbound lane, ``"both"`` one raised
#: on both sides, ``"inbound"`` one raised only on the inbound side, and ``"none"`` one whose
#: emitters were read as keying it on something other than a connection name, a label such as a
#: sink's or ``dr_backup``; a type any emitter keys on a connection name is not ``"none"``. The
#: withholding rule is stated in docs/SECURITY.md, in the text that opens "``GET /alerts/rules``
#: shows a scoped caller", and applied in that route's ``visible()``; it binds a channel-scoped
#: caller only, since an all-channels caller sees every rule whatever the side. For a scoped
#: caller, a side recorded lower than the emitters justify (outbound above both, both above
#: inbound and none, which rank alike) lets a rule pass the side test that should fail it, in at
#: least these cases: an outbound-only type read as ``"inbound"`` or ``"none"`` (a ``"*"`` rule,
#: or one naming a connection) or as ``"both"`` (a rule naming a connection); and a type both
#: sides raise read as ``"inbound"`` or ``"none"`` (a ``"*"`` rule). A higher side only withholds
#: more, so record ``"outbound"`` when unsure, which is also how ``visible()`` reads a type missing
#: from this map, except ``"any"``, which it reads as ``"both"``. No test checks a value against
#: the emitters. A test pins the keys to
#: ``config.settings._ALERT_EVENT_TYPES``, so a new type has to be classified.
_ALERT_EVENT_SIDE: Final[Mapping[str, str]] = MappingProxyType(
    {
        # RegistryRunner._note_lane_unhealthy and _note_lane_config_fault, outbound lanes only.
        "connection_error": "outbound",
        # _maybe_alert_stall reads the OUTBOUND stage; the in-flight watch passes no stall threshold
        # to the inbound stages.
        "message_stall": "outbound",
        # Raised per stage, the inbound stages included, or by an inbound or an outbound stop.
        "connection_stopped": "both",
        "queue_buildup": "both",
        "saturation": "both",
        "lane_stuck": "both",
        # certs_from_registry keys a certificate on an inbound's or an outbound's name, and on labels
        # such as "api" that are not connection names.
        "cert_expiry": "both",
        # Keyed by the inbound's name (config.settings).
        "sandbox_worker_refused": "inbound",
        **dict.fromkeys(
            (
                "storage_threshold",
                "secret_rotation",
                "integrity_drift",
                "gcm_invocations",
                "update_available",
                "backup_failed",
                "store_privilege_warning",
                "vault_privilege_warning",
                "leadership_acquired",
                "dr_activated",
                "dr_restarted_passive",
                "initial_credential_expiring",
                "log_write_failed",
                "log_forward_failed",
                "approval_stale_requester",
                "approval_too_early",
                "approval_approver_provenance",
                "administrator_granted",
                "no_enabled_administrator",
                "audit_write_failed",
                "audit_offbox_copy_missing",
                "ad_reconcile_aborted",
                "ad_session_revoked",
                "ad_reconcile_held",
                "intake_paused",
                "config_changed",
                "crl_reload_refused",
                "signin_failure_burst",
                "access_denied_burst",
                "body_view_burst",
                "bulk_export",
                "log_level_debug",
                "posture_loosened",
                "peer_refused_burst",
                "remote_debug_refused",
                "store_restored",
                "cert_monitor_stalled",
            ),
            "none",
        ),
    }
)


async def _alert_control_action(
    engine: Engine, action: str, target: str, *, default_target: bool
) -> None:
    """Run an alert rule's ``control_action`` (#144, ADR 0128) against the running graph.

    Re-reads ``engine.registry_runner`` on each call, so it stays right across a reload that swaps
    the runner. A connection the DR run-profile parks is not restarted (vault BACKLOG #3067), nor
    an outbound whose build failed as it left that park (vault BACKLOG #3263); that is the rule
    working as designed, not a failure, so it is logged once here at INFO and nothing else
    happens. Any other error reaches the notifier, which logs it and never raises.

    ``default_target`` means the rule set no ``control_target``, so ``target`` is the event's own
    bare name, and the event does not say whether that name is an inbound or an outbound. The two
    are separate namespaces (BACKLOG #2528). So the restart runs only when the name is declared on
    the action's side and not on the other: then the event can only have come from that side. A
    name declared on both sides, or only on the other, is skipped with a WARNING that says to set
    ``control_target``. A config-load refusal cannot do this, because a rule does not know the
    graph and a reload can change it."""
    rr = engine.registry_runner
    if rr is None:
        return
    if default_target:
        wanted = _CONTROL_ACTION_SIDE.get(action)
        if wanted is None:
            _log.warning("alert control_action %s for %r skipped: unknown action", action, target)
            return
        sides = {
            side
            for side, declared in (
                ("inbound", target in rr.registry.inbound),
                # A reload-dropped outbound still draining is an outbound too (#2528 review).
                ("outbound", rr.knows_outbound(target)),
            )
            if declared
        }
        if sides != {wanted}:
            _log.warning(
                "alert control_action %s for %r skipped: the rule sets no control_target and the "
                "name is not declared as an %s connection only; set control_target",
                action,
                target,
                wanted,
            )
            return
    if action == "restart_inbound":
        if rr.inbound_filtered(target) is not None:
            # An operator start of a parked inbound overrides the profile; a rule is the engine,
            # and must not (the scheduler's gate holds the same line, BACKLOG #2067).
            _log.info(
                "alert control_action restart_inbound for %r not run: the DR run-profile parks it",
                target,
            )
            return
        if rr.inbound_stop_cut(target):
            # A stop that wanted it down failed or was cut, so it is held out; a restart would
            # retry that stop and bind it again, undoing the stop (BACKLOG #4684).
            _log.info(
                "alert control_action restart_inbound for %r not run: a stop that wanted it down "
                "did not finish and it is held out; stop or restart it to retry that stop",
                target,
            )
            return
        await _alert_restart(rr.restart_inbound, action, target)
    elif action == "restart_outbound":
        if rr.outbound_dr_failed(target):
            # Its build failed as it left the DR park (vault BACKLOG #3263). A reload or an
            # operator start builds it again; a rule firing on its own alert would only read the
            # CA again, and could alert again and fire again.
            _log.info(
                "alert control_action restart_outbound for %r not run: it failed to start at the "
                "DR activation; a reload or an operator start builds it again",
                target,
            )
            return
        try:
            await _alert_restart(rr.restart_outbound, action, target)
        except DrParkedError:
            _log.info(
                "alert control_action restart_outbound for %r not run: the DR run-profile parks it",
                target,
            )


async def _alert_restart(
    restart: Callable[[str], Awaitable[None]], action: str, target: str
) -> None:
    """``restart(target)``, logged at INFO and not raised when the runner's graph is down, as on a
    demoted follower (BACKLOG #5702), or when this cluster node lost its lease while its graph
    still runs (BACKLOG #5906). Either way the leader, if there is one, acts on its own alert."""
    try:
        await restart(target)
    except RunnerLeaseLostError:
        _log.info(
            "alert control_action %s for %r not run: this node no longer holds the cluster lease",
            action,
            target,
        )
    except RunnerNotRunningError:
        _log.info(
            "alert control_action %s for %r not run: this engine's graph is not running",
            action,
            target,
        )


def _upload_owner(meta: UploadedFileMeta) -> dict[str, str]:
    """The file and owner fields of a row the system writes for an upload it removed: the prune's,
    and the removal's after a failed creation row. Shared so the two rows cannot drift apart."""
    return {"file_id": meta.file_id, "uploader": meta.uploader, "uploader_id": meta.uploader_id}


async def _record_upload_prune(store: Store, meta: UploadedFileMeta) -> None:
    """Write the ``upload.prune`` row for one pruned upload. The retention runner and the
    save-time sweep both call this, so their rows cannot drift apart.

    BACKLOG #1224: a prune is automated and owner-blind, so the row is attributed to the system
    principal (matching pipeline/retention.py's ``retention_purge``), never to the pruned file's
    uploader, and carries no ``client``. The owner is DATA in ``detail``. Both the display name and
    the IMMUTABLE ``uploader_id`` are recorded: the file is gone, and a username is reassignable
    (BACKLOG #1225), so a row read later could otherwise name a different person than it meant."""
    await store.record_audit("upload.prune", actor="system", detail=json.dumps(_upload_owner(meta)))


async def _record_upload_create(
    store: Store, us: UploadStore, meta: UploadedFileMeta, *, actor: str, client: str | None
) -> None:
    """Write the ``upload.create`` row for a stored file, or remove the file (vault BACKLOG #3178).

    The route runs this as an outliving operation, so a request deadline does not cut the row
    short. A row that still fails, by an error or the shutdown drain's cancellation, removes the
    pair, so a failed row does not leave a stored file with no row saying who created it. At
    least two cases still can: a removal the filesystem refuses, which is logged and keeps the
    pair, and a process that dies between the save and the row.

    A failed call cannot tell a row that never landed from one that committed and then raised,
    such as by a cancellation while the store releases its connection. So the removal writes an
    ``upload.delete`` row of its own (:func:`_discard_and_record`, vault BACKLOG #3740 item 2), so
    a file a committed row names is not left removed with no row saying so, unless that row fails
    too, which is logged at ERROR. The file name is in neither row (vault BACKLOG #2619)."""
    try:
        await store.record_audit(
            "upload.create",
            actor=actor,
            detail=json.dumps(
                {"file_id": meta.file_id, "size": meta.size, "message_count": meta.message_count}
            ),
            client=client,
        )
    except BaseException:
        await _discard_and_record(store, us, meta)
        raise


#: Why :func:`_discard_and_record` removed a file, in its ``upload.delete`` row.
_UPLOAD_CREATE_ROW_FAILED: Final = "upload.create row failed"


async def _discard_and_record(store: Store, us: UploadStore, meta: UploadedFileMeta) -> None:
    """Remove a stored file whose ``upload.create`` call failed, and write its ``upload.delete``
    row (vault BACKLOG #3740 item 2). No operator asked for the removal, so, like
    :func:`_record_upload_prune`'s row, the row is the system's, with no ``client``, and its owner
    and :data:`_UPLOAD_CREATE_ROW_FAILED` are data in ``detail``. A removal the filesystem
    refused, or whose answer was not read, writes no row, since the row says the file is gone.

    It runs in the failed call's handler, often during the shutdown drain's cancellation. So the
    removal and its row run as one task through :func:`_write_through_cancel`, as a delete's do:
    the cancel waits for both only as long as that allows, and the task goes on past it and
    writes the row once the removal lands. A row that fails, or a task that ends before the
    removal answered, is logged at ERROR with its ``file_id``, and the line says which.
    ``defects=()``, because a raise here would replace the failure being handled."""
    detail = json.dumps(
        {**_upload_owner(meta), "size": meta.size, "reason": _UPLOAD_CREATE_ROW_FAILED}
    )
    removed = False

    def lost() -> str:
        shown = _lost_row("upload.delete", "system", detail)
        if removed:
            return shown
        return f"{shown}; the removal had not answered, so the file may still be stored"

    async def remove_then_row() -> None:
        nonlocal removed
        removed = await us.discard(meta.file_id)
        if removed:
            await store.record_audit("upload.delete", actor="system", detail=detail)

    await write_audit_soft(
        lambda: _write_through_cancel(remove_then_row(), lost),
        log=_log,
        message="upload %s: its upload.create row failed, and the upload.delete row for its "
        "removal was not written. Lost row: %s",
        args=lambda: (scrub_log_argument(meta.file_id), lost()),
        defects=(),
    )


def _dead_letter_replay_audit(
    *,
    actor: str | None,
    channel_id: str | None,
    destination_name: str | None,
    client: str | None,
) -> OperatorAudit[int]:
    """The ``dead_letter_replay`` row the inline route and the released replay both commit with the
    re-queue (BACKLOG #1646, #2624). Only when PHI was actually re-transmitted (review M-4)."""

    def _row(requeued: int) -> AuditAppend | None:
        if not requeued:
            return None
        return AuditAppend(
            "dead_letter_replay",
            actor=actor,
            channel_id=channel_id,
            detail=json.dumps({"destination_name": destination_name, "requeued": requeued}),
            client=client,
        )

    return _row


def _connection_purge_audit(
    *, actor: str | None, name: str, scope: str, client: str | None
) -> OperatorAudit[int]:
    """The ``connection_purge`` row the inline route and the released purge both commit with the
    cancel (BACKLOG #2624, vault BACKLOG #3217), so a failed append cancels nothing and a release
    whose append failed is recorded as 'failed'. Written UNCONDITIONALLY, cancelled=0 included
    (BACKLOG #1641): a purge that cancels nothing is still a completed destructive command, unlike
    a replay that re-transmitted nothing, and a refused purge reaches no cancel and writes no row.
    So action='connection_purge' answers "which outbound, at what scope, cancelling how many" for
    gated and ungated purges alike. A released purge's row names the REQUESTER and no ``client``,
    per _record_reload_audit's docstring. No channel_id: purge targets an outbound, which spans
    every inbound feeding it."""

    def _row(cancelled: int) -> AuditAppend:
        return AuditAppend(
            "connection_purge",
            actor=actor,
            detail=json.dumps({"connection": name, "scope": scope, "cancelled": cancelled}),
            client=client,
        )

    return _row


def _cross_channel_in_scope(identity: Identity) -> bool:
    """Whether ``identity`` may take an action no channel scope can confine, so only an unscoped
    caller may. A purge spans every inbound feeding its outbound. A reload swaps the whole graph and
    runs the config's Python, and even its dry run describes every channel (BACKLOG #3189). Read by
    each route, its core and the approval gate, like :func:`_replay_in_scope`."""
    return identity.allowed_channels is None


def _reload_refusal(identity: Identity) -> str | None:
    """The refusal ``POST /config/reload`` gives ``identity`` whatever it proves, or ``None``. The
    reload's core refuses on it and ``GET /config/provenance`` reports it as ``reload_refused``, so
    the console's form cannot disagree with the refusal (BACKLOG #3189)."""
    return None if _cross_channel_in_scope(identity) else RELOAD_REFUSED_CHANNEL_SCOPED


#: The scopes a purge admits. The JSON route's pattern is built from it and the ``_purge`` approval
#: executor refuses any other, so those two cannot disagree (vault BACKLOG #3798). The console's
#: routes keep their own literal checks.
_PURGE_SCOPES = ("top", "all")


def _purge_hold_params(name: str, scope: str, requester: str) -> dict[str, Any]:
    """What a held purge captures. The route's guard and both its rejoins read it. A repeat is
    recognised when the two are identical (vault BACKLOG #2625 with #2445), or differ only in
    ``requester``, by the rejoins.

    ``requester`` is the display name the released purge's ``connection_purge`` row is attributed
    to (vault BACKLOG #3217), the way the replay and reload holds carry theirs: the executor sees
    only these params. The route's proof-free rejoin passes ``requester_name="any"`` and the
    core's passes ``"renamed"``, so a renamed requester's repeat joins the hold they already have
    (BACKLOG #3740 item 9). The default, ``"same"``, would not. The replay and reload holds do not
    pass it, so a rename still gives those a second hold."""
    return {"name": name, "scope": scope, "requester": requester}


async def _reload_hold_params(
    engine: Engine, gate: ApprovalGate | None, config_dir: str | None, requester: str
) -> dict[str, Any]:
    """What a held reload captures; shared by the guard and the rejoin as for a purge.

    ``fingerprint`` is the content digest of the directory as it is now, so the approval names the
    bytes it releases and the release refuses any others (vault BACKLOG #2596, step 3). It is taken
    only when dual control gates the reload, and is ``None`` otherwise, because an inline reload
    holds nothing and takes its own digest. A target the reload would refuse, or one whose digest
    cannot be taken, raises one of :data:`_RELOAD_REFUSALS` here, so no hold is filed for it.

    ``value_file``, present only when the engine binds one, is the keyed binding of the environment
    value file it reads from outside the config directory, which ``fingerprint`` leaves out:
    every approver sees these params, and that file can hold credentials
    (:meth:`~messagefoundry.pipeline.engine.Engine.reload_target_approval`)."""
    gated = gate is not None and gate.gates("config_reload")
    approval = await engine.reload_target_approval(config_dir) if gated else None
    params: dict[str, Any] = {
        "config_dir": config_dir,
        "requester": requester,
        "fingerprint": None if approval is None else approval.fingerprint,
    }
    if approval is not None and approval.value_file is not None:
        params["value_file"] = approval.value_file
    return params


def _purge_target_refusal(rr: RegistryRunner | None, name: str) -> HTTPException | None:
    """Why a purge of outbound ``name`` would be refused right now, or ``None``. The route raises
    it, and the proof-free rejoin reads it first, so a repeat is told its hold id only while the
    purge it repeats would still be held (vault BACKLOG #2625). The ``_purge`` approval executor
    skips on it with this same text (vault BACKLOG #3798), so a release refuses a target the route
    refuses."""
    if rr is None:
        return HTTPException(404, f"no graph is loaded, so no outbound connection: {name}")
    if name not in rr.registry.outbound:
        return HTTPException(404, f"no such outbound connection: {name}")
    # ADR 0073: purge is owner-only on a sharded engine — a non-owning shard's quiesced signal is
    # vacuous (it never runs the lane), so it would green-light a purge racing the owner's claims.
    owner = rr.destination_owner(name)
    if owner is not None and owner != rr.registry.shard_id:
        # The engine shard before the name: a skipped release carries this text off-box, where the
        # row's detail is cut, and an outbound name can be long.
        return HTTPException(
            409,
            f"owned by engine shard {owner!r}, so stop and purge outbound {name!r} on that engine "
            "shard's API",
        )
    # BACKLOG #5792: a cluster node that does not hold the leader lease delivers nothing, so its
    # quiesced signal is vacuous the same way, and a stop there needs no lease. A purge on it would
    # cancel rows of the shared store the leader is still delivering. The single-node
    # NullCoordinator always leads. A point-in-time read, not a store fence: leadership can still
    # change before the cancel completes.
    if not rr.coordinator.is_leader():
        return HTTPException(
            409,
            "this node does not hold the cluster lease, so stop and purge outbound "
            f"{name!r} on the leader's API",
        )
    # require-stopped-before-purge (after the 404, before any approval is held for a doomed purge):
    # a running/still-"stopping" outbound may have a claimed INFLIGHT row cancel_queued cannot cancel,
    # so purge must wait until the lane is paused AND fully quiesced.
    if not rr.outbound_quiesced(name):
        return HTTPException(409, "stop the outbound and let it quiesce before purging its queue")
    return None


#: The header ``POST /alerts/{id}/suspend`` adds when the running notifier dropped the in-memory
#: mute (BACKLOG #4792): the stored suspend was written, but this process does not mute the key's
#: re-alerts. Absent when the mute was applied, and when no notifier runs, so its absence alone
#: does not show that a running notifier honors the suspend.
SUSPEND_DROPPED_HEADER = "X-MessageFoundry-Suspend"
SUSPEND_DROPPED_VALUE = "dropped-in-memory"


def _held_reply(response: Response, approval_id: str, operation: str) -> PendingApprovalResponse:
    """The 202 a dual-control hold answers, for a new request and for a rejoined repeat alike."""
    response.status_code = 202
    return PendingApprovalResponse(
        approval_id=approval_id,
        operation=operation,
        detail="held for a second approver (dual-control)",
    )


def _requester_identity_resolver(app: FastAPI) -> IdentityResolver:
    """The approval gate's way to re-read a requester's CURRENT identity at release (ASVS 8.3.2).

    Late-bound through ``app.state`` on purpose: ``create_app`` builds the gate before it attaches
    the auth service, so capturing the service at build time would capture ``None``. With no
    auth service bound it answers ``None``, and the gate then refuses the release (fail closed)."""

    async def _resolve(user_id: str) -> Identity | None:
        auth: AuthService | None = getattr(app.state, "auth", None)
        if auth is None:
            return None
        return await auth.identity_for_user_id(user_id)

    return _resolve


async def _reconcile_approvals_after_restart(gate: ApprovalGate) -> None:
    """Run :meth:`ApprovalGate.reconcile_after_restart` and never fail the start on it.

    A failure here is logged, and the start goes on. Refusing to start would cost more than that."""
    try:
        await gate.reconcile_after_restart()
    except Exception:
        _log.exception(
            "approval gate: the startup reconcile of 'executing' releases failed; the start goes on"
        )


#: BACKLOG #3191: the wall-clock budget of everything the managed lifespan does after its yield,
#: engine.stop() included. NSSM sends Ctrl+C and escalates after AppStopMethodConsole, 15000 ms
#: (scripts/service/install-service.ps1). Before the lifespan sees the shutdown, uvicorn drains the
#: open connections, for at most ``__main__._UVICORN_DRAIN_SECONDS``, the bound serve passes
#: uvicorn.run (BACKLOG #3256). This budget plus that bound, plus a cut step's grace (below) for
#: each step cut, must stay inside the window with room left for the interpreter to exit.
_SHUTDOWN_BUDGET_SECONDS: Final = 10.0
#: The share of that budget kept back for engine.stop(). Reserved, never a bound: the stop is not cut
#: short, because it ends in store.close(), and a store left open keeps a non-daemon worker thread
#: alive, which is the hang BACKLOG #2087 fixed. The stop is handed the step's bound as its budget,
#: which shortens the waits ``pipeline.engine._StopBudget`` names, as that class says; its other
#: steps are not held to it.
_ENGINE_STOP_RESERVE_SECONDS: Final = 3.0
#: The part of a step's bound handed to the step's own graceful wait, so that wait ends, and cancels
#: what it owns, before the teardown cuts the step.
_INNER_SHARE: Final = 0.8
#: How long a step cut at its bound gets to unwind its cancellation before the teardown stops waiting
#: for it and moves on, leaving it to finish or fail on its own.
_CUT_GRACE_SECONDS: Final = 0.1
#: The startup unwind's alert-state drain floor (BACKLOG #5907). The unwind's notifier drain is
#: bounded by the rest of its budget, so this is what that drain leaves the state writes.
_UNWIND_STATE_DRAIN_FLOOR_SECONDS: Final = 0.5
#: The part of the long-operations drain's share it spends waiting before it cancels, the rest being
#: the grace for the rollback arms. A policy, not derived from the drain's defaults (vault BACKLOG
#: #3740 item 17): their ratio, 0.5 s to 6 s, would leave the wait about 0.2 s under the shipped
#: budget, and cancel a reload, DR change or ``upload.create`` row that would have finished in it.
_OUTLIVING_WAIT_SHARE: Final = 0.25
#: The label the upload route runs its ``upload.create`` row under as an outliving operation. The
#: upload straggler drain settles these operations only: at least their arms start a removal, and
#: a path that runs ``_record_upload_create`` under another label drops out of that wait (vault
#: BACKLOG #3740 item 6).
_UPLOAD_CREATE_OPERATION: Final = "upload.create audit"

#: Steps the teardown stopped waiting for. The event loop holds only a weak reference to a task, so
#: this keeps one alive until it ends.
_left_running: set[asyncio.Future[object]] = set()

#: Steps :func:`_await_step` cut at their bound, so a reader can tell that cut from a cancel of the
#: step's task from elsewhere. Weak, so a step that ended is not kept alive by it.
_cut_at_bound: weakref.WeakSet[asyncio.Future[object]] = weakref.WeakSet()


@dataclass(frozen=True)
class _TeardownStep:
    """One shutdown step for :func:`_run_teardown`.

    ``floor`` is the time the step is guaranteed whatever the steps before it took. ``run`` is given
    the step's bound and returns what to await. A step that does not apply is left out of the list,
    which frees its floor. ``bounded=False`` runs the step to completion and is never cut. At least
    two steps run that way: the reap of the managed lifespan's store-reading tasks, since a task left
    running would meet the closed store, and engine.stop(), whose ``floor`` is the reserve the steps
    before it leave it."""

    label: str
    floor: float
    run: Callable[[float], Awaitable[object]]
    bounded: bool = True


def _log_late_outcome(label: str) -> Callable[[asyncio.Future[object]], None]:
    """Log how a step the teardown left running ended, since nobody else reads it."""

    def _done(work: asyncio.Future[object]) -> None:
        _left_running.discard(work)
        if not work.cancelled() and (error := work.exception()) is not None:
            _log.error("shutdown: %s failed after the teardown moved on", label, exc_info=error)

    return _done


async def _await_step(work: asyncio.Future[object], bound: float | None, label: str) -> bool:
    """Wait for one step, through any cancel of the caller, for at most ``bound`` seconds.

    A cancel of the caller is noted once and does not reach the step: the step finishes, or is cut
    at its bound, as it would have been with no cancel. At the bound the step is cancelled and gets
    :data:`_CUT_GRACE_SECONDS` to unwind; one still running then is left to end on its own. Returns
    whether the step ended on its own, so its outcome is the caller's to read. A step cut at its
    bound is added to :data:`_cut_at_bound` before it is cancelled, so a reader can tell that cut
    from a cancel of the step's task from elsewhere (BACKLOG #5907).

    The wait is asyncio.wait, never asyncio.shield: once the caller is cancelled, shield reports a
    later failure of the step to the loop's exception handler as well, so it would be logged twice
    (BACKLOG #2087, #2263)."""
    loop = asyncio.get_running_loop()
    give_up = None if bound is None else loop.time() + bound
    cut = noted = False
    while not work.done():
        remaining = None if give_up is None else give_up - loop.time()
        if remaining is not None and remaining <= 0:
            if cut:
                _log.error(
                    "shutdown: %s was still running %.2fs after it was cut; continuing the "
                    "teardown without it",
                    label,
                    _CUT_GRACE_SECONDS,
                )
                _left_running.add(work)
                work.add_done_callback(_log_late_outcome(label))
                return False
            _log.error("shutdown: %s did not finish within %.2fs; cutting it", label, bound)
            cut = True
            _cut_at_bound.add(work)
            work.cancel()
            give_up = loop.time() + _CUT_GRACE_SECONDS
            continue
        try:
            await asyncio.wait((work,), timeout=remaining)
        except asyncio.CancelledError:
            # Once per step: a cancel that is re-delivered on every pass of the loop, as an anyio
            # cancel scope does, would otherwise log a line per pass.
            if not noted:
                noted = True
                _log.warning(
                    "shutdown: cancelled during %s; it and the remaining steps run before the "
                    "cancel propagates",
                    label,
                )
    return not (cut and work.cancelled())


async def _run_teardown(steps: Sequence[_TeardownStep], budget: float) -> None:
    """Run every step in order, whatever the steps before it did (BACKLOG #3191).

    Each step runs as its own task. A step that raises, or overruns its bound and is cut, is logged,
    and the next step runs. Each bounded step gets what is left of ``budget`` after the floors of the
    steps still to come, and never less than its own floor, so a slow step spends slack and not a
    later step's share. The whole run takes at most ``budget``, plus :data:`_CUT_GRACE_SECONDS` for
    each step cut, plus whatever an unbounded step overruns its reserve by.

    A cancel of the caller reaches no step (:func:`_await_step`), and is raised once every step has
    run. So is the first other exception a step ends with that is not an :class:`Exception`: the
    steps after it still run, so engine.stop() still closes the store. KeyboardInterrupt and
    SystemExit are not among them, since asyncio raises those out of the event loop itself."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget
    current = asyncio.current_task()
    # Compared at the end, so a cancel that arrived while this ran is raised, and one already on its
    # way out when the teardown began is left to the exception carrying it.
    baseline = 0 if current is None else current.cancelling()
    later = sum(step.floor for step in steps)
    fatal: BaseException | None = None
    for step in steps:
        later -= step.floor
        bound = max(step.floor, deadline - loop.time() - later)
        # Called inside the task, so an error raised while building the awaitable is the step's
        # failure like any other, and cannot skip the steps after it.
        work = asyncio.ensure_future(_invoke(step.run, bound))
        if not await _await_step(work, bound if step.bounded else None, step.label):
            continue
        try:
            work.result()
        except asyncio.CancelledError:
            _log.error("shutdown: %s ended cancelled; continuing the teardown", step.label)
        except Exception:
            _log.exception("shutdown: %s failed; continuing the teardown", step.label)
        except BaseException as exc:  # re-raised below, once the later steps have run
            _log.exception("shutdown: %s raised; it is re-raised after the teardown", step.label)
            fatal = fatal or exc
    if fatal is not None:
        raise fatal
    if current is not None and current.cancelling() > baseline:
        raise asyncio.CancelledError


async def _invoke(run: Callable[[float], Awaitable[object]], bound: float) -> object:
    """A step's body, as the coroutine :func:`_run_teardown` runs in the step's own task."""
    return await run(bound)


def _sync(fn: Callable[[], object]) -> Callable[[float], Awaitable[None]]:
    """A synchronous call as a teardown step, so :func:`_run_teardown` guards its failure too."""

    async def _step(_bound: float) -> None:
        fn()

    return _step


def _app_drain_steps(
    app: FastAPI, store: Store | None, auth: AuthService | None, *, owns_auth: bool
) -> list[_TeardownStep]:
    """The drains an app runs at shutdown while the store is still open, in order.

    Both lifespans run them: the managed one before engine.stop(), and the one
    :func:`create_app` gives an app built around a caller's engine, before the caller stops it.

    1. Long operations (vault BACKLOG #2751-#2753): a DR activate or release, or a config reload,
       whose caller was cancelled is still running. It finishes, or is cancelled so its own
       rollback arm restores state and records 'interrupted'. Before the approval drain, because a
       released reload's outcome write follows the reload.
    2. Upload stragglers (vault BACKLOG #3180), with an upload store only: the quota-ledger calls a
       cancelled save left running, the releases they start, and the save-time sweeps that write
       ``upload.prune`` rows. After the long-operations drain, because a pair removed when its
       ``upload.create`` row failed there (vault BACKLOG #3178) is removed by that operation's
       cancellation arm. The arm can still be running when the long-operations drain stops
       waiting, as when the cancelled row's own unwind outlasts that drain's grace, so this step
       first waits, within its own wait, for the ``upload.create`` operations still running,
       and no other (vault BACKLOG #3740 item 6). A removal those start is then held as a
       straggler before the drain looks. One whose operation is still running when that wait
       ends can start after the drain returned.
       Where the long-operations drain cancelled that operation, a WARNING named it and an ERROR
       counted it as still rolling back.
    3. Every approval write the gate still has running (BACKLOG #2087), at least the outcome writes
       and the request writes (vault BACKLOG #3193), which would otherwise meet a closed store.
    4. Lock notices (BACKLOG #2216), which read and write the audit log and hand their mail to the
       security notifier, so they drain before that notifier stops.
    5. The open summary-access windows (M-5, BACKLOG #1640). Every clean restart otherwise dropped
       the open hour's PHI-summary access audit, the rows that control exists to produce.

    Each drain that has a graceful wait of its own is handed part of its bound for it, so it cancels
    what it owns before the hard bound cuts it. The gate is read through getattr, because a startup
    that failed early may not have built one, and so is the upload store, which an app with no
    ``uploads_dir`` does not have. The summary auditor is read directly: create_app
    always sets it, so a rename fails loudly inside the step's guard rather than silently skipping
    the flush."""
    outliving: OutlivingOperations = app.state.outliving_operations

    async def _outliving(bound: float) -> None:
        # _OUTLIVING_WAIT_SHARE of it waiting, the rest grace: the grace after is what lets a
        # cancelled operation's rollback arm record 'interrupted' before the store closes. With
        # the managed lifespan's full set of steps that grace is below the DR hook reap, and the
        # NSSM window leaves the budget no room to hold it. CANCEL_GRACE_SECONDS (api/outlive.py)
        # states what that costs.
        share = bound * _INNER_SHARE
        wait = min(OUTLIVING_DRAIN_SECONDS, share * _OUTLIVING_WAIT_SHARE)
        await outliving.drain(wait, grace=min(CANCEL_GRACE_SECONDS, share - wait))

    steps = [_TeardownStep("the long-operations drain", 2.0, _outliving)]
    uploads: UploadStore | None = getattr(app.state, "upload_store", None)
    if uploads is not None:
        # It usually returns at once. What it fails to drain can cost audit rows, not only quota
        # slots that go stale: a discard removal it cancels leaves a stored file with no
        # upload.create row, and a save-time sweep it cancels loses its upload.prune rows; each
        # is logged at ERROR by file_id. So it keeps the approval drain's floor. Handed a share of
        # its bound, so it cancels what it owns before the cut. It settles the upload.create rows
        # first, as item 2 above says; a DR change or reload still rolling back gets only the
        # long-operations drain's grace.
        steps.append(
            _TeardownStep(
                "the upload straggler drain",
                0.5,
                lambda b: uploads.drain_stragglers_within(
                    b * _INNER_SHARE,
                    settle=partial(outliving.settle, label=_UPLOAD_CREATE_OPERATION),
                ),
            )
        )
    gate: ApprovalGate | None = getattr(app.state, "approval_gate", None)
    if gate is not None:
        steps.append(
            _TeardownStep(
                "the approval request- and outcome-write drain",
                0.5,
                lambda b: gate.drain(b * _INNER_SHARE),
            )
        )
    if auth is not None and owns_auth:
        # close_background is the shutdown call the service names, with its own bound (its drain
        # and cancel grace, in auth/service.py). Only a bound below that cuts it before it cancels
        # its notices itself. A notice cut that way runs on: the security notifier queues it if it
        # arrives before that notifier begins to close, and refuses it after, so its row reads
        # mailed: false, or meets the closed store and logs its own failure (vault BACKLOG #3120).
        steps.append(
            _TeardownStep("the lock-notice drain", 1.0, lambda _b: auth.close_background())
        )
    elif auth is not None:
        # A service the caller owns is joined, never closed: closing it would make every later
        # notice over it run inline on the sign-in path, which #2216 moved them off. The caller
        # closes it before it stops its engine, as close_background asks.
        steps.append(
            _TeardownStep("the lock-notice drain", 1.0, lambda _b: auth.drain_background())
        )
    if store is not None:
        steps.append(
            _TeardownStep(
                # Named for its loss: the flush clears its windows before it writes them, so a cut
                # loses every row not yet written.
                "the summary-access flush (a cut loses the unwritten windows' audit rows)",
                0.5,
                lambda _b: app.state.summary_auditor.flush(store),
            )
        )
    return steps


def _managed_teardown_steps(
    app: FastAPI,
    engine: Engine,
    store: Store,
    auth: AuthService | None,
    *,
    background: Sequence[asyncio.Future[None]],
    upload_retention_runner: UploadRetentionRunner | None,
    security_notifier: SecurityEventNotifier | None,
    remove_security_signals: Callable[[], None],
    notifier: NotifierAlertSink | None,
) -> list[_TeardownStep]:
    """The managed lifespan's shutdown steps, in order, each optional one left out when its part
    was never built. A function of its own so a test can pin the order and count the bounded
    steps against the real list (vault BACKLOG #3740 items 15 and 16)."""
    steps: list[_TeardownStep] = []
    if notifier is not None:
        # BACKLOG #5909: first, before any drain, so no control_action restart begins during a
        # drain and takes the reload lock engine.stop() then waits on. stop_control's docstring
        # says what happens to a restart already under way. A synchronous call cannot overrun, so
        # it is never cut and adds no cut grace to the budget.
        steps.append(
            _TeardownStep(
                "the alert control callback's removal",
                0.0,
                _sync(lambda: notifier.stop_control()),
                bounded=False,
            )
        )
    if upload_retention_runner is not None:
        # Handed part of its bound, so the runner's own wait ends, names any unaudited file and
        # cancels the sweep before the teardown cuts it. With the managed set of steps that bound
        # is below the runner's own default wait, which then never runs in full here.
        steps.append(
            _TeardownStep(
                "the upload retention runner's stop",
                0.5,
                lambda b: upload_retention_runner.stop(timeout=b * _INNER_SHARE),
            )
        )
    # return_exceptions absorbs both our cancellation AND any exception a task that died earlier
    # stored (review M-33).
    steps.append(
        _TeardownStep(
            "the store-reading tasks",
            0.1,
            lambda _b: asyncio.gather(*background, return_exceptions=True),
            # Never cut, as before: a task left running here would meet the store that
            # engine.stop() closes.
            bounded=False,
        )
    )
    steps += _app_drain_steps(app, store, auth, owns_auth=True)
    # BACKLOG #2623: a connection flag write whose caller was cancelled still commits its row.
    # Drained here, under the budget, rather than by the 5 s wait engine.stop() runs when no drain
    # ran first. Draining closes the engine's gate, and engine.stop() then gives a write still
    # running only a 1 s late wait, inside its reserve. Handed _INNER_SHARE of its bound, so its
    # wait ends before the step is cut; the wait never cancels a write. A small floor, since the
    # gate closes at once and most shutdowns have no write running. The embedded lifespan
    # (create_app(engine=...)) has no such step, so its caller's engine.stop() runs the 5 s wait,
    # outside the reserve that lifespan's budget assumes.
    steps.append(
        _TeardownStep(
            "the config-write drain",
            0.25,
            lambda b: engine.drain_config_writes(b * _INNER_SHARE),
        )
    )
    if security_notifier is not None:
        # It drains queued user emails, and records a notice it could not send in the audit log,
        # so it closes while the store is open, after the lock notices that hand it mail (BACKLOG
        # #3191).
        steps.append(
            _TeardownStep(
                "the security notifier's close", 0.25, lambda _b: security_notifier.aclose()
            )
        )
    # This takes the observers off. An unpinned cluster node's posture inverse is not raised here,
    # with the graph still serving: engine.stop() raises it through Engine.on_graph_stopped, and
    # gives that write a bounded chance before the store closes.
    steps.append(_TeardownStep("the security-signal removal", 0.05, _sync(remove_security_signals)))
    steps.append(
        _TeardownStep(
            "engine.stop()",
            _ENGINE_STOP_RESERVE_SECONDS,
            lambda bound: engine.stop(budget_seconds=bound),
            bounded=False,
        )
    )
    # B11: the harness-only instrumented executor (None in production and other tests). The engine
    # is stopped, so no more to_thread work: a non-blocking shutdown is clean.
    shim_executor = getattr(app.state, "connscale_executor", None)
    if shim_executor is not None:
        steps.append(
            _TeardownStep(
                "the instrumented executor's shutdown",
                0.05,
                _sync(partial(shim_executor.shutdown, wait=False)),
            )
        )
    if notifier is not None:
        # Last, after the engine quiesces, so a final connection_stopped or queue_buildup alert
        # still drains.
        steps.append(_TeardownStep("the alert notifier's close", 0.5, lambda _b: notifier.aclose()))
    return steps


async def _unwind_failed_start(
    store: Store | None, notifier: NotifierAlertSink | None, engine: Engine | None = None
) -> None:
    """Close what the managed lifespan opened before its startup failed, ahead of engine.start()
    (BACKLOG #5907). The engine never started, so it is not stopped: the store is closed directly.
    ``store`` is None when the store's open is what failed; the notifier is then drained under the
    same bounds, so a hung alert host cannot hold the failed start open either.
    The security signals are not removed here: their install is the guarded span's last statement,
    so no failure the guard catches comes after it. The alert control callback is not cleared
    either: it is wired only after engine.start(), so no failure this unwinds comes after it.

    Each part is a :func:`_run_teardown` step, so a cancel that arrives during the unwind, or one
    re-delivered on every await as an anyio cancel scope does, reaches no step and the store, when
    there is one, still closes; the cancel is raised once the steps have run, so it waits for the
    bounded drains below rather than cutting them. The notifier is started before it is drained,
    so an alert raised before it would normally have started (the reason the start failed) is
    sent. With a store, its alert-state writes are then given a bounded drain, as engine.stop()
    gives them, so the alert that explains the refusal is recorded before the store closes.

    The delivery drain is bounded, so a blackholed webhook or SMTP host cannot hold the store open
    past NSSM's stop window (#1257). With a store, its bound is the unwind's budget less the
    alert-state drain's floor; with none, the state drain is left out and its bound is the whole
    budget. Either way it is not the shutdown teardown's notifier floor. A crash loop pages on
    every attempt (#2597), and a tight cut would drop the page that explains this refusal. The test
    that pins #2597, test_the_alert_fires_even_when_the_start_then_fails, fails at or after
    engine.start(), so it runs the managed teardown, not this. The drain's own wait ends at
    _INNER_SHARE of its bound, before the teardown would cut it. Once _run_teardown returns or
    raises, and after the lease release below, it logs the ERROR :func:`_log_unwind_undelivered`
    describes, for the alerts not confirmed delivered, with what it can tell of what ended the
    close. A failure to read the counts or to log is itself logged, and never replaces an
    exception the unwind is raising. Logged there rather than in the step, so a loop stall that
    lets the teardown cut the step before its own wait ends cannot lose it. A step the teardown
    left running past its cut grace may still change the count after it is read.
    NotifierAlertSink._handle says what that count holds, the same rule on a cut as on a drain that
    ends in time. A send slower than the drain's own wait, from a relay that is slow rather than
    blackholed, is cut the same way, so the alert that explains the refusal can be lost to that
    cut, under the same counting rule. A blackholed webhook does not hold the alert being sent from
    a healthy email relay, though an alert queued behind it is still lost to the cut
    (NotifierAlertSink's docstring). A send still running at the cut is named by transport in
    NotifierAlertSink._cut_sends's WARNING. The cut does not end every send:
    NotifierAlertSink._cut_sends and the _BackgroundDispatcher docstring say which run on.

    On every way out, once the steps have run, an engine built before the failure releases its
    lease on the Transit pools, with no wait for their running calls (BACKLOG #3929); only the
    count's ERROR above comes after it."""
    budget = _SHUTDOWN_BUDGET_SECONDS - _ENGINE_STOP_RESERVE_SECONDS
    steps: list[_TeardownStep] = []
    close = _UnwindNotifierClose()
    if notifier is not None:

        async def _close_notifier(bound: float) -> None:
            notifier.start()
            close.step = asyncio.current_task()
            close.bound = bound
            close.wait = bound * _INNER_SHARE
            # Read in the step, before its first await, so the count below covers a send the
            # teardown's own cut reached. Guarded, so a sink whose read raises is still drained and
            # the steps after this one still run; the count then names the cut sends as unknown
            # whenever the close did not finish.
            try:
                close.sends_cut_before = notifier.sends_cut
            except Exception:
                close.read_failed = True
                _log.exception(
                    "startup unwind: the alert notifier's cut-send count could not be read"
                )
            try:
                async with asyncio.timeout(close.wait) as deadline:
                    await notifier.aclose()
            except TimeoutError:
                if not deadline.expired():
                    close.failed = True
                    raise
                close.own_cut = True
            except Exception:
                close.failed = True
                raise
            else:
                close.finished = True

        steps.append(
            _TeardownStep(
                "the alert notifier's close",
                budget - _UNWIND_STATE_DRAIN_FLOOR_SECONDS,
                _close_notifier,
            )
        )
    if notifier is not None and store is not None:
        # Left out with no store: the sink was never given one, so it has no state write to drain,
        # and the delivery drain keeps the floor.
        steps.append(
            _TeardownStep(
                "the alert-state drain",
                _UNWIND_STATE_DRAIN_FLOOR_SECONDS,
                lambda b: notifier.drain_state(b * _INNER_SHARE),
            )
        )
    if store is not None:
        # Never cut: a store left open keeps aiosqlite's non-daemon worker alive (#1257).
        steps.append(
            _TeardownStep("the store's close", 0.0, lambda _b: store.close(), bounded=False)
        )
    try:
        await _run_teardown(steps, budget)
    finally:
        try:
            if engine is not None:
                await engine.release_transit_pools(0.0)
        finally:
            # After the release, so a reporting failure cannot cost the lease. Guarded, so it
            # cannot replace an exception the unwind is raising, a cancel included.
            if notifier is not None:
                try:
                    _log_unwind_undelivered(notifier, close)
                except Exception:
                    _log.exception(
                        "startup unwind: the undelivered alert count could not be read or logged"
                    )


@dataclass
class _UnwindNotifierClose:
    """What the startup unwind's notifier step saw, read after the teardown (BACKLOG #5907)."""

    #: The step's task, once it runs, read against the steps the teardown cut at their bound.
    step: asyncio.Task[Any] | None = None
    bound: float = 0.0
    wait: float = 0.0
    #: None until the step reads it; a sink whose read raised leaves it None, and sets read_failed.
    sends_cut_before: int | None = None
    read_failed: bool = False
    own_cut: bool = False
    #: Whether the close returned before the drain's own wait ended.
    finished: bool = False
    #: Whether the close raised an Exception other than its own wait's timeout.
    failed: bool = False


def _log_unwind_undelivered(notifier: NotifierAlertSink, close: _UnwindNotifierClose) -> None:
    """The startup unwind's one ERROR for alerts not confirmed delivered (BACKLOG #5907 item 6).

    Logged at least when that count is not zero; when a drain cancel reached a running send
    (NotifierAlertSink.sends_cut) at a zero count, since a send cut beside one that took the alert
    leaves no count; and when the cut sends are unknown and the close did not finish. Only a drain
    cancel adds to ``sends_cut``, so its rise is read whether or not the step saw its cut: a step
    the teardown cut and left running past its grace has not seen it yet. The reasons it names for
    what ended the close include at least the drain's own wait, with that wait, and the teardown's
    cut, with the step's bound. The teardown's cut is read from where :func:`_await_step` records
    it, so a cancel of the step's task or of the drain from elsewhere is not called a cut. When
    ``sends_cut`` could not be read, before the close or here, the cut sends are named as an
    unknown number, never as zero; no shipped sink's read raises. A close that raised an Exception
    is named as failed, with its cut sends unknown, and a step that never took its count is named
    as not started, never as having ended sends.
    Counts only: an alert's content can carry a partner's text (docs/PHI.md)."""
    before = close.sends_cut_before
    read_failed = close.read_failed
    sends_cut = 0
    if before is not None:
        try:
            sends_cut = notifier.sends_cut - before
        except Exception:
            _log.exception("startup unwind: the alert notifier's cut-send count could not be read")
            read_failed = True
    teardown_cut = close.step is not None and close.step in _cut_at_bound
    # With the cut sends unknown, a close that did not finish may have cut a running send, so it is
    # logged even at a zero count rather than read as having cut none.
    unknown_cut = read_failed and not close.finished
    if not (sends_cut or notifier.undelivered or unknown_cut):
        return
    cut_sends = "an unknown number of" if read_failed else str(sends_cut)
    reason = ""
    if teardown_cut:
        reason = (
            f"the teardown cut the alert notifier's close at its {close.bound:.2f}s bound, "
            f"cutting {cut_sends} running send(s); "
        )
    elif close.own_cut:
        reason = (
            f"the alert notifier did not drain within {close.wait:.2f}s, "
            f"cutting {cut_sends} running send(s); "
        )
    elif sends_cut:
        reason = f"the alert notifier's drain was cancelled, ending {sends_cut} running send(s); "
    elif unknown_cut and close.failed:
        reason = "the alert notifier's close failed, so the number of sends it cut is unknown; "
    elif unknown_cut:
        reason = (
            "the alert notifier's close did not finish, ending an unknown number of running "
            "send(s); "
        )
    elif before is None and not read_failed:
        reason = "the alert notifier's close did not start, so no cut-send count was taken; "
    _log.error(
        "startup unwind: %s%d alert(s) not confirmed delivered", reason, notifier.undelivered
    )


@asynccontextmanager
async def _embedded_lifespan(app: FastAPI) -> AsyncIterator[None]:
    """The lifespan :func:`create_app` gives an app built around a caller's engine.

    The caller starts and stops the engine. At start, this runs
    :meth:`ApprovalGate.reconcile_after_restart`, before the app serves an approval, except while
    the claim owner is not known (below). At shutdown it runs the same drains the managed lifespan
    runs before engine.stop() (:func:`_app_drain_steps`, BACKLOG #3191), so a caller that stops its
    engine after the app has shut down does not close the store under an outcome write, notice or
    audit row those drains wait for. Each drain is bounded, and work past its bound can still meet
    the closed store. The lock notices of an auth service the caller passed in are waited
    for, not closed: the service is the caller's, which closes it with
    :meth:`AuthService.close_background` before it stops its engine. A caller that passes its own
    ``lifespan`` replaces this one and runs these steps itself, with the store open.

    Before the engine holds its graph the claim owner may not be known. The gate then puts the
    reconcile off until a queue list finds the owner known, and does not fix the default, so the
    app's later claims still carry the engine shard's own name (BACKLOG #3252). A release made
    before the engine holds its graph fixes the default for the app's life, so start the engine
    before serving approvals."""
    # create_app installs this only beside an engine, and always builds the gate then.
    await _reconcile_approvals_after_restart(app.state.approval_gate)
    try:
        yield
    finally:
        # The caller still has its engine to stop, so its reserve is left out of this budget.
        await _run_teardown(
            _app_drain_steps(
                app, app.state.engine.store, getattr(app.state, "auth", None), owns_auth=False
            ),
            _SHUTDOWN_BUDGET_SECONDS - _ENGINE_STOP_RESERVE_SECONDS,
        )


def _build_approval_gate(
    engine: Engine,
    settings: ApprovalsSettings,
    *,
    resolve_identity: IdentityResolver | None = None,
    alert_sink: AlertSink | None = None,
    outliving: OutlivingOperations,
) -> ApprovalGate:
    """Build the approval gate and register the high-value operations dual-control can hold. Each
    executor re-runs its captured operation on approval (params are JSON, persisted at request time).

    Each registration names the permission its endpoint demands, plus the channel-scope check where
    the endpoint has one, so the gate can re-check the REQUESTER at release (ASVS 8.3.2). Keep each
    pair in step with the route that raises the request: the route checks at request time, the gate
    at release, and a divergence would let one of the two pass what the other refuses."""

    def _claim_owner() -> str | None:
        # BACKLOG #1562: read on use, not here, because the engine shard id is known only once
        # the engine holds its graph. Until then this answers None, "not known yet", rather than
        # the default, which the gate would otherwise fix for life: an embedded engine shard whose
        # app started before its graph would then share "engine" with its siblings (#3252).
        identity = engine.instance_identity
        if identity is not None:
            return identity
        if engine.filters_its_graph and engine.registry_runner is None:
            return None  # an engine shard whose graph has not loaded yet
        return DEFAULT_CLAIM_OWNER  # no engine shard and no cluster node

    async def _node_liveness(node_id: str) -> bool | None:
        # BACKLOG #1562: the interrupt route's heartbeat tier. The same `fresh` verdict the
        # stepdown reads (BACKLOG #1509); a node no longer in the table has no fresh heartbeat.
        coordinator = engine.coordinator
        if not coordinator.is_clustered():
            return None  # this engine reads no cluster heartbeats
        return any(m.node_id == node_id and m.fresh for m in await coordinator.cluster_members())

    gate = ApprovalGate(
        engine.store,
        settings,
        resolve_identity=resolve_identity,
        alert_sink=alert_sink,
        claim_owner=_claim_owner,
        node_liveness=_node_liveness,
    )
    # A released reload runs inside the approve request, so it outlives that request's deadline the
    # way the inline route's does (vault BACKLOG #2753). Required, so the lifespan's drain sees it.

    async def _replay(p: Mapping[str, Any]) -> dict[str, Any]:
        # BACKLOG #1646: write the same dead_letter_replay row the inline route writes, so an
        # auditor filtering on the action name sees the released replays too.
        channel_id = p.get("channel_id")
        destination_name = p.get("destination_name")
        # `.get` with no refusal, unlike _purge and _config_reload below, which refuse a hold naming
        # no requester (named_requester): a request persisted before the guard started capturing
        # that key carries none. The actor is the REQUESTER,
        # matching the inline row; no `client` accompanies it, per _record_reload_audit's docstring
        # (ADR 0150).
        requester = p.get("requester")
        # BACKLOG #2624: the row commits with the re-queue, so a failed append re-queues nothing
        # and the gate's ASVS 2.3.3 compensation records a replay that did not run as 'failed'.
        # Before this the row was a second write after the re-queue, logged on failure (#1940).
        requeued = await engine.replay_dead(
            channel_id=channel_id,
            destination_name=destination_name,
            audit=_dead_letter_replay_audit(
                actor=str(requester) if requester else None,
                channel_id=channel_id,
                destination_name=destination_name,
                client=None,
            ),
        )
        # A zero-requeue release writes no row; approval.approved carries {"requeued": 0}.
        return {"requeued": requeued}

    async def _purge(p: Mapping[str, Any]) -> dict[str, Any]:
        # Load-bearing dual-control guard (findings #1/#4/#11): ApprovalGate.approve runs THIS executor
        # directly (purge_connection is NOT re-entered on the release path), and it claims the row
        # ('executing', BACKLOG #1562) BEFORE executing, so the route's preconditions must be
        # re-checked HERE (_purge_target_refusal below). Vault BACKLOG #3798 decides each refusal by
        # whether the operator can clear it. Since ASVS 2.3.3 the gate compensates a raise by rolling
        # the row to 'failed' and auditing it, so a raise no longer strands it, but a precondition
        # the operator can clear is a retryable miss, not a failed operation, so it SKIPS. A hold
        # that nothing can clear RAISES, because 'failed' is then true.
        #
        # Vault BACKLOG #3217: the connection_purge row is attributed to the REQUESTER, so a hold
        # whose params carry none is refused before anything runs, rather than released as a
        # destructive purge whose row names no actor. The gate refuses such a hold before its claim
        # (requires_requester below, release_blocked 'params_no_requester', the same test), so
        # this one is reached only if that registration flag is dropped; its raise would then reach
        # the gate's compensation as 'failed'. Every hold the route files carries the key
        # (_purge_hold_params), so this is a guard, not a migration path.
        requester = named_requester(p)
        if requester is None:
            raise ApprovalError(
                409,
                "this purge request records no requester, so its connection_purge row could not "
                "name who ran it; it was not run",
            )
        # Vault BACKLOG #3798: a scope or outbound name the route does not admit is a stored row no
        # request filed. No operator act clears it, and reading such a scope as "all" would cancel
        # every queued row, so it raises. 422 is the approve route's "the released operation was
        # refused". approval.failed names only the error type, so the log line says why.
        scope, name = p.get("scope"), p.get("name", "")
        if scope not in _PURGE_SCOPES or not is_connection_name(name):
            _log.warning("released purge refused: its stored outbound or scope is not valid")
            raise ApprovalError(
                422,
                "this purge request records no valid outbound or scope, so what it would cancel "
                "is not known; it was not run",
            )
        # A retryable miss, so it skips fail-closed and records cancelled=0/skipped in the approval
        # audit: the operator clears the cause the refusal names, then re-requests.
        refusal = _purge_target_refusal(engine.registry_runner, name)
        if refusal is not None:
            return {"cancelled": 0, "skipped": str(refusal.detail)}
        cancelled = await engine.store.cancel_queued(
            None,
            name,
            top_only=(scope == "top"),
            # The row's contract: _connection_purge_audit.
            audit=_connection_purge_audit(actor=requester, name=name, scope=scope, client=None),
        )
        return {"cancelled": cancelled}

    async def _config_reload(p: Mapping[str, Any]) -> dict[str, Any]:
        # ADR 0041 D2: a held config:deploy is re-executed here, on the second approver's release. It
        # is a NON-dry-run reload (a dry_run is never held — it swaps nothing), so propagate=True bumps
        # the cluster config version exactly like the inline path. The captured config_dir is replayed
        # verbatim; the loader re-confines it to an allowed reload root (ConfigReloadDenied -> a 422
        # refusal, below). The same fingerprint-bearing config_reload audit row is written so the
        # released reload is bound to the bytes that actually loaded (defeating attribution-laundering).
        config_dir = p.get("config_dir")
        # Read BEFORE the reload (BACKLOG #1940): a raise after the swap would reach the gate's
        # compensation and record a reload that ran as 'failed'. The gate refuses a hold naming no
        # requester before its claim (requires_requester below), so this refusal, as the purge's,
        # is reached only if that flag is dropped; it keeps a row naming no actor from being written.
        actor = named_requester(p)
        if actor is None:
            raise ApprovalError(
                409,
                "this reload request records no requester, so its config_reload row could not "
                "name who ran it; it was not run",
            )
        # Vault BACKLOG #2596, step 3: the release loads only the bytes the approval named. A hold
        # with no usable digest (held_fingerprint) binds to None, which matches nothing. The gate
        # refuses such a hold before its claim (requires_fingerprint below, release_blocked
        # 'params_no_fingerprint', vault BACKLOG #3192), so None reaches this only if that flag is
        # dropped. It is then refused, with reason no_approved_digest where the release reaches
        # the digest check.
        # On a store that holds a key the params are sealed with the rest of the request, so a
        # writer to pending_approvals who changes the digest leaves a request the gate refuses
        # (vault BACKLOG #2592).
        approval = ApprovedConfig(held_fingerprint(p), p.get("value_file"))
        # reload_detail for parity with the inline route (BACKLOG #1111): a released reload that
        # swapped the graph and then failed a follow-on step must report the same degraded outcome
        # the inline path reports, or dual control would be the quieter of the two.

        async def _apply() -> dict[str, Any]:
            try:
                # BACKLOG #1940: the row's write never raises after the swap; see
                # _record_reload_audit.
                outcome, failures = await _reload_and_record(
                    engine,
                    config_dir,
                    actor=actor,
                    client=None,
                    approval=approval,
                )
            except Exception as exc:  # noqa: BLE001 - a reload's faults are audited too (#3157)
                # BACKLOG #2034 / vault BACKLOG #2459: a release the engine refuses records the row
                # the inline route records, with the inline route's detail text, rather than
                # escaping the approve route as a 500. That covers a bad config or trust anchor, and
                # a directory that vanished or left the reload roots between the hold and the
                # release. The gate still marks the approval failed. No `client`: see
                # _record_reload_audit.
                #
                # Always 422 here, never the inline 403 or 404: on the approve route those two
                # already mean "you cannot approve your own request" and "no such approval request",
                # and the web console words them that way. 422 is the approve route's "the released
                # operation was refused".
                #
                # The row names the requester either way and differs from an inline one only by its
                # NULL client, so this line names the release too. Type name only, never the text:
                # for a 404 or 422 refusal, or a reload_fault, _audit_refused_reload logs the
                # redacted text itself.
                _log.warning("released config reload refused: %s", type(exc).__name__)
                _status, answer = await _audit_refused_reload(
                    engine, exc, actor=actor, requested=config_dir, dry_run=False
                )
                raise ApprovalError(422, answer) from exc
            return _reload_result(engine, outcome, failures, dry_run=False).model_dump()

        # A cancelled approve records 'interrupted' in the gate (#1562), and this reload goes on to
        # write its own config_reload row rather than stopping with intake half swapped. A refusal
        # raised inside _apply is part of that operation too, so a timed-out approve does not cut
        # its row short. A shutdown drain that cancels the operation stops it: a cancel during the
        # reload writes config_reload_interrupted (vault BACKLOG #2753), and one during the
        # config_reload or refusal row's write waits a bounded time for it (_write_through_cancel,
        # BACKLOG #3157 item 4, which says when the row can still be lost).
        return await outliving.run(_apply(), "released config reload")

    async def _config_reload_before_claim(_p: Mapping[str, Any]) -> None:
        # BACKLOG #5906: a node that RegistryRunner.lease_lost reads as lease-lost refuses the
        # reload. Asked here, before the gate's claim, so the request is not spent and can be
        # released on the leader; the gate writes approval.node_refused against the approver.
        # Past the claim the same refusal is compensated to 'failed' and that approval is spent.
        # A point in time read: leadership lost after it and before the runner's second read is
        # refused by the reload itself, and the approval is then marked failed; leadership lost
        # after that second read is not refused (RegistryRunner.reload).
        rr = engine.registry_runner
        if rr is not None and rr.lease_lost:
            raise ApprovalError(503, _LEASE_LOST_RELEASE_DETAIL)

    def _replay_params_in_scope(identity: Identity, p: Mapping[str, Any]) -> bool:
        channel_id = p.get("channel_id")
        return _replay_in_scope(identity, channel_id if isinstance(channel_id, str) else None)

    gate.register(
        "dead_letter_replay",
        "Replay dead-lettered deliveries",
        _replay,
        permission=Permission.MESSAGES_REPLAY,
        in_scope=_replay_params_in_scope,
    )
    gate.register(
        "connection_purge",
        "Purge queued deliveries to an outbound connection",
        _purge,
        permission=Permission.MESSAGES_PURGE,
        in_scope=lambda identity, _p: _cross_channel_in_scope(identity),
        requires_requester=True,
    )
    gate.register(
        "config_reload",
        "Reload the live config graph (config:deploy)",
        _config_reload,
        permission=Permission.CONFIG_DEPLOY,
        in_scope=lambda identity, _p: _cross_channel_in_scope(identity),
        requires_requester=True,
        requires_fingerprint=True,
        before_claim=_config_reload_before_claim,
    )
    return gate


def _posture_security(state: Any, visible: Callable[[str], bool] | None = None) -> SecuritySettings:
    """The ``[security]`` a posture reading judges. BACKLOG #1989: when serve stashed its resolved
    settings, ``[security]`` is read from THAT object, the one the static-credential hops come from, so
    every part of a reading uses one ``[security]``. On the serve path the two stashes are the same
    object; off it they can differ.

    ``visible`` (:func:`_posture_visible`) narrows it for a channel-scoped reader (BACKLOG #3189).
    The static-credential opt-outs are the one ``[security]`` value keyed by connection name, and
    an opt-out ``visible`` hides is dropped."""
    cred_settings = getattr(state, "static_credential_settings", None)
    if cred_settings is not None:
        security: SecuritySettings = cred_settings.security
    else:
        security = getattr(state, "security", None) or SecuritySettings()
    if visible is None:
        return security
    accepted = {
        name: reason
        for name, reason in security.static_credential_accepted.items()
        if visible(name)
    }
    return security.model_copy(update={"static_credential_accepted": accepted})


def _posture_visible(
    identity: Identity, runner: RegistryRunner | None
) -> Callable[[str], bool] | None:
    """Which per-connection report names a posture reader is shown, or ``None`` for an unscoped
    reader, who is shown every one (BACKLOG #3189). A channel-scoped reader is shown only an inbound
    in its own scope that the running graph holds, the connections dashboard's rule: an outbound
    spans channels, and a ``FhirLookup`` is no channel. A ``settings:`` static-credential name is a
    service-settings hop, which names no connection, so it is shown. Names are read as
    :func:`~messagefoundry.connection_names.inbound_record_name` spells them."""
    if identity.allowed_channels is None:
        return None

    def shown(record: str) -> bool:
        if record.startswith(SETTINGS_PREFIX):
            return True
        name = inbound_name_of(record)
        if name is None or runner is None or not identity.can_access_channel(name):
            return False
        # Read at each call, not once: a reload swaps runner.registry, and the readers this
        # filters read the graph at their own call, after the route's awaits.
        return name in runner.registry.inbound

    return shown


def _posture_loosenings(
    state: Any,
    engine: Engine,
    runner: RegistryRunner | None,
    *,
    graph: Registry | None = None,
    graph_env_values: Mapping[str, Any] | None = None,
    remote_debug: RemoteDebugPosture,
    startup: StartupPosture,
    service_env: ServiceEnvPosture,
    security: SecuritySettings,
    visible: Callable[[str], bool] | None = None,
) -> tuple[list[tuple[str, str]], str | None]:
    """The active ``security_loosenings()`` entries and the scope note, read off ``state``, plus
    the ``allow_no_auth`` open mode, which is an app opt-in rather than a setting.

    ``GET /security/posture`` and the start's ``config_loaded`` audit row (vault BACKLOG #2597) both
    call this, so the row records the list the route would report. ``runner`` and the three process
    readings (vault BACKLOG #2700 / #2701 / #2595) are passed in rather than read here, so a caller that
    also reports them elsewhere reads each once, ``security`` (:func:`_posture_security`) among them.

    ``visible`` is :func:`_posture_visible` for a channel-scoped reader (BACKLOG #3189). Each
    per-connection entry then names only the connections it allows, the scope note says the list is
    narrowed, and an entry left with no connection is dropped.

    The per-connection entries are read off ``graph``, or off ``runner``'s live graph when no
    ``graph`` is passed. The start passes the graph its snapshot took, so a reload that swaps the
    graph before its row is written cannot change what the row says the start loaded (vault BACKLOG
    #3076). ``graph_env_values`` are the ``env()`` values that graph resolves against, taken with it,
    so a DATABASE hop's ``env()`` dialect and an ``env()`` endpoint ``url`` read as the route reads
    them off the runner. With none, the dialect reads as unresolved and the ``url`` as its literal
    default. The settings-scoped entries are the same for either graph: a reload
    changes no settings."""
    store = getattr(state, "store_settings", None) or StoreSettings()
    cred_settings = getattr(state, "static_credential_settings", None)
    # #1008: the store-principal privilege OBSERVATION the serve lifespan stashed, or None when no
    # preflight ran in this process; the registry then reports nothing for it.
    store_privilege = getattr(state, "store_privilege", None)
    gate = getattr(state, "approval_gate", None)
    # [store]/[auth] carry posture switches too (ADR 0148: one posture, loosen only), so the registry
    # needs them to report a COMPLETE list. Vault BACKLOG #3215: the [auth] limits are read off the
    # attached service first, since that is what enforces them. An app built with
    # create_app(engine, auth=service) stashes no settings, and the defaults read in their place
    # named none of the embedder's loosened limits. With no service, the same stash-or-default
    # pattern as `store` above.
    auth_service: AuthService | None = getattr(state, "auth", None)
    auth_settings = (
        auth_service.settings
        if auth_service is not None
        else getattr(state, "auth_settings", None) or AuthSettings()
    )
    # #323 layer 3: [alerts] carries the SMTP-hop deviation (cleartext / verification off). Same
    # stash-or-default pattern — settings-scoped, so this route reports it completely even with no
    # graph loaded, unlike the connection-scoped cleartext_accepted set below.
    alerts_settings = getattr(state, "alerts_settings", None) or AlertsSettings()
    if visible is not None and any(rule.id is not None for rule in alerts_settings.rules):
        # BACKLOG #6638 item 1: a rule's id is operator free text that may name a connection, and
        # GET /alerts/rules shows a channel-scoped caller no id, so the reminder entry labels each
        # rule by its position alone for such a reader.
        alerts_settings = alerts_settings.model_copy(
            update={
                "rules": [rule.model_copy(update={"id": None}) for rule in alerts_settings.rules]
            }
        )
    # BACKLOG #1004: [secret_rotation] carries the store DEK's calendar-expiry opt-out. Same
    # stash-or-default pattern — settings-scoped, so this route reports it completely with no graph.
    secret_rotation_settings = (
        getattr(state, "secret_rotation_settings", None) or SecretRotationSettings()
    )
    # BACKLOG #1179: [api] carries the plaintext upstream-hop acknowledgement. Read off the
    # resolved settings serve stashed, the #1989 object; an app built without them (the
    # embedding/test path) reports the shipped [api] defaults, which acknowledge nothing.
    api_settings = cred_settings.api if cred_settings is not None else ApiSettings()
    # Vault BACKLOG #2385: the docs routes are built from create_app's own argument, not from
    # [api]. So what THIS app serves is read off the app, as allow_no_auth is below, and it wins
    # in both directions over a stashed [api] value the app was not built with.
    serves_docs = getattr(state, "expose_docs", None)
    if serves_docs is not None and serves_docs != api_settings.expose_docs:
        api_settings = api_settings.model_copy(update={"expose_docs": serves_docs})
    # ADR 0153 + #333 + the 2026-09-24 hop attestation + ADR 0173: the connection-scoped
    # deviations. Read LIVE off the running graph (so a reload is reflected) — this route is where
    # an operator learns a cleartext hop is being crossed by declaration, an expired certificate is
    # being honoured, a generic DB hop has no TLS mode or one pinned to no TLS, a hop is attested secure, or a
    # revocation refusal is attested away, and a stale or absent list would understate the
    # posture. An engine with no
    # registry runner (an embedding, or an app queried before start) cannot see them at all, so it
    # DECLARES that in `loosenings_scope` rather than returning a settings-only subset that reads as
    # the whole posture — the same discipline `messagefoundry security show` follows. A narrowed
    # list for a channel-scoped reader is declared there the same way (BACKLOG #3189).
    registry = graph if graph is not None else (runner.registry if runner is not None else None)

    def keep(names: list[str]) -> list[str]:
        return [name for name in names if visible is None or visible(name)]

    def hops(reader: Callable[[Registry], list[tuple[str, str]]]) -> list[str]:
        return [] if registry is None else keep([name for name, _ in reader(registry)])

    cleartext_hops = hops(accepted_cleartext_hops)
    expired_hops = hops(expiry_relaxed_hops)
    hostname_hops = hops(hostname_unchecked_hops)
    # A DATABASE dialect given as env() is resolved against the values the graph builds with, so a
    # hop is listed as generic only when it resolves to generic. One the values cannot resolve keeps
    # the reader's marker beside its name, because this entry keeps names only and its text states
    # that each named hop is generic. A passed graph comes with its own values, which the start's
    # snapshot took beside it; the live graph's are the runner's.
    db_env_values = (
        graph_env_values
        if graph is not None
        else (runner.env_values if runner is not None else None)
    )
    # An env() url is read against the same values, so the entry names the URL the build dials
    # (vault BACKLOG #3766 items 14 and 15).
    query_hops = hops(partial(query_credential_hops, env_values=db_env_values))
    db_hops = (
        []
        if registry is None
        else [
            f"{name} ({marker})" if marker else name
            for name, reason in unverified_generic_db_hops(registry, env_values=db_env_values)
            for marker in [
                next(
                    (
                        m
                        for m in (POSSIBLY_GENERIC_DB_HOP, UNRESOLVED_DRIVER_REASON)
                        if reason.startswith(m)
                    ),
                    None,
                )
            ]
            # Narrowed on the bare name, before any marker is added.
            if visible is None or visible(name)
        ]
    )
    attested_hops = hops(attested_secure_hops)
    revocation_hops = hops(revocation_attested_hops)
    # Vault BACKLOG #2571. Both readers below resolve env() against the same values as the
    # DATABASE hops above. A name the values cannot resolve keeps the reader's marker, because the
    # entry keeps names only and its text states that each named connection takes the loosening.
    path_form_hops = (
        []
        if registry is None
        else [
            f"{name} ({note})" if note else name
            for name, note in path_form_fhir_updates(registry, env_values=db_env_values)
            # Narrowed on the bare name, before any marker is added.
            if visible is None or visible(name)
        ]
    )
    ech_hops = (
        []
        if registry is None
        else [
            f"{name} ({note})" if note == UNRESOLVED_ECH_SIDECAR else name
            for name, note in ech_cleartext_sidecar_hops(registry, env_values=db_env_values)
            # Narrowed on the bare name, before any marker is added.
            if visible is None or visible(name)
        ]
    )
    # BACKLOG #5525: an HTTP listener's trusted_proxies, read against the same values. Its note,
    # "range" or "possibly", is kept beside the name, since the entry's text keys on it.
    listener_proxy_hops = (
        []
        if registry is None
        else [
            f"{name} ({note})" if note else name
            for name, note in listener_trusted_proxy_hops(registry, env_values=db_env_values)
            # Narrowed on the bare name, before any marker is added.
            if visible is None or visible(name)
        ]
    )
    notes: list[str] = []
    if registry is None:
        notes.append(
            "settings only — no connection graph is loaded on this engine, so the per-connection "
            "cleartext_accepted / tls_allow_expired / tls_check_hostname / url_query_credential / "
            "generic-ODBC-DATABASE-TLS / tls_hop_attested / "
            "tls_revocation_attested / FHIR update_url_form / http ECH sidecar / HTTP listener "
            "trusted_proxies declarations are "
            "NOT included "
            "(see `messagefoundry check`, which reports all but the HTTP listener "
            "trusted_proxies; those are reported only here, on an engine with a graph)"
        )
    if visible is not None:
        # With no graph too: the [security] opt-outs keyed by connection are still narrowed.
        notes.append(POSTURE_NARROWED_TO_SCOPE)
    loosenings_scope = "; ".join(notes) or None
    pairs = list(
        security_loosenings(
            security,
            store,
            auth_settings,
            alerts_settings,
            secret_rotation_settings,
            cleartext_hops=cleartext_hops,
            expiry_relaxed_hops=expired_hops,
            hostname_unchecked_hops=hostname_hops,
            query_credential_hops=query_hops,
            unverified_db_hops=db_hops,
            attested_hops=attested_hops,
            revocation_attested_hops=revocation_hops,
            path_form_fhir_hops=path_form_hops,
            ech_cleartext_sidecar_hops=ech_hops,
            api=api_settings,
            # BACKLOG #2489, vault #3123: the dual-control dwell, expiry and held list, read off the
            # gate that enforces them.
            approvals=gate.settings if gate is not None else ApprovalsSettings(),
            # BACKLOG #2227, #2008: a short or zero warn_days is named, and so is a long interval.
            # The managed lifespan stashes the live section. An app built without it (an
            # embedding, or a test) is read at the shipped default, the stash-or-default rule
            # [secret_rotation] follows above. KNOWN GAP: such an engine may run no cert monitor at
            # all, and this then reads it as on.
            cert_monitor=getattr(state, "cert_monitor_settings", None) or CertMonitorSettings(),
            # Vault BACKLOG #2302: the cleartext-archive escape, off the [backup] section the
            # managed lifespan stashed. The same stash-or-default rule: an app built without it
            # is read at the shipped default, which names nothing.
            backup=getattr(state, "backup_settings", None) or BackupSettings(),
            # Vault BACKLOG #2983: the secret provider's Vault revocation attestation, off the
            # [secrets] section the managed lifespan stashed. The same stash-or-default rule.
            secrets=getattr(state, "secrets_settings", None) or SecretsSettings(),
            # BACKLOG #2193 slice (e): the AI endpoint's revocation attestation, off the [ai]
            # section create_app stashed. The same stash-or-default rule.
            ai=getattr(state, "ai", None) or AiSettings(),
            store_privilege=store_privilege,
            # BACKLOG #1905: read off the LIVE store -- settings cannot know what audit_log holds.
            audit_chain_unkeyed=engine.store.audit_chain_unkeyed(),
            remote_debug=remote_debug,
            startup=startup,
            service_env=service_env,
            listener_trusted_proxy_hops=listener_proxy_hops,
        )
    )
    # Vault BACKLOG #3062: the open mode is an app opt-in, not a setting, so the registry above
    # cannot see it. The check the request-time gates make decides it: no service, and the flag.
    # A service beside the flag still requires sign-in, so no entry is added for it.
    if open_mode(state):
        pairs.append(
            (
                "allow_no_auth",
                "no auth service is attached, and the app opted in with allow_no_auth=True. The "
                "permission-gated API routes answer a caller with no credentials. The audit trail "
                "names no person",
            )
        )
    return pairs, loosenings_scope


# The degraded-step label _record_reload_audit adds when the graph swapped and its config_reload
# audit row failed (BACKLOG #1940). It sits beside the engine's own labels in ReloadResult.failures.
_RELOAD_AUDIT_STEP = "audit"

#: The actor on a cluster convergence reload's ``config_reload`` row (vault BACKLOG #3076). No user
#: asked for that reload, so the row names the system in the ``system:<task>`` form the key rotation
#: uses. Its ``initiator`` key says the same thing, and a user cannot set that key by naming an
#: account to match.
_CONVERGENCE_ACTOR = "system:cluster-convergence"
_CONVERGENCE_INITIATOR = "cluster_convergence"
#: The key on a convergence row's detail naming the digest the initiating node stored with the
#: row's ``config_version``: its ``fingerprint``, ``scheme`` and any ``unreadable_files``, so a
#: reader can compare it with the row's own ``fingerprint`` as a start compares two digests. Absent
#: when that digest is not known (vault BACKLOG #3109).
_INITIATOR_DIGEST = "initiator_digest"


@dataclass(frozen=True, slots=True)
class _LoadedConfig:
    """What the engine reports as loaded, as an audit row names it: the directory, the engine
    shard, the connection counts and the ADR 0041 D1 fingerprint.

    The start takes one with :meth:`read` right after its first load, and both its comparison and
    its ``config_loaded`` row use that one (vault BACKLOG #2838). A cluster convergence reload can
    swap the graph before the row is written, and a live read at the write would then name the
    reloaded graph as the one the start loaded. When the start cannot take one, its row names
    nothing rather than a live read; see :func:`_record_reload_audit`.

    A reload's row is built from that reload's own outcome with :meth:`of` (vault BACKLOG #2257), a
    convergence reload's included (vault BACKLOG #3076, #3109). So no row reads the engine's graph,
    directory or digest at the write. What a row does read at the write includes at least the
    cluster node id, which is fixed for the life of the process, and, for the ``superseded``
    checks, which ask about the live state on purpose, the loaded fingerprint's identity (a
    reload's row) and the live graph's identity (the start's row). The start row and a cluster
    convergence reload's row also read the settings the app stashed, and the store's audit-chain
    keying, for their loosenings (vault BACKLOG #3814); a reload changes none of the settings."""

    directory: str | None
    shard: str | None
    inbound: int
    outbound: int
    fingerprint: Mapping[str, object] | None
    #: The graph object itself. An applied reload swaps it for a new one before it rebinds the
    #: fingerprint, so comparing it by identity sees a reload still in flight. The start's row uses
    #: that; a reload's row does not, since an in-flight reload may still roll back (vault BACKLOG
    #: #2257; see :func:`_record_reload_audit`).
    registry: Registry | None
    #: The ``env()`` values ``registry`` resolves against, taken with it, so the start row's
    #: loosenings resolve a DATABASE hop's ``env()`` dialect as ``GET /security/posture`` does.
    #: ``None`` when the snapshot did not take them, as a reload's row does not. They include
    #: secret values, so they are kept out of the repr and of equality.
    env_values: Mapping[str, Any] | None = field(default=None, repr=False, compare=False)

    @classmethod
    def _of(
        cls,
        directory: Path | None,
        registry: Registry | None,
        fingerprint: Mapping[str, object] | None,
        env_values: Mapping[str, Any] | None = None,
    ) -> _LoadedConfig:
        # A reload rebinds the fingerprint rather than editing it; the copy keeps the snapshot safe
        # even if that changes. The values are copied for the same reason.
        return cls(
            directory=str(directory) if directory else None,
            shard=registry.shard_id if registry else None,
            inbound=len(registry.inbound) if registry else 0,
            outbound=len(registry.outbound) if registry else 0,
            fingerprint=dict(fingerprint) if fingerprint is not None else None,
            registry=registry,
            env_values=dict(env_values) if env_values is not None else None,
        )

    @classmethod
    def read(cls, engine: Engine) -> _LoadedConfig:
        """The engine's live state now."""
        rr = engine.registry_runner
        return cls._of(
            engine.running_config_dir,
            rr.registry if rr else None,
            engine.loaded_config_fingerprint,
            rr.env_values if rr else None,
        )

    @classmethod
    def of(cls, outcome: ReloadOutcome) -> _LoadedConfig:
        """What an applied reload itself loaded, read off its own outcome (vault BACKLOG #2257), so
        the row names that reload's graph whatever the engine runs by the time it is written."""
        return cls._of(outcome.directory, outcome.registry, outcome.fingerprint)

    def swapped(self, engine: Engine) -> bool:
        """Whether the engine's graph is no longer the one this snapshot read: a reload has
        swapped it, or is part way through doing so."""
        rr = engine.registry_runner
        return (rr.registry if rr else None) is not self.registry


async def _reload_or_record_interruption(
    engine: Engine,
    config_dir: str | None,
    *,
    actor: str,
    client: str | None,
    approval: ApprovedConfig | None = None,
) -> ReloadOutcome:
    """A real (non-dry-run) reload with ``propagate=True``, which records its own cancellation.

    The routes run a reload so that a request deadline does not cancel it (``api/outlive.py``),
    which leaves at least a shutdown that still can. ``RegistryRunner.reload`` then rolls intake back
    to the previous graph, and this writes a ``config_reload_interrupted`` row before the
    cancellation goes on (vault BACKLOG #2753), so the attempt is not missing from the audit log.
    Its detail does not claim either graph is live: a cancellation after the swap committed, in a
    follow-on step, leaves the new graph serving. ``GET /config/provenance`` says which one is."""
    try:
        return await engine.reload_detail(
            config_dir, dry_run=False, propagate=True, approval=approval
        )
    except asyncio.CancelledError:
        try:
            await engine.store.record_audit(
                "config_reload_interrupted",
                actor=actor,
                detail=json.dumps({"requested": config_dir, "dry_run": False}),
                client=client,
            )
        except Exception as exc:
            _log.warning(
                "config reload: cancelled, and the config_reload_interrupted audit row could not "
                "be written: %s",
                safe_exc(exc),
            )
        raise


def _reload_result(
    engine: Engine, outcome: ReloadOutcome, failures: list[str], *, dry_run: bool
) -> ReloadResult:
    """A reload's answer, one shape for the inline route and a released hold, so dual control is
    never the quieter of the two (BACKLOG #1111, #3015). The names come from a callback and are made
    text, so validating them cannot raise after the swap, which would report a reload that ran as
    failed (BACKLOG #1940)."""
    registry = outcome.registry
    runner = engine.registry_runner
    names = outcome.restart_required
    return ReloadResult(
        inbound=len(registry.inbound),
        outbound=len(registry.outbound),
        routers=len(registry.routers),
        handlers=len(registry.handlers),
        running=bool(runner and runner.running),
        dry_run=dry_run,
        degraded=outcome.applied and bool(failures),
        failures=failures,
        restart_required=None if names is None else [str(name) for name in names],
    )


async def _reload_and_record(
    engine: Engine,
    config_dir: str | None,
    *,
    actor: str,
    client: str | None,
    approval: ApprovedConfig | None = None,
) -> tuple[ReloadOutcome, list[str]]:
    """Apply a real reload and write its ``config_reload`` row from that reload's own outcome
    (vault BACKLOG #2257). The inline route and the released executor share this; only the executor
    passes ``approval`` (see :meth:`Engine.reload_detail`).

    A refusal the reload raises propagates, with nothing swapped and no row written here. Returns
    the outcome and the failed steps to report, ``audit`` among them when the row was lost."""
    outcome = await _reload_or_record_interruption(
        engine, config_dir, actor=actor, client=client, approval=approval
    )
    failures = await _record_reload_audit(
        engine,
        actor=actor,
        client=client,
        failed_steps=outcome.failed_steps,
        loaded=outcome,
    )
    return outcome, failures


#: How long a cancel no shutdown drain sent waits for a reload's audit row to land
#: (:func:`_write_through_cancel`). A store write may have no bound of its own, so a hung write must
#: not hold the shutdown. A drain's cancel waits for what its grace has left instead
#: (:func:`_row_cancel_wait`). This is the bound for the rest, at least the convergence reload
#: engine.stop() cancels and awaits with no bound: engine.stop()'s budget does not reach that wait
#: (``pipeline.engine._StopBudget`` names the ones it does), so this cap is what keeps that wait well
#: inside _ENGINE_STOP_RESERVE_SECONDS (BACKLOG #3191).
#: tests/test_dual_control_reload.py pins it there.
_ROW_CANCEL_WAIT_SECONDS: Final = 1.0
#: The part of a drain's remaining grace a row wait leaves for the reload's task to unwind, so the
#: drain sees the task end rather than timing out beside it.
_ROW_UNWIND_MARGIN_SECONDS: Final = 0.1

#: Row writes still running after the cancel bound. The event loop keeps only a weak reference to a
#: task, so this set keeps each alive until it ends and its outcome is logged.
_UNLANDED_ROW_WRITES: set[asyncio.Future[Any]] = set()


async def _write_through_cancel[T](write: Coroutine[Any, Any, T], lost: Callable[[], str]) -> T:
    """Await an audit row's ``write`` so that a cancel cannot cut it short (BACKLOG #3157 item 4),
    and return what it returns.

    At least :meth:`OutlivingOperations.drain` cancels a reload still running at shutdown, and the
    cancel can land while the reload's own outcome row is being written. Cancelling that write
    would lose the row with no ERROR line, since a cancel is no ``Exception``. So the write runs as
    its own task, and a cancel waits for it to land, through the uploads module's
    ``_wait_to_completion``, for as long as :func:`_row_cancel_wait` allows: under a shutdown
    drain, a little less than the drain's grace has left (BACKLOG #3191), and none when none is
    left; otherwise :data:`_ROW_CANCEL_WAIT_SECONDS`. Past the bound the cancel goes on, so a
    drained reload's task ends while the drain still waits for it, and the write is left to finish
    on its own. A write that then meets the store engine.stop() closes is logged as below.

    Not :meth:`ApprovalGate._shielded`'s shape, which re-raises at once and leaves the gate's own
    drain to wait for the write. Nothing would drain this one once the reload's task has ended. A
    write that does not land after the cancel is logged at ERROR with ``lost()``, which names the
    row, because the caller's fail-soft handler sees only the cancel."""
    from messagefoundry.uploads import _wait_to_completion

    task = asyncio.ensure_future(write)
    try:
        return await _wait_to_completion(task, cancel_bound=_row_cancel_wait)
    except asyncio.CancelledError:
        current = asyncio.current_task()
        if not (task.cancelled() and (current is None or current.cancelling() == 0)):
            if not task.done():
                _UNLANDED_ROW_WRITES.add(task)
                task.add_done_callback(_UNLANDED_ROW_WRITES.discard)
            task.add_done_callback(lambda done: _log_unlanded_row(done, lost))
            raise
        # Nobody cancelled the caller: the write itself was cancelled, as by a store that closed
        # under it. That is a failed write for the caller's fail-soft handler to log, not a
        # cancellation to pass on.
    # Reached only when the write itself was cancelled. Raised after the handler, so the caught
    # cancellation rides neither __cause__ nor __context__.
    raise RuntimeError("the audit row's write was cancelled")


def _row_cancel_wait() -> float:
    """The wait :func:`_write_through_cancel` gives a row once its cancel lands. Under a drain that
    cancelled this reload, what the drain's grace has left, less
    :data:`_ROW_UNWIND_MARGIN_SECONDS`; that grace is already a bounded share of the shutdown
    budget, so no cap is added. For any other cancel, :data:`_ROW_CANCEL_WAIT_SECONDS`."""
    left = cancel_grace_left()
    return _ROW_CANCEL_WAIT_SECONDS if left is None else left - _ROW_UNWIND_MARGIN_SECONDS


def _log_unlanded_row(task: asyncio.Future[Any], lost: Callable[[], str]) -> None:
    """Log a reload audit row that did not land after its caller was cancelled. Reading the error
    also marks it retrieved, so asyncio does not report it a second time."""
    error = None if task.cancelled() else task.exception()
    if task.cancelled() or error is not None:
        _log.error(
            "an audit row's write did not land after its operation was cancelled. Lost row: %s",
            lost(),
            exc_info=error,
        )


def _lost_row(action: str, actor: str, detail: str | None) -> str:
    """A lost audit row for :func:`_write_through_cancel`'s log line, its values scrubbed for CodeQL
    py/log-injection as the fail-soft lines scrub theirs."""
    shown = None if detail is None else scrub_log_argument(detail)
    return f"action={action} actor={scrub_log_argument(actor)} detail={shown}"


async def _record_reload_audit(
    engine: Engine,
    *,
    actor: str,
    loaded: _LoadedConfig | ReloadOutcome | None,
    action: Literal["config_reload", "config_loaded"] = "config_reload",
    client: str | None = None,
    failed_steps: Sequence[str] = (),
    extra: Mapping[str, object] | None = None,
    loosenings: Callable[[], Awaitable[list[str] | None]] | None = None,
) -> list[str]:
    """Write the ``config_reload`` audit row with the ADR 0041 D1 content fingerprint of what loaded.

    ``loosenings``, when passed, is awaited inside the write and its result recorded under the
    ``loosenings`` key, after ``extra``. A cluster convergence reload passes it (vault BACKLOG
    #3814), so the read waits out a cancel with the row rather than losing the row before it.

    The start writes its ``config_loaded`` row through here too (vault BACKLOG #2597), passing the
    action and its ``loosenings`` in ``extra``. Every row names its cluster node, and the
    directory and engine shard it loaded, since each engine-shard process loads the graph; a start
    row with no snapshot names neither (see ``loaded`` below).

    Shared by the inline reload endpoint and the dual-control executor so a held-then-approved reload
    records the same fingerprint-bearing row as an ungated one. A cluster convergence reload writes
    its row through here too, as :data:`_CONVERGENCE_ACTOR` (vault BACKLOG #3076).

    The fingerprint is the digest the engine took of the bytes it loaded. A reload's is its own
    :attr:`~messagefoundry.pipeline.ReloadOutcome.fingerprint`, the value it set as
    :attr:`~Engine.loaded_config_fingerprint`, so its row and ``GET /config/provenance`` name one
    digest until a later reload moves the engine on. A start row a reload superseded names the
    start's digest instead (vault BACKLOG #2838). When the engine could not take one, the row is
    written without it.

    ``loaded`` is what the row names as loaded: the directory, shard, counts and fingerprint. The
    start passes the snapshot it took at its first load, or ``None`` when it could not take one
    (vault BACKLOG #2838); see :class:`_LoadedConfig`. ``None`` names nothing: the directory and
    counts are ``null``, and the row has no ``shard`` key and no digest keys, since a ``null``
    engine-shard id would read as a whole-graph start on a ``--shard`` process (vault BACKLOG
    #3076). No row reads these at the write.

    A reload passes its :class:`~messagefoundry.pipeline.ReloadOutcome`, and the row names what
    that reload loaded (vault BACKLOG #2257), with the shared cluster ``config_version`` it carries
    when it has one (vault BACKLOG #3109). An operator reload and a convergence reload both do. A
    convergence reload's also carries, as :data:`_INITIATOR_DIGEST`, the initiating node's digest
    stored with that version, when it is known (vault BACKLOG #3109). The
    row is written after the swap, and nothing holds the graph still until
    then, so a second reload can move the engine on first. The row then
    still names this reload's config, but marks itself ``superseded`` and
    :data:`_BASELINE_UNCHECKED`, as a superseded start row does: it is no baseline, and the next
    start compares against an older row instead. The test is whether
    :attr:`~Engine.loaded_config_fingerprint` is still this reload's digest object, which only a
    committed reload rebinds; a reload that swaps and then rolls back leaves it alone. The check
    runs just before the write, so a change after it is not caught. The snapshot and the check are
    inside the guard below, so a fault in either is caught like a failed write.

    ``client`` (ADR 0150) is the address of the actor named in the row. The inline endpoint passes the
    requester's own address. The dual-control executor deliberately does NOT: there the row's ``actor``
    is the original *requester*, while the request in flight belongs to the *approver*, so stamping the
    approver's address would attribute one person's action to another's host — worse than NULL.

    ``failed_steps`` names the follow-on steps that did not complete when the graph DID swap
    (BACKLOG #1111). It is recorded on the row rather than only returned, because the response goes
    to one caller once and the audit is what a later reader has: a reload whose reference sets never
    re-armed must be findable after the fact, not only by whoever happened to read the 200.

    **It returns the steps the caller reports, and lets no fault escape (BACKLOG #1940).** Every
    caller runs it after the graph is live. A raise would tell the caller that a reload which ran
    had failed: the executor's would be compensated into ``failed`` and the inline route's would be a
    500, and a retry would run the reload again. So a row that cannot be built or written is logged
    at ERROR with whatever detail was built. The detail holds counts, step names, switch names and
    the fingerprint, never message content. :data:`_RELOAD_AUDIT_STEP` is then added to the returned
    steps, so the answer says the new graph is live and its row is missing. A released reload
    carries that into ``approval.approved``.

    A cancellation still propagates: it is not a failure of this helper. One that lands during the
    write waits a bounded time for the row first (:func:`_write_through_cancel`, BACKLOG #3157).
    The write goes
    through
    :func:`~messagefoundry.audit_write.write_audit_soft` with ``defects=()``, because even a defect
    raised here would misreport a reload that ran (vault BACKLOG #2260)."""
    detail: str | None = None

    async def write() -> None:
        nonlocal detail
        listed: dict[str, object] = {}
        if loosenings is not None:
            # A first build before the read, so a row the read's cancel cuts off still has its
            # detail on the lost-row line. Rebuilt below with the list.
            detail = build(listed)
            # Before the superseded check in the rebuild, so no await falls between it and the
            # write.
            listed = {"loosenings": await loosenings()}
        detail = build(listed)
        await engine.store.record_audit(action, actor=actor, detail=detail, client=client)

    def build(listed: Mapping[str, object]) -> str:
        superseded = False
        config_version: int | None = None
        initiator_digest: Mapping[str, object] | None = None
        state: _LoadedConfig | None
        if isinstance(loaded, ReloadOutcome):
            state = _LoadedConfig.of(loaded)
            # Read together, as the coordinator read them (vault BACKLOG #3109).
            config_version = loaded.config_version
            initiator_digest = loaded.initiator_digest
            # Only a COMMITTED reload rebinds the loaded fingerprint. The graph
            # object is no test: a reload part way through its swap, which then fails and rolls back
            # to this graph, would mark a row that still names the running config.
            superseded = engine.loaded_config_fingerprint is not loaded.fingerprint
        else:
            state = loaded
        # A start with no snapshot names nothing it loaded, and has no shard key at all.
        named: dict[str, object] = (
            {"dir": None, "node": engine.coordinator.node_id, "inbound": None, "outbound": None}
            if state is None
            else {
                "dir": state.directory,
                "shard": state.shard,
                "node": engine.coordinator.node_id,
                "inbound": state.inbound,
                "outbound": state.outbound,
            }
        )
        digest = (state.fingerprint or {}) if state is not None else {}
        return json.dumps(
            {
                **named,
                "dry_run": False,
                **({"config_version": config_version} if config_version is not None else {}),
                **(
                    {_INITIATOR_DIGEST: dict(initiator_digest)}
                    if initiator_digest is not None
                    else {}
                ),
                **({"degraded": True, "failed_steps": list(failed_steps)} if failed_steps else {}),
                **(extra or {}),
                **listed,
                **({"superseded": True, _BASELINE_UNCHECKED: True} if superseded else {}),
                **digest,
            }
        )

    written = await write_audit_soft(
        # A shutdown drain's cancel waits a bounded time for the row (BACKLOG #3157).
        lambda: _write_through_cancel(write(), lambda: _lost_row(action, actor, detail)),
        log=_log,
        message="config %s, but its %s audit row failed (step %s). Lost row: actor=%s detail=%s",
        # Scrubbed at the call site for CodeQL py/log-injection; scrub_log_argument says why. Read
        # on a failure only, so the line carries whatever detail was built before the fault.
        args=lambda: (
            "loaded at start" if action == "config_loaded" else "reload swapped the graph",
            action,
            _RELOAD_AUDIT_STEP,
            scrub_log_argument(actor),
            None if detail is None else scrub_log_argument(detail),
        ),
        defects=(),
    )
    return list(failed_steps) if written else [*failed_steps, _RELOAD_AUDIT_STEP]


#: The faults ``Engine.reload_detail`` raises when a reload did NOT happen, each with its own answer
#: and audit row (:func:`_audit_refused_reload`). Every other ``Exception`` a reload raises is a
#: fault inside it, a plain ``FileNotFoundError`` from a runner start or swap among them (BACKLOG
#: #3157 item 3), and gets the one ``reload_fault`` row and the generic answer: 500 inline, 422 on a
#: release. The catch sites (the inline route, a dry run included, the hold-parameter capture and
#: the released executor; the console reaches the first two through the seam) catch ``Exception``
#: around the reload alone, never ``BaseException``, so a cancellation, ``KeyboardInterrupt`` and
#: ``SystemExit`` propagate. At least a DR activation's reload is not among them; a convergence
#: reload records a fault outside this tuple with reason ``reload_error`` (vault BACKLOG #3109), and a row whose own write fails is logged, not written.
_RELOAD_REFUSALS: tuple[type[Exception], ...] = (
    ConfigReloadDenied,
    ConfigDigestMismatch,
    ConfigDigestUnavailable,
    ConfigDirUnreadable,
    ConfigDirMissing,
    WiringError,
    RunnerLeaseLostError,
)


#: The answer to a reload a cluster node refused because it lost its lease (BACKLOG #5906).
_LEASE_LOST_RELOAD_DETAIL: Final = (
    "this node no longer holds the cluster lease, so it applies no config reload; reload on the "
    "leader instead"
)

#: The approve route's answer to a release on such a node, refused before the gate claims the
#: request, so the request is not spent (BACKLOG #5906).
_LEASE_LOST_RELEASE_DETAIL: Final = (
    "this node no longer holds the cluster lease, so it releases no config reload and did not "
    "claim the request; approve it on the leader"
)

#: The answer to a reload whose config directory the engine could not resolve or list: at the
#: target check, or in the load after it (vault BACKLOG #5248).
_UNREADABLE_DETAIL: Final = "the engine could not read the config directory; see the engine log"

#: The answer's bound on a hop refusal raised BUILDING the ``POST /alerts/test-email`` transport
#: (BACKLOG #2193). The revocation guard's text runs to about 900 to 1,150 characters, the longer
#: for a sink built with no ``[tls]`` policy (BACKLOG #5527), and its levers start
#: past ``safe_exc``'s default 200, so the default cut answered a refusal with no way across. Not
#: :data:`_REFUSAL_LOG_LIMIT`: that one bounds a log line whose text the answer withholds, and this
#: one bounds what the answer carries. 2048 leaves room for any DNS host name in that text.
_TEST_SEND_BUILD_REFUSAL_LIMIT: Final = 2048


async def _answer_refused_reload(
    engine: Engine, exc: Exception, req: ReloadRequest, request: Request, user: Identity
) -> NoReturn:
    """Audit a reload request the engine refused and answer it, for the route and the console."""
    status, answer = await _audit_refused_reload(
        engine,
        exc,
        actor=user.username,
        requested=req.config_dir,
        dry_run=req.dry_run,
        client=client_ip(request),
    )
    raise HTTPException(status, answer) from exc


def _refused_by_trust_anchor(exc: WiringError) -> bool:
    """Whether a refused reload's ``WiringError`` is a trust-anchor check's refusal: its explicit
    cause, under any further ``WiringError`` wrappers, is a :class:`TrustAnchorError`. That is
    the shape the settings preflight and ``connection_anchor_failure`` raise.

    A refusal under any other cause is not one. A typo in a literal ``tls_ca_pin`` is the
    factory's ``ValueError``, whose own cause is ``parse_anchor_pin``'s refusal, and that is a
    config to fix: ``invalid_config``, as the reload has always audited it (vault BACKLOG
    #3498). A cycle ends the walk."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while isinstance(cur, WiringError) and id(cur) not in seen:
        seen.add(id(cur))
        cur = cur.__cause__
    return isinstance(cur, TrustAnchorError)


async def _audit_refused_reload(
    engine: Engine,
    exc: Exception,
    *,
    actor: str,
    requested: str | None,
    dry_run: bool,
    client: str | None = None,
    extra: Mapping[str, object] | None = None,
    reported: set[str] | None = None,
) -> tuple[int, str]:
    """Write the audit row for a reload the engine refused, and return the status and detail to answer.

    ``exc`` is one of :data:`_RELOAD_REFUSALS`, or any other ``Exception`` the reload raised. A
    directory outside the reload roots writes
    ``config_reload_denied`` and answers 403. A missing directory writes ``config_reload_failed``
    with reason ``not_found`` and answers 404. A bad graph writes ``config_reload_failed`` and
    answers 422; its reason is ``trust_anchor`` when a trust anchor refused it inside the engine,
    an inbound connection's CA (BACKLOG #1142) or a settings anchor (BACKLOG #2034), so one audit
    filter sees both, and ``invalid_config`` otherwise. A trust-anchor check the store stopped, by
    refusing its audit read or write, writes reason ``store_unavailable`` and answers 503 (BACKLOG
    #3091); it is neither a refused anchor nor a bad graph. A cluster node that lost its lease while
    its graph still runs writes reason ``lease_lost`` and answers 503 (BACKLOG #5906). A released
    reload whose config is not the one its approval named writes ``config_reload_failed`` with
    ``approved_fingerprint`` and ``current_fingerprint`` and reason ``digest_mismatch``, or
    ``no_approved_digest`` when the hold carries no usable digest (:func:`held_fingerprint`),
    whose ``approved_fingerprint`` is then null, and answers 422 (vault BACKLOG #2596); only the
    executor meets it. One whose digest could not be taken now writes
    reason ``digest_unavailable`` and answers 422; the engine logged why at WARNING. A gated
    request whose digest cannot be taken is refused the same way, with no hold filed. A release
    refused before its digest check (:class:`ConfigRefusedBeforeApprovalCheck`) keeps its reason
    and adds ``approved_fingerprint`` and ``approval_digest_check`` ``not_reached``. A directory
    that cannot be resolved for another reason, or that the load cannot list once it has been
    (:class:`~messagefoundry.config.wiring.ConfigDirUnlistable`, vault BACKLOG #5248), writes
    reason ``unreadable`` and answers 422; why is logged at WARNING. Any other ``Exception`` is a
    fault inside the reload, a plain ``FileNotFoundError`` from a runner start or swap among them
    (not a missing directory): it
    writes reason ``reload_fault`` with the error's type name, is logged at ERROR, and answers 500
    with a generic detail (BACKLOG #3157). A ``reload_fault`` row does not claim the old graph is
    still serving: at least a fault raised after the swap committed leaves the new one live, and
    ``GET /config/provenance`` says which is.

    The inline route and the dual-control executor share this, so a held reload whose directory
    vanished or left the reload roots before its release is refused and recorded the way an inline
    one is, rather than escaping the approve route as a 500 (vault BACKLOG #2459). The detail text
    is generic on purpose: the real error is logged here, never returned, so a ``config:deploy``
    holder cannot probe the filesystem through it. At least the 404, 422 and 503 WARNINGs, and the
    ``reload_fault`` ERROR, log that error redacted, with every line break escaped, and cut only
    past :data:`_REFUSAL_LOG_LIMIT`, which says why. The 403 writes no WARNING.

    ``client`` follows :func:`_record_reload_audit`'s rule (ADR 0150): the executor passes none.
    ``extra`` adds keys to the row's detail; a cluster convergence reload names itself there (vault
    BACKLOG #3109). ``reported``, when passed, holds :func:`_failure_row_key` of each row already
    written: a row already in it is not written again, and a row that lands is added. That reload
    retries every interval, and this keeps it to one row of each kind per version. Its refusal is
    then logged at DEBUG, not WARNING, since a WARNING per retry would repeat every interval: the
    convergence runner already logs each failure at ERROR, except a refusal it is told is designed,
    such as ``lease_lost``, which it logs at INFO once per run of refused passes (BACKLOG #5906).

    **The row's write never raises.** A refusal changed nothing, so its answer stands whether or
    not the row lands, and a store fault here would otherwise turn it into a raw 500 (vault BACKLOG
    #2255). A failed write is logged at ERROR with the row's detail. A cancellation, such as a
    shutdown drain's, is not a failure: it waits a bounded time for the row, then propagates
    (BACKLOG #3157)."""
    warn = _log.warning if reported is None else _log.debug
    detail: dict[str, object] = {"requested": requested, "dry_run": dry_run, **(extra or {})}
    if isinstance(exc, ConfigRefusedBeforeApprovalCheck):
        # A release refused before its digest check, such as by the trust check of a source whose
        # permissions were loosened: the row names the approval and says the check was not
        # reached, so it is not read as a refusal of the approved bytes (vault BACKLOG #2596). A
        # digest and a marker only. Before the chain, which still sets the reason: it is a
        # WiringError, and its kept cause tells trust_anchor and store_unavailable apart.
        detail["approved_fingerprint"] = exc.approved
        detail["approval_digest_check"] = "not_reached"
    if isinstance(exc, ConfigReloadDenied):
        action = "config_reload_denied"
        status, answer = 403, "config directory is not an allowed reload root"
    elif isinstance(exc, ConfigDirMissing):
        warn(
            "config reload failed (missing dir): %s",
            scrub_log_argument(safe_exc(exc, limit=_REFUSAL_LOG_LIMIT)),
        )
        action, detail["reason"] = "config_reload_failed", "not_found"
        status, answer = 404, "config directory not found"
    elif isinstance(exc, ConfigDigestMismatch):
        # A hold with no usable digest is told apart, so nobody goes looking for an edit that
        # never happened.
        unbound = exc.approved is None
        warn(
            "config reload refused: %s",
            "its approval named no config digest"
            if unbound
            else "the config changed after its approval was requested",
        )
        action = "config_reload_failed"
        detail["reason"] = "no_approved_digest" if unbound else "digest_mismatch"
        detail["approved_fingerprint"] = exc.approved
        detail["current_fingerprint"] = exc.current
        if exc.value_file:
            # The two digests match: the value file outside the config directory, which neither
            # covers, is not the one the approval bound (vault BACKLOG #2596). A marker, never a
            # digest of it.
            detail["value_file_check"] = "mismatch"
        status = 422
        answer = (
            "this request named no config digest, so it cannot be released; request the reload "
            "again"
            if unbound
            else "the config changed after this reload was requested; request the reload again"
        )
    elif isinstance(exc, ConfigDirUnreadable):
        # The engine logged the cause, scrubbed, where it raised this.
        warn("config reload refused: its config directory could not be resolved or listed")
        action, detail["reason"] = "config_reload_failed", "unreadable"
        status, answer = 422, _UNREADABLE_DETAIL
    elif isinstance(exc, ConfigDirUnlistable):
        # The load met a directory lost after the target check (vault BACKLOG #5248). Its refusal
        # names the directory, so it is logged as any other load refusal is.
        warn(
            "config reload refused (unreadable): %s",
            scrub_log_argument(safe_exc(exc, limit=_REFUSAL_LOG_LIMIT)),
        )
        action, detail["reason"] = "config_reload_failed", "unreadable"
        status, answer = 422, _UNREADABLE_DETAIL
    elif isinstance(exc, ConfigDigestUnavailable):
        # Not "the config changed": nothing shows it did. The digest's own WARNING names the cause.
        warn("config reload refused: its config digest could not be taken")
        action, detail["reason"] = "config_reload_failed", "digest_unavailable"
        detail["approved_fingerprint"] = exc.approved
        detail["current_fingerprint"] = None
        status = 422
        answer = (
            "the engine could not read the config to take its digest for this request; "
            "see the engine log"
            if exc.approved is None
            else "the engine could not read the config to check it against this request's "
            "approval; see the engine log"
        )
    elif isinstance(exc, RunnerLeaseLostError):
        # BACKLOG #5906: this cluster node lost its lease while its graph still runs, so the
        # runner refused the reload before it changed any lane. Nothing is wrong with the config.
        warn("config reload refused: this node no longer holds the cluster lease")
        action, detail["reason"] = "config_reload_failed", "lease_lost"
        status, answer = 503, _LEASE_LOST_RELOAD_DETAIL
    elif isinstance(exc, WiringError) and explicit_cause(exc, AnchorStoreUnavailable) is not None:
        # BACKLOG #3091: the store refused a trust-anchor check's audit read or write. Nothing is
        # known to be wrong with the anchor or the config, so neither of the reasons below fits.
        # warn, as every refusal here: a convergence reload's retry logs at DEBUG (vault #3109).
        warn(
            "config reload failed (store unavailable): %s",
            scrub_log_argument(safe_exc(exc, limit=_REFUSAL_LOG_LIMIT)),
        )
        action, detail["reason"] = "config_reload_failed", "store_unavailable"
        status, answer = 503, _ANCHOR_STORE_DETAIL
    elif isinstance(exc, WiringError):
        anchor_refused = _refused_by_trust_anchor(exc)
        warn(
            "config reload %s: %s",
            "refused (trust anchor)" if anchor_refused else "failed (invalid config)",
            scrub_log_argument(safe_exc(exc, limit=_REFUSAL_LOG_LIMIT)),
        )
        action = "config_reload_failed"
        detail["reason"] = "trust_anchor" if anchor_refused else "invalid_config"
        status, answer = 422, "invalid configuration"
    else:
        # BACKLOG #3157: not a refusal, so a fault inside the reload, such as a file the runner
        # could not open. Each escaped as a raw 500 with no outcome row. Last, so a refusal type
        # added without its own branch above is answered as a fault rather than as a bad graph.
        # The row names the error's type, never its text, which can carry a path.
        # A convergence retry logs at DEBUG, as warn does: its runner already logs each at ERROR.
        (_log.error if reported is None else _log.debug)(
            "config reload failed (fault): %s",
            scrub_log_argument(safe_exc(exc, limit=_REFUSAL_LOG_LIMIT)),
            exc_info=exc,
        )
        action, detail["reason"] = "config_reload_failed", "reload_fault"
        detail["error"] = type(exc).__name__
        status, answer = 500, "the reload failed inside the engine; see the engine log"
    row = json.dumps(detail)
    # The exc above and this row carry the caller's requested directory, so their arguments are
    # scrubbed for CodeQL py/log-injection; scrub_log_argument says why. ``json.dumps`` already
    # escaped the row, so the scrub leaves it byte-identical and parseable. The traceback is not an
    # argument: a caller's chained refusal can still carry the directory into it, and only the
    # handler's ControlCharScrubFilter escapes that. ``defects=()`` keeps the docstring's promise
    # that this write never raises (vault BACKLOG #2260).
    key = _failure_row_key(action, detail)
    if reported is not None and key in reported:
        return status, answer
    written = await write_audit_soft(
        # A shutdown drain's cancel waits a bounded time for the row (BACKLOG #3157).
        lambda: _write_through_cancel(
            engine.store.record_audit(action, actor=actor, detail=row, client=client),
            lambda: _lost_row(action, actor, row),
        ),
        log=_log,
        message="a refused config reload's %s audit row failed. Lost row: actor=%s detail=%s",
        args=lambda: (action, scrub_log_argument(actor), scrub_log_argument(row)),
        defects=(),
    )
    if written and reported is not None:
        reported.add(key)
    return status, answer


def _failure_row_key(action: str, detail: Mapping[str, object]) -> str:
    """What tells one failed-reload row from another, as the row records it: its action, reason
    and error class. A convergence reload writes each such row once per version (vault BACKLOG
    #3109), so two faults that write the same row write it once."""
    return f"{action}:{detail.get('reason')}:{detail.get('error')}"


async def _audit_failed_convergence(
    engine: Engine, exc: Exception, version: int, reported: set[str]
) -> None:
    """Write the ``config_reload_failed`` row for a cluster convergence reload that raised, so the
    attempt is in the audit log and not only in the engine log (vault BACKLOG #3109).

    The row is the one an operator's refused reload writes, as :data:`_CONVERGENCE_ACTOR` with
    ``initiator`` and the shared ``config_version`` the node could not converge on. ``requested``
    is ``null``: a convergence reload loads the node's startup directory. A refusal goes through
    :func:`_audit_refused_reload`, whose status and answer nobody reads here. A fault that is none
    of :data:`_RELOAD_REFUSALS` has no reason there, so it is recorded with reason
    ``reload_error`` and its type name, never its text, which the convergence runner logs. Nothing
    was swapped either way: the reload raises only before its swap commits, and the node keeps its
    running graph and retries.

    ``reported`` holds :func:`_failure_row_key` of each row already written for this version: a
    row already in it is not written again, and one that lands is added, so a row the store
    refused is tried again on the next failure. It never raises: the write goes through
    :func:`write_audit_soft` with ``defects=()``."""
    extra = {"initiator": _CONVERGENCE_INITIATOR, "config_version": version}
    if isinstance(exc, _RELOAD_REFUSALS):
        await _audit_refused_reload(
            engine,
            exc,
            actor=_CONVERGENCE_ACTOR,
            requested=None,
            dry_run=False,
            extra=extra,
            reported=reported,
        )
        return
    action = "config_reload_failed"
    detail = {
        "requested": None,
        "dry_run": False,
        **extra,
        "reason": "reload_error",
        "error": type(exc).__name__,
    }
    key = _failure_row_key(action, detail)
    if key in reported:
        return
    row = json.dumps(detail)
    if await write_audit_soft(
        # A shutdown's cancel waits a bounded time for the row, as the refusal path's does (#3157).
        lambda: _write_through_cancel(
            engine.store.record_audit(action, actor=_CONVERGENCE_ACTOR, detail=row),
            lambda: _lost_row(action, _CONVERGENCE_ACTOR, row),
        ),
        log=_log,
        message="a failed convergence reload's %s audit row failed. Lost row: actor=%s detail=%s",
        args=lambda: (action, _CONVERGENCE_ACTOR, scrub_log_argument(row)),
        defects=(),
    ):
        reported.add(key)


#: The ``audit_write_failed`` alert's key for an inline reload's lost attempt row (vault BACKLOG
#: #2254). The colon keeps it outside the connection-name grammar, as the gate's ``approval:<id>`` does.
_INLINE_RELOAD_ALERT_NAME = "config_reload:inline"


async def _audit_reload_attempt(
    engine: Engine,
    *,
    actor: str,
    requested: str | None,
    client: str | None,
    alert_sink: AlertSink,
) -> None:
    """Write an ungated reload's ``config_reload_attempted`` row before anything swaps, and refuse
    the reload with 503 when the audit log will not take it (vault BACKLOG #2254).

    The ``config_reload`` row comes after the swap, when a failed write can only be reported
    (:func:`_record_reload_audit`). Without this row, an audit log that refused writes would let a
    new config go live with no record of who deployed it. A released reload needs no such row: the
    gate writes ``approval.release_attempted`` before the release runs, and this is that row's
    shape for the inline route.

    It says ATTEMPTED because the outcome comes later. A reload the engine then refuses writes its
    refusal row after this one, and a cancelled one writes ``config_reload_interrupted``."""
    detail = json.dumps({"requested": requested, "dry_run": False})
    try:
        await engine.store.record_audit(
            "config_reload_attempted", actor=actor, detail=detail, client=client
        )
    except Exception as exc:  # noqa: BLE001 - every store backend raises its own type
        _log.exception(
            "config reload: the audit log refused the config_reload_attempted row, so the reload "
            "did not run. Lost row: actor=%s detail=%s",
            scrub_log_argument(actor),  # for CodeQL py/log-injection, as _audit_refused_reload
            scrub_log_argument(detail),
        )
        try:
            alert_sink.audit_write_failed(
                _INLINE_RELOAD_ALERT_NAME, action="config_reload_attempted"
            )
        except Exception:  # noqa: BLE001 - a sink that breaks its never-raise contract
            _log.exception("config reload: the audit_write_failed alert failed to emit")
        raise HTTPException(
            503,
            "the audit log could not record this reload, so it did not run; retry once the audit "
            "log accepts writes",
        ) from exc


#: The audit actions that record which config bytes a process ran from: a start and an applied
#: reload (vault BACKLOG #2597). The engine has no write of a file the config digest covers, and
#: ``tests/test_config_write_census.py`` fails on at least the writers it names.
#: A dry run's ``config_reload_check`` is not one: it applied nothing. Nor is a flag toggle's
#: ``connection_flag_set``: the store holds the flag, so the row carries no digest, and as a baseline
#: it would read as degraded and leave the next start comparing nothing (BACKLOG #2623).
_CONFIG_BASELINE_ACTIONS: tuple[str, ...] = ("config_loaded", "config_reload")

#: How long the start waits for its baseline read. A slow store costs the comparison, never the start.
_CONFIG_BASELINE_TIMEOUT_SECONDS = 5.0

#: How many of the newest baseline rows the start looks through for one it can use. Past this many
#: unusable rows it starts a new baseline and says so at WARNING: a change made before that run of
#: rows then goes unreported, but a longer run can never leave every later start with nothing to
#: compare against.
_CONFIG_BASELINE_WINDOW = 50

#: The detail key that marks a config row whose digest this process never checked against the
#: store's baseline (vault BACKLOG #2597): a start whose baseline read failed or that took no digest.
#: A later start passes over such a row to the last checked
#: one, so the change the unchecked start could not see is still reported. A start row that a reload
#: superseded before it was written carries it too (vault BACKLOG #2838): its digest is no baseline.
#: So does an inline or released reload's row written after a later reload moved
#: the loaded fingerprint on (vault BACKLOG #2257), and a convergence reload's row with no digest.
#: The mark means more than baseline: on a clean ``config_loaded`` row it also keeps an open
#: ``posture_loosened`` from resolving. ``security_signals.py`` spells it too, and a test pins that.
_BASELINE_UNCHECKED = "baseline_unchecked"

#: What a start's ``config_loaded`` row records as ``comparison``.
type _StartOutcome = Literal[
    "compared",
    "no_start_digest",
    "no_baseline",
    "degraded_baseline",
    "scheme_mismatch",
    "read_failed",
    "partial_start_digest",
    "partial_baseline",
    "changed_during_load",
]

#: The outcomes that leave this start unchecked; see :data:`_BASELINE_UNCHECKED`. Only starts that
#: made no comparison, or have no digest of the bytes they loaded to be a baseline: one that
#: compared those bytes, whatever marker it carries, paged on a change and is the next start's
#: baseline, as every compared start is (vault BACKLOG #2944, #3765).
_UNCHECKED_OUTCOMES: frozenset[str] = frozenset({"read_failed", "no_start_digest"})


@dataclass(frozen=True, slots=True)
class _StartConfigComparison:
    """This start's config digest set against the newest one the store recorded (vault BACKLOG
    #2597). Built only when both digests exist under one fingerprint scheme. ``fingerprint`` is the
    digest the start judged, the one a page names: :func:`_compare_start_config` says which."""

    fingerprint: str
    previous_fingerprint: str
    baseline_action: str
    baseline_actor: str | None
    baseline_at: str
    baseline_node: str | None
    #: What each digest left out (:func:`digest_coverage`). The fold does not hash this list, so a
    #: partial digest can equal a whole one over other files: coverage is compared too (vault
    #: BACKLOG #3765).
    left_out: tuple[str, ...] = ()
    previous_left_out: tuple[str, ...] = ()

    @property
    def changed(self) -> bool:
        return not same_digest(
            DigestCoverage(self.fingerprint, self.left_out),
            DigestCoverage(self.previous_fingerprint, self.previous_left_out),
        )


def _iso_utc(ts: Any) -> str:
    """An audit row's epoch ``ts`` as ISO-8601 UTC to the second, or ``""`` when unreadable."""
    try:
        return datetime.fromtimestamp(float(ts), tz=UTC).isoformat(timespec="seconds")
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


async def _bounded[T](coro: Coroutine[Any, Any, T], timeout: float) -> T:
    """Await ``coro`` for at most ``timeout`` seconds, then raise TimeoutError.

    Not ``asyncio.wait_for``: that waits for the cancelled read to unwind, and a store driver can
    take its time over that (returning a pooled connection to a server that stopped answering).
    Here the read runs as its own task, which is cancelled and left behind on a timeout, so the
    caller is never held past the bound. The left-behind task's outcome is retrieved, never raised."""
    task = asyncio.ensure_future(coro)

    def _abandon() -> None:
        task.cancel()
        task.add_done_callback(lambda t: None if t.cancelled() else t.exception())

    try:
        done, _pending = await asyncio.wait({task}, timeout=timeout)
    except BaseException:
        _abandon()
        raise
    if not done:
        _abandon()
        raise TimeoutError(f"no answer within {timeout}s")
    if task.cancelled():
        # Cancelled by something other than this caller (a pool shutting down): a failed read,
        # never a CancelledError that would read as the caller being cancelled.
        raise RuntimeError("the read was cancelled")
    return task.result()


def _moved_after_load(loaded: DigestCoverage | None, disk: DigestCoverage | None) -> bool:
    """Whether the directory's digest shows bytes moved after the load read them: both were taken,
    over the same files, and differ. Not two digests that left out different files, which is a
    lock and shows no change (vault BACKLOG #3765, LF8)."""
    return (
        loaded is not None
        and disk is not None
        and loaded.left_out == disk.left_out
        and not same_digest(loaded, disk)
    )


def _may_have_moved(loaded: DigestCoverage | None, disk: DigestCoverage | None) -> bool:
    """Whether the directory's digest fails to show the load's bytes still there. Wider than
    :func:`_moved_after_load`: a digest that was not taken, or that left out other files, shows
    nothing either way."""
    return loaded is None or disk is None or not same_digest(loaded, disk)


# The markers below are information only (vault BACKLOG #3765, items 15 to 17, the Lander's
# send-back of engine PR 2370): a start pages whenever the directory after its load differs from the
# baseline, and whenever the bytes it loaded do. A partial digest, a partial
# baseline or a directory that moved during the load names the page's outcome; it never turns a page
# into a WARNING or adopts an unjudged baseline. The cost is accepted: a file an antivirus lock holds
# at one start and not at the next pages on the same bytes, as it did on main.
#
# Two follow-ons are declined (vault BACKLOG #2944, items 7 and 8). Paging back past
# _CONFIG_BASELINE_WINDOW by id: a run of more than that many unusable rows takes that many
# unchecked starts or convergence rows in a row, the start already says so at WARNING, and paging
# would trade a bounded read on the start path for an unbounded one. A retry of a failed baseline
# read: the read runs before engine.start(), and an unchecked start already defers its comparison
# to the next start rather than losing it, so a retry would buy only an earlier alert, at the cost
# of a second bounded wait on a store that has just failed to answer.
async def _compare_start_config(
    engine: Engine,
    snapshot: Mapping[str, object] | None,
    *,
    on_disk: Mapping[str, object] | None,
) -> tuple[_StartOutcome, _StartConfigComparison | None]:
    """Compare the start's config ``snapshot`` with the store's baseline (vault BACKLOG #2597), and
    return the outcome the start's ``config_loaded`` row records as ``comparison``, with the
    comparison itself when one was made.

    Keyed on the store, not on a node: every engine shard and cluster node shares one config
    directory by contract, and a node id changes on every restart. The baseline is the newest
    ``config_loaded`` or ``config_reload`` row the start can use: it passes
    over a row whose detail is not a JSON object (at WARNING, since only the engine writes these
    rows) and a row marked :data:`_BASELINE_UNCHECKED`, and falls back to the next older one.

    The caller passes the digest :meth:`Engine.capture_start_provenance` took: off its snapshot,
    or, when it has none, off :attr:`Engine.loaded_config_fingerprint` read before
    ``engine.start()`` (vault BACKLOG #3076). Never a read taken once a reload can run, so a reload
    that lands before the row is written cannot change what this start is said to have loaded. Only
    the ``fingerprint`` and what it left out are compared, since ``git_head``, ``dir`` and ``node``
    differ between nodes running the same bytes.

    Any digest change pages, as it did before vault BACKLOG #2944 added the markers below; they
    name the outcome and never skip the comparison (vault BACKLOG #3765).

    ``snapshot`` is the digest of the bytes the load ran, and ``on_disk`` the digest of the
    directory just after the load, the start's one digest read (vault BACKLOG #2944, #3765). The
    start judges both: ``on_disk`` first, then ``snapshot``. A comparison carries the first that
    differs from the baseline, so a page fires when either differs, and names the directory
    wherever the directory differs. A start that loaded edited bytes and saw them reverted before
    ``on_disk`` pages too, on the bytes it ran. A digest that could not be taken is not judged. A
    ``snapshot`` with no digest is ``no_start_digest`` whatever ``on_disk`` says, with a comparison
    when one can be made, so it still pages, and its row is no baseline either way.

    The outcome is ``changed_during_load`` when the two digests cover the same files and differ, so
    bytes moved after the load read them. The row still names ``snapshot``, the bytes this process
    runs, so the next start, on the moved bytes, pages again. Two reads miss at least an edit that
    lands and is reverted after the load read that file.

    A digest that left out files it could not read (:func:`digest_coverage`) is still compared. A
    start where either digest is partial is ``partial_start_digest``, logged at WARNING with what
    it left out; a whole start that meets a partial baseline is ``partial_baseline``. Either pages
    when the digests differ, and two digests that left out different files count as different
    (:func:`~messagefoundry.config.fingerprint.same_digest`).

    ``read_failed`` and ``no_start_digest`` leave the start unchecked (:data:`_UNCHECKED_OUTCOMES`),
    so a later start compares against the last checked row instead.
    A fresh store, a baseline with no digest or a new scheme each starts a new baseline with no
    comparison, since passing over those rows would leave every later start in the same place.
    Every other outcome carries a comparison. It never raises, except on cancellation: the read is
    bounded by :data:`_CONFIG_BASELINE_TIMEOUT_SECONDS`, and any failure, in the read or in a row
    it returns, is logged at WARNING and costs only the comparison."""
    loaded = digest_coverage(snapshot)
    disk = digest_coverage(on_disk)
    digests = [digest for digest in (disk, loaded) if digest is not None]
    if not digests:
        _log.info("config change check skipped: this start has no config fingerprint")
        return "no_start_digest", None
    left_out = left_out_of(*digests)
    if left_out:
        _log.warning(
            "config change check: this start's config fingerprint left out what it could not "
            "read: %s",
            scrub_log_argument(describe_left_out(left_out)),
        )
    moved = _moved_after_load(loaded, disk)
    if moved:
        _log.warning(
            "config change check: the config directory changed after this start's load read it, "
            "so the bytes on disk are not the bytes this process runs; both are compared"
        )
    scheme = ((snapshot if loaded is not None else on_disk) or {}).get("scheme")

    def unjudged(outcome: _StartOutcome) -> _StartOutcome:
        """``outcome``, for a start that made no comparison: one with no digest of the bytes it
        loaded stays unchecked whatever stopped the comparison."""
        return "no_start_digest" if loaded is None else outcome

    try:
        rows = await _bounded(
            engine.store.recent_audit_of(_CONFIG_BASELINE_ACTIONS, limit=_CONFIG_BASELINE_WINDOW),
            _CONFIG_BASELINE_TIMEOUT_SECONDS,
        )
        for row in rows:
            detail, refusal = json_loads_or_refusal(row.get("detail") or "null")
            if refusal is not None or not isinstance(detail, dict):
                _log.warning(
                    "config change check: passing over a %s row whose detail is not a JSON "
                    "object (%s); only the engine writes these rows",
                    row.get("action"),
                    refusal or "not an object",
                )
                continue
            if detail.get(_BASELINE_UNCHECKED) is True:
                continue  # its digest was never checked; see _BASELINE_UNCHECKED
            break
        else:
            if rows:
                _log.warning(
                    "config change check: none of the newest %d config rows is usable, so this "
                    "start begins a new baseline; a change made before them is not reported",
                    len(rows),
                )
            else:
                _log.info("config change check: no earlier config row; this start is the baseline")
            return unjudged("no_baseline"), None
        baseline = digest_coverage(detail)
        if baseline is None:
            _log.info(
                "config change check skipped: the store's newest usable %s row has no fingerprint",
                row.get("action"),
            )
            return unjudged("degraded_baseline"), None
        if scheme is None or detail.get("scheme") != scheme:
            _log.info(
                "config change check skipped: the store's newest usable %s row used fingerprint "
                "scheme %r and this start uses %r, so the two digests are not comparable",
                row.get("action"),
                detail.get("scheme"),
                scheme,
            )
            return unjudged("scheme_mismatch"), None
        outcome: _StartOutcome = unjudged(
            "changed_during_load"
            if moved
            else "partial_start_digest"
            if left_out
            else "partial_baseline"
            if baseline.left_out
            else "compared"
        )
        judged = next((d for d in digests if not same_digest(d, baseline)), digests[0])
        node = detail.get("node")
        actor = row.get("actor")
        return outcome, _StartConfigComparison(
            fingerprint=judged.fold,
            previous_fingerprint=baseline.fold,
            baseline_action=str(row.get("action")),
            baseline_actor=actor if isinstance(actor, str) else None,
            baseline_at=_iso_utc(row.get("ts")),
            baseline_node=node if isinstance(node, str) else None,
            left_out=judged.left_out,
            previous_left_out=baseline.left_out,
        )
    except Exception as exc:  # noqa: BLE001 - alert-only (step 5): no failure here may stop a start
        _log.warning(
            "config change check skipped: the store's config baseline could not be read: %s",
            safe_exc(exc),
        )
        return "read_failed", None


def _raise_config_changed(
    sink: AlertSink, engine: Engine, outcome: _StartOutcome, comparison: _StartConfigComparison
) -> None:
    """Raise ``config_changed`` for a start whose config differs from the store's baseline (vault
    BACKLOG #2597), carrying ``outcome`` so the page says when a digest was partial or the
    directory moved during the load (vault BACKLOG #2944). Never raises: the start is already
    serving."""
    try:
        rr = engine.registry_runner
        sink.config_changed(
            f"config:{comparison.fingerprint[:12]}",
            fingerprint=comparison.fingerprint,
            previous_fingerprint=comparison.previous_fingerprint,
            node=engine.coordinator.node_id,
            shard=rr.registry.shard_id if rr else None,
            baseline_action=comparison.baseline_action,
            baseline_actor=comparison.baseline_actor,
            baseline_at=comparison.baseline_at,
            baseline_node=comparison.baseline_node,
            comparison=outcome,
        )
    except Exception as exc:  # noqa: BLE001 - an alert failure must not change the start
        _log.warning("the config_changed alert could not be raised: %s", safe_exc(exc))


def _install_security_signals(
    engine: Engine,
    sink: AlertSink,
    alerts_settings: AlertsSettings | None,
    cluster_settings: ClusterSettings | None,
    state: Any,
) -> Callable[[], None]:
    """Install the security-signal layer for the managed lifespan (vault BACKLOG #2613) and
    return its remover. Installed even with ``[alerts].security_signals = false``: that switch is
    itself a loosening, and the posture detector, the one it leaves running, is what reports it.
    The posture subject names this engine process, and an unpinned cluster node, whose id changes
    on every start, raises the inverse for its own posture alert once its graph has stopped, through
    :attr:`Engine.on_graph_stopped`, while the store is open. A clean start
    row resolves the alert only on a clean :func:`_live_posture_is_clean` reading off ``state``."""

    async def _live_clean() -> bool:
        return await _live_posture_is_clean(state, engine)

    def _after_the_graph_stops(release: Callable[[], None]) -> None:
        engine.on_graph_stopped = release

    return install_security_signals(
        sink,
        SecuritySignalThresholds.from_settings(alerts_settings or AlertsSettings()),
        asyncio.get_running_loop(),
        identity=lambda: engine.instance_identity,
        resolve_on_stop=engine.coordinator.is_clustered()
        and not (cluster_settings is not None and cluster_settings.node_id),
        live_posture_clean=_live_clean,
        defer_release=_after_the_graph_stops,
    )


async def _live_posture_is_clean(state: Any, engine: Engine) -> bool:
    """Whether the running engine reads clean, by the reading ``GET /security/posture`` takes: the
    live graph, not a start's snapshot. A scope note means the reading could not see the graph, so
    an empty list then says nothing, and that is not a clean reading. No await follows the read,
    so a caller that acts on the answer at once acts before a reload's swap can run."""
    remote_debug = remote_debug_posture()
    startup = await asyncio.to_thread(startup_posture)
    service_env = await asyncio.to_thread(service_env_posture)
    pairs, scope = _posture_loosenings(
        state,
        engine,
        engine.registry_runner,
        remote_debug=remote_debug,
        startup=startup,
        service_env=service_env,
        security=_posture_security(state),
    )
    return not pairs and scope is None


async def _record_a_restore(store: Store, sink: AlertSink) -> None:
    """Record a restore at the first start after it (BACKLOG #2614): end every session, write the
    ``store_restored`` audit row and raise the alert.

    HOW "THE FIRST OPEN AFTER A RESTORE" IS DETECTED. ``restore`` writes a one-row marker into the
    store it places (``store.store.write_restore_marker``), and the store's consume reads it,
    acts and deletes it in one transaction. The marker lives in the store, not beside it, so it
    travels with a store that is copied or renamed after the restore.

    It is consumed HERE, at the engine's start, and not in the store's ``open``. Every other
    command that opens the store, such as ``provision-admin`` or ``admin-unlock`` run against the
    restored file first, would otherwise consume it, and the alert would be lost: only a serving
    engine holds the alert sink. This process serves no request before this runs. Other engine
    processes on the same store, such as ``serve --shard`` processes, check sessions too, and may
    start before or after this one; what keeps the archive's sessions from them is the restore
    itself, which ended every session in the file before placing it (``write_restore_marker``).
    This revoke repeats that for anything minted since. It also raises the global session epoch,
    which ends the sessions minted before it unless someone with write access to the database
    lowers or deletes its row, and the epoch of each account but those
    ``AuthStore.revoke_all_sessions`` says go without it. docs/SECURITY.md, *Limits of the
    session sweep*, says what else it may miss.

    A store write that fails here raises, so the start fails rather than serving the archive's
    sessions. The alert itself never raises: the record is already committed."""
    record = await store.consume_restore_record()
    if record is None:
        return
    try:
        detail = store_restored_detail(
            archive_created_at=record.archive_created_at,
            last_audit_at=record.last_audit_at,
            restored_at=record.restored_at,
            revoked=record.sessions_revoked,
        )
        sink.store_restored(
            STORE_RESTORED_SUBJECT,
            detail=detail,
            last_audit_at=utc_or_unknown(record.last_audit_at),
        )
    except Exception as exc:  # noqa: BLE001 - an alert failure must not change the start
        _log.warning("the store_restored alert could not be raised: %s", safe_exc(exc))


async def _graph_loosenings(
    state: Any,
    engine: Engine,
    graph: Registry,
    env_values: Mapping[str, Any] | None,
    action: str,
) -> list[str] | None:
    """The names of the loosenings ``graph`` runs under, as ``GET /security/posture`` lists them
    for an unscoped reader, for an audit row's ``loosenings`` key. The start's ``config_loaded``
    row and a cluster convergence reload's ``config_reload`` row record them (vault BACKLOG #2597,
    #3814).

    It raises no ``Exception``, a cancellation aside: both rows are written after the graph is
    live. A list it cannot read is
    ``None``, which says unknown, never an empty list, which would say none are active. ``action``
    names the row in the log line for that case."""
    try:
        pairs, _scope = _posture_loosenings(
            state,
            engine,
            None,
            graph=graph,
            graph_env_values=env_values,
            remote_debug=remote_debug_posture(),
            startup=await asyncio.to_thread(startup_posture),
            service_env=await asyncio.to_thread(service_env_posture),
            security=_posture_security(state),
        )
        return [name for name, _risk in pairs]
    except Exception:  # noqa: BLE001 - a live graph's audit row must not fail on its list
        _log.exception("the loosenings list could not be read; %s records None", action)
        return None


async def _record_start_audit(
    app: FastAPI,
    engine: Engine,
    *,
    fingerprint_failed: bool = False,
    outcome: _StartOutcome | None = None,
    comparison: _StartConfigComparison | None = None,
    loaded: _LoadedConfig | None,
) -> None:
    """Write the start's ``config_loaded`` row through :func:`_record_reload_audit` (vault BACKLOG
    #2597), so a restart records which code and which posture the engine started with.

    Called once per process, after every settings stash the loosenings reader needs. It never
    raises: the engine is already taking traffic, and a lost row is logged at ERROR rather than
    refusing a start. A loosenings list that cannot be read is recorded as ``None``, which says
    unknown, never as an empty list, which would say none are active. A start whose fingerprint
    could not be taken is marked degraded with the ``config_fingerprint`` step, as a reload is.

    ``outcome`` and ``comparison`` are :func:`_compare_start_config`'s result. The row records
    the outcome as ``comparison``, and ``previous_fingerprint``, ``judged_fingerprint`` and
    ``changed``, each ``None`` when no comparison was made. The caller raises the alert, through
    :func:`_raise_config_changed`.

    ``loaded`` is the snapshot the caller took at the first load and compared (vault BACKLOG
    #2838). The row names that, so the digest it records is the one the comparison used. When the
    caller could not take one, ``loaded`` is ``None``. The row then names nothing it loaded, with
    no live read, since a reload may already have swapped the graph: no directory, counts,
    engine-shard id or digest (see :func:`_record_reload_audit`), and ``loosenings`` ``None`` for
    the same reason. It still records the comparison its caller made. It is
    degraded with the ``start_snapshot`` step and marked :data:`_BASELINE_UNCHECKED`, whatever
    ``outcome`` says.

    A reload can swap the graph before the row is written: on a clustered node, ``engine.start()``
    runs the convergence loop. The row then still names the start's graph, but it marks itself
    ``superseded`` and :data:`_BASELINE_UNCHECKED`, even when the reload loaded the same bytes.
    Without that, it would be the store's newest baseline while naming a digest no node runs, and
    the next start on the reloaded bytes would raise a false ``config_changed``. A fault in that
    swap check marks the row degraded with the ``start_swap_check`` step and unchecked, and never
    ``superseded``. Either way its ``loosenings`` stand: they are read off the graph the snapshot
    took, not the live one, so a swap cannot change them (vault BACKLOG #3076, #3109)."""
    switches = (
        await _graph_loosenings(
            app.state, engine, loaded.registry, loaded.env_values, "config_loaded"
        )
        if loaded is not None and loaded.registry is not None
        else None
    )
    # Nothing awaits between here and the row's detail. A reload that swaps the graph later is
    # not caught.
    superseded = swap_unknown = False
    if loaded is not None:
        try:
            superseded = loaded.swapped(engine)
        except Exception as exc:  # noqa: BLE001 - step 5; a swap it cannot rule out is no baseline
            _log.warning(
                "the start could not tell whether a reload swapped its graph (%s); its "
                "config_loaded row is degraded and is no baseline",
                type(exc).__name__,
            )
            swap_unknown = True
        if superseded:
            _log.warning(
                "a config reload applied before the start's config_loaded row was written; the "
                "row names the graph this start loaded and is marked superseded"
            )
    untrusted = superseded or swap_unknown or loaded is None
    await _record_reload_audit(
        engine,
        actor="system",
        action="config_loaded",
        loaded=loaded,
        failed_steps=[
            *(["config_fingerprint"] if fingerprint_failed else []),
            *(["start_snapshot"] if loaded is None else []),
            *(["start_swap_check"] if swap_unknown else []),
        ],
        extra={
            "loosenings": switches,
            "comparison": outcome,
            **({"superseded": True} if superseded else {}),
            **({_BASELINE_UNCHECKED: True} if untrusted or outcome in _UNCHECKED_OUTCOMES else {}),
            "previous_fingerprint": comparison.previous_fingerprint if comparison else None,
            # The digest a page names, which is the directory's where that differs: the row's own
            # ``fingerprint`` is the bytes this process runs (vault BACKLOG #3765).
            "judged_fingerprint": comparison.fingerprint if comparison else None,
            **(
                {"judged_unreadable_files": list(comparison.left_out)}
                if comparison and comparison.left_out
                else {}
            ),
            "changed": comparison.changed if comparison else None,
        },
    )


#: How often, per message, :func:`_summary_metadata` logs a too-deep cell, and how many messages
#: it remembers, so a page reloaded over such rows does not repeat the line on every read.
_TOO_DEEP_LOG_INTERVAL_S: Final = 3600.0
_TOO_DEEP_LOG_MAX: Final = 4096
_too_deep_logged: dict[str, float] = {}


def _first_too_deep_log(message_id: str) -> bool:
    """Whether to log a too-deep cell for ``message_id`` now, as the layered search's refusal log
    decides per preset."""
    now = time.monotonic()
    last = _too_deep_logged.pop(message_id, None)
    if last is not None and now - last < _TOO_DEEP_LOG_INTERVAL_S:
        _too_deep_logged[message_id] = last
        return False
    _too_deep_logged[message_id] = now
    while len(_too_deep_logged) > _TOO_DEEP_LOG_MAX:
        _too_deep_logged.pop(next(iter(_too_deep_logged)))
    return True


def _summary_metadata(d: Mapping[str, Any]) -> str | None:
    """The user bag :func:`_summary` shows for one row, or ``None`` when the stored cell is too
    deep to read (BACKLOG #6712). Raising there would fail the whole answer the row is on: at least
    a message list or search page, a layered search, or one message's detail. So the row shows no
    metadata, and a WARNING names the message, never the cell. The line repeats for a message
    after :data:`_TOO_DEEP_LOG_INTERVAL_S`, or once more than :data:`_TOO_DEEP_LOG_MAX` other
    messages have been logged or re-read since it was last read. The wire shows such a row as it shows one with no metadata. The
    delivery reader still raises."""
    try:
        return user_metadata(d.get("metadata"), row_id=d["id"])
    except MetadataTooDeepError:
        message_id = str(d["id"])
        if _first_too_deep_log(message_id):
            _log.warning(
                "message %r: its stored metadata is too deeply nested to read; shown as none",
                message_id[:12],
            )
        return None


def _summary(row: Row) -> MessageSummary:
    # dict() so optional columns (last_event on list rows; summary/metadata) read via .get,
    # letting the same builder serve list rows and SELECT * detail rows.
    d = dict(row)
    return MessageSummary(
        id=d["id"],
        channel_id=d["channel_id"],
        received_at=d["received_at"],
        source_type=d.get("source_type"),
        control_id=d.get("control_id"),
        message_type=d.get("message_type"),
        status=d["status"],
        error=d.get("error"),
        event=d.get("last_event"),
        summary=d.get("summary"),
        # Surface ONLY the operator/handler user bag (ADR 0081, #150) — user_metadata strips the
        # engine-internal ADR-0013 correlation-lineage keys so they never leak to the API.
        metadata=_summary_metadata(d),
    )


def _export_ndjson_line(row: Row) -> bytes:
    """One NDJSON line for the bulk body export (#124, ADR 0131): the message metadata + the **decrypted
    raw body** (the PHI egress). ``json.dumps`` escapes the CR-delimited HL7 / binary ``mfb64:`` markers
    safely so a body can never break the one-object-per-line framing."""
    d = dict(row)
    obj = {
        "id": d["id"],
        "channel_id": d["channel_id"],
        "received_at": d.get("received_at"),
        "message_type": d.get("message_type"),
        "control_id": d.get("control_id"),
        "status": d.get("status"),
        "raw": d["raw"],
    }
    return (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")


#: A conservative MIME *shape* — ``type/subtype`` of RFC-2045 token chars only, no structural characters
#: (``;``/space/CR/LF/``"``) that could inject or split the ``Content-Type`` header. An attachment's
#: ``content_type`` originates from an attacker-influenced OBX-5.2 label, so a value failing this is
#: served as the generic binary type below rather than trusted into the response header. This is a
#: shape screen ONLY — it admits ``image/svg+xml``/``text/html``/``application/hta``; the allow-list
#: below is what makes the served type inert (ASVS 1.3.4).
_SAFE_MIME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*/[A-Za-z0-9][A-Za-z0-9.+-]*$")
_DEFAULT_ATTACHMENT_MIME = "application/octet-stream"

#: The **inert** media types an attachment download may DECLARE, each mapped to the extension its download
#: name carries. This is an ALLOW-LIST, and the direction is the point. The control it replaced listed
#: the **browser-active** subtypes to refuse (``html``/``xml``/``script``/``svg``, plus a ``multipart``
#: top-type), which asks a reviewer to prove a negative — that no further executable type exists. That
#: cannot be proved, and it was not true: ``application/hta`` names a scriptable HTML application and
#: passes every one of those tokens. Enumerating what is SAFE makes completeness a property of a list a
#: reviewer can read, and puts every unforeseen type on the safe side of the default.
#:
#: **Exact match on the case-folded type — never a substring or suffix test, in either direction.** The
#: refusal list matched substrings deliberately, and its reasoning about the threat was right:
#: ``application/x-javascript``, ``text/x-html``, ``image/svg`` (no ``+xml``) and ``application/xml-dtd``
#: are all browser-active, and every one slips past an equality or ``+xml``-suffix check. That density of
#: near-miss spellings is why refusal cannot be enumerated — and it is also why an allow-list has to be
#: exact: a substring match in the *allow* direction would hand the same near-miss family a pass, since
#: ``application/pdf-javascript`` contains ``application/pdf``. The fold stays because browsers match
#: media types case-insensitively, so ``Image/PNG`` and ``image/png`` name one type.
#:
#: What is served is the CANONICAL key from this table, not the stored label, so no attacker-influenced
#: byte reaches the ``Content-Type`` header at all. The shape screen above becomes a first cut rather
#: than the last line of defence.
#:
#: **``application/pdf`` is on this list deliberately, and it is the entry that is not inert.** A genuine
#: PDF passes the shape screen and the magic check, and a PDF may carry ``/JavaScript`` that runs when a
#: saved file is opened in a viewer. It stays, for three reasons.
#:
#: 1. The clause this control answers is about a representation executing **in the application origin** —
#:    reading the console's DOM, its session, its cookies. PDF script runs inside the viewer, against the
#:    document, not against the origin that served it. Declaring ``application/octet-stream`` here would
#:    not narrow that clause by anything.
#: 2. The declared type stops governing the moment the file is on disk. From there the file extension and
#:    the operator's application association decide what opens it, and an operator who wants to read a
#:    downloaded report will supply ``.pdf`` whatever this header said. So the downgrade would buy nothing
#:    against the local-open threat, while costing the operator a usable type hint on the commonest
#:    OBX-5 attachment in a clinical feed.
#: 3. What WOULD narrow the local-open threat is content scanning, which this download route does not do
#:    (the ``ScanRejected`` pre-ingest seam covers the ``File(...)``/remote directory sources, not this
#:    route). A serve-time MIME choice is the wrong instrument for it. A scan seam on this path is
#:    unfiled work, named by subject rather than by a number.
#:
#: Anyone reversing this decision should reverse it on evidence about the **origin**, because the origin
#: is the only thing this header controls.
#:
#: **``text/csv`` is NOT on this list, and that is the second recorded decision (vault BACKLOG #2802).**
#: A ``text/csv`` label is declared ``text/plain`` and named ``.txt``, through
#: :data:`_ATTACHMENT_SERVED_AS` below. Before that row it was on the list with a ``.csv`` name, and
#: no written decision covered it.
#:
#: The risk is a formula cell. A sender can label an OBX-5 document ``text/csv`` and start a cell with
#: ``=``. A spreadsheet evaluates that cell when it opens the file. The engine's own exports escape
#: such cells (:func:`messagefoundry.spreadsheet.spreadsheet_safe`). This route serves the stored
#: bytes of a CSV as they are, so the cell arrives intact.
#:
#: Like the PDF case, this is a local-open risk and the application origin is not reached. CSV still
#: gets the other answer, because PDF reason 2 points the other way for it. The two decisions do not
#: conflict. The PDF text is about the ``Content-Type`` header, and the origin is all that header
#: controls. This decision is about the download name, which the same route also writes.
#:
#: 1. PDF reason 2 says the file extension decides what opens a saved file, and this route writes
#:    that extension. A host with a spreadsheet installed usually opens ``.csv`` in it. So the
#:    ``.csv`` name would send the document to the one program that runs its content.
#: 2. A PDF cannot be read without a PDF viewer, so the operator supplies ``.pdf`` whatever the route
#:    served. A CSV is plain text, so under ``.txt`` it stays readable with no rename. A text editor
#:    evaluates nothing. The decision rests on the name. The declared type moves with it so the
#:    two agree.
#: 3. The cost is small. The stored bytes and the stored label are untouched, and the console's
#:    attachment list still shows ``text/csv``.
#:
#: What this does NOT do, so that nobody reads more into it:
#:
#: - It narrows the default open only. An operator who renames the file to ``.csv``, or imports it
#:   into a spreadsheet, still evaluates its cells.
#: - It rests on host defaults nobody measured. Which program opens ``.csv`` or ``.txt`` is a
#:   property of the operator's host, and no browser or spreadsheet was exercised against this route.
#: - It covers the exact label ``text/csv``. Other spellings, such as ``application/csv``, were never
#:   on the list and still download under the generic type with a ``.bin`` name.
#: - It is not the only possible control. The route could serve an escaped copy and keep the stored
#:   value verbatim, as it does for an SVG. That was not weighed here and is not built. It would
#:   have to parse a sender's CSV, whose delimiter and quoting the label does not carry.
_INERT_ATTACHMENT_TYPES: dict[str, str] = {
    "application/dicom": ".dcm",
    "application/json": ".json",
    "application/pdf": ".pdf",
    "image/bmp": ".bmp",
    "image/gif": ".gif",
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/tiff": ".tif",
    "text/plain": ".txt",
}
#: Labels the route recognizes but DECLARES as another type on the allow-list above, so the served
#: type and the download name are both the target's. The reasoning for each entry is in the comment
#: above the allow-list. Matched exactly on the case-folded label, like the allow-list. A key here must
#: never also be an allow-list key, and every value must be one.
_ATTACHMENT_SERVED_AS: dict[str, str] = {
    "text/csv": "text/plain",
}
#: The download-name extension for every type the allow-list does not name — the partner of
#: :data:`_DEFAULT_ATTACHMENT_MIME`. Both the served type and the served extension now come from this
#: module's own tables, never from :mod:`mimetypes`: ``mimetypes.guess_extension`` consults the HOST
#: registry on Windows, which would make the served filename a property of the machine the engine happens
#: to run on rather than of the product. Measured on a Windows host:
#: ``mimetypes.guess_extension("application/hta")`` returns ``.hta``.
_DEFAULT_ATTACHMENT_EXT = ".bin"

#: The attachment download's Content-Security-Policy (ASVS 1.3.4 + 3.4.6). ``default-src 'none'`` denies
#: every subresource and fetch; ``sandbox`` with NO ``allow-*`` token drops the response into a unique
#: opaque origin with scripts, forms, popups and same-origin access all disabled. Layered UNDER the MIME
#: downgrade, the unconditional ``Content-Disposition: attachment`` and the global ``nosniff``, so even
#: a representation a browser would otherwise treat as markup cannot execute in the application origin.
#:
#: ``frame-ancestors 'none'`` is NAMED HERE rather than left to the header floor's appended policy,
#: because ``frame-ancestors`` takes no fallback from ``default-src``: without it this response -- the
#: strictest policy the engine writes -- was the one document family carrying no framing decision at
#: all. The floor's carrier now skips a response whose policy already names the directive, so this
#: constant is what that response is governed by, and it stays correct if the floor is ever removed.
#: ``base-uri 'none'`` is named for the same reason (ASVS 3.4.3, BACKLOG #2341): it takes no fallback
#: from ``default-src`` either.
_ATTACHMENT_CSP = "default-src 'none'; sandbox; frame-ancestors 'none'; base-uri 'none'"
#: ``GET /messages/{message_id}/attachments/{attachment_id}`` and the web console's same-handler
#: delegate ``GET /ui/messages/...`` — see :class:`AttachmentSecurityHeadersMiddleware`.
_ATTACHMENT_PATH_RE = re.compile(r"^(?:/ui)?/messages/[^/]+/attachments/[^/]+$")


def _safe_attachment_content_type(content_type: str | None) -> str:
    """The download ``Content-Type``: the canonical spelling from :data:`_INERT_ATTACHMENT_TYPES` when the
    stored ``content_type`` is a clean, bounded ``type/subtype`` naming one of them, else
    ``application/octet-stream``. A label on :data:`_ATTACHMENT_SERVED_AS` is declared as its target
    type instead, so ``text/csv`` is declared ``text/plain``.

    The stored value is a verbatim, attacker-influenced OBX-5.2 label, so it is never trusted into the
    response header (header-splitting shapes) and never trusted into the *browser* either. An
    ``image/svg+xml``, ``text/html`` or ``application/hta`` label is simply not on the list, so it is
    declared as the inert binary type — which also makes :func:`_attachment_filename` produce ``.bin``
    instead of a ``.svg``/``.html``/``.hta`` download name (ASVS 1.3.4).

    **This decides what is DECLARED, never whether the file is served.** An unrecognized type downloads
    exactly as a refused one does, under the generic type. Neither the route's availability nor the
    count-and-log invariant depends on this function.

    **Why downgrade rather than sanitize.** Attachment bytes are verbatim clinical payloads — ADR 0105
    Approach B stores the OBX-5.5 value untouched and the preserve-the-original invariant forbids
    rewriting them — so the control is *neutralize at serve* (inert MIME + attachment disposition +
    nosniff + the sandbox CSP), never a sanitizing rewrite of the stored document. An SVG's SERVED
    copy is sanitized in the download route as well, beside this downgrade (see the comment there)."""
    ct = (content_type or "").strip()
    # The length bound is the store's column width (BACKLOG #1619), so the served type and the stored
    # one share one limit. SQLite and PostgreSQL store a label of any length, and the bound keeps the
    # shape screen and the lookup from working over an arbitrarily long attacker string; no type on
    # the allow-list comes close to it. The screen admits ASCII only, where a character is one UTF-16
    # unit.
    if len(ct) > ATTACHMENT_CONTENT_TYPE_MAX or not _SAFE_MIME_RE.match(ct):
        return _DEFAULT_ATTACHMENT_MIME
    # The shape screen has already excluded parameters (``; charset=…``) and inner whitespace, so the
    # case-fold is the only normalization an exact lookup still needs.
    key = ct.casefold()
    key = _ATTACHMENT_SERVED_AS.get(key, key)
    return key if key in _INERT_ATTACHMENT_TYPES else _DEFAULT_ATTACHMENT_MIME


def _attachment_extension(content_type: str) -> str:
    """The download-name extension for an ALREADY-downgraded served type: the allow-list's own value, or
    :data:`_DEFAULT_ATTACHMENT_EXT` for anything else (``application/octet-stream`` included)."""
    return _INERT_ATTACHMENT_TYPES.get(content_type.casefold(), _DEFAULT_ATTACHMENT_EXT)


def _attachment_filename(attachment_id: str, content_type: str) -> str:
    """A header-safe download filename. ``attachment_id`` is a 64-hex sha256 (safe by construction); a
    short prefix keeps it readable and the allow-list's own extension hints the type.

    No user/attacker text reaches the ``Content-Disposition`` header, and no HOST state reaches it either:
    the extension comes from :func:`_attachment_extension`, never from :func:`mimetypes.guess_extension`,
    which reads the Windows registry. Callers pass the ALREADY-downgraded
    :func:`_safe_attachment_content_type` result, so only a type on the allow-list can source an
    extension."""
    return f"attachment-{attachment_id[:16]}{_attachment_extension(content_type)}"


def _is_attachment_download_path(path: str) -> bool:
    """True for the JSON attachment download route and the web console's ``/ui`` delegate of it."""
    return _ATTACHMENT_PATH_RE.match(path) is not None


class AttachmentSecurityHeadersMiddleware:
    """Re-assert :data:`_ATTACHMENT_CSP` on every attachment download response (ASVS 1.3.4).

    The route sets the header on its own ``Response``, which is enough on the JSON API path. It is NOT
    enough on the console's ``GET /ui/messages/{id}/attachments/{id}`` delegate, which re-serves the very
    same ``Response`` object: two ``/ui``-scoped writers **assign** (not ``setdefault``) a
    ``Content-Security-Policy`` on any non-static ``/ui`` path — the engine's own ``_security_headers``
    overlay and the console's ``UiSecurityHeadersMiddleware`` nonce CSP — so a route-level header there
    is silently overwritten with a console CSP that has no ``sandbox``. Neither of those may be relaxed
    globally without neutering the console's own hardening.

    So this middleware is registered **after** ``mount_ui`` and therefore sits OUTSIDE both writers: on
    the response path an outer ``send`` wrapper runs last, and last writer wins. It is scoped to the two
    attachment paths, is a strict pass-through for everything else, and is a pure-ASGI middleware (not
    ``BaseHTTPMiddleware``) so it adds no task hop. It stays INSIDE ``ClientNetworkMiddleware``, whose
    address denial short-circuits with its own headers before reaching here.

    ``tests/test_attachment_download_api.py`` asserts the SERVED header on both paths, so a middleware
    re-ordering that puts a ``/ui`` CSP writer back on top fails there rather than silently."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _is_attachment_download_path(scope.get("path", "")):
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["Content-Security-Policy"] = _ATTACHMENT_CSP
            await send(message)

        await self.app(scope, receive, send_wrapper)


def _needle_shape(needle: str) -> str:
    """A PHI-safe, coarse classifier of a search needle's *shape* for the audit (NEVER its value).

    An operator's needle may itself be PHI — an MRN, a patient name (ADR 0046 §4/AC-6). The audit must
    record *that a content search ran and roughly what kind of term*, never the term verbatim. We emit
    only a structural class, the first of ``str.isdigit`` (``digits``), ``isalpha`` (``alpha``) and
    ``isalnum`` (``alnum``) the needle passes, else ``mixed`` — not the characters — so even a
    9-digit MRN logs as ``digits`` with a length, never the number itself.

    The shape is read with the padding removed: ``make_spec`` keeps a needle's spaces (BACKLOG #6700),
    and a pasted `` 123456789`` is still an MRN-shaped lookup, so it must audit as ``digits``."""
    needle = needle.strip()
    if needle.isdigit():
        return "digits"
    # Before isalnum, which every all-letter needle also passes (BACKLOG #6700).
    if needle.isalpha():
        return "alpha"
    if needle.isalnum():
        return "alnum"
    return "mixed"


def _scan_limit_or_default(value: int | None) -> int:
    """Resolve a POST body's optional ``scan_limit`` against the bounds the GET's ``Query`` enforces.

    The body model cannot carry the ceiling itself: the constants live in
    :mod:`messagefoundry.store.content_search`, and importing them into ``api/models.py`` would drag
    the engine into every process that imports those models — the coupling ADR 0088 exists to prevent.
    So the resolution happens here, where the real constants are already in scope. 422 is what FastAPI
    returns for an out-of-range ``Query``, so both shapes refuse the same way."""
    if value is None:
        return DEFAULT_CONTENT_SCAN_LIMIT
    if value > MAX_CONTENT_SCAN_LIMIT:
        raise HTTPException(422, f"scan_limit must be at most {MAX_CONTENT_SCAN_LIMIT}")
    return value


def _search_audit_detail(
    spec: SearchSpec, result: object, *, filters: dict[str, str | None]
) -> dict[str, object]:
    """Build the ``message_search`` audit detail — metadata filters + needle SHAPE + scan counts, with
    **no** needle value (AC-6). The HL7 ``field_path`` (e.g. ``PID-3``) is a structural locator, not PHI,
    so it is recorded; the matched VALUE is never recorded. ``needle_len`` is the needle's length with
    its padding removed, as :func:`_needle_shape` reads it (BACKLOG #6700)."""
    # `result` is a MessageSearchResult (kept loosely-typed to avoid importing the store dataclass here).
    scanned = getattr(result, "scanned", None)
    matched = getattr(result, "matched", None)
    truncated = getattr(result, "truncated", None)
    detail: dict[str, object] = {
        "filters": {k: v for k, v in filters.items() if v is not None},
        "scanned": scanned,
        "matched": matched,
        "truncated": truncated,
        "scan_limit": spec.scan_limit,
        "target": spec.target.value,
    }
    if spec.substring is not None:
        detail["needle_kind"] = "substring"
        detail["needle_shape"] = _needle_shape(spec.substring)
        detail["needle_len"] = len(spec.substring.strip())
    else:
        detail["needle_kind"] = "field_path"
        detail["field_path"] = spec.field_path  # structural locator, not PHI
        # Whether a value predicate was supplied (presence-test vs value-contains), but never the value.
        detail["field_value_present"] = spec.field_value is not None
        if spec.field_value is not None:
            detail["needle_shape"] = _needle_shape(spec.field_value)
            detail["needle_len"] = len(spec.field_value.strip())
    return detail


def _preset_target(stored: object) -> Any:
    """A stored preset's ``target``, with an absent or empty one read as ``"both"``. Any other
    value reaches ``make_spec`` as stored, so a non-text one is refused rather than dropped
    (BACKLOG #6700)."""
    return "both" if stored is None or stored == "" else stored


def _compose_preset_layers(
    criterias: list[dict[str, Any]], *, scan_limit: int
) -> tuple[SearchSpec, dict[str, str | None]]:
    """AND-compose N saved-preset criteria into one ``(SearchSpec, metadata-filters)`` for
    ``search_messages`` (ADR 0136 §5, BACKLOG #151). Each metadata scalar
    (``channel_id``/``status``/``message_type``/``control_id``) takes the first non-empty value and
    **rejects a conflicting second** (400). **Exactly one** preset may carry a content needle (a
    ``content`` substring or a ``field_path``[+``field_value``]); >1 or 0 → 400. Raises
    :class:`HTTPException` (400) on a conflict / missing-or-duplicate needle, and maps
    ``make_spec``'s refusal of a malformed needle to a 400 too.

    A lone ``field_value`` counts as a needle too, so ``make_spec`` refuses it (400) rather than the
    compose dropping it (BACKLOG #6700). Each needle is validated as it is found, at ``scan_limit``,
    so a malformed one is refused with its own cause rather than counted as a second needle. A
    preset that carries a needle passes its terms to ``make_spec`` as stored, so a non-text one
    there is refused rather than dropped. Whether a preset carries one is :func:`sends_a_needle`
    applied to its content and path stripped, so a blank one does not count here."""
    meta_keys = ("channel_id", "status", "message_type", "control_id")
    meta: dict[str, str | None] = dict.fromkeys(meta_keys)
    spec: SearchSpec | None = None
    for crit in criterias:
        for key in meta_keys:
            value = crit.get(key)
            value = value.strip() if isinstance(value, str) else value
            if value:
                if meta[key] is not None and meta[key] != value:
                    raise HTTPException(
                        400, f"layered presets conflict on {key!r}: {meta[key]!r} vs {value!r}"
                    )
                meta[key] = value
        # A lone field_value counts, so make_spec refuses it rather than the compose dropping it.
        # Counted on stripped values, as before: a blank stored content or field_path on a preset
        # that is not the needle is not a second needle.
        content, path = (
            v.strip() if isinstance(v, str) else v
            for v in (crit.get("content"), crit.get("field_path"))
        )
        if not sends_a_needle(content, path, crit.get("field_value")):
            continue
        # make_spec reads an empty or blank term as not sent, so nothing here coerces one.
        try:
            found = make_spec(
                content=crit.get("content"),
                field_path=crit.get("field_path"),
                field_value=crit.get("field_value"),
                target=_preset_target(crit.get("target")),
                scan_limit=scan_limit,
            )
        except (ContentSearchError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc
        if spec is not None:
            raise HTTPException(
                400, "layered search allows at most one content predicate across presets"
            )
        spec = found
    if spec is None:
        raise HTTPException(
            400,
            "layered search needs exactly one preset carrying a content term (substring or field)",
        )
    return spec, meta


def _dead_row(row: Row) -> DeadLetterRow:
    d = dict(row)
    return DeadLetterRow(
        outbox_id=d["outbox_id"],
        message_id=d["message_id"],
        channel_id=d["channel_id"],
        destination_name=d["destination_name"],
        attempts=d["attempts"],
        last_error=d.get("last_error"),
        failed_at=d["updated_at"],
        control_id=d.get("control_id"),
        message_type=d.get("message_type"),
        received_at=d["received_at"],
        summary=d.get("summary"),
    )


def _scope(identity: Identity) -> list[str] | None:
    """The caller's per-channel allow-list for store filters (None = all channels)."""
    return None if identity.allowed_channels is None else sorted(identity.allowed_channels)


#: PHI-bearing columns that stay UNENCRYPTED at rest on the SQL Server backend even when a key is
#: configured. RETIRED (empty) as of H4 (S5): error/last_error/message_events.detail now route through
#: the same store cipher on SQL Server as on SQLite/Postgres, so SQL Server is at full at-rest parity and
#: GET /security/posture reports no residual. Kept as an explicit empty tuple (rather than deleting the
#: surface) so the posture route still emits the per-backend coverage field with a documented anchor.
_SQLSERVER_PLAINTEXT_RESIDUAL: tuple[str, ...] = ()


def _plaintext_columns(backend: str, *, encryption_enabled: bool) -> list[str]:
    """The PHI-bearing columns NOT encrypted at rest on ``backend`` (M5). Empty when encryption is off
    (N/A — every column is plaintext, which the ``encryption_enabled=false`` bit already conveys), and
    now empty on EVERY backend: SQLite, Postgres, and (as of H4) SQL Server all have full at-rest
    coverage of the PHI-bearing columns."""
    if not encryption_enabled:
        return []
    if backend == StoreBackend.SQLSERVER.value:
        return list(_SQLSERVER_PLAINTEXT_RESIDUAL)  # () since H4 — full parity, no residual
    return []


#: The ``X-Refusal-Code`` value of the upload resend's 403 for an acting username that cannot label
#: an injected message (BACKLOG #6589). The channel denial's 403 carries none, so a client tells the
#: two apart by it; the web console's ``uploaded_logs`` routes read the same value.
RESEND_USERNAME_REFUSAL_CODE: Final = "username_unusable"

#: The status a refused operator resubmission answers with, by the ingress guard that refused it
#: (BACKLOG #1911). An oversize body is 413. A body that contradicts the inbound's declared type is 415,
#: the same status the upload route gives a non-text file. A body the listener could not have decoded,
#: an HL7 body ``Peek.parse`` or the document-marker check refuses, or one a ``validation.strict``
#: inbound's strict hl7apy validation refuses or times out on, is 422. The edit-resend direct path
#: refuses fewer bodies than the listener: ``admit_resubmitted_body`` says which. A ``parse``
#: refusal there is at least a parser fault, and a body past ``Peek.parse``'s segment cap is a
#: ``size`` refusal, as on a re-route.
_INGRESS_GUARD_STATUS: dict[str, int] = {
    "size": 413,
    "type": 415,
    "decode": 422,
    "parse": 422,
    "ingest": 422,
    "strict": 422,
}

#: The edit-resend refusals that spend the step-up proof even before the store write: at least a
#: target out of scope, an unknown message or target, and a target or origin that cannot take the
#: write (owner ruling 2026-11-07, #3241 added item 1, which supersedes R1 for these three
#: statuses). Every other refusal before the write refunds, so a new refusal raised before the
#: write in ``_edit_resend_core`` is checked against this set.
_EDIT_RESEND_SPENDING_REFUSALS = frozenset({403, 404, 409})


async def _guard_resubmission(
    engine: Engine,
    identity: Identity,
    request: Request,
    *,
    raw: str,
    inbound: InboundConnection | None,
    action: str,
    channel_id: str | None,
    detail: dict[str, object],
) -> str:
    """Admit a resubmitted body as the target inbound's listener would, or refuse it (BACKLOG #1911).

    The upload resend and the edit-resend paths write the stage row directly, so the listener's size
    ceiling, declared-type checks and strict validation never ran on them. This runs the same guards
    (:func:`~messagefoundry.pipeline.ingress_guards.admit_resubmission`) before anything is written
    and returns the form to commit, which the caller writes instead of the body it was handed. A
    refusal is an HTTP 4xx, an ``action`` audit row and a log line, and no message row is written, so
    count-and-log holds: no body is accepted and then dropped. Off the event loop, because the body can
    be as large as an upload.

    The audit row carries ids, the guard's phase and its reason. The reason is written to carry no byte
    of the body, so neither the row nor the 4xx detail echoes PHI. A strict refusal counts hl7apy's
    errors rather than quoting them, since that text can echo a field value.

    The 4xx is raised after the handler has ended, with only the phase and reason kept, so the caught
    error is on neither of its chains (BACKLOG #1796). ``from None`` would leave it on
    ``__context__``, and a guard error's own chain has held the whole body."""
    try:
        return await admit_resubmission(raw, inbound)
    except IngressGuardError as exc:
        phase, reason = exc.phase, exc.reason
    await engine.store.record_audit(
        action,
        actor=identity.username,
        channel_id=channel_id,
        detail=json.dumps({**detail, "phase": phase, "reason": reason}),
        client=client_ip(request),
    )
    _log.warning("%s: refused by the ingress guards (phase=%s)", action, phase)
    raise HTTPException(_INGRESS_GUARD_STATUS[phase], reason)


async def _record_control_audit(
    engine: Engine,
    identity: Identity,
    name: str,
    action: str,
    *,
    role: str,
    running: bool,
    client: str | None,
    reason: str | None = None,
    refused: bool = False,
) -> None:
    """Audit a start/stop/restart of a connection (BACKLOG #1642).

    Written when the action completed, and for at least an inbound's refused start or restart and
    an outbound's the store stopped (:func:`_record_refused_control_audit`), where ``running`` is
    the lane's state after the refusal. A refused restart has already stopped the lane, so that row
    records something that happened. The denial paths write ``auth.channel_denied`` instead. At least a 404 and the 409 for a connection not deployed
    write no row here: nothing was attempted, so a row would assert an action that did not happen.

    ``reason``, where set, joins the row's detail. Only a store fault sets it (vault BACKLOG #3746),
    with the value a reload's row uses for one, so an audit reader can tell it from a refused CA.

    ``refused`` marks the row of a refused start or restart with ``refused: true``, so it cannot
    read as a completed action when ``running`` is true (vault BACKLOG #3746).

    ``role`` is the RESOLVED role of the branch that ran (``source`` for an inbound, ``destination``
    for an outbound), never ``_dual_role_control``'s ``role`` ARGUMENT: that argument is ``None`` on
    every bare-name JSON caller and a real value only on the console's bulk path, so recording it raw
    would leave the same operation attributed two different ways and NULL on the commoner one.

    ``channel_id`` follows the sibling ``connection_credential_test`` row: an inbound IS its channel,
    while an outbound spans channels and so carries none.

    ``client`` (ADR 0150) is REQUIRED, unlike the ``_audit_channel_denied`` sibling's optional one:
    that helper is also handed to the console seam as a bare callback with no request in hand, while
    every caller of this one already has the address resolved, so a default would only let a future
    caller drop it silently."""
    await engine.store.record_audit(
        "connection_control",
        actor=identity.username,
        channel_id=name if role == "source" else None,
        detail=json.dumps(
            {"connection": name, "action": action, "role": role, "running": running}
            | ({"refused": True} if refused else {})
            | ({"reason": reason} if reason is not None else {})
        ),
        client=client,
    )


async def _record_refused_control_audit(
    engine: Engine,
    identity: Identity,
    name: str,
    action: str,
    *,
    role: str,
    running: bool,
    store_fault: bool,
    client: str | None,
) -> None:
    """:func:`_record_control_audit` for a control that was refused: at least an inbound start or
    restart, an outbound start or restart the store stopped, and any start, stop or restart a downed
    graph refused (BACKLOG #5702), whose row carries no ``reason``. ``role`` is the resolved role and ``running`` the lane's state
    after the refusal, which is not always stopped: at least a lane that failed at boot on a store
    fault stays unpaused through a start the store stopped.

    Written fail-soft, as :func:`_audit_refused_reload`'s row is. The refusal's answer stands
    whether or not the row lands, and a store that stopped the trust-anchor check is likely to
    refuse this row too, which would turn that answer into a 500 (vault BACKLOG #3746). A failed
    write is logged at ERROR, and a cancel waits a bounded time for the row."""
    actor = identity.username
    reason = "store_unavailable" if store_fault else None
    await write_audit_soft(
        lambda: _write_through_cancel(
            _record_control_audit(
                engine,
                identity,
                name,
                action,
                role=role,
                running=running,
                client=client,
                reason=reason,
                refused=True,
            ),
            lambda: _lost_row(
                "connection_control",
                actor,
                f"refused {action} of {name} at {client or '-'}, reason {reason or '-'}",
            ),
        ),
        log=_log,
        message="a refused %s of %s connection %s by %s at %s, reason %s: its "
        "connection_control row failed",
        args=lambda: (
            action,
            role,
            scrub_log_argument(name),
            scrub_log_argument(actor),
            scrub_log_argument(client or "-"),
            reason or "-",
        ),
        # (), as write_audit_soft's docstring asks where a raise would replace the answer owed.
        defects=(),
    )


async def _audit_alert_rules_withheld(
    request: Request, identity: Identity, shown: int, withheld: int
) -> None:
    """Record that ``GET /alerts/rules`` withheld ``withheld`` rules from a channel-scoped caller
    (BACKLOG #3403). The detail is the two counts, never a rule's contents.

    Not ``auth.channel_denied``: the read was answered, and that action feeds the security-signal
    denial count, so routine alerts-page loads could raise a denial-burst alert.

    Written fail-soft. The withheld rules stay withheld whether or not the row lands, so a store
    refusal, and a defect in :data:`~messagefoundry.audit_write.AUDIT_WRITE_DEFECTS` too, is
    logged at ERROR with its traceback, and the narrowed answer still returns. A fault outside the
    catch set, :func:`~messagefoundry.store.base.audit_write_errors`, still escapes as a 500. The
    auth service's own audit writes catch the same set. A cancel that lands during the write waits a
    bounded time for the row, and a row that still does not land is logged at ERROR with its counts
    (:func:`_write_through_cancel`). Why the row is not coalesced is in docs/SECURITY.md.

    The row goes through the auth service's store, the one its own audit rows use: only a
    channel-scoped caller withholds a rule, such a caller exists only when that service is attached,
    and the engine may not be."""
    auth = get_auth(request)
    actor = identity.username
    if auth is None:
        _log.error(
            "GET /alerts/rules showed %d and withheld %d rules from %s with no auth service to "
            "audit it",
            shown,
            withheld,
            scrub_log_argument(actor),
        )
        return
    store = auth.store
    client = client_ip(request)
    detail = json.dumps({"shown": shown, "withheld": withheld})
    await write_audit_soft(
        lambda: _write_through_cancel(
            store.record_audit("alert_rules_withheld", actor=actor, detail=detail, client=client),
            lambda: (
                f"{_lost_row('alert_rules_withheld', actor, detail)} "
                f"client={scrub_log_argument(client or '-')}"
            ),
        ),
        log=_log,
        # Not the route: the console's alerts page reads the rules through this handler too.
        message="a read of the alert rules showed %d and withheld %d rules from %s at %s, but its "
        "audit row failed",
        args=lambda: (
            shown,
            withheld,
            scrub_log_argument(actor),
            scrub_log_argument(client or "-"),
        ),
        # (), as write_audit_soft's docstring asks where a raise would replace the answer the
        # caller owes. A 500 here would also tell a scoped caller that hidden rules exist.
        defects=(),
        errors=audit_write_errors(),
    )


#: What the connection-test routes return for a refused trust anchor, in place of its text.
_ANCHOR_REFUSED_DETAIL = "trust anchor refused; see the server log"

#: What a route answers for a trust-anchor check the store stopped, which says nothing against the
#: anchor (BACKLOG #3091): at least a reload, an operator start of an inbound or an outbound, and a
#: connection test. Fixed text, because a connection test's detail is written to
#: ``audit_log.detail`` (vault BACKLOG #3746).
_ANCHOR_STORE_DETAIL = (
    "the engine could not reach its store to check a trust anchor; see the engine log"
)

#: :data:`_ANCHOR_STORE_DETAIL` for a restart, whose stop half already ran. The connection stays
#: stopped only until the next start, which need not be an operator's (vault BACKLOG #3746).
_ANCHOR_STORE_RESTART_DETAIL = (
    "the engine could not reach its store to check a trust anchor, so this restart left the "
    "connection stopped until its next start, which at least an operator, a schedule or a rule "
    "can make; see the engine log"
)


def _anchor_store_detail(action: str) -> str:
    """The fixed answer for a start or restart whose trust-anchor check the store stopped."""
    return _ANCHOR_STORE_RESTART_DETAIL if action == "restart" else _ANCHOR_STORE_DETAIL


class _ConnectionTestRun(ConnectionTestResult):
    """A :class:`ConnectionTestResult`, plus what the route's audit row needs and the reply does
    not carry (vault BACKLOG #3746). ``_check_stopped`` is True when the test ended in
    ``check_test_anchor``, before its connector was built. ``_reason`` is the row's ``reason``, set
    only for a check the store stopped. Private attributes, so neither reaches the response."""

    _check_stopped: bool = PrivateAttr(default=False)
    _reason: str | None = PrivateAttr(default=None)


async def _run_connection_test(
    rr: RegistryRunner, name: str, direction: Literal["in", "out"]
) -> _ConnectionTestRun:
    """Build a fresh connector for ``name`` and probe its reachability, never disturbing the live one.
    Reports a config (bad ``env()``/egress/settings) or connectivity failure in the result rather than
    raising — only an unexpected bug would 500. Closes the test connector afterward.

    Every ``detail`` here is scrubbed and length-bounded, because it does not stay in the response: the
    route JSON-dumps it into ``audit_log.detail``, the one at-rest error column written **without** the
    store cipher and teed **off-box** to syslog/SIEM. ``safe_*`` redacts PHI shapes and bounds the
    length; it has no notion of a credential, so what actually keeps a secret out of here is the rule
    that a connector's exceptions never interpolate a credential *value* — this is depth, not the seal."""

    def _result(
        *,
        supported: bool,
        success: bool,
        ms: float,
        detail: str | None,
        check_stopped: bool = False,
        reason: str | None = None,
    ) -> _ConnectionTestRun:
        run = _ConnectionTestRun(
            name=name,
            direction=direction,
            supported=supported,
            success=success,
            duration_ms=round(ms, 1),
            detail=detail,
        )
        run._check_stopped, run._reason = check_stopped, reason
        return run

    # A not-deployed connection (#233, ADR 0111) has no live endpoint to reach, and its env() must
    # NEVER be resolved — so short-circuit BEFORE build_test_connector, which would resolve env()
    # (raising on absent secrets), build a throwaway connector, and open a probe socket to the peer.
    # The route has already enforced RBAC, so this can't disclose the not-deployed state to an
    # unauthorized caller. supported=False (not success=False): there is nothing here to probe, which
    # is a different answer from "probed and it failed" — it mirrors the not-testable listen-source case.
    # The half the route resolved, so a name that is both an inbound and an outbound is judged on
    # the half under test.
    conn = (rr.registry.inbound if direction == "in" else rr.registry.outbound).get(name)
    if conn is not None and not conn.deployed:
        return _result(
            supported=False,
            success=False,
            ms=0.0,
            detail="connection is not deployed (deployed=false) — nothing to test",
        )

    checked = False
    try:
        # vault BACKLOG #2371: the dialling CA first, as a lane build checks it.
        await rr.check_test_anchor(name, direction=direction)
        checked = True
        # The build runs off the event loop: it can list folders and read files, such as a
        # DATABASE connector's sslcapath entries (engine PR 2815, hold F2).
        _direction, connector = await rr.build_test_connector_off_loop(name, direction=direction)
    except WiringError as exc:
        # This catch is EXHAUSTIVE only because build_test_connector normalizes every build failure to
        # WiringError; it did not always, and the escape cost more than a 500. The credential route's
        # audit write sits AFTER this call, so a raise past here skipped the OUTCOME row on a
        # security-relevant probe — the authz GRANT row still landed (BACKLOG #1824).
        if explicit_cause(exc, AnchorStoreUnavailable) is not None:
            # Neither a refused CA nor a failed build (vault BACKLOG #3746). The check logged the
            # store's own error; this line names the test it stopped.
            _log.warning(
                "connection test of %s stopped: the store refused its trust-anchor audit",
                scrub_log_argument(name),
            )
            return _result(
                supported=True,
                success=False,
                ms=0.0,
                detail=_ANCHOR_STORE_DETAIL,
                check_stopped=True,
                reason="store_unavailable",
            )
        failure = safe_text(str(exc))
        if trust_anchor_cause(exc) is not None:
            # A trust-anchor refusal names the CA's path, the folders above it and its SHA-256. The
            # full text goes to the operator log, as the reload route's does; the caller and the
            # audit row get a fixed line (BACKLOG #1142).
            _log.warning("connection test refused %r (trust anchor): %s", name, exc)
            failure = _ANCHOR_REFUSED_DETAIL
        return _result(
            supported=True, success=False, ms=0.0, detail=failure, check_stopped=not checked
        )
    start = time.monotonic()
    supported, success, detail = True, False, None
    try:
        await asyncio.wait_for(connector.test_connection(), _CONNECTION_TEST_TIMEOUT)
        success = True
    except TestNotSupportedError as exc:
        supported, detail = False, safe_text(str(exc))
    except TimeoutError:
        detail = f"timed out after {_CONNECTION_TEST_TIMEOUT:.0f}s"
    except DeliveryError as exc:
        detail = safe_text(str(exc))
    except Exception as exc:  # noqa: BLE001 - any probe failure is reported in the result, never a 500
        detail = safe_exc(exc)
    finally:
        with suppress(Exception):  # closing a test connector must never mask the result
            if isinstance(connector, DestinationConnector):
                await connector.aclose()
            else:
                await connector.stop()
    return _result(
        supported=supported, success=success, ms=(time.monotonic() - start) * 1000.0, detail=detail
    )


class _SummaryAuditCoalescer:
    """Coalesces PHI-summary access auditing into ONE ``summary_access`` audit row per
    ``(actor, channel-scope, hour)`` window, carrying the running count of summaries exposed in that
    window (review M-5).

    Auditing is **server-enforced**: every list response that returns non-redacted summaries is
    counted, regardless of any client flag — so a scripted bulk fetch can't harvest the patient census
    unaudited. Coalescing keeps routine console polling to one row/hour while a bulk harvest shows a
    large count. A window's total is flushed when a later summary access rolls into a new hour (the
    keyed window, plus a sweep so a *different* actor's later access also flushes stragglers); the
    active window is also flushed on :meth:`flush` (engine shutdown). The in-process dict is safe
    because the engine is a single uvicorn worker (single-connection store + ``asyncio.Lock``)."""

    def __init__(self) -> None:
        # (actor, scope) -> {"hour": int, "count": int, "masked": int}; scope is the channel filter
        # ("" = all channels). ``count`` is summaries the caller could READ; ``masked`` is rows
        # returned display-masked, kept apart so one can never be read as the other.
        self._windows: dict[tuple[str | None, str], dict[str, int]] = {}

    def _roll(
        self, actor: str | None, scope: str, count: int, hour: int, *, masked: int = 0
    ) -> list[tuple[str | None, str, int, int, int]]:
        """Accumulate ``count`` and ``masked`` into the ``(actor, scope)`` window for ``hour`` and
        return any windows to flush now — every window whose hour has passed. Synchronous (no
        ``await``), so the dict is mutated atomically w.r.t. the event loop and a window can't be
        double-emitted."""
        emit: list[tuple[str | None, str, int, int, int]] = []
        for (a, sc), win in list(self._windows.items()):
            if win["hour"] != hour:
                emit.append((a, sc, win["hour"], win["count"], win.get("masked", 0)))
                del self._windows[(a, sc)]
        win = self._windows.setdefault((actor, scope), {"hour": hour, "count": 0, "masked": 0})
        win["count"] += count
        win["masked"] += masked
        return emit

    async def note(
        self,
        store: Store,
        actor: str | None,
        scope: str | None,
        count: int,
        now: float,
        *,
        masked: int = 0,
    ) -> None:
        """Count ``count`` exposed and ``masked`` display-masked summaries for ``actor``; emit a
        coalesced audit row for any window that just rolled over.

        A window is opened by EITHER count, so a bulk list fetch that returned only masked rows is
        still audited (ASVS 14.2.6, BACKLOG #1187) -- it disclosed nothing, but a 5,000-row scrape
        must not become indistinguishable from no request at all. ``count`` keeps its meaning:
        summaries the caller could actually READ."""
        if count <= 0 and masked <= 0:
            return
        rolled = self._roll(actor, scope or "", count, int(now // 3600), masked=masked)
        for a, sc, win_hour, win_count, win_masked in rolled:
            await self._emit(store, a, sc, win_hour, win_count, win_masked)

    async def flush(self, store: Store) -> None:
        """Emit every pending window (e.g. on engine shutdown) so an active window isn't lost.

        Every window is attempted even when one write fails, and the failures are raised together
        afterwards. The dict is cleared first, so stopping at the first error would drop every window
        after it with no trace (BACKLOG #1640)."""
        windows = list(self._windows.items())
        self._windows.clear()
        errors: list[Exception] = []
        for (a, sc), win in windows:
            try:
                await self._emit(store, a, sc, win["hour"], win["count"], win.get("masked", 0))
            except Exception as exc:  # re-raised below, grouped; the caller decides what to do
                errors.append(exc)
        if errors:
            raise ExceptionGroup(
                f"{len(errors)} of {len(windows)} summary-access windows could not be written",
                errors,
            )

    @staticmethod
    async def _emit(
        store: Store, actor: str | None, scope: str, hour: int, count: int, masked: int = 0
    ) -> None:
        # ``count`` keeps its documented meaning -- summaries the caller could READ -- so a reader
        # of an older row is not silently re-scoped. ``masked`` is additive and distinguishes a
        # scrape that harvested nothing from one that harvested identifiers.
        await store.record_audit(
            "summary_access",
            actor=actor,
            channel_id=(scope or None),
            detail=json.dumps({"count": count, "masked": masked, "window_start": hour * 3600}),
        )


# fastapi 0.142 ships OpenTelemetry telemetry that is on by default. Left on, it would read
# OTEL_EXPORTER_OTLP_* before lifespan startup and install its own OTLP exporters whenever the
# SDK is importable (the [otel] extra installs it). Its logs carry unhandled-exception messages and
# stack traces, and it hands any log processor the request's validation errors with their original
# input values; here either can be PHI. That would send data off the host with no reviewed
# [api] setting behind it (CLAUDE.md section 9). Every switch is off, not only auto_configure: with
# auto_configure alone, any provider another component configures globally would still receive
# fastapi's spans, request metrics and validation logs, and fastapi would still parse inbound trace
# headers through the global propagators. The engine's own optional OTLP metrics export
# (api/metrics.py, BACKLOG #21) builds its own provider and does not depend on any of this.
# fastapi 0.143 turns auto_configure on only when FASTAPI_OTEL_AUTO_CONFIGURE=true; the explicit
# False here beats that variable. tests/test_api_fastapi_telemetry_off.py pins it.
_FASTAPI_TELEMETRY_OFF: TelemetryConfig = {
    "tracing": False,
    "metrics": False,
    "logs": False,
    "operation_spans": False,
    "auto_configure": False,
}


def _refuse_a_secret_in_the_service_environment(
    caller: str, security_settings: SecuritySettings | None
) -> None:
    """Raise where ``serve`` would refuse to start on its own Windows service environment.

    The rule is ``serve``'s and ``supervise``'s, :func:`service_env_start_refusal`, so an app
    built here without either of them refuses on the same finding (vault BACKLOG #2595, #8212
    item 1). ``service_env_posture`` says what the reading covers, and when it cannot read the
    lists. The dial is ``security_settings.enforcement``, as every other check in ``create_app``
    reads it, so ``create_managed_app``'s ``security_enforcement`` does not change this one."""
    enforcing = (security_settings or SecuritySettings()).enforcement
    refused = service_env_start_refusal(
        service_env_posture(), enforcing=enforcing is SecurityEnforcement.ENFORCE
    )
    if refused is not None:
        raise ServiceEnvironmentRefused(f"{caller}: refusing to start: {refused}")


def create_app(
    engine: Engine | None = None,
    *,
    lifespan: object | None = None,
    auth: AuthService | None = None,
    ai_settings: AiSettings | None = None,
    store_settings: StoreSettings | None = None,
    security_settings: SecuritySettings | None = None,
    approvals: ApprovalsSettings | None = None,
    alerts_settings: AlertsSettings | None = None,
    service_settings: ServiceStatusSettings | None = None,
    # The [tls] section POST /ai/chat and POST /alerts/test-email resolve their trust anchor and
    # CRL from (BACKLOG #5527 item 8), stashed on app.state. None stashes no [tls] policy.
    tls_settings: TlsSettings | None = None,
    expose_docs: bool = False,
    allow_no_auth: bool = False,
    # ON by default (BACKLOG #1277), matching [diagnostics].audit_all_authz. Two defaults for one
    # posture is how drift starts, so an app built here without the argument runs what `serve` runs.
    audit_all_authz: bool = True,
    ws_allowed_origins: Sequence[str] = (),
    serve_ui: bool = False,
    public_origin: str | None = None,
    # ADR 0142: passed as CONFIG so the /ui/oidc registrar can gate at MOUNT time. It cannot read
    # app.state.auth -- create_managed_app attaches the service in the lifespan, AFTER mount_ui
    # has already fixed the route table.
    oidc_enabled: bool = False,
    # ASVS 3.7.3 (seam v17): the configured IdP authorization endpoint, for the interstitial's
    # DISPLAY host. Config, never request input — see UiDeps.oidc_authorization_host.
    oidc_authorization_endpoint: str = "",
    # None derives it from loopback + the proxy fields below (BACKLOG #2219); see the state line. An
    # explicit value also drives the console's loopback origin fallback (BACKLOG #2217), so it
    # asserts where the browser connects from, not only whether passkeys may use the request URL.
    webauthn_rp_from_request: bool | None = None,
    exposure_protected: bool = False,
    loopback: bool = False,
    tls_terminated_upstream: bool = False,
    tls_client_cert_identities: Mapping[str, Mapping[str, str]] | None = None,
    trusted_proxies: Sequence[str] = (),
    phi_read_hop_secure: bool = True,
    log_dir: str | None = None,
    configured_log_level: str | None = None,
) -> FastAPI:
    # Vault BACKLOG #3673, defect 3: an application that builds the API without the command line
    # gets the remote-debugging hook here, rather than late or never. It goes in after the API's
    # imports, so a script injected while they load still runs. Installing at import would put a
    # permanent audit hook in every process that imports the package, which this does not.
    # messagefoundry/remotedebug.py says what the hook does, and why a repeat call adds no copy and
    # no second unraisable-hook wrapper (the Lander's finding 2 on engine PR 2573).
    install_remote_debug_guard()
    _refuse_a_secret_in_the_service_environment("create_app", security_settings)
    # The open mode is the opt-in with no service, and nothing else (vault BACKLOG #2825). Beside a
    # service the opt-in would leave a live open-mode flag on a signed-in app, so it is refused.
    if allow_no_auth and auth is not None:
        raise ValueError(
            "create_app: allow_no_auth=True was passed beside an auth service; pass the opt-in "
            "only with no service, since a service always requires sign-in"
        )
    # The interactive docs (at least /docs and /redoc) and the OpenAPI schema (/openapi.json) are off by
    # default: they widen the attack surface and disclose the schema, which matters the moment the
    # API binds off-loopback. Opt in with [api] expose_docs = true. See docs/PHI.md §10.
    #
    # redirect_slashes=False (BACKLOG #1968): Starlette otherwise answers a trailing-slash miss with a
    # pre-auth 307 whose absolute Location carries the scope scheme. Behind a TLS-terminating proxy
    # whose X-Forwarded-Proto is not trusted or not sent, that scheme is http, so the redirect would
    # point the client at an http:// URL. A trailing-slash miss is now a 404.
    # tests/test_api_redirect_slashes.py pins that no route ends in "/" and no mount redirects.
    if engine is not None and lifespan is None:
        # The embedded path: the caller owns the engine, and this app still owns its approval
        # gate's start and stop (BACKLOG #1562). A caller passing its own lifespan runs those
        # steps itself; _embedded_lifespan names them.
        lifespan = _embedded_lifespan
    app = FastAPI(
        title="MessageFoundry",
        version=__version__,
        lifespan=lifespan,  # type: ignore[arg-type]
        docs_url="/docs" if expose_docs else None,
        redoc_url="/redoc" if expose_docs else None,
        openapi_url="/openapi.json" if expose_docs else None,
        redirect_slashes=False,
        # Vault BACKLOG #2604: deny by default. Every route registered on this app refuses a request
        # unless it carries a gate or a public declaration; security.refuse_undeclared_route says
        # what that covers and what it does not.
        dependencies=[Depends(refuse_undeclared_route)],
        telemetry=_FASTAPI_TELEMETRY_OFF,
    )
    # Vault BACKLOG #2739: every route registered on this app from here on is built by this class,
    # which refuses a caller with no identity BEFORE FastAPI reads the request body. Set before the
    # first route is added, and on the router because ``FastAPI()`` takes no route class. The class
    # says what it does not cover; a route reached through ``include_router`` is one. The engine
    # includes no router; refuse_undeclared_route refuses a route whose gate only an include adds.
    app.router.route_class = AuthenticatedBeforeBodyRoute
    # DR activate, DR release, config reload, an upload's upload.create row and an upload delete
    # outlive a caller the request deadline cancels (vault BACKLOG #2751, #2752, #2753, #3178).
    # Both lifespans drain what is still running; _app_drain_steps says when. One per app; the
    # handlers below close over it, so /ui gets it too, and so does the approval gate's released
    # reload.
    outliving = OutlivingOperations()
    app.state.outliving_operations = outliving
    if engine is not None:
        app.state.engine = engine
        # No notifier exists on this direct-construction path, so the gate's alerts log (its default).
        app.state.approval_gate = _build_approval_gate(
            engine,
            approvals or ApprovalsSettings(),
            resolve_identity=_requester_identity_resolver(app),
            outliving=outliving,
        )
    if auth is not None:
        app.state.auth = auth
    if ai_settings is not None:
        app.state.ai = ai_settings
    # #323 layer 3, BACKLOG #5527 item 8: the [tls] policy the AI broker and the alerts test send
    # read. On a direct create_app it is the embedder's to pass, and it should be the policy its
    # engine's connections were built with. create_managed_app's lifespan stashes its own at start.
    app.state.tls_settings = tls_settings
    # BACKLOG #5527 items 3 to 5: where POST /ai/chat holds its anchored opener. AiOpenerSlot's
    # docstring says why each app has its own.
    app.state.ai_opener_slot = AiOpenerSlot()
    # Store settings back the M5 GET /security/posture view (backend, key_provider source,
    # require_encryption / allow_unencrypted_phi). The managed-app lifespan sets the live value once the
    # store opens; here it supports the direct-construction (test) path.
    if store_settings is not None:
        app.state.store_settings = store_settings
    # Offline uploaded-logs store (BACKLOG #125/#126, ADR 0134). Filesystem-backed, encrypted at rest
    # under the SAME store DEK. DISABLED (None) unless [store].uploads_dir is set — so no PHI-at-rest
    # surface exists unless an operator opts in; every uploaded-logs route 503s when None.
    #
    # ASVS 11.3.4: prefer the LIVE store's cipher INSTANCE whenever one exists (an engine is bound here;
    # the managed-serve lifespan rebinds this from its own open store). Its AES-GCM invocation bound is
    # per-instance state, so a second cipher over the same DEK would charge nothing to the key's
    # persisted count and would keep encrypting past the fail-closed 2**32 ceiling. `build_store_cipher`
    # is the fallback for the genuinely store-LESS construction path only (embedding / tests), where
    # there is no bound to share and nothing durable to charge.
    app.state.upload_store = None
    if store_settings is not None and store_settings.uploads_dir:
        # Vault BACKLOG #2983: `serve` reaches this build before its lifespan opens the store, so
        # it is handed the instance posture the lifespan derives. None (no [ai]) is enforcing.
        posture = (
            hop_posture_from_ai(
                ai_settings, enforcement=(security_settings or SecuritySettings()).enforcement
            )
            if ai_settings is not None
            else None
        )
        upload_cipher = (
            engine.store.cipher()
            if engine is not None
            else build_store_cipher(store_settings, posture=posture)
        )
        app.state.upload_store = UploadStore(
            store_settings.uploads_dir,
            upload_cipher,
            max_bytes=store_settings.max_upload_bytes,
            # Per-user quotas + retention (ASVS 5.2.4) — defaults-ON, enforced in save() / prune.
            max_files_per_user=store_settings.max_upload_files_per_user,
            max_total_bytes_per_user=store_settings.max_upload_total_bytes_per_user,
            retention_days=store_settings.uploads_retention_days,
            # ASVS 2.3.4: the quota's cross-PROCESS half. The per-uploader lock inside UploadStore is
            # an asyncio.Lock and so is per-event-loop; N engine shards over one uploads_dir hold N
            # of them. Every shard shares this ONE unified store (ADR 0063), so it is the decision
            # point that spans them. None here is the genuinely store-LESS path (embedding / tests) —
            # the same path that falls back to build_store_cipher above.
            store=engine.store if engine is not None else None,
        )
    # ADR 0118: the EFFECTIVE [security] switch values (serve syncs the gate-flipped egress/retention back
    # in) back the read-only GET /security/posture view. None → the secure defaults for the test/embedding
    # path. There is NO settings-write route; the IDE is the sole authoring surface.
    app.state.security = security_settings or SecuritySettings()
    # [security].allowed_client_networks, pre-parsed + normalized once at construction. EMPTY (the
    # default) = no restriction: ClientNetworkMiddleware short-circuits on the first branch, so every
    # existing deployment and test is behaviourally identical. See api/client_networks.py for WHICH
    # address is evaluated and why.
    app.state.client_networks = app.state.security.client_networks
    # [api].trusted_proxies, for the address-monoculture tripwire only (a DECLARED proxy is the
    # supported way for the engine to see real client addresses, so the tripwire stands down).
    app.state.trusted_proxies = tuple(trusted_proxies)
    # Network-denial observability (the control must be visible or an operator cannot tell a lockout
    # from an outage): a monotonic counter + the last refused address, published by
    # GET /security/posture.
    app.state.client_denials = 0
    app.state.client_denied_last = None
    app.state.client_address_monoculture = False
    # Fail-closed when no auth is attached unless explicitly opted out (embedding/dev) — SYS-1.
    app.state.allow_no_auth = allow_no_auth
    # Whether THIS app serves its API documentation routes, for the posture read-out (#2385).
    app.state.expose_docs = expose_docs
    # ASVS 16.3.2 (#244): audit every authorization grant, not just the sensitive set. ON by default
    # since BACKLOG #1277; `serve` passes the resolved [diagnostics].audit_all_authz over the top.
    app.state.audit_all_authz = audit_all_authz
    # Loaded [alerts] config for the read-only /alerts/rules view (may be None, in which case the
    # route falls back to all-off defaults; a scoped caller's view also reads the engine's graph). The lifespan path sets the live value.
    app.state.alerts_settings = alerts_settings
    # [service] service-status reporting (L6a): default-off; the managed lifespan sets the live value,
    # here it backs the direct-construction (test) path.
    app.state.service_settings = service_settings
    # Configured [logging].log_dir for the GET /status app-log metering (#50) and GET /logs/tail.
    # None = stdout-only (no metering). The managed-app lifespan sets the live value; here it backs the direct-construction path.
    app.state.log_dir = log_dir
    # BACKLOG #171 (ADR 0130): the startup [logging].level baseline GET /logging/level reports next to the
    # (possibly runtime-overridden, ephemeral) effective level. None when unknown (embedding/test path).
    app.state.configured_log_level = configured_log_level
    app.state.ws_count = 0  # live /ws/stats connection count (API-WS cap)
    app.state.connection_flags_failing = False  # see _connection_flags
    # BACKLOG #76 (ADR 0065 amendment): the in-memory metrics-history ring the console trend charts read
    # from GET /metrics/history. Fed by the ~1s /ws/stats sampler below (no new task, no extra store I/O);
    # bounded + process-local (a durable table would flip store_schema — out of scope for this first slice).
    app.state.metrics_history = MetricsHistory()
    app.state.ws_allowed_origins = tuple(
        ws_allowed_origins
    )  # browser Origins for /ws/stats (4.4.2)
    # The /ui external origin for the same-origin CSRF/CSWSH checks when off-loopback behind a proxy
    # that doesn't preserve Host (ADR 0065). None = loopback / Host-preserving-proxy behavior.
    app.state.public_origin = public_origin
    # Whether the request Host may stand for the browser's origin when public_origin is unset (ADR
    # 0068 §7; the console's rp_id and, on loopback, its origin checks key on it, BACKLOG #2116,
    # #2217). Unpassed, it follows the rule serve uses, so an embedder cannot reopen #2116 by
    # omitting it (BACKLOG #2219). The name stays: the console reads it across ENGINE_UI_SEAM.
    app.state.webauthn_rp_from_request = (
        request_host_is_browser_origin(
            loopback=loopback,
            trusted_proxies=trusted_proxies,
            tls_terminated_upstream=tls_terminated_upstream,
        )
        if webauthn_rp_from_request is None
        else webauthn_rp_from_request
    )
    # L5b off-loopback hardening (ADR 0068 §8 — the fill1 proxy-scheme trap): exposure_protected
    # is the OPERATOR'S declaration that the browser-facing scheme is https (an operator
    # certificate or a declared terminator; the minted placeholder does not count). It forces the session cookie's Secure flag and HSTS regardless of the
    # per-request scheme — the scheme is computed ONCE at login and a proxy that omits
    # X-Forwarded-Proto would otherwise poison the cookie for the whole session.
    # tls_terminated_upstream additionally arms the one-shot /ui cleartext-scheme tripwire.
    app.state.exposure_protected = exposure_protected
    # ADR 0143: whether the API binds a loopback host (http://127.0.0.1 — a W3C potentially-trustworthy
    # origin). Read-only by the web console's UiSecurityHeadersMiddleware (via _auth.security_headers_
    # context) to engage the http-SAFE browser hardening (nonce-CSP / COOP / CORP / Reporting) over a
    # cleartext loopback secure-context WITHOUT auto-TLS. The session cookie's Secure / __Host- prefix
    # still keys on effective_https (real https), so login is not broken over cleartext loopback; HSTS
    # stays off here (the security-headers middleware emits it only over https / exposure_protected).
    app.state.loopback = loopback
    app.state.tls_terminated_upstream = tls_terminated_upstream
    # mTLS client-cert → principal allow-list (#200, ADR 0002). Read by security.resolve_client_cert_
    # identity to map a VERIFIED peer cert's issuer + subject/SAN to an Identity (deny-by-default). Keyed
    # by issuer DN, then by qualified name (#2237). Copied two levels deep so a caller mutating its own
    # map later cannot change who authenticates. The settings loader validates the shape.
    app.state.tls_client_cert_identities = {
        issuer: dict(names) for issuer, names in (tls_client_cert_identities or {}).items()
    }
    # #200 residual (ADR 0092): the API PHI-read DATA-PATH guard. The serve-start exposed-gate refuses a
    # prod-PHI cleartext bind, but the posture-keyed refusal was never applied to the PHI-read RESPONSE
    # path itself — so this derives the API serve-hop disposition ONCE (mirroring how the transport cells
    # stamp active_hop_posture) and stashes it for require_phi_read + the search route to enforce before
    # PHI leaves. A production-PHI instance whose serve hop is NOT proven secure (not loopback / TLS /
    # proxy-terminated) REFUSES rather than silently emitting PHI; the production-PHI clamp
    # (hop_insecure_escape_downgrades) stays the single authority for the global escape. posture=None (no
    # [ai], embedding/test) or a secure serve hop → ALLOW, so the loopback/dev default is byte-identical.
    _phi_read_enforcement = (security_settings or SecuritySettings()).enforcement
    _phi_read_posture = (
        hop_posture_from_ai(ai_settings, enforcement=_phi_read_enforcement)
        if ai_settings is not None
        else None
    )
    # BACKLOG #2193: the posture the alerts test send's SMTP login guard reads, for an embedding
    # of create_app alone. The managed lifespan sets it again from the same derivation.
    app.state.alert_hop_posture = _phi_read_posture
    app.state.phi_read_hop_disposition = phi_read_hop_disposition(
        _phi_read_posture,
        serve_hop_secure=phi_read_hop_secure,
        audited_opt_out=(
            hop_insecure_escape_downgrades(enforcing=_phi_read_posture.enforcing)
            if _phi_read_posture is not None
            else False
        ),
    )
    app.state.summary_auditor = _SummaryAuditCoalescer()  # coalesced PHI-summary access audit (M-5)
    # add_auth_routes registers the auth/user-admin JSON routes and RETURNS an AdminHandlers bundle of
    # its nested handlers; the /ui admin pages that reuse them now live in messagefoundry_webconsole and
    # are wired via mount_ui in the serve_ui tail below (Option B, ADR 0065). It runs UNCONDITIONALLY, so
    # its returned bundle's type lives in the engine leaf api._ui_seam (never the console package).
    admin = add_auth_routes(app)

    quiet_deliberate_export_stops()  # BACKLOG #3381; see ExportStopped

    @app.exception_handler(Exception)
    async def _unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
        # Catch-all so an unexpected error returns a generic 500 — never a stack trace or internal
        # detail to the client (ASVS 16.5.1). The real cause is logged server-side only; we log the
        # exception TYPE + route, not str(exc), to avoid a stray PHI fragment reaching the general
        # log (the "never log bodies" rule; centralized redaction is the WP-6c follow-up).
        # Not for ExportStopped, a decision rather than a crash (BACKLOG #3381; see its docstring).
        if not isinstance(exc, ExportStopped):
            _log.error(
                "unhandled error on %s %s: %s",
                request.method,
                request.url.path,
                type(exc).__name__,
            )
        # The baseline security headers are set HERE, not left to the middleware that sets them on
        # every other response. Starlette routes a handler registered for Exception/500 to
        # ServerErrorMiddleware, which build_middleware_stack places OUTSIDE user_middleware by
        # construction — so neither _security_headers below nor the outermost
        # SecurityHeaderFloorMiddleware is in this response's path, and a 500 shipped with none of
        # them. Status and body are unchanged: this adds headers only.
        headers = dict(BASELINE_SECURITY_HEADERS)
        # ASVS 3.4.6 / 3.4.3: the floor's CSP carrier cannot reach this response either, and a
        # 500 is as navigable as any other, so the same policy is set here by hand.
        headers[CSP_HEADER] = FLOOR_CSP
        if hsts_notable(request.url.scheme, exposure_protected, host=request.url.hostname or ""):
            headers[HSTS_HEADER] = HSTS_VALUE
        return JSONResponse({"detail": "internal error"}, status_code=500, headers=headers)

    @app.exception_handler(OperationInterrupted)
    async def _operation_interrupted(request: Request, exc: OperationInterrupted) -> Response:
        # BACKLOG #5903: an outliving operation cancelled while its request still waited. The
        # label and fixed text only are logged and answered. Every label the approval gate's
        # shielded writes use carries the approval id; only the release sentence of
        # operator_detail is limited to a release. A /ui path gets the console's page when the
        # console installed one, so no /ui route has to catch it to keep the browser off raw JSON.
        _log.warning(
            "%s %s: %s",
            scrub_log_argument(request.method),
            scrub_log_argument(request.url.path),
            scrub_log_argument(str(exc)),
        )
        path = request.url.path
        render = getattr(request.app.state, "ui_interrupted_render", None)
        if render is not None and (path == "/ui" or path.startswith("/ui/")):
            return HTMLResponse(render(exc.operator_detail), status_code=503)
        return JSONResponse({"detail": exc.operator_detail}, status_code=503)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        # PHI-safe 422 (ADR 0090 §9 / BACKLOG #153, ASVS 16.5.1). FastAPI's default validation handler
        # echoes each error's ``input`` (the offending value) and ``ctx``. For a body-carrying PHI route
        # — the edit-and-resubmit ``raw`` — that would surface the edited message body verbatim in the
        # 4xx response AND in any client/proxy access log. Strip ``input``/``ctx`` so only the location,
        # message, and type remain (enough to fix a bad request, never the PHI). The offending value is
        # NOT logged either (the "never log bodies" rule) — we log the field locations only.
        safe = [{k: v for k, v in err.items() if k not in ("input", "ctx")} for err in exc.errors()]
        _log.info(
            "request validation failed on %s %s: %d field error(s)",
            request.method,
            request.url.path,
            len(safe),
        )
        return JSONResponse({"detail": jsonable_encoder(safe)}, status_code=422)

    # One-shot XFP-omission tripwire state (L5b, ADR 0068 §8): fires at most once per process.
    xfp_tripwire_fired = False

    # _security_headers and _limit_request_body are PURE ASGI, never ``@app.middleware("http")``
    # (BACKLOG #3907): that decorator's BaseHTTPMiddleware ends a response cleanly before an inner
    # raise leaves it, which turns a stopped export into a complete-looking short file. See
    # ExportStopped. They are closure factories rather than classes because they share create_app
    # locals, the tripwire's nonlocal flag among them.

    def _security_headers(inner: ASGIApp) -> ASGIApp:
        async def middleware(scope: Scope, receive: Receive, send: Send) -> None:
            nonlocal xfp_tripwire_fired
            if scope["type"] != "http":
                await inner(scope, receive, send)
                return
            request = Request(scope)
            if (
                tls_terminated_upstream
                and not xfp_tripwire_fired
                and request.url.scheme == "http"
                and (request.url.path == "/ui" or request.url.path.startswith("/ui/"))
            ):
                # A /ui request arrived with a cleartext scheme while a TLS-terminating proxy is
                # DECLARED — either the proxy is not sending X-Forwarded-Proto, or its peer address
                # is not matched by [api].trusted_proxies (including the ::1-vs-127.0.0.1
                # mismatch). Cookie Secure/HSTS are forced by exposure_protected regardless, but
                # the source-IP chain (audit, rate limits, new-IP step-up) is degraded until this
                # is fixed.
                xfp_tripwire_fired = True
                _log.warning(
                    "a /ui request arrived scheme=http while [api].tls_terminated_upstream is set "
                    "— the proxy is not sending X-Forwarded-Proto, or its peer IP is not matched "
                    "by [api].trusted_proxies (check ::1 vs 127.0.0.1). See "
                    "docs/security/OFF-LOOPBACK-DEPLOYMENT.md."
                )

            async def send_with_headers(message: Message) -> None:
                # The response start is where the router has run, so the matched route the
                # no-store arm reads is in the scope by now. After a counted 413 the body limit
                # drops this response, and building its headers reads request.url, which raises on
                # a query string that is not UTF-8.
                if message["type"] == "http.response.start" and not scope.get(BODY_REFUSED_KEY):
                    _apply_security_headers(request, MutableHeaders(scope=message))
                await send(message)

            await inner(scope, receive, send_with_headers)

        return middleware

    def _apply_security_headers(request: Request, headers: MutableHeaders) -> None:
        # Defense-in-depth response headers (ASVS 3.4.4 / 3.4.5 / 3.2.1). The shipped operator client
        # is the browser web console at /ui, so these bind today, and they cost nothing on a JSON
        # API. HSTS is emitted over https OR when the operator declared the
        # browser-facing scheme https (exposure_protected — L5b, ADR 0068 §8: the per-request
        # scheme is unreliable behind a proxy that omits X-Forwarded-Proto).
        #
        # The header names/values and the HSTS condition come from api/header_floor.py so this
        # middleware and the outermost floor that backstops it cannot drift apart. This one still
        # exists for the PATH-CONDITIONAL work below, which the floor deliberately does not duplicate.
        for name, value in BASELINE_SECURITY_HEADERS:
            headers.setdefault(name, value)
        # hsts_notable, NOT hsts_applies: this middleware is the INNERMOST writer, so it wins the
        # setdefault race against the floor. Leaving the bare scheme test here would put HSTS on
        # every routed response of the minted-certificate default and the floor could never take it
        # off again -- the guard has to hold at both emitters or it holds at neither.
        if hsts_notable(request.url.scheme, exposure_protected, host=request.url.hostname or ""):
            headers.setdefault(HSTS_HEADER, HSTS_VALUE)
        # /ui browser surface (ADR 0065 §5): a strict CSP (no unsafe-*) and no-store on every HTML
        # response; the vendored /ui/static assets keep StaticFiles' own cache. PHI JSON reads also get
        # no-store (every _NO_STORE_PREFIXES family, ASVS 14.2.2) so a browser/proxy never caches a
        # message body, a search hit, a log line or an uploaded file's split messages. The second arm,
        # _NO_STORE_ROUTE_PATHS, carries the classified responses that arrive under a MONITORING
        # permission and so sit outside every PHI-read family. These are SET (override) so a stale
        # cache directive can't slip through. nosniff/frame-deny/HSTS still apply.
        path = request.url.path
        if (path == "/ui" or path.startswith("/ui/")) and not path.startswith("/ui/static"):
            # The /ui CSP is co-versioned with the app.js/app.css it governs, so the web console owns
            # it and installs it as an app.state hook in the serve_ui path (Option B Phase 0). Absent
            # (JSON-only) → apply no /ui-specific CSP; the JSON API serves no HTML. Cache-Control
            # no-store still applies to any /ui path so a browser/proxy never caches HTML.
            ui_csp = getattr(request.app.state, "ui_csp", None)
            if ui_csp is not None:
                headers["Content-Security-Policy"] = ui_csp
            headers["Cache-Control"] = "no-store"
        # Prefix test first: it is a C-level startswith over a 5-tuple and short-circuits the whole
        # PHI-read surface before the scope lookup is reached.
        elif path.startswith(_NO_STORE_PREFIXES) or (
            _matched_route_path(request) in _NO_STORE_ROUTE_PATHS
        ):
            headers["Cache-Control"] = "no-store"

    def _limit_request_body(inner: ASGIApp) -> ASGIApp:
        async def middleware(scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] != "http":
                await inner(scope, receive, send)
                return
            request = Request(scope)
            refusal = _body_refusal(request)
            if refusal is None:
                await _run_counting_body(inner, request, receive, send)
            else:
                await refusal(scope, receive, send)

        return middleware

    async def _run_counting_body(
        inner: ASGIApp, request: Request, receive: Receive, send: Send
    ) -> None:
        """Run ``inner`` on an admitted HTTP request, holding the body it delivers to the cap.

        ``_body_refusal`` judges what the request declares, and a host need not deliver that, so
        every chunk is counted as the route pulls it; docs/SECURITY.md control 5 says on which hosts
        the count can fire. The body is not read ahead of the route: that would buffer a body for a
        caller the route's own gate refuses before reading (AuthenticatedBeforeBodyRoute).

        At the first chunk past the cap the route gets ``http.disconnect`` in place of that chunk,
        so it never holds a partial body as if it were whole, and no later read pulls anything. The
        413 goes out unless the route already started a response, which cannot then be replaced."""
        seen = 0
        over_cap = False
        started = False

        async def counted_receive() -> Message:
            nonlocal seen, over_cap
            if over_cap:
                return {"type": "http.disconnect"}
            message = await receive()
            if over_cap:  # a concurrent read crossed the cap while this one waited
                return {"type": "http.disconnect"}
            if message["type"] != "http.request" or not message.get("body"):
                return message
            seen += len(message["body"])
            # Read here, not up front: most requests through this path carry no body.
            if seen <= _body_cap(request):
                return message
            over_cap = True  # before the first await, so no route response can interleave
            if started:
                _log.warning(
                    "oversized request body on %s from %s after a response started: "
                    "no 413 was sent, and the route's read got a disconnect",
                    scrub_log_argument(request.scope["path"]),
                    scrub_log_argument(client_ip(request) or "unknown"),
                )
            else:
                # Before the 413's start: the request deadline must see that the route still runs.
                request.scope[BODY_REFUSED_KEY] = True
                refusal = _refuse_body(
                    request, 413, "request body too large", "oversized request body"
                )
                try:
                    await refusal(request.scope, receive, send)
                except OSError as exc:  # the client went away; the route still gets its disconnect
                    _log.warning(
                        "could not send the 413 for an oversized request body on %s from %s: %s",
                        scrub_log_argument(request.scope["path"]),
                        scrub_log_argument(client_ip(request) or "unknown"),
                        type(exc).__name__,
                    )
            return {"type": "http.disconnect"}

        async def route_send(message: Message) -> None:
            nonlocal started
            # Past the cap with no response started, the 413 is the response.
            if started or not over_cap:
                started = started or message["type"] == "http.response.start"
                await send(message)

        try:
            await inner(request.scope, counted_receive, route_send)
        except ClientDisconnect:
            # The route's read of the disconnect above, already answered or logged. A real client
            # disconnect under the cap is not this refusal's to absorb. A response the route had
            # started stays unfinished: uvicorn closes the connection on that return, and what
            # another host does with it has not been measured.
            if not over_cap:
                raise

    def _body_cap(request: Request) -> int:
        # ADR 0134: the uploaded-logs upload routes admit up to [store].max_upload_bytes; all else 1 MiB.
        # The scope's decoded path: request.url drops a TAB, CR or LF from it, and raises on a query
        # string that is not UTF-8, which would stop the refusal.
        upload_store = getattr(request.app.state, "upload_store", None)
        if upload_store is not None and request.scope["path"] in _UPLOAD_BODY_PATHS:
            return int(upload_store.max_bytes)
        return _MAX_REQUEST_BODY_BYTES

    def _refuse_body(request: Request, status: int, detail: str, what: str) -> JSONResponse:
        _log.warning(
            "rejected %s on %s from %s",
            what,
            scrub_log_argument(request.scope["path"]),
            scrub_log_argument(client_ip(request) or "unknown"),
        )
        # On HTTP/1.x, `Connection: close` makes the server drop the connection after every refusal,
        # so bytes it framed one way and a proxy another (RFC 9112 §6.1, §6.3), or a refused body
        # the client never sent, are never read as a next request. HTTP/2 and HTTP/3 frame each
        # stream and make a response with this field malformed (RFC 9113 §8.2.2, RFC 9114 §4.2).
        # Exact ASGI tokens: llhttp takes an `HTTP/2.0` request line on HTTP/1 framing and reports
        # `2.0`, so a prefix test would let any client turn this close off.
        multiplexed = request.scope.get("http_version") in ("2", "3")
        headers = None if multiplexed else {"Connection": "close"}
        return JSONResponse({"detail": detail}, status_code=status, headers=headers)

    def _body_refusal(request: Request) -> JSONResponse | None:
        """The response refusing ``request``'s body before any route runs, or None to admit it."""
        # The HTTP API carries only small JSON (HL7 payloads arrive via MLLP/file, not here), so a
        # generous cap rejects oversized/abusive bodies early (API-INPUT).
        # Rejections are logged (ASVS 16.3.3) — these are control-bypass attempts (a pre-auth memory
        # DoS probe) and were previously dropped silently. We log to the rotating general log rather
        # than the audit_log: it's pre-auth (no actor) and a flood must not grow the audit DB.
        lengths = request.headers.getlist("content-length")
        # A chunked body is not accepted: ANY Transfer-Encoding is refused, by presence on any line
        # and whatever its value, and on HTTP/1.x the connection is closed. Beside a Content-Length
        # the request is ambiguously framed (RFC 9112 §6.1, the CL.TE smuggling vector, ASVS 4.2.1).
        # Under serve llhttp refuses most such pairs itself (BACKLOG #1125); h11, for one, passes
        # them on. Without a Content-Length, a coding list that does not end in `chunked` leaves the
        # body length undetermined (§6.3 rule 4), and a chunked body has no length the cap can
        # bound up front (review M-19).
        te_lines = request.headers.getlist("transfer-encoding")
        if te_lines:
            if lengths:
                return _refuse_body(
                    request,
                    400,
                    "ambiguous framing: Content-Length with Transfer-Encoding is not accepted",
                    "request with both Content-Length and Transfer-Encoding",
                )
            codings = [c.strip(" \t").lower() for line in te_lines for c in line.split(",")]
            # RFC 9112 §7: chunked is the final coding and is applied once.
            if codings[-1] != "chunked" or "chunked" in codings[:-1]:
                return _refuse_body(
                    request,
                    400,
                    "invalid framing: Transfer-Encoding must end in a single chunked",
                    "Transfer-Encoding not ending in a single chunked",
                )
            return _refuse_body(
                request,
                411,
                "Transfer-Encoding is not accepted; send a Content-Length",
                "chunked request body",
            )
        if not lengths:
            # Nothing declared to judge. A bodyless POST, PUT or DELETE looks like this, so it is
            # not refused here: _run_counting_body holds whatever body does arrive to the cap.
            return None
        # One line holding `1*DIGIT` (RFC 9112 §6.2), not int(): int() takes `+2`, `-5` and `0_2`,
        # and a repeated line is a second framing claim (on HTTP/1.x an invalid length closes the
        # connection, §6.3 item 5).
        value = lengths[0].strip(" \t")
        if len(lengths) > 1 or not (value.isascii() and value.isdigit()):
            return _refuse_body(request, 400, "invalid Content-Length", "invalid Content-Length")
        cap = _body_cap(request)
        # Digit count first: int() raises past 4300 digits, and a longer number is over any cap.
        digits = value.lstrip("0") or "0"
        if len(digits) > len(str(cap)) or int(digits) > cap:
            return _refuse_body(request, 413, "request body too large", "oversized request body")
        return None

    # add_middleware inserts at index 0, so registering in this order keeps _limit_request_body
    # OUTSIDE _security_headers, as the two decorators did: its 400/411/413 refusals do not pass
    # through _security_headers, and the outermost floor (registered below) is what covers them.
    app.add_middleware(_security_headers)
    app.add_middleware(_limit_request_body)
    # Vault BACKLOG #2955: an in-body WebSocket is accepted only once a gate admitted its caller.
    # Inside the header floor, so its refusal close gets the floor's 403 like a gate's own refusal.
    app.add_middleware(WebSocketAcceptGate)

    @app.get("/health", response_model=Health)
    @public_route("liveness must answer a tokenless probe; the version needs a session")
    async def health(
        request: Request, identity: Identity | None = Depends(optional_identity)
    ) -> Health:
        # Liveness is always answerable (tokenless), but the build version is fingerprinting info, so
        # it is disclosed only to an authenticated caller (WP-L3-07 / ASVS 13.4.6). On an app built
        # with allow_no_auth=True and no service, optional_identity returns the system identity, so
        # the version is shown.
        #
        # observed_client is echoed ONLY when [security].allowed_client_networks is in use, so the
        # default deployment's /health payload is byte-identical. This route is EXEMPT from the network
        # gate (api/client_networks.py), which is what lets a locked-out operator curl it and discover
        # which address the engine is matching — the difference between a diagnosable 403 and a
        # console that looks dead. It reads through client_ip, as the gate itself does, so the echo
        # names the address the gate would match on any other path (BACKLOG #2289).
        networks = getattr(request.app.state, "client_networks", ())
        observed = client_ip(request) if networks else None
        return Health(
            version=__version__ if identity is not None else None, observed_client=observed
        )

    @app.get("/ai/policy", response_model=AiPolicy)
    @public_route("a tokenless client must be able to read a central off")
    async def ai_policy(
        request: Request, identity: Identity | None = Depends(optional_identity)
    ) -> AiPolicy:
        """The central AI-assistance policy (mode/scope/environment) plus the caller's
        ``assist_permitted`` bit, for the IDE gate.

        Intentionally NOT behind ``require()``: the install policy is non-sensitive operational
        config and must be readable even by a tokenless client, so a central ``off`` is honored.
        ``assist_permitted`` carries the identity-dependent bit (``None`` = RBAC not evaluable, i.e.
        no/invalid token under enabled auth). Policy reads are not audited in this MVP."""
        ai = getattr(request.app.state, "ai", None) or AiSettings()
        prod = ai.derived_posture()
        production = True if prod is None else prod  # unresolved tier -> strictest ceiling
        eff = resolve_effective_policy(
            mode=ai.mode, data_scope=ai.data_scope, production=production
        )
        permitted = None if identity is None else identity.has(Permission.AI_ASSIST)
        return AiPolicy(
            mode=eff.mode,
            data_scope=eff.data_scope,
            environment=ai.environment,
            production=production,
            assist_permitted=permitted,
            reason=eff.reason,
        )

    @app.post("/ai/chat", response_model=AiChatResponse)
    async def ai_chat(
        body: AiChatRequest,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require(Permission.AI_ASSIST)),
    ) -> AiChatResponse:
        """Broker one **code_only** AI-assist prompt to the customer-managed / self-hosted LLM (ADR 0135,
        BACKLOG #95).

        **The SERVER is the sole enforcement point.** It RE-RESOLVES the effective policy server-side from
        the loaded ``[ai]`` settings — it NEVER trusts the IDE-supplied ``data_scope`` — and serves this
        route only under the engine-broker mode. The MVP boundary is **code_only regardless of mode**: an
        IDE claim above the server-enforced scope is DENIED (403). RBAC is deny-by-default via
        ``AI_ASSIST``; the auth dependency shares the same session / CSRF posture as every other
        authenticated mutating route (bearer for the native IDE client, ``SameSite`` cookie for a browser).
        Every use is audited on the EXISTING hash-chained ``audit_log`` with **PHI-safe metadata only** —
        never the prompt, the reply, or the provider key."""
        ai = getattr(request.app.state, "ai", None) or AiSettings()
        prod = ai.derived_posture()
        production = True if prod is None else prod  # unresolved tier -> strictest ceiling
        # RE-RESOLVE server-side. NEVER trust the IDE-claimed mode/scope — the policy comes from [ai].
        eff = resolve_effective_policy(
            mode=ai.mode, data_scope=ai.data_scope, production=production
        )
        # This route serves ONLY the engine-broker mode. Any other central choice (off / byo / the P1/P2
        # managed_claude paths) means the broker path is not the configured one — 409 = config conflict.
        if eff.mode is not AiMode.MANAGED_ENDPOINT:
            raise HTTPException(
                409,
                "engine-brokered AI assistance is not enabled (set [ai].mode = managed_endpoint)",
            )
        # code_only enforcement: the engine-broker MVP operates strictly at code_only regardless of mode
        # (never PHI). A request CLAIMING a broader scope than the server enforces is DENIED — the IDE
        # cannot obtain more than the re-resolved server policy grants (managed_endpoint never reaches phi).
        enforced_scope = AiDataScope.CODE_ONLY
        if body.data_scope is not enforced_scope:
            raise HTTPException(
                403,
                "engine-brokered AI assistance is code_only in this release; the requested data_scope "
                "exceeds what the server policy permits",
            )
        # Build the broker from the SERVER's settings (never the request body). The SSRF endpoint-allowlist
        # + cleartext-credential checks run in the constructor; a misconfiguration is an operator error.
        # BACKLOG #2193 slice (e): the derived instance posture (the same _phi_read_posture derived at
        # create_app time from ai_settings, which == app.state.ai == `ai` on the managed path) keys
        # the broker's revocation refusal. An endpoint whose host does not read as loopback, in the
        # reading ai_broker._refuse_an_unrevoked_ai_hop states (it can be one on this machine), is
        # refused under enforce unless a [tls].crl_file is checked on it or the
        # [ai].endpoint_revocation_attested pair is set, and a None posture counts as enforcing
        # there. The cleartext-http refusal takes no posture: it refuses in every one (vault
        # BACKLOG #3533 item 5). BACKLOG #5527: the [tls] policy too, the one the alerts test send
        # reads, so a non-loopback endpoint in that reading is verified against
        # [tls].internal_ca_file under augment or pinned and checked against [tls].crl_file as the
        # other HTTP-family hops are. A direct create_app stashes its
        # tls_settings argument, and its embedder may set the stash itself; create_managed_app's
        # lifespan stashes its own argument at start. With none, None goes down.
        # Off the event loop: the constructor builds rest.py's shared opener on first use, a TLS
        # context that reads the system trust store, under a lock a worker thread may hold, or
        # builds the held anchored opener, which reads the [tls] CA and CRL files when it is built.
        tls_settings = getattr(request.app.state, "tls_settings", None)
        # The app's own slot for the held anchored opener (BACKLOG #5527 items 3 to 5), which
        # create_app always sets.
        opener_slot = getattr(request.app.state, "ai_opener_slot", None)
        try:
            # BACKLOG #5527: an embedder's stash of another type is a misconfiguration, mapped to
            # the 503 below, rather than an AttributeError the route would answer 500 for.
            if tls_settings is not None and not isinstance(tls_settings, TlsSettings):
                raise AiBrokerError("app.state.tls_settings is not a TlsSettings")
            # Refused as the stash above is, None or absent included, rather than built around
            # with an opener for each request that re-reads the [tls] files.
            if not isinstance(opener_slot, AiOpenerSlot):
                raise AiBrokerError("app.state.ai_opener_slot is not an AiOpenerSlot")
            broker = await asyncio.to_thread(
                ai_broker_from_settings,
                ai,
                posture=_phi_read_posture,
                trust_anchor_policy=tls_settings.policy() if tls_settings is not None else None,
                opener_slot=opener_slot,
            )
        except AiBrokerError as exc:
            _log.warning("engine AI broker misconfigured: %s", exc)
            raise HTTPException(503, "engine-brokered AI assistance is not available") from exc
        try:
            reply = await broker.chat_async(body.prompt)
        except AiBrokerError as exc:
            _log.warning("engine AI broker call failed: %s", exc)
            raise HTTPException(502, "the AI provider request failed") from exc
        # Per-use audit — reuse the EXISTING hash-chained audit_log (record_audit). PHI-safe metadata ONLY:
        # never the prompt, the reply, or the api_key. Character counts are volumes, not content.
        await engine.store.record_audit(
            "ai.assist",
            actor=identity.username,
            detail=json.dumps(
                {
                    "mode": eff.mode.value,
                    "data_scope": enforced_scope.value,
                    "provider": ai.provider,
                    "model": ai.model,
                    "endpoint_host": broker.endpoint_host,
                    "prompt_chars": len(body.prompt),
                    "reply_chars": len(reply),
                }
            ),
            client=client_ip(request),
        )
        return AiChatResponse(reply=reply, model=ai.model, data_scope=enforced_scope)

    async def _transit_bound_view(
        store: object, key_name: str | None
    ) -> TransitBoundAttestationView | None:
        """The vault_transit bound attestation as the start gate reads it (BACKLOG #2337), through
        the same reader and the same verdict. ``None`` off vault_transit.

        A Transit failure during the audit-row MAC check comes back from the store as a gap, so it
        reads as not attested rather than failing the whole posture. A row its audit row does not
        back reports no ``attested_*`` fields: they are whatever a writer with DML put there, and
        showing a named actor beside ``attested: false`` would still read as that person's
        attestation."""
        if key_name is None:
            return None
        recorded = await read_transit_bound_attestation(store)
        gap = transit_bound_gap(key_name, recorded)
        backed = recorded if recorded is not None and recorded.audit_gap is None else None
        return TransitBoundAttestationView(
            key_name=key_name,
            attested=gap is None,
            gap=gap,
            attested_key_name=backed.key_name if backed else None,
            attested_by=backed.actor if backed else None,
            attested_at=backed.attested_at if backed else None,
            reason=backed.reason if backed else None,
        )

    @app.get("/security/posture", response_model=SecurityPosture)
    async def security_posture(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require(Permission.MONITORING_READ)),
    ) -> SecurityPosture:
        """The instance's **effective** PHI-at-rest security posture (M5) — what protection is *actually*
        in effect, so an EF-3-class accidental-dangerous-deploy is visible to an operator.

        Authenticated + permission-gated (``MONITORING_READ``), deliberately NOT ``GET /health`` (that
        stays a liveness boolean). The access is audited. **No key material is ever returned**
        (SECRET-1): ``encryption_enabled`` and the key **fingerprint** are read from the *live* store
        cipher via the public ``store.cipher_info()`` accessor (never the private ``_cipher``), and
        ``key_source`` is the provider *name*. ``plaintext_columns`` reports any PHI column left
        unencrypted on the active backend — empty on every backend now (the SQL Server residual was
        retired by H4; SQLite/Postgres/SQL Server all have full at-rest coverage).

        **Engine-shard scope (ADR 0037).** The connection-scoped part of ``loosenings`` (the ADR 0153
        ``cleartext_accepted`` declarations) is read off THIS process's registry, which in a sharded
        deployment is the shard-filtered graph — so each shard reports its own declared set, not the
        estate's. ``messagefoundry check`` reads the whole config dir and is the estate-wide surface.
        ``loosenings_scope`` is non-``None`` when this engine has no loaded graph at all, and for a
        channel-scoped reader.

        **Channel scope (BACKLOG #3189).** A channel-scoped reader is shown a per-connection entry
        only for an inbound in its own scope that the graph holds, in at least ``loosenings``,
        ``static_credential_hops``, ``security``'s static-credential opt-outs and the audit row.
        ``loosenings_scope`` and ``static_credential_hops_scope`` then say the reading is narrowed.
        An alert rule is labelled by its position alone, with no ``id``, as ``GET /alerts/rules``
        shows it no id (BACKLOG #6638). The rest is shown whole, and some of it is operator free
        text, such as an attestation reason, which may name a connection."""
        # The live cipher posture (on/off + key fingerprint only). cipher_info() is the public Store
        # accessor — the route never touches engine.store._cipher.
        info = engine.store.cipher_info()
        # Store config: backend + key SOURCE (provider name) + the two keyless-gate flags. From app.state
        # (the lifespan/managed-app stashes the resolved StoreSettings); fall back to defaults if absent.
        store = getattr(request.app.state, "store_settings", None) or StoreSettings()
        ai = getattr(request.app.state, "ai", None) or AiSettings()
        production = ai.derived_posture()
        backend = store.backend.value
        # ADR 0118: the effective [security] switch values + active loosenings. security is the
        # resolved SecuritySettings the serve path stashed (defaults on the test/embedding path). No
        # secret material — these are booleans/ints only. The synthetic-relaxation notice this route
        # used to carry went with the declaration it described (BACKLOG #1279).
        # BACKLOG #1989: when serve stashed its resolved settings, [security] is read from THAT object,
        # the one the static-credential hops below come from, so every part of this response reads one
        # [security]. On the serve path the two stashes are the same object; off it they can differ.
        cred_settings = getattr(request.app.state, "static_credential_settings", None)
        runner = engine.registry_runner
        # BACKLOG #3189: a channel-scoped reader is shown connection names only for an inbound in
        # its own scope, in every part of this response that names one, and in the audit row.
        visible = _posture_visible(identity, runner)
        security = _posture_security(request.app.state, visible)
        # #1008: the store-principal privilege OBSERVATION the serve lifespan stashed. `None` means no
        # preflight ran in this process (an embedding, or an app built without the managed lifespan) —
        # the registry then reports nothing for it and `store_privilege` below renders the explicit
        # `not_probed` status, so silence never reads as a clean observation.
        store_privilege = getattr(request.app.state, "store_privilege", None)
        # Vault BACKLOG #2700 / #2701: read off THIS process, which is the engine. Each is read
        # once here, so the loosening list and the `interpreter` block below report one reading.
        # create_app installed the remote-debugging hook (vault BACKLOG #3673), so a reading that
        # says it is missing points at another audit hook in the process.
        #
        # The start-up reading is the one `serve` took as it started, kept for the life of the
        # process. An app built without `serve` takes it here, once, and that first reading reads
        # files, so the call is kept off the event loop.
        remote_debug = remote_debug_posture()
        startup = await asyncio.to_thread(startup_posture)
        # Vault BACKLOG #2595: the service-environment reading `serve` took as it started, kept
        # for the life of the process. Off the event loop for the same reason as the one above.
        service_env = await asyncio.to_thread(service_env_posture)
        pairs, loosenings_scope = _posture_loosenings(
            request.app.state,
            engine,
            runner,
            remote_debug=remote_debug,
            startup=startup,
            service_env=service_env,
            security=security,
            visible=visible,
        )
        loosenings = [SecurityLoosening(switch=name, risk=risk) for name, risk in pairs]
        interpreter_view = InterpreterView.from_readings(startup, remote_debug)
        # BACKLOG #1182: the static-credential inventory, through its single reader. The graph half is
        # read live off the running graph, like the loosenings above; the settings half from the resolved
        # service configuration `serve` stashed (`cred_settings`, read above with `security`, so the
        # opt-outs and the hops come from one object). Either may be missing, and the scope then says
        # which.
        # An opt-out is honoured only while the refusal is on; with it off every entry is inert, and
        # reporting it as accepted would contradict security_loosenings(), which does not name it.
        opt_outs = (
            security.static_credential_accepted if security.require_nonstatic_credentials else {}
        )
        static_hops = [
            StaticCredentialHopView(**asdict(hop), accepted=hop.name in opt_outs)
            for hop in static_credential_hops(
                registry=runner.registry if runner is not None else None,
                settings=cred_settings,
                # A database hop's env() dialect, resolved as the runner's build resolves it.
                env_values=runner.env_values if runner is not None else None,
            )
            if visible is None or visible(hop.name)
        ]
        unseen = [
            half
            for half, missing in (
                ("the connection graph (none is loaded)", runner is None),
                ("the service settings (none were stashed by serve)", cred_settings is None),
                (
                    "connections other engine shards own (messagefoundry check reads them all)",
                    # Set only when the config has two or more engine shards (ADR 0073).
                    runner is not None and runner.registry.all_shard_ids is not None,
                ),
            )
            if missing
        ]
        if runner is None and cred_settings is None:
            static_hops_scope = "not read: " + "; ".join(unseen)
        elif unseen:
            static_hops_scope = STATIC_CREDENTIAL_HOPS_PARTIAL + "; ".join(unseen)
        else:
            static_hops_scope = STATIC_CREDENTIAL_HOPS_COMPLETE
        if visible is not None:
            # Read, then withheld from this reader (BACKLOG #3189), so it is not an unread half. It
            # leads, so a reading never starts with "complete" for a reader shown less than all.
            static_hops_scope = POSTURE_NARROWED_TO_SCOPE + "; " + static_hops_scope
        store_privilege_view = (
            StorePrivilegeView(status=STORE_PRIVILEGE_NOT_PROBED)
            if store_privilege is None
            else StorePrivilegeView(
                status=store_privilege.status.value,
                excess=list(store_privilege.excess),
                detail=store_privilege.detail,
            )
        )
        # Vault BACKLOG #4851: each Vault token as the startup preflight judged it; None means no
        # preflight ran in this process, which reads as not_probed, never as clean.
        # A hop's detail and reasons name KV paths, which can name a connection, so a channel-scoped
        # reader (BACKLOG #3189) is shown each hop's state and counts, never its text. The text is
        # capped as the audit row caps it, since a server names the policies and paths in it.
        vault_privilege = getattr(request.app.state, "vault_privilege", None)
        vault_privilege_view = (
            VaultPrivilegeView(status=STORE_PRIVILEGE_NOT_PROBED)
            if vault_privilege is None
            else VaultPrivilegeView(
                status="probed",
                scope=None if visible is None else POSTURE_NARROWED_TO_SCOPE,
                hops=[
                    VaultPrivilegeHopView(
                        hop=h.hop,
                        state=h.state.value,
                        refusing=capped_refusing(h) if visible is None else [],
                        refusing_count=len(h.refusing),
                        unexcused=list(h.unexcused),
                        partial=h.partial,
                        detail=capped_detail(h) if visible is None else "",
                    )
                    for h in vault_privilege
                ],
            )
        )
        # FIPS-provider attestation of the interpreter's ssl/_hashlib OpenSSL (report-only, #73 / ADR 0120):
        # metadata (a boolean + version string), never key material, never enforced.
        fips_mode, openssl_version = fips_attestation()
        # TLS key-exchange groups read-out (report-only, #338). Pure helper over a throwaway probe
        # context; reflects/changes NO live TLS behaviour, reports "inherited" until Python 3.15.
        kex_groups = kex_groups_report()
        # Platform memory-encryption READ-OUT (report-only, ADR 0152 Phase 1). Pure platform read
        # (/proc/cpuinfo flags + guest device presence on Linux; all-None everywhere else), no engine
        # state, never raises. It reports what the HOST SAYS ABOUT ITSELF and therefore satisfies
        # NOTHING — 11.7.1 exists because that host may be the adversary. Capability and activation
        # stay separate fields; the route never fuses them.
        memenc = platform_memory_encryption_readout()
        memory_declared = security.memory_encryption_operator_declared
        await engine.store.record_audit(
            "security.posture_view",
            actor=identity.username,
            detail=json.dumps(
                {
                    "backend": backend,
                    "encryption_enabled": info.encrypts,
                    "key_source": store.key_provider,
                    # Reuse the list computed above rather than recomputing it: a second call could
                    # observe a different graph after a concurrent reload, and the audit row must record
                    # exactly what the response reports.
                    "loosenings": [entry.switch for entry in loosenings],
                    # BACKLOG #3189: a channel-scoped reader's list is narrowed, and the row says
                    # so, so it never reads as the whole posture.
                    "loosenings_scope": loosenings_scope,
                }
            ),
            client=client_ip(request),
        )
        return SecurityPosture(
            production=production,
            enforcement=security.enforcement,
            environment=ai.environment,
            backend=backend,
            encryption_enabled=info.encrypts,
            key_source=store.key_provider,
            key_id=info.active_key_id,  # FINGERPRINT only, never key bytes
            require_encryption=store.require_encryption,
            allow_unencrypted_phi=store.allow_unencrypted_phi,
            plaintext_columns=_plaintext_columns(backend, encryption_enabled=info.encrypts),
            security=security.model_dump(),
            loosenings=loosenings,
            loosenings_scope=loosenings_scope,
            store_privilege=store_privilege_view,
            vault_privilege=vault_privilege_view,
            static_credential_hops=static_hops,
            static_credential_hops_scope=static_hops_scope,
            interpreter=interpreter_view,
            fips_mode=fips_mode,  # interpreter ssl/_hashlib OpenSSL FIPS-provider state; None=undeterminable
            openssl_version=openssl_version,  # that OpenSSL's version string (public metadata)
            kex_groups=kex_groups,  # report-only: are the approved KEX groups pinned or inherited (#338)?
            # ADR 0152: a SELF-REPORT plus the operator's claim. Neither satisfies ASVS 11.7.1 at any
            # value — see the field comments on SecurityPosture. The disclaimer ships IN THE BODY
            # (memory_encryption_note), unconditionally: this endpoint is the designated evidence
            # artifact, and a disclaimer that lives only in a docstring never reaches its reader.
            memory_encryption_self_reported_capability=memenc.capability,
            memory_encryption_self_reported_active=memenc.active,
            memory_encryption_self_reported_mechanism=memenc.mechanism,
            memory_encryption_readout_source=memenc.source,
            memory_encryption_operator_declared=memory_declared,
            # Tri-state: None whenever nobody declared (there is nothing to contradict) or the
            # read-out cannot tell. Never collapsed to False, which would read as "corroborated".
            memory_encryption_readout_contradicts_declaration=(
                memenc.contradicts_declaration if memory_declared else None
            ),
            memory_encryption_note=READOUT_DISCLAIMER,
            # [security].allowed_client_networks observability (process-local counters, not persisted):
            # is the source-network gate firing, at whom, and is it silently inert (R3)?
            client_network_denials=getattr(request.app.state, "client_denials", 0),
            client_denied_last=getattr(request.app.state, "client_denied_last", None),
            client_address_monoculture=bool(
                getattr(request.app.state, "client_address_monoculture", False)
            ),
            # Vault BACKLOG #2954: the deny-by-default refusal count (#2604), by path template.
            undeclared_route_refusals=undeclared_route_refusal_counts(request.app.routes),
            transit_bound_attestation=await _transit_bound_view(
                engine.store, info.transit_key_name
            ),
        )

    # --- connections list (inbound connections, for the Log Search filter) ---

    @app.get("/channels", response_model=list[ChannelInfo])
    async def list_channels(
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require(Permission.MONITORING_READ)),
    ) -> list[ChannelInfo]:
        """Inbound connections as ChannelInfo (id = connection name) for the Log Search filter."""
        runner = engine.registry_runner
        if runner is None:
            return []
        # Per-channel RBAC: a channel-scoped caller sees only their own inbound connections (the same
        # tenant-isolation boundary connection_metadata/test/purge enforce); an unscoped caller sees all.
        return [
            ChannelInfo(
                id=name,
                name=name,
                enabled=True,
                running=runner.inbound_running(name),
                source_type=ic.spec.type.value,
                destinations=[],
            )
            for name, ic in runner.registry.inbound.items()
            if identity.can_access_channel(name)
        ]

    # --- connections (per-endpoint dashboard) --------------------------------

    @app.get("/connections", response_model=list[ConnectionRow])
    async def list_connections(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(
            require_monitoring_read(
                Permission.MONITORING_READ,
                defer_when_query="reveal",
                defer_value_valid=_valid_connection_name,
            )
        ),
        # Annotated rather than ``= Query(None)``, for the reason get_message gives: the web console
        # calls this handler in-process, and a call that leaves it out must get None.
        reveal: Annotated[ConnectionName | None, Query()] = None,
    ) -> list[ConnectionRow]:
        """The per-endpoint connections dashboard: one source row per inbound and one destination
        row per traffic edge or degraded outbound.

        Not PHI-free: ``error`` is live free text that ``docs/PHI.md`` section 2 rates. The route
        is gated by ``monitoring:read``, so ``error`` is gated separately on
        ``messages:view_summary``: null without it, the fixed mask with it (BACKLOG #2443).
        ``reveal`` names ONE connection whose error this response returns whole, on every row of
        that name; it needs ``messages:view_summary``, charges the PHI-read budget, and is audited
        as ``connection_error_reveal``. The ``status`` word and the ``errored`` count stay
        readable, so an operator can still tell that a connection failed."""
        # Per-channel RBAC, as on GET /connections/{name}/events: a reveal naming a connection
        # outside the caller's scope is refused and audited as a channel denial. Checked BEFORE the
        # reveal is admitted, so a refused name spends no PHI-read budget and cannot be hidden
        # behind a 429. For that reason the gate holds a monitoring-read 429 on a valid reveal, and
        # it is raised here, after this check and the reveal's own refusals (its permission, the
        # serve hop and the new address), and each is answered as before pacing. With the budget
        # spent none of them writes the monitoring:read grant row main wrote: the scope and
        # permission refusals write only their denial row (owner ruling 2026-11-23). The hop and
        # new-address refusals also record the held decision, through _refuse_reveal_phi_read,
        # because the hop refusal writes no row of its own and a repeated new-address row is
        # deduped (vault BACKLOG #1191). A scoped caller's dashboard carries no outbound rows at
        # all.
        if reveal is not None:
            await _control_guard(engine, identity, reveal, client_ip(request))
            await _refuse_reveal(request, identity)
        await raise_deferred_monitoring_refusal(request)
        if reveal is not None:
            _charge_reveal(request, identity)
        out = await _dashboard_rows(engine, identity, reveal=reveal)
        if reveal is not None:
            # The audit records what the response carried, not what was asked for: an in-scope
            # name with no row on the dashboard, or no error, is recorded as revealing nothing.
            shown = [r for r in out if _row_conn(r) == reveal]
            await _audit_connection_error_reveal(
                engine,
                identity,
                request,
                reveal,
                found=bool(shown),
                directions=sorted({r.direction for r in shown if r.error}),
            )
        return out

    async def _audit_connection_error_reveal(
        engine: Engine,
        identity: Identity,
        request: Request,
        name: str,
        *,
        found: bool,
        directions: list[str],
    ) -> None:
        """The one writer of a ``connection_error_reveal`` row, for both routes that reveal a
        connection's error (BACKLOG #2443). It records what the response carried: ``found`` is
        whether any returned row stands for ``name``, and ``directions`` the ones whose error was
        actually returned, so an empty one is not recorded as a disclosure."""
        await engine.store.record_audit(
            "connection_error_reveal",
            actor=identity.username,
            # The connection, so the row sits beside that channel's other audit rows.
            channel_id=name if found else None,
            detail=json.dumps(
                {
                    "reveal": name,
                    "connection": name if found else None,
                    "directions": directions,
                    "revealed": ["error"] if directions else [],
                }
            ),
            client=client_ip(request),
        )

    def _row_conn(row: ConnectionRow) -> str:
        """The raw connection name a dashboard row stands for: the outbound name on a destination
        row, the inbound name on a source row. A name can be both an inbound and an outbound, so a
        reveal of it lifts the error on the rows of both."""
        return row.destination if row.role == "destination" and row.destination else row.channel_id

    async def _dashboard_rows(
        engine: Engine, identity: Identity, *, reveal: str | None = None
    ) -> list[ConnectionRow]:
        """The dashboard rows, channel-scoped, with ``error`` gated and masked on every row and
        lifted on the rows of the ONE connection ``reveal`` names (BACKLOG #2443). The caller has
        already passed :func:`_refuse_reveal` and :func:`_charge_reveal` for any ``reveal``; the
        stats socket passes none."""
        rows = await _connection_rows(engine, identity)
        if reveal is None:  # the stats socket, every second, and every bare load
            return [redact_unauthorized(r, identity) for r in rows]
        lift = revealable(ConnectionRow, summary=False, error_text=True)
        return [
            redact_unauthorized(r, identity, revealed=lift)
            if _row_conn(r) == reveal
            # Every row the request did not name stays masked.
            else redact_unauthorized(r, identity)
            for r in rows
        ]

    async def _connection_rows(engine: Engine, identity: Identity) -> list[ConnectionRow]:
        """The UNREDACTED dashboard rows, already channel-scoped. Only :func:`_dashboard_rows`
        calls it, and it redacts every row before any caller sees one."""
        now = time.time()
        # Per-channel RBAC: a channel-scoped caller sees only the source rows of their own inbound
        # connections; shared-outbound (destination/degraded) rows are suppressed entirely, since an
        # outbound spans channels — the same boundary connection_metadata/test/purge enforce. An
        # unscoped caller (allowed_channels is None) sees the full estate, unchanged.
        scoped = identity.allowed_channels is not None
        # Offset-adjusted: subtracts any operator stats-resets (in-memory baselines). Identical to the
        # raw store metrics when nothing has been reset.
        metrics = await engine.connection_metrics_view(now=now, rate_window=_RATE_WINDOW)
        # ADR 0044 (#56): the real open-alert count per connection, joined to the rows below by name.
        # One grouped read on the lockfree path, replacing the stubbed alerts_active=0. A connection with
        # no open instances is simply absent from the map (→ 0).
        open_alerts = await engine.store.count_open_alerts_by_connection()
        rows: list[ConnectionRow] = []

        # A source row per inbound connection, and a destination row per (inbound → outbound)
        # edge that has carried traffic (the outbox metrics are keyed that way).
        rr = engine.registry_runner
        if rr is not None:
            # See _connection_flags for why its own failure stays out of the page.
            flags = await _connection_flags(engine, app.state)
            reg = rr.registry
            for iname, ic in reg.inbound.items():
                if not identity.can_access_channel(iname):
                    continue  # per-channel RBAC: hide an inbound outside the caller's scope
                inb = metrics.inbound.get(iname)
                speer, sport = _peer_port(ic.spec.type.value, ic.spec.settings)
                ifail = rr.inbound_failed(iname)  # ADR 0031: start failed → not listening
                ifiltered = rr.inbound_filtered(iname)  # #61 ADR 0048: DR-parked below threshold
                rows.append(
                    ConnectionRow(
                        role="source",
                        channel_id=iname,
                        channel_name=iname,
                        destination=None,
                        name=f"{iname} ▸ in",
                        # deployed=False (#233, ADR 0111) WINS the ladder: a not-deployed inbound is
                        # never wired, so it is neither failed nor merely stopped — it must read
                        # "not_deployed" so an operator can tell it from a "stopped" lane that SHOULD
                        # be running. (Never a live-state read: the flag is a REGISTRY fact.)
                        status=(
                            "not_deployed"
                            if not ic.deployed
                            else (
                                "failed"
                                if ifail
                                else (
                                    "filtered"
                                    if ifiltered
                                    else ("running" if rr.inbound_running(iname) else "stopped")
                                )
                            )
                        ),
                        direction="in",
                        method=_method_label(ic.spec.type.value),
                        peer=speer,
                        port=sport,
                        queue_depth=None,
                        idle_seconds=(now - inb.last_at) if inb and inb.last_at else None,
                        alerts_active=open_alerts.get(iname, 0),
                        errored=inb.errored if inb else 0,
                        read=inb.read if inb else 0,
                        written=None,
                        backlog_seconds=None,
                        delivered_age_seconds=None,
                        # The failure reason (ADR 0031) or the DR-parked reason (#61) — whichever set
                        # the status; ifail takes precedence. One connection can hold both: a passive DR
                        # standby records a refused CA on a feed it parks (vault BACKLOG #3263).
                        error=ifail or ifiltered,
                        flagged=_row_flag(flags, iname, "inbound"),  # object-of-interest marker
                    )
                )
            emitted_dests: set[str] = set()
            for (cid, dname), dm in metrics.destinations.items():
                if cid not in reg.inbound:
                    # An inbound this node does not run (another engine shard's, or one no longer in
                    # the config): no row here. Its outbound's standalone row reads null (#1817).
                    continue
                if scoped:
                    # A channel-scoped user must not see shared-outbound topology (peer IP/port/state) —
                    # the same denial connection_metadata/test/purge apply to a shared outbound.
                    continue
                emitted_dests.add(dname)
                oc = reg.outbound.get(dname)
                dfail = rr.outbound_failed(dname)  # ADR 0031: built? or degraded?
                dfiltered = rr.outbound_filtered(dname)  # #61 ADR 0048: DR-parked below threshold
                # An outbound the live graph no longer declares (removed by a reload) keeps draining
                # its queued rows — report it honestly as "draining" with an unknown method, rather
                # than mislabeling it as a running File connector.
                if oc is not None:
                    dmethod = _method_label(oc.spec.type.value)
                    dpeer, dport = _peer_port(oc.spec.type.value, oc.spec.settings)
                    # The collapsed display status: not-deployed (#233) WINS (never wired — not failed,
                    # not merely paused/"stopped"), then failed/filtered, else the live per-outbound
                    # state (running/stopping/stopped, or "log_halted" #122 ADR 0189 when the engine
                    # cannot write its application log) — no longer the whole-engine state. A
                    # not-deployed lane is parked (paused+quiesced) exactly like a start-disabled one, so
                    # outbound_status alone would report "stopped"; the flag disambiguates the two.
                    # failed/filtered still outrank a log halt: those are per-connection facts an
                    # operator has to fix on THIS row, while the halt is process-wide and has its own
                    # page (the AlertSink's log_write_failed), so collapsing them away would lose the
                    # only per-lane explanation the row carries.
                    dstatus = _outbound_display_status(rr, dname, oc)
                else:
                    dmethod, dpeer, dport, dstatus = "—", None, None, "draining"
                rows.append(
                    ConnectionRow(
                        role="destination",
                        channel_id=cid,
                        channel_name=cid,
                        destination=dname,
                        name=f"{cid} ▸ {dname}",
                        status=dstatus,
                        direction="out",
                        method=dmethod,
                        peer=dpeer,
                        port=dport,
                        queue_depth=dm.queue_depth,
                        idle_seconds=(now - dm.last_done_at) if dm.last_done_at else None,
                        alerts_active=open_alerts.get(dname, 0),
                        errored=dm.dead,
                        read=None,
                        written=dm.written,
                        backlog_seconds=_backlog(dm.queue_depth, dm.recent_done),
                        delivered_age_seconds=(
                            (now - dm.oldest_pending_at) if dm.oldest_pending_at else None
                        ),
                        # Effective simulate flag — queried even for a draining (removed) outbound,
                        # whose suppression persists in the runner until full shutdown (#15).
                        simulated=rr.outbound_simulated(dname),
                        # Purge-eligibility, INDEPENDENT of the collapsed display status: True only once
                        # the outbound is operator-paused AND fully quiesced (so a failed/filtered-but-
                        # paused outbound stays purgeable even though it shows "failed"/"filtered").
                        paused=rr.outbound_quiesced(dname),
                        error=(dfail or dfiltered) if oc is not None else None,
                        owner_shard=rr.destination_owner(dname),  # ADR 0073; None unsharded
                        flagged=_row_flag(flags, dname, "outbound"),  # object-of-interest marker
                        # #136: per-message "Waiting for Reply" display state (live connector, past its
                        # display delay). Duck-typed → False for non-ACK-waiting / draining outbounds.
                        waiting_for_reply=rr.outbound_waiting_for_reply(dname),
                    )
                )
            # ADR 0031 / #61 ADR 0048: an outbound that FAILED to build (0031) or was DR-PARKED below the
            # threshold (0048) has no metrics edge until traffic is routed to it, so it would be invisible
            # above. Emit a standalone row for every still-failed/filtered outbound not already shown, so
            # a degraded or parked lane is never silently hidden from the dashboard. Both sources are the
            # OUTBOUND-scoped snapshots (see `Direction`): these are destination rows, so an inbound
            # namesake's failure or DR park must never reach them. The two reasons map to the distinct
            # "failed" vs "filtered" status. A lane can be in both on a passive DR standby (vault
            # BACKLOG #3263), and failed wins, as the update order below gives it.
            standalone: dict[str, tuple[str, str | None]] = {
                name: ("failed", reason) for name, reason in rr.degraded_outbound().items()
            }
            for name, reason in rr.filtered_outbound().items():
                standalone.setdefault(name, ("filtered", reason))
            # Also surface EVERY configured outbound with no failed/filtered/edge row yet, so an
            # idle/no-edge lane stays visible + selectable whatever it is currently doing (its
            # purge-eligibility is the `paused` field below; the status is the live per-outbound state,
            # reason None — no failure). A not-deployed lane (#233, ADR 0111) is parked (paused+quiesced)
            # just like a start-disabled one, so outbound_status reports "stopped" for it too — but it
            # must surface as "not_deployed", never a silent "stopped", or a never-trafficked
            # not-deployed lane is invisible (or worse, indistinguishable from a lane that SHOULD be
            # running). Checked FIRST so deployed=False wins over the live state.
            #
            # #1568: the status recorded here is the lane's CURRENT state, never a list of the states
            # judged worth a row. An earlier form listed only the paused ones, so STARTING an idle
            # outbound deleted its row — and that row carries the selection a browser client reads its
            # Start/Stop/Restart target from, so on a deploying site the control would vanish at exactly
            # the moment an operator reached for it and recovery would mean the JSON API. Recording the
            # state unconditionally also means a state added later surfaces here with no edit.
            #
            # `rr.running` gates the live state (`_live_outbound_status`, shared with the traffic-edge row
            # above and `/graph/edges` since #1814) because `outbound_status` reports "running" for any lane
            # ABSENT from `_outbound_paused` that no STOP holds down — it never consults the graph
            # flag (the same trap `/status` documents at its KPI split, which is why that block uses `outbound_running`).
            # Ungated, a node whose graph is down but whose API still serves — the ADR 0157 demoted
            # follower, where `_stop_graph` stops only the runner — would answer one `/connections` with
            # "stopped" inbound rows beside "running" outbound ones. Before #1568 no such row existed on
            # that node, so the contradiction would ship WITH this fix if the gate were left out.
            for oname, oc in reg.outbound.items():
                if oname in standalone or oname in emitted_dests:
                    continue
                # "log_halted" (#122, ADR 0189) is one of the states that surfaces here with no edit,
                # and it is the state most in need of a row: a lane that is DOWN with no metrics edge
                # yet must stay visible and selectable, and the halt takes down every lane at once, so
                # a console that only listed the trafficked ones would show a handful of halted lanes
                # and silently omit the rest. The `rr.running` gate does not mask it as "stopped":
                # neither halt site clears `_running` (the mid-run halt leaves it set, and a start
                # into an unwritable log starts HALTED rather than refusing), so only a teardown does.
                status = "not_deployed" if not oc.deployed else _live_outbound_status(rr, oname)
                standalone[oname] = (status, None)
            # BACKLOG #1817: `null` on a count means "not measured" and `0` means "measured as zero", and
            # a standalone row can be either. The metrics above group EVERY outbound-stage queue row, and
            # a standalone outbound's edges (if any) are all skipped ones, from inbounds this node does
            # not run. If each of those reads zero now (nothing queued, nothing written or dead since the
            # engine started), the row's counters are a measured zero. If any reads non-zero, the row
            # keeps null rather than fold it in: folding would count a sibling engine shard's live
            # traffic on every shard, and a per-row stats reset keys on this row's name, so it could
            # never zero what the row showed.
            busy_unshown = (
                set()
                if scoped
                else {
                    ename
                    for (_cid, ename), dm in metrics.destinations.items()
                    if dm.queue_depth or dm.written or dm.dead
                }
            )
            for dname, (dstatus, dreason) in standalone.items():
                if scoped:
                    continue  # channel-scoped users never see shared-outbound topology (see above)
                oc = reg.outbound.get(dname)
                if oc is None or dname in emitted_dests:
                    continue  # a removed/draining outbound has no spec to render; shown dests are covered
                dmethod = _method_label(oc.spec.type.value)
                dpeer, dport = _peer_port(oc.spec.type.value, oc.spec.settings)
                measured_zero: int | None = None if dname in busy_unshown else 0
                rows.append(
                    ConnectionRow(
                        role="destination",
                        channel_id=dname,
                        channel_name=dname,
                        destination=dname,
                        name=f"{dname} ▸ out",
                        status=dstatus,
                        direction="out",
                        method=dmethod,
                        peer=dpeer,
                        port=dport,
                        # This row does not report the ages. With a measured zero nothing is queued,
                        # so there is no queued item to age and no queue to clear.
                        queue_depth=measured_zero,
                        idle_seconds=None,
                        alerts_active=open_alerts.get(dname, 0),
                        errored=measured_zero,
                        read=None,
                        written=measured_zero,
                        backlog_seconds=None if measured_zero is None else 0.0,
                        delivered_age_seconds=None,
                        simulated=rr.outbound_simulated(dname),
                        paused=rr.outbound_quiesced(dname),
                        error=dreason,
                        owner_shard=rr.destination_owner(dname),  # ADR 0073; None unsharded
                        flagged=_row_flag(flags, dname, "outbound"),  # object-of-interest marker
                        # #136: per-message "Waiting for Reply" display state (live connector).
                        waiting_for_reply=rr.outbound_waiting_for_reply(dname),
                    )
                )
        return rows

    # --- code-first connection operations ------------------------------------

    async def _control_guard(
        engine: Engine, identity: Identity, name: str, client: str | None = None
    ) -> None:
        # Controlling an inbound connection is scoped per-channel (the connection IS the channel).
        # `client` (ADR 0150) is the denied caller's address, threaded from the route's request.
        if not identity.can_access_channel(name):
            await _deny_connection(engine, identity, name, client)

    async def _deny_connection(
        engine: Engine,
        identity: Identity,
        name: str,
        client: str | None,
        *,
        flag_direction_not_inbound: bool = False,
    ) -> NoReturn:
        # The one refusal a channel-scoped caller gets for a connection it may not reach. It names
        # no reason on purpose: a body naming "shared outbound" would tell an outbound apart from an
        # out-of-scope inbound or a name that exists nowhere (BACKLOG #2551).
        # A name that fails the connection-name rule is recorded with no channel by the audit
        # helper itself (BACKLOG #3031).
        await _audit_channel_denied(
            engine, identity, name, client, flag_direction_not_inbound=flag_direction_not_inbound
        )
        raise HTTPException(403, CONNECTION_DENIED_DETAIL)

    async def _resolve_connection(
        engine: Engine,
        identity: Identity,
        name: str,
        client: str | None,
        *,
        role: str | None = None,
    ) -> tuple[RegistryRunner | None, Literal["in", "out"] | None]:
        """The runner, and which side of its registry holds ``name``, decided under the caller's
        channel scope so that no answer tells a scoped caller which names exist (BACKLOG #2551,
        #2640). The one scope rule behind :func:`_guarded_direction` and
        :func:`_dual_role_control`, so the two cannot drift apart (BACKLOG #3031).

        A channel-scoped caller reaches only an inbound in its own scope. Every other name gets one
        answer, :func:`_deny_connection`: an inbound outside its scope, any outbound (an outbound
        spans channels), and a name that exists nowhere, even one listed in its own scope. Had any
        of these answered 404, on a first deployment such a caller could tell which names exist by
        probing. ``role`` ``"source"`` looks only at the inbounds and ``"destination"`` only at the
        outbounds; ``None`` looks at both, and an inbound wins when a name is both. The refusal does
        not depend on ``role``: the web console's bulk control always passes one.

        The side is ``None`` for a miss the scope let through: an unscoped caller's, or, with no
        runner, where no name exists, any name the scope allows."""
        rr = engine.registry_runner
        if rr is None:
            await _control_guard(engine, identity, name, client)
            return None, None
        if role in (None, "source") and name in rr.registry.inbound:
            await _control_guard(engine, identity, name, client)  # inbound is per-channel
            return rr, "in"
        if identity.allowed_channels is not None:
            # An outbound, or a miss: the answer an out-of-scope inbound gets (BACKLOG #2640).
            await _deny_connection(engine, identity, name, client)
        if role in (None, "destination") and name in rr.registry.outbound:
            return rr, "out"
        return rr, None

    async def _guarded_direction(
        engine: Engine,
        identity: Identity,
        name: str,
        client: str | None,
        *,
        role: str | None = None,
    ) -> tuple[RegistryRunner, Literal["in", "out"]]:
        """The runner, and which side of its registry holds ``name``, through
        :func:`_resolve_connection`, ``role`` included. Only an unscoped caller gets 404 for an
        unknown name. With no runner the scope is still checked first, so a scoped caller gets the
        503 only for a name its scope lists."""
        rr, side = await _resolve_connection(engine, identity, name, client, role=role)
        if rr is None:
            raise HTTPException(503, "engine not started")
        if side is None:
            raise HTTPException(404, f"no such connection: {name}")
        return rr, side

    async def _dual_role_control(
        engine: Engine,
        identity: Identity,
        name: str,
        action: str,
        *,
        role: str | None = None,
        client: str | None = None,
    ) -> dict[str, object]:
        """Start/stop/restart on an INBOUND *or* an OUTBOUND (the shared primitive behind both the JSON
        and /ui control routes). An inbound → per-channel ``_control_guard`` + ``rr.<action>_inbound``
        (stopping an inbound halts intake, its delivery keeps draining). A shared outbound → a
        channel-scoped user is denied (an outbound spans channels; mirrors purge), else
        ``rr.<action>_outbound`` (stopping an outbound PAUSES delivery, retaining the queue). A name that
        is neither gets 404 from an unscoped user. A channel-scoped user gets the audited out-of-scope
        403 for it, even when its own scope lists the name, so no answer tells it which names exist
        (BACKLOG #2551, #2640). With no runner no name exists: a scoped user gets the 403 for a name
        outside its scope, and every other caller gets 404. Returns ``{"name", "running"}``.

        ``role`` disambiguates a name declared as BOTH an inbound and an outbound: ``"source"`` targets
        only the inbound, ``"destination"`` only the outbound. ``None`` (the bare-name JSON/legacy
        callers) keeps the inbound-first resolution — a name that is both hits the inbound, unchanged.
        The name and its scope are resolved by :func:`_resolve_connection`."""
        rr, side = await _resolve_connection(engine, identity, name, client, role=role)
        if rr is not None and side == "in":
            refused: HTTPException | None = None
            store_fault = False
            try:
                # An operator door, so it overrides a passive DR standby (vault BACKLOG #3140).
                if action == "start":
                    await rr.start_inbound(name, operator=True)
                elif action == "stop":
                    await rr.stop_inbound(name)
                else:
                    await rr.restart_inbound(name, operator=True)
            except NotDeployedError as exc:
                # #233 (ADR 0111): start/restart of a not-deployed connection is refused — deploying it
                # is a CONFIG change (flip deployed=true + reload + supply its env() values), not a
                # runtime action. (stop never raises: an already-parked lane is a no-op.)
                raise HTTPException(409, str(exc)) from None
            except RunnerNotRunningError as exc:
                # BACKLOG #5702: the graph is down, as on a demoted follower whose API still serves,
                # so a start would bind a listener outside the engine lifecycle. Its subclass
                # RunnerLeaseLostError (BACKLOG #5906) is a node that lost its lease while its graph
                # still runs, and carries its own text. 503, as no runner is, and audited below as
                # every refused inbound start or restart is.
                refused = HTTPException(503, str(exc))
            except TrustAnchorError as exc:
                # vault BACKLOG #2371: an Ftp poller's CA was refused. The runner recorded it failed
                # and logged why. Raised below, outside this handler, so the refusal, which names
                # the CA's path and SHA-256, is not left on the 409's __context__.
                # Vault BACKLOG #3746: the lane's fixed line is a TrustAnchorError for a store fault
                # too, raised from it. Nothing is known against the CA, so that is a 503.
                store_fault = explicit_cause(exc, AnchorStoreUnavailable) is not None
                if store_fault:
                    refused = HTTPException(503, _anchor_store_detail(action))
                else:
                    refused = HTTPException(409, _ANCHOR_REFUSED_DETAIL)
            except (WiringError, InsecureHopRefused) as exc:
                # BACKLOG #3063 item 4: a start gate refused the listener, most often an exposure
                # gate an auto_start = false listener first meets here. It escaped as a 500 with no
                # audit row. BACKLOG #2193: a hop guard the connector's own constructor runs, such
                # as the FTPS poll's revocation guard, raises InsecureHopRefused, a ValueError and
                # not a WiringError, and is the same refusal. The full refusal goes to the operator log; the answer names only the
                # listener, because other start gates' text can name paths and sibling bindings.
                _log.warning(
                    "operator %s of inbound connection %r refused: %s",
                    action,
                    name,
                    scrub_log_argument(safe_exc(exc, limit=_REFUSAL_LOG_LIMIT)),
                )
                refused = HTTPException(
                    409, f"inbound connection {name!r}: {action} refused; see the server log"
                )
            if refused is not None:
                await _record_refused_control_audit(
                    engine,
                    identity,
                    name,
                    action,
                    role="source",
                    running=rr.inbound_running(name),
                    store_fault=store_fault,
                    client=client,
                )
                raise refused
            running = rr.inbound_running(name)
            await _record_control_audit(
                engine, identity, name, action, role="source", running=running, client=client
            )
            return {"name": name, "running": running}
        if rr is not None and side == "out":
            out_refused: HTTPException | None = None
            out_store_fault = False
            try:
                if action == "start":
                    await rr.start_outbound(name, hold_on_store_fault=True)
                elif action == "stop":
                    await rr.stop_outbound(name)
                else:
                    await rr.restart_outbound(name, hold_on_store_fault=True)
            except TrustAnchorError as exc:
                # Vault BACKLOG #3746: the store stopped the lane's CA check, and the lane was not
                # resumed. Answered below, outside this handler, as the inbound arm does.
                if explicit_cause(exc, AnchorStoreUnavailable) is None:
                    raise
                out_store_fault = True
                out_refused = HTTPException(503, _anchor_store_detail(action))
            except ShardLaneOwnershipError as exc:
                # ADR 0073: this shard never runs the lane, so acting here would only produce a
                # vacuous 'stopped' (and unlock purge) while the owner keeps delivering.
                raise HTTPException(409, str(exc)) from None
            except NotDeployedError as exc:
                # #233 (ADR 0111): start/restart of a not-deployed outbound is refused — there is no
                # connector to build and no worker to resume; deploying it is a config change, not a
                # runtime action. (stop never raises: an already-parked lane is a no-op.)
                raise HTTPException(409, str(exc)) from None
            except DrParkedError as exc:
                # vault BACKLOG #3067: start, stop and restart of an outbound the DR run-profile parks
                # are refused, so the lane keeps the park until the reload after POST /dr/release.
                raise HTTPException(409, str(exc)) from None
            except RunnerNotRunningError as exc:
                # BACKLOG #5702: the graph is down, so a start would spawn a delivery worker outside
                # the engine lifecycle and a stop would record a pause a later start inherits. Its
                # subclass RunnerLeaseLostError (BACKLOG #5906) refuses a start or restart on a node
                # that lost its lease while its graph still runs, with its own text.
                out_refused = HTTPException(503, str(exc))
            if out_refused is not None:
                await _record_refused_control_audit(
                    engine,
                    identity,
                    name,
                    action,
                    role="destination",
                    running=rr.outbound_running(name),
                    store_fault=out_store_fault,
                    client=client,
                )
                raise out_refused
            running = rr.outbound_running(name)
            await _record_control_audit(
                engine, identity, name, action, role="destination", running=running, client=client
            )
            return {"name": name, "running": running}
        # The resolver has already checked the scope. With a runner, only an unscoped user reaches
        # here. With none, no name exists, so a 404 tells a scoped user nothing its scope does not.
        raise HTTPException(404, f"no such connection: {name}")

    @app.post("/connections/{name}/start")
    async def start_connection(
        name: ConnectionName,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.CONNECTIONS_CONTROL)),
    ) -> dict[str, object]:
        return await _dual_role_control(engine, identity, name, "start", client=client_ip(request))

    @app.post("/connections/{name}/stop")
    async def stop_connection(
        name: ConnectionName,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.CONNECTIONS_CONTROL)),
    ) -> dict[str, object]:
        return await _dual_role_control(engine, identity, name, "stop", client=client_ip(request))

    @app.post("/connections/{name}/restart")
    async def restart_connection(
        name: ConnectionName,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.CONNECTIONS_CONTROL)),
    ) -> dict[str, object]:
        return await _dual_role_control(
            engine, identity, name, "restart", client=client_ip(request)
        )

    async def _refuse_connection_flag(
        engine: Engine,
        identity: Identity,
        name: str,
        direction: object,
        client: str | None,
        *,
        direction_read: bool = True,
    ) -> None:
        """The flag routes' one scope refusal: :func:`_deny_connection` for a channel-scoped
        caller's target it may not flag, and nothing for any other caller (BACKLOG #1152, #3378).

        ``direction`` is whatever the request carried, unvalidated, so a caller's direction that
        names neither side is refused here, audited, before any validation can answer 422 (BACKLOG
        #6638). The JSON route and the web console's flag route both call this, the console across
        the seam, so the refusal is written once. ``direction_read`` is false when the request's
        body was not read as JSON, so its direction is unknown: the request is still refused, but
        its row carries no ``flag_direction_not_inbound`` marker, since it may have asked for
        ``inbound`` (BACKLOG #6638)."""
        if identity.allowed_channels is None:
            return
        rr = engine.registry_runner
        wrong_direction = direction != "inbound"
        if (
            wrong_direction
            or not identity.can_access_channel(name)
            # inbound_names(), as the engine's own guard reads it: an engine shard's view holds only
            # its own inbounds, and a caller's in-scope inbound on a sibling is no denial.
            or (rr is not None and name not in rr.registry.inbound_names())
        ):
            await _deny_connection(
                engine,
                identity,
                name,
                client,
                # The row's marker, for a row that names an in-scope inbound (BACKLOG #3378), set
                # only for a direction actually read (BACKLOG #6638).
                flag_direction_not_inbound=wrong_direction and direction_read,
            )

    # One dependency object, so the scope gate below and the handler share one admission and one
    # pacing charge: FastAPI runs a dependency once per request, keyed by the callable.
    flag_caller = require_paced(Permission.CONFIG_DEPLOY)

    async def _flag_scope_gate(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(flag_caller),
    ) -> None:
        """Run :func:`_refuse_connection_flag` on the request's raw name and direction (BACKLOG
        #6638). FastAPI raises a path or body validation error only after a route's dependencies
        have run, so a channel-scoped caller's malformed name or direction is the audited 403 here,
        not the 422. A body whose Content-Type FastAPI reads as JSON and that does not parse is
        refused by FastAPI before any dependency runs, so that one is still a 422 with no row. A
        body of any other type is not parsed there or here: its direction is unknown, so this
        refuses it, with a row that carries no direction marker. A parse failure here is caught the
        same way, so this never answers 500. This only ever refuses; validation follows for
        anything it lets by."""
        if identity.allowed_channels is None:
            return
        body: object = None
        read = False
        body_bytes = await request.body()
        content_type = request.headers.get("content-type")
        if body_bytes and content_type:
            # FastAPI's own test for a JSON body (fastapi.routing, strict content type), so a body
            # it would not parse is not parsed here.
            message = email.message.Message()
            message["content-type"] = content_type
            subtype = message.get_content_subtype()
            if message.get_content_maintype() == "application" and (
                subtype == "json" or subtype.endswith("+json")
            ):
                try:
                    body = json.loads(body_bytes)
                    read = True
                except ValueError:
                    # JSONDecodeError and UnicodeDecodeError: FastAPI answers such a body 422
                    # before this runs, so this is defence in depth, and it refuses, never 500s.
                    body = None
        elif not body_bytes:
            # No body names no direction, as a JSON body without one does.
            read = True
        direction = body.get("direction") if isinstance(body, dict) else None
        await _refuse_connection_flag(
            engine,
            identity,
            request.path_params.get("name", ""),
            direction,
            client_ip(request),
            direction_read=read,
        )

    @app.post("/connections/{name}/flag")
    async def set_connection_flag(
        name: ConnectionName,
        req: ConnectionFlagRequest,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(flag_caller),
        # After the gate, so it runs once the caller is admitted, and still before FastAPI raises
        # the name's or the body's validation error (BACKLOG #6638). Unused on a direct call: the
        # console runs core.refuse_connection_flag itself.
        _scope_gate: None = Depends(_flag_scope_gate),
    ) -> dict[str, object]:
        """Set the object-of-interest flag on a connection in the running graph (#131, BACKLOG
        #2623). The store holds the flag, so a toggle runs no config module and writes no file, and
        the flag and its ``connection_flag_set`` row commit together. A name the graph does not have
        is refused **409**, as is a toggle that arrives once a shutdown's drain has begun or reaches
        the engine's write lock after that. A toggle the store did not confirm is refused **503**,
        which does not say the flag is unchanged (:class:`ConnectionFlagNotRecorded`), and so is one
        still queued for that lock when its wait runs out, drain or not. The request deadline ends
        this handler's wait, not the write (:meth:`Engine.set_connection_flag`). Paced and audited.

        Gated by ``config:deploy``, which the flag's old home justified and which stays by decision:
        the flag marks what an operator should look at, and a change of gate is its own decision
        (ADR 0007, amendment of 2026-10-31).

        A channel-scoped caller may flag only an inbound in its own scope (BACKLOG #1152). Every
        other target gets :func:`_deny_connection`, the per-name routes' one refusal, before the
        engine looks the name up, so a 200 against a 409 cannot tell it which names exist. The JSON
        route and the console's flag route give it before they validate the request
        (:func:`_refuse_connection_flag`, BACKLOG #6638).

        That test is written in :func:`_refuse_connection_flag` rather than through
        :func:`_resolve_connection`, which the other per-name routes share, because the two ask
        whether a name exists in different sets (BACKLOG #3378). Those routes act on this process's
        runner, so they read its own inbounds. The flag lives in the store, so this one reads
        ``inbound_names()``, every inbound in the deployment, and a caller's in-scope inbound on a
        sibling engine shard is no denial. Both give the same refusal for an outbound and for a
        name outside the scope. :func:`alerts_rules` reads the same
        ``inbound_names()`` set for a scoped caller in its own code. The two differ at least with no
        graph loaded, where this route lets an in-scope name reach the engine and that one
        withholds every rule naming a connection, and on a name the runner also knows as an
        outbound, which that one withholds and this one admits for ``direction=inbound``."""
        # Again here, though the JSON route's gate and the console's flag route each ran it first:
        # defence in depth for any other caller of this handler, which takes the name and the
        # direction already validated.
        await _refuse_connection_flag(engine, identity, name, req.direction, client_ip(request))
        try:
            await engine.set_connection_flag(
                name,
                direction=req.direction,
                flagged=req.flagged,
                actor=identity.username,
                client=client_ip(request),
            )
        except ConnectionFlagNotRecorded as exc:
            # The store did not confirm the flag and its audit row (BACKLOG #2623). The store, not
            # the request, is at fault, so 503 as for any refused audit write. Typed, because it is
            # not the route's only 503 and the console names this fix (BACKLOG #3811).
            raise ConfigWriteNotRecorded(str(exc)) from exc
        except WiringError as exc:
            # The running graph has no such connection, or a shutdown's drain has begun.
            raise HTTPException(409, str(exc)) from exc
        return {"name": name, "direction": req.direction, "flagged": req.flagged}

    @app.get("/connections/{name}/metadata", response_model=ConnectionMetadata)
    async def connection_metadata(
        name: ConnectionName,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require(Permission.MONITORING_READ)),
        # A flag, not a name: the path already names the one connection, as the single-message
        # open's ``reveal_errors`` flag does. Annotated for the same reason as there.
        reveal: Annotated[bool, Query()] = False,
    ) -> ConnectionMetadata:
        """Static metadata for one connection (operability Tier 4): operator labels + a secret-scrubbed
        settings view. No live probe — see ``POST /connections/{name}/test``.

        A channel-scoped reader gets no labels, with ``metadata_withheld`` true, and an inbound's
        ``settings["reply_from"]`` as null, with ``reply_from_withheld`` true: the labels are
        operator free text and ``reply_from`` names an outbound, so either may name a connection
        outside its scope (BACKLOG #6638).

        ``error`` is gated and masked as on ``GET /connections`` (BACKLOG #2443): null without
        ``messages:view_summary``, the fixed mask with it. ``reveal=true`` returns it whole; that
        needs ``messages:view_summary``, charges the PHI-read budget, and is audited as
        ``connection_error_reveal``, checked after the per-channel scope so a refused connection
        spends no budget."""
        meta = await _connection_metadata_row(engine, identity, name, request)
        if not reveal:
            return redact_unauthorized(meta, identity)
        await _admit_reveal(request, identity, name)
        out = redact_unauthorized(
            meta,
            identity,
            revealed=revealable(ConnectionMetadata, summary=False, error_text=True),
        )
        await _audit_connection_error_reveal(
            engine,
            identity,
            request,
            name,
            found=True,
            directions=[out.direction] if out.error else [],
        )
        return out

    def _fault(failed: str | None, filtered: str | None) -> Literal["failed", "filtered"] | None:
        """Which cause set a metadata row's ``error``, in the order the row reads them."""
        if failed:
            return "failed"
        return "filtered" if filtered else None

    async def _connection_metadata_row(
        engine: Engine, identity: Identity, name: str, request: Request
    ) -> ConnectionMetadata:
        """The UNREDACTED metadata row for ``name``, after the per-channel scope check. Only
        :func:`connection_metadata` calls it, and it redacts the row before returning it."""
        rr, direction = await _guarded_direction(engine, identity, name, client_ip(request))
        # BACKLOG #6638: the labels are operator free text, which may name a connection outside a
        # channel-scoped caller's scope, so such a caller is shown none, and told they were withheld.
        withheld = identity.allowed_channels is not None
        if direction == "in":
            ic = rr.registry.inbound[name]
            in_failed, in_filtered = rr.inbound_failed(name), rr.inbound_filtered(name)
            settings = redacted_settings(ic.spec.settings)
            if withheld and settings.get("reply_from") is not None:
                # BACKLOG #6638: an Http inbound's reply_from names an outbound, which a
                # channel-scoped caller may not reach, so it is withheld as the labels are.
                settings["reply_from"] = None
            return ConnectionMetadata(
                name=name,
                direction="in",
                method=ic.spec.type.value,
                running=rr.inbound_running(name),
                router=ic.router,
                metadata=None if withheld or not ic.metadata else dict(ic.metadata),
                metadata_withheld=withheld,
                reply_from_withheld=withheld,
                settings=settings,
                # ADR 0031 failure reason, or the #61 (ADR 0048) DR-parked reason — whichever applies.
                error=in_failed or in_filtered,
                fault=_fault(in_failed, in_filtered),
            )
        oc = rr.registry.outbound[name]
        failed, filtered = rr.outbound_failed(name), rr.outbound_filtered(name)
        return ConnectionMetadata(
            name=name,
            direction="out",
            method=oc.spec.type.value,
            # BACKLOG #5762: the lane's display state, as the graph node reads it, not the graph's
            # running flag alone, which read running for a lane that delivers nothing.
            running=_outbound_display_status(rr, name, oc) == "running",
            metadata=None if withheld or not oc.metadata else dict(oc.metadata),
            metadata_withheld=withheld,
            settings=redacted_settings(oc.spec.settings),
            simulated=rr.outbound_simulated(name),
            # ADR 0031 failure reason, or the #61 (ADR 0048) DR-parked reason — whichever applies.
            error=failed or filtered,
            fault=_fault(failed, filtered),
        )

    @app.post("/connections/{name}/test", response_model=ConnectionTestResult)
    async def connection_test(
        name: ConnectionName,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.CONNECTIONS_TEST)),
        role: Literal["source", "destination"] | None = None,
    ) -> ConnectionTestResult:
        """Probe a connection's reachability (operability Tier 4) — builds a **fresh** connector
        (never the live one), honors the ``[egress]`` allowlist, and sends NO real data. Audited.

        Paced by the #193 per-actor floor (ASVS 2.4.2): the probe fires a **live outbound dial** (a
        reachability connect), so an unpaced actor could amplify it into an SSRF/port-scan sweep. It
        draws from the same shared admin-write bucket as the other mutating flows.

        The ``role`` query parameter picks one half of a name declared as both an inbound and an
        outbound, as the web console's controls do: ``source`` tests the inbound, ``destination``
        the outbound. Without it the inbound half is tested."""
        # Scope before existence, so a scoped caller cannot probe for names (BACKLOG #2551).
        rr, direction = await _guarded_direction(
            engine, identity, name, client_ip(request), role=role
        )
        result = await _run_connection_test(rr, name, direction)
        actor, client = identity.username, client_ip(request)
        row = json.dumps(
            {
                "connection": name,
                "direction": direction,
                "supported": result.supported,
                "success": result.success,
                "detail": result.detail,
            }
            | ({"reason": result._reason} if result._reason is not None else {})
        )

        def write_row() -> Coroutine[Any, Any, None]:
            channel_id = name if direction == "in" else None
            return engine.store.record_audit(
                "connection_test", actor=actor, channel_id=channel_id, detail=row, client=client
            )

        if not result._check_stopped:
            await write_row()
            return result
        # Vault BACKLOG #3746: a test that ended at its CA check dialled nothing, and a store that
        # refused the check's rows is likely to refuse this one too. A raise would replace the
        # answer with a 500, so () defects.
        await write_audit_soft(
            lambda: _write_through_cancel(
                write_row(), lambda: _lost_row("connection_test", actor, row)
            ),
            log=_log,
            message="a connection test by %s at %s: its connection_test row failed. Lost row: %s",
            args=lambda: (
                scrub_log_argument(actor),
                scrub_log_argument(client or "-"),
                scrub_log_argument(row),
            ),
            defects=(),
        )
        return result

    @app.post("/connections/{name}/test-credential", response_model=ConnectionTestResult)
    async def connection_test_credential(
        name: ConnectionName,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.CONNECTIONS_TEST)),
        role: Literal["source", "destination"] | None = None,
    ) -> ConnectionTestResult:
        """Probe a **File** endpoint's reachability **under its configured alternate Windows / UNC-share
        credential** (ADR 0132, #111) — the credentialed endpoint tester #111 asks for.

        ``role`` picks one half of a name declared as both an inbound and an outbound, as on
        ``POST /connections/{name}/test``; without it the inbound half is tested.

        Same RBAC + pacing + fresh-connector probe as ``POST /connections/{name}/test`` (the probe dials
        the share **under the impersonated identity**, sending no real data), but **400s unless** the
        connection is a File endpoint with a ``credential_*`` identity configured — so an operator wiring
        an alternate-credential share gets a clear, *targeted* "the credential reaches the share / does
        not" answer rather than the generic connection test. Disjoint from ``/test`` (a separate route);
        audited as ``connection_credential_test``."""
        # Authorize BEFORE disclosing anything about the connection — its existence included (BACKLOG
        # #2551) — so an out-of-scope channel-scoped caller gets a UNIFORM 403 whether the name is a
        # File endpoint with an alt credential (which would otherwise leak via the 400 below), any other
        # connection, or no connection at all. Matches the sibling /test and /metadata routes.
        rr, direction = await _guarded_direction(
            engine, identity, name, client_ip(request), role=role
        )
        conn = rr.registry.inbound[name] if direction == "in" else rr.registry.outbound[name]
        if (
            conn.spec.type is not ConnectorType.FILE
            or "credential_username" not in conn.spec.settings
        ):
            # No alt credential to test — a clear 400, not a generic probe (don't silently fall back to
            # an uncredentialed test, which would answer a different question). Reached only by an
            # AUTHORIZED caller, so it discloses config only to someone already in scope.
            raise HTTPException(
                400,
                f"connection {name!r} has no alternate Windows credential configured "
                "(set File credential_username / credential_password)",
            )
        result = await _run_connection_test(rr, name, direction)
        await engine.store.record_audit(
            "connection_credential_test",
            actor=identity.username,
            channel_id=name if direction == "in" else None,
            detail=json.dumps(
                {
                    "connection": name,
                    "direction": direction,
                    "supported": result.supported,
                    "success": result.success,
                    "detail": result.detail,
                }
            ),
            client=client_ip(request),
        )
        return result

    async def _rejoin_without_proof(
        request: Request,
        gate: ApprovalGate | None,
        operation: str,
        params: dict[str, Any],
        identity: Identity,
        *,
        requester_name: Literal["same", "any", "renamed"] = "same",
    ) -> str | None:
        """The caller's open hold for this request, answered with no proof, or ``None``.

        For the two ``proof_in_route`` routes (vault BACKLOG #2625). A rejoin holds and runs nothing,
        so it spends no proof, even one the request brought. It does need a live session window,
        as the org opt-out asks of every request, so a session whose window has lapsed goes to the
        proof instead. ``None`` sends the route on to its spend and its guard.
        ``requester_name`` is :meth:`ApprovalGate.rejoin`'s."""
        if gate is None or not await step_up_window_live(request):
            return None
        return await gate.rejoin(
            operation,
            params,
            requester=identity.username,
            requester_user_id=identity.user_id,
            client=client_ip(request),
            requester_name=requester_name,
        )

    @app.post("/connections/{name}/purge", response_model=PurgeResult | PendingApprovalResponse)
    async def purge_connection(
        name: ConnectionName,
        response: Response,
        request: Request,
        engine: Engine = Depends(_get_engine),
        scope: str = Query("all", pattern=f"^({'|'.join(_PURGE_SCOPES)})$"),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_CONNECTION_PURGE, Permission.MESSAGES_PURGE, proof_in_route=True
            )
        ),
        gate: ApprovalGate | None = Depends(_get_gate),
    ) -> PurgeResult | PendingApprovalResponse:
        """Soft-cancel queued deliveries to an outbound connection (across all inbounds).

        A repeat of the caller's own open dual-control hold answers its 202 again with no new proof
        (vault BACKLOG #2625), see :func:`_rejoin_without_proof`. It does so only while the purge
        would still be held. Any other request spends the proof bound to ``connection_purge``
        before it is held or run."""
        # Both of the core's refusals before its guard, so a doomed purge is never told "held".
        if (
            _cross_channel_in_scope(identity)
            and _purge_target_refusal(engine.registry_runner, name) is None
        ):
            held = await _rejoin_without_proof(
                request,
                gate,
                "connection_purge",
                _purge_hold_params(name, scope, identity.username),
                identity,
                requester_name="any",
            )
            if held is not None:
                return _held_reply(response, held, "connection_purge")
        await spend_step_up_action(request, STEP_UP_ACTION_CONNECTION_PURGE)
        return await _purge_connection_core(
            name,
            response,
            engine=engine,
            scope=scope,
            identity=identity,
            gate=gate,
            request=request,
        )

    async def _purge_connection_core(
        name: str,
        response: Response,
        *,
        engine: Engine,
        scope: str,
        identity: Identity,
        gate: ApprovalGate | None,
        request: Request,
    ) -> PurgeResult | PendingApprovalResponse:
        """The purge past its step-up. The console calls this through the seam, behind its own
        action-bound gate, which has already spent the proof."""
        # Purge targets an outbound and spans every inbound feeding it, so it can't be confined to a
        # per-(inbound-)channel scope — a channel-scoped user may not purge a shared outbound.
        if not _cross_channel_in_scope(identity):
            await _audit_channel_denied(engine, identity, name, client_ip(request))
            raise HTTPException(
                403, "channel-scoped users cannot purge a shared outbound connection"
            )
        # The proof-free rejoin in purge_connection reads this same function, so a new refusal
        # before the guard belongs inside it, or a doomed repeat is told "held".
        refusal = _purge_target_refusal(engine.registry_runner, name)
        if refusal is not None:
            raise refusal
        if (
            gate is not None
        ):  # dual-control: hold for a second approver when [approvals] gates purge
            params = _purge_hold_params(name, scope, identity.username)
            # BACKLOG #3740 item 9: the guard matches the params text, which carries the display
            # name, so a renamed requester's repeat is joined here first, on the immutable id.
            # Only a renamed one: an exact repeat goes to the guard, whose serialized step never
            # joins a request settled since. Nothing is filed here, so a hold settled before this
            # read gets a new one from the guard, under the current name.
            pending = await gate.rejoin(
                "connection_purge",
                params,
                requester=identity.username,
                requester_user_id=identity.user_id,
                client=client_ip(request),
                requester_name="renamed",
            ) or await gate.guard(
                "connection_purge",
                params,
                requester=identity.username,
                requester_user_id=identity.user_id,
                client=client_ip(request),
            )
            if pending is not None:
                return _held_reply(response, pending, "connection_purge")
        # A dual-control purge returned 202 above; the `_purge` executor in _build_approval_gate
        # writes this row at release. The row's contract: _connection_purge_audit.
        cancelled = await engine.store.cancel_queued(
            None,
            name,
            top_only=(scope == "top"),
            audit=_connection_purge_audit(
                actor=identity.username, name=name, scope=scope, client=client_ip(request)
            ),
        )
        return PurgeResult(cancelled=cancelled)

    @app.post("/statistics/reset", response_model=StatsResetResult)
    async def reset_statistics(
        req: StatsResetRequest,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.MONITORING_DIAGNOSE)),
    ) -> StatsResetResult:
        """Zero the connections-dashboard cumulative counters (inbound read/errored, outbound
        written/dead) for the selected connections, or all of them. This moves an in-memory baseline —
        message rows (the PHI/audit record) and the Prometheus ``/metrics`` counters are untouched, as
        are live gauges (queue depth, ages)."""
        inbound: list[str] = []
        outbound: list[tuple[str, str]] = []
        if req.all:
            # "Reset all" spans every channel, so a channel-scoped user may not run it (mirror purge).
            if identity.allowed_channels is not None:
                await _audit_channel_denied(
                    engine, identity, None, client_ip(request), operation="stats_reset"
                )
                raise HTTPException(403, "channel-scoped users cannot reset all statistics")
        else:
            for t in req.targets:
                # Per-channel RBAC: a scoped user may reset only endpoints of their own inbound channels
                # (a destination row is the channel_id->destination edge, so the same scope applies).
                if identity.allowed_channels is not None and not identity.can_access_channel(
                    t.channel_id
                ):
                    await _audit_channel_denied(engine, identity, t.channel_id, client_ip(request))
                    raise HTTPException(403, "connection is outside your channel scope")
                if t.role == "source":
                    if t.channel_id not in inbound:
                        inbound.append(t.channel_id)
                else:
                    if t.destination is None:
                        raise HTTPException(422, "destination rows require a destination name")
                    key = (t.channel_id, t.destination)
                    if key not in outbound:
                        outbound.append(key)
        count = await engine.reset_stats(
            all_connections=req.all, inbound=inbound, outbound=outbound, now=time.time()
        )
        await engine.store.record_audit(
            "stats_reset",
            actor=identity.username,
            detail=json.dumps(
                {
                    "all": req.all,
                    "inbound": inbound,
                    "outbound": [list(k) for k in outbound],
                    "reset": count,
                }
            ),
            client=client_ip(request),
        )
        return StatsResetResult(reset=count)

    # --- dead letters (verify + recover) -------------------------------------

    def _conn_event_info(e: Any) -> ConnectionEventInfo:
        return ConnectionEventInfo(
            id=e.id,
            ts=e.ts,
            connection=e.connection,
            transport=e.transport,
            direction=e.direction,
            kind=e.kind,
            peer_host=e.peer_host,
            message_id=e.message_id,
            reason=e.reason,
        )

    async def _refuse_reveal_without_view_summary(request: Request, identity: Identity) -> None:
        """Refuse a reveal from a caller without ``messages:view_summary``, audited as
        ``auth.permission_denied`` (the permission half of :func:`_admit_reveal`)."""
        if not identity.has(Permission.MESSAGES_VIEW_SUMMARY):
            auth = get_auth(request)
            if auth is not None:
                await auth.audit_permission_denied(
                    identity,
                    Permission.MESSAGES_VIEW_SUMMARY,
                    request.url.path,
                    client=client_ip(request),
                )
            raise HTTPException(403, "a reveal needs messages:view_summary")

    async def _admit_reveal(request: Request, identity: Identity, reveal: int | str | None) -> None:
        """The gate a ``reveal`` request adds on top of its list route's ``monitoring:*`` gate.

        Called at ADMISSION, before the route reads the store, as ``require_phi_read`` would be.
        A reveal hands out one reason or one connection's error whole, which is
        ``messages:view_summary`` data (BACKLOG #2443). ``reveal`` is an event or alert id, or a
        connection name on ``GET /connections`` and, for its ``reveal=true`` flag, on
        ``GET /connections/{name}/metadata``. ``GET /connections`` does not call this: it calls
        :func:`_refuse_reveal`, then raises any held monitoring-read 429, then
        :func:`_charge_reveal`. A caller without that permission is refused,
        and the refusal is audited as
        ``auth.permission_denied`` like every other one (ASVS 16.3.2). Over HTTP the reveal is
        also a PHI read: it takes the serve-hop refusal, the new-address refusal (vault BACKLOG
        #2620) and the per-actor PHI budget. The web console's reveal routes already took all three
        through ``require_ui(..., phi=True)`` before
        calling in-process, so a ``/ui`` route is not charged twice. That skip reads the matched
        route, so a future ``/ui`` route passing ``reveal`` must carry ``phi=True`` itself."""
        if reveal is None:
            return
        await _refuse_reveal(request, identity)
        _charge_reveal(request, identity)

    def _reveal_over_http(request: Request) -> bool:
        """Whether a reveal came over HTTP rather than from a ``/ui`` route calling in process,
        which took the hop, new-address and budget checks in ``require_ui(..., phi=True)``."""
        return not (_matched_route_path(request) or "").startswith("/ui/")

    async def _refuse_reveal(request: Request, identity: Identity) -> None:
        """The refusals of :func:`_admit_reveal`, without its PHI-read charge, so ``GET
        /connections`` can answer them before a held monitoring-read 429."""
        await _refuse_reveal_without_view_summary(request, identity)
        await _refuse_reveal_phi_read(request)

    async def _refuse_reveal_phi_read(request: Request) -> None:
        """The PHI-read refusals of a reveal over HTTP: the serve hop and the new address.

        Where a monitoring-read 429 is held for the request (``GET /connections``), each refusal
        calls :func:`record_deferred_monitoring_refusal` before it propagates; that function says
        what it records and when. Elsewhere the call is a no-op."""
        if not _reveal_over_http(request):
            return
        try:
            enforce_phi_read_hop(request)
        except HTTPException as refused:
            await record_deferred_monitoring_refusal(request, refused, answered_reason="serve_hop")
            raise
        # Vault BACKLOG #2620: a PHI read, so it refuses a new address as require_phi_read
        # does, before the budget. The /ui twins asked in require_ui's phi=True arm.
        try:
            await refuse_from_new_address(request)
        except HTTPException as refused:
            await record_deferred_monitoring_refusal(request, refused)
            raise

    def _charge_reveal(request: Request, identity: Identity) -> None:
        """The PHI-read charge of :func:`_admit_reveal`, run after :func:`_refuse_reveal`."""
        if _reveal_over_http(request):
            enforce_phi_read_pacing(request, identity)

    async def _redact_reasons(
        infos: list[_ReasonInfo],
        *,
        engine: Engine,
        identity: Identity,
        request: Request,
        reveal: int | None,
        audit_action: str,
    ) -> list[_ReasonInfo]:
        """Gate and mask each row's ``reason``, lifting the mask on the ONE row ``reveal`` names.

        A caller without ``messages:view_summary`` gets ``reason`` null; a holder gets it as the
        fixed mask (BACKLOG #2443, ASVS 14.2.6, owner ruling R12). ``reveal`` is the per-item act:
        a request argument with nowhere to live between calls, so the next bare load is masked
        again. Every reveal request writes one audit row naming the item and whether its text was
        actually returned, so a reveal of an empty reason is not recorded as a disclosure. The
        caller has already passed :func:`_admit_reveal`."""
        out = [
            redact_unauthorized(
                i,
                identity,
                revealed=revealable(type(i), summary=False, error_text=i.id == reveal),
            )
            for i in infos
        ]
        if reveal is not None:
            shown = next((i for i in out if i.id == reveal), None)
            await engine.store.record_audit(
                audit_action,
                actor=identity.username,
                # The connection, so the row sits beside that channel's message_view rows.
                channel_id=shown.connection if shown is not None else None,
                detail=json.dumps(
                    {
                        "id": reveal,
                        "connection": shown.connection if shown is not None else None,
                        "revealed": ["reason"] if shown is not None and shown.reason else [],
                    }
                ),
                client=client_ip(request),
            )
        return out

    async def _admit_event_read(
        request: Request,
        engine: Engine,
        identity: Identity,
        connection: str | None,
        reveal: int | None,
    ) -> Sequence[str] | None:
        """The gates every event-log read passes, and the channel scope it then reads under."""
        await _admit_reveal(request, identity, reveal)
        # Per-channel RBAC: an explicit out-of-scope connection= is denied (and audited), matching the
        # /dead-letters/replay boundary; otherwise the store filters to the caller's inbound events.
        if connection is not None and not identity.can_access_channel(connection):
            await _audit_channel_denied(engine, identity, connection, client_ip(request))
            raise HTTPException(403, "connection is outside your channel scope")
        return _scope(identity)

    async def _event_infos(
        rows: Sequence[Any],
        *,
        request: Request,
        engine: Engine,
        identity: Identity,
        reveal: int | None,
    ) -> list[ConnectionEventInfo]:
        return await _redact_reasons(
            [_conn_event_info(r) for r in rows],
            engine=engine,
            identity=identity,
            request=request,
            reveal=reveal,
            audit_action="connection_event_reveal",
        )

    async def _connection_event_page(
        *,
        request: Request,
        engine: Engine,
        identity: Identity,
        connection: str | None,
        kind: Sequence[str] | None,
        since: float | None,
        limit: int,
        offset: int = 0,
        before_id: int | None = None,
        reveal: int | None = None,
    ) -> ConnectionEventList:
        """One page of the event log and the total it sits in (BACKLOG #2438): the one body of
        ``GET /events`` and of the console's ``/ui/events`` page, so both read the same rows under
        the same gates. The total is counted under the same filters and channel scope as the page,
        so a scoped caller is told how many events IT can page through and no more.

        Every page is pinned below ``before_id``. A caller that names none gets the newest event's
        ``id`` plus one, read in the same query as the total, and passes it back with the next
        offset. Without the pin, events arriving between clicks would shift every row down, and a
        reveal would re-read a window its event had already left. The pin is an id because each
        event row already carries its id; ``list_connection_events`` in ``store/base.py`` states
        where, with more than one writer, it is close rather than exact.

        Called in-process by the console, so every argument is a plain value. ``reveal`` and the
        redaction of ``reason`` behave as :func:`list_connection_events` states."""
        scope = await _admit_event_read(request, engine, identity, connection, reveal)
        where: dict[str, Any] = {
            "connection": connection,
            "kinds": kind,
            "since": since,
            "allowed_channels": scope,
        }
        counted: int | None = None
        if before_id is None:
            counted, newest = await engine.store.connection_event_extent(**where)
            before_id = newest + 1 if newest else None
        rows = await engine.store.list_connection_events(
            limit=limit, offset=offset, before_id=before_id, **where
        )
        pin = before_id

        async def _count() -> int:
            if counted is not None:
                return counted
            total, _newest = await engine.store.connection_event_extent(before_id=pin, **where)
            return total

        total = await page_total(len(rows), limit=limit, offset=offset, count=_count)
        events = await _event_infos(
            rows, request=request, engine=engine, identity=identity, reveal=reveal
        )
        return ConnectionEventList(
            total=total, limit=limit, offset=offset, before_id=before_id, events=events
        )

    @app.get("/events", response_model=ConnectionEventList)
    async def list_connection_events(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require(Permission.MONITORING_READ)),
        connection: ConnectionName | None = Query(None),
        kind: list[EventKindFilter] | None = Query(None, max_length=MAX_EVENT_KINDS),
        since: EpochSeconds | None = Query(None),
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0, le=PAGE_BIND_MAX),
        before_id: int | None = Query(
            None,
            ge=1,
            le=PAGE_BIND_MAX,
            description="the snapshot pin a previous page returned; omit it on the first page",
        ),
        reveal: Annotated[int | None, Query(ge=1)] = None,
    ) -> ConnectionEventList:
        """The Corepoint-style connection/transport event log (#46), newest first. Optionally filtered
        by ``connection``, one-or-more event ``kind``s, and a ``since`` epoch timestamp.

        Paged by ``offset`` against ``total``, under the ``before_id`` snapshot pin (BACKLOG
        #2438); :func:`_connection_event_page` states why the pin exists.

        Not PHI-free: ``reason`` is scrubbed free text, and ``docs/PHI.md`` section 2 gives it a
        protection level. The route is gated by ``monitoring:read``, so ``reason`` is gated
        separately on ``messages:view_summary``: null without it, the fixed mask with it (BACKLOG
        #2443). ``reveal`` names ONE event whose reason this response returns whole; it needs
        ``messages:view_summary``, charges the PHI-read budget, and is audited as
        ``connection_event_reveal``. The response is served ``no-store``
        (``_NO_STORE_ROUTE_PATHS``)."""
        return await _connection_event_page(
            request=request,
            engine=engine,
            identity=identity,
            connection=connection,
            kind=kind,
            since=since,
            limit=limit,
            offset=offset,
            before_id=before_id,
            reveal=reveal,
        )

    async def _ui_connection_events(
        *,
        request: Request,
        engine: Engine,
        identity: Identity,
        connection: str | None,
        kind: Sequence[str] | None,
        since: float | None,
        limit: int,
        reveal: int | None = None,
    ) -> list[ConnectionEventInfo]:
        """The console's unpaged event read, for a connection's detail page: the newest ``limit``
        events as a bare list, under the gates ``GET /events`` applies, with no total and no pin.
        The paged ``/ui/events`` page calls :func:`_connection_event_page` instead (BACKLOG
        #2438)."""
        scope = await _admit_event_read(request, engine, identity, connection, reveal)
        rows = await engine.store.list_connection_events(
            connection=connection, kinds=kind, since=since, limit=limit, allowed_channels=scope
        )
        return await _event_infos(
            rows, request=request, engine=engine, identity=identity, reveal=reveal
        )

    @app.get("/connections/{name}/events", response_model=list[ConnectionEventInfo])
    async def list_connection_events_for(
        name: ConnectionName,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require(Permission.MONITORING_READ)),
        kind: list[EventKindFilter] | None = Query(None, max_length=MAX_EVENT_KINDS),
        since: EpochSeconds | None = Query(None),
        limit: int = Query(100, ge=1, le=1000),
        reveal: Annotated[int | None, Query(ge=1)] = None,
    ) -> list[ConnectionEventInfo]:
        """The connection/transport event log scoped to one connection (#46), newest first.
        ``reason`` and ``reveal`` behave as on ``GET /events`` (BACKLOG #2443)."""
        await _admit_reveal(request, identity, reveal)
        # Per-channel RBAC: 403 + audit an out-of-scope name (an outbound name isn't a channel a scoped
        # user can access, so this also denies shared-outbound topology); the store scope is defense-in-
        # depth on top of the guard.
        await _control_guard(engine, identity, name, client_ip(request))
        rows = await engine.store.list_connection_events(
            connection=name,
            kinds=kind,
            since=since,
            limit=limit,
            allowed_channels=_scope(identity),
        )
        return await _redact_reasons(
            [_conn_event_info(r) for r in rows],
            engine=engine,
            identity=identity,
            request=request,
            reveal=reveal,
            audit_action="connection_event_reveal",
        )

    # --- operator alert-state (ADR 0044, #56) --------------------------------

    def _alert_instance_info(a: Any, identity: Identity) -> AlertInstanceInfo:
        """One alert instance, ``reason`` gated and masked (BACKLOG #2443). The mutation echoes use
        this and reveal nothing: acknowledging an alert is not the act of reading its reason."""
        return redact_unauthorized(_alert_instance_row(a), identity)

    def _alert_audit(
        action: str, identity: Identity, request: Request, detail: Mapping[str, Any]
    ) -> AuditAppend:
        """The metadata-only row an alert mutation commits WITH its change (vault BACKLOG #3217).
        The store appends it only when the change applied, so a 404 still writes nothing."""
        return AuditAppend(
            action, actor=identity.username, detail=json.dumps(detail), client=client_ip(request)
        )

    def _alert_instance_row(a: Any) -> AlertInstanceInfo:
        return AlertInstanceInfo(
            id=a.id,
            event_type=a.event_type,
            connection=a.connection,
            severity=a.severity,
            status=a.status,
            first_seen=a.first_seen,
            last_seen=a.last_seen,
            count=a.count,
            reason=a.reason,
            acked_by=a.acked_by,
            acked_at=a.acked_at,
            resolved_at=a.resolved_at,
            suspended_until=a.suspended_until,
        )

    @app.get("/alerts/active", response_model=AlertInstanceList)
    async def list_active_alerts(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require(Permission.MONITORING_DIAGNOSE)),
        limit: int = Query(200, ge=1, le=1000),
        reveal: Annotated[int | None, Query(ge=1)] = None,
    ) -> AlertInstanceList:
        """The open + acknowledged operator-alert instances (ADR 0044, #56), newest ``last_seen``
        first. Diagnostic operator state, so gated by ``monitoring:diagnose`` (the ack/resolve tier),
        with the same per-channel RBAC scope as ``GET /events``. Not PHI-free: ``reason`` is scrubbed
        free text, ``docs/PHI.md`` section 2 gives it a protection level, and the response is served
        ``no-store`` (``_NO_STORE_ROUTE_PATHS``). ``reason`` is gated and masked, and ``reveal``
        names one alert to return whole, as on ``GET /events``; that act is audited as
        ``alert_reveal`` (BACKLOG #2443).

        ``total``/``worst_severity`` aggregate EVERY active instance in that scope, not this page of
        them. One ``allowed_channels`` value feeds both reads, so the aggregate is scoped identically
        to the rows and can never report an alert the caller may not read."""
        await _admit_reveal(request, identity, reveal)
        scope = _scope(identity)
        rows = await engine.store.list_active_alert_instances(limit=limit, allowed_channels=scope)
        summary = await engine.store.summarize_active_alert_instances(allowed_channels=scope)
        return AlertInstanceList(
            alerts=await _redact_reasons(
                [_alert_instance_row(r) for r in rows],
                engine=engine,
                identity=identity,
                request=request,
                reveal=reveal,
                audit_action="alert_reveal",
            ),
            total=summary.total,
            worst_severity=summary.worst_severity,
        )

    @app.post("/alerts/{alert_id}/ack", response_model=AlertInstanceInfo)
    async def ack_alert(
        alert_id: int,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.MONITORING_DIAGNOSE)),
    ) -> AlertInstanceInfo:
        """Acknowledge an open alert instance (ADR 0044): set ``acknowledged`` + ``acked_by``/``acked_at``
        and exclude it from ``alerts_active``. Writes one metadata-only ``alert_ack`` audit row (no
        message content). 404 if the id is unknown or already resolved."""
        # AC-7: a channel-scoped operator may only mutate instances within its scope. Resolve the
        # instance scoped FIRST so an out-of-scope id is refused with no state change and no audit row
        # (a scoped read returns None for an instance on another connection). This mirrors the mutating-
        # route convention (replay_dead_letters pre-checks scope + raises 403 before mutating).
        await _require_alert_scope(engine, identity, alert_id)
        # Vault BACKLOG #3217: the row commits with the change, so a failed append changes nothing.
        ok = await engine.store.ack_alert_instance(
            alert_id,
            actor=identity.username,
            audit=_alert_audit("alert_ack", identity, request, {"alert_id": alert_id}),
        )
        if not ok:
            raise HTTPException(404, "alert instance not found or already resolved")
        return await _alert_instance_echo(engine, identity, alert_id)

    @app.post("/alerts/{alert_id}/resolve", response_model=AlertInstanceInfo)
    async def resolve_alert(
        alert_id: int,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.MONITORING_DIAGNOSE)),
    ) -> AlertInstanceInfo:
        """Resolve an open/acknowledged alert instance (ADR 0044): set ``resolved`` + ``resolved_at``.
        Writes one metadata-only ``alert_resolve`` audit row. 404 if the id is unknown or already
        resolved."""
        # AC-7: scope-check before mutating (see ack_alert) — an out-of-scope id is refused with no
        # state change and no audit row.
        await _require_alert_scope(engine, identity, alert_id)
        ok = await engine.store.resolve_alert_instance(
            alert_id,
            audit=_alert_audit("alert_resolve", identity, request, {"alert_id": alert_id}),
        )
        if not ok:
            raise HTTPException(404, "alert instance not found or already resolved")
        echo = await _alert_instance_echo(engine, identity, alert_id)
        # #81 (ADR 0133): a resolved condition is closed — drop the running notifier's in-memory suspend +
        # escalation state for the key, so a later re-open starts un-suspended at the base tier (matching
        # the fresh durable instance). Best-effort (no notifier in a JSON-only deployment).
        _notifier_forget(request, echo.event_type, echo.connection)
        return echo

    @app.post("/alerts/{alert_id}/suspend", response_model=AlertInstanceInfo)
    async def suspend_alert(
        alert_id: int,
        body: AlertSuspendRequest,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.MONITORING_DIAGNOSE)),
    ) -> AlertInstanceInfo | JSONResponse:
        """Windowed suspend (#143, ADR 0044 amendment): mute an alert instance's NOTIFICATIONS for
        ``minutes`` (the window end is ``now + minutes·60``). **Notification-only** (AC-3) — the instance
        stays ``open``/counted/visible; only re-alerts are silenced for the window, and it auto-un-mutes
        at the window end (no timer). Durable in the store; the running notifier's suspend cache is
        updated so the mute takes effect immediately. Writes one metadata-only ``alert_suspend`` audit row
        (no message content). 404 if the id is unknown or already resolved. When the notifier drops the
        in-memory mute (BACKLOG #4792), the reply carries :data:`SUSPEND_DROPPED_HEADER`: the stored
        suspend stands, but this process does not mute the key's re-alerts. The drop does not prove
        the row closed: the notifier's check is per key, so it can drop the mute of a row that is
        still open (:meth:`NotifierAlertSink.suspend` says when), and a retry may then apply it."""
        # AC-7 (parity with ack/resolve): scope-check before mutating — an out-of-scope id is refused with
        # no state change and no audit row.
        await _require_alert_scope(engine, identity, alert_id)
        until = time.time() + body.minutes * 60.0
        # BACKLOG #4792: read before the write, so a row that closes while it is awaited is not muted
        # in memory after it is gone. One lookup: the token is only meaningful to the sink it came from.
        notifier = getattr(request.app.state, "notifier", None)
        since = None if notifier is None else notifier.suspend_token()
        info = await engine.store.suspend_alert_instance(
            alert_id,
            until=until,
            audit=_alert_audit(
                "alert_suspend", identity, request, {"alert_id": alert_id, "minutes": body.minutes}
            ),
        )
        if info is None:
            raise HTTPException(404, "alert instance not found or already resolved")
        # Update the running notifier's in-memory suspend cache so the mute is honored immediately (the
        # durable suspended_until is the cross-restart record; the sink primes from it at startup). Best-
        # effort: absent in a JSON-only/no-transport deployment (the durable state still governs).
        reply = _alert_instance_info(info, identity)
        if notifier is not None and not notifier.suspend(
            info.event_type, info.connection, until=until, since=since
        ):
            # BACKLOG #4792: the in-memory mute was dropped, so the reply must not read as a mute
            # that took effect. The body keeps its model, so the web console seam and every client
            # that reads the body are unchanged; the header is what says it.
            return JSONResponse(
                jsonable_encoder(reply),
                headers={SUSPEND_DROPPED_HEADER: SUSPEND_DROPPED_VALUE},
            )
        return reply

    @app.post("/alerts/{alert_id}/resume", response_model=AlertInstanceInfo)
    async def resume_alert(
        alert_id: int,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_paced(Permission.MONITORING_DIAGNOSE)),
    ) -> AlertInstanceInfo:
        """Clear a windowed suspend (#143) so re-alerts resume immediately. Writes one metadata-only
        ``alert_resume`` audit row. 404 if the id is unknown or already resolved."""
        await _require_alert_scope(engine, identity, alert_id)
        info = await engine.store.resume_alert_instance(
            alert_id,
            audit=_alert_audit("alert_resume", identity, request, {"alert_id": alert_id}),
        )
        if info is None:
            raise HTTPException(404, "alert instance not found or already resolved")
        _notifier_resume(request, info.event_type, info.connection)
        return _alert_instance_info(info, identity)

    @app.post("/alerts/test-email", response_model=AlertTestEmailResult)
    async def test_alert_email(
        request: Request,
        body: AlertTestEmailRequest | None = None,
        # BACKLOG #287 (ASVS 2.4.2): paced, because a configured request dials a live SMTP server.
        identity: Identity = Depends(require_paced(Permission.SERVICE_CONFIGURE)),
    ) -> AlertTestEmailResult:
        """Send a synthetic, **PHI-free** test event through the configured ``[alerts]`` email transport
        so an operator can verify the alert mail server end-to-end (BACKLOG #118). This is the SAME code
        path a real alert takes (``EmailTransport.send`` → ``send_plain_email``: subject/body render,
        STARTTLS, the ``smtp_allowed_hosts`` egress allowlist), but it bypasses the fire-and-forget
        notifier queue so the send's success/failure is reported synchronously.

        Admin-gated (``service:configure``): it fires a live outbound SMTP dial, so it is service/settings
        administration, not the diagnostic ack/resolve tier. The result carries **no** email addresses —
        only a configured/success flag, the duration, the recipient count, and a ``safe_exc``-scrubbed
        failure detail, which can name the relay host. One metadata-only ``alert_test_email`` audit row is written (best-effort; skipped
        when no engine is bound). Never touches the message pipeline / staged queue."""
        alerts: AlertsSettings = (
            getattr(request.app.state, "alerts_settings", None) or AlertsSettings()
        )
        # Email is "configured" iff the notifier would build an EmailTransport (same triple as
        # notifier_from_settings / the /alerts/rules view) — refuse cleanly rather than 500 when it isn't.
        if not (alerts.email_smtp_host and alerts.email_from and alerts.email_to):
            return AlertTestEmailResult(
                configured=False,
                success=False,
                duration_ms=0.0,
                recipient_count=0,
                detail="no alert email transport configured ([alerts].email_smtp_host + "
                "email_from + email_to)",
            )
        # #146 parity: an explicit override redirects THIS test send to one alternate address; else the
        # configured email_to. Addresses are operator config (never PHI) and are never echoed back.
        override = body.recipient_override if body is not None else None
        recipients = [override] if override else list(alerts.email_to)
        # Resolve the SMTP password exactly as notifier_from_settings does: a [secrets].provider ref when
        # set (fail-closed), else the env-sourced literal. secret_provider is present only on the serve
        # path; the embedded path has none, so a provider-ref would fail closed (correct) and a plain
        # env password works with None.
        secret_provider = getattr(request.app.state, "secret_provider", None)
        success = False
        detail: str | None = None
        building = False  # true only across the EmailTransport build, for the cut below
        start = time.perf_counter()
        try:
            # Resolved off the event loop (BACKLOG #5793): a provider reference is a blocking call,
            # for the vault provider an HTTP round trip, and on the loop it would stall every
            # request the engine serves while it waits.
            smtp_password = await asyncio.to_thread(
                resolve_connector_secret,
                secret_provider,
                ref=alerts.email_password_secret,
                literal=alerts.email_password,
                label="[alerts].email_password",
            )
            tls_settings = getattr(request.app.state, "tls_settings", None)
            # Built off the event loop (BACKLOG #2193): with a login, the constructor's revocation
            # guard builds the hop's TLS context, which reads the trust store and any CRL from disk.
            building = True
            transport = await asyncio.to_thread(
                EmailTransport,
                host=alerts.email_smtp_host,
                port=alerts.email_smtp_port,
                sender=alerts.email_from,
                recipients=recipients,
                use_tls=alerts.email_use_tls,
                username=alerts.email_username,
                password=smtp_password,
                timeout=alerts.email_timeout,
                allowed_hosts=tuple(alerts.smtp_allowed_hosts),
                subject_template=alerts.email_subject_template,
                body_template=alerts.email_body_template,
                html_template=alerts.email_html_template,
                # #323 layer 3: the test send MUST use the same TLS posture as a real alert, or this
                # diagnostic passes against a relay that live alerts would refuse (or vice versa) — a
                # compensating control resting on a false premise, which is the defect class #323 is
                # about. Same fields, same source, same factory.
                tls_verify=alerts.email_tls_verify,
                tls_ca_file=alerts.email_tls_ca_file,
                trust_anchor_policy=tls_settings.policy() if tls_settings is not None else None,
                # BACKLOG #2193: the login's revocation guard too, on the posture a live alert
                # reads, so this test cannot pass a relay the live sink would refuse.
                posture=getattr(request.app.state, "alert_hop_posture", None),
                revocation_attested=alerts.email_tls_revocation_attested,
                revocation_attested_reason=alerts.email_tls_revocation_attested_reason,
            )
            building = False
            # A fixed synthetic event — carries only a type/severity/connection label + a static detail
            # string; NO message body, NO PHI. The template-value allowlist maps these safely too.
            await transport.send(
                {
                    "type": "test_email",
                    "connection": "alert-configuration-test",
                    "severity": "info",
                    "detail": "MessageFoundry alert email connectivity test",
                }
            )
            success = True
        except Exception as exc:  # noqa: BLE001 — any SMTP/config failure is a test FAILURE, not a 500
            # safe_exc keeps the exception type, redacts PHI and credential shapes in the message and
            # cuts it at 200 characters, adding short notes of what it cut, so the detail can run a
            # little past 200. A banner or host name is not one of those shapes, so most of what the
            # relay or the socket said, up to that cut, can reach the caller, who holds
            # service:configure. A hop refusal from the build gets a
            # longer bound: the build dials nothing, so it is the engine's own text, the operator's
            # host and the remedy. A send's refusal can quote what the relay advertised.
            if building and isinstance(exc, InsecureHopRefused):
                detail = safe_exc(exc, limit=_TEST_SEND_BUILD_REFUSAL_LIMIT)
            else:
                detail = safe_exc(exc)
        duration_ms = (time.perf_counter() - start) * 1000.0
        # Best-effort metadata-only audit (no addresses, no bodies) — mirrors connection_test. Skipped in
        # a no-engine (embedded/test) deployment where there is no store to record into.
        engine = getattr(request.app.state, "engine", None)
        if engine is not None:
            await engine.store.record_audit(
                "alert_test_email",
                actor=identity.username,
                detail=json.dumps({"success": success, "recipient_count": len(recipients)}),
                client=client_ip(request),
            )
        return AlertTestEmailResult(
            configured=True,
            success=success,
            duration_ms=duration_ms,
            recipient_count=len(recipients),
            detail=detail,
        )

    def _notifier_resume(request: Request, event_type: str, connection: str) -> None:
        notifier = getattr(request.app.state, "notifier", None)
        if notifier is not None:
            notifier.resume(event_type, connection)

    def _notifier_forget(request: Request, event_type: str, connection: str) -> None:
        # #81: drop the notifier's suspend + escalation state for a resolved key (see resolve_alert).
        notifier = getattr(request.app.state, "notifier", None)
        if notifier is not None:
            notifier.forget(event_type, connection)

    async def _require_alert_scope(engine: Engine, identity: Identity, alert_id: int) -> None:
        # AC-7 pre-mutation RBAC gate for ack/resolve: a scoped read of the instance must succeed before
        # any state change. get_alert_instance returns None for both an unknown id AND an in-existence-but-
        # out-of-scope id (its connection isn't in the caller's channels), so we 404 either way — refusing
        # the mutation without leaking whether the id exists outside the caller's scope, and (because we
        # raise before any UPDATE or record_audit) writing no state change and no audit row. An unscoped
        # caller (allowed_channels is None) passes through. Already-resolved ids are still surfaced as 404
        # by the mutating store call itself (this read includes any status).
        if identity.allowed_channels is None:
            return
        a = await engine.store.get_alert_instance(alert_id, allowed_channels=_scope(identity))
        if a is None:
            raise HTTPException(404, "alert instance not found")

    async def _alert_instance_echo(
        engine: Engine, identity: Identity, alert_id: int
    ) -> AlertInstanceInfo:
        # Echo the just-mutated instance's new state. RBAC-scoped to the caller's channels (defense in
        # depth on top of the mutation having already succeeded). A resolved instance is no longer in the
        # active list, so the read includes any status.
        a = await engine.store.get_alert_instance(alert_id, allowed_channels=_scope(identity))
        if a is None:  # vanished (e.g. concurrent retention purge of a just-resolved row)
            raise HTTPException(404, "alert instance not found")
        return _alert_instance_info(a, identity)

    @app.get("/dead-letters", response_model=DeadLetterList)
    async def list_dead_letters(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_phi_read(Permission.MESSAGES_READ)),
        channel_id: ConnectionName | None = Query(None),
        destination_name: ConnectionName | None = Query(None),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> DeadLetterList:
        """Dead-lettered deliveries (newest first), optionally scoped to an inbound/outbound."""
        allowed = _scope(
            identity
        )  # per-channel RBAC: restrict to the caller's channels (None = all)
        rows = await engine.store.list_dead(
            channel_id=channel_id,
            destination_name=destination_name,
            limit=limit,
            offset=offset,
            allowed_channels=allowed,
        )
        total = await engine.store.count_dead(
            channel_id=channel_id, destination_name=destination_name, allowed_channels=allowed
        )
        # The two replay fields are defined on DeadLetterList. Both reads carry the list's scope.
        targets = await engine.store.list_replay_targets(
            channel_id=channel_id, destination_name=destination_name, allowed_channels=allowed
        )
        # A filtered set is a subset of the scope, so a non-empty one already answers the flag.
        replayable_in_scope = bool(targets)
        if not replayable_in_scope and (channel_id is not None or destination_name is not None):
            replayable_in_scope = bool(
                await engine.store.list_replay_targets(allowed_channels=allowed)
            )
        dead = [_dead_row(r) for r in rows]
        # Same centralized per-property PHI gate as /messages (WP-9): messages:view_summary unlocks the
        # patient-identifying `summary` and the delivery `last_error` (which can quote field values —
        # review low-8); a caller without it gets them nulled. Exposure audited server-side (M-5).
        # A holder gets both masked, and this list has no reveal of its own: see
        # field_authz.ERROR_TEXT_MASKED_UNTIL_REVEALED (BACKLOG #2436).
        dead = [redact_unauthorized(d, identity) for d in dead]
        exposed, masked = count_exposed(dead), count_masked(dead)
        if exposed or masked:
            await request.app.state.summary_auditor.note(
                engine.store, identity.username, channel_id, exposed, time.time(), masked=masked
            )
        return DeadLetterList(
            total=total,
            limit=limit,
            offset=offset,
            dead_letters=dead,
            replay_targets=[DeadLetterTarget(channel_id=c, destination_name=d) for c, d in targets],
            replayable_in_scope=replayable_in_scope,
        )

    @app.post(
        "/dead-letters/replay", response_model=DeadLetterReplayResult | PendingApprovalResponse
    )
    async def replay_dead_letters(
        req: DeadLetterReplayRequest,
        response: Response,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.MESSAGES_REPLAY)),
        gate: ApprovalGate | None = Depends(_get_gate),
    ) -> DeadLetterReplayResult | PendingApprovalResponse:
        """Re-queue dead-lettered deliveries (optionally scoped). Already-delivered rows are left
        alone; each affected message reverts from ``error`` to ``routed`` and re-drains."""
        # A channel-scoped user must target one of their channels (replay isn't channel-filtered at
        # the engine level, so an unscoped "replay all" would cross channels).
        if not _replay_in_scope(identity, req.channel_id):
            # A replay of every channel names none, so its row names the operation instead (vault
            # BACKLOG #3748 item 7); the helper writes it only on a row with no channel.
            await _audit_channel_denied(
                engine,
                identity,
                req.channel_id,
                client_ip(request),
                operation="dead_letter_replay",
            )
            raise HTTPException(403, "specify a channel within your scope to replay")
        if (
            gate is not None
        ):  # dual-control: hold for a second approver when [approvals] gates replay
            pending = await gate.guard(
                "dead_letter_replay",
                {
                    "channel_id": req.channel_id,
                    "destination_name": req.destination_name,
                    # KNOWN DUPLICATION of the `requester=` keyword below, not a pattern to copy
                    # (BACKLOG #1646): `_replay` only ever sees this mapping, so the requester has
                    # to be routed back through it to attribute the audit row it writes on release.
                    # The config_reload guard already does the same, and connection_purge will need
                    # it for the same parity. The real fix is an execution context on the Executor
                    # signature -- ApprovalGate.approve already holds the requester and hands the
                    # executor only the JSON params -- left as a follow-up because it changes all
                    # three executors and both guard sites, which is a different row's scope. The
                    # DISPLAY name is the right value (every audit actor here is one); the immutable
                    # id stays the refusal's key and is deliberately not duplicated in beside it.
                    "requester": identity.username,
                },
                requester=identity.username,
                requester_user_id=identity.user_id,
                client=client_ip(request),
            )
            if pending is not None:
                return _held_reply(response, pending, "dead_letter_replay")
        requeued = await engine.replay_dead(
            channel_id=req.channel_id,
            destination_name=req.destination_name,
            audit=_dead_letter_replay_audit(
                actor=identity.username,
                channel_id=req.channel_id,
                destination_name=req.destination_name,
                client=client_ip(request),
            ),
        )
        return DeadLetterReplayResult(requeued=requeued)

    # --- dual-control approvals (ASVS 2.3.5) ---------------------------------

    @app.get("/approvals", response_model=ApprovalList)
    async def list_approvals(
        request: Request,
        identity: Identity = Depends(require(Permission.APPROVALS_APPROVE)),
        gate: ApprovalGate | None = Depends(_get_gate),
    ) -> ApprovalList:
        """Open high-value actions: ``pending`` ones awaiting a second approver, then ``interrupted``
        releases awaiting a resolve (BACKLOG #1562). Each row carries its ``status``, and
        ``caller_is_requester`` marks the caller's own requests (BACKLOG #2460). A listing that
        shows ``requester_not_authorized`` writes one ``approval.standing_shown`` row."""
        if gate is None:
            raise HTTPException(503, "approval workflow is not available")
        try:
            pending = await gate.list_pending(caller_user_id=identity.user_id)
            interrupted = await gate.list_interrupted(caller_user_id=identity.user_id)
        except ApprovalError as exc:  # a store read that failed: 503 (BACKLOG #3157 item 1)
            raise HTTPException(exc.status, exc.detail, headers=exc.headers) from exc
        # Two reads, so a release cut off between them can appear in both. The interrupted read is
        # the later one and a row never returns to pending, so that status wins. A row released and
        # settled between the reads still shows as pending; approving it then answers 409.
        cut_off = {a["id"] for a in interrupted}
        rows = [a for a in pending if a["id"] not in cut_off] + interrupted
        # Vault BACKLOG #3747: here and not in a gate, because the console calls this handler
        # directly, past `require`. Every listing writes its own: a held request may have no
        # expiry, so a de-dup key or a throttle would hide months of views.
        shown = [a["id"] for a in rows if a["release_blocked"] == "requester_not_authorized"]
        if shown:
            await gate.record_standing_shown(
                shown, actor=identity.username, client=client_ip(request)
            )
        return ApprovalList(approvals=[PendingApprovalInfo(**a) for a in rows])

    @app.post("/approvals/{approval_id}/approve", response_model=ApprovalDecisionResult)
    async def approve_action(
        approval_id: ResourceId,
        request: Request,
        # Owner ruling 2026-10-13 (#3241 R4): a FRESH step-up, as the resolve below asks. The
        # release runs the held operation, so it asks at least what the request side asked; reject
        # runs nothing and stays paced.
        identity: Identity = Depends(require_step_up(Permission.APPROVALS_APPROVE)),
        gate: ApprovalGate | None = Depends(_get_gate),
    ) -> ApprovalDecisionResult:
        """Release a pending action: re-executes the captured operation and audits both identities. A
        requester can never approve their own request (dual-control, 2.3.5). Needs a fresh step-up
        window (``require_step_up``)."""
        if gate is None:
            raise HTTPException(503, "approval workflow is not available")
        try:
            outcome = await gate.approve(
                approval_id,
                approver=identity.username,
                # BACKLOG #1540: the self-approval refusal keys on the immutable id, not the name.
                approver_user_id=identity.user_id,
                client=client_ip(request),
            )
        except ApprovalError as exc:
            raise HTTPException(exc.status, exc.detail, headers=exc.headers) from exc
        return ApprovalDecisionResult(**outcome)

    @app.post("/approvals/{approval_id}/reject", response_model=ApprovalDecisionResult)
    async def reject_action(
        approval_id: ResourceId,
        request: Request,
        identity: Identity = Depends(require_paced(Permission.APPROVALS_APPROVE)),
        gate: ApprovalGate | None = Depends(_get_gate),
    ) -> ApprovalDecisionResult:
        """Decline a pending action without executing it (audited)."""
        if gate is None:
            raise HTTPException(503, "approval workflow is not available")
        try:
            outcome = await gate.reject(
                approval_id, approver=identity.username, client=client_ip(request)
            )
        except ApprovalError as exc:
            raise HTTPException(exc.status, exc.detail, headers=exc.headers) from exc
        return ApprovalDecisionResult(**outcome)

    @app.post("/approvals/{approval_id}/resolve", response_model=ApprovalResolveResult)
    async def resolve_action(
        approval_id: ResourceId,
        body: ApprovalResolveRequest,
        request: Request,
        # Owner ruling 2026-09-26: any approver, with a FRESH step-up, never the requester. A
        # resolution closes a dual-control record on a person's word alone, so it asks for a
        # re-proof that approve and reject (require_paced) do not.
        identity: Identity = Depends(require_step_up(Permission.APPROVALS_APPROVE)),
        gate: ApprovalGate | None = Depends(_get_gate),
    ) -> ApprovalResolveResult:
        """Record what an ``interrupted`` release did: ``effects_applied`` or ``effects_not_applied``
        (BACKLOG #1562 part B). Audited as ``approval.resolved``, written with the move in one
        transaction (vault BACKLOG #2255); the operation is never re-run. The
        requester cannot resolve their own request, and a row not ``interrupted`` answers 409."""
        if gate is None:
            raise HTTPException(503, "approval workflow is not available")
        try:
            outcome = await gate.resolve_interrupted(
                approval_id,
                outcome=body.outcome,
                resolver=identity.username,
                # The self-resolution refusal keys on the immutable id, like approve (BACKLOG #1540).
                resolver_user_id=identity.user_id,
                client=client_ip(request),
            )
        except ApprovalError as exc:
            raise HTTPException(exc.status, exc.detail) from exc
        return ApprovalResolveResult(**outcome)

    @app.get("/approvals/executing", response_model=ExecutingApprovalList)
    async def list_executing_approvals(
        identity: Identity = Depends(require(Permission.APPROVALS_APPROVE)),
        gate: ApprovalGate | None = Depends(_get_gate),
    ) -> ExecutingApprovalList:
        """Releases still claimed as ``executing``, each with what an interrupt would judge of its
        claim owner now (BACKLOG #1562). A release whose owner never returns stays here until an
        operator interrupts it."""
        if gate is None:
            raise HTTPException(503, "approval workflow is not available")
        try:
            rows = await gate.list_executing()
        except ApprovalError as exc:  # a store read that failed: 503
            raise HTTPException(exc.status, exc.detail) from exc
        return ExecutingApprovalList(approvals=[ExecutingApprovalInfo(**r) for r in rows])

    @app.post("/approvals/{approval_id}/interrupt", response_model=ApprovalInterruptResult)
    async def interrupt_stranded_approval(
        approval_id: ResourceId,
        request: Request,
        body: ApprovalInterruptRequest | None = None,
        # Owner-delegated decision d20261029T205247402-81159c: approvals:approve with a FRESH
        # step-up, as the resolve it leads to asks.
        identity: Identity = Depends(require_step_up(Permission.APPROVALS_APPROVE)),
        gate: ApprovalGate | None = Depends(_get_gate),
    ) -> ApprovalInterruptResult:
        """Move a release stranded in ``executing`` to ``interrupted`` (BACKLOG #1562), so it can
        be resolved. Refused while its owner may be live: this process runs it, or its cluster
        node still heartbeats. An owner with no heartbeat to read needs ``attest_owner_stopped``.
        Audited as ``approval.interrupted`` in the same write; the operation is never run."""
        if gate is None:
            raise HTTPException(503, "approval workflow is not available")
        try:
            outcome = await gate.interrupt_stranded(
                approval_id,
                actor=identity.username,
                # The requester refusal keys on the immutable id, like resolve (BACKLOG #1540).
                actor_user_id=identity.user_id,
                attest_owner_stopped=body is not None and body.attest_owner_stopped,
                client=client_ip(request),
            )
        except ApprovalError as exc:
            raise HTTPException(exc.status, exc.detail) from exc
        return ApprovalInterruptResult(**outcome)

    # --- config promote / reload ---------------------------------------------

    @app.post("/config/reload", response_model=ReloadResult | PendingApprovalResponse)
    async def reload_config(
        req: ReloadRequest,
        response: Response,
        request: Request,
        engine: Engine = Depends(_get_engine),
        user: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_CONFIG_RELOAD, Permission.CONFIG_DEPLOY, proof_in_route=True
            )
        ),
        gate: ApprovalGate | None = Depends(_get_gate),
    ) -> ReloadResult | PendingApprovalResponse:
        """Load the code-first graph and atomically apply it to the running engine (quiesce-and-swap;
        in-flight outbox deliveries keep draining). ``config_dir`` defaults to the server's startup
        --config dir and must resolve within an allowed reload root — the loader executes Python, so
        an arbitrary path is refused (403). A bad/empty config is rejected and the running graph is
        left untouched. Every reload (and dry-run) is audited. Requires ``config:deploy``.

        ``dry_run=true`` is the promote pre-flight: it validates the graph against THIS environment's
        values (a missing ``env()`` value → 422) and reports the would-be graph **without** swapping.

        Dual-control (ADR 0041 D2): WHERE ``config_reload`` is in ``[approvals].operations`` and
        ``[approvals].enabled``, a NON-dry-run reload is **held** (202) for a *distinct* second approver
        — the requester can never release their own — rather than swapping the live graph inline. A
        dry_run is never held (it swaps nothing). Deny-by-default: ungated deployments reload inline.
        An inline reload writes ``config_reload_attempted`` before it swaps anything, and answers 503
        without reloading when the audit log refuses that row (vault BACKLOG #2254).

        A repeat of the caller's own open hold answers its 202 again with no new proof (vault
        BACKLOG #2625), see :func:`_rejoin_without_proof`. Any other request, a ``dry_run``
        included, spends the proof bound to ``config_reload`` first.

        Error responses are intentionally generic (the detail is logged server-side, not returned)
        so a config:deploy holder can't probe the filesystem via reload error text.

        A channel-scoped caller is refused 403, a dry run included (BACKLOG #3189): see
        :func:`_cross_channel_in_scope`. The core refuses it after the spend, as purge does."""
        # The core refuses a target the reload would refuse before its guard (vault BACKLOG #2596).
        # Such a request skips the rejoin, as the purge route's _purge_target_refusal does, so a
        # doomed repeat is never told "held"; the core answers it after the spend, as the inline
        # path does, so the refusal is no cheaper to reach than an inline one. A channel-scoped
        # caller, whom the core refuses first, skips it the same way.
        hold_params: dict[str, Any] | None = None
        hold_refusal: Exception | None = None
        if not req.dry_run and _cross_channel_in_scope(user):
            try:
                hold_params = await _reload_hold_params(engine, gate, req.config_dir, user.username)
            except Exception as exc:  # noqa: BLE001 - a reload's faults are audited too (#3157)
                hold_refusal = exc  # audited and answered by the core, after the spend
            else:
                held = await _rejoin_without_proof(
                    request, gate, "config_reload", hold_params, user
                )
                if held is not None:
                    return _held_reply(response, held, "config_reload")
        await spend_step_up_action(request, STEP_UP_ACTION_CONFIG_RELOAD)
        return await _reload_config_core(
            req,
            response,
            engine=engine,
            user=user,
            gate=gate,
            request=request,
            hold_params=hold_params,
            hold_refusal=hold_refusal,
        )

    async def _reload_config_core(
        req: ReloadRequest,
        response: Response,
        *,
        engine: Engine,
        user: Identity,
        gate: ApprovalGate | None,
        request: Request,
        hold_params: dict[str, Any] | None = None,
        hold_refusal: Exception | None = None,
    ) -> ReloadResult | PendingApprovalResponse:
        """:func:`reload_config` past its step-up. The console calls this through the seam, behind
        its own action-bound gate, which has already spent the proof. ``hold_params`` are the ones
        the route's rejoin captured, so a first request takes the directory's digest once, and
        ``hold_refusal`` is the refusal taking them met instead. The console passes neither, and
        the params are captured here."""
        # BACKLOG #3189: here rather than in the route, so the console's path is refused too. The
        # refusal names no channel, so its audit row carries none, and names the operation instead
        # (vault BACKLOG #3748 item 7).
        refusal = _reload_refusal(user)
        if refusal is not None:
            await _audit_channel_denied(
                engine,
                user,
                None,
                client_ip(request),
                operation="config_reload_check" if req.dry_run else "config_reload",
            )
            raise HTTPException(403, refusal)
        # Hold a real (non-dry-run) reload for a second approver when dual-control gates it. A dry_run
        # is a read-only pre-flight (no swap), so it is never held. The guard runs AFTER the caller's
        # own step-up + config:deploy check (in reload_config, or the console's own gate) — the second
        # approver is an additional control, not a replacement. On hold, 202 + the pending id; the
        # captured config_dir is replayed on release.
        if gate is not None and not req.dry_run:
            # A hold its release could only refuse is not filed (vault BACKLOG #2596). Its row is
            # written inside an outliving operation, as every refusal past this point is, so a
            # request deadline cannot cut it short.
            if hold_refusal is not None:
                return await outliving.run(
                    _answer_refused_reload(engine, hold_refusal, req, request, user),
                    "refused config reload",
                )
            if hold_params is None:
                try:
                    hold_params = await _reload_hold_params(
                        engine, gate, req.config_dir, user.username
                    )
                except Exception as exc:  # noqa: BLE001 - a reload's faults are audited too (#3157)
                    return await outliving.run(
                        _answer_refused_reload(engine, exc, req, request, user),
                        "refused config reload",
                    )
            pending = await gate.guard(
                "config_reload",
                hold_params,
                requester=user.username,
                requester_user_id=user.user_id,
                client=client_ip(request),
            )
            if pending is not None:
                return _held_reply(response, pending, "config_reload")
        # #285 (ASVS 6.7.1): the engine re-verifies the settings trust anchors first on every real
        # reload, so a swapped or newly exposed anchor refuses the deploy (422, audited as
        # reason="trust_anchor" below). It moved there from this route in BACKLOG #2034, so a held,
        # convergence or DR reload runs it too.
        #
        # The reload and its audit rows run as one operation that outlives this request: a request
        # deadline ends the response, never the swap, so the reload finishes or rolls back and
        # writes its own row either way (vault BACKLOG #2753). Every exit of
        # _reload_config_apply, refusals included, is inside that operation.
        return await outliving.run(
            _reload_config_apply(req, request, engine, user), "config reload"
        )

    async def _reload_config_apply(
        req: ReloadRequest, request: Request, engine: Engine, user: Identity
    ) -> ReloadResult:
        """The body of :func:`reload_config` past its dual-control hold, run by ``outliving``."""
        if not req.dry_run:
            # vault BACKLOG #2254: only an ungated reload gets here, with no approval row first.
            # Ahead of the try, so its own 503 is not taken for a reload fault (BACKLOG #3157).
            await _audit_reload_attempt(
                engine,
                actor=user.username,
                requested=req.config_dir,
                client=client_ip(request),
                alert_sink=alert_sink_for(request.app.state),
            )
        try:
            # propagate=True on the real apply so an operator reload on one node bumps the cluster-wide
            # config version and every other node converges (Track B Step 6); a dry_run never propagates
            # (it doesn't apply anything) and single-node ignores it (is_clustered() False).
            # reload_detail, not reload: the graph swap can succeed while a follow-on step (the
            # provenance fingerprint, the reference-set reconcile, the cluster version bump) fails,
            # and reload() projects that away to a Registry. Reporting it is the whole point of
            # BACKLOG #1111 -- without this the route answers a degraded apply as clean success.
            if req.dry_run:
                outcome = await engine.reload_detail(req.config_dir, dry_run=True, propagate=False)
                failures = outcome.failed_steps
            else:
                outcome, failures = await _reload_and_record(
                    engine, req.config_dir, actor=user.username, client=client_ip(request)
                )
        except Exception as exc:  # noqa: BLE001 - a reload's faults are audited too (#3157)
            await _answer_refused_reload(engine, exc, req, request, user)
        # Bind "what loaded" to a reviewable content digest (ADR 0041 D1): the prior detail recorded
        # only counts, so two reloads of the same dir with different on-disk code were
        # indistinguishable. Computed off the event loop (it reads files) and best-effort — a
        # fingerprint failure must never block the audit of a successful reload. The non-dry-run path
        # wrote its row in _reload_and_record, which the dual-control executor shares, so a
        # held-then-approved reload records the identical row and reports a failed one the same way.
        if req.dry_run:
            # The directory this dry run checked comes from the outcome, never from
            # engine.last_reload_dir: a dry run does not move that field (vault BACKLOG #2598).
            # The same best-effort rule as the start and an applied reload: degrade, never fail.
            fingerprint, _reason = await engine.fingerprint_bundle(outcome.directory)
            await engine.store.record_audit(
                "config_reload_check",
                actor=user.username,
                detail=json.dumps(
                    {
                        "dir": str(outcome.directory),
                        "inbound": len(outcome.registry.inbound),
                        "outbound": len(outcome.registry.outbound),
                        "dry_run": True,
                        **(fingerprint or {}),
                    }
                ),
                client=client_ip(request),
            )
        return _reload_result(engine, outcome, failures, dry_run=req.dry_run)

    # --- messages ------------------------------------------------------------

    @app.get("/messages", response_model=MessageList)
    async def list_messages(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_phi_read(Permission.MESSAGES_READ)),
        channel_id: ConnectionName | None = Query(None),
        status: StatusFilter | None = Query(None),
        message_type: MessageTypeFilter | None = Query(None),
        control_id: ControlIdFilter | None = Query(None),
        received_from: EpochSeconds | None = Query(None),
        received_to: EpochSeconds | None = Query(None),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> MessageList:
        filters = dict(  # noqa: C408
            channel_id=channel_id,
            status=status,
            message_type=message_type,
            control_id=control_id,
        )
        allowed = _scope(identity)  # per-channel RBAC: only the caller's channels (None = all)
        rows = await engine.store.list_messages(
            limit=limit,
            offset=offset,
            allowed_channels=allowed,
            received_from=received_from,
            received_to=received_to,
            **filters,
        )
        total = await engine.store.count_messages(
            allowed_channels=allowed,
            received_from=received_from,
            received_to=received_to,
            **filters,
        )
        messages = [_summary(r) for r in rows]
        # Per-property PHI gate, centralized in api/field_authz (WP-9, ASVS 8.2.3): a caller without
        # messages:view_summary gets `summary` AND `error` (handler exception text can quote field
        # values — review low-8) nulled. A holder gets both masked here, with no reveal on the list:
        # the summary and the error text are each lifted only by an explicit act on the single-message
        # open (BACKLOG #2346, #2436).
        messages = [redact_unauthorized(m, identity) for m in messages]
        # Every patient-identifying value actually returned is audited SERVER-SIDE (coalesced per
        # actor/hour) — never gated on a client flag, so a scripted bulk fetch can't harvest the
        # patient census unaudited (review M-5). Counted post-redaction = exactly what's returned.
        exposed, masked = count_exposed(messages), count_masked(messages)
        if exposed or masked:
            await request.app.state.summary_auditor.note(
                engine.store, identity.username, channel_id, exposed, time.time(), masked=masked
            )
        return MessageList(total=total, limit=limit, offset=offset, messages=messages)

    async def search_messages(
        request: Request,
        *,
        engine: Engine,
        identity: Identity,
        content: str | None = None,
        field_path: str | None = None,
        field_value: str | None = None,
        target: str = "both",
        channel_id: str | None = None,
        status: str | None = None,
        message_type: str | None = None,
        control_id: str | None = None,
        limit: int = 50,
        scan_limit: int = DEFAULT_CONTENT_SCAN_LIMIT,
    ) -> MessageSearchResults:
        """Search messages by what is *in* them — an HL7 field path (``PID-3``) or a raw/summary
        substring (ADR 0046 #51). Because the store is encrypted at rest, this scans-and-decrypts: it
        pre-filters on the indexed metadata, then decrypts + matches each candidate body in memory off
        the event loop, bounded by ``scan_limit`` decrypts and ``limit`` matches (truncate-and-tell). It
        sits behind step-up (a bulk-PHI read), inherits the ``view_summary`` redaction, and writes a
        dedicated ``message_search`` audit row that never records an MRN-shaped needle.

        This is the shared implementation behind BOTH request shapes (BACKLOG #1184): the GET below,
        which takes only the non-PHI criteria, and the POST, which is the only way to send ``content``
        or ``field_value``. It is also what the mounted console calls in-process, so its parameters are
        plain keywords rather than FastAPI ``Query`` declarations."""
        # #200 residual (ADR 0092): search is a bulk-PHI read behind require_step_up, NOT require_phi_read,
        # so it doesn't inherit the folded data-path guard — apply it explicitly before any decrypt.
        enforce_phi_read_hop(request)
        # Charged here rather than in a Depends because require_step_up's own pacing is NON-GET only:
        # the GET below would otherwise select bodies in bulk unpaced. The POST does pay that
        # admin-write bucket as well, which is the stricter direction. Since BACKLOG #287 that bucket is
        # 12 writes per 15 s, so a POST search also spends the budget a stop or restart draws on;
        # SECURITY.md says so. This charge is the per-actor PHI-READ budget, a different bucket, and
        # both shapes must draw on it.
        enforce_phi_read_pacing(request, identity)
        try:
            spec = make_spec(
                content=content,
                field_path=field_path,
                field_value=field_value,
                target=target,
                scan_limit=scan_limit,
            )
        except ContentSearchError as exc:
            raise HTTPException(400, str(exc)) from exc
        allowed = _scope(identity)  # per-channel RBAC: only the caller's channels (None = all)
        result = await engine.store.search_messages(
            spec,
            channel_id=channel_id,
            status=status,
            message_type=message_type,
            control_id=control_id,
            limit=limit,
            allowed_channels=allowed,
        )
        messages = [_summary(r) for r in result.rows]
        # Same per-property PHI redaction as /messages: a caller without view_summary gets summary/error
        # nulled. The result rows are metadata-only (no body), so the exposure equals the metadata list.
        messages = [redact_unauthorized(m, identity) for m in messages]
        # A dedicated, tamper-evident message_search audit row — the actor + metadata filters + the
        # needle's SHAPE (never its value; an MRN needle is PHI, ADR 0046 §4/AC-6) + how much it touched.
        await engine.store.record_audit(
            "message_search",
            actor=identity.username,
            channel_id=channel_id,
            detail=json.dumps(
                _search_audit_detail(
                    spec,
                    result,
                    filters=dict(  # noqa: C408
                        channel_id=channel_id,
                        status=status,
                        message_type=message_type,
                        control_id=control_id,
                    ),
                )
            ),
            client=client_ip(request),
        )
        # The summary exposure (matched rows actually carrying a summary) is ALSO coalesced into the
        # standard summary_access audit, mirroring /messages — so a search-then-harvest can't dodge it.
        exposed, masked = count_exposed(messages), count_masked(messages)
        if exposed or masked:
            await request.app.state.summary_auditor.note(
                engine.store, identity.username, channel_id, exposed, time.time(), masked=masked
            )
        return MessageSearchResults(
            messages=messages,
            scanned=result.scanned,
            matched=result.matched,
            truncated=result.truncated,
            limit=limit,
            scan_limit=spec.scan_limit,
        )

    # Step-up (NOT just require_phi_read) on both shapes: content search decrypts bodies the caller
    # never explicitly "opened" — a bulk-PHI operation, like replay (ADR 0046 D1 §4). It therefore
    # demands a fresh re-verification + the second factor on top of the MESSAGES_READ permission.
    @app.get("/messages/search", response_model=MessageSearchResults)
    async def search_messages_get(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.MESSAGES_READ)),
        field_path: str | None = Query(None, max_length=32),
        target: str = Query("both", pattern="^(raw|summary|both)$"),
        channel_id: ConnectionName | None = Query(None),
        status: StatusFilter | None = Query(None),
        message_type: MessageTypeFilter | None = Query(None),
        control_id: ControlIdFilter | None = Query(None),
        limit: int = Query(50, ge=1, le=500),
        scan_limit: int = Query(DEFAULT_CONTENT_SCAN_LIMIT, ge=1, le=MAX_CONTENT_SCAN_LIMIT),
    ) -> MessageSearchResults:
        """Search on a field PATH and the metadata filters — the criteria that are safe on a URL.

        ``content`` and ``field_value`` are deliberately absent (BACKLOG #1184, ASVS 14.2.1): they hold
        whatever an operator typed to find a patient, and a query string is copied into the engine's
        access log, the reverse proxy's log and browser history, none of which the log redactor reaches.
        Send those to ``POST /messages/search`` instead. ``field_path`` stays because it is a structural
        locator rather than a value — the same reason ``_search_audit_detail`` records it verbatim."""
        return await search_messages(
            request,
            engine=engine,
            identity=identity,
            field_path=field_path,
            target=target,
            channel_id=channel_id,
            status=status,
            message_type=message_type,
            control_id=control_id,
            limit=limit,
            scan_limit=scan_limit,
        )

    @app.post("/messages/search", response_model=MessageSearchResults)
    async def search_messages_post(
        request: Request,
        criteria: MessageSearchRequest,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.MESSAGES_READ)),
    ) -> MessageSearchResults:
        """The needle-bearing shape of the search above (BACKLOG #1184): identical selection, identical
        gate, identical audit — the criteria simply arrive in the request BODY, which no access log,
        proxy log or browser history records. A POST here creates nothing; it is a search."""
        return await search_messages(
            request,
            engine=engine,
            identity=identity,
            content=criteria.content,
            field_path=criteria.field_path,
            field_value=criteria.field_value,
            target=criteria.target,
            channel_id=criteria.channel_id,
            status=criteria.status,
            message_type=criteria.message_type,
            control_id=criteria.control_id,
            limit=criteria.limit,
            scan_limit=_scan_limit_or_default(criteria.scan_limit),
        )

    async def export_messages(
        request: Request,
        *,
        engine: Engine,
        identity: Identity,
        ids: list[str],
        channel_id: str | None = None,
        status: str | None = None,
        message_type: str | None = None,
        control_id: str | None = None,
        limit: int = 1000,
        spec: SearchSpec | None = None,
    ) -> StreamingResponse:
        """Stream a batch of message bodies to a downloadable NDJSON file (#124, ADR 0131) — the
        Corepoint-parity bulk export a one-at-a-time ``/messages/{id}/raw`` fetch can't provide.

        Selection is either an explicit ``ids`` set (the UI's *save-selected*) or the **basic**
        ``/messages/search`` filters (the UI's *save-all* — reusing ``search_messages`` for the id set);
        it then LOOPS ``get_message`` per id (no bulk store iterator — no store schema change). The
        caller is re-resolved before each row. Once its standing fails, or its channel scope differs
        from the one it started with, wider or narrower, the stream records
        ``messages_export.stopped`` and raises :class:`ExportStopped` (BACKLOG #1154, #3381), which
        reaches the client as a failed download (BACKLOG #3907); see that class. Each streamed body
        is re-checked against that row's per-channel scope, which is therefore the starting one
        (load-bearing for the attacker-suppliable ``ids`` path); an out-of-scope id is skipped + audited
        (``auth.channel_denied``).
        The whole export is recorded as ONE ``messages_export`` audit row **before streaming** — actor +
        selection mode + basic filters + needle SHAPE (never the value) + the count of selected bodies — so
        a scripted save-all cannot pull a body that was not first counted in a durable audit row. The
        PHI-safe destination is the operator's responsibility.

        This is the shared implementation behind both request shapes (BACKLOG #1184): the GET below,
        which takes ids and the URL-safe criteria, and the POST, which is the only way to select by
        ``content`` or ``field_value``. Each route checks its criteria with :func:`_export_spec` and
        spends the export proof before it calls this (owner ruling 2026-10-13, #3241 R2), so a
        search selection arrives as ``spec`` and a malformed one cost no proof."""
        # #200 (ADR 0092): the data-path hop guard runs in each export route, before its spend
        # (owner ruling 2026-10-13, #3241 R2), so it has run before any body is decrypted here.
        # Charged BEFORE selection, and after the spend, so a refused proof is charged nothing.
        # Step-up pacing is NON-GET only, so without this a single actor can stream far more bodies
        # per minute through the export GET than the per-actor budget allows through
        # /messages/{id}/raw. Admission-time so a refused call does no store work. The POST shape
        # draws on this same PHI-read bucket (its admin-write charge is a different, stricter one).
        enforce_phi_read_pacing(request, identity)
        allowed = _scope(identity)  # per-channel RBAC (None = all)
        if ids:
            selected = ids[:limit]
            selection: dict[str, object] = {"mode": "ids", "requested": len(ids)}
        else:
            if spec is None:
                raise HTTPException(400, "an export by search needs its checked criteria")
            result = await engine.store.search_messages(
                spec,
                channel_id=channel_id,
                status=status,
                message_type=message_type,
                control_id=control_id,
                limit=limit,
                allowed_channels=allowed,
            )
            selected = [str(r["id"]) for r in result.rows]
            selection = {
                "mode": "search",
                **_search_audit_detail(
                    spec,
                    result,
                    filters=dict(  # noqa: C408
                        channel_id=channel_id,
                        status=status,
                        message_type=message_type,
                        control_id=control_id,
                    ),
                ),
            }
        # The dedicated tamper-evident audit, written BEFORE any body streams (mirroring /audit/export):
        # it counts EVERY selected body, so a scripted save-all can't harvest unaudited (ADR 0131 §4).
        await engine.store.record_audit(
            "messages_export",
            actor=identity.username,
            channel_id=channel_id,
            detail=json.dumps({"selected": len(selected), **selection}),
            client=client_ip(request),
        )

        # Read once, here, because the gate already refused a repeated header: the stream re-resolves
        # the caller from this token before every row (BACKLOG #1154).
        auth = get_auth(request)
        token = bearer_token(request) if auth is not None else None
        touch_every = auth.session_idle_seconds / 4 if auth is not None else 0.0

        async def _iter_ndjson() -> AsyncIterator[bytes]:
            streamed = 0
            # -inf, so the first row touches. It cannot rescue a selection that ran longer than the
            # whole idle window: the re-check finds that session idle before it would touch it.
            last_touch = float("-inf")
            for mid in selected:
                # Re-resolve the caller before EVERY row (BACKLOG #1154, ASVS 8.3.2). The gate
                # resolved it once, and an export can run to 100,000 bodies, so a session revoked or
                # a permission withdrawn mid-export would otherwise not reach it. Not the step-up:
                # that proved the person when the export started. A flowing download is the
                # caller's own act, so it moves the idle clock at most every quarter of the idle
                # window. One stall of the client or of the store can still idle the session: the
                # touch runs only at a row's top, so a stall of about three quarters of the window
                # is enough, and the next row's re-check then ends both.
                touch = time.monotonic() - last_touch >= touch_every
                if touch:
                    last_touch = time.monotonic()
                current = (
                    identity
                    if auth is None
                    else await recheck_standing(
                        auth,
                        token,
                        Permission.MESSAGES_EXPORT,
                        Permission.MESSAGES_VIEW_RAW,
                        activity=touch,
                    )
                )
                # A changed channel scope stops the export too, in either direction (BACKLOG
                # #3381). This catches a change that reached the session without a revoke: a direct
                # store write, or a row checked after an engine path wrote a scope or a role set but
                # before its revoke landed (docs/SECURITY.md names the paths). A narrowing stops rather than
                # skipping and auditing every later out-of-scope row, which would trip the
                # access-denied burst signal against an operator who did nothing. A widening stops
                # rather than streaming rows from a scope the caller did not hold when it proved
                # the export, which no audit row would name.
                reason: str | None = None
                if current is None or current.allowed_channels != identity.allowed_channels:
                    reason = "standing_changed" if current is None else "scope_changed"
                else:
                    # Per-row channel scope on EVERY streamed body (load-bearing for the ids path);
                    # an out-of-scope id is skipped + audited, never exposed (ADR 0131 §3, mirrors
                    # get_message). Read with THIS row's identity, whose scope the check above held
                    # to the starting one, so a row streams only on the scope the export was proved
                    # and audited for. A row the store's keys cannot open stops the export, as a
                    # recorded stop, rather than leaving a gap nothing names (BACKLOG #5969).
                    try:
                        row = await read_scoped_message(engine, current, mid, request)
                    except MessageKeyServiceUnavailableError:
                        reason = "key_service_unavailable"
                    except MessageCellsRefusedError:
                        reason = "cipher_refused"
                    except CipherError as exc:
                        # Not the row's cells: another step of the read raised it, at least the
                        # auth.channel_denied audit write under a Transit audit MAC (BACKLOG
                        # #5970). That audit row is lost, so it is named here; the class only.
                        _log.warning(
                            "message export could not write the audit row of a refused read (%s);"
                            " that row is lost",
                            type(exc).__name__,
                        )
                        reason = "audit_write_failed"
                if reason is not None:
                    # Counts only, never an id or a body.
                    _log.warning(
                        "message export stopped after %d of %d rows: %s",
                        streamed,
                        len(selected),
                        reason,
                    )
                    await engine.store.record_audit(
                        "messages_export.stopped",
                        actor=identity.username,
                        channel_id=channel_id,
                        detail=json.dumps(
                            {"selected": len(selected), "streamed": streamed, "reason": reason}
                        ),
                        client=client_ip(request),
                    )
                    raise ExportStopped(f"export stopped after {streamed} of {len(selected)} rows")
                if row is None:
                    continue
                streamed += 1
                yield _export_ndjson_line(row)

        return StreamingResponse(
            _iter_ndjson(),
            media_type="application/x-ndjson",
            headers={"Content-Disposition": 'attachment; filename="messages-export.ndjson"'},
        )

    def _export_spec(
        ids: list[str],
        *,
        content: str | None = None,
        field_path: str | None = None,
        field_value: str | None = None,
        target: str = "both",
        scan_limit: int = DEFAULT_CONTENT_SCAN_LIMIT,
    ) -> SearchSpec | None:
        """The export's own input check, run BEFORE its proof is spent (owner ruling 2026-10-13,
        #3241 R2): ``None`` for an export by ``ids``, else the checked search spec. A malformed
        criterion answers 400 and costs the caller no proof. Pure: it reads nothing and writes
        nothing."""
        if ids:
            return None
        try:
            return make_spec(
                content=content,
                field_path=field_path,
                field_value=field_value,
                target=target,
                scan_limit=scan_limit,
            )
        except ContentSearchError as exc:
            raise HTTPException(400, str(exc)) from exc

    # LARGEST PHI surface in the cluster (bulk raw bodies → a file), on both shapes: the strongest
    # interactive gate — a fresh step-up + second factor over BOTH messages:view_raw AND a dedicated
    # messages:export capability (ADR 0131 §2). Bulk egress is a distinct privilege from opening one
    # message.
    @app.get("/messages/export")
    async def export_messages_get(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_MESSAGE_EXPORT,
                Permission.MESSAGES_EXPORT,
                Permission.MESSAGES_VIEW_RAW,
                proof_in_route=True,
            )
        ),
        ids: list[ResourceId] = Query(default=[], max_length=MAX_EXPORT_IDS),  # noqa: B006 — FastAPI repeated ?ids=
        field_path: str | None = Query(None, max_length=32),
        target: str = Query("both", pattern="^(raw|summary|both)$"),
        channel_id: ConnectionName | None = Query(None),
        status: StatusFilter | None = Query(None),
        message_type: MessageTypeFilter | None = Query(None),
        control_id: ControlIdFilter | None = Query(None),
        limit: int = Query(1000, ge=1, le=100_000),
        scan_limit: int = Query(DEFAULT_CONTENT_SCAN_LIMIT, ge=1, le=MAX_CONTENT_SCAN_LIMIT),
    ) -> StreamingResponse:
        """Export by explicit ``ids`` or by the URL-safe search criteria (BACKLOG #1184, ASVS 14.2.1).

        ``content`` and ``field_value`` are gone from here for the reason the search route states: an
        operator-typed needle is PHI-shaped and a query string is logged in three places the redactor
        cannot reach. Send a needle-bearing save-all to ``POST /messages/export``. Message ids stay —
        they are engine-minted opaque identifiers, not patient data."""
        enforce_phi_read_hop(request)
        spec = _export_spec(ids, field_path=field_path, target=target, scan_limit=scan_limit)
        await spend_step_up_action(request, STEP_UP_ACTION_MESSAGE_EXPORT)
        return await export_messages(
            request,
            engine=engine,
            identity=identity,
            ids=ids,
            channel_id=channel_id,
            status=status,
            message_type=message_type,
            control_id=control_id,
            limit=limit,
            spec=spec,
        )

    @app.post("/messages/export")
    async def export_messages_post(
        request: Request,
        criteria: MessageExportRequest,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_MESSAGE_EXPORT,
                Permission.MESSAGES_EXPORT,
                Permission.MESSAGES_VIEW_RAW,
                proof_in_route=True,
            )
        ),
    ) -> StreamingResponse:
        """The needle-bearing shape of the export above (BACKLOG #1184): same gate, same per-row channel
        re-check, same pre-stream audit — the selection criteria arrive in the request BODY."""
        enforce_phi_read_hop(request)
        spec = _export_spec(
            criteria.ids,
            content=criteria.content,
            field_path=criteria.field_path,
            field_value=criteria.field_value,
            target=criteria.target,
            scan_limit=_scan_limit_or_default(criteria.scan_limit),
        )
        await spend_step_up_action(request, STEP_UP_ACTION_MESSAGE_EXPORT)
        return await export_messages(
            request,
            engine=engine,
            identity=identity,
            ids=criteria.ids,
            channel_id=criteria.channel_id,
            status=criteria.status,
            message_type=criteria.message_type,
            control_id=criteria.control_id,
            limit=criteria.limit,
            spec=spec,
        )

    @app.get("/messages/{message_id}", response_model=MessageDetail)
    async def get_message(
        message_id: ResourceId,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_phi_read(Permission.MESSAGES_VIEW_RAW)),
        # Annotated rather than ``= Query(False)``, for the reason get_message_body gives: this is a
        # CoreHandlers seam function too, and an in-process caller that leaves it out must get False.
        reveal_summary: Annotated[bool, Query()] = False,
        reveal_errors: Annotated[bool, Query()] = False,
    ) -> MessageDetail:
        """Open one message: metadata, deliveries, events and attachments, and never its body.

        ``reveal_summary`` is the explicit act that lifts the display mask on ``summary`` and
        ``metadata`` for this one response (BACKLOG #2346, ASVS 14.2.6). Left out, those two come
        back masked exactly as the list surfaces return them, so an open with no act aimed at the
        summary (a dead-letter link, a replay redirect, a direct URL) does not unmask them.

        ``reveal_errors`` is a second, separate act (BACKLOG #2436, owner ruling R12). It lifts the
        whole-value mask on the error-tier text: the message's ``error``, each delivery's
        ``last_error`` and each event's ``detail``. Left out, those come back as a fixed mask. Both
        flags only lift a mask; a caller without ``messages:view_summary`` still gets nulls."""
        # 404 (not 403) when the message is outside the caller's channel scope — don't reveal that a
        # message exists in another tenant's channel (per-channel RBAC).
        row = await get_scoped_message(engine, identity, message_id, request)
        # Opening a message is PHI access even without its body: status, errors, deliveries and events
        # can carry identifiers, and a revealed summary does. record_view writes the `viewed` event
        # for the per-message timeline FIRST, so the events this open returns include it. The
        # audit row follows redaction below, because it records what the response revealed. The
        # BODY is not here: it has its own fetch and its own audit action, get_message_body (#2345).
        await engine.store.record_view(message_id, actor=identity.username)
        outbox_rows = await engine.store.outbox_for(message_id)
        event_rows = await engine.store.events_for(message_id)
        # Metadata-only list of the very-large documents detached from this message (#149, ADR 0105
        # Phase 3b) — id/content_type/total_bytes, never the bytes. It tells the operator a detached
        # document exists + how to pull it (the audited /attachments/{id} download). Empty for a normal
        # (non-streaming) message.
        attachment_rows = await engine.store.attachments_for(message_id)
        detail = MessageDetail(
            **_summary(row).model_dump(),
            outbox=[
                OutboxInfo(
                    id=o["id"],
                    destination_name=o["destination_name"],
                    status=o["status"],
                    attempts=o["attempts"],
                    next_attempt_at=o["next_attempt_at"],
                    last_error=o["last_error"],
                )
                for o in outbox_rows
            ],
            events=[
                EventInfo(
                    ts=e["ts"],
                    event=e["event"],
                    destination=e["destination"],
                    detail=e["detail"],
                )
                for e in event_rows
            ],
            attachments=[
                AttachmentInfo(
                    id=a["attachment_id"],
                    content_type=a["content_type"],
                    total_bytes=a["total_bytes"],
                )
                for a in attachment_rows
            ],
        )
        # Per-property PHI gate (#120): the patient `summary`, the exception `error`, every delivery
        # `last_error`, and every event `detail` gate on messages:view_summary. Redaction keys on the
        # EXACT type (no MRO walk), so the MessageDetail wrapper and each nested OutboxInfo/EventInfo are
        # redacted individually. The raw body is not on this response (#2345). Exposure is audited
        # server-side, mirroring the list endpoints (count after redaction = what's actually returned).
        # OPENING ONE MESSAGE IS NOT THE REVEAL ACT under the strict reading of ASVS 14.2.6 ("unless
        # the user specifically views it"), which BACKLOG #1187 adopts. So an open masks the summary
        # and metadata exactly as the list does, and only ``reveal_summary`` lifts the mask, for THIS
        # response (BACKLOG #2346). The caller sets it on an act aimed at the summary: the web console
        # declares it per route, and a bare open (a dead-letter link, a replay redirect, a direct URL)
        # leaves it off; ``reveal_errors`` is the same for the error text (BACKLOG #2436). The raw
        # body is get_message_body's, a separate act with its own audit row. Each unmask is a call
        # argument with nowhere to live between calls, so it cannot become a session-wide toggle by
        # accident. Each model's set is built once, here, and read by both the redaction and the
        # audit below, so the two cannot disagree about what was revealed.
        reveal = {
            cls: revealable(cls, summary=reveal_summary, error_text=reveal_errors)
            for cls in (MessageDetail, OutboxInfo, EventInfo)
        }
        outbox = [
            redact_unauthorized(o, identity, revealed=reveal[OutboxInfo]) for o in detail.outbox
        ]
        events = [
            redact_unauthorized(e, identity, revealed=reveal[EventInfo]) for e in detail.events
        ]
        detail = redact_unauthorized(detail, identity, revealed=reveal[MessageDetail]).model_copy(
            update={"outbox": outbox, "events": events}
        )
        # record_audit puts the open in the tamper-evident, GET /audit-visible compliance chain
        # (docs/PHI.md §6 names message_view as audited — review M-3), still before returning.
        # ``revealed`` names the masked-until-revealed properties this response carries complete,
        # read from the redacted models rather than from the request: a caller without view_summary
        # got nulls, and an empty value had nothing to unmask, so neither is recorded as a
        # disclosure it never received (BACKLOG #2346). A nested row's property is recorded under
        # its list's name, `outbox.last_error` or `events.detail` (BACKLOG #2436).
        # A `viewed` event's detail is the viewer's username, which record_view above writes on
        # EVERY open, so counting it would name `events.detail` on every error reveal whatever the
        # message holds. Only an event of another kind can make that entry true (BACKLOG #2440).
        # This narrows the audit record only; the redaction above still masks and lifts every row.
        disclosing_events = [e for e in events if e.event != VIEWED_EVENT]
        revealed = sorted(
            f"{prefix}{p}"
            for prefix, cls, shown in (
                ("", MessageDetail, [detail]),
                ("outbox.", OutboxInfo, outbox),
                ("events.", EventInfo, disclosing_events),
            )
            for p in reveal[cls]
            if any(getattr(m, p) for m in shown)
        )
        await engine.store.record_audit(
            "message_view",
            actor=identity.username,
            channel_id=row["channel_id"],
            detail=json.dumps({"message_id": message_id, "revealed": revealed}),
            client=client_ip(request),
        )
        rows = [detail, *outbox, *events]
        exposed, masked = count_exposed(rows), count_masked(rows)
        if exposed or masked:
            await request.app.state.summary_auditor.note(
                engine.store,
                identity.username,
                row["channel_id"],
                exposed,
                time.time(),
                masked=masked,
            )
        return detail

    @app.get("/messages/{message_id}/raw", response_model=MessageBody)
    async def get_message_body(
        message_id: ResourceId,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_phi_read(Permission.MESSAGES_VIEW_RAW)),
        # Annotated rather than ``= Query("api")``: this is also a CoreHandlers seam function, and an
        # in-process caller that leaves ``surface`` out must get the string, not a Query object.
        surface: Annotated[BodySurface, Query()] = "api",
    ) -> MessageBody:
        """One message's raw body, as its own audited act (BACKLOG #2345, ASVS 14.2.6).

        Split from :func:`get_message` so that opening a message and reading its body are two acts
        with two audit rows: ``message_view`` for the open, ``message_body_view`` for this. The same
        ``MESSAGES_VIEW_RAW`` gate and per-channel 404 guard as the open, because the body is the
        datum that permission has always governed.

        The audit row's ``surface`` says which client asked, from the closed
        :data:`AuditedBodySurface` set. It is an audit discriminator, never an authorization input,
        so a caller that lies about it reads nothing it could not read by telling the truth. An HTTP
        caller declares ``harness``, ``apiclient`` or ``api``. The engine records ``console`` itself
        when the matched route is a ``/ui`` route, which only the web console's in-process call can
        produce; ``console`` is not a value the query parameter accepts."""
        recorded: AuditedBodySurface = (
            "console" if (_matched_route_path(request) or "").startswith("/ui/") else surface
        )
        # 404 (not 403) outside the caller's channel scope, mirroring get_message.
        row = await get_scoped_message(engine, identity, message_id, request)
        # Audit BEFORE the body leaves: record_view for the per-message timeline, and a dedicated
        # action in the tamper-evident chain so a body read never collapses into a message_view row.
        await engine.store.record_view(message_id, actor=identity.username)
        await engine.store.record_audit(
            "message_body_view",
            actor=identity.username,
            channel_id=row["channel_id"],
            detail=json.dumps({"message_id": message_id, "surface": recorded}),
            client=client_ip(request),
        )
        return MessageBody(message_id=message_id, raw=row["raw"])

    # SVG sanitizing runs on the default thread pool, which the pipeline's router and transform
    # workers share; two slots bound how many pool threads concurrent downloads can hold.
    svg_sanitize_slots = asyncio.Semaphore(2)

    @app.get("/messages/{message_id}/attachments/{attachment_id}")
    async def download_attachment(
        message_id: ResourceId,
        attachment_id: DigestId,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_phi_read(Permission.MESSAGES_VIEW_RAW)),
    ) -> Response:
        """Download the reconstructed bytes of a very-large document detached from ``message_id`` (#149,
        ADR 0105 Phase 3b). A detached document is the **same PHI** as the raw body, so this rides the
        SAME ``MESSAGES_VIEW_RAW`` gate + per-channel scope guard as :func:`get_message` (no separate
        permission, no step-up).

        The **security crux** is the linkage check: content-addressing means one physical attachment can
        be shared across many messages/tenants, so an operator must never pull a document by guessing a
        content address that is not linked to a message IN THEIR CHANNEL SCOPE. This verifies the
        ``(message_id, attachment_id)`` pair exists in ``message_attachment`` (404 otherwise) AFTER the
        channel-scope guard, so access is scoped to the message the operator may already read.

        Approach B stored the OBX-5.5 value VERBATIM (base64), so the bytes are reconstructed by
        concatenating the attachment's chunks and base64-decoding once (buffer-once, mirroring the
        delivery buffer-once posture); an SVG is then sanitized or refused (see the comment below).
        Every download is audited (``record_view`` + an
        ``attachment_download`` row in the tamper-evident chain, docs/PHI.md §6) BEFORE the bytes leave.
        The handler's two 422 refusals (an undecodable stored value, an SVG it cannot sanitize) write
        an ``attachment_download_refused`` row naming its ``reason`` instead.
        The document bytes/base64 are **never logged**."""
        # 404 (not 403) outside the caller's channel scope — don't reveal a message in another tenant's
        # channel (per-channel RBAC), mirroring get_message.
        row = await get_scoped_message(engine, identity, message_id, request)
        # SECURITY CRUX: only serve an attachment that is LINKED to this message. Content-addressing
        # shares one physical blob across messages/tenants, so the linkage + the channel guard above are
        # what scope access — a guessed content address unlinked to an in-scope message is a 404.
        # A link a child message inherited from its parent is not read here (attachments_for leaves
        # it out), so it grants no download: it serves delivery and retention, never this route
        # (BACKLOG #5099).
        linked = await engine.store.attachments_for(message_id)
        match = next((a for a in linked if a["attachment_id"] == attachment_id), None)
        if match is None:
            raise HTTPException(404, f"no such attachment for message: {attachment_id}")
        # Reconstruct the verbatim base64 (Approach B) then base64-decode ONCE to the original document
        # bytes. read_attachment raises KeyError only on a corrupt/GC'd blob a live linkage points at.
        try:
            verbatim = "".join(
                [chunk async for chunk in engine.store.read_attachment(attachment_id)]
            )
        except KeyError as exc:
            raise HTTPException(404, f"attachment content unavailable: {attachment_id}") from exc
        audit_detail = {"message_id": message_id, "attachment_id": attachment_id}

        async def audit(action: str, **extra: str) -> None:
            # The one writer of this route's rows: the acting user and the id pair, never a byte.
            await engine.store.record_audit(
                action,
                actor=identity.username,
                channel_id=row["channel_id"],
                detail=json.dumps({**audit_detail, **extra}),
                client=client_ip(request),
            )

        async def refuse(reason: str, answer: str) -> NoReturn:
            # Each of this handler's two 422s is an attempted PHI read by an authorized actor, so it
            # goes in the tamper-evident chain under its own action (BACKLOG #2387). No reader
            # filtering on attachment_download then counts it as a document that left. No
            # record_view, since nothing was viewed. Callers call this after their except block
            # ends, so a failed audit write chains no caught error into a logged traceback
            # (BACKLOG #1796). The WARNING follows the row, so the log never names a refusal the
            # chain lacks.
            await audit("attachment_download_refused", reason=reason)
            _log.warning(
                "attachment download refused: %s (message=%s attachment=%s)",
                reason,
                message_id,
                attachment_id,
            )
            raise HTTPException(422, answer)

        try:
            body: bytes | None = base64.b64decode("".join(verbatim.split()), validate=True)
        except (binascii.Error, ValueError):
            # Not clean base64: store corruption, or a sender value that was never base64 (detach
            # does not validate it). Refused below, after this except ends; never the bytes.
            body = None
        if body is None:
            await refuse("undecodable", "attachment content is not decodable")
        # ASVS 1.3.4 (ADR 0105, amendment 2026-09-28): an SVG is served as its tag and attribute
        # allow-listed copy. Only the SERVED bytes change; the stored OBX-5.5 value stays verbatim. An
        # SVG the parser cannot vet is refused and audited as a refusal, since no byte of it leaves,
        # and so is a body labelled SVG or HTML that is not markup but holds an svg start tag in its
        # head (BACKLOG #3257); under any other label a quoted tag is data and is served. The
        # pre-check reads only a bounded head, so a body with no tag there (most PDFs, images and
        # DICOM files) stays off the thread pool and the semaphore. The audit row says when the
        # served bytes are a sanitized copy, so they are never mistaken for the stored document's.
        served_as: dict[str, str] = {}
        if may_be_svg(body):
            served: bytes | None
            try:
                async with svg_sanitize_slots:
                    served = await asyncio.to_thread(sanitize_if_svg, match["content_type"], body)
            except SvgRejected:
                served = None
            if served is None:
                await refuse("svg_unsanitizable", "attachment carries SVG that cannot be sanitized")
            if served is not body:
                body = served
                served_as["served"] = "sanitized-svg"
        # Audit the PHI access BEFORE the bytes leave: record_view for the per-message timeline +
        # attachment_download in the tamper-evident chain (with the acting user + the id pair, NO bytes).
        await engine.store.record_view(message_id, actor=identity.username)
        await audit("attachment_download", **served_as)
        # Neutralize at serve (ASVS 1.3.4): the sender-influenced OBX-5.2 label is declared only when it
        # names one of the inert types on the _INERT_ATTACHMENT_TYPES allow-list, so a browser-active
        # label (svg/html/hta/script and every type nobody listed) is declared as the inert binary type,
        # which also keeps a .svg/.html extension out of the download name; the response carries a
        # sandbox CSP so no served representation can execute in the application origin. The stored
        # bytes are NEVER rewritten (ADR 0105 Approach B keeps the OBX-5.5 value verbatim); only an
        # SVG's served copy is, above. AttachmentSecurityHeadersMiddleware re-asserts the CSP from outside
        # the /ui CSP writers so the console delegate serves it too.
        content_type = _safe_attachment_content_type(match["content_type"])
        # Belt-and-braces MIME-vs-magic downgrade (ASVS 1.3.4/5.2.2): even a token-clean, stored MIME is
        # sender-influenced (OBX-5.2), so if it names a sniffable family whose magic the actual bytes
        # contradict, serve the generic octet-stream. Detach already downgrades on contradiction; this
        # re-checks against the reconstructed bytes at serve time.
        if not attachment_mime_agrees(content_type, body[:32]):
            content_type = _DEFAULT_ATTACHMENT_MIME
        filename = _attachment_filename(attachment_id, content_type)
        return Response(
            content=body,
            media_type=content_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Security-Policy": _ATTACHMENT_CSP,
            },
        )

    @app.get("/messages/{message_id}/responses", response_model=MessageResponses)
    async def get_message_responses(
        message_id: ResourceId,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_phi_read(Permission.MESSAGES_READ)),
    ) -> MessageResponses:
        """The captured request/response replies for a message (ADR 0013). ``outcome``/``detail`` need
        the message-read permission; the PHI ``body`` is included only for a caller that also holds
        BOTH ``MESSAGES_VIEW_RAW`` and ``MESSAGES_VIEW_SUMMARY``. Every access is audited
        (``response.read``).

        Why both (ASVS 14.2.6, vault BACKLOG #1187): owner ruling R18 makes this one-message JSON
        request the reveal act only for a ``view_summary`` holder. Minting refuses a custom role
        holding ``view_raw`` alone and no built-in role has that shape, so this is the second line;
        such a caller gets a null ``body``, the same answer as a caller without ``view_raw``."""
        # 404 (not 403) outside the caller's channel scope — don't reveal a message in another tenant's
        # channel (per-channel RBAC), mirroring get_message.
        row = await get_scoped_message(engine, identity, message_id, request)
        captured = await engine.store.correlate_response(message_id)
        include_body = identity.has(Permission.MESSAGES_VIEW_RAW) and identity.has(
            Permission.MESSAGES_VIEW_SUMMARY
        )
        # Reading captured replies is PHI access — audit it. If bodies are exposed, also record the
        # per-message PHI view timeline (record_view), exactly like opening a raw body.
        await engine.store.record_audit(
            "response.read",
            actor=identity.username,
            channel_id=row["channel_id"],
            detail=json.dumps(
                {"message_id": message_id, "count": len(captured), "body": include_body}
            ),
            client=client_ip(request),
        )
        if include_body and captured:
            await engine.store.record_view(message_id, actor=identity.username)
        # `detail` can embed a reply fragment (e.g. an unparseable-ACK note), so it gates on
        # messages:view_summary like every other disposition text (#120) — a bare messages:read caller
        # (Viewer) reaches this endpoint but gets `detail` nulled. The PHI `body` stays on the
        # view_raw + view_summary pair above.
        return MessageResponses(
            message_id=message_id,
            responses=[
                redact_unauthorized(
                    CapturedResponseInfo(
                        destination_name=c.destination_name,
                        response_seq=c.response_seq,
                        outcome=c.outcome,
                        detail=c.detail,
                        captured_at=c.captured_at,
                        body=c.body if include_body else None,
                    ),
                    identity,
                )
                for c in captured
            ],
        )

    @app.get("/messages/{message_id}/outbound", response_model=OutboundPayloads)
    async def get_message_outbound(
        message_id: ResourceId,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(
            require_phi_read(Permission.MESSAGES_VIEW_RAW, Permission.MESSAGES_VIEW_SUMMARY)
        ),
    ) -> OutboundPayloads:
        """The **transformed outbound payloads** MEFOR routed for a message — one entry per
        destination (#14 parity tool). The PHI bodies are returned in full, so the route requires
        ``MESSAGES_VIEW_RAW`` and ``MESSAGES_VIEW_SUMMARY`` outright (unlike ``/responses``, where the
        body is conditional). The second is there because owner ruling R18 makes this one-message
        request the reveal act only for a ``view_summary`` holder (ASVS 14.2.6, vault BACKLOG #1187).
        Minting refuses a custom role holding ``view_raw`` alone, so this is the second line; such
        an identity gets the ordinary 403. Works on
        both simulate/shadow and live runs — the transformed payload is retained on the done outbound
        row in either mode. Every access is audited (``outbound.read`` + a per-message ``viewed``
        event when bodies are returned)."""
        # 404 (not 403) outside the caller's channel scope — don't reveal a message in another tenant's
        # channel (per-channel RBAC), mirroring get_message.
        row = await get_scoped_message(engine, identity, message_id, request)
        payload_rows = await engine.store.outbox_payloads_for(message_id)
        # Returning transformed bodies is PHI access — audit the read, and (when bodies are actually
        # returned) record the per-message PHI view timeline, exactly like opening a raw body.
        await engine.store.record_audit(
            "outbound.read",
            actor=identity.username,
            channel_id=row["channel_id"],
            detail=json.dumps({"message_id": message_id, "count": len(payload_rows)}),
            client=client_ip(request),
        )
        if payload_rows:
            await engine.store.record_view(message_id, actor=identity.username)
        return OutboundPayloads(
            message_id=message_id,
            payloads=[
                OutboundPayloadInfo(
                    destination_name=o["destination_name"],
                    status=o["status"],
                    payload=o["payload"],
                )
                for o in payload_rows
            ],
        )

    @app.post("/messages/{message_id}/replay", response_model=ReplayResult)
    async def replay_message(
        message_id: ResourceId,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.MESSAGES_REPLAY)),
    ) -> ReplayResult:
        row = await get_scoped_message(engine, identity, message_id, request)
        client = client_ip(request)

        def _audit(requeued: int) -> AuditAppend | None:
            # An actual re-transmission of PHI: record who did it in the tamper-evident chain (review
            # M-4), in the replay's own transaction (BACKLOG #2624). Nothing re-queued records nothing.
            if not requeued:
                return None
            return AuditAppend(
                "message_replay",
                actor=identity.username,
                channel_id=row["channel_id"],
                detail=json.dumps({"message_id": message_id, "requeued": requeued}),
                client=client,
            )

        requeued = await engine.replay(message_id, audit=_audit)
        if requeued == 0:
            # The message exists (checked above) but has no re-queueable outbox rows — it errored,
            # was filtered, or routed nowhere. Replaying is a no-op there; say so rather than report
            # a misleading 200/requeued=0 (and the store leaves its disposition intact — review M-2).
            # A message whose only Sends went into a pass-through inbound lands here too: its
            # completion markers are never replayed (BACKLOG #1580), so name that case as well.
            raise HTTPException(
                409,
                f"message {message_id} has no deliveries to replay "
                "(it errored, was filtered, routed nowhere, or its only sends went into a"
                " pass-through inbound, which replay never retransmits)",
            )
        return ReplayResult(message_id=message_id, requeued=requeued)

    @app.post("/messages/{message_id}/resend", response_model=ResendResult)
    async def resend_message(
        message_id: ResourceId,
        body: ResendRequest,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(
            require_step_up_action(STEP_UP_ACTION_MESSAGE_RESEND, Permission.MESSAGES_RESEND)
        ),
    ) -> ResendResult:
        """Resend a stored message's transformed body to an ALTERNATE outbound connection (ADR 0090,
        BACKLOG #123). Ships exactly what we sent (the retained transformed body) — never a re-run
        transform. Requires ``MESSAGES_RESEND`` step-up **and** per-channel access to BOTH the origin's
        channel AND the alternate outbound's channel, so PHI can't be diverted to a partner the caller
        otherwise can't reach. The alternate outbound must be a registered, owned-by-this-shard, running
        connection. Audited (``message.resend``, actor + from→to) — never the body."""
        # 404 (not 403) outside the caller's channel scope — don't reveal a message in another tenant's
        # channel (mirrors replay/get_message).
        row = await get_scoped_message(engine, identity, message_id, request)
        # Cross-channel authorization: the caller must ALSO be scoped to the alternate outbound (its name
        # is treated as a channel for per-channel RBAC), so a channel-scoped operator cannot push PHI to
        # an outbound they can't reach. 403 (not 404) — the message IS visible; the target is denied.
        if not identity.can_access_channel(body.to):
            await _audit_channel_denied(engine, identity, body.to, client_ip(request))
            raise HTTPException(403, f"not authorized to resend to outbound {body.to!r}")
        # Target validation (must-fix #7): registered + owned-by-this-shard + running, else the row would
        # sit permanently pending (a silent drop).
        rr = engine.registry_runner
        if rr is None or body.to not in rr.registry.outbound:
            raise HTTPException(404, f"no such outbound connection: {body.to}")
        # THE BACK DOOR (#233, ADR 0111): resend inserts an outbound-stage row DIRECTLY (store.resend_to),
        # never passing through transform_one, so the transform-time decline that keeps a not-deployed
        # lane empty does NOT cover this path. Refuse here — otherwise an operator could hand-queue a row
        # into a lane with no connector, where it can only sit forever. 409 with the deploy-is-a-config-
        # change prose (not the generic "not running", which invites a start that also 409s).
        if not rr.registry.outbound[body.to].deployed:
            raise HTTPException(409, str(NotDeployedError(body.to)))
        owner = rr.destination_owner(body.to)
        if owner is not None and owner != rr.registry.shard_id:
            raise HTTPException(
                409,
                f"outbound {body.to!r} is owned by engine shard {owner!r} — resend on that shard's API",
            )
        try:
            if not rr.outbound_running(body.to):
                raise HTTPException(409, _outbound_down_detail(rr, body.to))
        except KeyError:  # neither declared nor draining (mirrors the control handlers)
            raise HTTPException(404, f"no such outbound connection: {body.to}") from None
        client = client_ip(request)

        def _audit(outcome: ResendOutcome) -> AuditAppend | None:
            # An actual re-transmission of PHI to a new partner: attribute it (from and to), NEVER the
            # body, in the resend's own transaction (BACKLOG #2624). A duplicate records nothing.
            if outcome.status != "resent":
                return None
            return AuditAppend(
                "message_resend",
                actor=identity.username,
                channel_id=row["channel_id"],
                detail=json.dumps(
                    {
                        "message_id": message_id,
                        "from": outcome.from_destination,
                        "to": outcome.to_destination,
                        "outbox_id": outcome.outbox_id,
                    }
                ),
                client=client,
            )

        try:
            outcome = await engine.resend(
                message_id,
                to=body.to,
                idempotency_key=body.idempotency_key,
                source=body.source,
                audit=_audit,
            )
        except ResendError as exc:
            # No delivered source body / retention-nulled body / ambiguous source / idempotency-key
            # reused for a different message-or-target gives 409 (ADR 0090 §4/§5/§7).
            raise HTTPException(409, str(exc)) from None
        return ResendResult(
            message_id=message_id,
            status=outcome.status,
            to=outcome.to_destination,
            source=outcome.from_destination,
            outbox_id=outcome.outbox_id,
        )

    async def prior_resend(
        *, engine: Engine, idempotency_key: str, message_id: str, to: str | None
    ) -> object:
        """The web console's repeat lookup (vault BACKLOG #2625), on the seam rather than reached
        through the engine object: the record of an already-run resend (``to``) or re-ingress
        (``to=None``) this key repeats, or ``None``. Read-only; it queues nothing."""
        return await engine.prior_resend(idempotency_key, message_id=message_id, to=to)

    async def _edit_resend_provenance(
        engine: Engine, row: Mapping[str, Any], edited: str
    ) -> dict[str, object]:
        """What an edit-resend audit row adds so the resend can be proved later (vault BACKLOG #2615).

        ``origin`` repeats the new message's plain ``messages.origin``. ``body_digest`` holds keyed
        HMAC-SHA256 digests of the ORIGIN message's stored body and of the edited body the operator
        submitted, under a key derived from the audit key (:func:`audit_body_digests`). In reroute
        mode the edited body is what re-enters the origin channel; a handler then transforms it, and
        what a partner receives is that handler's output, which this digest does not cover. Keyed,
        never a plain hash: a short PHI body is guessable, and this row is kept for good. It is
        ``None`` when the store has no in-heap key (keyless, or Vault Transit), and ``original`` is
        ``None`` when retention has already blanked the origin's body. The bodies never enter the row.
        Off the event loop, since each body may run to the 16 MiB ceiling."""
        original = row.get("raw")
        digests = await asyncio.to_thread(
            audit_body_digests,
            engine.store.cipher(),
            original=original if isinstance(original, str) else "",
            edited=edited,
        )
        return {"origin": MessageOrigin.OPERATOR_EDIT.value, "body_digest": digests}

    @app.post("/messages/{message_id}/edit-resend", response_model=EditResendResult)
    async def edit_resend_message(
        message_id: ResourceId,
        body: EditResendRequest,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_MESSAGE_EDIT_RESEND, Permission.MESSAGES_EDIT, proof_in_route=True
            )
        ),
    ) -> EditResendResult:
        """Edit a stored message and resubmit the EDITED body (ADR 0090 §9, BACKLOG #153). The edit is
        client-side + ephemeral (no server draft); this endpoint receives the final edited ``raw``. By
        default (``reroute``, no ``to``) it re-ingresses the edited body as a fresh, correlated
        ``RECEIVED`` message on the ORIGIN channel — the normal router→transform→outbound pipeline. With
        ``to`` set it delivers the edited body DIRECTLY to that alternate outbound (reusing #123's resend
        seam). The ORIGINAL message stays byte-identical (count-and-log) — the resubmit is a new,
        correlated message. Requires ``MESSAGES_EDIT`` step-up (implies ``MESSAGES_VIEW_RAW``); the direct
        path additionally requires access to the alternate outbound's channel. Audited
        (``message.edit_resend``, actor + original→new correlation) — NEVER the edited body.

        The audit row also carries keyed digests of the original and the edited body, and the new
        message records its origin as ``operator_edit`` with the acting user, so the edited body can
        be proved after retention has blanked both bodies (vault BACKLOG #2615,
        :func:`_edit_resend_provenance`).

        A refused body whose row stored only its head is refused 409 in both modes, since its body is
        cut (vault BACKLOG #2608, :func:`head_only_resubmit_refusal`).

        The step-up proof is spent in this route, after FastAPI has validated the body, so a 422
        costs no proof (owner ruling 2026-10-13, #3241 R1 and R2); a refusal raised before the
        store write gives the proof back, except one whose status
        :data:`_EDIT_RESEND_SPENDING_REFUSALS` names, which spends it (owner ruling 2026-11-07,
        #3241 added item 1)."""
        await spend_step_up_action(request, STEP_UP_ACTION_MESSAGE_EDIT_RESEND)
        return await _edit_resend_core(
            message_id, body=body, engine=engine, identity=identity, request=request
        )

    def _refuse_head_only(message_id: str, row: Mapping[str, Any]) -> None:
        """409 when ``row`` is a refused body stored only as its head; :func:`head_only_resubmit_refusal`
        says why (vault BACKLOG #2608). It reads the metadata the scoped read already decrypted. Each
        mode calls it last before its store write, after the ingress guards, so every refusal the
        route made before this check keeps its order and its audit row."""
        refusal = head_only_resubmit_refusal(message_id, row.get("metadata"))
        if refusal is not None:
            raise HTTPException(409, refusal)

    async def _edit_resend_core(
        message_id: str,
        *,
        body: EditResendRequest,
        request: Request,
        engine: Engine,
        identity: Identity,
    ) -> EditResendResult:
        """The body of :func:`edit_resend_message` after its spend, whose docstring is the contract.
        The console calls this in-process after its own spend."""
        # Owner ruling 2026-10-13 (#3241 R1): a refusal raised BEFORE the store write gives back the
        # proof the gate spent (ADR 0197 Amendment C), so an edit the engine refused costs the
        # operator no password and the console can re-open the editor without a re-auth, except a
        # status in _EDIT_RESEND_SPENDING_REFUSALS, which keeps the spend. `written` turns true
        # just before the store call: a refusal from there on keeps the spend, because the store
        # may have committed. The console calls this handler in-process after its own spend, so the
        # refund reaches both planes.
        written = False
        try:
            # 404 (not 403) outside the caller's channel scope (mirrors resend/replay/get_message).
            row = await get_scoped_message(engine, identity, message_id, request)

            if body.to is not None:
                # DIRECT power-path: deliver the edited body straight to an alternate outbound. Same cross-
                # channel authorization + target validation as #123's resend (registered/owned/running).
                if not identity.can_access_channel(body.to):
                    await _audit_channel_denied(engine, identity, body.to, client_ip(request))
                    raise HTTPException(403, f"not authorized to resend to outbound {body.to!r}")
                # BACKLOG #1911: an outbound row has no inbound whose declared type to sniff against, so
                # the engine-wide guards apply here, at least the NUL rule, the 16 MiB ceiling and,
                # for an HL7 body, the document-marker check (BACKLOG #5972). They read nothing from the
                # target, and where they sit in the order is ADR 0197
                # Amendment D, "The order of the checks", which says what their refusal tells.
                admitted = await _guard_resubmission(
                    engine,
                    identity,
                    request,
                    raw=body.raw,
                    inbound=None,
                    action="message_edit_resend_reject",
                    channel_id=row["channel_id"],
                    detail={"message_id": message_id, "mode": "direct", "to": body.to},
                )
                rr = engine.registry_runner
                if rr is None or body.to not in rr.registry.outbound:
                    raise HTTPException(404, f"no such outbound connection: {body.to}")
                # THE BACK DOOR (#233, ADR 0111): the direct path reuses #123's resend seam, which inserts an
                # outbound-stage row DIRECTLY (store.resend_to) without transform_one — so, exactly like
                # /resend above, the transform-time not-deployed decline does not cover it. Refuse a
                # not-deployed target so an operator can't hand-queue a row into a lane with no connector.
                if not rr.registry.outbound[body.to].deployed:
                    raise HTTPException(409, str(NotDeployedError(body.to)))
                owner = rr.destination_owner(body.to)
                if owner is not None and owner != rr.registry.shard_id:
                    raise HTTPException(
                        409,
                        f"outbound {body.to!r} is owned by engine shard {owner!r} —"
                        " resend on that shard's API",
                    )
                try:
                    if not rr.outbound_running(body.to):
                        raise HTTPException(409, _outbound_down_detail(rr, body.to))
                except KeyError:
                    raise HTTPException(404, f"no such outbound connection: {body.to}") from None
                _refuse_head_only(message_id, row)
                client = client_ip(request)

                direct_provenance = await _edit_resend_provenance(engine, row, admitted)

                def _direct_audit(direct: ResendOutcome) -> AuditAppend | None:
                    # Committed with the delivery row (BACKLOG #2624); a duplicate records nothing.
                    if direct.status != "resent":
                        return None
                    return AuditAppend(
                        "message_edit_resend",
                        actor=identity.username,
                        channel_id=row["channel_id"],
                        detail=json.dumps(
                            {
                                "message_id": message_id,
                                "mode": "direct",
                                "to": direct.to_destination,
                                "outbox_id": direct.outbox_id,
                                "new_message_id": direct.new_message_id,
                                **direct_provenance,
                            }
                        ),
                        client=client,
                    )

                written = True  # from here a refusal may follow the store write
                try:
                    direct = await engine.edit_resend_direct(
                        message_id,
                        to=body.to,
                        raw=admitted,
                        idempotency_key=body.idempotency_key,
                        audit=_direct_audit,
                        actor=identity.username,
                    )
                except ResendError as exc:
                    # At least an empty edited body, an idempotency key reused for a different target,
                    # or origin metadata with unreadable lineage (BACKLOG #5758) gives 409. str(exc)
                    # carries ids only (never the body — the messages don't interpolate ``raw``).
                    raise HTTPException(409, str(exc)) from None
                return EditResendResult(
                    message_id=message_id,
                    status=direct.status,
                    reroute=False,
                    to=direct.to_destination,
                    outbox_id=direct.outbox_id,
                )

            # RE-ROUTE (default): re-ingress the edited body on the origin channel. `reroute` must be set
            # (guards against a request that supplied neither a target nor an explicit reroute intent).
            if not body.reroute:
                raise HTTPException(
                    400,
                    "set reroute=true to re-ingress on the origin channel, or provide a target 'to'",
                )
            # BACKLOG #1911: the re-route writes an INGRESS row on the origin channel, so the origin
            # inbound's own ceiling and declared type apply. With no such inbound in THIS runner's registry
            # (no config loaded, the inbound removed, or owned by another engine shard, whose registry is
            # filtered to its own inbounds) there is nothing to guard with, so refuse rather than fail open.
            rr = engine.registry_runner
            origin = rr.registry.inbound.get(row["channel_id"]) if rr is not None else None
            if origin is None:
                raise HTTPException(
                    409,
                    f"origin inbound {row['channel_id']!r} is not registered on this engine; "
                    "re-route on the engine shard that owns it",
                )
            admitted = await _guard_resubmission(
                engine,
                identity,
                request,
                raw=body.raw,
                inbound=origin,
                action="message_edit_resend_reject",
                channel_id=row["channel_id"],
                detail={"message_id": message_id, "mode": "reroute"},
            )
            _refuse_head_only(message_id, row)
            client = client_ip(request)
            reroute_provenance = await _edit_resend_provenance(engine, row, admitted)

            def _reroute_audit(outcome: ReingressOutcome) -> AuditAppend | None:
                # Committed with the re-ingress (BACKLOG #2624); a duplicate records nothing.
                if outcome.status != "resubmitted":
                    return None
                return AuditAppend(
                    "message_edit_resend",
                    actor=identity.username,
                    channel_id=row["channel_id"],
                    detail=json.dumps(
                        {
                            "message_id": message_id,
                            "mode": "reroute",
                            "new_message_id": outcome.new_message_id,
                            "channel_id": outcome.channel_id,
                            **reroute_provenance,
                        }
                    ),
                    client=client,
                )

            written = True  # from here a refusal may follow the store write
            try:
                outcome = await engine.edit_resend_reroute(
                    message_id,
                    raw=admitted,
                    idempotency_key=body.idempotency_key,
                    audit=_reroute_audit,
                    actor=identity.username,
                )
            except ResendError as exc:
                raise HTTPException(409, str(exc)) from None
            return EditResendResult(
                message_id=message_id,
                status=outcome.status,
                reroute=True,
                new_message_id=outcome.new_message_id,
            )
        except HTTPException as exc:
            auth = get_auth(request)
            if (
                not written
                and exc.status_code not in _EDIT_RESEND_SPENDING_REFUSALS
                and auth is not None
            ):
                auth.refund_action_step_up(STEP_UP_ACTION_MESSAGE_EDIT_RESEND)
            raise

    # --- offline uploaded logs (BACKLOG #125/#126, ADR 0134) -----------------

    def _require_upload_store(request: Request) -> UploadStore:
        """The configured :class:`UploadStore`, or 503 when ``[store].uploads_dir`` is unset (the whole
        uploaded-logs feature is opt-in, so no PHI-at-rest surface exists unless configured)."""
        us: UploadStore | None = getattr(request.app.state, "upload_store", None)
        if us is None:
            raise HTTPException(503, "uploaded logs are not configured (set [store].uploads_dir)")
        return us

    def _may_access_upload(identity: Identity, meta: UploadedFileMeta) -> bool:
        """Object-level authorization for ONE uploaded file (ASVS 8.2.2): owner-only, plus an explicit
        cross-operator override (``files:access_any``, an ADMINISTRATOR grant).

        The owner key is ``Identity.user_id`` — the account's immutable ``uuid4`` hex — and NOT the
        username. A username is unique among live accounts but reusable: deleting a user frees the
        name, and recreating it mints a NEW ``user_id``, so a name comparison would hand the recycled
        account the departed operator's uploaded PHI. The exact same value keys the per-uploader quota
        (``uploads.py`` ``save()``), so ownership and the budget can never disagree about who a file
        belongs to — a recycled account is neither billed for nor able to read the old files.

        **THE AD PATH IS NOW REACHED TOO, and it used to be the hole under this check (BACKLOG
        #1471).** ``_upsert_ad_user`` (``auth/service.py``) resolved an AD principal by
        ``sAMAccountName`` and minted a fresh ``user_id`` ONLY when no mirror row survived — i.e. only
        after a MessageFoundry ``delete_user`` — so on the DEFAULT path a directory-side name recycle
        adopted the surviving row, **re-bound its ``user_id``**, and this check then matched for the
        new person. It now resolves an AD login by the directory's IMMUTABLE id (the normalised
        ``objectGUID``, carried on ``AdPrincipal`` and stored in ``users.directory_object_id``), and a
        principal whose id disagrees with the row holding its username is refused rather than handed
        the row. A recycled name therefore gets a new ``user_id``, which is what this check needs.

        **A directory that returns no immutable identifier signs nobody in** (BACKLOG #2027): a
        principal with no id is refused rather than resolved by name. The LDAP layer warns once per
        distinct cause -- absent as well as unreadable -- so a site on that path learns why.

        The channel axis is deliberately NOT used, and ONE of its two original reasons has since
        expired. The surviving one is decisive on its own: an uploaded file carries no channel at
        all — it is decoupled from every connection by construction — so a channel-scoped rule has
        nothing to match on and would deny every scoped operator their own file. The expired one was
        that ``Identity.allowed_channels`` defaulted to ``None`` (= every channel), which would have
        made such a rule protect nobody on a default install; BACKLOG #1152 flipped that default to
        deny. Recorded rather than deleted, because a reader who remembers only the expired half
        would think the owner-ratified decision (ADR 0134 Amendment A) had lost its ground.

        FAIL CLOSED on a sidecar with no ``uploader_id``. ``save()`` refuses to write one, but the
        tolerant loader yields ``""`` for a sidecar missing the key (a hand-placed one under the no-key
        identity cipher), and ``""`` matches no real ``user_id``. Such a file is reachable ONLY by an
        override holder — never by "everyone", which is what an equality test alone would give it if
        the caller's id were ever empty too."""
        if identity.has(Permission.FILES_ACCESS_ANY):
            return True
        return bool(meta.uploader_id) and meta.uploader_id == identity.user_id

    # BACKLOG #1169: the store cipher refused the file. On a keyed store that is usually a plaintext
    # upload stored before the key was enabled, which `rotate-key` seals (owner ruling 2026-09-23); it
    # can also be a file under a key that is no longer configured. 423 Locked says the file exists and
    # needs an operator, where an unhandled CipherError answered 500. It is not 409, which the resend
    # route already spends on "inbound not running" and the web console maps to that text. No file
    # detail is in the body. One text serves every refused shape, and rotate-key does not seal every
    # one (BACKLOG #2322), so the text offers remedies and promises none of them.
    _UPLOAD_UNREADABLE_STATUS = 423
    _UPLOAD_UNREADABLE = (
        "this uploaded file cannot be read under the configured store key. An operator may seal it "
        "with 'messagefoundry rotate-key', or restore the retired key it was sealed under. If "
        "rotate-key reports it as unsealable, an operator can only delete it"
    )
    # BACKLOG #5388: a damaged file (UploadDamagedError) is refused with the same status but its
    # own text, because no key and no rotate-key repairs it, and a keyless store has no key at all.
    # It promises no removal, because some damaged files are kept by the prune and refused by the
    # delete; docs/PHI.md section 3 lists them. It says only what holds for every file that gets it.
    _UPLOAD_DAMAGED = (
        "this uploaded file is damaged, so it was not read and is not served. No key and no "
        "command repairs it. An operator may try to delete it, and the delete may be refused too"
    )
    # BACKLOG #5388 added item 2: a part the filesystem refused the engine (UploadAccessError), a
    # permission or ACL fault or, on Windows, a file another program holds open. The file is not
    # known to be damaged, so the text does not invite a delete: fixing the cause makes it readable.
    _UPLOAD_ACCESS_REFUSED = (
        "this uploaded file could not be opened, because the filesystem refused the engine access "
        "to it, for example by its permissions or because another program holds it open. It is not "
        "known to be damaged, so do not delete it for this. An operator fixes the cause on the "
        "server, then tries again"
    )
    # BACKLOG #5388 added item 3: a delete the store could not finish. 409, which no other answer of
    # the delete route spends, so the web console names it apart from a refusal. Neither text says
    # the file is damaged or that access was refused: a retry may finish it.
    _UPLOAD_DELETE_INCOMPLETE_STATUS = 409
    _UPLOAD_DELETE_IN_USE = (
        "this uploaded file is in use on the server, so nothing was deleted. Try the delete again "
        "shortly. If it keeps failing, an administrator checks what holds the file open"
    )
    _UPLOAD_PARTLY_DELETED = (
        "this uploaded file was not fully deleted: its record on the server could not be removed, "
        "and its content may already be gone. Try the delete again to finish it. If it keeps "
        "failing, an administrator removes the record on the server"
    )
    _UPLOAD_REFUSED_TEXT: dict[str, str] = {
        "locked": _UPLOAD_UNREADABLE,
        "damaged": _UPLOAD_DAMAGED,
        "denied": _UPLOAD_ACCESS_REFUSED,
    }

    _UPLOAD_UNAVAILABLE = (
        "the store's key service could not complete the request, so nothing was read, stored or "
        "removed. Try again shortly"
    )
    # BACKLOG #5388 added item 3: the uploads directory, or the share it is on, could not be
    # reached. The same 503 and Retry-After as the key-service outage, with its own text, and
    # ``storage_unreachable`` set so the web console names it apart.
    _UPLOAD_STORAGE_UNREACHABLE = (
        "the uploads storage on the server could not be reached, so nothing was read, stored or "
        "removed. Try again shortly. If it keeps happening, an administrator should check the "
        "uploads directory and the share it is on"
    )
    # BACKLOG #5388 added item 3: a delete whose body unlink met the share going away. Its row
    # records the outcome as unknown, and this text claims neither a removal nor its absence.
    _UPLOAD_DELETE_UNCONFIRMED = (
        "the uploads storage on the server could not be reached during the delete, so whether the "
        "file's content was removed could not be confirmed. Try the delete again once the storage "
        "is back; an administrator should check the uploads directory and the share it is on"
    )
    _UPLOAD_OUTAGE_TEXT: dict[str, str] = {
        "key": _UPLOAD_UNAVAILABLE,
        "storage": _UPLOAD_STORAGE_UNREACHABLE,
        "unconfirmed": _UPLOAD_DELETE_UNCONFIRMED,
    }

    class _UploadUnavailable(HTTPException):
        """BACKLOG #3734: the store cipher's key service (Vault Transit) gave no verdict on the
        file, so nothing was read, stored or removed and a later try may succeed. 503 with the
        ``Retry-After`` of the engine's other temporary refusals, where 423 would send an operator
        to rotate-key or a delete for a file that is fine. Like the 423, the body names no file
        and no cipher detail.

        Built by :func:`_upload_unavailable`, which logs the store's error TEXT and keeps it off
        the 503, so the 503 holds no link to the Transit chain, whose request can carry a body.
        Each raise in this module comes after its ``except`` clause has ended. ``args`` is set to
        ``(503, detail)`` here, because Starlette's ``__init__`` leaves it as the call's own
        arguments; a copy rebuilds it through ``cls(*args)``, which logs nothing."""

        def __init__(self, *_rebuilt: object, kind: str = "key") -> None:
            # A copy rebuilds through cls(*args), whose detail says which outage it was.
            for known, text in _UPLOAD_OUTAGE_TEXT.items():
                if text in _rebuilt:
                    kind = known
            detail = _UPLOAD_OUTAGE_TEXT[kind]
            super().__init__(
                503,
                detail,
                headers={"Retry-After": str(TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS)},
            )
            self.args = (503, detail)
            # Typed signals for the web console (BACKLOG #5388 added item 3), as upload_refusal is.
            self.storage_unreachable = kind != "key"
            self.outcome_unconfirmed = kind == "unconfirmed"

    def _outage_of(exc: UploadUnavailableError) -> tuple[str, str]:
        """The text of outage ``exc`` and its kind: ``"key"`` for the key service, ``"storage"``
        for uploads storage that could not be reached, and ``"unconfirmed"`` for a delete whose
        outcome that left unknown (BACKLOG #5388 added item 3). Only these are kept past the
        handler."""
        if isinstance(exc, UploadDeleteUnconfirmedError):
            return str(exc), "unconfirmed"
        return str(exc), "storage" if isinstance(exc, UploadStorageUnreachableError) else "key"

    def _upload_unavailable(outage: tuple[str, str], op: str) -> _UploadUnavailable:
        """The outage 503, logged once at WARNING with the operation, so an outage that blocks
        every upload is on the record. ``outage`` is :func:`_outage_of`'s: the cipher's outage text,
        the key id and an exception type name (``crypto_transit._transit_failure``), or the
        storage's, which go to the log only, and the outage's kind."""
        cause, kind = outage
        _log.warning("upload %s answered 503: %s", op, cause)
        return _UploadUnavailable(kind=kind)

    def _upload_refusal_kind(exc: UploadUnreadableError) -> str:
        """``"denied"``, ``"damaged"`` or ``"locked"``: which refusal ``exc`` is (BACKLOG #5388,
        #5388 added item 2). Only its class is read, so its message reaches no response."""
        if isinstance(exc, UploadAccessError):
            return "denied"
        if isinstance(exc, UploadDamagedError):
            return "damaged"
        return "locked"

    class _UploadRefused(HTTPException):
        """The 423 of a refused upload, with the text of its ``kind`` (:func:`_upload_refusal_kind`).

        ``upload_refusal`` carries the kind as a typed signal for the web console, which calls these
        handlers directly and picks its notice by it rather than by comparing the detail text, so a
        reworded detail cannot send a damaged or access-refused file to the store-key notice. It is
        not in the response. ``args`` is ``(kind,)``, so a copy through ``cls(*args)`` rebuilds it."""

        def __init__(self, kind: str = "locked") -> None:
            super().__init__(_UPLOAD_UNREADABLE_STATUS, _UPLOAD_REFUSED_TEXT[kind])
            self.upload_refusal = kind
            self.args = (kind,)

    class _UploadSidecarRefused(_UploadRefused):
        """The 423 an override holder gets when an upload's sidecar is refused. Every other route
        answers it as is. DELETE alone catches it and asks ``UploadStore.delete``. That call can
        still remove an upload ``rotate-key`` never seals (BACKLOG #2322). For a damaged or an
        access-refused sidecar (BACKLOG #5388, #5388 added item 2), DELETE lets the store read it
        again, so the store answers its own refusal."""

    async def _authorized_upload_meta(
        request: Request, engine: Engine, us: UploadStore, identity: Identity, file_id: str, op: str
    ) -> UploadedFileMeta:
        """Load one uploaded file's metadata and enforce :func:`_may_access_upload` (ASVS 8.2.2).

        A denial answers **404 "no such uploaded file"** — the same status and the same response BODY
        as a malformed or absent id. That is a bound on the response, not on the whole observation: the
        denied path additionally reads and decrypts the sidecar and writes an ``upload.denied`` audit
        row, so it is distinguishable by timing and permanently distinguishable in the audit log. What
        makes the by-id routes non-enumerable is the id itself — a ``file_id`` is 128 bits of
        ``secrets.token_hex(16)`` and the listing no longer hands out another operator's — not the
        indistinguishability of the answer. The denial is audited: the acting username, the acting
        ``user_id``, the ``file_id`` and the operation — never the filename, the owner or any content.

        Every by-id route calls this BEFORE it decrypts a body or unlinks anything, which is the point:
        the check has to sit in the handler BODY, not in a ``Depends`` gate, because the web console
        invokes these handlers directly through the CoreHandlers seam and never runs their gates.
        One exception: DELETE catches :class:`_UploadSidecarRefused`, which only an override holder
        gets, and lets ``UploadStore.delete`` decide (BACKLOG #2322). An override holder whose read
        met a key-service outage gets the 503 instead, which DELETE does not catch (BACKLOG #3734)."""
        override_answer: Callable[[], HTTPException] | None = None
        everyone = False
        try:
            meta = await us.get_meta(file_id)
        except (UploadPathError, UploadNotFoundError):
            raise HTTPException(404, "no such uploaded file") from None
        except UploadUnavailableError as exc:
            # BACKLOG #3734: an outage, not the 423. Only its text is kept past this clause.
            override_answer = partial(_upload_unavailable, _outage_of(exc), op)
            # BACKLOG #5388 added item 3: storage that could not be reached answers every caller
            # 503, since an absent id meets the same outage and a 404 would tell an owner their
            # file is gone. Only while the uploads root itself cannot be reached: an outage on one
            # upload alone, such as a stale NFS handle, is one an absent id never meets, so for a
            # caller who may not see the upload it keeps the 404 below (ASVS 8.2.2).
            everyone = isinstance(exc, UploadStorageUnreachableError)
        except UploadUnreadableError as exc:
            override_answer = partial(_UploadSidecarRefused, _upload_refusal_kind(exc))
        if override_answer is not None:
            # The owner cannot be read, so ownership cannot be checked. Keep the 404 contract above
            # for everyone but an override holder, who may see any file anyway and is the one who
            # can act on it; neither a refused sidecar nor an outage is an existence oracle for
            # anyone else. Both raises sit after the handler ends, so neither chain carries the
            # cipher's error.
            if identity.has(Permission.FILES_ACCESS_ANY):
                raise override_answer()
            if everyone and not await us.storage_reachable():
                raise override_answer()
            raise HTTPException(404, "no such uploaded file")
        if not _may_access_upload(identity, meta):
            await engine.store.record_audit(
                "upload.denied",
                actor=identity.username,
                # ``actor`` stays the username — that is the codebase-wide audit convention and every
                # reader/query already assumes it. But this control exists precisely BECAUSE a username
                # is reusable, so the column alone cannot say WHICH principal was refused: after a name
                # is recycled, two different accounts wear the same string and the departed operator's
                # denials read as the successor's. The immutable id disambiguates them, and it is an
                # account identifier, not PHI. Nothing else joins it: no filename, no owner name, no
                # content — the audit is not a PHI sink.
                detail=json.dumps(
                    {
                        "file_id": file_id,
                        "operation": op,
                        "reason": "not_owner",
                        "actor_user_id": identity.user_id,
                    }
                ),
                client=client_ip(request),
            )
            raise HTTPException(404, "no such uploaded file")
        return meta

    def _upload_info(meta: UploadedFileMeta) -> UploadedFileInfo:
        return UploadedFileInfo(
            file_id=meta.file_id,
            filename=meta.filename,
            uploader=meta.uploader,
            content_type=meta.content_type,
            size=meta.size,
            sha256=meta.sha256,
            uploaded_at=meta.uploaded_at,
            message_count=meta.message_count,
        )

    @app.post("/uploads", response_model=UploadedFileInfo)
    async def upload_file(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.FILES_UPLOAD)),
    ) -> UploadedFileInfo:
        """Import an external message file for offline browsing (BACKLOG #125). The multipart body is
        hand-parsed with stdlib (NO python-multipart, ADR 0134). Writes real HL7 PHI at rest (encrypted
        under the store DEK when a key is set); step-up-gated + audited (metadata only).

        **Text-only (ASVS 14.2.8).** This feature accepts only plain-text diagnostic logs (``.hl7`` /
        ``.hl7v2`` / ``.txt`` / ``.xml``). A body the text-only check refuses is answered **HTTP 415**
        before anything is written. Which bodies that check refuses, and what it lets through, are
        stated in docs/CONNECTIONS.md, under the uploaded-logs upload policy, "Permitted types".

        **Consent (ASVS 14.2.8).** The original filename you supply and your username are stored and shown
        to you and to authorized operators holding ``files:access_any`` (administrators). Your username
        is recorded in the audit log and the filename is not; submitting an upload is your consent. The
        file itself is **owner-only** (ASVS 8.2.2): only you and an override holder can list, browse,
        resend or delete it.

        **No audit row carries the file name (vault BACKLOG #2619).** ``audit_log.detail`` is plaintext
        and kept, and an operator-chosen name that holds a medical record number would put a patient
        identifier there. A stored file is named by its random ``file_id``, whose sealed sidecar holds
        the name while the file exists. A refused file has no id, so its row carries the reason only."""
        us = _require_upload_store(request)
        body = await request.body()
        # BACKLOG #5522: the parse walks a body of up to [store].max_upload_bytes part by part, so
        # it runs on the parser's own two-thread executor rather than on the event loop.
        try:
            part = await parse_upload_off_loop(
                request.headers.get("content-type"), body, max_file_bytes=us.max_bytes
            )
        except MultipartTooLargeError as exc:
            raise HTTPException(413, str(exc)) from None
        except MultipartError as exc:
            raise HTTPException(400, str(exc)) from None
        outage: tuple[str, str] | None = None
        try:
            # uploader_id (the immutable account id) is the ownership + quota key; uploader (the
            # username) rides along as the display/audit label. See uploads.UploadedFileMeta.
            meta = await us.save(
                data=part.data,
                filename=part.filename,
                uploader=identity.username,
                uploader_id=identity.user_id,
            )
        except UploadTooLargeError as exc:
            raise HTTPException(413, str(exc)) from None
        except UploadNotTextError as exc:
            # ASVS 14.2.8: the feature's text-only format contract, checked by save() before anything
            # is written (BACKLOG #5551 moved it there from this route). docs/CONNECTIONS.md
            # ("Permitted types") states what it refuses and what it lets through. The answer and the
            # audit carry the reason only, never the file name or content.
            await engine.store.record_audit(
                "upload.reject",
                actor=identity.username,
                detail=json.dumps({"reason": exc.reason}),
                client=client_ip(request),
            )
            raise HTTPException(415, exc.reason) from None
        except UploadContentError as exc:
            # ASVS 5.2.2: disallowed extension or content/extension mismatch, or (BACKLOG #5387,
            # UploadFieldError) a field the sidecar reader would refuse. Refuse with 400 and a
            # metadata-only audit: the reason without the file name (#2619), NEVER any content. Covers
            # both POST /uploads and POST /ui/uploaded-logs/upload (this handler backs both).
            await engine.store.record_audit(
                "upload.reject",
                actor=identity.username,
                detail=json.dumps({"reason": exc.reason}),
                client=client_ip(request),
            )
            raise HTTPException(400, str(exc)) from None
        except UploadQuotaError as exc:
            # ASVS 5.2.4: the uploader's file-count or aggregate-byte quota would be exceeded. Refuse with
            # 409 (Conflict — the state, not the request, is at fault) and a metadata-only audit; nothing
            # was written. Covers both upload surfaces.
            await engine.store.record_audit(
                "upload.reject_quota",
                actor=identity.username,
                detail=json.dumps({"reason": str(exc)}),
                client=client_ip(request),
            )
            raise HTTPException(409, str(exc)) from None
        except UploadUnavailableError as exc:
            outage = _outage_of(exc)
        if outage is not None:
            # BACKLOG #3734: nothing was written, so a retry stores the file once. Not audited as a
            # reject, because the file was not refused. Raised after the handler, from the text
            # alone, so no chain link reaches the Transit request (see _UploadUnavailable).
            raise _upload_unavailable(outage, "save")
        # Vault BACKLOG #3178: the creation row outlives the request, so a deadline that fires now
        # still leaves the stored file with its row. A row that cannot be written removes the file.
        #
        # Kept by design (vault BACKLOG #3740 item 3, the owner's delegated ruling of 2026-10-29):
        # a deadline here answers 503 for an upload that was stored, so a client that retries
        # stores the same content a second time. Each copy keeps its own upload.create row, is
        # owned by its uploader and counts against that uploader's quota, so a duplicate is
        # attributed and bounded. Discarding the file on a deadline instead would cancel its row
        # partway, and a removal that is refused or cut short would then leave a stored file with
        # no row, which is the gap #3178 closed.
        await outliving.run(
            _record_upload_create(
                engine.store, us, meta, actor=identity.username, client=client_ip(request)
            ),
            _UPLOAD_CREATE_OPERATION,
        )

        # ASVS 5.2.4: an age-based retention sweep triggered by the save (off-loop, best-effort). A prune
        # error must never fail the upload the operator just made — it is logged and retried by the
        # periodic task. Each pruned file is audited (file_id + uploader, never content).
        #
        # BACKLOG #1224: the sweep is AUTOMATED and owner-blind, so it is attributed to the system,
        # not to the pruned file's uploader. `prune_expired()` is deliberately UNSCOPED (it has to be:
        # the per-uploader quota and the sweep both need to see every file), so the operator whose
        # upload triggered this pass is in general NOT the owner of what it prunes. Naming the owner
        # as actor while stamping the TRIGGERING operator's address made the row assert that X deleted
        # their own file from Y's host. `client` is dropped for the same reason rather than as tidying:
        # _record_reload_audit's contract is that `client` is the address OF THE ACTOR NAMED IN THE
        # ROW, and once the actor is the system principal no address is in scope (ADR 0150 decision 4
        # rejects exactly this pairing for dual-control config reload). The owner survives as DATA in
        # `detail.uploader`, which is where it belongs.
        #
        # BACKLOG #3184: where the lifespan's retention runner is running, the sweep is the runner's,
        # woken here, so it is never on this request's path or under its deadline. Only an app with
        # no runner (create_app alone) sweeps inline.
        if us.wake_retention():
            return _upload_info(meta)
        # BACKLOG #2261: the request deadline can cancel this handler mid-sweep. prune_on_save then
        # stops the sweep at its next file and still writes a row for each file it removed.
        prune_store = engine.store

        async def _audit_prune(pruned: UploadedFileMeta) -> None:
            await _record_upload_prune(prune_store, pruned)

        try:
            await us.prune_on_save(_audit_prune)
        except Exception:  # noqa: BLE001 — the upload already succeeded; a prune error must not fail it
            _log.warning("opportunistic uploaded-logs retention prune failed", exc_info=True)
        return _upload_info(meta)

    @app.get("/uploads", response_model=UploadedFileList)
    async def list_uploaded_files(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require(Permission.FILES_BROWSE)),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> UploadedFileList:
        """List one page of the caller's OWN uploaded files (metadata only — no bodies). Audited.

        Object-level authorization (ASVS 8.2.2): the listing is owner-scoped, so one operator never
        sees another's filenames, sizes, digests or ``file_id`` s — the ``file_id`` being the token the
        browse/resend/delete routes accept. ``files:access_any`` widens it to every uploader's files.
        The scope is returned in the response AND recorded in the audit row — computed once, here — so
        a count means the same thing to every reader and no consumer has to re-derive whose files it
        is holding. The web console renders the sentence that matches it rather than asserting the
        owner-scoped case at an override holder, for whom it is false.

        **Paged (BACKLOG #1152).** The route was pageless, so one response carried every visible file
        and its size grew with the age of the install — an uploads directory has no bound, and
        ``list_files`` decrypts a sidecar per entry. ``total`` remains the whole visible count, which
        is what the audit row and the console's "N file(s)" both mean; ``files`` is the window.

        **The window is applied AFTER the owner filter, and that order is the security-relevant
        part.** Paging first would make each page's size depend on how many of another operator's
        files happened to fall inside it, which turns the page length into a count of files the
        caller may not know exist. Filter, then slice, and a scoped caller's pages are a function of
        their own files only."""
        us = _require_upload_store(request)
        # Filtered HERE, not in UploadStore.list_files(): the store's unscoped scan is what the
        # per-uploader quota and the age-based retention sweep are built on, and both must keep seeing
        # every uploader's sidecars (uploads.py save()/prune_expired()).
        files = [m for m in await us.list_files() if _may_access_upload(identity, m)]
        scope: Literal["own", "any_owner"] = (
            "any_owner" if identity.has(Permission.FILES_ACCESS_ANY) else "own"
        )
        window = files[offset : offset + limit]
        await engine.store.record_audit(
            "upload.list",
            actor=identity.username,
            # `count` keeps meaning the whole visible set, unchanged from the pageless route, so an
            # existing reader of this trail is not silently re-based onto a page size. `returned`,
            # `limit` and `offset` are the new window. No filename and no owner: the audit of a
            # listing is a count, not an inventory.
            detail=json.dumps(
                {
                    "count": len(files),
                    "returned": len(window),
                    "limit": limit,
                    "offset": offset,
                    "scope": scope,
                }
            ),
            client=client_ip(request),
        )
        return UploadedFileList(
            total=len(files),
            files=[_upload_info(m) for m in window],
            scope=scope,
            limit=limit,
            offset=offset,
        )

    async def browse_uploaded_file(
        request: Request,
        *,
        file_id: str,
        engine: Engine,
        identity: Identity,
        content: str | None = None,
        field_path: str | None = None,
        field_value: str | None = None,
        target: str = "both",
        message_type: str | None = None,
        control_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> UploadedMessagesResult:
        """Browse an uploaded file's split messages as a filterable log (BACKLOG #125). Decrypts + splits
        real PHI, so it is step-up-gated + PHI-read-hop-guarded (like content search) and audited with the
        needle SHAPE only (never its value). Returns metadata only — never a decrypted body.

        Owner-only (ASVS 8.2.2): a file the caller did not upload answers 404. The response shape does
        not bound what this route releases — ``matched`` plus the per-message metadata answer "does this
        needle occur in that file", so an unscoped browse is a content oracle over another operator's
        PHI, which is why the check runs BEFORE the body is decrypted."""
        enforce_phi_read_hop(request)
        enforce_phi_read_pacing(request, identity)  # bulk decrypt+split behind a step-up gate
        us = _require_upload_store(request)
        spec: SearchSpec | None = None
        # A lone field_value reaches make_spec too, so it is refused rather than dropped (#6700).
        if sends_a_needle(content, field_path, field_value):
            try:
                spec = make_spec(
                    content=content,
                    field_path=field_path,
                    field_value=field_value,
                    target=target,
                )
            except ContentSearchError as exc:
                raise HTTPException(400, str(exc)) from exc
        meta = await _authorized_upload_meta(request, engine, us, identity, file_id, "browse")
        outage: tuple[str, str] | None = None
        try:
            data = await us.read_bytes(file_id)
        except (UploadPathError, UploadNotFoundError):
            raise HTTPException(404, "no such uploaded file") from None
        except UploadUnavailableError as exc:
            outage = _outage_of(exc)
        except UploadUnreadableError as exc:
            raise _UploadRefused(_upload_refusal_kind(exc)) from None
        if outage is not None:
            raise _upload_unavailable(outage, "browse")  # after the handler: no chain link
        result = await asyncio.to_thread(
            browse_messages,
            data,
            spec=spec,
            message_type=message_type,
            control_id=control_id,
            limit=limit,
            offset=offset,
        )
        needle = None
        if spec is not None:
            needle = (
                {"kind": "substring", "shape": _needle_shape(spec.substring)}
                if spec.substring is not None
                else {"kind": "field_path", "field_path": spec.field_path}
            )
        await engine.store.record_audit(
            "upload.browse",
            actor=identity.username,
            detail=json.dumps(
                {
                    "file_id": file_id,
                    "needle": needle,
                    "message_type": message_type,
                    "control_id": control_id,
                    "matched": result.matched,
                    "scanned": result.scanned,
                }
            ),
            client=client_ip(request),
        )
        return UploadedMessagesResult(
            file_id=file_id,
            filename=meta.filename,
            messages=[
                UploadedMessageSummary(
                    index=m.index,
                    message_type=m.message_type,
                    control_id=m.control_id,
                    size=m.size,
                )
                for m in result.messages
            ],
            total_messages=result.total_messages,
            scanned=result.scanned,
            matched=result.matched,
            truncated=result.truncated,
        )

    @app.get("/uploads/{file_id}/messages", response_model=UploadedMessagesResult)
    async def browse_uploaded_file_get(
        request: Request,
        file_id: ResourceId,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.FILES_BROWSE)),
        field_path: str | None = Query(None, max_length=32),
        target: str = Query("both", pattern="^(raw|summary|both)$"),
        message_type: MessageTypeFilter | None = Query(None),
        control_id: ControlIdFilter | None = Query(None),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> UploadedMessagesResult:
        """List the file's split messages, filtered by the criteria that are safe on a URL.

        ``content`` and ``field_value`` are gone (BACKLOG #1184, ASVS 14.2.1) — the needle an operator
        types here is the same PHI-shaped term the content search takes, and the query string reaches
        the access log, the proxy log and browser history alike. Use
        ``POST /uploads/{file_id}/messages/search``. ``field_path`` stays: it is a structural locator."""
        return await browse_uploaded_file(
            request,
            file_id=file_id,
            engine=engine,
            identity=identity,
            field_path=field_path,
            target=target,
            message_type=message_type,
            control_id=control_id,
            limit=limit,
            offset=offset,
        )

    @app.post("/uploads/{file_id}/messages/search", response_model=UploadedMessagesResult)
    async def browse_uploaded_file_post(
        request: Request,
        file_id: ResourceId,
        criteria: UploadedMessageSearchRequest,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.FILES_BROWSE)),
    ) -> UploadedMessagesResult:
        """The needle-bearing shape of the browse above (BACKLOG #1184): same owner check, same step-up,
        same shape-only audit — the criteria arrive in the request BODY. A distinct ``/search`` path
        rather than a POST on ``/messages``, which would read as creating a message in the file."""
        return await browse_uploaded_file(
            request,
            file_id=file_id,
            engine=engine,
            identity=identity,
            content=criteria.content,
            field_path=criteria.field_path,
            field_value=criteria.field_value,
            target=criteria.target,
            message_type=criteria.message_type,
            control_id=criteria.control_id,
            limit=criteria.limit,
            offset=criteria.offset,
        )

    @app.post("/uploads/{file_id}/resend", response_model=UploadResendResult)
    async def resend_uploaded_message(
        request: Request,
        file_id: ResourceId,
        body: UploadResendRequest,
        engine: Engine = Depends(_get_engine),
        # Vault BACKLOG #2625: `messages:edit` beside `files:browse`, because this injects a message
        # and `files:browse` reads as, and is documented as, a read. `edit-resend` with a reroute is
        # the same power under `messages:edit` already, so no permission or role is new.
        identity: Identity = Depends(
            require_step_up_action(
                STEP_UP_ACTION_UPLOAD_RESEND, Permission.FILES_BROWSE, Permission.MESSAGES_EDIT
            )
        ),
    ) -> UploadResendResult:
        """Inject one message from an uploaded file INTO a chosen inbound connection (BACKLOG #125). Uses
        the DISTINCT inject path ``engine.inject_message`` (``enqueue_ingress``) — a fresh ``RECEIVED`` on
        the target inbound's channel — NOT ``reingress`` (which presupposes an origin row an uploaded file
        never had). The target inbound must be registered + running, and the caller channel-scoped to it.
        Step-up-gated + audited.

        TWO authorization axes, both enforced: the TARGET (per-channel ``can_access_channel`` on the
        inbound, 403) and the SOURCE file (owner-only, ASVS 8.2.2, 404). Without the source check the
        route is a two-step read of another operator's bodies — inject their message into an inbound you
        are authorized for, then read it as an ordinary message on your own channel."""
        us = _require_upload_store(request)
        # Cross-channel authorization: the inbound name is treated as a channel for per-channel RBAC, so a
        # scoped operator cannot inject PHI into an inbound they can't reach. 403 (target denied).
        if not identity.can_access_channel(body.to):
            await _audit_channel_denied(engine, identity, body.to, client_ip(request))
            raise HTTPException(403, f"not authorized to inject into inbound {body.to!r}")
        # BACKLOG #6589: the inject labels the message with this username, and the store refuses a
        # blank or padded one. A directory name is not held to the local username rule, so refuse it
        # here, after the channel check and before the upload is read or anything is injected, as a
        # 403 rather than the store's TypeError. The step-up proof is already spent by then. The
        # refusal writes an `upload.resend_reject` row, as the ingress guards' refusal does, so a
        # resend that main would have audited as `upload.resend` is never refused unrecorded.
        if not is_origin_actor(identity.username):
            reason = (
                "this account's username is blank or has surrounding whitespace, so it cannot"
                " label an injected message"
            )
            await engine.store.record_audit(
                "upload.resend_reject",
                actor=identity.username,
                channel_id=body.to,
                detail=json.dumps(
                    {
                        "file_id": file_id,
                        "index": body.index,
                        "to": body.to,
                        "phase": "origin_actor",
                        "reason": reason,
                    }
                ),
                client=client_ip(request),
            )
            _log.warning("upload.resend_reject: the acting username cannot label an inject")
            # `X-Refusal-Code` tells this 403 apart from the channel denial above, for a JSON
            # client and for the web console, which maps a bare 403 to that denial.
            raise HTTPException(
                403, reason, headers={"X-Refusal-Code": RESEND_USERNAME_REFUSAL_CODE}
            )
        rr = engine.registry_runner
        if rr is None or body.to not in rr.registry.inbound:
            raise HTTPException(404, f"no such inbound connection: {body.to}")
        try:
            if not rr.inbound_running(body.to):
                raise HTTPException(409, _inbound_down_detail(rr, body.to))
        except KeyError:
            raise HTTPException(404, f"no such inbound connection: {body.to}") from None
        # Object-level authorization on the SOURCE file, in ADDITION to the target-channel check above.
        await _authorized_upload_meta(request, engine, us, identity, file_id, "resend")
        outage: tuple[str, str] | None = None
        try:
            data = await us.read_bytes(file_id)
        except (UploadPathError, UploadNotFoundError):
            raise HTTPException(404, "no such uploaded file") from None
        except UploadUnavailableError as exc:
            outage = _outage_of(exc)
        except UploadUnreadableError as exc:
            raise _UploadRefused(_upload_refusal_kind(exc)) from None
        if outage is not None:
            raise _upload_unavailable(outage, "resend")  # after the handler: no chain link
        parts = await asyncio.to_thread(split_uploaded, data)
        if body.index >= len(parts):
            raise HTTPException(
                404, f"no message at index {body.index} (file has {len(parts)} messages)"
            )
        # BACKLOG #1911: the inject writes an INGRESS row directly, so run the target inbound's own
        # ceiling and declared-type checks first. An upload may be larger than one message may be.
        # Re-resolved rather than trusted from the check above: a reload during the awaits since then
        # may have dropped or retyped the inbound, and guarding with no inbound would fail open.
        target = rr.registry.inbound.get(body.to)
        if target is None:
            raise HTTPException(404, f"no such inbound connection: {body.to}")
        admitted = await _guard_resubmission(
            engine,
            identity,
            request,
            raw=parts[body.index],
            inbound=target,
            action="upload.resend_reject",
            channel_id=body.to,
            detail={"file_id": file_id, "index": body.index, "to": body.to},
        )
        client = client_ip(request)
        # Vault BACKLOG #2615: the same keyed digest an edit-resend row holds, of the injected body, so
        # the inject can be proved once retention and the upload's own deletion have taken the bytes.
        injected_digest = await asyncio.to_thread(
            audit_body_digests, engine.store.cipher(), injected=admitted
        )
        # The row commits with the injected message (BACKLOG #2624).
        mid = await engine.inject_message(
            channel_id=body.to,
            raw=admitted,
            source_type="upload",
            metadata=json.dumps({"upload_file_id": file_id, "upload_index": body.index}),
            audit=lambda new_mid: AuditAppend(
                "upload.resend",
                actor=identity.username,
                channel_id=body.to,
                detail=json.dumps(
                    {
                        "file_id": file_id,
                        "index": body.index,
                        "to": body.to,
                        "message_id": new_mid,
                        "origin": MessageOrigin.OPERATOR_UPLOAD.value,
                        "body_digest": injected_digest,
                    }
                ),
                client=client,
            ),
            actor=identity.username,
        )
        return UploadResendResult(
            file_id=file_id, index=body.index, to=body.to, message_id=mid, status="injected"
        )

    @app.delete("/uploads/{file_id}", response_model=UploadDeleteResult)
    async def delete_uploaded_file(
        request: Request,
        file_id: ResourceId,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.FILES_DELETE)),
    ) -> UploadDeleteResult:
        """Delete an uploaded file from the server (BACKLOG #126) — destructive + irreversible. Guarded
        by the path-traversal-safe ``file_id`` (a bad id 404s without a filesystem touch), step-up, an
        owner-only object check (ASVS 8.2.2 — another operator's file answers 404, and is never
        unlinked), and an ``upload.delete`` audit row.

        The check reads the metadata FIRST, because ``UploadStore.delete`` returns only after it
        has already unlinked the body and the sidecar — a check bolted onto that call would fire
        too late. The age-based retention sweep is deliberately owner-blind and unaffected.

        The ``upload.delete`` row records what this call removed (``UploadRemoval``), and none is
        written when it removed nothing (BACKLOG #5388 added item 3). A delete the store could not
        finish answers 409: a body another handle held open, with nothing removed, or a sidecar it
        could not remove. The latter's row is marked ``sidecar_kept``, and a retry that then
        removes only the sidecar is marked ``body_removed: false``; a sidecar already gone is
        marked ``sidecar_absent``. Storage that could not be reached answers 503: before any
        unlink, with no row; at the body unlink, with a row whose ``body_removed`` is
        ``"unknown"``, since a network filesystem may have applied it; and at the sidecar unlink,
        after the body went, as the 409 above, with the body's row.

        An override holder goes on to ``UploadStore.delete`` when the sidecar is refused. That call
        removes the kind it classes as never sealable, and refuses the rest (BACKLOG #2322)."""
        us = _require_upload_store(request)
        refused = False
        try:
            await _authorized_upload_meta(request, engine, us, identity, file_id, "delete")
        except _UploadSidecarRefused as exc:
            # A damaged or access-refused sidecar is read again by the store, which classes it as
            # the scan does and answers its own refusal (BACKLOG #5388, #5388 added item 2); the
            # flag would skip that read and answer the store-key refusal instead.
            refused = exc.upload_refusal == "locked"
        client = client_ip(request)
        actor = identity.username

        async def _delete_and_record() -> UploadedFileMeta:
            detail: str | None = None

            async def _unlink_then_row() -> UploadedFileMeta | UploadError:
                nonlocal detail
                unfinished_exc: UploadError | None = None
                removal: UploadRemoval
                try:
                    removal = await us.delete(file_id, sidecar_refused=refused)
                except UploadDeleteUnconfirmedError as exc:
                    if exc.meta is None:
                        return exc
                    # Whether the body went is not known, so the row says so; it never claims
                    # nothing was removed.
                    detail = json.dumps(
                        {
                            "file_id": exc.meta.file_id,
                            "size": exc.meta.size,
                            "body_removed": "unknown",
                            "sidecar_kept": True,
                        }
                    )
                    await engine.store.record_audit(
                        "upload.delete", actor=actor, detail=detail, client=client
                    )
                    return exc
                except UploadDeleteIncompleteError as exc:
                    if exc.removed is None or not exc.removed.removed_any:
                        # This call removed nothing, so no row is owed.
                        return exc
                    # This call removed the body, so the row is owed for it, though the delete
                    # is answered as unfinished.
                    removal, unfinished_exc = exc.removed, exc
                except (
                    UploadPathError,
                    UploadNotFoundError,
                    UploadUnavailableError,
                    UploadUnreadableError,
                ) as exc:
                    # Each is raised before anything is removed, so no row is owed, and a cancel
                    # landing meanwhile must not log one as lost. That includes the refusal of a
                    # body unlink that failed, which keeps the sidecar (BACKLOG #5388 added item
                    # 3). Returned, so the route still answers it.
                    return exc
                removed = removal.meta
                fields: dict[str, object] = {"file_id": removed.file_id, "size": removed.size}
                if not removal.sidecar_was_there:
                    fields["sidecar_absent"] = True
                elif not removal.sidecar_removed:
                    fields["sidecar_kept"] = True
                if not removal.body_removed:
                    fields["body_removed"] = False
                detail = json.dumps(fields)
                await engine.store.record_audit(
                    "upload.delete", actor=actor, detail=detail, client=client
                )
                return removed if unfinished_exc is None else unfinished_exc

            def _lost() -> str:
                if detail is not None:
                    return _lost_row("upload.delete", actor, detail)
                shown = _lost_row("upload.delete", actor, json.dumps({"file_id": file_id}))
                return f"{shown}; the delete had not returned, so the file may still be stored"

            # Vault BACKLOG #3740 item 1: the shutdown drain's cancel waits a bounded time for the
            # unlink and its row, and a row that does not land is logged at ERROR by file_id.
            outcome = await _write_through_cancel(_unlink_then_row(), _lost)
            if isinstance(outcome, UploadError):
                raise outcome
            return outcome

        # Vault BACKLOG #3178: the unlink and its row run as one operation that outlives the
        # request, so a deadline can no longer land between them and leave a removed file with no
        # row.
        outage: tuple[str, str] | None = None
        unfinished: str | None = None
        try:
            meta = await outliving.run(_delete_and_record(), "upload delete")
        except (UploadPathError, UploadNotFoundError):
            raise HTTPException(404, "no such uploaded file") from None
        except UploadDeleteIncompleteError as exc:
            unfinished = _UPLOAD_DELETE_IN_USE if exc.removed is None else _UPLOAD_PARTLY_DELETED
        except UploadUnavailableError as exc:
            outage = _outage_of(exc)
        except UploadUnreadableError as exc:
            raise _UploadRefused(_upload_refusal_kind(exc)) from None
        if unfinished is not None:
            # After the handler, so the store's error is on no chain.
            raise HTTPException(_UPLOAD_DELETE_INCOMPLETE_STATUS, unfinished)
        if outage is not None:
            raise _upload_unavailable(outage, "delete")  # after the handler: no chain link
        return UploadDeleteResult(file_id=meta.file_id, filename=meta.filename, deleted=True)

    # --- saved / layered Log-Search filter presets (BACKLOG #151, ADR 0136) --

    @app.get("/search/presets", response_model=SearchPresetList)
    async def list_search_presets(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require(Permission.MESSAGES_READ)),
    ) -> SearchPresetList:
        """List the caller's saved presets — names + timestamps only (NEVER the criteria; the
        PHI-shaped content term is returned only by the step-up-gated layered compose). Audited."""
        rows = await engine.store.list_search_presets(identity.user_id)
        await engine.store.record_audit(
            "preset.list",
            actor=identity.username,
            detail=json.dumps({"count": len(rows)}),
            client=client_ip(request),
        )
        return SearchPresetList(
            total=len(rows),
            presets=[
                SearchPresetInfo(
                    id=r["id"],
                    name=r["name"],
                    created_at=r["created_at"],
                    updated_at=r["updated_at"],
                )
                for r in rows
            ],
        )

    @app.post("/search/presets", response_model=SearchPresetCreateResult)
    async def create_search_preset(
        body: SearchPresetCreateRequest,
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.MESSAGES_READ)),
    ) -> SearchPresetCreateResult:
        """Create-or-replace a named preset for the caller. Persists a possibly-PHI-shaped criteria
        (encrypted at rest), so it is step-up-gated + audited (needle shape only). A malformed content
        needle is rejected up front (make_spec) so a bad preset can't be saved."""
        crit = body.criteria
        needle_shape: str | None = None
        # A lone field_value reaches make_spec too, so it is refused rather than saved unread (#6700).
        if sends_a_needle(crit.content, crit.field_path, crit.field_value):
            try:
                spec = make_spec(
                    content=crit.content,
                    field_path=crit.field_path,
                    field_value=crit.field_value,
                    target=crit.target,
                )
            except ContentSearchError as exc:
                raise HTTPException(400, str(exc)) from exc
            # From the spec, not the raw criteria: an all-whitespace content is not the needle.
            needle_shape = (
                _needle_shape(spec.substring) if spec.substring is not None else "field_path"
            )
        effective_id, replaced = await engine.store.upsert_search_preset(
            preset_id=uuid4().hex,
            # BACKLOG #1225: the OWNER KEY is the immutable Identity.user_id, never the reassignable
            # username. This is the WRITE the other three sites read; re-keying only the readers
            # would make every newly created preset invisible to its own creator.
            owner_user_id=identity.user_id,
            name=body.name,
            criteria=crit.model_dump_json(),
        )
        await engine.store.record_audit(
            "preset.create",
            actor=identity.username,
            detail=json.dumps(
                {
                    "id": effective_id,
                    "name": body.name,
                    "replaced": replaced,
                    "needle_shape": needle_shape,  # coarse class only — never the value
                }
            ),
            client=client_ip(request),
        )
        return SearchPresetCreateResult(
            id=effective_id, name=body.name, status="replaced" if replaced else "created"
        )

    @app.delete("/search/presets/{preset_id}", response_model=SearchPresetDeleteResult)
    async def delete_search_preset(
        preset_id: ResourceId,
        request: Request,
        engine: Engine = Depends(_get_engine),
        # BACKLOG #287 (ASVS 2.4.2): a state-changing DELETE, so it charges the admin-write floor.
        identity: Identity = Depends(require_paced(Permission.MESSAGES_READ)),
    ) -> SearchPresetDeleteResult:
        """Delete one of the caller's presets (owner-scoped). Audited."""
        deleted = await engine.store.delete_search_preset(
            preset_id=preset_id, owner_user_id=identity.user_id
        )
        if not deleted:
            raise HTTPException(404, f"no such preset: {preset_id}")
        await engine.store.record_audit(
            "preset.delete",
            actor=identity.username,
            detail=json.dumps({"id": preset_id}),
            client=client_ip(request),
        )
        return SearchPresetDeleteResult(id=preset_id, deleted=True)

    # BACKLOG #5523: when the layered search last logged each (preset, cause) refusal. One record per
    # pair per hour, as the store's tag-failure WARNING is; the route's audit row is written for
    # each refusal, best effort. The shared throttle, not a copy of it (item 27). Touched on the
    # event loop only.
    _layered_refusal_log = SealFailureThrottle(interval=3600.0, track_max=4096)

    @app.get("/search/layered", response_model=MessageSearchResults)
    async def layered_search(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.MESSAGES_READ)),
        presets: LayeredPresetIds = Query(..., max_length=1024),
        limit: int = Query(50, ge=1, le=500),
        scan_limit: int = Query(DEFAULT_CONTENT_SCAN_LIMIT, ge=1, le=MAX_CONTENT_SCAN_LIMIT),
    ) -> MessageSearchResults:
        """Recall + **layer** several of the caller's presets into one combined content search (ADR
        0136 §5). ``presets`` is a comma-separated list of the caller's preset ids (≤ 8). Their typed
        params AND-compose (metadata conflict → 400; exactly one content predicate) over the ADR 0046
        ``search_messages`` seam. Step-up-gated + PHI-hop-guarded + audited (needle shape only). The
        content term is loaded server-side from the encrypted preset column — it never round-trips."""
        enforce_phi_read_hop(request)
        enforce_phi_read_pacing(request, identity)  # step-up paces NON-GET only; this is a GET
        ids = [p.strip() for p in presets.split(",") if p.strip()]
        if not ids:
            raise HTTPException(400, "provide at least one preset id")
        if len(ids) > _MAX_PRESET_LAYERS:
            raise HTTPException(400, f"at most {_MAX_PRESET_LAYERS} presets may be layered")

        async def refuse(
            preset_id: str,
            refusal: HTTPException,
            cause: str,
            *,
            what: str = "preset",
            channel_id: str | None = None,
        ) -> HTTPException:
            # BACKLOG #5523: a refused recall of a stored preset writes the route's own audit row,
            # naming the caller, the preset, the status and the error class, never a cipher text or
            # a criterion. A refused content scan writes it too, with `preset_id` "scan" and
            # `what` naming it for the log, under the channel the layers composed. A drift
            # refusal also has the store's tag-failed row; this one records
            # who asked. The caller raises the refusal, after any except clause has ended. Best
            # effort, as the store's tag-failed row is: on a Vault Transit store the audit MAC is
            # Transit's, so during the outage the 503 arm answers, this write fails too, and the
            # refusal must still be the answer, not a 500.
            try:
                await engine.store.record_audit(
                    "preset.layered_search",
                    actor=identity.username,
                    channel_id=channel_id,
                    detail=json.dumps(
                        {
                            "presets": len(ids),
                            "refused": preset_id,
                            "status": refusal.status_code,
                            "cause": cause,
                        }
                    ),
                    client=client_ip(request),
                )
            except AUDIT_WRITE_DEFECTS as exc:
                # Inside the refusal set below, so caught first: they still mean a defect, and
                # the record says so (BACKLOG #5523). Not re-raised: a raise would replace the
                # refusal owed with a 500, the case write_audit_soft's docstring says to pass
                # defects=() for.
                failed = f"defect {type(exc).__name__}"
            except audit_write_errors() as exc:
                # The store-refusal set the other fail-soft audit writes catch.
                # write_audit_soft itself is not used: it logs the traceback, whose frames reach
                # the route frame's decrypted `criterias`. Names the refusal's own status and
                # cause, which the row would have held, at most once per preset, cause and failure
                # class per interval: an outage fails every write. Later failures in that window
                # leave no row and no log line.
                failed = type(exc).__name__
            except Exception as exc:  # noqa: BLE001 -- a defect must not replace the refusal owed
                # A backstop for a fault outside that set, a defect in the chain seal say: logged
                # the same way, by type name only, with no exc_info and no message text, so no
                # audit-write failure changes the 423, 503 or 400 answer.
                failed = f"defect {type(exc).__name__}"
            else:
                return refusal
            if _layered_refusal_log.due((preset_id, f"audit:{cause}:{failed}")):
                _log.error(
                    "layered search could not audit its refusal of %s %s (%s %s; %s)",
                    what,
                    preset_id,
                    str(refusal.status_code),
                    cause,
                    failed,
                )
            return refusal

        criterias: list[dict[str, Any]] = []
        for preset_id in ids:
            refusal: HTTPException | None = None
            cause = ""
            try:
                row = await engine.store.get_search_preset(
                    preset_id=preset_id, owner_user_id=identity.user_id
                )
            except (BlankCellError, NonTextCellError) as exc:
                # BACKLOG #5523: the store refused a NULL, empty or non-text criteria cell, or a
                # sealed one that opens to an empty value, which it never writes (audited and
                # logged there, and alerted on a keyed store), so it never reads as an empty filter
                # that would widen the search. Its own text: a keyless store has no integrity tag
                # for such a cell to fail.
                cause = type(exc).__name__
                if isinstance(exc, SealedBlankCellError):
                    shape = "criteria that open to an empty value"
                elif isinstance(exc, BlankCellError):
                    shape = "blank criteria"
                else:
                    shape = "non-text criteria"
                refusal = HTTPException(
                    423,
                    f"preset {preset_id} has {shape}, written outside the store, and cannot be used",
                )
            except CellTagError as exc:
                # BACKLOG #2593: the criteria fail their owner tag (alerted and audited), hold an
                # unmarked value (audited; the cipher alerted, BACKLOG #5650) or are corrupt
                # (logged); the store refused. The caller's own preset exists, so a refusal, never
                # a 500. Caught before CipherError, which it subclasses.
                cause = type(exc).__name__
                refusal = HTTPException(
                    423, f"preset {preset_id} failed its integrity check and cannot be used"
                )
            except CipherUnavailableError as exc:
                # BACKLOG #5523, as #3734 split the upload routes: the key service gave no verdict,
                # so a later try may succeed. Its text goes to the log only, as in uploads, and as
                # a str: the exception's traceback would reach this frame's decrypted `criterias`.
                # Once per preset and reason per interval, as the other arms log: an outage fails
                # every recall, and a changed reason is logged again (BACKLOG #5523).
                cause = type(exc).__name__
                if _layered_refusal_log.due((preset_id, f"{cause}:{exc}")):
                    _log.warning(
                        "layered search answered 503 on preset %s: %s", preset_id, str(exc)
                    )
                refusal = HTTPException(
                    503,
                    f"the store's key service could not open preset {preset_id}. Try again shortly",
                    headers={"Retry-After": str(TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS)},
                )
            except CipherError as exc:
                # BACKLOG #5523: a key or format problem the cipher raises as is, for example a
                # retired key that is not supplied, or a Vault Transit refusal other than the
                # value's AEAD tag (a key-version refusal, a 403). It answered 500. The type name
                # only: the cipher's text can echo fields cut from the stored value, and this cell
                # may have been written outside the store. ERROR, once per preset and error class
                # per interval. refuse() tries to write the route's audit row for each refusal; a
                # write that fails leaves no row, and its own ERROR is logged at most once per
                # preset, cause and failure class per interval. Transit's AEAD refusal of
                # a cell planted across owners is a CellTagError above (BACKLOG #5650). The outage
                # above is a WARNING: it says nothing about the cell.
                cause = type(exc).__name__
                keyless = isinstance(exc, KeylessSealedCellError)
                if _layered_refusal_log.due((preset_id, cause)):
                    # A keyless open is most likely a store-wide setting: the log names the
                    # store's key configuration, not one key source, since the cell may be a
                    # Transit one or a plant (BACKLOG #5523 item 7).
                    _log.error(
                        "layered search refused preset %s: %s",
                        preset_id,
                        f"{cause}; the store opened with no encryption key, so configure the "
                        "[store] key that sealed it, or treat the cell as written outside the store"
                        if keyless
                        else cause,
                    )
                refusal = HTTPException(
                    423,
                    f"preset {preset_id} is sealed, but this engine's store opened with no"
                    " encryption key, so it cannot be used; a store key that is not configured,"
                    " or a value written outside the store, can cause this"
                    if keyless
                    else f"preset {preset_id} cannot be opened with the store's keys and cannot be"
                    " used; a retired key that is not supplied, or a value written outside the"
                    " store, can cause this",
                )
            if refusal is not None:
                # Raised after the handler, so the refusal chains nothing (BACKLOG #1796): `from
                # None` would still leave the store's and the cipher's errors on __context__.
                raise await refuse(preset_id, refusal, cause)
            if row is None:
                raise HTTPException(404, f"no such preset: {preset_id}")
            # No chain (BACKLOG #2085): the decode error holds the criteria, which can quote a
            # content needle. json's RecursionError is this 400 too, not a 500. The old TypeError
            # arm is gone: get_search_preset returns the criteria through the cipher as a
            # non-blank str, and refuses a NULL, blank or non-text cell itself (BACKLOG #5523).
            # A store that broke that contract, a test double say, gets this 400, not a TypeError's
            # 500 (BACKLOG #5523).
            stored = row["criteria"]
            criteria, refused = (
                json_loads_or_refusal(stored) if isinstance(stored, str) else (None, "not text")
            )
            if refused is not None or not isinstance(criteria, dict):
                # BACKLOG #5523: the store writes criteria as a JSON object, so this was written
                # outside it. Logged, once per preset per interval, and audited each time.
                if _layered_refusal_log.due((preset_id, "malformed")):
                    _log.warning(
                        "layered search refused preset %s: its criteria are malformed", preset_id
                    )
                raise await refuse(
                    preset_id,
                    HTTPException(400, f"preset {preset_id} has malformed criteria"),
                    "malformed",
                )
            criterias.append(criteria)
        spec, meta = _compose_preset_layers(criterias, scan_limit=scan_limit)
        allowed = _scope(identity)
        # (gave no verdict, error class name, cause class name) of a cipher error from the scan.
        scan_refused: tuple[bool, str, str] | None = None
        try:
            result = await engine.store.search_messages(
                spec,
                channel_id=meta["channel_id"],
                status=meta["status"],
                message_type=meta["message_type"],
                control_id=meta["control_id"],
                limit=limit,
                allowed_channels=allowed,
            )
        except CipherError as exc:
            # BACKLOG #5523 item 3: the scan opens every candidate message, and the store raises a
            # cipher error there that it does not withhold. That answered 500. Classed as
            # GET /messages/{id} classes it (`gave_no_verdict`), not as the preset arm does: an
            # outage, or a plain CipherError from an OSError (a TLS failure, say) or an hvac error
            # other than Vault's 400 (a 403, a 504), is the key service, so a 503. Only names are
            # kept, and no local holds the cause past the handler: the cipher's text can echo
            # fields cut from the stored value or name the key, and its traceback reaches the
            # store frames that hold opened cells.
            scan_refused = (
                gave_no_verdict(exc),
                type(exc).__name__,
                "none" if exc.__cause__ is None else type(exc.__cause__).__name__,
            )
        if scan_refused is not None:
            # After the handler, so neither the log nor the refusal chains the cipher's error
            # (BACKLOG #1796). The error class and the cause class only, once per pair per
            # interval: the 503 at WARNING, as it is usually the key service's; a 413 can still be
            # an oversize cell's. Any other at ERROR.
            no_verdict, scan_cause, cause_class = scan_refused
            named = f"{scan_cause} (cause {cause_class})"
            due = _layered_refusal_log.due(("scan", f"{no_verdict}:{named}"))
            if no_verdict:
                if due:
                    _log.warning("layered search answered 503 on its content scan: %s", named)
                scan_refusal = HTTPException(
                    503,
                    "the store's key service could not open the messages this search scans."
                    " Try again shortly",
                    headers={"Retry-After": str(TEMPORARY_REFUSAL_RETRY_AFTER_SECONDS)},
                )
            else:
                # The value's, or a fault of the whole store: at least a Vault Transit 400 that is
                # neither the value's tag nor a key version the store does not hold, which a value
                # written outside the store can raise.
                if due:
                    _log.error("layered search refused its content scan: %s", named)
                scan_refusal = HTTPException(
                    423,
                    "a message this search scans cannot be opened with the store's keys, so the"
                    " search cannot run; a value written outside the store, or a damaged one, can"
                    " cause this",
                )
            # Audited as a preset refusal is, naming "scan" where a preset id would be.
            raise await refuse(
                "scan", scan_refusal, scan_cause, what="the content", channel_id=meta["channel_id"]
            )
        messages = [_summary(r) for r in result.rows]
        messages = [redact_unauthorized(m, identity) for m in messages]
        await engine.store.record_audit(
            "preset.layered_search",
            actor=identity.username,
            channel_id=meta["channel_id"],
            detail=json.dumps(
                {
                    "presets": len(ids),
                    **_search_audit_detail(spec, result, filters=dict(meta)),
                }
            ),
            client=client_ip(request),
        )
        # BACKLOG #5523: coalesced into summary_access after the route's own row, as
        # /messages/search does, so a layered recall is no way round the harvest signal (review
        # M-5). Counted post-redaction; note() writes nothing when both counts are zero, and is
        # skipped then, as the other call sites skip it.
        exposed, masked = count_exposed(messages), count_masked(messages)
        if exposed or masked:
            await request.app.state.summary_auditor.note(
                engine.store,
                identity.username,
                meta["channel_id"],
                exposed,
                time.time(),
                masked=masked,
            )
        return MessageSearchResults(
            messages=messages,
            scanned=result.scanned,
            matched=result.matched,
            truncated=result.truncated,
            limit=limit,
            scan_limit=spec.scan_limit,
        )

    # --- stats ---------------------------------------------------------------

    @app.get("/stats", response_model=StatsResponse)
    async def stats(
        engine: Engine = Depends(_get_engine),
        _user: Identity = Depends(require_monitoring_read(Permission.MONITORING_READ)),
    ) -> StatsResponse:
        # B11 (read-only, additive): the runner's empty-claim counters (idle-poll vs wake-fanout herd)
        # for the connection-scale harness. Default-zero when no runner is attached (graph-less engine).
        rr = engine.registry_runner
        ec = rr.empty_claims if rr is not None else None
        # Executor saturation (B11 wall #1): only populated when the harness installs the default-sized
        # boot-shim executor; None/absent otherwise, so production /stats is byte-identical.
        exec_depth, exec_busy = _executor_gauges(app)
        return StatsResponse(
            outbox_by_status=await engine.store.stats(),
            in_pipeline=await engine.store.in_pipeline_depth(),
            empty_claims=ec.total if ec is not None else 0,
            empty_claims_idle_poll=ec.idle_poll if ec is not None else 0,
            empty_claims_wake_fanout=ec.wake_fanout if ec is not None else 0,
            # BACKLOG #1270. getattr-with-default for the same reason the A1 counters below use it: an
            # older or alternative counter object reports 0 rather than 500ing the stats read.
            claim_lock_timeouts=getattr(ec, "claim_lock_timeouts", 0) if ec is not None else 0,
            claim_head_skips=getattr(ec, "claim_head_skips", 0) if ec is not None else 0,
            executor_queue_depth=exec_depth,
            executor_busy=exec_busy,
            # A1 live cost counters (read-only, additive). getattr-with-default so a backend without them
            # (or a future one) reports 0 rather than 500ing the stats read.
            committed_txns=getattr(engine.store, "committed_txns", 0),
            body_copies=getattr(engine.store, "body_copies", 0),
            fenced_writes=getattr(engine.store, "fenced_writes", 0),
            # #122 (ADR 0189). 0 with no runner attached, the same default the B11 counters take: a
            # graph-less engine has no claim gate to refuse anything at. getattr-with-default for the
            # same reason the counters above use it — an alternative or older runner object reports 0
            # rather than 500ing the whole stats read on one missing attribute.
            halted_claim_gate_hits=getattr(rr, "halted_claim_gate_hits", 0)
            if rr is not None
            else 0,
        )

    @app.get("/metrics")
    async def metrics_endpoint(
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_monitoring_read(Permission.MONITORING_READ)),
    ) -> Response:
        """Prometheus exposition (text/plain). Gated by monitoring:read like /stats — a scraper
        authenticates with a service token. Contains only aggregate counts/latency keyed by
        connection name + status — no PHI.

        A channel-scoped caller reads only its own inbounds' series, and no per-destination or
        latency series at all (BACKLOG #4346, the route build of #1152):
        :func:`~messagefoundry.api.metrics.scoped_snapshot` says why. A scraper that needs the
        whole estate is given the all-channels grant."""
        in_scope = identity.can_access_channel if identity.allowed_channels is not None else None
        return Response(
            content=await render_metrics(engine, in_scope=in_scope),
            media_type=METRICS_CONTENT_TYPE,
        )

    @app.get("/metrics/history", response_model=MetricsHistoryResponse)
    async def metrics_history(
        request: Request,
        _user: Identity = Depends(require_monitoring_read(Permission.MONITORING_READ)),
    ) -> MetricsHistoryResponse:
        """The in-memory metrics-history ring for the console trend charts (BACKLOG #76, ADR 0065
        amendment). Oldest-first samples of the outbound-row-by-status counts, fed by the ~1s /ws/stats
        sampler — **aggregate counts only, no PHI**, and no durable table (``store_schema`` stays false).
        Gated by ``monitoring:read`` like ``/stats``/``/metrics``."""
        history: MetricsHistory | None = getattr(request.app.state, "metrics_history", None)
        if history is None:
            return MetricsHistoryResponse(samples=[], capacity=0)
        return MetricsHistoryResponse(
            samples=[
                MetricsHistorySample(ts=s.ts, outbox_by_status=dict(s.outbox_by_status))
                for s in history.samples()
            ],
            capacity=history.capacity,
        )

    @app.get("/graph/edges", response_model=GraphResponse)
    async def graph_edges(
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_monitoring_read(Permission.MONITORING_READ)),
    ) -> GraphResponse:
        """The by-name data-flow graph (BACKLOG #76, ADR 0065 amendment): the **static Registry edge
        set** (:func:`messagefoundry.config.graph.build_wiring_graph` — the same inbound → router →
        handler → outbound extractor the ``graph --json`` CLI uses) joined with each connection node's
        **live status** from the ``RegistryRunner``. Read-only + ``monitoring:read``; it constructs **no**
        ``channel``/``route`` bundling object (CLAUDE.md §1), imports no ``pipeline/`` for the derivation,
        and carries **no** message body. A **channel-scoped** caller sees ONLY the inbound → router →
        handler subgraph reachable from their accessible inbound connections: every **shared-outbound**
        node, its live status, and every edge to/from it are **dropped entirely** — matching the
        connections dashboard, which shows a scoped user no destination (outbound) rows (an outbound
        spans channels, so its state can reflect another channel's downstream). An unscoped caller sees
        the whole estate."""
        # Local import: config.graph is a pure, stdlib-only tooling module (imports config only, never
        # api/ or pipeline/), so this stays a one-way api → config read with no pipeline dependency.
        from messagefoundry.config.graph import build_wiring_graph

        rr = engine.registry_runner
        if rr is None:
            return GraphResponse()
        reg = rr.registry
        # Off the event loop (#76 review): build_wiring_graph does blocking file open()+read()+ast.parse
        # over every router/handler defining module (a fresh cache per call), which must not stall the
        # loop on the 5s /ui/monitoring/live poll path. It only reads the Registry + the on-disk source
        # (no engine state), so it is thread-safe; the live per-node status is read via rr.* on the loop
        # AFTER the build (mirrors this file's asyncio.to_thread convention).
        graph = await asyncio.to_thread(build_wiring_graph, reg)

        def _inbound_status(name: str) -> str:
            ic = reg.inbound[name]
            if not ic.deployed:
                return "not_deployed"
            if rr.inbound_failed(name):
                return "failed"
            if rr.inbound_filtered(name):
                return "filtered"
            return "running" if rr.inbound_running(name) else "stopped"

        # Node set: every inbound/outbound connection + every router/handler, keyed by (kind, name).
        nodes: dict[tuple[str, str], GraphNode] = {}
        for name in reg.inbound:
            nodes[("inbound", name)] = GraphNode(
                name=name, kind="inbound", status=_inbound_status(name)
            )
        for name in reg.outbound:
            nodes[("outbound", name)] = GraphNode(
                # Gated (#1814) in _live_outbound_status: the inbound node beside it already
                # reads "stopped" on a down graph. reg is this route's snapshot, as for inbounds.
                name=name,
                kind="outbound",
                status=_outbound_display_status(rr, name, reg.outbound[name]),
            )
        for name in reg.routers:
            nodes[("router", name)] = GraphNode(name=name, kind="router", status=None)
        for name in reg.handlers:
            nodes[("handler", name)] = GraphNode(name=name, kind="handler", status=None)

        # The data-flow graph: a reply_from names an outbound but sends it nothing, so drawing it
        # would put a forward line against the reply's own flow (BACKLOG #5966).
        edges = [e for e in graph.edges if e.carries_data]

        # Per-channel RBAC (#76 review — SECURITY): a channel-scoped caller must NOT see shared-outbound
        # topology or its live status — an outbound spans channels, so its running/failed/filtered state
        # can reflect ANOTHER channel's downstream. This mirrors the connections dashboard EXACTLY, which
        # shows a scoped user NO destination (outbound) rows at all (see _connection_rows: `if scoped:
        # continue`). So a scoped user sees only the inbound → router → handler subgraph reachable from
        # their accessible inbound connections: the BFS never traverses INTO an outbound node (dropping
        # every shared-outbound node AND its handler→outbound edges), nor into a pass-through inbound the
        # caller can't access. An unscoped caller (allowed_channels is None) sees the whole estate.
        if identity.allowed_channels is not None:
            accessible_inbounds = {
                name for name in reg.inbound if identity.can_access_channel(name)
            }

            def _traversable(node: tuple[str, str]) -> bool:
                # Never cross into a shared outbound (the topology boundary); a router/handler is shared
                # code with no live status; a pass-through inbound target is only visible if accessible.
                kind, name = node
                if kind == "outbound":
                    return False
                if kind == "inbound":
                    return name in accessible_inbounds
                return True

            adjacency: dict[tuple[str, str], list[tuple[str, str]]] = {}
            for e in edges:
                adjacency.setdefault((e.source_kind, e.source), []).append(
                    (e.target_kind, e.target)
                )
            reachable: set[tuple[str, str]] = {("inbound", name) for name in accessible_inbounds}
            frontier = list(reachable)
            while frontier:
                node = frontier.pop()
                for nxt in adjacency.get(node, ()):
                    if nxt not in reachable and _traversable(nxt):
                        reachable.add(nxt)
                        frontier.append(nxt)
            # Outbound nodes are never in `reachable`, so both the outbound nodes AND every edge with an
            # outbound (or out-of-scope inbound) endpoint are dropped — no dangling edge to a hidden node.
            nodes = {key: node for key, node in nodes.items() if key in reachable}
            edges = [
                e
                for e in edges
                if (e.source_kind, e.source) in reachable and (e.target_kind, e.target) in reachable
            ]

        return GraphResponse(
            nodes=list(nodes.values()),
            edges=[
                GraphEdge(
                    source=e.source,
                    source_kind=e.source_kind,
                    target=e.target,
                    target_kind=e.target_kind,
                    provenance=e.provenance,
                )
                for e in edges
            ],
            dynamic=sorted(
                f"{kind}:{name}"
                # The data-flow view drops reply_from edges, so it drops what only they mark.
                for kind, name in graph.data_flow_dynamic
                if identity.allowed_channels is None or (kind, name) in nodes
            ),
        )

    # --- alerts config (read-only) -------------------------------------------

    @app.get("/alerts/rules", response_model=AlertsConfig)
    async def alerts_rules(
        request: Request,
        # Named `_user`, though read below: the console calls this handler by keyword across the
        # CoreHandlers seam, and the seam digest does not cover keyword names.
        _user: Identity = Depends(require(Permission.MONITORING_READ)),
    ) -> AlertsConfig:
        """Read-only view of the loaded [alerts] rules + transport config (ADR 0014). The engine is
        read for its graph's connection names; the store is touched only for the audit row below.
        No secrets: the webhook URL, SMTP password and username are never returned — transports are
        reported present-or-not. Gated by monitoring:read like /stats.

        A channel-scoped caller sees only the rules that name no connection outside its scope
        (BACKLOG #1152): ``connection`` is ``"*"`` or a name in its scope, and ``control_target``
        is unset or in its scope. Scope membership is exact text, so any other glob, such as
        ``IB_ACME_*``, is withheld.

        Which further rules such a caller is denied, and what it reads of each rule's ``id``, are
        stated once in ``docs/SECURITY.md``, in the ``GET /alerts/rules`` paragraph (BACKLOG
        #3378). The alert-instance reads and acts were left as they were on purpose, so a scoped
        operator keeps handling its listed outbound's alerts. The same paragraph says who decided
        that and on what reading of the owner's ruling.

        A read that withholds at least one rule writes an audit row; see
        :func:`_audit_alert_rules_withheld`."""
        alerts: AlertsSettings = (
            getattr(request.app.state, "alerts_settings", None) or AlertsSettings()
        )

        # Read from app.state, not a dependency: the console calls this handler across the seam.
        engine: Engine | None = getattr(request.app.state, "engine", None)
        rr = engine.registry_runner if engine is not None else None
        scoped = _user.allowed_channels is not None
        # An allowlist (BACKLOG #3378 item 4; the batch Manager's 2026-11-22 reading of the owner's
        # 2026-11-04 ruling that part 4 "stays strict"): a scoped caller reaches a name only when
        # it is in its scope AND an inbound of the deployment, the set the flag route's scope test
        # reads (on an engine shard, every engine shard's inbounds), AND not an outbound this
        # runner knows, a name declared on both sides included, since a rule on it can match the
        # outbound's events. Read once per scoped request.
        inbounds = rr.registry.inbound_names() if scoped and rr is not None else frozenset[str]()

        def reachable(name: str) -> bool:
            if not _user.can_access_channel(name):
                return False
            if not scoped:
                return True
            return rr is not None and name in inbounds and not rr.knows_outbound(name)

        def visible(rule: AlertRule) -> bool:
            if not (rule.connection == "*" or reachable(rule.connection)):
                return False
            if rule.control_target is not None and not reachable(rule.control_target):
                return False
            if not scoped:
                return True
            # restart_outbound acts on an outbound whatever the graph holds, a name that is also an
            # inbound and a "*" rule's firing connection included. An action or an event type with
            # no side recorded is withheld too, so a new one fails closed.
            if rule.control_action is not None and (
                _CONTROL_ACTION_SIDE.get(rule.control_action, "outbound") == "outbound"
            ):
                return False
            # The event-type rule is stated in docs/SECURITY.md (BACKLOG #3378, #8390).
            side = (
                "both"
                if rule.event_type == "any"
                else _ALERT_EVENT_SIDE.get(rule.event_type, "outbound")
            )
            return side != "outbound" and not (rule.connection == "*" and side == "both")

        rules = [r for r in alerts.rules if visible(r)]
        show_ids = not scoped

        config = AlertsConfig(
            webhook_configured=bool(alerts.webhook_url),
            webhook_timeout=alerts.webhook_timeout,
            webhook_allowed_hosts=list(alerts.webhook_allowed_hosts),
            email_configured=bool(alerts.email_smtp_host and alerts.email_from and alerts.email_to),
            email_smtp_port=alerts.email_smtp_port,
            email_use_tls=alerts.email_use_tls,
            email_recipient_count=len(alerts.email_to),
            smtp_allowed_hosts=list(alerts.smtp_allowed_hosts),
            realert_seconds=alerts.realert_seconds,
            # #138: report each alert-email template present-or-not (never the text in this allowlist view).
            email_subject_template_configured=bool(alerts.email_subject_template),
            email_body_template_configured=bool(alerts.email_body_template),
            email_html_template_configured=bool(alerts.email_html_template),
            rules=[
                AlertRuleInfo(
                    event_type=r.event_type,
                    connection=r.connection,
                    min_depth=r.min_depth,
                    min_oldest_seconds=r.min_oldest_seconds,
                    severity=r.severity.value,
                    transports=r.transports,
                    cooldown_seconds=r.cooldown_seconds,
                    # #146: report the COUNT of per-rule recipients, never the addresses (secret-guard parity).
                    recipient_count=len(r.recipients) if r.recipients else 0,
                    # #138 — the operator rule label ({rule_id}); withheld per the docstring (#3378)
                    id=r.id if show_ids else None,
                    id_withheld=not show_ids,
                    control_action=r.control_action,  # #144 — auto-remediation action
                    control_target=r.control_target,
                    mute=r.mute,  # #143 — static per-rule notification mute
                    escalate_tiers=len(r.escalate),  # #81 — occurrence-driven escalation tier count
                    schedule_configured=r.schedule
                    is not None,  # #81 — schedule-gated (present-or-not)
                )
                for r in rules
            ],
        )
        # After the answer is built, so a fault building it writes no row. Serialization through
        # response_model runs later, so a fault there still leaves the row. The console renders
        # after this returns, so the row records what was withheld, not that a page was seen.
        withheld = len(alerts.rules) - len(rules)
        if withheld:
            await _audit_alert_rules_withheld(request, _user, len(rules), withheld)
        return config

    # --- config provenance ---------------------------------------------------

    @app.get("/config/provenance", response_model=ConfigProvenance)
    async def config_provenance(
        engine: Engine = Depends(_get_engine),
        _user: Identity = Depends(require(Permission.MONITORING_READ)),
    ) -> ConfigProvenance:
        """Read-only provenance of the loaded config graph (ADR 0041 D1, item C): the content
        fingerprint + best-effort git commit captured at load, and whether the on-disk config has since
        DRIFTED. No PHI/secrets — a one-way hash + a commit sha; gated by ``monitoring:read`` like
        ``/status`` (no step-up). ``drift`` recomputes the on-disk fingerprint off the event loop and
        compares it to the loaded baseline. It is ``None`` when a graph is running and either digest
        could not be taken, so a read that compared nothing does not read as clean, and ``False``
        when no graph is running (vault BACKLOG #3765).

        ``reload_refused`` is :func:`_reload_refusal`, the rule the reload itself refuses on, so the
        console's Reload form follows the engine (BACKLOG #3189)."""
        reload_refused = _reload_refusal(_user)
        loaded = engine.loaded_config_fingerprint
        running = digest_coverage(loaded)
        if loaded is None or running is None:
            # No graph loaded yet, or fingerprint unavailable. A running graph with no baseline
            # compared nothing, which must not read as clean (vault BACKLOG #3765).
            return ConfigProvenance(
                loaded=False,
                drift=None if engine.registry_runner is not None else False,
                reload_refused=reload_refused,
            )
        drift: bool | None = None
        on_disk = None
        target = engine.running_config_dir
        if target is not None:
            # The one best-effort rule every load uses (vault BACKLOG #2597). A digest that could
            # not be taken reports no reading, which is not clean (vault BACKLOG #3765). What a
            # digest left out is a reading, and a difference in it is drift.
            current, _reason = await engine.fingerprint_bundle(target)
            if current is not None:
                # Constant-time (ASVS 11.2.4, BACKLOG #1167); a missing fingerprint reads as drift,
                # and so does a change in what a digest left out (vault BACKLOG #3765).
                on_disk = digest_coverage(current)
                drift = on_disk is None or not same_digest(on_disk, running)
        git_head = loaded.get("git_head")
        files = loaded.get("files")
        return ConfigProvenance(
            loaded=True,
            fingerprint=running.fold,
            git_head=git_head if isinstance(git_head, str) else None,
            files=files if isinstance(files, int) else None,
            drift=drift,
            left_out_files=len(left_out_of(running, on_disk)),
            reload_refused=reload_refused,
        )

    # --- engine + DB status --------------------------------------------------

    @app.get("/status", response_model=SystemStatus)
    async def system_status(
        request: Request,
        engine: Engine = Depends(_get_engine),
        _user: Identity = Depends(require_monitoring_read(Permission.MONITORING_READ)),
    ) -> SystemStatus:
        now = time.time()
        total = running = 0
        # BACKLOG #1741: the deployed inbounds that failed to build/bind at start (ADR 0031). The
        # console's nav heart reads these — without them it reported "ok" over an engine listening on
        # nothing. Names are scoped to the caller (see EngineInfo); the count is not.
        failed_in: list[str] = []
        # Engine-wide KPI roll-up (#93): combined inbound + outbound endpoint counts with a
        # running/stopped breakdown (vs channels_*, which count inbound only).
        conn_total = conn_running = conn_not_deployed = 0
        rr = engine.registry_runner
        if rr is not None:  # one "channel" per inbound connection
            # #233 (ADR 0111): a not-deployed connection is present in the registry but is NOT a lane
            # (never wired, never running). It is counted in its OWN bucket and EXCLUDED from the
            # running/stopped totals, so the split counts only lanes and the invariant
            # connections_stopped == connections_total - connections_running keeps meaning "deployed but
            # not up". A deliberately-not-deployed connection must never be tallied as a stopped one —
            # that is the exact confusion this state removes. channels_* (inbound-only) filters the same
            # way for the same reason.
            in_deployed = [name for name, ic in rr.registry.inbound.items() if ic.deployed]
            out_deployed = [name for name, oc in rr.registry.outbound.items() if oc.deployed]
            total = len(in_deployed)
            running = sum(1 for name in in_deployed if rr.inbound_running(name))
            # ADR 0031 start failures ONLY. A DR-parked connection (ADR 0048 / #61) lives in the
            # separate filtered set and is deliberately excluded: parking is a run-profile decision,
            # not a fault, and folding it in here would paint every DR-profiled engine degraded.
            # A parked feed whose CA a passive standby refused is in both, and counts as failed
            # here (vault BACKLOG #3263).
            # INBOUND-scoped: an outbound namesake's build failure must not count its healthy
            # inbound twin as failed (see wiring_runner's `Direction`).
            failed_in = [name for name in in_deployed if rr.inbound_failed(name) is not None]
            # outbound_running (not outbound_status) so the running/stopped split gates on the engine
            # actually running AND the lane neither operator-paused nor STOP-held (#5701) — consistent
            # with inbound_running's actually-started semantics (outbound_status reports "running" for
            # any non-paused, non-held lane even before start, which would over-count a
            # built-but-not-started runner).
            out_running = sum(1 for name in out_deployed if rr.outbound_running(name))
            conn_total = total + len(out_deployed)
            conn_running = running + out_running
            conn_not_deployed = (len(rr.registry.inbound) - len(in_deployed)) + (
                len(rr.registry.outbound) - len(out_deployed)
            )
        db = await engine.store.db_status()
        # Engine-wide msg/s: REUSE the recent_done rate window that already powers backlog_seconds — sum
        # every destination's completions in the last _RATE_WINDOW seconds, no second sampler. The view
        # is offset-adjusted (subtracts operator stats-resets) exactly like /connections.
        cm = await engine.connection_metrics_view(now=now, rate_window=_RATE_WINDOW)
        recent_done_total = sum(dm.recent_done for dm in cm.destinations.values())
        msgs_per_second = (recent_done_total / _RATE_WINDOW) if _RATE_WINDOW > 0 else 0.0
        kpis = EngineKpis(
            messages_total=db.messages,
            connections_total=conn_total,
            connections_running=conn_running,
            connections_stopped=conn_total - conn_running,
            connections_not_deployed=conn_not_deployed,
            messages_per_second=msgs_per_second,
        )
        # B11 connection-scale observability: the server-only connection-pool snapshot (acquire-wait
        # percentiles + size/idle occupancy). None on SQLite (no pool), so the payload is unchanged on
        # the default backend. Synchronous + cheap (cached counters + a histogram snapshot, no DB I/O).
        pool_status = engine.store.pool_status()
        pool = (
            PoolInfo(
                backend=pool_status.backend,
                max_size=pool_status.max_size,
                size=pool_status.size,
                idle=pool_status.idle,
                acquire_wait=PoolWaitInfo(
                    count=pool_status.acquire_wait.count,
                    p50_ms=pool_status.acquire_wait.p50_ms,
                    p95_ms=pool_status.acquire_wait.p95_ms,
                    p99_ms=pool_status.acquire_wait.p99_ms,
                    max_ms=pool_status.acquire_wait.max_ms,
                    mean_ms=pool_status.acquire_wait.mean_ms,
                ),
                # ADR 0114 sub-lever B: the out-of-pool dedicated claim holders (None unless
                # fifo_claim_prepared is effectively active) — additive, keeps the B11
                # connection-budget arithmetic honest about the store's real footprint.
                claim_pool=(
                    ClaimPoolInfo(
                        open=pool_status.claim_pool.open,
                        idle=pool_status.claim_pool.idle,
                        opened_total=pool_status.claim_pool.opened_total,
                        discarded_total=pool_status.claim_pool.discarded_total,
                    )
                    if pool_status.claim_pool is not None
                    else None
                ),
            )
            if pool_status is not None
            else None
        )
        # ADR 0114 AC-7's degraded gauge. Until this field existed the ONLY signal that the proc
        # claim path had fallen back to the shipped batch was a WARNING at store open — which is a
        # load-bearing part of why the gate could degrade in every deployment unnoticed. None unless
        # [store].fifo_claim_proc is on and the backend has the lever, so the payload is unchanged
        # by default. Synchronous + free (attributes the gate recorded once at open).
        cps = engine.store.claim_proc_status()
        claim_proc = (
            ClaimProcInfo(
                effective=cps.effective,
                degraded_reason=cps.degraded_reason,
                head_forms=dict(cps.head_forms),
            )
            if cps is not None
            else None
        )
        # App-log disk metering (#50), alongside the DB metrics. Blocking stat()s, so off the event
        # loop; it never raises, so /status does not either. `None` means stdout-only and NOTHING
        # else -- see LogInfo for the three states (BACKLOG #1563).
        logs = await asyncio.to_thread(_log_storage, getattr(request.app.state, "log_dir", None))
        # BACKLOG #1131 (Manager decision 2026-09-28, under the owner's lock-rows ruling): the log
        # directory's byte total counts the off-box tee's copy of every audit row, the hidden lock
        # rows included, so on a quiet instance it grows by exactly one line when a lock lands.
        # ``monitoring:read`` reaches this route and is held by the Auditor and the Operator, so the
        # total goes only to a caller who may read those copies. The free-space half stays: the
        # console's disk-full check reads it.
        if logs is not None and not reads_audit_copies_in_the_log(_user):
            logs = logs.model_copy(update={"size_bytes": None})
        # No-network version-update signal (#30, ADR 0026): the engine's latest local diff (version
        # strings only, no PHI). None when [update_check] is disabled / no pass has run — additive, so
        # the existing payload is unchanged when off.
        uc = engine.update_check_result
        update = (
            UpdateInfo(
                current_version=uc.current_version,
                pinned_version=uc.pinned_version,
                update_available=uc.update_available,
            )
            if uc is not None
            else None
        )
        return SystemStatus(
            engine=EngineInfo(
                version=__version__,
                uptime_seconds=max(0.0, time.time() - engine.started_at)
                if engine.started_at
                else 0.0,
                pid=os.getpid(),
                channels_total=total,
                channels_running=running,
                channels_stopped=total - running,
                outbox_by_status=await engine.store.stats(),
                channels_failed=len(failed_in),
                # Scoped to the caller: an unscoped identity (allowed_channels is None) sees every
                # name, a channel-scoped one only its own. `_user` keeps its historical underscore
                # because both console call sites pass it by keyword across the UI seam.
                channels_failed_names=[
                    name for name in failed_in if _user.can_access_channel(name)
                ],
                # BACKLOG #1609: a pooled stage whose claimer died reads healthy everywhere
                # else, so it is named here for the console's nav heart.
                stages_degraded=rr.degraded_stages() if rr is not None else {},
                # Vault BACKLOG #3008. A lookup belongs to no channel, so only an estate-wide
                # caller is shown the names; a channel-scoped one gets an empty list.
                fhir_lookups_failed=(
                    sorted(rr.degraded_fhir_lookups())
                    if rr is not None and _user.allowed_channels is None
                    else []
                ),
            ),
            kpis=kpis,
            db=DbInfo(
                path=db.path,
                size_bytes=db.size_bytes,
                disk_free_bytes=db.disk_free_bytes,
                disk_free_status=db.disk_free_status.value,
                journal_mode=db.journal_mode,
                messages=db.messages,
                events=db.events,
                # BACKLOG #1131: the whole-table count includes the hidden lock rows, so it goes only
                # to a caller who may read them (see the log size above).
                audit=db.audit if reads_audit_copies_in_the_log(_user) else None,
                synchronous=db.synchronous,
            ),
            logs=logs,
            log_sinks=_log_sink_health(),
            log_forwarder=_log_forwarder_health(),
            update=update,
            pool=pool,
            claim_proc=claim_proc,
        )

    # --- runtime log verbosity + redacted log-tail viewer (BACKLOG #171, ADR 0130) ----

    def _log_level_production(request: Request) -> bool:
        """The production tier the level control keys on (vault BACKLOG #2777). A tier this app cannot
        resolve counts as production, the strictest answer; ``serve`` always resolves it before the app
        exists, from the same ``[ai]``/``[security]`` settings stashed here."""
        ai = getattr(request.app.state, "ai", None) or AiSettings()
        prod = ai.derived_posture()
        return True if prod is None else prod

    def _log_level_info(request: Request, level: str, *, production: bool) -> LogLevelInfo:
        # ``levels`` is the set this instance ACCEPTS, so a client building a picker from it never
        # offers a level the PATCH would refuse on this posture.
        return LogLevelInfo(
            level=level,
            configured=getattr(request.app.state, "configured_log_level", None),
            levels=[
                name
                for name in LOG_LEVELS
                if not level_refused_on_production(name, production=production)
            ],
        )

    @app.get("/logging/level", response_model=LogLevelInfo)
    async def get_logging_level(
        request: Request,
        _: Identity = Depends(require(Permission.MONITORING_DIAGNOSE)),
    ) -> LogLevelInfo:
        """The current effective root log level, the startup ``[logging].level`` baseline a restart returns
        to, and the accepted level set — the read half of the runtime verbosity control (#171, ADR 0130).
        **Not PHI** (level names only); gated by ``monitoring:diagnose`` (the diagnostic tier). On a
        production instance the accepted set leaves out DEBUG (vault BACKLOG #2777)."""
        return _log_level_info(
            request, current_log_level(), production=_log_level_production(request)
        )

    @app.patch("/logging/level", response_model=LogLevelInfo)
    async def set_logging_level(
        request: Request,
        body: LogLevelUpdate,
        engine: Engine = Depends(_get_engine),
        # BACKLOG #287 (ASVS 2.4.2): a state-changing PATCH, so it charges the admin-write floor.
        identity: Identity = Depends(require_paced(Permission.MONITORING_DIAGNOSE)),
    ) -> LogLevelInfo:
        """Change the live root + uvicorn log level WITHOUT a restart (#171, ADR 0130). The override is
        **ephemeral**: a process restart re-asserts ``[logging].level``, and a ``/config/reload`` does NOT
        reset it (``configure_logging`` does not re-run there), so it survives a reload and resets only on
        restart. Gated by ``monitoring:diagnose``; an invalid level is a 400. The change is recorded as a
        ``logging_level_change`` audit row (old → new, actor) — level names only, no PHI.

        A production instance refuses DEBUG here exactly as ``serve`` refuses to start at it (vault
        BACKLOG #2777): the same predicate, keyed on the same production tier. That refusal is a 403
        naming the posture, leaves the level untouched, and is audited as
        ``logging_level_change_denied``. The denial row is best-effort, like ``cluster_stepdown_denied``:
        a store too sick to take it must not turn the refusal into a 500 that hides its reason."""
        previous = current_log_level()
        production = _log_level_production(request)
        try:
            applied = set_runtime_level(body.level, production=production)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except LogLevelRefused as exc:
            try:
                await engine.store.record_audit(
                    "logging_level_change_denied",
                    actor=identity.username,
                    detail=json.dumps(
                        {
                            "from": previous,
                            "requested": body.level.upper(),
                            "reason": "production_instance",
                        }
                    ),
                    client=client_ip(request),
                )
            except Exception as audit_exc:
                _log.warning(
                    "refused a DEBUG log level on a production instance but could not record the "
                    "logging_level_change_denied audit row: %s",
                    safe_exc(audit_exc),
                )
            raise HTTPException(403, str(exc)) from exc
        await engine.store.record_audit(
            "logging_level_change",
            actor=identity.username,
            detail=json.dumps({"from": previous, "to": applied}),
            client=client_ip(request),
        )
        return _log_level_info(request, applied, production=production)

    @app.get("/logs/tail", response_model=LogTailPage)
    async def get_logs_tail(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_phi_read(Permission.LOGS_VIEW)),
        limit: int = Query(200, ge=1, le=2000),
        offset: int = Query(0, ge=0),
    ) -> LogTailPage:
        """A paginated, **redacted** page of the newest application-log file's tail (#171, ADR 0130) — the
        in-console viewer. It picks and reads its file on its own terms, not the support bundle's
        (docs/DANGEROUS-FUNCTIONALITY.md section 7 has both rows). ``offset`` counts lines
        back from the END (``offset=0`` = the most recent ``limit`` lines).

        This is a genuine **new PHI read surface**: the app log is best-effort-redacted (a residual
        single-token identifier can survive), so it rides ``require_phi_read`` — folding the ADR 0092
        ``enforce_phi_read_hop`` data-path guard (a prod-PHI instance on an unproven-secure serve hop
        refuses to emit) + the per-actor anti-automation throttle — under the new ``logs:view`` permission,
        exactly like a message-detail read. Each served page writes a ``logs_view`` audit row counting how
        many lines were exposed (**metadata only, never the content**). Degrades gracefully to an empty,
        ``available=false`` page when no ``[logging].log_dir`` is configured or the file is unreadable.

        A channel-scoped caller is refused 403, with an ``auth.channel_denied`` row (BACKLOG #4346,
        the route build of #1152). A log line is not attributable to one channel, so there is
        nothing to narrow the page by; a reader who needs the log is given the all-channels grant."""
        await refuse_a_channel_scoped_reader(
            engine.store, identity, Permission.LOGS_VIEW, client_ip(request)
        )
        log_dir = getattr(request.app.state, "log_dir", None)
        # Blocking file read + redaction pass — off the event loop, like /status app-log metering.
        lines, total, available = await asyncio.to_thread(
            partial(
                _read_log_tail,
                log_dir,
                limit=limit,
                offset=offset,
                audit_copies=reads_audit_copies_in_the_log(identity),
            )
        )
        # Audit the redacted-log read like a message view (#171): actor + how many lines were exposed, never
        # the content. Only when something was actually served, so a poll of an empty/unconfigured tail
        # doesn't flood the chain.
        if lines:
            await engine.store.record_audit(
                "logs_view",
                actor=identity.username,
                detail=json.dumps({"lines": len(lines), "offset": offset, "total": total}),
                client=client_ip(request),
            )
        return LogTailPage(
            lines=lines, total_lines=total, offset=offset, limit=limit, available=available
        )

    # --- attested service-to-service identity (ADR 0083, #200 activation) ----
    # The ONLY route authenticated by a verified mTLS client cert instead of a bearer token: it lets a
    # peer service confirm the principal its certificate maps to (a service-mesh "whoami"). It is
    # deliberately non-PHI and non-step-up — require_service_cert admits the cert-identity plane, which
    # carries no second factor and must never reach the interactive / PHI surface. Under stock uvicorn (no
    # mTLS + no cert-identity map) no cert ever surfaces, so this 401s: byte-identical to before.

    @app.get("/service/identity")
    async def service_identity(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_service_cert(Permission.MONITORING_READ)),
    ) -> dict[str, object]:
        """Echo the MessageFoundry principal that this request's verified client certificate maps to
        (username + granted roles). Non-PHI, read-only; used by a peer service to confirm its cert-identity
        wiring end-to-end. Returns 401 when no mapped/verified client cert is presented (deny-by-default).

        #200 residual (ADR 0083/0092): a successful mTLS cert authentication is recorded in the tamper-
        evident audit chain (``service_cert_auth``) so intra-service auth is not a silent admission — an
        operator can see which principal a peer service's certificate authenticated as, and when. The
        audit carries only the mapped username + the auth plane (never a cert body / PHI)."""
        await engine.store.record_audit(
            "service_cert_auth",
            actor=identity.username,
            detail=json.dumps({"auth": "mtls-client-cert", "route": "/service/identity"}),
            client=client_ip(request),
        )
        return {
            "username": identity.username,
            "roles": sorted(role.value for role in identity.roles),
            "auth": "mtls-client-cert",
        }

    # --- cluster observability (Track B Step 7) ------------------------------

    @app.get("/cluster/status", response_model=ClusterStatus)
    async def cluster_status(
        engine: Engine = Depends(_get_engine),
        _user: Identity = Depends(require(Permission.MONITORING_READ)),
    ) -> ClusterStatus:
        """This node's cluster posture: id, whether it's clustered, whether it's the leader, its
        active-passive role, and the cached config version. All cheap in-memory coordinator gates — no DB
        round-trip. Single-node (NullCoordinator) reports clustered=false, is_leader=true,
        role="single-node", config_version=0, owns_lease_row=false.

        ``owns_lease_row`` is the coordinator's ``may_own_lease_row()`` (BACKLOG #1988), whose
        Protocol docstring says what it means."""
        c = engine.coordinator
        clustered = c.is_clustered()
        is_leader = c.is_leader()
        role = "single-node" if not clustered else ("primary" if is_leader else "standby")
        return ClusterStatus(
            node_id=c.node_id,
            clustered=clustered,
            is_leader=is_leader,
            role=role,
            config_version=c.config_version_cached(),
            owns_lease_row=c.may_own_lease_row(),
        )

    @app.get("/cluster/nodes", response_model=ClusterNodeList)
    async def cluster_nodes(
        engine: Engine = Depends(_get_engine),
        _user: Identity = Depends(require(Permission.MONITORING_READ)),
    ) -> ClusterNodeList:
        """Cluster membership: one row per known node with liveness + derived leadership, plus the single
        leader's node_id and the authoritative leadership-lease state (owner + expiry). One-to-two DB
        reads on a real cluster (the shared ``nodes`` table + the ``leader_lease`` row); single-node
        synthesizes one self-entry with no DB."""
        c = engine.coordinator
        members = await c.cluster_members()
        nodes = [
            ClusterNode(
                node_id=m.node_id,
                host=m.host,
                pid=m.pid,
                status=m.status,
                started_at=m.started_at,
                last_seen=m.last_seen,
                is_leader=m.is_leader,
                acquire_delay_seconds=m.acquire_delay_seconds,
                promotable=m.promotable,
                fresh=m.fresh,
            )
            for m in members
        ]
        leader = next((n.node_id for n in nodes if n.is_leader), None)
        lease_owner, lease_expires_at = await c.leadership_lease()
        return ClusterNodeList(
            nodes=nodes,
            leader_node_id=leader,
            lease_owner=lease_owner,
            lease_expires_at=lease_expires_at,
        )

    # --- cluster control plane: planned failover (ADR 0056 slice 1) ----------

    @app.post("/cluster/stepdown", response_model=ClusterStepdownResult)
    async def cluster_stepdown(
        request: Request,
        engine: Engine = Depends(_get_engine),
        identity: Identity = Depends(require_step_up(Permission.CLUSTER_CONTROL)),
        body: ClusterStepdownRequest | None = Body(default=None),
    ) -> ClusterStepdownResult:
        """**Planned failover**: make this node release its leadership lease so a standby promotes
        (maintenance drain, ADR 0056). The node keeps running and heartbeating, demoted to standby —
        this is not a shutdown.

        Gated by the dedicated ``cluster:control`` permission (ADMINISTRATOR only, never assignable to
        a custom role) behind ``require_step_up``, which is the composite the ADR's decision table asks
        for: it charges the per-actor admin-write pacing floor, then the TOTP MFA gate, then the
        new-client-IP signal and the credential-recency window. The three high-impact write neighbours
        (``config:deploy``, ``messages:replay``, ``messages:purge``) sit behind the same wrapper.

        Statuses: ``400`` not clustered (refused BEFORE the coordinator is touched — there is no lease
        and no standby, and ``force`` does not change that); ``412`` no other promotable node has a
        fresh heartbeat, so nothing could take the lease (BACKLOG #1509) — the ONLY refusal ``force``
        overrides; ``409`` this node neither held leadership nor owned a lease row to release — the
        caller resolves the leader from ``GET /cluster/nodes`` first, and see the note below on the
        one case where a ``409`` IS the successful answer; ``403`` missing permission / step-up /
        MFA; ``503`` engine not started, authentication not configured, a membership read that
        raised, or one of the two drain conditions below.

        **Why ``412`` and not a second ``409``.** ``409`` already says "you addressed the wrong node",
        and after a ``release-unconfirmed`` it can even be the failover succeeding. A no-sibling refusal
        is neither: the node addressed may be exactly the right one, and the remedy is to start a
        promotable node or send ``force``. A caller that branches on the status must not be sent off to
        find another leader. ``400`` and ``422`` say the request was malformed, which it is not, and
        this handler keeps ``503`` for a store or a lock that did not answer. RFC 9110 writes ``412``
        for conditions carried in request headers; here the precondition is the cluster's, and
        ``force`` is how a caller waives it.

        **The membership read runs before the release and outside the coordinator's leadership lock.**
        So it adds a round trip to the request but never lengthens the critical section
        ``acquire_leadership_lock`` bounds at the fence timeout. It is ONE read: the ``412`` decision
        and ``new_leader_eligible`` both come from it, and it is taken even under ``force`` because that
        answer is still reported. If the read raises, the reply is a ``503`` reading
        ``members-unreadable`` that changed nothing, whatever ``force`` says. A read that hangs instead
        is cut off by ``RequestTimeoutMiddleware``, like any other request. The check is point-in-time:
        a sibling that dies after the read still counted.

        **The ``503`` list above is "at least", not an enumeration, and the difference is load-bearing
        for anyone reading a `503` off a real deployment.** ``RequestTimeoutMiddleware`` is registered
        unconditionally on this app and answers ``503`` from OUTSIDE this handler at
        ``DEFAULT_REQUEST_TIMEOUT_SECONDS``, with a body naming no route. Recorded on BACKLOG #1494;
        the membership read and the two drain conditions below are the only three this handler itself
        raises.

        **An absent audit row RULES OUT this handler's own ``503``s; it does not identify the timeout.**
        All three of its ``503`` arms call ``_denied`` before they raise, so a ``503`` carrying no
        ``cluster_stepdown_denied`` row is none of them. The converse does not follow, and an earlier
        revision of this docstring asserted it. At least three other causes share that same empty
        trail: the ``engine not started`` and ``authentication is not configured`` ``503``s named above
        are raised by the DEPENDENCIES (``_get_engine``, ``require_step_up``), so this body never runs
        and neither writes a row of either kind; and ``_denied`` is deliberately best-effort, so a store
        too sick to take the row leaves one of those refusals looking exactly like one that never
        reached the handler. Diagnose from the response body, which differs on every one of them, and
        read the audit trail as corroboration rather than as the discriminator.

        **The two drain ``503``s are different answers and must not share a sentence.** An earlier build gave
        both raise sites one body ("could not release leadership; it is still the leader") and one audit
        reason, which was false of each in a different way.

        * ``StepdownLockTimeout`` → reason ``lock-timeout``. The coordinator's leadership lock was still
          held at the fence timeout, so **nothing ran**: no lease row was read or written and nothing
          was demoted. It fires before any leadership is consulted, so it can come back from a node that
          leads nothing — this branch asserts nothing about who the leader is.
        * ``StepdownReleaseUnconfirmed`` → reason ``release-unconfirmed``. This node **has** demoted
          itself and **this call armed its claim pause** — both hold on every branch that reaches the
          raise, because the pause is armed on the coordinator's ``may_own_lease_row()`` and the
          write is only attempted under the same condition. What it could not confirm is whether the
          write expiring its lease row committed. A lost response to a committed ``UPDATE`` is
          indistinguishable from an ``UPDATE`` that never ran, so the body is conditional: saying "it
          is still the leader" is right on one branch and, on the other, sends an operator to fix a
          cluster that is already failing over correctly.

          **What this branch must NOT say is that a teardown just started.** The demotion edge fires
          under ``was_leader or lease_released`` — in ``DbCoordinator.step_down_leadership`` and
          identically in its SQL Server twin, the only two that reach this raise. On this branch the
          write did not return, so ``lease_released`` is false, and ``was_leader`` a RETRY has already
          cleared, so a repeat refusal signals nothing new and an earlier body claiming otherwise was
          false on exactly that branch. The body therefore describes the demotion teardown as a mechanism — it
          runs on the graph supervisor, not in this call — rather than asserting one began here.

        Both map to ``503`` because both are environment conditions, which is what the neighbouring DR
        endpoints and the ADR's own contract give that status.

        **A retry after a ``release-unconfirmed`` ``503`` is answered by the lease ROW, not the flag
        (BACKLOG #1508).** The first call already cleared the in-memory flag, so the retry reports
        ``was_leader=false`` and re-sends the owed owner-scoped write. If the row still names this node,
        the write matches it and the retry answers ``200`` with ``lease_released=true``: the drain is
        done. If a standby acquired first, the row names the standby, the write matches nothing and
        the retry answers ``409``. **That ``409`` is the failover having worked.** Do not take the
        ``409``'s generic remedy here and step down whichever node ``GET /cluster/nodes`` now names as
        leader: that is the healthy successor, and draining it undoes the failover. A retry reaches
        the write only once the membership read and the ``412`` check above let it through, so while
        the store is still failing it answers ``members-unreadable`` and re-sends nothing.

        **Each retry that releases the row re-arms the claim pause** for another two
        ``heartbeat_seconds`` plus the longest promotable sibling's ``acquire_delay_seconds``
        (BACKLOG #1986), so a node an operator keeps retrying stays drained. That is the intent
        of the call, and it does not slow a standby: the pause gates only this node's own claim.
        Either way the confirmation is the lease moving in ``GET /cluster/nodes``, not the status
        code.

        **Which refusals get their own audit row.** Only the ones this body reaches. ``require_step_up``
        records at least the permission 403 as ``auth.permission_denied``, the MFA 403 as
        ``auth.mfa_denied``, and the step-up 403 and the pacing 429 as ``auth.gate_refused``
        (BACKLOG #1197). The body never runs on any gate refusal, so a second denied row there
        would double-count, and the gate refusals that write no row stay the gate's to record. The ``409`` needs none
        either — the ``cluster_stepdown`` row written from the coordinator's return already reads
        ``was_leader: false, lease_released: false``, which IS the refusal. That leaves the
        not-clustered ``400``, the no-sibling ``412`` and the three ``503``s, which nothing else would
        record.
        """
        c = engine.coordinator

        async def _denied(reason: str, exc: Exception | None = None) -> None:
            """One shape for every refusal this handler records, so they cannot drift apart field
            by field. The DISCRIMINATOR stays at the call site: each refusal supplies its own reason
            and raises its own body, because that is exactly the distinction a shared arm lost once.

            **The audit write is best-effort here, and the refusal is not, because on one arm THE
            STORE IS WHAT FAILED.** ``release-unconfirmed`` is raised only when the lease-expiring
            write did not return, and on Postgres ``build_coordinator`` hands the coordinator the
            store's own pool — the same pool ``record_audit`` borrows — so that arm issues its audit
            round trip against the connection whose failure produced the refusal. Letting it raise
            would unwind past the ``raise HTTPException(503)`` below and hand the caller the
            catch-all's bare ``500 internal error``: no status the caller can act on, no reason, and
            none of the remedy text, on a node that has already cleared its leadership flag and may
            still own a live lease no standby can take. The row is lost either way — a store that
            cannot take it on this path cannot take it on that one — so the guard trades nothing for
            the composed answer. A failed write is logged with its reason rather than dropped
            silently, and ``CancelledError`` is not an ``Exception``, so a request deadline still
            unwinds this handler as before."""
            detail = {"node_id": c.node_id, "reason": reason}
            if exc is not None:
                detail["error"] = safe_exc(exc)
            try:
                await engine.store.record_audit(
                    "cluster_stepdown_denied",
                    actor=identity.username,
                    channel_id=None,
                    detail=json.dumps(detail),
                    client=client_ip(request),
                )
            except Exception as audit_exc:
                _log.warning(
                    "cluster: node %s refused a stepdown (%s) but could not record the "
                    "cluster_stepdown_denied audit row: %s",
                    c.node_id,
                    reason,
                    safe_exc(audit_exc),
                )

        if not c.is_clustered():
            # Single-node: no lease to release, no standby to take over, so nothing for force to
            # override. Gated here, before the coordinator, so the answer never depends on a
            # NullCoordinator's no-op. is_clustered() can answer "is there a lease at all"; whether
            # anything could TAKE the lease is the membership read below (BACKLOG #1509).
            await _denied("not-clustered")
            raise HTTPException(
                400, f"node {c.node_id} is not clustered; there is no lease to release"
            )
        try:
            members = await c.cluster_members()
        except Exception as exc:
            # As broad as the coordinators' own pool handling, for their reason: both read through the
            # store's pool, whose driver exceptions are not importable here without the optional
            # extras. CancelledError is not an Exception, so a request deadline still unwinds. Nothing
            # has been attempted yet, so this arm, like lock-timeout, asserts nothing about who leads.
            _log.warning(
                "cluster: node %s could not read cluster membership for a stepdown: %s",
                c.node_id,
                safe_exc(exc),
            )
            await _denied("members-unreadable", exc)
            raise HTTPException(
                503,
                f"node {c.node_id} could not read cluster membership to check for a promotable "
                "sibling, so it did not start the stepdown: nothing was released or demoted and "
                "this call changed nothing. Retry, and if it repeats, look at the store connection.",
            ) from exc
        new_leader_eligible = has_promotable_sibling(members, c.node_id)
        force = body.force if body is not None else False
        if not new_leader_eligible and not force:
            # The drain would leave nothing able to take the lease. force waives this refusal and no
            # other: the 400 above has no lease to release, and the 409 below still comes from what
            # the release returned.
            await _denied("no-promotable-sibling")
            raise HTTPException(
                412,
                f"node {c.node_id} has no other promotable node with a fresh heartbeat, so stepping "
                "it down would leave nothing able to take the lease; this call changed nothing. "
                "Start a promotable node and retry once GET /cluster/nodes shows it fresh, or send "
                '{"force": true} to drain this node anyway. A forced drain does not stay drained: '
                "if no other node takes the lease, this node renews it on its first tick after "
                "the two-heartbeat stepdown pause.",
            )
        # Deliberately NO is_leader() pre-read. The release itself reports whether this node held
        # leadership, and that returned value is the only thing audited or reported: a fence or a
        # lost-lease tick between a pre-read and the release would otherwise record was_leader=true for
        # an action that released nothing (ADR 0056, "Audit the return value, not a pre-read").
        #
        # The same membership read sizes the claim pause (BACKLOG #1986). The release stamps the
        # lease expiry with the DB clock's now, so a delayed sibling may take it only after its delay,
        # and this node must not reclaim before then.
        try:
            outcome = await c.step_down_leadership(
                sibling_acquire_delay_seconds=longest_promotable_sibling_delay(members, c.node_id)
            )
        except StepdownLockTimeout as exc:
            # NOTHING RAN. No lease row was read or written, nothing was demoted, and — because the
            # handler takes no is_leader() pre-read — this node may lead nothing at all. So this arm
            # asserts no leadership: it names the lock and the bound, which is all that is known.
            await _denied("lock-timeout", exc)
            raise HTTPException(
                503,
                f"node {c.node_id} could not start a stepdown: its leadership lock was still held "
                "when the fence timeout ran out, so nothing was read, written or demoted and this "
                "call changed nothing. Retry, and if it repeats, look at the store connection.",
            ) from exc
        except StepdownReleaseUnconfirmed as exc:
            # THE NODE HAS ALREADY STOOD DOWN; what is unknown is the write. Record that, not a
            # stepdown — but do not claim the certainty the old body did ("it is still the leader"),
            # because a lost response to a committed UPDATE reads identically here to an UPDATE that
            # never ran, and on the committed branch a standby is promoting while this is read.
            #
            # NOR does this body say the node "stopped serving", which an earlier one did. The
            # demotion edge is Engine._on_demote_edge, whose whole body is _graph_wake.set() and whose
            # docstring says it deliberately does NOT set the runner's _stop. The teardown runs later,
            # on the graph supervisor task, via Engine._stop_graph. An operator told "stopped serving"
            # would begin maintenance on a node still bound to its port and still ACKing.
            #
            # NOR does it say the listeners keep accepting until teardown COMPLETES, which the
            # replacement body said and which the ordering refutes. RegistryRunner._teardown_body runs
            # the source stop LAST of the three BOUNDED demote phases (_quiesce_workers_demote,
            # _quiesce_dispatchers_demote, _stop_sources_demote — each taking its own share of the
            # budget, 0.7/0.7/0.3, so the SHARES are bounded and their sum is not the budget), and only
            # then reaches the unbounded connector-close, executor-shutdown and sandbox-close phases.
            # MLLP, TCP, HTTP and X12 each call server.close() in their stop()'s SYNCHRONOUS prologue,
            # so accept stops on the first loop pass of that phase — earlier than "until it completes",
            # not later. What survives is weaker and is what the body now says: the phase is bounded,
            # an overrunning source is ABANDONED rather than cancelled, DICOM releases its port inside
            # the call that gets abandoned, and established connections drain afterwards. So the node
            # is still not quiescent — for different reasons than the sentence gave.
            #
            # And the body must not claim a teardown started ON THIS CALL: _fire_on_demote runs only
            # when the outcome drained something, and on this arm the write did not return, so only
            # `was_leader` could be true, and a retry of an owed write has already cleared it.
            await _denied("release-unconfirmed", exc)
            raise HTTPException(
                503,
                f"node {c.node_id} has cleared its leadership flag, but could not confirm that its "
                "leadership lease was expired; it may still own a live lease no standby can take. "
                "Demotion tears the graph down on another task, not in this call: the listener stop "
                "runs under its own bounded share of the demotion budget, ahead of the unbounded "
                "phases (connector close, executor shutdown, sandbox close), and a listener that "
                "overruns that share is abandoned rather than cancelled while its established "
                "connections drain in the background. Re-run the stepdown — a retry re-sends that "
                "write — then confirm the "
                "lease has moved in GET /cluster/nodes AND that this node's connections are quiet "
                "before starting maintenance. This status code never means the node is quiescent.",
            ) from exc
        result = ClusterStepdownResult(
            node_id=c.node_id,
            was_leader=outcome.was_leader,
            released_at=outcome.released_at,
            lease_released=outcome.lease_released,
            new_leader_eligible=new_leader_eligible,
            force=force,
        )
        # The audit detail IS the response body, so the two cannot drift apart field by field.
        await engine.store.record_audit(
            "cluster_stepdown",
            actor=identity.username,
            channel_id=None,
            detail=json.dumps(result.model_dump()),
            client=client_ip(request),
        )
        # 200 when EITHER fact holds (BACKLOG #1508): a self-fenced node no longer holds the gate but
        # did own a live row, and releasing that row IS the drain the caller asked for.
        if not outcome.drained:
            raise HTTPException(
                409, f"node {c.node_id} is not the current leader and owns no lease row to release"
            )
        return result

    # --- third-tier DR standby (#61, ADR 0048) -------------------------------

    @app.get("/dr/status", response_model=DrStatus)
    async def dr_status(
        engine: Engine = Depends(_get_engine),
        _user: Identity = Depends(require(Permission.MONITORING_READ)),
    ) -> DrStatus:
        """This box's third-tier DR posture (#61, ADR 0048): whether it is a DR standby at all
        (``[dr].enabled``), whether it is currently serving under the DR run-profile, the priority
        threshold, and the activation mode (always ``manual`` this slice). Read-only — gated by
        ``monitoring:read`` (carries no PHI)."""
        dr = engine.dr_settings
        return DrStatus(
            enabled=dr.enabled,
            active=engine.dr_active,
            threshold=dr.priority_threshold.value,
            activation_mode=dr.activation_mode.value,
            failures=list(engine.dr_activation_failures),
        )

    @app.get("/service/status", response_model=ServiceStatusInfo)
    async def service_status(
        request: Request,
        _user: Identity = Depends(require(Permission.MONITORING_READ)),
    ) -> ServiceStatusInfo:
        """The engine's own hosting-service (NSSM) run state (L6a, ADR 0065). Default OFF: when
        ``[service].report_status`` is false, no ``sc query`` runs and ``state='disabled'``. When on,
        runs a **read-only, unprivileged** ``sc query <validated name>`` **off the event loop** — no
        control, no path input, no shell, no elevation. Read-only, ``monitoring:read``; no PHI."""
        cfg: ServiceStatusSettings = (
            getattr(request.app.state, "service_settings", None) or ServiceStatusSettings()
        )
        if not cfg.report_status:
            return ServiceStatusInfo(enabled=False, state="disabled", service_name=cfg.service_name)
        state = await query_service_state(cfg.service_name)
        return ServiceStatusInfo(enabled=True, state=state, service_name=cfg.service_name)

    @app.post("/dr/activate", response_model=DrActionResult)
    async def dr_activate(
        engine: Engine = Depends(_get_engine),
        # Step-up, like the planned failover on POST /cluster/stepdown (vault BACKLOG #2581): a site
        # promotion runs the operator's takeover hook and binds the priority listeners, so it asks
        # for a fresh credential proof and takes the new-client-address check that proof carries.
        identity: Identity = Depends(require_step_up(Permission.DR_OPERATE)),
        body: DrActivateRequest | None = Body(default=None),
    ) -> DrActionResult:
        """**Manually promote** this DR standby (#61, ADR 0048). Gated by the dedicated ``dr:operate``
        permission (held by ADMINISTRATOR — NOT a reuse of ``connections:control``) behind
        ``require_step_up``, and audited (every action + every abort via ``auth/service.py``'s
        ``record_audit``). The fixed ordering is
        cold-seed restore-verify (**fail-closed** if the KeyProvider/DEK is unavailable at the DR site) →
        a new audit-chain segment → acquire-VIP-or-abort → serve under the DR run-profile. An optional
        ``{"archive": "<path>"}`` body overrides ``[dr].seed_archive`` (the runbook may pass the chosen
        #60 backup). A request may name only an archive under ``[dr].seed_dir``; with that unset, or for
        a path outside it, activation aborts (422). ``pipeline/path_confine.py`` says what is and is
        not touched first (vault BACKLOG #2581).
        ``{"dba_attests_restored": true}`` is the operator's per-activation attestation that
        the DBA restored the server-DB ``mefor`` database (REQUIRED on postgres/sqlserver, ignored on
        SQLite — BACKLOG #102). Aborts return a 4xx/5xx with the failing phase; the box stays passive.
        A 200 with ``degraded`` true is not a clean activation: the box is active, and ``failures``
        names each follow-on step that did not complete, such as ``outbound_close``."""
        coord = engine.dr_coordinator
        if coord is None:
            raise HTTPException(503, "this deployment is not a DR standby ([dr].enabled is false)")
        # BACKLOG #102: dba_attests_restored is the operator's explicit, per-activation attestation that
        # the server-DB 'mefor' database was restored (required on postgres/sqlserver, ignored on SQLite).
        archive = body.archive if body is not None else None
        dba_attests_restored = body.dba_attests_restored if body is not None else False
        try:
            # Outlives this request (vault BACKLOG #2751): a request deadline ends the response and
            # never cuts an activation between its steps. A retry waits on the coordinator's lock,
            # then reads the activation's real outcome.
            result = await outliving.run(
                coord.activate(
                    archive=archive,
                    dba_attests_restored=dba_attests_restored,
                    actor=identity.username,
                ),
                "DR activation",
            )
        except DrActivationError as exc:
            # For an abort, the coordinator already recorded a dr_activation_aborted audit row. Map the
            # failing phase to an HTTP status: a missing/unverified seed or a not-this-box state is the
            # client's input (409/422); a key-unavailable / VIP-not-acquired / profile failure is an
            # environment condition (503 — retry once the cause is fixed). Kind "audit" is not an
            # abort: an earlier activate or release changed the box's posture and its audit row could
            # not be written, so it too is a 503 to retry, and the message says which posture holds
            # (vault BACKLOG #2751, #2752). Never echo a body (the message is scrubbed).
            status_code = {"state": 409, "seed": 422}.get(exc.kind, 503)
            raise HTTPException(status_code, str(exc)) from exc
        return DrActionResult(
            action=result.action,
            active=result.active,
            threshold=result.threshold,
            archive=result.archive,
            verify_status=result.verify_status,
            seed_segment=result.seed_segment,
            vip_hook_ran=result.vip_hook_ran,
            degraded=bool(result.failures),
            failures=list(result.failures),
        )

    @app.post("/dr/release", response_model=DrActionResult)
    async def dr_release(
        engine: Engine = Depends(_get_engine),
        # Step-up for the same reason as dr_activate above: a release runs the operator's release
        # hook and unbinds every inbound listener (vault BACKLOG #2581).
        identity: Identity = Depends(require_step_up(Permission.DR_OPERATE)),
    ) -> DrActionResult:
        """**Fail back** from this DR standby to the recovered primary (#61, ADR 0048) — drain-then-hand-
        back, gated by ``dr:operate`` behind ``require_step_up`` and audited. Releases the VIP (the
        optional release hook / the passive LB returns it to the primary), unbinds all inbound listeners, and drains the staged queue
        to completion before returning success (no dual-accept window while the VIP moves). Cross-store
        reconciliation with the recovered primary is operator-verified per the runbook (the engine gives
        no cross-store loss/duplicate guarantee). On a box that is already passive but whose identity was
        last activated, or whose start raised ``dr_restarted_passive`` with no activation recorded
        since, it is a stay-passive release instead (BACKLOG #5965): it runs the release hook when one
        is set, writes a ``dr.stay_passive`` audit row and
        closes the alert, but unbinds no listener and drains nothing, so an inbound an operator started
        on that box stays bound. It still answers ``action=release``. On a passive box whose own
        newest activate or release record is not an activation and whose start raised no
        ``dr_restarted_passive``, it changes nothing: it writes no row and closes no alert, so a
        ``dr_restarted_passive`` an earlier start left open stays open until an operator resolves it by
        hand, with ``POST /alerts/{alert_id}/resolve`` or the web console's Resolve on the alert, or a later
        ``POST /dr/activate`` under the same box label, run only once the operator has confirmed
        the primary is not serving, closes it. The response does not reliably
        tell that case from a stay-passive release: both answer ``active=false``, and a call that
        changed nothing can answer an earlier release's outcome, its drain fields and
        ``vip_hook_ran`` included. Read the alert list to see whether the alert closed. Only a
        successful stay-passive release writes a ``dr.stay_passive`` audit row, but an earlier release's row
        reads the same, so match its host, actor and time to the call."""
        coord = engine.dr_coordinator
        if coord is None:
            raise HTTPException(503, "this deployment is not a DR standby ([dr].enabled is false)")
        try:
            # Outlives this request (vault BACKLOG #2752): the drain can run longer than the request
            # deadline, and a release cut off there left intake unbound with the box still active.
            result = await outliving.run(coord.release(actor=identity.username), "DR release")
        except DrActivationError as exc:
            raise HTTPException(503, str(exc)) from exc
        return DrActionResult(
            action=result.action,
            active=result.active,
            threshold=result.threshold,
            vip_hook_ran=result.vip_hook_ran,
            drained=result.drained,
            held_on_parked_outbounds=result.held_on_parked_outbounds,
            depth_left=result.depth_left,
        )

    @app.post("/status/integrity-check", response_model=IntegrityResult)
    async def integrity_check(
        engine: Engine = Depends(_get_engine),
        _user: Identity = Depends(require_paced(Permission.MONITORING_DIAGNOSE)),
    ) -> IntegrityResult:
        """Run a database integrity check on demand (PRAGMA quick_check).

        Paced by the #193 per-actor floor (ASVS 2.4.2): a full-scan integrity check is a costly write-
        surface operation, so it draws from the shared admin-write pacing bucket like the other mutating
        POSTs rather than being callable in an unthrottled loop."""
        ok, detail = await engine.store.integrity_check()
        return IntegrityResult(ok=ok, detail=detail)

    @app.websocket("/ws/stats")
    @authorizes_in_body("the cookie gate, then the header gate, run before the socket is accepted")
    async def ws_stats(websocket: WebSocket) -> None:
        """Push queue-depth stats to the console roughly once a second until it disconnects — the
        live monitor feed. The caller is re-resolved before every frame, so a revoked, expired or
        downgraded session stops at the next frame, and concurrent sockets are capped (API-WS)."""
        # Browser (same-origin mf_session cookie) OR native (Authorization header) auth (ADR 0065). A
        # browser cannot set the WS Authorization header, so a same-origin browser handshake
        # authenticates via the cookie (the web console's authorize_ui_ws — CSWSH-guarded by a same-
        # origin Origin check + SameSite=Strict), installed as the app.state.ui_ws_authorize hook in
        # the serve_ui path (Option B Phase 0). Absent (JSON-only) → only the native header path runs.
        # A native client sends no Origin, so even with the hook present it falls through to the header
        # path (authorize_ws) unchanged. `token` (cookie or header) backs the per-frame re-check.
        identity: Identity | None = None
        token: str | None = None
        ui_ws_authorize = getattr(websocket.app.state, "ui_ws_authorize", None)
        if ui_ws_authorize is not None:
            identity, token = await ui_ws_authorize(websocket, Permission.MONITORING_READ)
        if identity is None:
            identity = await authorize_ws(websocket, Permission.MONITORING_READ)
            token = ws_token(websocket)
        # The three refusals below happen BEFORE accept, so each is the handshake's HTTP answer
        # (BACKLOG #1120; see header_floor.refuse_websocket). The first runs with no gate admitted,
        # so WebSocketAcceptGate refuses its denial response and the client gets a bodyless 403
        # (vault BACKLOG #2955); the two 503s run after a gate admitted the caller.
        if identity is None:
            await refuse_websocket(
                websocket,
                JSONResponse({"detail": "not authenticated or not permitted"}, status_code=403),
                close_code=1008,  # policy violation (unauthenticated/forbidden)
            )
            return
        handshake_identity: Identity = identity  # non-None past the guard; used on the no-auth path
        engine_obj: Engine | None = getattr(websocket.app.state, "engine", None)
        if engine_obj is None:
            await refuse_websocket(
                websocket,
                JSONResponse({"detail": "engine unavailable"}, status_code=503),
                close_code=1011,
            )
            return
        state = websocket.app.state
        if getattr(state, "ws_count", 0) >= _MAX_WS_CONNECTIONS:
            await refuse_websocket(
                websocket,
                JSONResponse({"detail": "too many live monitor sockets"}, status_code=503),
                close_code=1013,  # try again later
            )
            return
        # Take the slot BEFORE the first await past the check (vault BACKLOG #2775). accept() waits for
        # the handshake to finish, so counting after it let every handshake that reached the check
        # before any accept() returned pass the cap. No await sits between the check and this line,
        # and the `finally` below gives the slot back on every path, an accept() that raises included.
        state.ws_count = getattr(state, "ws_count", 0) + 1
        auth: AuthService | None = getattr(state, "auth", None)
        # Server-rendered connections fragment for the browser dashboard, installed by the web console
        # in the serve_ui path. Absent → counts-only push (see the send loop below).
        ui_connections_render = getattr(state, "ui_connections_render", None)

        # A nested function rather than an inline call: scripts/security/route_gates.py reads a
        # Permission in the handshake body as a gate argument, and lets a nested re-check repeat it.
        async def _reauthorize() -> Identity | StandingRefusal:
            """The caller as it stands now, or why to close. With no auth enforced
            (embedding/dev), the handshake identity stands."""
            if auth is None:
                return handshake_identity
            return await recheck_standing_or_refusal(auth, token, Permission.MONITORING_READ)

        frames = 0
        stopped: StandingRefusal | None = None
        cancelled = False
        try:
            await websocket.accept()
            while True:
                # Re-resolved before EVERY frame, the first included: a token revoked between the
                # handshake and accept() gets no frame at all (SEC-018), and no frame goes out on an
                # identity older than this loop's turn (BACKLOG #1154, ASVS 8.3.2). A refusal closes
                # the feed. An administrator's scope change revokes the session, so it closes the
                # feed too; a scope change that reached the session without a revoke shapes this
                # frame.
                current = await _reauthorize()
                if not isinstance(current, Identity):
                    # Close first; the stop row waits for the `finally` below, after the slot is
                    # given back. A slow store then neither holds a refused caller's socket open
                    # nor keeps its slot from a new monitor socket. The exports write their stop
                    # row first; this feed differs on purpose, so do not line it up with them.
                    stopped = current
                    await websocket.close(code=1008)
                    return
                # Enriched push for the browser dashboard (ADR 0065 M-ws follow-up): the queue-by-status
                # counts PLUS the SERVER-RENDERED, already-escaped connections fragment, so the /ui table
                # updates live over the socket (the client swaps it in and stops polling; the poll is the
                # fallback if the socket drops). Rendering server-side reuses the same escaping as the
                # poll path — no client-side table building, no XSS. connections_html is scoped to the
                # identity resolved for THIS frame; a native client that only reads outbox_by_status
                # ignores it.
                # The counts frame is built unconditionally; connections_html is attached only when the
                # web console's render hook (app.state.ui_connections_render) is installed (serve_ui on,
                # Option B Phase 0). Absent (JSON-only) → a counts-only push, native clients unaffected.
                outbox_by_status = await engine_obj.store.stats()
                frame: dict[str, Any] = {"outbox_by_status": outbox_by_status}
                # BACKLOG #76: feed the metrics-history ring from the counts we ALREADY fetched (zero
                # extra store I/O); record() dedupes on its ~1s min-interval so several open sockets never
                # double-append the same instant. Metadata only (aggregate counts, no message body).
                history = getattr(state, "metrics_history", None)
                if history is not None:
                    history.record(time.time(), outbox_by_status)
                if ui_connections_render is not None:
                    # Redacted like GET /connections, with no reveal: the console renders no
                    # error text, and a push is not an act (BACKLOG #2443).
                    rows = await _dashboard_rows(engine_obj, current)
                    frame["connections_html"] = str(ui_connections_render(rows))
                await websocket.send_json(frame)
                frames += 1
                await asyncio.sleep(_WS_FRAME_SECONDS)
        except WebSocketDisconnect:
            return
        except asyncio.CancelledError:
            cancelled = True
            raise
        finally:
            state.ws_count = max(0, getattr(state, "ws_count", 1) - 1)
            if stopped is not None:
                # One row per feed the re-check stopped, naming the rule and the frames sent
                # (BACKLOG #3404). The gate audits its own refusals; without this a feed ended by
                # an unmet second factor or a missing notification address left no trail. The
                # write sits here so a close that raised still records it. A lost row is logged at
                # ERROR, not hidden under the close's error. A cancel waits a bounded time for the
                # row, and logs it if it does not land (BACKLOG #3157).
                stop_actor = handshake_identity.username
                stop_detail = json.dumps({"reason": stopped, "frames": frames})
                await write_audit_soft(
                    lambda: _write_through_cancel(
                        engine_obj.store.record_audit(
                            "ws_stats.stopped",
                            actor=stop_actor,
                            detail=stop_detail,
                            client=client_ip(websocket),
                        ),
                        lambda: _lost_row("ws_stats.stopped", stop_actor, stop_detail),
                    ),
                    log=_log,
                    message=(
                        "ws_stats.stopped audit row not written. Lost row: actor=%s client=%s"
                        " reason=%s frames=%d"
                    ),
                    # Scrubbed for CodeQL py/log-injection, as the other lost-row lines are.
                    args=lambda: (
                        scrub_log_argument(stop_actor),
                        scrub_log_argument(str(client_ip(websocket))),
                        stopped,
                        frames,
                    ),
                    # Under a cancel that landed before the write, as during the close, a defect is
                    # logged with the row rather than raised: a raise here would replace the
                    # CancelledError the `finally` is passing on, so the task would not end as
                    # cancelled. Otherwise a defect raises, so a bug is not passed over as a store
                    # refusal.
                    defects=() if cancelled else AUDIT_WRITE_DEFECTS,
                )

    # --- /ui: read-only browser ops dashboard (ADR 0065, BACKLOG #75) ----------
    # Registered ONLY when [api].serve_ui is on (a JSON-only deployment is byte-identical otherwise).
    # The web console — its /ui routes, rendering, the mf_session cookie auth (which the JSON API never
    # reads; the cookie is set at Path=/ so the /ws/stats browser handshake carries it), and the write-
    # action registry — lives in the separately released messagefoundry_webconsole package, mounted
    # same-origin in-process via one mount_ui(app, deps) call (Option B, ADR 0065). The /ui routes are
    # CLIENTS of the JSON handlers above — mount_ui wires them to the reused handlers through the typed
    # UiDeps bundle, so the single audited PHI path + per-channel RBAC + view_summary redaction are
    # reused verbatim (no second PHI path). serve_ui-off deployments never import the package.
    if serve_ui:
        # GUARDED import (Option B): the web console is an optional package, so the engine imports +
        # boots + serves the JSON API without it. It is required only when serve_ui is on, and a missing
        # install fails LOUD at startup here — never a mid-request 500. (The absent path is exercised by
        # tests/test_webconsole_absent.py, which shadows the import; the installed-but-broken path by
        # tests/test_webconsole_import_failure.py.)
        try:
            from messagefoundry_webconsole import assert_engine_seam, mount_ui
        except ImportError as exc:
            from messagefoundry.api._webconsole_import import (
                console_import_failure,
                console_is_absent,
            )

            # BACKLOG #1907: an INSTALLED console that fails to import (an old wheel missing a name
            # this engine imports, or one whose own import chain breaks) is not "not installed". It
            # raises here, before assert_engine_seam can name the mismatch, so name it instead.
            if not console_is_absent(exc):
                raise RuntimeError(
                    f"serve_ui requires the web console, and {console_import_failure(exc)}"
                ) from exc
            # ASVS 15.2.4: this string is an INSTALL INSTRUCTION the operator will paste, so what it
            # names has to be true. It once named a `webconsole` EXTRA that pyproject does not declare,
            # so the command simply failed. It now names the DISTRIBUTION, whose name has been
            # registered on PyPI since 2026-07-29 — a bare-name install of a CLAIMED name resolves to
            # this project's own wheel, which is what takes it out of dependency-confusion territory.
            # The previous wording here said to "point at the path install" while the string beneath it
            # already named the distribution; the comment is corrected rather than the string (BACKLOG
            # #1193). messagefoundry/security/audit_all_platforms.py holds that classification
            # (PUBLISHED_DISTRIBUTIONS), and tests/test_install_instruction_provenance.py fails if
            # this drifts back to an extra that does not exist or a name nobody has claimed.
            raise RuntimeError(
                "serve_ui requires the web console, which is not installed. It ships as a separate "
                "distribution: `pip install messagefoundry-webconsole`, or set "
                "[security].serve_web_console=false to run JSON-only."
            ) from exc

        # Assert the seam BEFORE building the deps bundle (review fix): a package that changed the
        # UiDeps/CoreHandlers shape for a new seam would otherwise trip at construction with a raw
        # kwargs TypeError; this raises a clear UiSeamMismatch first.
        assert_engine_seam(ENGINE_UI_SEAM)
        # Either source may know: create_managed_app passes the config flag; a caller that
        # constructs with auth= directly (tests, embedders) gets it from the live service.
        ui_oidc_enabled = oidc_enabled or bool(getattr(auth, "oidc_enabled", False))
        # ASVS 3.7.3 (seam v17). Read off security_settings when present; the fallbacks are the
        # STRICT position, so a caller that constructs without them gets the interstitial on every
        # absolute destination rather than silently getting none.
        _sec = security_settings

        def _oidc_authorization_host(endpoint: str) -> str:
            """ASCII/punycode host of the configured IdP endpoint, for DISPLAY only.

            Local rather than imported from ``messagefoundry_webconsole._external``: the console is
            deliberately not imported at module scope here (see the note above ``create_app``). An
            unparseable endpoint yields ``""``, which the console treats as *unknown destination* and
            therefore as a reason to SHOW the interstitial, never to skip it.
            """
            from urllib.parse import urlsplit

            try:
                host = (urlsplit(endpoint).hostname or "").strip().lower()
                return host.encode("idna").decode("ascii").lower() if host else ""
            except (ValueError, UnicodeError):
                return ""

        deps = UiDeps(
            engine_seam=ENGINE_UI_SEAM,
            oidc_enabled=ui_oidc_enabled,
            organization_domains=tuple(getattr(_sec, "organization_domains", ()) or ()),
            external_link_interstitial=bool(getattr(_sec, "external_link_interstitial", True)),
            external_link_allowlist=tuple(getattr(_sec, "external_link_allowlist", ()) or ()),
            oidc_authorization_host=_oidc_authorization_host(oidc_authorization_endpoint),
            get_engine=_get_engine,
            get_gate=_get_gate,
            cookie_secure=_cookie_secure,
            default_scan_limit=DEFAULT_CONTENT_SCAN_LIMIT,
            core=CoreHandlers(
                list_connections=list_connections,
                list_messages=list_messages,
                get_message=get_message,
                get_message_body=get_message_body,
                download_attachment=download_attachment,
                list_dead_letters=list_dead_letters,
                start_connection=start_connection,
                stop_connection=stop_connection,
                restart_connection=restart_connection,
                replay_message=replay_message,
                resend_message=resend_message,
                edit_resend_message=_edit_resend_core,
                prior_resend=prior_resend,
                replay_dead_letters=replay_dead_letters,
                list_active_alerts=list_active_alerts,
                alerts_rules=alerts_rules,
                list_connection_events=_ui_connection_events,
                system_status=system_status,
                security_posture=security_posture,
                cluster_status=cluster_status,
                cluster_nodes=cluster_nodes,
                cluster_stepdown=cluster_stepdown,
                dr_status=dr_status,
                service_status=service_status,
                ack_alert=ack_alert,
                resolve_alert=resolve_alert,
                suspend_alert=suspend_alert,
                resume_alert=resume_alert,
                reset_statistics=reset_statistics,
                integrity_check=integrity_check,
                dr_activate=dr_activate,
                dr_release=dr_release,
                dual_role_control=_dual_role_control,
                # The cores past the JSON route's step-up: each /ui route in front of one spends the
                # same action-bound proof itself (vault BACKLOG #2625).
                purge_connection=_purge_connection_core,
                config_provenance=config_provenance,
                reload_config=_reload_config_core,
                search_messages=search_messages,
                audit_channel_denied=_audit_channel_denied,
                upload_file=upload_file,
                list_uploaded_files=list_uploaded_files,
                browse_uploaded_file=browse_uploaded_file,
                resend_uploaded_message=resend_uploaded_message,
                delete_uploaded_file=delete_uploaded_file,
                list_search_presets=list_search_presets,
                create_search_preset=create_search_preset,
                delete_search_preset=delete_search_preset,
                layered_search=layered_search,
                metrics_history=metrics_history,
                graph_edges=graph_edges,
                set_connection_flag=set_connection_flag,
                refuse_connection_flag=_refuse_connection_flag,
                list_approvals=list_approvals,
                approve_action=approve_action,
                reject_action=reject_action,
                connection_event_page=_connection_event_page,
                resolve_action=resolve_action,
            ),
            admin=admin,
        )
        mount_ui(app, deps)

    # ASVS 1.3.4 — registered AFTER mount_ui so Starlette puts it OUTSIDE the console's
    # UiSecurityHeadersMiddleware as well as the engine's own /ui CSP overlay (add_middleware inserts at
    # index 0, so a later registration is further out and its response-path send wrapper runs LAST).
    # Both of those ASSIGN a /ui CSP on any non-static /ui path, which includes the console's attachment
    # delegate — without this the route's sandbox CSP would be silently replaced there. Registered
    # OUTSIDE the serve_ui guard so the JSON-only deployment is covered identically.
    app.add_middleware(AttachmentSecurityHeadersMiddleware)

    # ASVS 15.1.3/15.2.2 (BACKLOG #1044) — the server-side deadline on BUILDING a response. Nothing
    # bounded a handler before this: the only asyncio.wait_for in api/ caps the connection-test
    # probe, so a slow handler held its worker for as long as it ran and the client's own timeout
    # was the only thing that ever gave up (which does not free the server).
    #
    # Registered here so it lands OUTSIDE every earlier registration — the attachment CSP re-assert,
    # the console's UiSecurityHeadersMiddleware, the body cap, the security-headers middleware and
    # every auth dependency are all inside the deadline, which is what makes it a bound on the whole
    # request rather than on the route function alone. It stays INSIDE ClientNetworkMiddleware
    # (registered after it, so further out): a refused address must be rejected before it can occupy
    # a deadline at all. The clock is cancelled at http.response.start, so a response that has begun
    # streaming is never cut mid-body; the body limit's counted 413 is the exception, because the
    # route is still running behind it — see api/request_timeout.py.
    app.add_middleware(RequestTimeoutMiddleware)

    # [security].allowed_client_networks — registered so that only the response-header floor below is
    # further out. It therefore runs above the attachment CSP re-assert, the console's
    # UiSecurityHeadersMiddleware, the body cap, the security-headers middleware, the /ui/static mount
    # and every auth dependency — a refused address reaches no route, no dependency and no body buffer.
    # The floor does not weaken that: it runs NOTHING on the request path (it wraps `send` only), so it
    # adds no reachable surface ahead of the gate. Registered OUTSIDE serve_ui so a JSON-only deployment
    # is equally covered, and unconditionally so the control can never be silently missing after a
    # config edit (an empty list short-circuits inside it).
    #
    # It must stay INSIDE uvicorn's ProxyHeadersMiddleware, which it is automatically by being part of
    # the app uvicorn wraps. Do NOT wrap the app in __main__ before uvicorn.run: that would put the
    # gate OUTSIDE the XFF rewrite, where scope["client"] is still the raw socket peer, and the
    # declared-proxy topology (R2) would break completely — every client would look like the proxy.
    app.add_middleware(ClientNetworkMiddleware)

    # ASVS 3.4.4/3.4.5 — registered LAST, so Starlette makes it the OUTERMOST user middleware
    # (add_middleware inserts at index 0; the stack is built from reversed(user_middleware)) and its
    # response-path send wrapper runs after every other emitter. That position is the whole point:
    # _security_headers is the INNERMOST user middleware, so the body cap's short-circuits above
    # shipped with no baseline headers at all, and both middlewares that hand-copy the baseline
    # (client_networks._DENIAL_HEADERS, request_timeout._TIMEOUT_HEADERS) omit HSTS. The floor
    # setdefaults, never assigns, so the attachment sandbox CSP re-asserted above and every other
    # last-writer-wins header is untouched. See api/header_floor.py — including why it CANNOT cover the
    # unhandled 500 (ServerErrorMiddleware sits outside user_middleware; _unhandled_exception sets the
    # same baseline itself) and why the path-conditional Cache-Control/CSP is deliberately not copied.
    app.add_middleware(SecurityHeaderFloorMiddleware)

    return app


#: The one host command that creates the first Administrator. Named by every message below that
#: tells an operator the store has none (ADR 0183 Amendment A, AC-11 and AC-12). ``{store}`` is the
#: opened store's cross-backend ``path`` descriptor, so an operator whose service runs with a
#: non-default config or store sees which one to point the command at: a provision into any other
#: store reports OK and leaves this one refused.
_PROVISION_ADMIN_HINT = (
    "Create one at the host with `messagefoundry provision-admin --username <name> --email "
    "<address>`, pointed at this store ({store}) and the service's own config, then start again"
)


async def _assert_security_notice_is_deliverable(
    store: Store,
    *,
    auth: AuthService,
    auth_settings: AuthSettings,
    alerts_settings: AlertsSettings | None,
    security_settings: SecuritySettings | None,
) -> None:
    """BACKLOG #1020: refuse to serve an instance whose security notices reach NOBODY.

    It used to skip a box declared synthetic; that declaration is retired and every instance carries
    patient data (BACKLOG #1279), so the check now runs wherever notices are configured at all.

    The serve gate in ``messagefoundry/__main__.py`` already refuses without a notification channel,
    but it computes readiness from ``notify_security_events`` + ``email_smtp_host`` + ``email_from``
    -- **SMTP wiring alone**. That asks *"is a transport configured"* and never *"can the account
    that matters actually receive"*: the instrument answering the adjacent question (SDS-3.8). An
    Administrator with no address passes that gate green while every one of the ten notice types
    about the account holding ``frozenset(Permission)`` silently no-ops -- including
    ``LOGIN_AFTER_FAILURES``, the classic someone-guessed-it signal.

    **This check must live here and not beside the transport gate.** ``_serve`` is synchronous and
    opens no store, so at that point there is no user table to ask. The ASGI lifespan is the only
    place the store is in hand -- which is why the owner's ruling (option (b), 2026-08-13) corrected
    the item's own stated fix location.

    **The refusal says which half failed, because the fix differs (ADR 0183 Amendment A).** The
    engine creates no account on its own since Wave 2, so a store nobody has provisioned holds no
    enabled Administrator at all. That half names ``provision-admin``, which succeeds against such a
    store (AC-11). An Administrator with no address is the other half. ``provision-admin`` refuses
    there when a local Administrator with a usable password exists. Where none does, a
    ``provision-admin --email`` run would also satisfy this gate (vault BACKLOG #2711), but this
    half's text still names only the offline setter ``admin-set-notify-email`` and the audited
    waiver (AC-16).

    **It is also where a skipped gate still says that no enabled Administrator exists (AC-12).** With
    sign-in required, notices off or waived in writing, and no enabled Administrator, the engine
    starts and routes HL7, but no enabled account holds the role that manages users and roles. A
    Windows sign-in can still create a directory account, with no role on a new store (BACKLOG
    #1133), so the line must not say that nobody can sign in. That is logged as ONE WARNING naming
    ``provision-admin``. Under ``warn`` the refusal's own WARNING already says it, so nothing more is
    logged. It stays a warning rather than a refusal on purpose: NSSM restarts a service at boot with
    nobody present, and an operator who chose ``warn`` or the waiver chose to keep HL7 flowing.

    **It runs only where an auth service is built.** The lifespan calls it after the service exists.
    The open mode is an app with no service, opted into with ``allow_no_auth=True``, so it never
    reaches this check. No config key turns sign-in off (vault BACKLOG #2719, #2825).

    **Why deliverability rather than "require an email at creation".** A fix resting on an OPERATOR
    ACTION cannot cover the accounts a directory owns; a startup assertion about the state of the
    table can. BACKLOG #1139 narrowed that ground: the address this check reads -- ``notify_email``
    -- is engine-owned and named by no directory-sync statement, so a directory login no longer
    moves it. The conclusion stands on what is left. ``provision-admin`` requires ``--email`` since
    BACKLOG #1138, but a directory account can still be granted the Administrator role with no
    address, and a table-state check covers that where a creation-time rule cannot.

    **It reads ``notify_email`` and not ``email`` for the reason the split exists.** They are two
    columns now, and only one of them is where a notice is addressed. Asking about ``email`` would be
    the instrument answering the adjacent question (SDS-3.8).

    Deliberately narrow: it asks only whether SOME enabled administrator carries an address, not
    whether mail to it would arrive. Proving actual delivery needs an SMTP round trip at startup,
    which is a different and much larger change.

    **It reads the accounts through the auth service's checked list, never the store's readers
    (BACKLOG #5629).** The store's ``list_users`` and ``get_user_role_ids`` return rows unchecked,
    so on a keyed store a ``notify_email``, a ``disabled`` flag or a ``user_roles`` row written
    outside the store would have passed this gate on an Administrator no seal covers. On a keyed
    store every field the gate weighs -- the address, the flag and the role rows -- now comes from a
    record that passed its seal. One that fails, or that Vault transit cannot verify, is reported
    by the service and does not count, and the refusal says how many were left out, so it does not
    read as a store with no account at all. A keyless store has no seal, so there the rows are
    taken as read. One pass answers both halves, from one snapshot. A Vault transit Outage leaves
    the question unsettled: under ``enforce`` with the gate on it refuses, and otherwise it is one
    WARNING, as the dials promise.
    """
    alerts = alerts_settings or AlertsSettings()
    # The two preconditions of the deliverability question. Either one false skips the refusal: the
    # transport gate already governs notices off, and the waiver is the audited, in-writing opt-out.
    gated = auth_settings.notify_security_events and alerts.security_notifications_required
    enforcement = (security_settings or SecuritySettings()).enforcement
    try:
        listed = await auth.list_checked_users()
    except TransitSealUnavailableError as exc:
        detail = (
            "the accounts could not be checked against their integrity seal because Vault transit "
            "did not answer, so whether any security notice reaches an Administrator is unsettled. "
            "Restore Vault transit and start again"
        )
        if gated and enforcement is SecurityEnforcement.ENFORCE:
            raise RuntimeError(f"refusing to start a PHI instance: {detail}") from exc
        _log.warning("the security-notice gate could not run: %s", detail)
        return
    failed = sum(1 for entry in listed if entry.user is None)
    admins = [
        u
        for u in (entry.user for entry in listed)
        if u is not None and not u.disabled and Role.ADMINISTRATOR.value in u.role_ids
    ]
    administrator_exists = bool(admins)
    if administrator_exists and (not gated or any(u.notify_email for u in admins)):
        return
    # A record left out still exists, so the refusal must not read as a store with no account at
    # all: it says how many were left out, and the service's seal report names each one and why.
    left_out = (
        f" {failed} account record(s) could not be verified against their integrity seal and were"
        " not counted; the seal-failure warning names each one and its cause. If an Administrator"
        " is among them, resolve that record before creating another"
        if failed
        else ""
    )
    if not administrator_exists:
        # A SQLite store file named absolutely, since the operator's shell may sit in another
        # directory than the service; a server backend's descriptor is server/database, names no
        # file, and is left as it is.
        where = str(Path(store.path).resolve()) if Path(store.path).is_file() else store.path
        detail = (
            f"no enabled Administrator{' whose record passes its integrity seal' if failed else ''} "
            "exists in this store, so no enabled account holds the role "
            "that manages users and roles, and every out-of-band security notice about the most "
            "privileged accounts would reach nobody. The engine creates no account on its own. "
            f"{_PROVISION_ADMIN_HINT.format(store=where)}.{left_out}"
        )
        if not gated:
            # AC-12: the gate is skipped, so this is the one line that says no enabled Administrator
            # exists. The detail states the fact once; the prefix says only why the start goes on.
            _log.warning("the engine is starting with the notice gate skipped: %s", detail)
            return
    else:
        detail = (
            "no enabled Administrator has a notification address, so every out-of-band security "
            "notice about the most privileged accounts would be silently dropped "
            "(SecurityEventNotifier returns early when the recipient has no address). The [alerts] "
            "SMTP transport being configured does not make a notice deliverable. Set an address at "
            "the host with `messagefoundry admin-set-notify-email --username <administrator> "
            "--email <address>`, run against this store with the engine stopped, or accept the "
            "pull-only /me/security-events feed in writing via "
            f"[alerts].security_notifications_required=false.{left_out}"
        )
    if enforcement is SecurityEnforcement.ENFORCE:
        raise RuntimeError(f"refusing to start a PHI instance: {detail}")
    _log.warning("PHI instance with no deliverable security-notice recipient: %s", detail)


_SESSION_REAP_INTERVAL = 3600.0  # purge expired/idle sessions hourly to bound the sessions table
# How long the reaper waits after start before its first pass, so time sync has run and an engine
# that restarts often still purges.
_SESSION_REAP_FIRST_DELAY = 300.0
# How far the wall clock may run ahead of the monotonic clock between two readings before the
# reaper skips the pass as a clock step. Above what clock discipline slews in an hour (chrony's
# maximum slew rate is about 300 s an hour). Each pass that runs also purges as of this much before
# its own reading, so a step under it cannot delete a row the validator would still accept.
_SESSION_REAP_STEP_TOLERANCE = 600.0
# How long the step after a purge (the re-proof count drop, BACKLOG #5336) may run before the reaper
# stops it, so a re-proof holding an account's lock cannot delay the next purge past this.
_SESSION_REAP_AFTER_PURGE_TIMEOUT = 300.0


async def _session_reaper(
    store: Store,
    *,
    idle_seconds: float | None = None,
    lineage_seconds: float | None = None,
    wall: Callable[[], float] | None = None,
    mono: Callable[[], float] | None = None,
    after_purge: Callable[[], Awaitable[None]] | None = None,
) -> None:
    """Drop expired session rows, first ``_SESSION_REAP_FIRST_DELAY`` after start and then every
    ``_SESSION_REAP_INTERVAL``, until the task is cancelled. With ``idle_seconds`` given,
    idle-expired rows go too (BACKLOG #2096); the lifespan passes the idle timeout the validator
    uses. With ``lineage_seconds`` given, session lineage links go too (vault
    BACKLOG #3028); the lifespan passes the window the supersession follows them for. The store
    measures a link's age on its own clock, the one the supersession measures its window on (vault
    BACKLOG #4276), never from the ``now`` passed below. So the reaper asks for that window plus
    ``_SESSION_REAP_STEP_TOLERANCE``: the purge then deletes a link younger than ``lineage_seconds``
    in real time only after the store's clock has gained more than ``_SESSION_REAP_STEP_TOLERANCE``
    on real time since the link was written. The guard below reads only the engine host's clock.
    The cost is that a link can be kept longer.

    **The reaper skips a pass when the wall clock has jumped forward (BACKLOG #2283).** The purge
    judges expiry and idleness by the wall clock, and its deletes cannot be undone. Run just after
    a forward step, it would delete every session as idle, though setting the clock right would
    have made them valid again. So each pass compares how far the wall clock moved since the
    previous reading with how far the monotonic clock moved. When the wall clock ran ahead by more
    than ``_SESSION_REAP_STEP_TOLERANCE``, the pass deletes nothing and logs a warning. The next
    pass compares against this one, so a step that persists for a whole interval is then trusted
    and purged by. A host that slept can also trip it, which costs one skipped pass. A host whose
    clock steps forward by more than the tolerance every interval never purges, and the warning
    each pass is what says so.

    **A pass that runs purges as of ``_SESSION_REAP_STEP_TOLERANCE`` before its own reading.** A
    forward step of ``x`` seconds that the guard lets through would make a purge at the reading
    delete every row unused for more than ``idle_seconds - x`` real seconds, and every row with
    less than ``x`` seconds of absolute life left. With an idle window of 10 minutes or less, a step
    under the tolerance would then delete every session nobody used during it (BACKLOG #2283).
    Purging as of the earlier instant cancels any ONE step the guard lets through, at any idle
    setting: a row goes only once the validator would refuse it at the true time. Steps that each
    pass the guard but add up across passes to more than the tolerance are not cancelled. The cost
    is that a lapsed row waits up to that much longer for a pass to delete it, and the validator
    refuses it meanwhile.

    **The first reading is a baseline, not a pass.** A wrong clock is likeliest at start-up, before
    time sync has run, and a first pass would have nothing to compare it with. So the reaper reads
    both clocks and waits ``_SESSION_REAP_FIRST_DELAY`` before it purges. Rows that expired before
    a restart wait that much longer; the validator refuses them meanwhile.

    This guards only the purge. The validator revokes a session it refuses on presentation, by the
    same wall clock, so a forward step still ends every session that is USED during it.

    ``wall`` and ``mono`` default to ``time.time`` and ``time.monotonic``, read at each pass rather
    than bound at import, so a test that patches ``time`` reaches the reaper too.

    ``after_purge``, when given, runs after each purge that committed. The lifespan passes
    :meth:`AuthService.drop_reaped_reproof_counts`, which drops the re-proof counts of the
    sessions the store shows as revoked or holds no row for, for each account it reaches; its
    docstring says which it may not (BACKLOG #5336). It does not run after a skipped or failed
    pass, and it is stopped after ``_SESSION_REAP_AFTER_PURGE_TIMEOUT``, so the next purge is
    delayed by at most that much.

    A transient store error must not kill the reaper for the process lifetime (it would let the
    sessions table grow unbounded, and its stored exception could later abort lifespan shutdown) —
    log and retry next interval (review M-33)."""

    def _clocks() -> tuple[float, float]:
        return (wall or time.time)(), (mono or time.monotonic)()

    previous = _clocks()
    delay = _SESSION_REAP_FIRST_DELAY
    while True:
        await asyncio.sleep(delay)
        delay = _SESSION_REAP_INTERVAL
        now, ticks = _clocks()
        ahead = (now - previous[0]) - (ticks - previous[1])
        previous = (now, ticks)
        if ahead > _SESSION_REAP_STEP_TOLERANCE:
            _log.warning(
                "session reaper: the wall clock ran %.0fs ahead of the monotonic clock since the "
                "last reading, so this pass deleted nothing; the next pass purges if the clock holds",
                ahead,
            )
            continue
        try:
            await store.purge_expired_sessions(
                now=now - _SESSION_REAP_STEP_TOLERANCE,
                idle_seconds=idle_seconds,
                lineage_seconds=(
                    None
                    if lineage_seconds is None
                    else lineage_seconds + _SESSION_REAP_STEP_TOLERANCE
                ),
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            _log.exception("session reaper: purge failed; will retry next interval")
            continue
        if after_purge is None:
            continue
        try:
            async with asyncio.timeout(_SESSION_REAP_AFTER_PURGE_TIMEOUT):
                await after_purge()
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            _log.warning(
                "session reaper: the step after the purge ran past %.0fs and was stopped; will "
                "retry next interval",
                _SESSION_REAP_AFTER_PURGE_TIMEOUT,
            )
        except Exception:
            _log.exception(
                "session reaper: the step after the purge failed; will retry next interval"
            )


async def _directory_reconciler(
    auth: AuthService,
    interval: float,
    sink: AlertSink,
    *,
    sole_reconciler: bool,
    alert_state: Store | None,
) -> None:
    """Re-resolve directory principals holding live sessions, revoking those AD has disabled or
    deleted (ADR 0079 mechanism 2). Created only when AD is wired and
    ``[auth].ad_session_recheck_seconds`` is non-zero (it defaults to 300).

    Sleeps FIRST: a pass at startup would probe every session restored from the store before the
    directory connection has been exercised even once, and a boot-time DC hiccup is the least
    informative moment to run a control whose whole job is telling a real disable from a blip.

    Each finished pass is turned into alerts here, by :func:`_alert_reconcile_plan`. The alerting
    lives in this task and never in ``auth/``, which does not import the pipeline's sinks.

    With ``sole_reconciler`` False no inverse is raised; :func:`_without_clears` says why, and
    :func:`_is_sole_reconciler` decides it. ``alert_state`` is the store the sink records alert
    instances in, or None where nothing records them; :func:`_without_inherited_clears` reads it.
    Both are required, so a new caller has to decide them.

    A transient failure must not kill the loop for the process lifetime (that would silently disable
    the control until restart) — log and retry next interval, the session-reaper precedent."""
    # BACKLOG #2136. The ids of the reconcile instances open before this process's first pass, read
    # just before that pass. None until a read succeeds, and every clear is dropped until then. An
    # instance a pass of this process opened while the read kept failing then counts as inherited:
    # a missed clear, never a false one.
    # A reconciler that may share its store raises no clear at all, so it never reads alert state.
    reads_alert_state = alert_state is not None and sole_reconciler
    inherited: frozenset[int] | None = None if reads_alert_state else frozenset()
    while True:
        await asyncio.sleep(interval)
        try:
            if inherited is None and alert_state is not None:
                found = await _open_reconcile_instances(alert_state)
                inherited = None if found is None else frozenset(found)
                if found:
                    # Once, at the read that fixes the set (BACKLOG #3084): every clear of these
                    # instances is dropped for this process's life, and without this line only
                    # docs/CONFIGURATION.md would say so. Keys only: the line names each instance's
                    # event type and connection, never its stored reason, which can hold free text
                    # (docs/PHI.md, the alert_instance.reason row).
                    # "When this process first read", not "before its first pass": a first read
                    # that failed lets this process's own early trip or hold land in the set.
                    _log.warning(
                        "directory reconcile: %s already open when this process first read alert "
                        "state, so this process will not resolve %s itself; an operator resolves it",
                        ", ".join(
                            f"{event} ({source})" for source, event in sorted(found.values())
                        ),
                        "that alert" if len(found) == 1 else "those alerts",
                    )
            plan = await auth.reconcile_directory_sessions()
            if not sole_reconciler or inherited is None:
                plan = _without_clears(plan)
            elif alert_state is not None:
                plan = await _without_inherited_clears(plan, alert_state, inherited)
            # Inside the try: a sink that breaks its never-raise contract must not kill the loop.
            _alert_reconcile_plan(plan, auth, sink)
        except asyncio.CancelledError:
            raise
        except Exception:
            _log.exception("directory reconcile: pass failed; will retry next interval")


#: The source label of the referral's own ``ad_reconcile_aborted`` instance (BACKLOG #2538), apart
#: from the breaker's ``directory-reconciler``. :func:`_alert_reconcile_plan` says why.
_REFERRAL_ALERT_SOURCE = "directory-reconciler-referral"
#: The source label of the probe fault's own ``ad_reconcile_aborted`` instance (BACKLOG #3100), apart
#: from the breaker's and the referral's for the same reason.
_PROBE_FAULT_ALERT_SOURCE = "directory-reconciler-probe-fault"
#: The source label of the configuration refusal's own ``ad_reconcile_aborted`` instance (BACKLOG
#: #3010), apart from the others for the same reasons.
_MISCONFIGURED_ALERT_SOURCE = "directory-reconciler-misconfigured"
#: The source label of a refused service-account bind's own ``ad_reconcile_aborted`` instance
#: (BACKLOG #8161), apart from the others for the same reasons, the outage's and the search
#: refusal's included: it is raised in addition to theirs, never in place of them.
_SERVICE_BIND_ALERT_SOURCE = "directory-reconciler-service-bind"
#: What the refused service bind tells the operator. The settings first, for the store's
#: 200-character reason. The service password is read once, at start.
_SERVICE_BIND_ALERT_TEXT: Final[str] = (
    "LDAP service-account bind refused: check [auth].ad_bind_dn, its password, and whether the "
    "account is locked or its password expired. No refused account is revoked. A new password "
    "needs a restart."
)
#: The source label prefix of a paging refusal's ``ad_reconcile_aborted`` instance (vault BACKLOG
#: #3696). The account name follows it, so each account is its own instance and throttle, as
#: ``ad_session_revoked`` is keyed on the account: a second account entering inside the first's
#: cooldown still pages.
_PAGING_ALERT_SOURCE = "directory-reconciler-paging"
#: The source label of a lasting directory outage's own ``ad_reconcile_aborted`` instance (BACKLOG
#: #3709), apart from the others for the same reasons.
_OUTAGE_ALERT_SOURCE = "directory-reconciler-outage"
#: What the lasting outage tells the operator. Short, for the store's 200-character reason, and
#: about probes rather than the network: a group search past the engine's own bound reads the same,
#: and a disable still revokes that account on a pass that reaches its user search.
_OUTAGE_ALERT_TEXT: Final[str] = (
    "No directory probe succeeded in {passes} reconcile passes running, so the reconciler revoked "
    "nothing. Check the directory, the path to it, and any group-search paging alert."
)
#: What each paging refusal cause tells the operator. Short, and the consequence first, because
#: the store keeps only the first 200 characters of an instance's reason; the account is in the
#: source.
_PAGING_REFUSAL_TEXT: Final[Mapping[str, str]] = {
    PAGING_DEADLINE: "past [auth].ad_group_search_deadline",
    PAGING_CAP: "past the engine's cap on groups or pages",
}
#: The source label prefix of a lasting unreachable account's ``ad_reconcile_aborted`` instance
#: (BACKLOG #3100 closing step 2), keyed on the account as a paging refusal's is, for the same
#: reason.
_UNREACHED_ALERT_SOURCE = "directory-reconciler-unreached"
#: What it tells the operator. Short, and the consequence first, for the store's 200 characters.
_UNREACHED_ALERT_TEXT: Final[str] = (
    "This account's sessions are not revoked: {probes} of up to its last {window} directory "
    "probes, faults aside, failed to reach the directory. Check its entry, and any outage, "
    "referral or configuration alert."
)
#: The source label prefix of a rollup's instance (BACKLOG #3100 item 14). Each rollup is keyed by
#: the accounts it covers (``ReconcilePlan.unreached_rollup``), never by one shared label: the
#: notifier keys its cooldown and an operator's suspend by type and source, so under one label the
#: last rollup's cooldown, or a suspend of any rollup, silenced every later rollup, and with it each
#: account entering then, which no other page names. Keyed by the account set, a cooldown or
#: suspend reaches only a later rollup of exactly those accounts, as a per-account one reaches only
#: that account, so each rollup is resolved or suspended on its own; the outage page covers a whole
#: directory. A later rollup of a different set pages, even one holding accounts paged before, such
#: as those of several rollups re-entering together after a restart, as a per-account page does
#: after one. An INFO line logs the key with the pass's count. Not under
#: ``directory-reconciler-unreached:``, where a username could spell the label.
_UNREACHED_ROLLUP_SOURCE = UNREACHED_ROLLUP_SOURCE
#: What one page for many such accounts says, on a pass that rolls them up
#: (``AuthService._record_unreached_accounts`` decides when), so a flapping directory opens one
#: instance per set of accounts entering together rather than one per account. It counts only
#: the accounts entering on its pass, and says so: no process can say how many stand, since each
#: counts its own, and a later rollup of the same accounts updates the same open instance's text
#: (BACKLOG #3709). ``probes`` is the fewest failures among those entering, of up to each one's
#: last ``window`` probes (its window can hold fewer, and a probe fault adds nothing to it, hence
#: "faults aside"), counted in probes, not passes, which differ under a probe budget smaller than
#: the estate.
_UNREACHED_ROLLUP_TEXT: Final[str] = (
    "Accounts newly unreachable: {entering}. Their sessions are not revoked; each failed {probes}+ "
    "of up to its last {window} probes, faults aside. Check the directory. "
    "auth.ad_reconcile_unreached rows name each."
)


def _alert_reconcile_plan(plan: ReconcilePlan, auth: AuthService, sink: AlertSink) -> None:
    """Raise the alert that matches each audit row the pass wrote (ASVS 8.3.2).

    A breaker trip is ``auth.ad_reconcile_aborted`` and becomes one ``ad_reconcile_aborted`` alert.
    An engaged undetermined-wave hold is ``auth.ad_reconcile_held`` and becomes one
    ``ad_reconcile_held`` alert, on every pass while it holds, including one the breaker also aborts
    (ADR 0195). Each applied revocation is ``auth.ad_session_revoked`` and becomes one
    ``ad_session_revoked`` alert, except a quiet one whose row was written, which the service
    leaves off the returned plan (BACKLOG #3085; ``AuthService._apply_reconcile_revocation`` says
    which are quiet). A whole-directory outage aborts too, but it is audited as
    ``auth.ad_reconcile_skipped``: the accounts are fine, the directory is not, and the pass is
    fail-open. One such pass raises no outage page, though a refused service bind on it still
    pages under its own source (below). A run of ``[auth].ad_reconcile_outage_passes`` of them
    pages once, as ``ad_reconcile_aborted`` with reason ``directory_unavailable`` under its own
    source label (:data:`_OUTAGE_ALERT_SOURCE`), and the first pass that reaches the directory
    resolves it (BACKLOG #3709; ``AuthService._note_directory_outage`` says when each is set).

    A referral (BACKLOG #2538) is NOT an outage: it recurs until a search base is fixed. Any pass
    with a referred probe is ``auth.ad_reconcile_referred`` and becomes one ``ad_reconcile_aborted``
    alert with reason ``directory_referral``, under its own source label
    (:data:`_REFERRAL_ALERT_SOURCE`), beside whatever else the pass raised. The type is reused, not
    new. **The one statement of why each condition has its own source** (BACKLOG #3100 item 13):
    its own source gives it its own instance, throttle and detail, so acknowledging or suspending
    one standing condition must not silence a later breaker trip, referral or fault, and one
    detail cannot hide another. An ``[alerts]`` rule keyed on the event type alone still matches
    all of them; a rule whose source pattern matches one label and not the others keeps them
    apart. The hold is not one of them: ``ad_reconcile_held`` is raised under the breaker's
    source, so only its event type keeps it apart from the breaker.

    A probe fault (BACKLOG #3100) is not an outage either: the engine could not read what the
    directory returned for an account, and that account is left unrevoked while it lasts. Any pass
    with a faulted probe is ``auth.ad_reconcile_faulted`` and becomes one ``ad_reconcile_aborted``
    alert with reason ``probe_fault``, under its own source label
    (:data:`_PROBE_FAULT_ALERT_SOURCE`). It has no inverse: an operator resolves it.

    A search the directory refused for its configuration (BACKLOG #3010) is not an outage either: a
    search base that was deleted or moved, or that the service account may not read, ends every
    search with noSuchObject, invalidDNSyntax or insufficientAccessRights on every pass. Any pass
    with such a refusal is ``auth.ad_reconcile_misconfigured`` and becomes one
    ``ad_reconcile_aborted`` alert with reason ``directory_misconfigured``, under its own source
    label (:data:`_MISCONFIGURED_ALERT_SOURCE`). Like the fault's, it has no inverse. Before #3010
    such a base read as "not found" for every account, so it tripped the breaker on an estate
    large enough; read as an outage, it would page only once the outage lasted (BACKLOG #3709).

    A service-account bind the directory refused (BACKLOG #8161) also pages on every pass that
    met one, under :data:`_SERVICE_BIND_ALERT_SOURCE`, in addition to what its code already
    raises: :func:`_alert_refused_service_bind` says how. It has an inverse, below, because a
    bind can recover without a restart, as when a lockout ends.

    A paging refusal (vault BACKLOG #3696) pages once per account as it enters that state, after
    the revocations and on an outage-shaped pass too, matching its ``auth.ad_reconcile_paging_refused`` row;
    :func:`_alert_paging_refusals` says how. It is a bound the engine set, on an account the
    directory answered for, so it is not the configuration refusal above, which is a result code
    the directory returned; the two never describe one probe.

    The breaker's alert counts the accounts the pass judged, its denominator, and so does each
    paging refusal's. The referral's, the refusal's and the fault's count the probes the pass
    asked, which leaves out an id-less row (BACKLOG #3170): only a probe that was sent can be
    referred, refused or raise a fault.

    Reads the RETURNED plan, so it sees only a pass that finished. A failed write of the pass's own
    held, aborted, skipped, referred, misconfigured, faulted, unreached or unkeyed-binding row no
    longer ends the pass (BACKLOG #2137): the service logs it at ERROR and returns the plan, so
    these alerts still fire. Since BACKLOG #3018 the same holds for a revocation's own
    ``auth.ad_session_revoked`` row and a rename's rows. A pass that still raises part-way, such as
    on a store fault ending one account's sessions, returns no plan, so no alert is raised for the
    revocations it applied before that point. Their rows stand, except a row that was refused: that
    account has neither its row nor its alert. ``AuthService._audit_reconciler_row`` says which
    errors are soft.

    Each standing alert but at least the probe fault's, the configuration refusal's, a paging
    refusal's and an unreached account's (BACKLOG #3100) also gets its inverse, which pages nobody
    and resolves the open instance (BACKLOG #2136): ``ad_reconcile_breaker_cleared`` and
    ``ad_reconcile_hold_released``, and ``ad_reconcile_breaker_cleared`` under the referral's source
    for the referral's instance, under the outage's source for the outage's (BACKLOG #3709), and
    under the refused bind's source for the refused bind's. The auth service decides when a pass is
    evidence of a clear (``plan.breaker_clear``, ``plan.hold_clear``, ``plan.referral_clear``,
    ``plan.outage_clear``, ``plan.service_bind_clear``; see ``AuthService._mark_reconcile_clears``,
    ``AuthService._note_directory_outage`` and ``AuthService._note_service_bind``), so
    the alert and the service read one predicate. An outage or a pass with no signed-in account
    sets none. The inverse is raised on EVERY pass that sets its flag, not once per clear:
    resolving is an idempotent update, and a resolve the notifier failed to write is retried that
    way. A process clears only what it watched open, so a fresh process resolves no alert an
    earlier run left open (:func:`_without_inherited_clears` drops that clear);
    ``_mark_reconcile_clears`` states that rule once.

    A row the pass could not write pages ``audit_write_failed`` first, once per action and on
    every shape of pass, keyed ``directory-reconciler:<action>`` (BACKLOG #3018 step 2;
    :func:`_alert_refused_reconciler_rows`)."""
    _alert_refused_reconciler_rows(plan, sink)
    if plan.directory_outage:
        # A paging refusal is not the outage, so an outage-shaped pass still pages for it (vault
        # BACKLOG #3696). An outage applies no revocation, so nothing here pages ahead of it.
        _alert_paging_refusals(plan, sink)
        # BACKLOG #3100: an account can enter on an outage-shaped pass, one whose probe sample
        # held only unreachable accounts, unless the lasting outage page is raised or stands.
        _alert_unreached_accounts(plan, sink)
        if plan.outage_page:
            # BACKLOG #3709. After the paging refusals, which page once per account, so a sink that
            # raises here cannot cost one.
            sink.ad_reconcile_aborted(
                _OUTAGE_ALERT_SOURCE,
                reason=OUTAGE_ABORT,
                probed=plan.asked,
                detail=_OUTAGE_ALERT_TEXT.format(passes=plan.outage_passes),
            )
        # BACKLOG #8161. After the paging refusals', the unreached accounts' and the outage's
        # pages, so a sink that raises here cannot cost one of them.
        _alert_refused_service_bind(plan, sink)
        return
    if plan.aborted is not None and not plan.judged_nothing:
        # A breaker trip. A pass that judged nothing is not one: its alerts are the referral's, the
        # refusal's or the fault's below (BACKLOG #2538, #3010, #3100), and an outage has none.
        sink.ad_reconcile_aborted(
            "directory-reconciler",
            reason=plan.aborted,
            probed=plan.probed,
            detail=auth.directory_reconcile_alert or plan.aborted,
        )
    elif plan.aborted is None:
        for revocation in plan.revocations:
            sink.ad_session_revoked(revocation.username, reason=revocation.reason)
    # After the breaker and the revocations, which do not recur either, and before the referral,
    # the fault and the hold, which page again on the next pass (vault BACKLOG #3696).
    _alert_paging_refusals(plan, sink)
    _alert_unreached_accounts(plan, sink)  # BACKLOG #3100 closing step 2, the same way
    if plan.referred:
        # BACKLOG #2538. After the breaker and the revocations, matching the service's order.
        sink.ad_reconcile_aborted(
            _REFERRAL_ALERT_SOURCE,
            reason=REFERRAL_ABORT,
            # The probes ASKED, as the refusal's and the fault's below (BACKLOG #3170).
            probed=plan.asked,
            detail=auth.directory_reconcile_referral or REFERRAL_ABORT,
        )
    if plan.misconfigured:
        # BACKLOG #3010. Beside the referral's, in the same order the service records them.
        sink.ad_reconcile_aborted(
            _MISCONFIGURED_ALERT_SOURCE,
            reason=MISCONFIGURED_ABORT,
            probed=plan.asked,
            detail=auth.directory_reconcile_misconfigured or MISCONFIGURED_ABORT,
        )
    if plan.faulted:
        # BACKLOG #3100.
        sink.ad_reconcile_aborted(
            _PROBE_FAULT_ALERT_SOURCE,
            reason=PROBE_FAULT_ABORT,
            probed=plan.asked,
            detail=auth.directory_reconcile_fault or PROBE_FAULT_ABORT,
        )
    if plan.hold:
        # After the breaker and the revocations, matching the auth service's order: a sink that
        # raises here cannot suppress the breaker's or a revocation's alert for the same pass.
        sink.ad_reconcile_held(
            "directory-reconciler",
            reason=HOLD_REASON,
            undetermined=plan.undetermined,
            detail=auth.directory_reconcile_hold or HOLD_REASON,
        )
    # BACKLOG #8161. After every other page of the pass, and before the inverses, so a sink that
    # raises here cannot cost another page.
    _alert_refused_service_bind(plan, sink)
    # The inverses LAST: they page nobody, so a sink raising on one cannot cost a page above.
    if plan.breaker_clear:
        sink.ad_reconcile_breaker_cleared("directory-reconciler")
    if plan.hold_clear:
        sink.ad_reconcile_hold_released("directory-reconciler")
    if plan.referral_clear:
        sink.ad_reconcile_breaker_cleared(_REFERRAL_ALERT_SOURCE)
    if plan.outage_clear:
        sink.ad_reconcile_breaker_cleared(_OUTAGE_ALERT_SOURCE)
    if plan.service_bind_clear:
        sink.ad_reconcile_breaker_cleared(_SERVICE_BIND_ALERT_SOURCE)


#: The prefix of the ``audit_write_failed`` key for a reconcile row the store refused (BACKLOG
#: #3018 step 2). The action follows it, so each lost kind of row is its own instance; the colon
#: keeps the key outside the connection-name grammar, as ``approval:<id>`` does.
_RECONCILER_AUDIT_ALERT_PREFIX: Final = "directory-reconciler"


def _alert_refused_reconciler_rows(plan: ReconcilePlan, sink: AlertSink) -> None:
    """Page ``audit_write_failed`` once for each action the pass could not write a row for
    (BACKLOG #3018 step 2). The service logged each at ERROR with the account; the page carries
    only the action, as the alert's contract says. A sink that breaks its never-raise contract
    costs that page only, so the reconcile alerts after it still fire."""
    for action in dict.fromkeys(plan.audit_refused):
        try:
            sink.audit_write_failed(f"{_RECONCILER_AUDIT_ALERT_PREFIX}:{action}", action=action)
        except Exception:  # noqa: BLE001 - a sink that breaks its never-raise contract
            _log.exception(
                "directory reconcile: the audit_write_failed alert for %s failed to emit", action
            )


def _alert_refused_service_bind(plan: ReconcilePlan, sink: AlertSink) -> None:
    """Page a refused service-account bind on every pass that met one (BACKLOG #8161), under
    :data:`_SERVICE_BIND_ALERT_SOURCE`, on every shape of pass, an outage-shaped one included.

    In addition to whatever else the pass raises, never in place of it: a bind refused with
    invalidCredentials is still an outage probe, so it still counts toward the lasting outage's
    page and an account's unreached window, and a bind refused with a configuration code still
    pages as misconfigured. Two pages for one fault is the accepted cost. Its inverse is
    ``plan.service_bind_clear`` (``AuthService._note_service_bind``)."""
    if plan.refused_bind:
        try:
            sink.ad_reconcile_aborted(
                _SERVICE_BIND_ALERT_SOURCE,
                reason=MISCONFIGURED_ABORT,
                probed=plan.asked,
                detail=_SERVICE_BIND_ALERT_TEXT,
            )
        except Exception:  # noqa: BLE001 - a sink that breaks its never-raise contract
            _log.exception("directory reconcile: the refused service bind alert failed to emit")


def _alert_paging_refusals(plan: ReconcilePlan, sink: AlertSink) -> None:
    """Page each account that has just entered the paging-refused state (vault BACKLOG #3696).

    Its group search was refused for the engine's own bound, so the reconciler reads it as
    unavailable: a disable or deletion still revokes it, but a role or scope change in the
    directory does not reach its sessions while that lasts. The auth service latches the state per
    account (``AuthService._note_paging_refusals``), so this pages once on entry, not every pass.
    It has no inverse, like the probe fault's: an operator resolves it. The account name, in the
    source only, is the one ``ad_session_revoked`` already carries; nothing else about the account
    is."""
    for _user_id, username, cause in plan.paging_refused:
        what = _PAGING_REFUSAL_TEXT.get(cause, cause)
        sink.ad_reconcile_aborted(
            f"{_PAGING_ALERT_SOURCE}:{username}",
            reason=cause,
            probed=plan.probed,
            detail=(
                "Directory role and scope changes do not reach this account's sessions: its group "
                f"search was refused, {what}. A disable or deletion still revokes them."
            ),
        )


def _alert_unreached_accounts(plan: ReconcilePlan, sink: AlertSink) -> None:
    """Page each account that has just entered the lasting unreachable state (BACKLOG #3100
    closing step 2, #3709 closing step 6; ``AuthService._note_unreached_accounts`` says when one
    enters). That many of up to its last ``plan.unreached_window`` probes failed to reach the
    directory, so the reconciler has neither struck nor revoked it. Once per entry, like a paging
    refusal, and with no inverse: an operator resolves it. The account name is in the source
    only, as for a paging refusal. On a rolled-up pass (``plan.unreached_rollup``), one page covers
    those entering, naming none and counting only them, under a source keyed by those accounts
    (:data:`_UNREACHED_ROLLUP_SOURCE` says why)."""
    if plan.unreached_rollup:
        sink.ad_reconcile_aborted(
            f"{_UNREACHED_ROLLUP_SOURCE}:{plan.unreached_rollup}",
            reason=UNREACHED_ACCOUNT,
            probed=plan.asked,
            detail=_UNREACHED_ROLLUP_TEXT.format(
                entering=len(plan.unreached),
                probes=min(n for _u, _n, n in plan.unreached),
                window=plan.unreached_window,
            ),
        )
        return
    for _user_id, username, probes in plan.unreached:
        sink.ad_reconcile_aborted(
            f"{_UNREACHED_ALERT_SOURCE}:{username}",
            reason=UNREACHED_ACCOUNT,
            probed=plan.asked,
            detail=_UNREACHED_ALERT_TEXT.format(probes=probes, window=plan.unreached_window),
        )


def _without_clears(plan: ReconcilePlan) -> ReconcilePlan:
    """The plan with every ``*_clear`` flag set False, so it resolves no alert instance.

    BACKLOG #2136. The evidence for a clear is this process's
    own: its strike and outcome records, and its own view of the directory. The instance it would
    resolve is shared by every process on the store. Where more than one reconciler runs, one
    process can read clean while another's condition still stands, and resolving on that would
    clear a breaker or a hold that is still in force. There is no shared state to decide it from:
    the strike and outcome records are process-local by design, and the instance row carries no
    node. A leader gate does not reach it either. An engine shard runs no ``[cluster]`` lease, so
    each one reads as leader, and a ``[cluster]`` standby still runs its own reconciler and can
    open the instance a leader would then clear.

    So where :func:`_is_sole_reconciler` sees another reconciler, a clear is missed instead. The
    trip and the hold still page, from each process that sees them, and an operator resolves the
    instance by hand. That test does not see every reconciler on the store; the code names at
    least the cases it misses in ``AuthService._mark_reconcile_clears``. Matched by field name, so
    a flag a later item adds is covered without an edit here."""
    cleared: dict[str, Any] = {f.name: False for f in fields(plan) if f.name.endswith("_clear")}
    return replace(plan, **cleared)


#: Each ``*_clear`` flag on a plan, and the alert instance its inverse resolves, as the instance's
#: ``(connection, event_type)`` key (BACKLOG #2136). The referral's instance shares the breaker's
#: event type under its own source (BACKLOG #2538), so the source is part of the key.
_RECONCILE_CLEAR_RESOLVES: Final[Mapping[str, tuple[str, str]]] = {
    "breaker_clear": ("directory-reconciler", "ad_reconcile_aborted"),
    "hold_clear": ("directory-reconciler", "ad_reconcile_held"),
    "referral_clear": (_REFERRAL_ALERT_SOURCE, "ad_reconcile_aborted"),
    "outage_clear": (_OUTAGE_ALERT_SOURCE, "ad_reconcile_aborted"),
    "service_bind_clear": (_SERVICE_BIND_ALERT_SOURCE, "ad_reconcile_aborted"),
}


#: The bound on one read of reconcile alert state, in seconds (BACKLOG #3084). A read that runs
#: past it fails as any other failed read does, so it drops clears. A pass makes at most two such
#: reads, one before it reconciles and one before it pages, so each waits at most this long.
_RECONCILE_ALERT_READ_TIMEOUT: Final[float] = 10.0


async def _open_reconcile_instances(store: Store) -> dict[int, tuple[str, str]] | None:
    """``id -> (connection, event_type)`` of the open or acknowledged reconcile alert instances, or
    None when the read failed or ran past :data:`_RECONCILE_ALERT_READ_TIMEOUT`, which is logged.

    Catches ``Exception``, on purpose and only around this one read. Its failures are no closed
    family: each backend's driver errors, the engine's own ``RuntimeError``, aiosqlite's
    ``ValueError`` on a closed connection, and, opening a stored ``reason``, every cipher refusal
    but one: at least a key-service outage, a substituted, corrupt or malformed cell under a key
    the store holds, and a Transit refusal that names no key version. A reason whose marker names
    a key the store does not hold, retired or unknown, is withheld instead (BACKLOG #5970, owner
    ruling 2026-11-19; ``cell_tag.refused_for_key`` names the rewrites it cannot tell apart). One
    that escaped would cost the pass's pages, or the whole pass, through the loop's own catch. Any
    failure here only drops a clear, which is a missed clear, never a false one."""
    try:
        async with asyncio.timeout(_RECONCILE_ALERT_READ_TIMEOUT):
            rows = await store.list_active_alert_instances(
                allowed_channels=sorted(
                    {source for source, _ in _RECONCILE_CLEAR_RESOLVES.values()}
                )
            )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        _log.warning(
            "directory reconcile: alert state could not be read (%s), so this pass resolves no "
            "reconcile alert",
            type(exc).__name__,
        )
        return None
    resolvable = set(_RECONCILE_CLEAR_RESOLVES.values())
    return {
        row.id: (row.connection, row.event_type)
        for row in rows
        if (row.connection, row.event_type) in resolvable
    }


async def _without_inherited_clears(
    plan: ReconcilePlan,
    store: Store,
    inherited: frozenset[int],
) -> ReconcilePlan:
    """The plan with each clear dropped whose instance this process did not watch open (BACKLOG
    #2136).

    ``inherited`` holds the instances already open before this process's first pass. Each alert has
    one instance row, so a trip, a hold or a referral (BACKLOG #2538) of this process's own folds
    into an earlier run's open row, and the auth service's evidence covers only the accounts this
    process saw. The earlier run's accounts may have left across the restart. So while an
    inherited row is still open, its clear is dropped and an operator resolves it. Once an operator
    has, the next trip, hold or referral opens a new row, and that one is this process's own.
    ``AuthService._mark_reconcile_clears`` states the rule this keeps. A flag this map does not
    name is dropped too, and so is every flag when the read fails: a missed clear, never a false
    one."""
    named = set(_RECONCILE_CLEAR_RESOLVES)
    flags = {f.name: getattr(plan, f.name) for f in fields(plan) if f.name.endswith("_clear")}
    if not any(flags.values()):
        return plan
    now_open = await _open_reconcile_instances(store)
    if now_open is None:
        return _without_clears(plan)
    stale = {key for row_id, key in now_open.items() if row_id in inherited}
    kept: dict[str, Any] = {
        flag: value and flag in named and _RECONCILE_CLEAR_RESOLVES[flag] not in stale
        for flag, value in flags.items()
    }
    return replace(plan, **kept)


def _is_sole_reconciler(
    coordinator: ClusterCoordinator,
    registry_filter: object | None,
    runner: RegistryRunner | None,
) -> bool:
    """Whether this process can be the only directory reconciler on its store (BACKLOG #2136).

    Not on a ``[cluster]`` node. A ``serve --shard`` process, which passes a registry filter, is
    alone only when its loaded graph pins no shard universe: ``all_shard_ids`` is set when the
    config names two or more shards, and a reload cannot change it (ADR 0073). So ``supervise``
    over an untagged config, which runs one ``--shard`` child, still resolves. A shard with no
    graph loaded is not presumed alone."""
    if coordinator.is_clustered():
        return False
    if registry_filter is None:
        return True
    return runner is not None and runner.registry.all_shard_ids is None


_INITIAL_CREDENTIAL_MAX_LEAD = 24 * 3600.0  # warn at most this long before the deadline


def _initial_credential_warn_lead(auth: AuthService) -> float | None:
    """How long before an admin-issued credential's deadline to remind an operator, in seconds.

    BACKLOG #1141 (ASVS 6.4.5). The last third of the window, capped at 24 hours: 24 hours at the
    shipped 72, and a holder never gets reminded about a credential it was handed moments ago on a
    short window. No setting, deliberately: the reminder is advisory and a knob would be one more
    loosening to inventory. ``None`` when ``[auth].initial_password_expiry_hours`` is 0, where
    nothing expires and there is nothing to remind about."""
    window = auth.initial_credential_deadline(
        0.0
    )  # the window in seconds, from the gate's arithmetic
    if window is None:
        return None
    return min(_INITIAL_CREDENTIAL_MAX_LEAD, window / 3)


async def _remind_expiring_initial_credentials(
    auth: AuthService,
    sink: AlertSink,
    *,
    lead: float,
    warned: dict[str, float],
    now: float | None = None,
) -> None:
    """One pass: remind once for each unclaimed admin-issued credential inside its warn window.

    The deadline is :func:`pending_credential_deadline`, the route-layer function the refusal and the
    console pages read. It returns :meth:`AuthService.initial_credential_deadline` under the gate's
    own ``must_change_password`` condition, so the reminder names the instant the gate refuses on. A
    disabled account is skipped: it cannot sign in whatever the credential does.

    ``warned`` maps a user id to the deadline already reminded about. A new credential on the same
    account has a new deadline, so it is reminded about again. An entry is dropped once its account
    leaves every window (claimed, lapsed, disabled or deleted), so the map stays as small as the set
    of live reminders.

    The map is only a cache. The once-only mark is the holder's reminder audit row (BACKLOG #2303),
    so an account missing from the map is checked against the store before anything is sent. A
    restart inside the window therefore sends nothing again. A failed read sends the reminders, so
    a store fault costs a duplicate rather than a credential that lapses with nobody told."""
    now = time.time() if now is None else now
    live: set[str] = set()
    for user in await auth.store.list_users():
        if user.unreadable:
            # BACKLOG #5505: the list's stand-in, whose fields are invented, so no deadline can be
            # read from it. Skipped, and said so; the seal-failure report names it elsewhere.
            _log.warning(
                "initial credential reminder: the record of %s fails its integrity check, so "
                "whether it holds an expiring credential cannot be told; skipped",
                scrub_log_argument(user.id),
            )
            continue
        if user.disabled:
            continue
        deadline = pending_credential_deadline(auth, user)
        if deadline is None or not (deadline - lead <= now < deadline):
            continue
        live.add(user.id)
        if warned.get(user.id) == deadline:
            continue
        try:
            reminded = await auth.initial_credential_reminded(user, deadline=deadline)
        except Exception as exc:  # noqa: BLE001 - a failed read must not cost the reminder
            # Read as not reminded: a duplicate reminder is the cheap failure, a missing one before
            # the credential lapses the costly. The class only, since a driver message can quote
            # bound values.
            _log.warning(
                "initial credential reminder: could not read whether %s was reminded (%s), so it "
                "is reminded now",
                scrub_log_argument(user.username),
                type(exc).__name__,
            )
            reminded = False
        if reminded:
            warned[user.id] = deadline
            continue
        expires = deadline_utc(deadline)
        if expires is None:
            continue
        warned[user.id] = deadline
        # BACKLOG #2007: the holder and the issuing administrator. This writes the once-only mark
        # (BACKLOG #2303) before any notice, so it runs before the operator reminder below: a crash
        # between the two then loses that reminder rather than repeating all three. A failure here
        # is logged per account, so it neither stops the operator reminder nor the pass for the
        # accounts after this one.
        try:
            await auth.remind_expiring_initial_credential(user, deadline=deadline)
        except Exception:
            _log.exception(
                "initial credential reminder: the security notices for %s failed", user.username
            )
        sink.initial_credential_expiring(
            f"user:{user.username}",
            expires_at=expires,
            hours_remaining=max(0, int((deadline - now) // 3600)),
        )
    for user_id in warned.keys() - live:
        del warned[user_id]


async def _initial_credential_expiry_reminder(auth: AuthService, sink: AlertSink) -> None:
    """Remind before an admin-issued temporary password lapses unclaimed (ASVS 6.4.5).

    Three recipients, each once per credential. The operator gets the ``[alerts]`` event
    ``initial_credential_expiring`` (BACKLOG #1141). The holder and the issuing administrator each get
    a security notice at their own notification address (BACKLOG #2007); who gets which, and when
    the issuer is not told, is stated on :meth:`AuthService.remind_expiring_initial_credential`.

    The poll runs at half the warn lead, capped at an hour, so every window holds at least one pass.
    The :func:`_session_reaper` shape: API-lifespan-owned, and a failed pass is logged and retried
    rather than ending the loop."""
    lead = _initial_credential_warn_lead(auth)
    if lead is None:
        return
    interval = min(3600.0, lead / 2)
    warned: dict[str, float] = {}
    while True:
        try:
            await _remind_expiring_initial_credentials(auth, sink, lead=lead, warned=warned)
        except asyncio.CancelledError:
            raise
        except Exception:
            _log.exception("initial credential reminder: pass failed; will retry next interval")
        await asyncio.sleep(interval)


def _chain_registry_guards(
    *guards: Callable[[Registry], None] | None,
) -> Callable[[Registry], None] | None:
    """One registry guard that runs each given guard in order; ``None`` entries are skipped, a lone
    survivor is returned as it is, and none gives ``None``. The engine takes a single guard, and
    the first refusal wins (BACKLOG #5775)."""
    live = [guard for guard in guards if guard is not None]
    if len(live) <= 1:
        return live[0] if live else None

    def chained(registry: Registry) -> None:
        for guard in live:
            guard(registry)

    return chained


def _chain_registry_preflights(
    *preflights: Callable[[Registry, Mapping[str, Any]], Awaitable[None]] | None,
) -> Callable[[Registry, Mapping[str, Any]], Awaitable[None]]:
    """One registry preflight that awaits each given one in order; ``None`` entries are skipped,
    and a lone survivor is returned as it is. The engine takes a single preflight, and the first
    refusal wins, so the later ones do not run on that load (BACKLOG #3402)."""
    live = [preflight for preflight in preflights if preflight is not None]
    if len(live) == 1:
        return live[0]

    async def chained(registry: Registry, env_values: Mapping[str, Any]) -> None:
        for preflight in live:
            await preflight(registry, env_values)

    return chained


def create_managed_app(
    *,
    db_path: str | Path | None = None,
    store_settings: StoreSettings | None = None,
    config_dir: str | Path | None = None,
    config_reload_roots: Sequence[str] = (),
    poll_interval: float = 0.25,
    synchronous: str = "NORMAL",
    inbound_bind_host: str = "127.0.0.1",
    allow_insecure_bind: bool = False,
    delivery_defaults: RetryPolicy | None = None,
    ordering_default: OrderingMode | None = None,
    internal_error_default: InternalErrorPolicy | None = None,
    buildup_default: BuildupThreshold | None = None,
    stall_default: StallThreshold | None = None,
    saturation_default: SaturationThreshold | None = None,
    ack_after_default: AckAfter | None = None,
    stream_inflight_budget_bytes: int = 0,  # #149 ADR 0105: [inbound].stream_inflight_budget_bytes
    max_staged_depth: int = 0,  # BACKLOG #290 slice 2: [inbound].max_staged_depth (0 = off)
    refused_body: RefusedBodyPolicy | None = None,  # vault BACKLOG #2608: [inbound].refused_body_*
    max_correlation_depth: int = 8,
    per_lane_wake: bool = False,  # B12 (ADR 0061): per-lane wake events; default-OFF singleton wake
    claim_mode: str = "pooled",  # ADR 0066/#744: "pooled" (default) | "per_lane" (byte-identical opt-out)
    pooled_claimers_per_stage: int = 1,
    pooled_sweep_interval: float = 0.25,
    pooled_claim_lane_chunk: int = 256,
    pooled_max_processing_lanes: int = 256,
    infra_fault_policy: str = "stop",  # ADR 0070: "stop" (default) | "retry_forever"
    infra_fault_stop_after: int = 10,
    infra_fault_backoff_cap: float = 60.0,
    credential_fault_policy: str = "stop",  # #109 (ADR 0095): "stop" (default) | "dead_letter"
    schedule_tick_seconds: float = 30.0,  # #147 (ADR 0095): active-window scheduler tick
    fuse_thread_hops: bool = False,  # ADR 0071 B5: SQL-Server-only thread-hop fusion (default-OFF)
    pooled_fusing_workers: int = 8,
    # Both default as PipelineSettings does, so an embedder on keyword defaults runs as serve does
    # (BACKLOG #5794).
    batch_handoff_statements: bool = True,  # ADR 0075: SQL-Server-only per-hop batching (default-ON)
    snapshot_on_send: bool = True,  # ADR 0104: copy-on-Send at Send construction (default-ON)
    connection_events: bool = True,
    response_sent_default: bool = True,
    message_events: str = "all",  # #63 [diagnostics].message_events verbosity → open_store
    audit_all_authz: bool = True,  # #244/#1277 [diagnostics].audit_all_authz (ASVS 16.3.2) → app.state
    env_values: Mapping[str, Any] | None = None,
    env_values_provider: Callable[[], Mapping[str, Any]] | None = None,
    auth_settings: AuthSettings | None = None,
    allow_no_auth: bool = False,
    ai_settings: AiSettings | None = None,
    security_settings: SecuritySettings | None = None,
    alerts_settings: AlertsSettings | None = None,
    secrets_settings: SecretsSettings | None = None,
    priority_default: Priority | None = None,
    retention_settings: RetentionSettings | None = None,
    cert_monitor_settings: CertMonitorSettings | None = None,
    secret_rotation_settings: SecretRotationSettings | None = None,
    security_enforcement: SecurityEnforcement | None = None,
    update_check_settings: UpdateCheckSettings | None = None,
    backup_settings: BackupSettings | None = None,
    dr_settings: DrSettings | None = None,
    api_tls_cert_file: str | None = None,
    api_tls_replacements: Sequence[GeneratedPairReplaced] = (),
    api_tls_client_cert_files: Sequence[str] = (),
    settings_monitored_files: Sequence[MonitoredCert] = (),
    api_listener: tuple[str, int] | None = None,
    reference_settings: ReferenceSettings | None = None,
    egress_settings: EgressSettings,
    tls_settings: TlsSettings | None = None,
    shadow_settings: ShadowSettings | None = None,
    sandbox_settings: SandboxSettings | None = None,
    cluster_settings: ClusterSettings | None = None,
    approvals_settings: ApprovalsSettings | None = None,
    integrity_settings: IntegritySettings | None = None,
    service_settings: ServiceStatusSettings | None = None,
    expose_docs: bool = False,
    ws_allowed_origins: Sequence[str] = (),
    serve_ui: bool = False,
    public_origin: str | None = None,
    # None: create_app derives it from loopback + the proxy fields (BACKLOG #2219).
    webauthn_rp_from_request: bool | None = None,
    exposure_protected: bool = False,
    loopback: bool = False,
    tls_terminated_upstream: bool = False,
    tls_client_cert_identities: Mapping[str, Mapping[str, str]] | None = None,
    trusted_proxies: Sequence[str] = (),
    phi_read_hop_secure: bool = True,
    registry_filter: Callable[[Registry], Registry] | None = None,
    registry_guard: Callable[[Registry], None] | None = None,
    registry_preflight: Callable[[Registry, Mapping[str, Any]], Awaitable[None]] | None = None,
    start_registry: Registry | None = None,
    static_credential_settings: ServiceSettings | None = None,
    log_dir: str | None = None,
    configured_log_level: str | None = None,
    trust_anchor_specs: Sequence[AnchorSpec] = (),
    trust_anchors_enforcing: bool = True,
    prestore_anchor_refusals: Sequence[TrustAnchorError] = (),
) -> FastAPI:
    """Build an app that owns its engine for its whole lifespan (CLI server / sync tests).

    Pass ``store_settings`` for full backend selection (the service path), or ``db_path`` (+optional
    ``synchronous``) as a SQLite shortcut. ``config_dir`` loads the code-first Connection/Router/
    Handler graph. ``auth_settings`` attaches an :class:`AuthService` and seeds the built-in roles;
    it creates no account (ADR 0183). With no ``auth_settings`` every protected route is refused.
    Only ``allow_no_auth=True``, the same opt-in :func:`create_app` takes, opens the bearer-token
    gates. The build logs one WARNING naming which of the two it got. Beside ``auth_settings`` that
    opt-in raises ``ValueError``.
    The store is opened via the
    backend-agnostic :func:`~messagefoundry.store.open_store`. ``api_listener`` is the engine's own
    ``(host, port)`` (from ``[api]``), reserved so no inbound listener can be wired onto the API's port
    — the CLI server passes it; in-process/test callers omit it (no separate API socket is bound).
    ``registry_filter`` (L3 sharding) is an optional pure transform applied to the loaded graph at
    startup AND on every reload — ``serve --shard X`` passes ``filter_registry_for_shard(.., X)`` so
    this process owns only shard X's inbounds; ``None`` = the whole graph (unchanged default).
    ``registry_guard`` refuses a graph by raising ``WiringError``; it runs on the first load and on
    every reload (``serve`` chains its guards into one; at least the opt-in static-credential gate,
    BACKLOG #1182, is among them). ``registry_preflight`` is an async refusal awaited before the
    trust-anchor preflight, never in its place, with the graph and its ``env()`` values: at the
    first load, every real reload and a DR activation, after the shard filter (``serve`` passes the
    connection key-file check, BACKLOG #3402). It runs first so a graph it refuses writes no
    trust-anchor audit row. ``start_registry`` is a graph the caller already loaded from
    ``config_dir`` with ``load_config``, unfiltered; the first load takes it instead of loading
    again, so the operator's config modules run once on that start (BACKLOG #5391, S19-75). Every
    step the first load takes after its ``load_config`` still runs on it. It is read before the
    cluster config version is seeded, which a clustered start must not do (vault BACKLOG #3076),
    so it is refused beside an enabled ``cluster_settings``, and ``serve`` passes it only on a
    single node. ``static_credential_settings`` is
    the resolved service configuration ``GET /security/posture`` reads the static-credential
    inventory's settings half from; ``None`` makes that route say it could not read it. Its
    ``[environments].base_dir``, with an ``env_values_provider`` that is a
    ``SnapshotEnvValuesProvider`` naming a value file, also turns on the ADR 0050 AC-3 value-file
    guard, run before ``registry_guard`` (BACKLOG #5775,
    :func:`~messagefoundry.config.anchor.explicit_root_value_file_guard`). The Vault
    privilege preflight (ADR 0216) names the Vault tokens to probe from it too, so with ``None`` no
    Vault token is probed.
    ``prestore_anchor_refusals`` holds trust-anchor refusals a caller made before the store opened
    (``serve`` passes the log forwarder's, BACKLOG #3470). A non-empty tuple always refuses the
    start: the trust-anchor preflight refuses it, or, if that passes, the first one is raised
    marked ``unaudited``.
    """
    # The remote-debugging guard goes in before the reading, as create_app installs it.
    install_remote_debug_guard()
    _refuse_a_secret_in_the_service_environment("create_managed_app", security_settings)
    if store_settings is None:
        if db_path is None:
            raise ValueError("create_managed_app requires either store_settings or db_path")
        store_settings = sqlite_settings(db_path, synchronous=synchronous)
    resolved = store_settings
    # The open mode is the opt-in with no service (vault BACKLOG #2825), the rule create_app holds.
    # Checked here and not left to create_app: the service attaches only in the lifespan.
    if allow_no_auth and auth_settings is not None:
        raise ValueError(
            "create_managed_app: allow_no_auth=True was passed beside auth_settings; pass the "
            "opt-in only with no auth_settings, since settings always require sign-in"
        )
    if start_registry is not None and config_dir is None:
        raise ValueError("create_managed_app: start_registry was passed with no config_dir")
    if start_registry is not None and cluster_settings is not None and cluster_settings.enabled:
        # vault BACKLOG #3076: a clustered first load reads the directory after the version seed.
        raise ValueError("create_managed_app: start_registry was passed on a clustered start")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        nonlocal start_registry
        # Process-level last-resort: route any otherwise-unhandled asyncio task/callback exception
        # through safe_exc → the log, so it can't escape as a raw traceback (possible PHI) or die
        # silently (ASVS 16.5.4). Here because set_exception_handler needs the running loop.
        install_loop_exception_handler()
        # Here, before uvicorn binds the API socket after this startup, so the guard covers the
        # API listener too; see messagefoundry.proactor_accept.
        guard_accepts()
        # B11 connection-scale measurement hook (harness-only, env-gated): when the harness sets the
        # gate env var, install a DEFAULT-SIZED instrumented ThreadPoolExecutor as the loop's default
        # executor so the route/transform to_thread pool's queue-depth/busy become observable on /stats
        # WITHOUT changing capacity. A no-op returning None in production / every other test, so the
        # engine is byte-identical when the gate is unset. Stashed for /stats + shut down in finally.
        app.state.connscale_executor = maybe_install_executor_shim(asyncio.get_running_loop())
        # #329: the derived instance hop posture, computed ONCE here for the OUT-OF-GATE cells this
        # lifespan builds — the alerts webhook sink (notifier_from_settings) and the AD bind
        # (AuthService → LdapAuthenticator). Neither is built inside an active_hop_posture scope, so
        # current_hop_posture() is None there. The webhook and LDAPS revocation guards read it
        # (BACKLOG #2193), as the OIDC legs' guard does. CORRECTED 2026-10-28: this said the plain
        # ldap:// bind refusal reads it; that refusal holds at every posture since vault BACKLOG
        # #3533. The LDAPS ad_tls_verify=false escape it once clamped is gone (vault BACKLOG #3230),
        # and so is the webhook's cleartext-http escape (vault BACKLOG #3533 item 5). None only for
        # an embedding that passes no [ai] (serve always passes it). There the [alerts] SMTP login
        # and webhook revocation guards count no posture as enforcing (ADR 0173 section 12); the
        # LDAPS bind's and the OIDC legs' guards are the unstamped no-op there. Reuses the same
        # hop_posture_from_ai derivation the store hop and the runner use.
        _hop_posture = (
            hop_posture_from_ai(
                ai_settings, enforcement=(security_settings or SecuritySettings()).enforcement
            )
            if ai_settings is not None
            else None
        )
        # BACKLOG #2193: the alerts test send builds an EmailTransport per request, and its SMTP
        # login takes the revocation guard a live alert takes, so it reads this same posture.
        app.state.alert_hop_posture = _hop_posture
        # #200 (ADR 0092): thread the derived instance posture to the store open, for the checks that
        # read one (the SQL Server pin's anchor checks, the PostgreSQL revocation guard). The weakened-
        # TLS refusal reads none: it refuses at every posture (vault BACKLOG #3533 item 2). With None
        # (no [ai]) and no ambient stamp, the pin's anchor checks enforce (vault BACKLOG #2354), but the PostgreSQL
        # revocation guard does not run: it no-ops on an unstamped posture (see open_store).
        # create=True (BACKLOG #1780): serve's first run is the ordinary way a SQLite store comes to exist.
        # Operational alert notifier (webhook/email). None when no transport is configured → the
        # engine falls back to the logging sink. Its background dispatch task is owned by this
        # lifespan: started here, drained + stopped after the engine in the finally below.
        # Connector SecretProvider (ADR 0019 §5, BACKLOG #196): built once from [secrets] and threaded to
        # every credential point (SMTP password → notifier/security-notifier, AD bind password →
        # AuthService). None = [secrets].provider unset/'none' → env-sourced credentials, byte-identical.
        # An unknown provider / missing extra fails closed HERE (resolve_secret_provider raises), refusing
        # startup rather than degrading to a blank credential.
        secret_provider = (
            resolve_secret_provider(secrets_settings, posture=_hop_posture)
            if secrets_settings is not None
            else None
        )
        # BACKLOG #3470: the CA the notifier's email transport reads is checked before the
        # notifier is built, since at least three things send through it before the start check
        # below. Only a CA that check is given. trust_anchors module item 10 says what a refusal
        # does.
        smtp_ca = (
            smtp_hop_anchor_spec(
                alerts_settings, auth_settings or AuthSettings(), tls_settings or TlsSettings()
            )
            if alerts_settings is not None and alerts_settings.email_to
            else None
        )
        smtp_anchor_refusal = (
            await asyncio.to_thread(anchor_refusal, smtp_ca, enforcing=trust_anchors_enforcing)
            if smtp_ca is not None and smtp_ca in trust_anchor_specs
            else None
        )
        notifier_alerts = alerts_settings
        if smtp_anchor_refusal is not None and alerts_settings is not None:
            # Keep the webhook: drop only the email transport, which would load the refused CA.
            notifier_alerts = alerts_without_email(alerts_settings)
            _log.warning(
                "alert email is off: the CA it reads was refused. The start check below refuses "
                "the start. Until then a rule that sent only by email uses the other transports, "
                "or the log when there are none."
            )
        # BACKLOG #5908: built in a worker thread, since the factory blocks on at least the SMTP
        # password read through the secret provider (a Vault read, under [secrets]). start() stays
        # on the loop below.
        try:
            notifier = (
                await asyncio.to_thread(
                    notifier_from_settings,
                    notifier_alerts,
                    secret_provider=secret_provider,
                    # #323 layer 3: the instance [tls] internal-CA policy reaches the alerts SMTP
                    # hop too, so an estate on a private CA needs no per-alert CA path.
                    trust_anchor_policy=tls_settings.policy() if tls_settings else None,
                    posture=_hop_posture,
                )
                if notifier_alerts is not None
                else None
            )
        except ValueError as exc:
            if smtp_anchor_refusal is None:
                raise
            # The start is refused below for the CA anyway, so this refusal must not hide behind
            # it: it is logged, and the operator meets it now rather than at the next start.
            _log.error(
                "the alert notifier was not built either, so startup alerts reach only the log: %s",
                scrub_log_argument(safe_exc(exc, limit=_REFUSAL_LOG_LIMIT)),
            )
            notifier = None
        # BACKLOG #1169: the notifier is built BEFORE the store opens so the cipher's refusal hook can
        # reach it during the open. A planted `state`/`reference` value on a sealed surface aborts the
        # open (those tables are read eagerly), and a planted row the at-open sweep finds is left in
        # place; both raise `integrity_drift("store-cipher")`, naming only the table and column. With no
        # notifier the logging sink carries it, as it does for the engine.
        # keyless_chain_refusal (BACKLOG #1916): the at-rest opt-out's verdict, which `serve` already
        # refused on before this point unless a key is named that the provider did not resolve -- this
        # catches that case too. `serve` always passes security_settings; None is the embedding/test
        # convenience, which declares no at-rest posture to enforce, so it opens as it did before.
        try:
            store = await open_store(
                resolved,
                create=True,
                message_events=message_events,
                posture=_hop_posture,
                keyless_chain_refusal=(
                    keyless_opt_out_refusal(resolved, security_settings)
                    if security_settings is not None
                    else None
                ),
                refusal_hook=store_cipher_refusal_forwarder(
                    notifier if notifier is not None else LoggingAlertSink(),
                    asyncio.get_running_loop(),
                ),
            )
        except BaseException:
            if notifier is not None:
                # The open failed before the notifier would normally start. Start and drain it, or
                # an alert raised during the open (the reason the open failed) is never sent. Under
                # the unwind's bounds (BACKLOG #5907), so a hung alert host cannot hold the failed
                # start open past them; a cancel arriving here waits for those bounded steps, then
                # propagates.
                await _unwind_failed_start(None, notifier)
            raise
        # BACKLOG #5907: the startup guard. ONE guard over everything from here down to the
        # teardown's try below, so a raise or cancel anywhere in it closes the notifier and the
        # store; left open, aiosqlite's non-daemon worker holds the process at exit (#1257). The
        # engine has not started anywhere in this span, so the unwind never calls engine.stop().
        # Bound before the span, so the unwind can release the engine's Transit pool lease.
        unwind_engine: Engine | None = None
        try:
            # Offline uploaded-logs store (BACKLOG #125/#126, ADR 0134), on the LIVE store's cipher instance.
            # DISABLED (None) unless [store].uploads_dir is set, so no PHI-at-rest surface exists unless an
            # operator opts in; every uploaded-logs route 503s when None.
            #
            # ASVS 11.3.4 — it MUST share the store's cipher object, not build a second one over the same
            # DEK: the AES-GCM invocation bound is per-instance state, so a second instance would charge
            # nothing to the key's persisted `cipher_meta` row (an under-count in the unsafe direction) and
            # would keep encrypting under a key the store's cipher had already fail-closed on at 2**32.
            if resolved.uploads_dir:
                app.state.upload_store = UploadStore(
                    resolved.uploads_dir,
                    store.cipher(),
                    max_bytes=resolved.max_upload_bytes,
                    # ASVS 5.2.4: thread the operator's per-user quota + retention values into the SERVE
                    # path too. This lifespan rebuild exists to share the store's cipher (the 11.3.4 GCM
                    # bound); it must NOT drop the quota/retention knobs, or serve silently falls back to the
                    # 100/250 MiB/30 d UploadStore defaults and ignores operator [store] config (create_app
                    # wires them at build time; only this rebind was missing them).
                    max_files_per_user=resolved.max_upload_files_per_user,
                    max_total_bytes_per_user=resolved.max_upload_total_bytes_per_user,
                    retention_days=resolved.uploads_retention_days,
                    # ASVS 2.3.4: bind the cross-shard quota ledger to the SAME store this lifespan just
                    # opened — this is the serve path, so it is the one that actually runs sharded.
                    store=store,
                )
            if notifier is not None:
                # Durable operator alert-state (ADR 0044, #56): wire the open store so every emit upserts a
                # resolvable alert instance (GET /alerts/active) and an inverse signal auto-resolves it. A
                # pure side observer off the emit path — never gates a disposition, never blocks a worker.
                notifier.set_store(store)
                notifier.start()
                # #143 (ADR 0044 amendment): seed the sink's windowed-suspend cache from durable
                # alert_instance.suspended_until so an operator suspend set before this process started is
                # honored from the first emit. Best-effort (a store error is swallowed; notify path unaffected).
                await notifier.prime_suspensions()
            # ADR 0172 decision 6: a renewed or recovered generated API pair was replaced before the store
            # existed, so its audit row is written here, the first moment it can be. Dormant when empty.
            await record_generated_pair_replacements(store, api_tls_replacements)
            # Startup self-attestation of the installed engine wheel (ADR 0041 D3) — runs BEFORE the engine
            # binds listeners. On drift it records a hash-chained `startup_integrity` audit row + alerts;
            # under [integrity].fail_closed_on_drift it raises IntegrityError here (refusing to start) so
            # the startup guard closes the store and no listener ever binds. It raises for the same
            # reason when attestation verified NOTHING (BACKLOG #1679; `UnattestedReason` in
            # messagefoundry/integrity.py names the shapes): a pass that verified no
            # file cannot say the bytes are clean. A no-op only off an install that DECLARES itself editable
            # (`pip install -e .`), so dev is never bricked. Off only if [integrity].enabled=false.
            # It attests the web console too when create_app has imported it (serve_ui on), against the
            # console wheel's own RECORD under the same rules (BACKLOG #1802).
            integ = integrity_settings or IntegritySettings()
            if integ.enabled:
                await run_startup_attestation(
                    store,
                    notifier or LoggingAlertSink(),
                    fail_closed_on_drift=integ.fail_closed_on_drift,
                )
            # #285 (ASVS 6.7.1): preflight every operator-supplied auth-path trust anchor (OIDC / AD /
            # api-mTLS client CA), the settings CAs a hop dials with (vault BACKLOG #3188;
            # trust_anchors module item 10) and, at least, the SQL Server store pin and the
            # PostgreSQL store CA (that module's item 11), BEFORE any listener binds — a group/world-writable anchor refuses (at enforce) or
            # warns+audits, a configured SHA-256 pin mismatch always refuses, and a fingerprint
            # change since the last audited observation is audited (auth.trust_anchor; for the store
            # anchors, that item says where this falls short).
            # Dormant (no store call, no audit) when no anchor is configured. On a fatal violation it
            # raises, and the startup guard tears down.
            # BACKLOG #3470: a CA refused before the store opened, here or by serve's forwarder gate.
            early_refusal = smtp_anchor_refusal or next(iter(prestore_anchor_refusals), None)
            if trust_anchor_specs:
                await run_anchor_preflight(
                    trust_anchor_specs, store, enforcing=trust_anchors_enforcing
                )
            if early_refusal is not None:
                # The CA passed here after it was refused before the store opened: it
                # changed, or a read failed once. Its hop was built without it, so the engine
                # does not start. No row records this refusal.
                early_refusal.unaudited = True
                raise early_refusal
            # #1008 (ASVS 13.2.2): read the store principal's EFFECTIVE privileges and report them, BEFORE
            # any listener binds — the same seam as the two preflights above, inside the startup guard. It ALWAYS runs and always logs, audits and feeds GET /security/posture. What it refuses
            # is store/privilege.py's preflight_outcome (ADR 0199): under [security].enforcement=enforce an
            # OBSERVED over-grant refuses unless [security].allow_over_granted_store_principal accepts it
            # (audited); an UNOBSERVABLE probe only warns unless [store].require_least_privilege is declared.
            # The dial is the only key, as for every ADR 0148 serve gate. SQLite reports NOT_APPLICABLE (no
            # server principal), so the default single-node path is a log line and nothing else.
            # BACKLOG #2903 (ADR 0216, ASVS 13.2.2): then probe each Vault token the engine uses, with the
            # probe check-privileges runs and a client from the provider's own constructor, in the same
            # try and so under the same teardown. Under [security].enforcement=enforce a grant in the refusing
            # class (privilege_check.VAULT_REFUSING_CLASS) refuses unless [security].allow_over_granted_vault_token accepts
            # it (audited), and so does a probe failure that is not a network failure, a timeout or a
            # 403, which the opt-out does not lift; every other finding warns and audits
            # (vault_preflight_outcome). Every finding raises vault_privilege_warning, and a clean read
            # can resolve it (see docs/SECURITY.md). It names the consumers from the
            # resolved service settings, which serve always passes; an embedding that passes none has
            # no Vault consumer this lifespan could name.
            _security = security_settings or SecuritySettings()
            # The dial falls back to [security].enforcement when no explicit one was passed, so an
            # embedder that sets only security_settings gets its own dial.
            _enforcing = (
                security_enforcement or _security.enforcement
            ) is SecurityEnforcement.ENFORCE
            app.state.store_privilege = (
                await run_store_privilege_preflight(
                    store,
                    require_least_privilege=resolved.require_least_privilege,
                    enforcing=_enforcing,
                    over_grant_accepted=_security.allow_over_granted_store_principal,
                    # #305: the WARN arm pages through the same sink attestation uses above.
                    alert_sink=notifier or LoggingAlertSink(),
                )
            ).posture()
            if static_credential_settings is not None:
                # Vault BACKLOG #4851: kept for GET /security/posture, as the store's is above.
                app.state.vault_privilege = await run_vault_privilege_preflight(
                    static_credential_settings,
                    store,
                    enforcing=_enforcing,
                    over_grant_accepted=_security.allow_over_granted_vault_token,
                    probe=partial(
                        probe_vault, settings=static_credential_settings, posture=_hop_posture
                    ),
                    # #2903 slice B: each hop pages, or can resolve its page, through the same sink.
                    alert_sink=notifier or LoggingAlertSink(),
                )
            # Cluster coordinator (Track B Step 3) — built from the opened store so a Postgres-backed
            # store can reach its pool. Returns the no-op NullCoordinator unless [cluster].enabled on a
            # Postgres store, so single-node is byte-identical. The Engine owns its lifecycle (start/stop
            # in engine.start()/stop()), so the lifespan only constructs + passes it here.
            # #145: thread the alert notifier so a leadership transition (HA failover / election) pages via
            # leadership_acquired/lost. None → the coordinator's default LoggingAlertSink logs the transition.
            coordinator = build_coordinator(store, cluster_settings, alert_sink=notifier)
            engine = unwind_engine = Engine(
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
                audit_verify_on_start=integ.audit_verify_on_start,
                # #328: the COUNT:HEAD anchor the startup walk compares against, as a PREFIX. This is the
                # ONLY route an [integrity] key reaches the Engine, so a new field on IntegritySettings that
                # is not named here is a configurable, documented setting nothing ever reads.
                audit_anchor_file=integ.audit_anchor_file or None,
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
                priority_default=priority_default,
                alert_sink=notifier,
                retention_settings=retention_settings,
                # [logging].log_dir for application-log-file retention (#120) in the RetentionRunner.
                log_dir=log_dir,
                cert_monitor_settings=cert_monitor_settings,
                secret_rotation_settings=secret_rotation_settings,
                security_enforcement=security_enforcement,
                update_check_settings=update_check_settings,
                backup_settings=backup_settings,
                # [dr] third-tier DR standby run-profile + cold-seed (#61, ADR 0048). A DR box starts
                # passive; after POST /dr/activate it binds only connections at/above dr.priority_threshold.
                dr_settings=dr_settings,
                # [backup] DR archive is encrypted under the store DEK (its KEY SOURCE) and bundles the
                # config dir; pass the resolved store settings (the KeyProvider seam) + version metadata.
                store_settings=resolved,
                engine_version=__version__,
                api_tls_cert_file=api_tls_cert_file,
                api_tls_client_cert_files=api_tls_client_cert_files,
                # BACKLOG #299, vault #2223: the settings-level CRL and pin files, for the same scan.
                settings_monitored_files=settings_monitored_files,
                api_listener=api_listener,
                reference_settings=reference_settings,
                egress_settings=egress_settings,
                # #200 (ADR 0092): the posture the connector-construction gate keys its posture-keyed
                # insecure-hop refusal on, so every runner this engine builds refuses/warns identically.
                # hop_posture_from_ai reads only [security].enforcement for it. serve always passes
                # ai_settings, so serve always gets one; None only for a caller that passes no [ai]
                # (a test/embedding). What None then does is stated at RegistryRunner._hop_posture
                # (BACKLOG #4527).
                hop_posture=(
                    hop_posture_from_ai(
                        ai_settings,
                        enforcement=(security_settings or SecuritySettings()).enforcement,
                    )
                    if ai_settings
                    else None
                ),
                # #190 (ADR 0093): the [tls] client trust-anchor policy (internal-CA fallback for internal
                # outbound hops). None ([tls] unset) → the default system/no-op policy (byte-identical).
                trust_anchor_policy=tls_settings.policy() if tls_settings else None,
                shadow_settings=shadow_settings,
                sandbox_settings=sandbox_settings,
                active_environment=ai_settings.environment if ai_settings else None,
                env_values=env_values,
                env_values_provider=env_values_provider,
                coordinator=coordinator,
                cluster_settings=cluster_settings,
                registry_filter=registry_filter,
                # BACKLOG #5775: the ADR 0050 AC-3 value-file check, so a reload that turns on a
                # connection whose env() a start did not count is refused as that start would have
                # been. First, so a guard that reads env() values never judges the ones a missing
                # value file leaves. None, no check, without an explicit root. The window is the
                # retention runner's, read at each check as the runner reads it at each pass, 0
                # with no runner (anchor._iter_settings_values says what it decides).
                registry_guard=_chain_registry_guards(
                    explicit_root_value_file_guard(
                        static_credential_settings,
                        env_values_provider,
                        archive_window_days=lambda: (
                            retention_settings.processed_archive_days
                            if retention_settings is not None
                            else 0
                        ),
                    ),
                    registry_guard,
                ),
                # BACKLOG #1188: the settings the engine is not otherwise handed, read only for the
                # directories they name (key files, CA files, spool dirs), which the `.processed`
                # archive sweep must never reach.
                owned_settings=(
                    auth_settings,
                    ai_settings,
                    security_settings,
                    alerts_settings,
                    secrets_settings,
                    tls_settings,
                    cluster_settings,
                    approvals_settings,
                    integrity_settings,
                    service_settings,
                    static_credential_settings,
                    egress_settings,
                ),
                # BACKLOG #1142, slice 3: the audited preflight for every inbound CA that requires a
                # peer certificate (MLLP, the HTTP listener, the DICOM SCP), at the first load and at
                # every real reload. Each listener's own build then enforces again and loads the bytes
                # it read. The lane CAs and, since vault BACKLOG #3582, the FhirLookup CAs are the
                # runner's, below. Module item 9 of auth/trust_anchors.py says when.
                # Dormant when no connection names a CA: no store call, no audit row.
                # BACKLOG #3402: the caller's own preflight runs first, beside it and never in its
                # place, so a graph it refuses writes no anchor audit row.
                registry_preflight=_chain_registry_preflights(
                    registry_preflight,
                    make_registry_anchor_preflight(store, enforcing=trust_anchors_enforcing),
                ),
                # vault BACKLOG #2371: the same check, per lane, as the runner builds an outbound or
                # binds an Ftp poller, so a refused CA fails that lane only (ADR 0031), and before a
                # reload for each lane that reload builds or keeps running. Since vault BACKLOG #3582
                # it checks each FhirLookup the same way, so a refused one isolates that lookup.
                lane_anchor_check=make_lane_anchor_check(store, enforcing=trust_anchors_enforcing),
                # BACKLOG #2034: the settings anchors (OIDC / AD / api-mTLS client CA, and since vault
                # BACKLOG #3188 the dialling settings CAs), re-verified by
                # the engine on EVERY real reload, not only the direct /config/reload route. None when
                # no settings anchor is configured.
                settings_preflight=make_settings_anchor_preflight(
                    trust_anchor_specs, store, enforcing=trust_anchors_enforcing
                ),
            )

            # vault BACKLOG #3076: a convergence reload writes the same config_reload row an operator
            # reload does, so the store's newest baseline names the graph this node now runs. It is
            # built from the reload's own outcome, as an operator reload's is, so a reload that lands
            # before the write cannot put its graph under this actor (vault BACKLOG #3109).
            #
            # A row the store refuses is logged at ERROR with its detail, and raises no alert (vault
            # BACKLOG #3109). The inline route's post-swap row raises none either, though it names an
            # `audit` step in its answer; this reload has no answer to name it in. The next start compares
            # against the newest row that did land, normally the initiator's, which names the same
            # bytes where every node shares one config directory. A change goes unreported only if
            # that row was lost too; otherwise the cost is at most a false config_changed.
            posture_stashed = False  # set once the loosenings reader's settings are stashed

            async def _audit_convergence_reload(outcome: ReloadOutcome) -> None:
                failed = outcome.failed_steps
                # A row with no digest would be the newest baseline and leave the next start nothing
                # to compare against. Unlike an operator's row, one lands per follower per cluster
                # reload, so it is marked and a later start passes over it to a digest-bearing row.
                # A partial digest is a baseline: a later start compares against it and pages on a
                # change, as it would against any digest (vault BACKLOG #3765, item 15).
                no_digest = (
                    "config_fingerprint" in failed or digest_coverage(outcome.fingerprint) is None
                )

                # The loosenings of the graph this reload loaded, read against the env() values it
                # swapped in, as a start row records its own (vault BACKLOG #3814). Read inside the
                # row's write, so a cancel waits for the row as it does for the write. A convergence
                # before the lifespan has stashed the settings the reader needs, at least one inside
                # engine.start(), would leave settings-scoped loosenings out, so it is recorded as
                # unknown.
                async def _loosenings() -> list[str] | None:
                    if not posture_stashed:
                        return None
                    return await _graph_loosenings(
                        app.state, engine, outcome.registry, outcome.env_values, "config_reload"
                    )

                # The row names the digest judged above, not the engine's at the write: a later
                # reload marks it superseded instead (vault BACKLOG #3765, item 19).
                await _record_reload_audit(
                    engine,
                    actor=_CONVERGENCE_ACTOR,
                    loaded=outcome,
                    failed_steps=failed,
                    extra={
                        "initiator": _CONVERGENCE_INITIATOR,
                        **({_BASELINE_UNCHECKED: True} if no_digest else {}),
                    },
                    loosenings=_loosenings,
                )

            async def _audit_convergence_failure(
                exc: Exception, version: int, reported: set[str]
            ) -> None:
                await _audit_failed_convergence(engine, exc, version, reported)

            engine.convergence_reload_audit = _audit_convergence_reload
            engine.convergence_reload_failed = _audit_convergence_failure
            # Bound before the branch so no later read can meet an unbound name (the #1257 lesson below).
            start_fingerprint_failure: str | None = None
            start_outcome: _StartOutcome | None = None
            start_config: _StartConfigComparison | None = None
            start_loaded: _LoadedConfig | None = None
            if config_dir is not None:
                # The first graph load. A refusal here (a bad config, the shard guard, or the BACKLOG
                # #1182 static-credential guard) happens after the store and notifier are open, so the
                # startup guard closes them. Left open, aiosqlite's non-daemon worker keeps the process
                # from exiting (#1257).
                # Before the load reads the directory, so a sibling's reload that lands after it is
                # still converged on (vault BACKLOG #3076). Never raises; a no-op on a single node.
                await engine.seed_config_version()
                # The caller's load of this directory, when it made one, so the config modules do
                # not run a second time on this start (BACKLOG #5391, S19-75).
                # Cleared once taken, so this closure does not pin the start's graph past a reload
                # (vault BACKLOG #3076).
                loaded = start_registry if start_registry is not None else load_config(config_dir)
                start_registry = None
                # The values from the bytes the load read, as a reload parses them, so the guard,
                # the preflight and the runner use what the config_loaded digest names (vault
                # BACKLOG #2596, step 6). A refusal is a bad config, as the load's own is.
                await engine.apply_start_env_values(loaded)
                # Before the shard filter, as the reload path does inside the engine: the guard judges
                # the whole graph.
                engine.guard_registry(loaded)
                # L3 sharding: a `serve --shard X` process owns only shard X's inbounds (the filter is
                # re-applied on every reload inside the engine). None = the whole graph.
                if registry_filter is not None:
                    loaded = registry_filter(loaded)
                # After the filter, as the reload path does: the anchors this process will load.
                await engine.preflight_registry(loaded)
                # Inside the span too (BACKLOG #1989): a raise from add_registry is past every check
                # above and before the teardown span below, so nothing else would close the store.
                engine.add_registry(loaded)
                # The runner holds the graph now. The lifespan frame lives as long as the process,
                # so this name would pin the start's graph past every reload (vault BACKLOG #3076).
                del loaded
                # The digest of the bytes the load read, so the provenance route has a baseline
                # from the start on (vault BACKLOG #2597). Never raises on an unreadable bundle: it
                # leaves the baseline empty and the start goes on.
                start_fingerprint_failure = await engine.capture_start_provenance()
                # The start's one digest read: the directory as it is now, set against those bytes
                # below, so an edit after the load read a file still pages at this start (vault
                # BACKLOG #3765, items 18 and 21).
                # Audit only, so it never refuses a start (#2597 step 5): a failure leaves None,
                # and the bytes the load read are compared alone.
                on_disk: Mapping[str, object] | None = None
                try:
                    on_disk, _reason = await engine.fingerprint_bundle(Path(config_dir))
                except Exception as exc:  # noqa: BLE001 - see the comment above
                    _log.warning(
                        "the start could not digest its config directory after the load (%s); "
                        "the bytes it loaded are still compared, and a change still pages",
                        safe_exc(exc),
                    )
                # One snapshot of what this load put live, taken before engine.start() can spawn a
                # convergence reload. The comparison below and the config_loaded row both use it,
                # so neither can name a graph this start did not load (vault BACKLOG #2838).
                # Audit only, so it never refuses a start (#2597 step 5): without it the start
                # compares the digest its load took (below), and its row names no graph.
                try:
                    start_loaded = _LoadedConfig.read(engine)
                except Exception as exc:  # noqa: BLE001 - see the comment above
                    _log.warning(
                        "the start could not take its config snapshot (%s); it compares the "
                        "digest its load took, and its config_loaded row names no graph and is "
                        "no baseline",
                        type(exc).__name__,
                    )
                # Bounded and never raises: it costs only the comparison (vault BACKLOG #2597,
                # step 5). Without a snapshot it compares the digest the load took, read here and
                # not later: engine.start() has not run, so no reload can have moved it yet, and a
                # start on changed bytes still pages through a crash loop (vault BACKLOG #3076).
                # Its row stays no baseline, since nothing can rule out a swap before the row is
                # written. So the next start pages again for the same change, unless a reload row
                # lands in between and becomes the baseline. A repeat page on a
                # degraded start is the safe side of that trade.
                compared = (
                    start_loaded.fingerprint
                    if start_loaded is not None
                    else engine.loaded_config_fingerprint
                )
                start_outcome, start_config = await _compare_start_config(
                    engine, compared, on_disk=on_disk
                )
                if compared and _may_have_moved(
                    digest_coverage(compared), digest_coverage(on_disk)
                ):
                    # The VCS head is read after the load, so unless the directory is shown not to
                    # have moved it may be the commit it moved to, which the digest of the bytes
                    # that ran must not be bound to (vault BACKLOG #3765). Advisory, so it is
                    # dropped.
                    unbound = {k: v for k, v in compared.items() if k != "git_head"}
                    engine.loaded_config_fingerprint = unbound
                    if start_loaded is not None:
                        start_loaded = replace(start_loaded, fingerprint=unbound)
                # Raised here, before engine.start(), so new bytes that make the start itself fail
                # still page on every attempt of a crash loop. Never raises. Vault BACKLOG #3145
                # item 1 (a gate-refused restart pages on every attempt) is declined: that is this
                # contract, pinned by test_the_alert_fires_even_when_the_start_then_fails (#2597).
                if start_config is not None and start_config.changed:
                    _raise_config_changed(
                        notifier or LoggingAlertSink(), engine, start_outcome, start_config
                    )
            # #1257: hoisted above the teardown's try because its finally guards STARTUP too, and it
            # reaches these names before it reaches engine.stop(). Left in place inside the span, a
            # failure before they were bound raises UnboundLocalError IN THE TEARDOWN, which aborts it
            # early -- so the store never closes and the process hangs exactly as it did before the
            # fix, with the real startup error replaced by the UnboundLocalError. Measured by removing
            # one of these five: the hang came straight back. They are load-bearing, not tidiness.
            upload_retention_runner: UploadRetentionRunner | None = None
            reaper: asyncio.Task[None] | None = None
            reconciler: asyncio.Task[None] | None = None
            # BACKLOG #1141: hoisted with the others above, for the same teardown reason.
            credential_reminder: asyncio.Task[None] | None = None
            security_notifier = None
            # BACKLOG #2614: hoisted for the same teardown reason. The restore record runs first in the
            # span, so a raise from it would otherwise reach the finally before `auth` is bound.
            auth: AuthService | None = None
            # vault BACKLOG #2613: the security-signal rule layer, an observer on the audit tee, so it
            # adds no commit to the request path. Here, just above the span whose finally removes it,
            # so no startup failure can leave it registered. Before the start's config_loaded row.
            remove_security_signals = _install_security_signals(
                engine, notifier or LoggingAlertSink(), alerts_settings, cluster_settings, app.state
            )
        except BaseException:
            await _unwind_failed_start(store, notifier, unwind_engine)
            raise
        # The teardown guards this ENTIRE span, not just the yield. Everything started below --
        # the engine, both notifiers, the retention runner, the tasks -- was otherwise
        # abandoned in place on a startup failure. engine.stop() ends in store.close(), and
        # aiosqlite's connection worker is NON-DAEMON, so skipping it left the process unable to
        # exit: uvicorn refused correctly, printed 'Exiting.', and then hung forever.
        disarm_seal_page: Callable[[], None] | None = None
        try:
            # Decisions d20261109T165402853-83b348 and d20261109T165406730-2505f2 (ADR 0217): a
            # revoke that goes without an account's epoch raise, or ends its kept session, on a
            # Vault transit outage pages authority-seal-transit on the authority-seal sink. Armed
            # on this store's own pager (decision d20261109T200352805-599b24, item 5), first, so
            # the restore's revoke below pages too; the teardown removes only this registration.
            seal_pager = getattr(store, "seal_pager", None)
            if callable(seal_pager):
                disarm_seal_page = seal_pager().arm(
                    authority_seal_page(notifier or LoggingAlertSink())
                )
            # ADR 0217 slice 1b-iii: the Transit row sealer's start probe, before the restore and
            # the auth service read or write any authority row. A failed probe refuses the start.
            # Engine.start runs it again, for an engine started without this lifespan.
            await probe_row_sealer_at_start(store.row_sealer())
            # BACKLOG #2614: the first start on a restored store ends the archive's sessions and
            # records the restore, before the auth service exists and so before any request.
            await _record_a_restore(store, notifier or LoggingAlertSink())
            # BACKLOG #1923: CONSTRUCTED before engine.start(), so a refusal its constructor raises
            # (the OIDC revocation guard, #1887) stops startup before any connection starts.
            # BACKLOG #2131 moved initialize() and the notice gate up here too, below.
            if auth_settings is not None:
                # Out-of-band security-event push (#188, ASVS 6.3.5/6.3.7) — reuses the [alerts] SMTP
                # transport, sent to each affected user's own address. The notifier is wired only when the
                # [auth].notify_security_events kill-switch is on AND a transport can be built (SMTP
                # configured): security_notifier_from_settings returns None when SMTP is unset, so we never
                # fabricate a transport — then nothing is emailed; auth/notifications.py states which
                # events the audited /me/security-events pull feed still shows.
                # The effective-by-default guarantee (an exposed PHI instance MUST have a real push channel,
                # or opt out in writing via [alerts].security_notifications_required) is enforced fail-closed
                # at startup by the serve gate (messagefoundry/__main__.py), which checks these SAME two
                # conditions — not here. This task is owned by the lifespan (started here, drained + closed
                # in the finally below, before engine.stop() closes the store it records in).
                # BACKLOG #5908: this factory and the AuthService constructor below run in a worker
                # thread, so the event loop already running the store and the alert notifier is not
                # blocked. The factory blocks as the alert notifier's does, above. The constructor
                # does at least these: resolves the directory secrets, loads the LDAPS and OIDC CA
                # and CRL files, and checks a CA file's access control, which runs icacls on Windows. A raise from either reaches the teardown below, as it did when
                # they ran inline. A cancel does too, while the thread runs on to its own end: the
                # work was never cancellable midway, and inline it held the loop instead.
                if auth_settings.notify_security_events and alerts_settings is not None:
                    security_notifier = await asyncio.to_thread(
                        security_notifier_from_settings,
                        alerts_settings,
                        secret_provider=secret_provider,
                        trust_anchor_policy=tls_settings.policy() if tls_settings else None,
                        audit=store,
                        # BACKLOG #2193: the SMTP login's revocation guard, as on the alerts sink.
                        posture=_hop_posture,
                    )
                # A lambda rather than to_thread(AuthService, ...), so the call stays an AuthService
                # call the census tests find, with its keywords. EVERY ARGUMENT BELOW IS EVALUATED IN
                # THE WORKER THREAD: anything that needs the running loop (get_running_loop,
                # create_task) is bound above, on the loop, and passed in by name.
                alert_sink = notifier or LoggingAlertSink()
                auth = await asyncio.to_thread(
                    lambda: AuthService(
                        store,
                        auth_settings,
                        security_notifier=security_notifier,
                        secret_provider=secret_provider,
                        # #285 (ASVS 6.7.1): pass the enforcement dial so the OIDC anchor's
                        # construction-site preflight in build_idp_opener honors
                        # [security].enforcement — warn+audit (via the central run_anchor_preflight
                        # above) rather than refusing at enforce-only. Central preflight already ran
                        # before any listener bound; this keeps the seam consistent.
                        enforcing=trust_anchors_enforcing,
                        # Thread the derived instance posture to the hops this service builds out of
                        # the connector-construction gate: the OIDC legs' revocation guard (BACKLOG
                        # #1887) and the LDAPS AD bind's (BACKLOG #2193). CORRECTED 2026-10-28: this
                        # said the plain ldap:// refusal read it; that refusal holds at every
                        # posture (#3533).
                        hop_posture=_hop_posture,
                        # BACKLOG #2592: an authority row that fails its integrity seal is denied
                        # and raises integrity_drift on the same sink the cipher refusal uses.
                        integrity_alert=authority_seal_alert(alert_sink),
                        # Vault BACKLOG #3229: a directory role change that leaves no enabled
                        # Administrator is applied, and raises no_enabled_administrator here.
                        admin_loss_alert=no_enabled_administrator_alert(alert_sink),
                        # Vault BACKLOG #3141: a reconcile pass that newly grants Administrator
                        # raises administrator_granted here, as a directory sign-in does in its
                        # route.
                        admin_grant_alert=administrator_granted_alert(
                            alert_sink, granted_by=DIRECTORY_GRANTED_BY
                        ),
                        # BACKLOG #3965: the step-up return audit budget's all-callers backstop
                        # pages audit_write_failed here when it stops a row, at most once a window.
                        step_up_return_audit_alert=step_up_return_audit_alert(alert_sink),
                        # BACKLOG #2221: a directory sign-in's role-sync row refused twice pages
                        # audit_write_failed here (AlertSink.audit_write_failed says when else).
                        sign_in_audit_alert=directory_sign_in_audit_alert(alert_sink),
                        # BACKLOG #3937: the relying party a passkey must be under to count as a way
                        # past the sign-in lock at the factor-drop gates; None counts none.
                        way_past_rp_id=configured_rp_id(public_origin),
                    )
                )
                # Started only once the service is built, so a constructor refusal starts no task.
                if security_notifier is not None:
                    security_notifier.start()
                # BACKLOG #2131: before engine.start() for #1923's reason. On a first run no
                # enabled Administrator exists yet, and the gate's refusal must stop startup before
                # any connection starts rather than after. initialize() seeds the built-in roles;
                # the gate reads the users through the service's checked list, which on a keyed
                # store verifies each seal (a Vault transit call each under vault_transit) and can
                # write a seal-failure audit row and raise its alert. A refusal here also comes
                # before the start's opt-in audit-chain walk, so that walk cannot alert on such a
                # start. Vault BACKLOG #3145 item 2 is declined: the walk runs inside engine.start(),
                # and moving it ahead of this gate reorders the start whose failure paging
                # test_the_alert_fires_even_when_the_start_then_fails pins (#2597). Everything else
                # that uses the service stays below the start.
                await auth.initialize()
                app.state.auth = auth
                await _assert_security_notice_is_deliverable(
                    store,
                    auth=auth,
                    auth_settings=auth_settings,
                    alerts_settings=alerts_settings,
                    security_settings=security_settings,
                )
            await engine.start()
            # #144 (ADR 0128): inject the connection-control callback INTO the notifier (the sink never imports
            # RegistryRunner). A rule's control_action then auto-remediates via restart_inbound/restart_outbound;
            # re-reading engine.registry_runner each call keeps it correct across a config reload that swaps the
            # runner. The sink dispatches this off-worker + never-raise, so exceptions here are logged, not fatal.
            if notifier is not None:

                async def _alert_control(action: str, target: str, *, default_target: bool) -> None:
                    await _alert_control_action(
                        engine, action, target, default_target=default_target
                    )

                notifier.set_control_callback(_alert_control)
            app.state.engine = engine
            app.state.store_settings = resolved  # back GET /security/posture (M5)
            # BACKLOG #1182: the settings half of the static-credential inventory, for the same route.
            app.state.static_credential_settings = static_credential_settings
            app.state.alerts_settings = alerts_settings
            # #143: expose the running notifier so POST /alerts/{id}/suspend|resume can update its in-memory
            # suspend cache live (None here in a JSON-only/no-transport deployment — the durable store governs).
            app.state.notifier = notifier
            # ASVS 6.4.5: the cert-identity resolver reads [cert_monitor].warn_days off app.state to decide
            # whether a service caller's client cert, observed at the mTLS handshake, is inside the warn
            # window. None (the direct create_app / embedding path) leaves that check inert — deny-by-default
            # for a monitoring signal, and byte-identical to before.
            app.state.cert_monitor_settings = cert_monitor_settings
            # Vault BACKLOG #2302: back GET /security/posture's backup.allow_unencrypted entry.
            # None (direct create_app / embedding) leaves the route on the shipped [backup]
            # defaults, which report nothing.
            app.state.backup_settings = backup_settings
            # Vault BACKLOG #2983: back GET /security/posture's secrets.vault_revocation_attested
            # entry. None (direct create_app / embedding) leaves the route on the shipped
            # [secrets] defaults, which report nothing.
            app.state.secrets_settings = secrets_settings
            # BACKLOG #1004: back GET /security/posture's enforce_store_key_expiry loosening entry.
            # None (direct create_app / embedding) leaves the route on shipped defaults, which report
            # nothing — correct, because an app built without [secret_rotation] has not opted out.
            app.state.secret_rotation_settings = secret_rotation_settings
            # #118: expose the connector SecretProvider so POST /alerts/test-email can resolve an
            # email_password_secret reference (fail-closed) exactly as notifier_from_settings does. None on
            # the embedded/test path — then only a plain env-sourced email_password can be tested.
            app.state.secret_provider = secret_provider
            # #323 layer 3: the [tls] trust-anchor policy POST /alerts/test-email and POST /ai/chat
            # read, stashed at start from the argument the live notifier and the connections read,
            # so a stash written before start cannot split the two. create_app below is not
            # handed it, so it writes None at build and this overwrites that at start (BACKLOG
            # #5527 item 8).
            app.state.tls_settings = tls_settings
            app.state.service_settings = service_settings  # back GET /service/status (L6a)
            app.state.log_dir = log_dir  # back GET /status app-log metering (#50) + GET /logs/tail
            app.state.approval_gate = _build_approval_gate(
                engine,
                approvals_settings or ApprovalsSettings(),
                # ASVS 8.3.2: late-bound through app.state, as create_app's own gate must be.
                resolve_identity=_requester_identity_resolver(app),
                alert_sink=notifier,  # None -> the gate's own LoggingAlertSink default
                outliving=app.state.outliving_operations,
            )
            # BACKLOG #1562: before the API serves an approval, so no claim of this life can be
            # mistaken for a leftover of the last one.
            await _reconcile_approvals_after_restart(app.state.approval_gate)
            # ASVS 5.2.4: age-based retention prune for the uploaded-logs surface. Owned by this lifespan
            # (started here, stopped in the finally) — the runner pattern of cert_expiry, but wired where the
            # UploadStore lives (built in create_app from store_settings). None when [store].uploads_dir is
            # unset (the subsystem is opt-in), so a deployment without uploaded logs spawns no task. The audit
            # callback closes over the opened store so the leaf uploads module never imports it.
            _upload_store: UploadStore | None = getattr(app.state, "upload_store", None)
            if _upload_store is not None:
                # BACKLOG #1169, owner ruling 2026-09-23: a keyed store refuses a plaintext upload
                # until `rotate-key` seals it, where it can (BACKLOG #2322), and a refused file just
                # drops out of the listing. Say how many are waiting (the count only, never a
                # filename) so the operator knows to run it. Counting reads more than a marker: some
                # bodies are read whole, and warn_if_unsealed says which and why (BACKLOG #3183).
                # The engine never seals them here.
                await _upload_store.warn_if_unsealed()

                async def _audit_upload_prune(meta: UploadedFileMeta) -> None:
                    # The same row as the request-path sweep's (_record_upload_prune, BACKLOG #1224).
                    await _record_upload_prune(store, meta)

                upload_retention_runner = UploadRetentionRunner(
                    _upload_store, audit=_audit_upload_prune
                )
                upload_retention_runner.start()
            # [auth] carries posture switches (ad_session_recheck_seconds) that security_loosenings()
            # must see. GET /security/posture reads them off the attached service first (vault
            # BACKLOG #3215), and this lifespan built that service from these same settings, so
            # on this path the posture read never reaches this stash. It stays the posture read's
            # fallback for an app that sets the stash with no service attached.
            if auth_settings is not None:
                app.state.auth_settings = auth_settings
            # A convergence row reads the same stashes for its loosenings (vault BACKLOG #3814).
            posture_stashed = True
            # The start's config_loaded row (vault BACKLOG #2597), as early as its readers allow: the
            # last stash the loosenings reader needs is the one above, and the graph is already
            # serving, so a later startup step that aborts must not leave the start unrecorded.
            # It stays after engine.start() (BACKLOG #2131): its superseded check exists for the
            # reload the start may run. So a start the notice gate refuses writes no row; it served
            # no graph.
            if config_dir is not None:
                await _record_start_audit(
                    app,
                    engine,
                    fingerprint_failed=start_fingerprint_failure is not None,
                    outcome=start_outcome,
                    comparison=start_config,
                    loaded=start_loaded,
                )
                # Its last reader. The snapshot holds the start's graph, and the lifespan frame
                # lives as long as the process; ``loaded`` was dropped after add_registry.
                start_loaded = None
            # The auth_settings test adds nothing at runtime; it narrows the type for the reads below.
            if auth is not None and auth_settings is not None:
                # ADR 0197 Amendment A, AC-A9: name every account still lockable with no way past a
                # sign-in lock. It warns and audits and NEVER refuses to start: an account-level fact
                # must not get a site-wide veto, so even a failure of the census itself is logged
                # and startup continues.
                try:
                    await auth.report_lockable_account_census()
                except Exception:  # noqa: BLE001 -- see the comment above
                    _log.exception("the lockable-account census could not run; startup continues")
                # ADR 0197 Amendment A, Manager decision 2026-09-29: learn at start, not at the first
                # account creation, that the password policy leaves no credential to issue. It logs
                # an ERROR and returns, and is guarded like the census: a policy-level fact must
                # never refuse the start, whatever a later policy clause raises. It runs off the loop
                # (vault BACKLOG #3164): a pathological context-word list makes the generator retry
                # its policy screens many times, and the engine's listeners and workers already run
                # on the loop by now.
                try:
                    await asyncio.to_thread(auth.probe_credential_generation)
                except Exception:  # noqa: BLE001 -- see the comment above
                    _log.exception(
                        "the credential-generation probe could not run; startup continues"
                    )
                if not auth.webauthn_available() and await store.any_webauthn_credentials():
                    # L5b (ADR 0068 decision 5): enrolled passkeys exist but the [webauthn] extra is
                    # not installed (engine moved/reinstalled, same DB) — affected users stay
                    # MFA-required while every assertion path is unavailable. The reauth page renders
                    # a legible notice; this is the loud operator-facing half.
                    _log.warning(
                        "WebAuthn passkeys are enrolled in this store but the [webauthn] extra is "
                        "NOT installed — affected users cannot complete passkey step-up on this "
                        "install. pip install messagefoundry[webauthn], or clear a stranded user's "
                        "factors with POST /users/{id}/reset-mfa (admin_reset_mfa)."
                    )
                if auth.kerberos_enabled:
                    # L5c (ADR 0068 §9): boot-once SPNEGO acceptor preflight — a missing keytab/SPN
                    # credential degrades browser SSO legibly (providers kerberos=false, the login
                    # link hidden, /ui/sso -> e=sso_unavailable) instead of failing per-request. The
                    # JSON /auth/negotiate deliberately keeps its per-request attempt (additive-only).
                    from messagefoundry.auth.ldap import LdapError, kerberos_acceptor_preflight

                    try:
                        await asyncio.to_thread(kerberos_acceptor_preflight, auth_settings)
                    except LdapError as exc:
                        _log.warning(
                            "Kerberos SSO acceptor preflight failed — browser SSO is disabled until "
                            "restart (the JSON /auth/negotiate still attempts per-request). Check the "
                            "HTTP/<fqdn> SPN + keytab/service identity (see "
                            "docs/security/OFF-LOOPBACK-DEPLOYMENT.md): %s",
                            exc,
                        )
                        auth.mark_kerberos_unavailable(str(exc))
                if auth.oidc_enabled:
                    # ADR 0142: a CONFIG-ONLY preflight. Deliberately NOT the Kerberos shape above —
                    # it performs no network I/O and cannot mark the IdP unavailable, because
                    # "must not make a reachable IdP a precondition for operating the engine" is an
                    # explicit ADR constraint and AC-8 wants recovery without a restart. The settings
                    # validators already refuse a misconfigured [auth].oidc_* at load (AC-9), so this
                    # only surfaces the posture an operator should see in the boot log.
                    _log.info(
                        "Federated sign-in (OIDC) is ENABLED for the browser console: issuer=%s "
                        "redirect=%s. The engine verifies what the IdP ASSERTS about MFA, "
                        "cryptographically — it cannot prove the IdP enforced it.",
                        auth_settings.oidc_issuer,
                        auth_settings.oidc_redirect_path,
                    )
                reaper = asyncio.create_task(
                    _session_reaper(
                        store,
                        idle_seconds=auth.session_idle_seconds,
                        lineage_seconds=auth.supersession_lineage_seconds,
                        after_purge=auth.drop_reaped_reproof_counts,
                    )
                )
                if _initial_credential_warn_lead(auth) is not None:
                    # BACKLOG #1141 (ASVS 6.4.5): a nudge for every unclaimed temporary password an
                    # administrator issued. Gated on the predicate the task itself reads, so the gate
                    # cannot drift from the task.
                    credential_reminder = asyncio.create_task(
                        _initial_credential_expiry_reminder(auth, notifier or LoggingAlertSink())
                    )
                if auth.directory_reconcile_enabled:
                    # ADR 0079 mechanism 2: propagate an AD disable/delete to live engine sessions.
                    # ON whenever a directory is wired -- `ad_session_recheck_seconds` defaults to
                    # 300, which `tests/test_ad_session_reconcile.py::test_reconciler_is_on_by_default`
                    # pins. This comment said "Default OFF (ad_session_recheck_seconds = 0)", matching
                    # a stale claim in `AuthService.directory_reconcile_enabled` corrected under
                    # BACKLOG #1532. Reading it as opt-in makes every defect in this loop sound like
                    # it needs an operator to enable it first. Setting the knob to 0 does disable the
                    # task, and `security_loosenings()` names that as a loosening.
                    _log.info(
                        "Directory session reconciliation is ENABLED: live AD sessions are "
                        "re-resolved every %ds; a principal absent from the directory for %d "
                        "consecutive passes has its sessions revoked. A directory outage revokes "
                        "NOTHING, a pass that would revoke too many at once aborts and alerts, and "
                        "accounts whose userAccountControl cannot be read may be held rather than "
                        "revoked, raising ad_reconcile_held (ADR 0195).",
                        auth_settings.ad_session_recheck_seconds,
                        auth_settings.ad_session_recheck_strikes,
                    )
                    reconciler = asyncio.create_task(
                        _directory_reconciler(
                            auth,
                            auth_settings.ad_session_recheck_seconds,
                            notifier or LoggingAlertSink(),
                            # BACKLOG #2136. After engine.start(), so the graph is loaded.
                            sole_reconciler=_is_sole_reconciler(
                                coordinator, registry_filter, engine.registry_runner
                            ),
                            # The store the notifier records instances in; none without one.
                            alert_state=store if notifier is not None else None,
                        )
                    )
            yield
        finally:
            # This lifespan's own seal page registration, and no other (ADR 0217, decision
            # d20261109T200352805-599b24 item 5). An Exception raised here is logged, as a step's
            # is, so it cannot skip the steps below that stop the engine and close the store
            # (BACKLOG #5907). A BaseException from it is not caught, so one would still skip them.
            if disarm_seal_page is not None:
                try:
                    disarm_seal_page()
                except Exception:
                    _log.exception("shutdown: the seal page disarm failed; continuing the teardown")
            # BACKLOG #2087, #3191: every step after the yield runs whatever the steps before it
            # did. A step that raises, overruns its bound or is cut by a cancel is logged and the
            # next one runs, so a cancel delivered mid-teardown still drains, stops the engine and
            # closes both notifiers, and is re-raised once they have run. Without engine.stop()
            # the store's non-daemon worker keeps the process alive. The three store-reading tasks
            # are cancelled first, before any await, so no step can leave one running when
            # engine.stop() closes the store. _SHUTDOWN_BUDGET_SECONDS bounds the steps that can be cut.
            background = [t for t in (reconciler, reaper, credential_reminder) if t is not None]
            for task in background:
                task.cancel()

            steps = _managed_teardown_steps(
                app,
                engine,
                store,
                auth,
                background=background,
                upload_retention_runner=upload_retention_runner,
                security_notifier=security_notifier,
                remove_security_signals=remove_security_signals,
                notifier=notifier,
            )
            await _run_teardown(steps, _SHUTDOWN_BUDGET_SECONDS)

    # Settings never select the open mode: only the caller's opt-in, checked at the top, does
    # (vault BACKLOG #2611, #2825).
    app = create_app(
        lifespan=lifespan,
        # Build the opt-in uploaded-logs store in the SERVE path too (previously only the direct/test
        # path passed store_settings, so `serve` never wired it): the ASVS 5.2.4 retention runner above
        # needs a live UploadStore to prune. None uploads_dir → create_app leaves upload_store None.
        store_settings=resolved,
        ai_settings=ai_settings,
        security_settings=security_settings,
        expose_docs=expose_docs,
        allow_no_auth=allow_no_auth,
        audit_all_authz=audit_all_authz,
        ws_allowed_origins=ws_allowed_origins,
        serve_ui=serve_ui,
        oidc_enabled=bool(auth_settings is not None and auth_settings.oidc_enabled),
        oidc_authorization_endpoint=(
            (auth_settings.oidc_authorization_endpoint or "") if auth_settings is not None else ""
        ),
        public_origin=public_origin,
        webauthn_rp_from_request=webauthn_rp_from_request,
        exposure_protected=exposure_protected,
        loopback=loopback,
        tls_terminated_upstream=tls_terminated_upstream,
        tls_client_cert_identities=tls_client_cert_identities,
        trusted_proxies=trusted_proxies,
        phi_read_hop_secure=phi_read_hop_secure,
        configured_log_level=configured_log_level,
    )
    if auth_settings is None:
        # Vault BACKLOG #2731 item 1: no settings means no service attaches, so this app is in one
        # of two modes. The denied line cannot sit in create_app, which every managed app calls
        # with auth=None before the lifespan attaches a service, and the open line stays beside it.
        # The outer test stays on auth_settings because no managed app has a service at build, so
        # app.state cannot answer it. The mode comes from app.state through open_mode, as the gates
        # read it, and not from the allow_no_auth argument.
        if open_mode(app.state):
            _log.warning(
                "create_managed_app: built with allow_no_auth=True and no auth_settings, so no "
                "service attaches and the API's bearer-token gates ask for no token and run a "
                "request as the full-access system identity, with no sign-in"
            )
        else:
            _log.warning(
                "create_managed_app: built with no auth_settings and without allow_no_auth, so %s: "
                "no service attaches and the API's bearer-token gates refuse. auth_settings "
                "attaches sign-in; allow_no_auth=True instead has those gates ask for no token "
                "and run a request as the full-access system identity",
                AUTH_NOT_CONFIGURED,
            )
    return app
